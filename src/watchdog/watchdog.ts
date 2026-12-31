import { BaseError, LimitExceededRpcError, type Address, type Hash } from 'viem'
import { erc20Abi, isTransportError, mapLimit, type Client } from '../shared/chain.ts'
import { alert, errorMessage } from '../shared/log.ts'
import type { Asset } from '../shared/protocol.ts'
import { SLA_MAX_HOURS, SLA_WARN_HOURS } from '../shared/sla.ts'
import { Database, META_SCHEMA } from '../shared/sqlite.ts'

const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS watch (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, pruned INTEGER NOT NULL DEFAULT 0, not_before INTEGER, guessed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (idx, asset)
) STRICT;
-- 每个账户每种资产各自核对到了哪个区块：一个账户读不出来，不能拖住其他账户的进度。
-- 它与 watch 在同一事务里写入。balance 是那时亲眼读到的余额，threshold 是当时的 T：T 改过之后，watch 里的起点不再可信，要按 balance 重新判断。
-- nonce 只对原生币有意义
CREATE TABLE IF NOT EXISTS anchor (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, block INTEGER NOT NULL, hash TEXT NOT NULL, at INTEGER NOT NULL, nonce INTEGER, balance TEXT, threshold TEXT, PRIMARY KEY (idx, asset)
) STRICT;
`

export interface SlaAlert {
  level: 'at-risk' | 'breach'
  index: number
  asset: Asset
  symbol: string
  hours: number
  at: number
}

/** 起点至少回溯这么多区块；出块很快的链上它不到 H，再往回补足，见 #lookback。也是单次日志查询的最大跨度。 */
const LOOKBACK = 50_000
/** 节点没有应答时，查询跨度最多减到这么小。 */
const MIN_SPAN = 8
/** 日志查询连续成功这么多次，才再试一次刚失败过的跨度。 */
const REGROW_AFTER = 8
/** 一次查询里，从区间两端各最多逐块核对几个日志列不全的区块；超过就跳过中间段按盲区处理，保证 RPC 次数 O(1) 且不卡死游标。 */
const MAX_UNLISTED = 16
const HALF_UNLISTED = MAX_UNLISTED / 2
/** 起点所在的区块若被重组，新分叉上的同一笔充值可能早几个区块，重新核对时往前多看这么多。 */
const REORG_MARGIN = 64
/** 往回找低点时每批核对多少个有转出的区块。 */
const BATCH = 32

interface Account {
  index: number; address: Address; asset: Asset; symbol: string; threshold: bigint
  /** 本轮核对到的区块。 */
  head: number
  /** 上次核对时亲眼读到的余额，日志推算必须与它相符；旧版本没有记下余额，只有计时能说明它不低于 T。 */
  known?: { block: number; matches: (balance: bigint) => boolean }
  /** 状态已被裁剪、由 Transfer 日志推算出的区块末余额；推算不了为 null。 */
  rebuilt?: (block: number) => bigint | null
}
interface Head { number: number; at: number }
/**
 * 余额连续不低于 T 的一段。pruned 表示起点或终点因历史裁剪而无法证实：since 是确知已在滞留的时刻，真正的起点可能更早，
 * 但不早于 notBefore（那时余额还不足 T）；没有 notBefore 就是完全未知。违约只按 since 认定，at-risk 按最早的可能从严。
 * guessed 表示连 since 都只是最早的可能，不是确知已在滞留的时刻：余额或历史一直读不出来时就是这样起算的，再久也证实不了违约。
 * 必须单独记下：确知的起点也可能恰与 notBefore 同一秒，不能靠比对数值来猜。
 */
interface Stay { since: number; pruned: boolean; notBefore?: number | undefined; guessed?: boolean | undefined }
type Row = Stay & { level: number }
/**
 * 有资金转出的区块。certain 为 false 表示它或它之前有过转出，但那时的余额读不出来，不知道剩下的够不够 T：
 * 说不清的只是 [blindFrom, block]，此前的已逐块核清。
 */
interface Exit { block: number; certain: boolean; blindFrom?: number }

/** 节点没有应答，而不是答说这样查不行：-32005 既可能是限流，也可能是跨度或结果数超限，按后者减半重查。 */
const unanswered = (err: unknown): boolean =>
  isTransportError(err) && (err as BaseError).walk((e) => e instanceof LimitExceededRpcError) === null

/** 历史暂时读不到：这一轮不下结论，也不推进该账户的进度，下一轮从原处重来。 */
class Unreadable extends Error {}

export interface WatchTarget {
  addresses: { index: number; address: Address }[]
  assets: { asset: Asset; symbol: string; threshold: bigint }[]
}

/**
 * 确定性 SLA 看门狗。不经过 Agent，也不读在线服务的账本、日志或签名机状态：
 * 只用自己的 RPC 看链上余额。Agent、在线服务、签名机任何一个停摆或撒谎，告警都照常发出。
 */
export class SlaWatchdog {
  readonly #client: Client
  readonly #target: WatchTarget
  readonly #db: Database
  /**
   * 日志查询的跨度：start 是这一轮里上次查成的，接着用；widest 是上限，上一轮因节点没有应答而中断的，下一轮只能用更小的，
   * 否则跨度太大引起的超时每轮都会重演，永远查不完。整个账户核对完就都放开。
   * 按账户分开记：谁都能往一个地址的日志里灌水，不能让它拖慢其他账户。
   */
  readonly #spans = new Map<string, { start: number; widest: number }>()

  constructor(client: Client, target: WatchTarget, statePath: string) {
    this.#client = client
    this.#target = target
    this.#db = new Database(statePath, SCHEMA)
    // 兼容既有 watch 数据库表：按需补齐 pruned 字段，允许历史恢复可读时向更早 since 自愈校正
    const cols = this.#db.all('PRAGMA table_info(watch)').map((r) => String(r.name))
    if (!cols.includes('pruned')) {
      this.#db.run('ALTER TABLE watch ADD COLUMN pruned INTEGER NOT NULL DEFAULT 0')
    }
    if (!cols.includes('not_before')) this.#db.run('ALTER TABLE watch ADD COLUMN not_before INTEGER')
    if (!cols.includes('guessed')) {
      // 旧版本只有猜测的计时才会让起点恰与 notBefore 相同
      this.#db.run('ALTER TABLE watch ADD COLUMN guessed INTEGER NOT NULL DEFAULT 0')
      this.#db.run('UPDATE watch SET guessed = 1 WHERE pruned = 1 AND not_before = since')
    }
    const anchorCols = this.#db.all('PRAGMA table_info(anchor)').map((r) => String(r.name))
    if (!anchorCols.includes('nonce')) this.#db.run('ALTER TABLE anchor ADD COLUMN nonce INTEGER')
    if (!anchorCols.includes('balance')) this.#db.run('ALTER TABLE anchor ADD COLUMN balance TEXT')
    if (!anchorCols.includes('threshold')) this.#db.run('ALTER TABLE anchor ADD COLUMN threshold TEXT')
  }

  /** 返回本次新触发的告警：每段滞留在告警线和 H 各报一次，资金离开后重新计时。 */
  async check(): Promise<SlaAlert[]> {
    const block = await this.#client.getBlock({ blockTag: 'latest' })
    const head: Head = { number: Number(block.number), at: Number(block.timestamp) }
    const alerts: SlaAlert[] = []
    const unexpected: unknown[] = []
    const canonical = new Map<number, Promise<Hash | null>>([[head.number, Promise.resolve(block.hash)]])
    const hashAt = (number: number): Promise<Hash | null> => {
      const hash = canonical.get(number) ?? this.#blockHash(number)
      canonical.set(number, hash)
      return hash
    }
    const accounts = this.#target.addresses.flatMap((a) => this.#target.assets.map((t): Account => ({ ...a, ...t, head: head.number })))
    await mapLimit(accounts, 16, async (account) => {
      const { index, address, asset, symbol } = account
      const balance = await this.#balance(address, asset, block.number)
      if (balance === 'transient') {
        // 资金可能早已离开，也可能仍在滞留：不升级告警，也不推进进度，恢复后从原处完整核对
        alert(`watchdog-blind:${index}:${asset}`, 'Watchdog 与节点通信失败，该账户的 SLA 状态未知，下轮重查', { index, asset, symbol })
        return
      }
      // 余额读不出来时沿用原计时；从没计过时的，也当作资金可能在：代币可能借此躲过告警
      if (balance === null) return void this.#overdue(account, head, alerts, 'guessed')
      try {
        const nonce = asset === 'native' ? await this.#nonceAt(address, head.number) : null
        const row = this.#row(account)
        const now = await this.#advance(account, row, { above: balance >= account.threshold, nonce, head, hashAt, alerts })
        // 先发出告警再记录：中途崩溃只会重复告警，不会漏报。计时与进度一起落盘，否则重启后会把其中一段滞留整个跳过
        this.#db.transaction(() => {
          this.#store(account, row, now)
          this.#db.run(`INSERT INTO anchor (idx, asset, block, hash, at, nonce, balance, threshold) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (idx, asset) DO UPDATE
            SET block = excluded.block, hash = excluded.hash, at = excluded.at, nonce = excluded.nonce, balance = excluded.balance, threshold = excluded.threshold`,
          index, asset, head.number, block.hash, head.at, nonce, balance.toString(), account.threshold.toString())
        })
        this.#spans.delete(`${index}:${asset}`)
      } catch (err) {
        // 意料之外的错误也只影响这个账户：其余账户照常核对完，最后再抛出
        if (!(err instanceof Unreadable)) unexpected.push(err)
        alert(
          `watchdog-history-unreadable:${index}:${asset}`,
          'Watchdog 历史读取失败，保留原计时与进度，下轮继续完整核对，以免重置滞留时长或漏报违约',
          { index, asset, symbol, head: head.number },
        )
        // 资金此刻仍在，就按原计时照常告警：宁可误报，不能因为历史一直读不到而漏报
        if (balance >= account.threshold) this.#overdue(account, head, alerts, 'observed')
      }
    })
    if (unexpected.length > 0) throw unexpected[0]
    return alerts
  }

  /**
   * 把该账户从上次核对的区块推进到 head，并对途中结束的每一段滞留与仍在进行的这一段分别判断是否超时。
   *
   * 余额只有在转出的区块里才会下降，两次转出之间只增不减。所以找出全部转出区块、读它们的区块末余额，
   * 就能准确切分出每一段，不会漏掉两次轮询之间「清零后又充值」的短暂低点。每轮只看新增的区块，非 archive 节点也读得到；
   * 停机太久、中间的状态已被裁剪时，代币改由日志推算，原生币按能证实的最晚时刻从严判断。
   * 返回应当落盘的计时，资金已离开则为 null。
   */
  async #advance(account: Account, row: Row | null, { above, nonce, head, hashAt, alerts }: {
    above: boolean; nonce: number | null; head: Head; hashAt: (n: number) => Promise<Hash | null>; alerts: SlaAlert[]
  }): Promise<Row | null> {
    const { index, asset, threshold } = account
    const anchorRow = this.#db.get('SELECT block, hash, at, nonce, balance, threshold FROM anchor WHERE idx = ? AND asset = ?', index, asset)
    const anchor = anchorRow && Number(anchorRow.block) <= head.number && (await hashAt(Number(anchorRow.block))) === anchorRow.hash
      ? { number: Number(anchorRow.block), at: Number(anchorRow.at), nonce: anchorRow.nonce == null ? null : Number(anchorRow.nonce) } : null
    const recorded = anchorRow?.balance == null ? null : BigInt(String(anchorRow.balance))
    const wasThreshold = anchorRow?.threshold == null ? threshold : BigInt(String(anchorRow.threshold))
    /** 仍然作数的计时：T 改过，它就是按另一个标准算的。 */
    const timed = wasThreshold === threshold ? row : null
    if (anchor) {
      account.known = { block: anchor.number, matches: (balance) => (recorded === null ? row === null || balance >= threshold : balance === recorded) }
    }

    /** 从哪个区块开始核对转出、那时已在进行的一段，以及此后各段的起点最早可能在哪个区块（null 为未知）；clear 是已知余额不足 T 的最近时刻。 */
    let floor: number
    let stay: Stay | null = null
    let earliest: number | null = null
    let clear: number | null = null
    const ended: { stay: Stay; until: number; certain?: boolean; reported?: number }[] = []
    /** 已报过警的那一段到上次核对为止，此后的另算；上次核对恰在它的起点上时，两段的起点数值相同，不能靠比对起点来区分。 */
    let renewed = false
    /**
     * from 起有一段状态读不到，说不清 past 这段资金在其间离开过没有：能证实的只从最早读得到的区块算起，此前的只作为最早的可能。
     * 已为它报过警的，从上次核对时另算：此后可能又有过一段超时的滞留，不能当成已经报过。
     * past 为 null 表示连最早可能从何时算起都不知道，按无法证实告警。返回那个区块。
     */
    const resume = async (from: number, was: Stay | null): Promise<number> => {
      // 一轮里可能先后有几段读不到：只要有一次跨过已报过警的那一段，就一直另算，后一次不能把它改回去
      const split = was !== null && anchorRow !== undefined && row !== null && row.level > 0 && was.since === row.since
      if (split) renewed = true
      const seen = await this.#firstReadable(from, head.number, async (n) => (await this.#balanceAt(account, n)) !== null)
      const known = await this.#timeOf(seen)
      const past = split ? { since: Number(anchorRow!.at), pruned: false } : was ?? { since: known, pruned: true, notBefore: undefined }
      const rest = await this.#balanceAt(account, seen)
      if (rest === null) throw new Unreadable()
      const left = rest < account.threshold
      if (left) ended.push({ stay: past, until: known, certain: false })
      stay = left ? null : { since: known, pruned: true, notBefore: past.pruned ? past.notBefore : past.since }
      if (left) [earliest, clear] = [seen + 1, known]
      return seen
    }
    /** 上次核对的区块被重组后，带走更早那笔资金的归集可能也被孤立，那一段就早于 past。从没转出过的才排除得了。 */
    const restored = (past: Stay): Stay => (Number(anchorRow?.nonce ?? 1) === 0 ? past : { since: past.since, pruned: true })
    if (anchor) {
      // 上次核对时的余额才是事实，有没有计时只是当时得出的结论：T 可能改过，状态库也可能由非原子落盘的旧版本留下
      const held = recorded !== null ? recorded >= threshold : timed ? true : await this.#heldAt(account, anchor.number)
      floor = anchor.number + 1
      if (held === false) {
        // 上次核对时不足 T，此后又不够一次违约
        if (!above && head.at - anchor.at < SLA_WARN_HOURS * 3600) return null
        ;[earliest, clear] = [floor, anchor.at]
      } else if (held && timed) {
        // 不到告警线就离开的资金不必再查历史
        if (!above && !timed.pruned && head.at - timed.since < SLA_WARN_HOURS * 3600) return null
        // 建档时历史读不全的，恢复可读后向更早处校正。只能从上次核对的区块往回找：此后资金可能已经离开又回来，那是另一段
        stay = timed.pruned ? await this.#earlier(account, timed, anchor.number) : timed
      } else if (held) {
        stay = await this.#origin(account, anchor.number)
        // 历史读不全时，按旧标准的计时仍有用：T 调低，那时起就已达标；T 调高，那之前必定不达标
        if (stay.pruned && row) {
          stay = wasThreshold > threshold ? { since: Math.min(row.since, stay.since), pruned: true } : { ...stay, notBefore: row.pruned ? row.notBefore : row.since }
        }
      }
      // 那时的余额无从得知：既不能当成不足 T，也不能就此略过，由下面逐笔核对转出
    } else if (row) {
      // 上次核对的区块已被重组。起点处的资金仍在新主链上，或起点比它早得多（浅重组动不了），就沿用原计时；否则它可能属于被孤立的充值，重新核对
      const base = await this.#lookback(Math.min(Number(anchorRow?.block ?? head.number), head.number))
      const start = await this.#blockAtOrAfter(base, head.number, row.since)
      const deep = start !== null && timed !== null && anchorRow !== undefined && Number(anchorRow.block) - start > REORG_MARGIN
      floor = Math.max(base, (start ?? head.number) - REORG_MARGIN)
      if (!deep) await this.#rebuild(account, floor)
      const then = start === null ? 0n : await this.#balanceAt(account, start)
      if (start !== null && then === null && !deep) floor = (await resume(start, restored(row))) + 1
      else if (start !== null && (then === null || then >= account.threshold)) {
        floor = start + 1
        stay = row
        if (then !== null) {
          // 原先带走上一笔资金的归集可能也被孤立了：起点之前仍不低于 T，这一段就要从更早算起
          const before = start === 0 ? 0n : await this.#balanceAt(account, start - 1)
          const since = await this.#timeOf(start)
          if (before !== null && before >= account.threshold) stay = await this.#earlier(account, row, start)
          else if (before !== null) stay = { since, pruned: false }
          // 原先只是猜测，现在证实那时确已在滞留，更早的仍不得而知
          else if (row.guessed) stay = { since, pruned: true }
          // 之前的读不到，充值又换了区块：只能证实从这里开始
          else if (since !== row.since) stay = { since, pruned: true, notBefore: row.since }
        }
      }
    } else if (anchorRow && !anchor) {
      // 上次核对时资金已经离开，但那个区块被重组：带走资金的归集可能也一起被孤立，又在更晚的区块重新上链。从没转出过的不会有这种情况
      if (!above && nonce === 0) return null
      const last = Math.min(Number(anchorRow.block), head.number)
      floor = Math.max(0, last - REORG_MARGIN)
      await this.#rebuild(account, floor)
      const clean = recorded === null || recorded < threshold
      if ((await this.#balanceAt(account, last)) === null) floor = (await resume(last, restored({ since: Number(anchorRow.at), pruned: !clean }))) + 1
    } else {
      // 没有可用的进度：只看此刻仍在滞留的资金，从最近的起点算起，不追究更早的历史
      if (!above) return null
      const found = await this.#origin(account, head.number)
      stay = found
      floor = found.block + 1
    }

    if (anchor || stay) await this.#rebuild(account, floor)
    /** 在 hi 处仍在滞留的一段从何时开始；起点落在读不到的那段里时，至少不早于上次不足 T 的时刻。 */
    const begin = async (hi: number): Promise<Stay> => {
      const found = earliest === null ? await this.#origin(account, hi) : await this.#start(account, earliest, hi)
      return found.pruned && clear !== null ? { ...found, notBefore: clear } : found
    }
    for (const { block: exit, certain, blindFrom = floor } of await this.#exits(account, floor, head.number, { before: anchor?.nonce ?? null, after: nonce })) {
      if (!certain) {
        // 盲区之前已逐块核清的一段照常结算：谁都能用日志洪泛造出盲区，但抹不掉此前已证实的滞留
        if (blindFrom > floor && ((await this.#balanceAt(account, blindFrom - 1)) ?? 0n) >= account.threshold) {
          stay ??= await begin(blindFrom - 1)
          ended.push({ stay, until: await this.#timeOf(blindFrom - 1), reported: row?.since === stay.since ? row.level : 0 })
        }
        await resume(exit, stay ?? (clear === null ? null : { since: clear, pruned: false }))
        continue
      }
      const until = await this.#timeOf(exit)
      const held = stay || exit <= (earliest ?? 0) ? 0n : await this.#balanceAt(account, exit - 1)
      // 转出之前的余额读不到：资金可能在上次不足 T 之后来过，最久也不过这么长；连上次不足 T 是何时都不知道，就只能按无法证实告警
      if (held === null) ended.push({ stay: clear === null ? { since: until, pruned: true } : { since: clear, pruned: false }, until, certain: false })
      else if (held !== null && held >= account.threshold) stay = await begin(exit - 1)
      if (stay) ended.push({ stay, until })
      stay = null
      earliest = exit + 1
      clear = until
    }
    if (above) stay ??= await begin(head.number)
    else {
      // 余额已不足 T，却没有对应的转出：代币没有留下日志（如负向 rebase），或历史读不到
      const silent = stay ?? (ended.length === 0 && clear === null ? timed : null)
      const due = (at: number | undefined) => at === undefined || head.at - at >= SLA_WARN_HOURS * 3600
      if (silent && (due(silent.since) || (silent.pruned && due(silent.notBefore)))) ended.push(await this.#silentExit(account, silent, anchor?.number ?? null, head))
      stay = null
    }

    const known = renewed ? null : row
    // 同一段可能分几次结算（盲区之前已证实的部分，与盲区本身），已报过的级别不再重复
    const levels = new Map(known ? [[known.since, known.level]] : [])
    for (const { stay: past, until, certain, reported } of ended) {
      levels.set(past.since, this.#judge(account, past, until, reported ?? levels.get(past.since) ?? 0, alerts, certain))
    }
    if (!stay) return null
    // 起点改按能证实的时刻重算的，at-risk 不再重复，违约仍要另报：资金可能离开后又滞留了这么久
    const reported = known?.since === stay.since ? known.level : known && known.since === stay.notBefore ? Math.min(known.level, 1) : 0
    const level = this.#judge(account, stay, head.at, reported, alerts)
    return { ...stay, level }
  }

  /** 已在计时的一段从 hi 往回找真正的起点；找到的只会更早，历史仍读不到时保持原样。 */
  async #earlier(account: Account, row: Row, hi: number): Promise<Stay> {
    const found = await this.#origin(account, hi)
    // 猜测的起点作不得准，只能当作最早的可能
    if (row.guessed) return found.pruned ? { since: found.since, pruned: true, notBefore: Math.min(row.since, found.since) } : { since: found.since, pruned: false }
    return { ...(found.pruned ? row : {}), since: Math.min(row.since, found.since), pruned: found.pruned }
  }

  /** 该区块末的余额是否不低于 T；读不到也推算不了则为 null。 */
  async #heldAt(account: Account, block: number): Promise<boolean | null> {
    await this.#rebuild(account, block)
    const balance = await this.#balanceAt(account, block)
    return balance === null ? null : balance >= account.threshold
  }

  /**
   * 只按已记录的起点（无法证实的，at-risk 按最早的可能）判断是否超时，不核对历史。
   * 连计时都没有时，seen 说明资金此刻在不在，起点都不早于上次核对（从未核对过则为现在）：
   * observed 是刚亲眼读到不低于 T，从现在起确知已在滞留，此后余额再读不出来也照常升级违约（INV-12）；
   * guessed 是余额读不出来、无从排除，只能从上次核对起算一个最早的可能，一直读不到也终究会告警，但证实不了违约。
   */
  #overdue(account: Account, head: Head, alerts: SlaAlert[], seen?: 'observed' | 'guessed'): void {
    const stored = this.#row(account)
    let row = stored
    if (!row && seen) {
      const anchor = this.#db.get('SELECT at FROM anchor WHERE idx = ? AND asset = ?', account.index, account.asset)
      const since = Number(anchor?.at ?? head.at)
      row = seen === 'observed' ? { since: head.at, pruned: true, notBefore: since, level: 0 } : { since, pruned: true, notBefore: since, guessed: true, level: 0 }
    }
    if (!row) return
    this.#store(account, stored, { ...row, level: this.#judge(account, row, head.at, row.level, alerts) })
  }

  /** 从 hi 往回找起点要找到哪个区块为止：至少 LOOKBACK 个区块，且至少早 H 小时，这样找不到更早的低点时，滞留也确已超过 H。 */
  async #lookback(hi: number): Promise<number> {
    const near = hi - LOOKBACK
    if (near <= 0) return 0
    const enough = (await this.#timeOf(hi)) - SLA_MAX_HOURS * 3600
    if ((await this.#timeOf(near)) <= enough) return near
    return Math.max(0, (await this.#blockAtOrAfter(0, near, enough))! - 1)
  }

  /** 判断一段滞留是否超时；高于已报过的级别才告警。certain 为 false 时 until 只是上界，超时也证实不了违约，只报 at-risk。返回最新级别。 */
  #judge({ index, asset, symbol }: Account, stay: Stay, until: number, reported: number, alerts: SlaAlert[], certain = true): number {
    const { since, pruned, notBefore, guessed = false } = stay
    const hours = (until - since) / 3600
    let level = hours >= SLA_MAX_HOURS && certain && !guessed ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
    const unproven = pruned && (notBefore === undefined || until - notBefore >= SLA_WARN_HOURS * 3600)
    if (unproven || (level > 0 && !certain)) {
      alert(
        `watchdog-history-pruned:${index}:${asset}:${since}`,
        'Watchdog 历史状态被节点裁剪或不可读，无法证实滞留时长，按 fail-closed 告警',
        { index, asset, symbol, since, until },
      )
      level = Math.max(level, 1)
    }
    if (level <= reported) return reported
    const raised: SlaAlert = { level: level === 2 ? 'breach' : 'at-risk', index, asset, symbol, hours, at: until }
    alert(`sla:${raised.level}:${index}:${asset}:${since}`, level === 2 ? 'SLA 违约：资金滞留超过 H' : 'SLA 降级：资金滞留接近 H', { ...raised })
    alerts.push(raised)
    return level
  }

  #row({ index, asset }: Account): Row | null {
    const row = this.#db.get('SELECT since, level, pruned, not_before, guessed FROM watch WHERE idx = ? AND asset = ?', index, asset)
    if (!row) return null
    const notBefore = row.not_before === null ? {} : { notBefore: Number(row.not_before) }
    return { since: Number(row.since), level: Number(row.level), pruned: Number(row.pruned) === 1, guessed: Number(row.guessed) === 1, ...notBefore }
  }

  #store({ index, asset }: Account, was: Row | null, now: Row | null): void {
    if (!now) {
      if (was) this.#db.run('DELETE FROM watch WHERE idx = ? AND asset = ?', index, asset)
    } else if (was?.since !== now.since || was.level !== now.level || was.pruned !== now.pruned || was.notBefore !== now.notBefore || (was.guessed ?? false) !== (now.guessed ?? false)) {
      this.#db.run(`INSERT INTO watch (idx, asset, since, level, pruned, not_before, guessed) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (idx, asset)
        DO UPDATE SET since = excluded.since, level = excluded.level, pruned = excluded.pruned, not_before = excluded.not_before, guessed = excluded.guessed`,
      index, asset, now.since, now.level, now.pruned ? 1 : 0, now.notBefore ?? null, now.guessed ? 1 : 0)
    }
  }

  /** [lo, hi] 中区块末余额不足 T 的转出区块，从早到晚；读不到余额或日志洪泛跳过的一段标为不确定。 */
  async #exits(account: Account, lo: number, hi: number, nonces: { before: number | null; after: number | null }): Promise<Exit[]> {
    // 有多少个就核对多少个：只看最近的若干个，谁都能用无关的转出把真正的归集挤出去
    const { blocks, unseen } = await this.#outflows(account, lo, hi, nonces)
    const balances = await mapLimit(blocks, 8, (block) => this.#balanceAt(account, block))
    const exits = blocks.filter((_, i) => balances[i] != null && balances[i]! < account.threshold).map((block): Exit => ({ block, certain: true }))
    const unreadable = blocks.findLast((_, i) => balances[i] === null)
    const blindFrom = unreadable !== undefined ? lo : unseen?.from
    const blindTo = unreadable !== undefined ? Math.max(unreadable, unseen?.to ?? unreadable) : unseen?.to
    if (blindFrom === undefined || blindTo === undefined) return exits
    return [...exits.filter((e) => e.block < blindFrom), { block: blindTo, blindFrom, certain: false }, ...exits.filter((e) => e.block > blindTo)]
  }

  /**
   * [lo, hi] 中真正动过余额的 Transfer。零额与自转谁都能替别人发起（标准的 transferFrom 就行），一律不算。
   * 节点对单次查询的跨度与结果数各有上限，报的错也五花八门，所以不去辨认：查不成就减半重查，查成了再加倍回去；
   * 刚失败过的跨度要连续查成几次才再试，否则每两次就有一次撞上限。
   * 跨度只在本次查询里有效：日志密集的只是这个地址的某几个区块，不能让它拖慢其余区块和其他账户。
   * unlisted 是单独一个区块仍列不全的（日志多到超过结果数上限），由调用方改看它的余额；两端各扫满额度仍未汇合时，
   * 中间段作为 gap 返回，由调用方按无法证实处理并照常推进游标；节点没有应答则立即中断，等下一轮。
   */
  async #transfers(
    { index, asset, address }: Account, side: 'from' | 'to', lo: number, hi: number,
  ): Promise<{ found: { block: number; value: bigint }[]; unlisted: number[]; gap: [number, number] | null }> {
    const found: { block: number; value: bigint }[] = []
    const unlisted: number[] = []
    const args = side === 'from' ? { from: address } : { to: address }
    const key = `${index}:${asset}`
    const { start, widest } = this.#spans.get(key) ?? { start: LOOKBACK, widest: LOOKBACK }
    const query = async (from: number, to: number) => {
      const logs = await this.#client.getContractEvents({
        address: asset as Address, abi: erc20Abi, eventName: 'Transfer', args, fromBlock: BigInt(from), toBlock: BigInt(to), strict: true,
      })
      for (const { blockNumber, args: t } of logs) {
        if (t.value > 0n && t.from.toLowerCase() !== t.to.toLowerCase()) found.push({ block: Number(blockNumber), value: t.value })
      }
    }
    const failUnanswered = (): never => {
      // 减到这么小仍没有应答，就与跨度无关，是节点本身不通：重新从最大的试起，免得恢复之后还要逐块查
      const next = Math.floor(Math.min(widest, hi - lo + 1) / 2)
      if (next < MIN_SPAN) this.#spans.delete(key)
      else this.#spans.set(key, { start: next, widest: next })
      throw new Unreadable()
    }
    let span = start
    /** 上次失败的跨度，以及那之后连续查成了几次。 */
    let refused = Infinity
    let streak = 0
    let from = lo
    while (from <= hi) {
      const to = Math.min(hi, from + span - 1)
      try {
        await query(from, to)
        from = to + 1
        if (++streak >= REGROW_AFTER) refused = Infinity
        if (span * 2 < refused) span = Math.min(widest, span * 2)
      } catch (err) {
        if (unanswered(err)) failUnanswered()
        if (from === to) {
          if (unlisted.length >= HALF_UNLISTED) break
          unlisted.push(from++)
          refused = Infinity // 列不全的就是这一块，已经跨过去了
        } else {
          refused = to - from + 1
          span = Math.floor(refused / 2)
        }
        streak = 0
      }
    }
    if (from > hi) {
      this.#spans.set(key, { start: span, widest })
      return { found, unlisted, gap: null }
    }
    const gapFrom = from
    let to = hi
    span = start
    refused = Infinity
    streak = 0
    while (to >= gapFrom) {
      const left = Math.max(gapFrom, to - span + 1)
      try {
        await query(left, to)
        to = left - 1
        if (++streak >= REGROW_AFTER) refused = Infinity
        if (span * 2 < refused) span = Math.min(widest, span * 2)
      } catch (err) {
        if (unanswered(err)) failUnanswered()
        if (left === to) {
          if (unlisted.length >= MAX_UNLISTED) return { found, unlisted, gap: [gapFrom, to] }
          unlisted.push(to--)
          refused = Infinity
        } else {
          refused = to - left + 1
          span = Math.floor(refused / 2)
        }
        streak = 0
      }
    }
    this.#spans.set(key, { start: span, widest })
    return { found, unlisted, gap: null }
  }

  /**
   * lo 起的状态已被裁剪（停机太久，或在非 archive 节点上首次启动），事件日志却还在：从最早读得到的区块往回，逐笔加回转出、减去转入，
   * 推算出每个区块末的余额，lo 之前的那一块也包括在内：转出恰好在 lo 时，要看的正是它前一块。有的代币会有没有日志的增减，或谁都能让它发假日志：推算出负数，或与上次亲眼读到的余额不符，就整段作废。
   * 两者都没有时推算就是可信的，前提是代币的 Transfer 日志如实反映余额；成对的假日志能骗过它，见 THREAT_MODEL.md。
   */
  async #rebuild(account: Account, lo: number): Promise<void> {
    const { asset, head: hi, known: recorded } = account
    if (asset === 'native' || lo > hi || (await this.#balanceAt(account, Math.max(0, lo - 1))) !== null) return
    // 只从节点亲口答得上来的区块推算：上一次推算的结果不能当成读得到的状态，否则换个更早的 lo 重算，后面那段反而没了
    const readable = await this.#firstReadable(lo, hi, async (n) => (await this.#read(account, n)) !== null)
    const known = await this.#read(account, readable)
    if (known === null) return
    // 依次查询：并行时一个先失败，另一个会在本轮结束后仍留在后台重试
    const received = await this.#transfers(account, 'to', lo, readable)
    if (received.unlisted.length > 0 || received.gap !== null) return
    const sent = await this.#transfers(account, 'from', lo, readable)
    if (sent.unlisted.length > 0 || sent.gap !== null) return
    /** 每个区块的净流入。 */
    const net = new Map<number, bigint>()
    for (const [logs, sign] of [[received.found, 1n], [sent.found, -1n]] as const) {
      for (const { block, value } of logs) net.set(block, (net.get(block) ?? 0n) + sign * value)
    }
    const steps = [...net.keys()].sort((a, b) => b - a)
    const balances = new Map<number, bigint>()
    let balance = known
    for (const block of steps) {
      balances.set(block, balance)
      balance -= net.get(block)!
      if (balance < 0n) return
    }
    const at = (block: number): bigint => {
      const step = steps.find((n) => n <= block)
      return step === undefined ? balance : balances.get(step)!
    }
    if (recorded && recorded.block >= lo - 1 && recorded.block <= readable && !recorded.matches(at(recorded.block))) return
    account.rebuilt = (block) => (block < lo - 1 || block > readable ? null : at(block))
  }

  /** [lo, hi] 中最早读得到状态的区块；hi 必须读得到。节点总是从最早的开始裁剪，所以可以二分。 */
  async #firstReadable(lo: number, hi: number, readable: (n: number) => Promise<boolean>): Promise<number> {
    let [left, right] = [lo, hi]
    while (left < right) {
      const mid = Math.floor((left + right) / 2)
      if (await readable(mid)) right = mid
      else left = mid + 1
    }
    return left
  }

  /**
   * [lo, hi] 中可能让余额下降的区块：代币看付款方为该地址的 Transfer，原生币看该地址的 nonce（只增不减，可以二分）。
   * before、after 是 lo 之前与 hi 处的 nonce，没有记录或读不到时为 null。
   * unseen 不为 null 表示 [from, to] 之间未能核清转出（状态被裁剪，或日志洪泛跳过的中间段）。
   */
  async #outflows(
    account: Account, lo: number, hi: number, { before, after }: { before: number | null; after: number | null },
  ): Promise<{ blocks: number[]; unseen: { from: number; to: number } | null }> {
    const { address, asset } = account
    if (lo > hi) return { blocks: [], unseen: null }
    if (asset !== 'native') {
      // 日志列不全的区块也可能有转出：一并核对它的余额
      const { found, unlisted, gap } = await this.#transfers(account, 'from', lo, hi)
      return {
        blocks: [...new Set([...found.map((t) => t.block), ...unlisted])].sort((a, b) => a - b),
        unseen: gap ? { from: gap[0], to: gap[1] } : null,
      }
    }
    // 连 hi 处的状态都已被裁剪：不是一时读不到，等多久都一样，整段都无从判断
    if (after === null) return { blocks: [], unseen: { from: lo, to: hi } }
    const nonceAt = async (n: number): Promise<number> => {
      const nonce = await this.#nonceAt(address, n)
      if (nonce === null) throw new Unreadable()
      return nonce
    }
    const first = before ?? (lo === 0 ? 0 : await this.#nonceAt(address, lo - 1))
    if (first === after) return { blocks: [], unseen: null }
    const from = await this.#firstReadable(lo, hi, async (n) => (await this.#nonceAt(address, n)) !== null)
    const settled = await nonceAt(from)
    const unseen = from > lo && settled !== (first ?? 0) ? { from: lo, to: from } : null
    const found: number[] = []
    const search = async (left: number, was: number, right: number, now: number): Promise<void> => {
      if (was === now) return
      if (left === right) return void found.push(left)
      const mid = Math.floor((left + right) / 2)
      const middle = await nonceAt(mid)
      await search(left, was, mid, middle)
      await search(mid + 1, middle, right, now)
    }
    if (from === lo) await search(lo, first ?? 0, hi, after)
    else if (from < hi) await search(from + 1, settled, hi, after)
    return { blocks: found, unseen }
  }

  /** 该高度的 nonce；历史已被裁剪时为 null。 */
  async #nonceAt(address: Address, block: number): Promise<number | null> {
    try {
      return await this.#client.getTransactionCount({ address, blockNumber: BigInt(block) })
    } catch (err) {
      if (isTransportError(err)) throw new Unreadable()
      return null
    }
  }

  /** 资金离开了却没有留下转出记录：假定离开之后没有再回来，二分查找它离开的时刻。from 是上次核对的区块，那时资金还在；没有可用的则为 null。 */
  async #silentExit(account: Account, stay: Stay, from: number | null, head: Head): Promise<{ stay: Stay; until: number; certain?: boolean }> {
    const base = from ?? (await this.#lookback(head.number))
    // 浅重组可能让充值比记录的起点晚几个区块，那时起点处的余额还不足 T：改从告警线与 H 处找起
    for (const hours of [0, SLA_WARN_HOURS, SLA_MAX_HOURS]) {
      const lo = await this.#blockAtOrAfter(base, head.number - 1, stay.since + hours * 3600)
      if (lo === null) break
      const last = await this.#lastAbove(account, lo, head.number - 1)
      if (last === 'pruned') return { stay, until: head.at, certain: false }
      if (last !== null) return { stay, until: await this.#timeOf(last + 1) }
    }
    return { stay, until: stay.since }
  }

  /** [lo, hi] 中首个时间不早于 at 的区块；没有则为 null。 */
  async #blockAtOrAfter(lo: number, hi: number, at: number): Promise<number | null> {
    if (lo > hi || (await this.#timeOf(hi)) < at) return null
    let [left, right] = [lo, hi]
    while (left < right) {
      const mid = Math.floor((left + right) / 2)
      if ((await this.#timeOf(mid)) >= at) right = mid
      else left = mid + 1
    }
    return left
  }

  /**
   * hi 处余额不低于 T 时，这一段从哪个区块开始。回溯的下限由 hi 往回数，不由最新区块往回数：停机太久时，两者可能完全不相交。
   * 先由转出记录找到最近一次真正不足 T 的区块：直接按指数步长往回找会跳过短暂的低点，把两段并成一段，报出虚假违约。
   */
  async #origin(account: Account, hi: number): Promise<Stay & { block: number }> {
    const lo = await this.#lookback(hi)
    await this.#rebuild(account, lo)
    const after = account.asset === 'native' ? await this.#nonceAt(account.address, hi) : null
    const { blocks, unseen } = await this.#outflows(account, lo, hi, { before: null, after })
    const recent = unseen === null ? blocks : blocks.filter((b) => b > unseen.to)
    for (let end = recent.length; end > 0; end -= BATCH) {
      const batch = recent.slice(Math.max(0, end - BATCH), end)
      const balances = await mapLimit(batch, 8, (block) => this.#balanceAt(account, block))
      const low = balances.findLastIndex((balance) => balance === null || balance < account.threshold)
      if (low < 0) continue
      return this.#start(account, balances[low] === null ? lo : batch[low]! + 1, hi)
    }
    if (unseen !== null) {
      const at = await this.#balanceAt(account, unseen.to)
      if (at !== null && at < account.threshold) return this.#start(account, unseen.to + 1, hi)
      return { ...(await this.#start(account, unseen.to, hi)), pruned: true }
    }
    return this.#start(account, lo, hi)
  }

  /** hi 处余额不低于 T 时，这一段从 [lo, hi] 的哪个区块开始；其间若有短暂的低点，不保证找得到最近的那一个，见 #origin。 */
  async #start(account: Account, lo: number, hi: number): Promise<Stay & { block: number }> {
    const found = await this.#firstAbove(account, lo, hi)
    return { ...found, since: await this.#timeOf(found.block) }
  }

  /**
   * 从 hi 往回以指数步长定位最近一次低于 threshold 的区块，再在单调区间 [below + 1, above] 二分查找首个达标区块。
   * 若遇非 archive 裁剪而无法确认更早低于阈值点，二分收缩到最早可读达标块并以 pruned=true 返回（fail-closed）。
   */
  async #firstAbove(account: Account, lo: number, hi: number): Promise<{ block: number; pruned: boolean }> {
    const isAbove = async (block: number): Promise<boolean | null> => {
      const balance = await this.#balanceAt(account, block)
      return balance === null ? null : balance >= account.threshold
    }
    if (lo > hi) return { block: hi, pruned: true } // 没有可查的区间，说不清起点
    let above = hi
    let below = lo - 1
    for (let step = 1; above > lo; step *= 2) {
      const probe = Math.max(lo, above - step)
      const found = await isAbove(probe)
      if (found === false) {
        below = probe
        break
      }
      if (found === null) {
        // 历史在 probe 处被裁剪：在 (probe, above) 内二分定位真实低于阈值块，或裁剪边界上最早可读达标块
        let low = probe
        while (low + 1 < above) {
          const mid = Math.floor((low + above) / 2)
          const middle = await isAbove(mid)
          if (middle === false) {
            below = mid
            break
          }
          if (middle) above = mid
          else low = mid
        }
        if (below < lo) return { block: above, pruned: true }
        break
      }
      above = probe
    }
    let left = below + 1
    while (left < above) {
      const mid = Math.floor((left + above) / 2)
      const found = await isAbove(mid)
      if (found === null) return { block: above, pruned: true }
      if (found) above = mid
      else left = mid + 1
    }
    return { block: left, pruned: false }
  }

  /** 二分查找 [lo, hi] 内最后一个仍达到 threshold 的区块；lo 处确证低于阈值时为 null，历史读不全而无从判断时为 pruned。 */
  async #lastAbove(account: Account, lo: number, hi: number): Promise<number | 'pruned' | null> {
    if (lo > hi) return null
    const { threshold } = account
    const balanceAt = (block: number) => this.#balanceAt(account, block)
    let [left, right] = [lo, hi]
    const first = await balanceAt(lo)
    if (first !== null && first < threshold) return null
    if (first === null) {
      // 起点已被裁剪：先在未裁剪的尾部找一个仍达标的区块
      const last = await balanceAt(hi)
      if (last === null) return 'pruned'
      if (last >= threshold) return hi
      let low = lo
      let found: number | null = null
      while (low + 1 < right) {
        const mid = Math.floor((low + right) / 2)
        const balance = await balanceAt(mid)
        if (balance === null) low = mid
        else if (balance >= threshold) {
          found = mid
          break
        } else right = mid
      }
      if (found === null) return 'pruned'
      left = found
      right -= 1
    }
    while (left < right) {
      const mid = Math.ceil((left + right) / 2)
      const balance = await balanceAt(mid)
      if (balance === null) return 'pruned'
      if (balance >= threshold) left = mid
      else right = mid - 1
    }
    return left
  }

  /** 主链上该高度的区块哈希；没有这个区块则为 null。 */
  async #blockHash(number: number): Promise<Hash | null> {
    try {
      return (await this.#client.getBlock({ blockNumber: BigInt(number) })).hash
    } catch (err) {
      if (isTransportError(err)) throw new Unreadable()
      return null
    }
  }

  async #timeOf(number: number): Promise<number> {
    try {
      return Number((await this.#client.getBlock({ blockNumber: BigInt(number) })).timestamp)
    } catch {
      throw new Unreadable()
    }
  }

  /** 历史余额；历史已被裁剪（且推算不了）或合约自己读不出来时为 null，节点或网络故障时抛出 Unreadable。 */
  async #balanceAt(account: Account, block: number): Promise<bigint | null> {
    return (await this.#read(account, block)) ?? account.rebuilt?.(block) ?? null
  }

  /** 节点亲口答的历史余额，不含日志推算。 */
  async #read({ address, asset }: Account, block: number): Promise<bigint | null> {
    const result = await this.#balanceQuiet(address, asset, BigInt(block))
    if (result.kind === 'transient') throw new Unreadable()
    return result.kind === 'ok' ? result.value : null
  }

  /**
   * 区分三种历史余额探测结果（F-05）：
   * - ok：成功读到余额（或确证该高度合约尚未部署，余额为 0n）
   * - transient：瞬态传输/HTTP/超时/限流错误，调用方严禁写入或删除 watch，下轮恢复后继续完整回溯
   * - pruned：非 archive 历史状态裁剪或合约只读故障
   */
  async #balanceQuiet(
    address: Address,
    asset: Asset,
    blockNumber: bigint,
  ): Promise<{ kind: 'ok'; value: bigint } | { kind: 'pruned' } | { kind: 'transient' }> {
    try {
      const value = asset === 'native'
        ? await this.#client.getBalance({ address, blockNumber })
        : await this.#client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber })
      return { kind: 'ok', value }
    } catch (err) {
      if (isTransportError(err)) return { kind: 'transient' }
      if (asset !== 'native') {
        // 仅当 eth_getCode 成功返回且确认为空代码（合约尚未部署）时返回 0n；传输错误返回 transient，其余返回 pruned
        try {
          const code = await this.#client.getCode({ address: asset, blockNumber })
          if (!code || code === '0x') return { kind: 'ok', value: 0n }
        } catch (codeErr) {
          if (isTransportError(codeErr)) return { kind: 'transient' }
          return { kind: 'pruned' }
        }
      }
      return { kind: 'pruned' }
    }
  }

  /** 区块最新余额；null 表示合约自己读不出来，transient 表示节点或网络故障，此时对余额一无所知。 */
  async #balance(address: Address, asset: Asset, blockNumber: bigint): Promise<bigint | 'transient' | null> {
    try {
      return asset === 'native'
        ? await this.#client.getBalance({ address, blockNumber })
        : await this.#client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber })
    } catch (err) {
      if (isTransportError(err)) return 'transient'
      alert(`watchdog-balance:${asset}`, 'Watchdog 读取余额失败，沿用原计时', { asset, error: errorMessage(err) })
      return null
    }
  }

  close(): void {
    this.#db.close()
  }
}
