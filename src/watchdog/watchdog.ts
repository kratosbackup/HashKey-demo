import type { Address, Hash } from 'viem'
import { erc20Abi, isTransportError, mapLimit, type Client } from '../shared/chain.ts'
import { alert, errorMessage } from '../shared/log.ts'
import type { Asset } from '../shared/protocol.ts'
import { SLA_MAX_HOURS, SLA_WARN_HOURS } from '../shared/sla.ts'
import { Database, META_SCHEMA } from '../shared/sqlite.ts'

const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS watch (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, pruned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (idx, asset)
) STRICT;
-- 每个账户每种资产各自核对到了哪个区块：一个账户读不出来，不能拖住其他账户的进度
CREATE TABLE IF NOT EXISTS anchor (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, block INTEGER NOT NULL, hash TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (idx, asset)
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

/** 起点回溯的最大区块数。 */
const LOOKBACK = 50_000
/** 起点所在的区块若被重组，新分叉上的同一笔充值可能早几个区块，重新核对时往前多看这么多。 */
const REORG_MARGIN = 64
/** 一段区间内最多逐一核对多少个有转出的区块；谁都能替别人伪造 Transfer 的代币会凭空多出很多。 */
const MAX_EXITS = 512

interface Account { index: number; address: Address; asset: Asset; symbol: string; threshold: bigint }
interface Head { number: number; at: number }
/** 余额连续不低于 T 的一段。pruned 表示起点或终点因历史裁剪而无法证实。 */
interface Stay { since: number; pruned: boolean }

/** 历史暂时读不到：这一轮不下结论，也不推进该账户的进度。 */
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

  constructor(client: Client, target: WatchTarget, statePath: string) {
    this.#client = client
    this.#target = target
    this.#db = new Database(statePath, SCHEMA)
    // 兼容既有 watch 数据库表：按需补齐 pruned 字段，允许历史恢复可读时向更早 since 自愈校正
    const cols = this.#db.all('PRAGMA table_info(watch)').map((r) => String(r.name))
    if (!cols.includes('pruned')) {
      this.#db.run('ALTER TABLE watch ADD COLUMN pruned INTEGER NOT NULL DEFAULT 0')
    }
  }

  /** 返回本次新触发的告警：每段滞留在告警线和 H 各报一次，资金离开后重新计时。 */
  async check(): Promise<SlaAlert[]> {
    const block = await this.#client.getBlock({ blockTag: 'latest' })
    const head: Head = { number: Number(block.number), at: Number(block.timestamp) }
    const alerts: SlaAlert[] = []
    const canonical = new Map<number, Promise<Hash | null>>([[head.number, Promise.resolve(block.hash)]])
    const hashAt = (number: number): Promise<Hash | null> => {
      const hash = canonical.get(number) ?? this.#blockHash(number)
      canonical.set(number, hash)
      return hash
    }
    const checked: Account[] = []
    const accounts = this.#target.addresses.flatMap((a) => this.#target.assets.map((t): Account => ({ ...a, ...t })))
    await mapLimit(accounts, 16, async (account) => {
      const { index, address, asset, symbol } = account
      const balance = await this.#balance(address, asset, block.number)
      if (balance === 'transient') {
        // 资金可能早已离开，也可能仍在滞留：不升级告警，也不推进进度，恢复后从原处完整核对
        alert(`watchdog-blind:${index}:${asset}`, 'Watchdog 与节点通信失败，该账户的 SLA 状态未知，下轮重查', { index, asset, symbol })
        return
      }
      // 余额读不出来时沿用原计时：代币可能借此躲过告警
      if (balance === null) return void this.#overdue(account, head, alerts)
      try {
        await this.#advance(account, balance >= account.threshold, head, hashAt, alerts)
        checked.push(account)
      } catch (err) {
        if (!(err instanceof Unreadable)) throw err
        alert(
          `watchdog-history-unreadable:${index}:${asset}`,
          'Watchdog 历史读取失败，保留原计时与进度，下轮继续完整核对，以免重置滞留时长或漏报违约',
          { index, asset, symbol, head: head.number },
        )
        // 资金此刻仍在，就按原计时照常告警：宁可误报，不能因为历史一直读不到而漏报
        if (balance >= account.threshold) this.#overdue(account, head, alerts)
      }
    })
    this.#db.transaction(() => {
      for (const { index, asset } of checked) {
        this.#db.run(`INSERT INTO anchor (idx, asset, block, hash, at) VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (idx, asset) DO UPDATE SET block = excluded.block, hash = excluded.hash, at = excluded.at`, index, asset, head.number, block.hash, head.at)
      }
    })
    return alerts
  }

  /**
   * 把该账户从上次核对的区块推进到 head，并对途中结束的每一段滞留与仍在进行的这一段分别判断是否超时。
   *
   * 余额只有在转出的区块里才会下降，两次转出之间只增不减。所以找出全部转出区块、读它们的区块末余额，
   * 就能准确切分出每一段，不会漏掉两次轮询之间「清零后又充值」的短暂低点。每轮只看新增的区块，非 archive 节点也读得到。
   */
  async #advance(account: Account, above: boolean, head: Head, hashAt: (n: number) => Promise<Hash | null>, alerts: SlaAlert[]): Promise<void> {
    const { index, asset } = account
    const row = this.#row(account)
    const anchorRow = this.#db.get('SELECT block, hash, at FROM anchor WHERE idx = ? AND asset = ?', index, asset)
    const anchor = anchorRow && Number(anchorRow.block) <= head.number && (await hashAt(Number(anchorRow.block))) === anchorRow.hash
      ? { number: Number(anchorRow.block), at: Number(anchorRow.at) } : null
    const base = Math.max(0, head.number - LOOKBACK)

    /** 从哪个区块开始核对转出、那时已在进行的一段，以及此后各段的起点最早可能在哪个区块。 */
    let floor: number
    let stay: Stay | null = null
    let earliest = base
    if (anchor && row) {
      // 不到告警线就离开的资金不必再查历史
      if (!above && head.at - row.since < SLA_WARN_HOURS * 3600) return this.#store(account, row, null)
      floor = anchor.number + 1
      stay = row
      // 建档时历史读不全的，恢复可读后向更早处校正
      if (row.pruned && above) {
        const found = await this.#start(account, base, head.number)
        stay = { since: Math.min(row.since, found.since), pruned: found.pruned }
      }
    } else if (row) {
      // 上次核对的区块已被重组。起点仍在新主链上，或早已裁剪（浅重组动不了它），就沿用原计时；否则它可能属于被孤立的充值，重新核对
      const start = await this.#blockAtOrAfter(base, head.number, row.since)
      const then = start === null ? 0n : await this.#balanceAt(account, start)
      const kept = start !== null && (then === null || (then >= account.threshold && (await this.#timeOf(start)) === row.since))
      stay = kept ? row : null
      floor = kept ? start + 1 : Math.max(base, (start ?? head.number) - REORG_MARGIN)
    } else if (anchorRow && !anchor) {
      // 上次核对时资金已经离开，但那个区块被重组：带走资金的归集可能也一起被孤立，又在更晚的区块重新上链
      floor = Math.max(base, Math.min(Number(anchorRow.block), head.number) - REORG_MARGIN)
    } else if (anchor && !above && head.at - anchor.at < SLA_WARN_HOURS * 3600) {
      // 上次核对时不足 T，此后又不够一次违约
      return
    } else if (anchor && ((await this.#balanceAt(account, anchor.number)) ?? account.threshold) < account.threshold) {
      floor = earliest = anchor.number + 1
    } else {
      // 没有可用的进度：只看此刻仍在滞留的资金，从最近的起点算起，不追究更早的历史
      if (!above) return
      const found = await this.#start(account, base, head.number)
      stay = found
      floor = found.block + 1
    }

    const ended: { stay: Stay; until: number }[] = []
    for (const exit of await this.#exits(account, floor, head.number)) {
      if (!stay && exit > earliest && ((await this.#balanceAt(account, exit - 1)) ?? 0n) >= account.threshold) stay = await this.#start(account, earliest, exit - 1)
      if (stay) ended.push({ stay, until: await this.#timeOf(exit) })
      stay = null
      earliest = exit + 1
    }
    if (above) stay ??= await this.#start(account, earliest, head.number)
    else {
      // 余额已不足 T，却没有对应的转出：代币没有留下日志（如负向 rebase），或历史读不到
      const silent = stay ?? (row && ended.length === 0 ? row : null)
      if (silent && head.at - silent.since >= SLA_WARN_HOURS * 3600) ended.push(await this.#silentExit(account, silent, head))
      stay = null
    }

    for (const { stay: past, until } of ended) this.#judge(account, past, until, row?.since === past.since ? row.level : 0, alerts)
    if (!stay) return this.#store(account, row, null)
    const level = this.#judge(account, stay, head.at, row?.since === stay.since ? row.level : 0, alerts)
    // 先发出告警再记录级别：中途崩溃只会重复告警，不会漏报
    this.#store(account, row, { ...stay, level })
  }

  /** 只按已记录的起点判断是否超时，不核对历史。 */
  #overdue(account: Account, head: Head, alerts: SlaAlert[]): void {
    const row = this.#row(account)
    if (row) this.#store(account, row, { ...row, level: this.#judge(account, { ...row, pruned: false }, head.at, row.level, alerts) })
  }

  /** 判断一段滞留是否超时；高于已报过的级别才告警。返回最新级别。 */
  #judge({ index, asset, symbol }: Account, { since, pruned }: Stay, until: number, reported: number, alerts: SlaAlert[]): number {
    const hours = (until - since) / 3600
    let level = hours >= SLA_MAX_HOURS ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
    if (pruned) {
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

  #row({ index, asset }: Account): (Stay & { level: number }) | null {
    const row = this.#db.get('SELECT since, level, pruned FROM watch WHERE idx = ? AND asset = ?', index, asset)
    return row ? { since: Number(row.since), level: Number(row.level), pruned: Number(row.pruned) === 1 } : null
  }

  #store({ index, asset }: Account, was: (Stay & { level: number }) | null, now: (Stay & { level: number }) | null): void {
    if (!now) {
      if (was) this.#db.run('DELETE FROM watch WHERE idx = ? AND asset = ?', index, asset)
    } else if (was?.since !== now.since || was.level !== now.level || was.pruned !== now.pruned) {
      this.#db.run(`INSERT INTO watch (idx, asset, since, level, pruned) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (idx, asset) DO UPDATE SET since = excluded.since, level = excluded.level, pruned = excluded.pruned`,
      index, asset, now.since, now.level, now.pruned ? 1 : 0)
    }
  }

  /** [lo, hi] 中区块末余额不足 T 的转出区块，从早到晚。历史已被裁剪的不在其列：证实不了资金离开过，就当它没有离开。 */
  async #exits(account: Account, lo: number, hi: number): Promise<number[]> {
    const blocks = await this.#outflows(account, lo, hi)
    const exits: number[] = []
    if (blocks) {
      const balances = await mapLimit(blocks.slice(-MAX_EXITS), 8, (block) => this.#balanceAt(account, block))
      blocks.slice(-MAX_EXITS).forEach((block, i) => { if (balances[i] != null && balances[i]! < account.threshold) exits.push(block) })
    } else if (lo < hi && ((await this.#balanceAt(account, hi)) ?? 0n) >= account.threshold) {
      // 节点查不了这段区间的转出：退而用指数步长找最近的低点
      const { block, pruned } = await this.#start(account, lo, hi)
      if (block > lo && !pruned) exits.push(block - 1)
    }
    return exits
  }

  /**
   * [lo, hi] 中可能让余额下降的区块：代币看付款方为该地址的 Transfer，原生币看该地址的 nonce（只增不减，可以二分）。
   * 节点答不上来时为 null。
   */
  async #outflows({ address, asset }: Account, lo: number, hi: number): Promise<number[] | null> {
    if (lo > hi) return []
    try {
      if (asset !== 'native') {
        const logs = await this.#client.getContractEvents({
          address: asset, abi: erc20Abi, eventName: 'Transfer', args: { from: address }, fromBlock: BigInt(lo), toBlock: BigInt(hi),
        })
        return [...new Set(logs.map((l) => Number(l.blockNumber)))].sort((a, b) => a - b)
      }
      const nonceAt = (n: number) => this.#client.getTransactionCount({ address, blockNumber: BigInt(n) })
      const found: number[] = []
      const search = async (from: number, before: number, to: number, after: number): Promise<void> => {
        if (before === after || found.length >= MAX_EXITS) return
        if (from === to) return void found.push(from)
        const mid = Math.floor((from + to) / 2)
        const middle = await nonceAt(mid)
        // 先找较晚的一半：超过上限时留下的是最近的转出
        await search(mid + 1, middle, to, after)
        await search(from, before, mid, middle)
      }
      await search(lo, lo === 0 ? 0 : await nonceAt(lo - 1), hi, await nonceAt(hi))
      return found.reverse()
    } catch (err) {
      if (isTransportError(err)) throw new Unreadable()
      return null
    }
  }

  /** 资金离开了却没有留下转出记录：假定离开之后没有再回来，二分查找它离开的时刻。 */
  async #silentExit(account: Account, stay: Stay, head: Head): Promise<{ stay: Stay; until: number }> {
    const { address, asset, threshold } = account
    // 浅重组可能让充值比记录的起点晚几个区块，那时起点处的余额还不足 T：改从告警线与 H 处找起
    for (const hours of [0, SLA_WARN_HOURS, SLA_MAX_HOURS]) {
      const lo = await this.#blockAtOrAfter(Math.max(0, head.number - LOOKBACK), head.number - 1, stay.since + hours * 3600)
      if (lo === null) break
      const last = await this.#lastAbove(address, asset, threshold, lo, head.number - 1)
      if (last === 'pruned') return { stay: { ...stay, pruned: true }, until: head.at }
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

  /** hi 处余额不低于 T 时，这一段从 [lo, hi] 的哪个区块开始。 */
  async #start({ address, asset, threshold }: Account, lo: number, hi: number): Promise<Stay & { block: number }> {
    const found = await this.#firstAbove(address, asset, threshold, lo, hi)
    return { ...found, since: await this.#timeOf(found.block) }
  }

  /**
   * 从 hi 往回以指数步长定位最近一次低于 threshold 的区块，再在单调区间 [below + 1, above] 二分查找首个达标区块。
   * 若遇非 archive 裁剪而无法确认更早低于阈值点，二分收缩到最早可读达标块并以 pruned=true 返回（fail-closed）。
   */
  async #firstAbove(address: Address, asset: Asset, threshold: bigint, lo: number, hi: number): Promise<{ block: number; pruned: boolean }> {
    const isAbove = async (block: number): Promise<boolean | null> => {
      const balance = await this.#balanceAt({ address, asset }, block)
      return balance === null ? null : balance >= threshold
    }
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
  async #lastAbove(address: Address, asset: Asset, threshold: bigint, lo: number, hi: number): Promise<number | 'pruned' | null> {
    if (lo > hi) return null
    const balanceAt = (block: number) => this.#balanceAt({ address, asset }, block)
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

  /** 历史余额；历史已被裁剪或合约自己读不出来时为 null，节点或网络故障时抛出 Unreadable。 */
  async #balanceAt({ address, asset }: Pick<Account, 'address' | 'asset'>, block: number): Promise<bigint | null> {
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
