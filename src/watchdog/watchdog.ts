import type { Address } from 'viem'
import { erc20Abi, isTransportError, mapLimit, type Client } from '../shared/chain.ts'
import { alert, errorMessage } from '../shared/log.ts'
import type { Asset } from '../shared/protocol.ts'
import { SLA_MAX_HOURS, SLA_WARN_HOURS } from '../shared/sla.ts'
import { Database, META_SCHEMA } from '../shared/sqlite.ts'

const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS watch (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, pruned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (idx, asset)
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
    const head = Number(block.number)
    const now = Number(block.timestamp)
    const prevRaw = this.#db.get(`SELECT value FROM meta WHERE key = 'last_block'`)?.value
    const prevHashRaw = this.#db.get(`SELECT value FROM meta WHERE key = 'last_block_hash'`)?.value
    const prevBlock = prevRaw === undefined ? null : Number(prevRaw)
    const prevHash = prevHashRaw === undefined ? null : String(prevHashRaw)
    let prevCanonical = false
    if (prevBlock !== null && prevHash !== null && prevBlock <= head) {
      if (prevBlock === head) {
        prevCanonical = block.hash === prevHash
      } else {
        try {
          const canonicalPrev = await this.#client.getBlock({ blockNumber: BigInt(prevBlock) })
          prevCanonical = canonicalPrev.hash === prevHash
        } catch {
          prevCanonical = false
        }
      }
    }
    const alerts: SlaAlert[] = []
    let hadTransient = false
    const pairs = this.#target.addresses.flatMap((a) => this.#target.assets.map((t) => ({ ...a, ...t })))
    await mapLimit(pairs, 16, async ({ index, address, asset, symbol, threshold }) => {
      const balance = await this.#balance(address, asset, block.number)
      if (balance === 'transient') {
        // 资金可能早已离开，也可能仍在滞留：不升级告警，也不推进 last_block，恢复后从原处完整回溯
        hadTransient = true
        alert(`watchdog-blind:${index}:${asset}`, 'Watchdog 与节点通信失败，该账户的 SLA 状态未知，下轮重查', { index, asset, symbol })
        return
      }
      // 余额读不出来时不清零计时：代币可能借此躲过告警
      if (balance !== null && balance < threshold) {
        const row = this.#db.get('SELECT since, level FROM watch WHERE idx = ? AND asset = ?', index, asset)
        if (row && Number(row.level) < 2 && (now - Number(row.since)) / 3600 >= SLA_WARN_HOURS && head > 0) {
          // 资金在两次轮询之间离场：二分查找离场前最后一个余额仍 >= T 的区块，避免跨阈值边界、重组回退或非 archive 裁剪后漏报
          let exit: { kind: 'found'; at: number } | { kind: 'below' } | { kind: 'pruned' } | { kind: 'transient' }
          if (prevCanonical && prevBlock !== null && prevBlock < head) {
            exit = await this.#lastAboveTimestamp(address, asset, threshold, prevBlock, head - 1)
          } else {
            const loRes = await this.#blockAtOrAfterTimestamp(Math.max(0, head - 50_000), head - 1, Number(row.since))
            exit = loRes.kind === 'transient'
              ? { kind: 'transient' }
              : loRes.kind === 'ok'
                ? await this.#lastAboveTimestamp(address, asset, threshold, loRes.block, head - 1)
                : { kind: 'pruned' }
          }
          if (exit.kind === 'below') {
            // 1 块浅重组或上次离场探测遇瞬态错误可能使 exitLo 处于已离场之后；
            // 一律从全历史下界重新定位 9h / 12h 门槛块检索离场时刻，遇瞬态传输错误立即保留 watch 且不推进 last_block（RT26-01）
            const sinceSec = Number(row.since)
            const searchBase = Math.max(0, head - 50_000)
            const probes = [sinceSec + SLA_WARN_HOURS * 3600]
            if ((now - sinceSec) / 3600 >= SLA_MAX_HOURS) probes.push(sinceSec + SLA_MAX_HOURS * 3600)
            for (const targetTs of probes) {
              const thresholdBlock = await this.#blockAtOrAfterTimestamp(searchBase, head - 1, targetTs)
              if (thresholdBlock.kind === 'transient') {
                exit = { kind: 'transient' }
                break
              }
              if (thresholdBlock.kind === 'missing') continue
              const retry = await this.#lastAboveTimestamp(address, asset, threshold, thresholdBlock.block, head - 1)
              if (retry.kind !== 'below') {
                exit = retry
                break
              }
            }
          }
          let exitAt: number | null = null
          let exitPruned = false
          if (exit.kind === 'transient') {
            hadTransient = true
            alert(
              `watchdog-history-unreadable:${index}:${asset}`,
              'Watchdog 离场边界历史查询遭遇瞬态传输错误，暂保留 watch 且不推进 last_block，待下轮核查以免漏报 SLA 违约',
              { index, asset, symbol, since: Number(row.since), head },
            )
            return
          } else if (exit.kind === 'found') {
            exitAt = exit.at
          } else if (exit.kind === 'pruned') {
            exitPruned = true
            exitAt = now
            alert(
              `watchdog-history-pruned:${index}:${asset}:${String(row.since)}`,
              'Watchdog 离场边界历史状态被节点裁剪或不可读，无法证实资金在 SLA 告警线前离场，按 fail-closed 上报 SLA 告警',
              { index, asset, symbol, since: Number(row.since), head },
            )
          }
          if (exitAt !== null) {
            const hours = (exitAt - Number(row.since)) / 3600
            let level = hours >= SLA_MAX_HOURS ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
            if (exitPruned && level === 0) level = 1
            if (level > Number(row.level)) {
              const raised: SlaAlert = { level: level === 2 ? 'breach' : 'at-risk', index, asset, symbol, hours, at: exitAt }
              alert(`sla:${raised.level}:${index}:${asset}:${String(row.since)}`, level === 2 ? 'SLA 违约：资金滞留超过 H' : 'SLA 降级：资金滞留接近 H', { ...raised })
              alerts.push(raised)
            }
          }
        }
        this.#db.run('DELETE FROM watch WHERE idx = ? AND asset = ?', index, asset)
        return
      }
      let historyPruned = false
      if (balance !== null) {
        const existing = this.#db.get('SELECT since, pruned FROM watch WHERE idx = ? AND asset = ?', index, asset)
        if (!existing || Number(existing.pruned) === 1) {
          // 仅当无现有记录、上一轮区块仍在当前主链、prevBlock < head 且主链上 prevBlock 余额确证低于阈值时，才允许夹紧下界至 prevBlock + 1；
          // 否则完整回溯确认真实入账起点，防止 1 块浅重组或既往裁剪记录抹除历史滞留时长
          let canClampToPrev = false
          if (!existing && prevCanonical && prevBlock !== null && prevBlock < head) {
            const prevBal = await this.#balanceQuiet(address, asset, BigInt(prevBlock))
            if (prevBal.kind === 'ok' && prevBal.value < threshold) canClampToPrev = true
          }
          const searchLo = canClampToPrev ? prevBlock! + 1 : Math.max(0, head - 50_000)
          const found = searchLo <= head
            ? await this.#firstAboveTimestamp(address, asset, threshold, searchLo, head)
            : { since: now, pruned: false, earliestAboveBlock: head }
          if (found === null) {
            // 历史区块/时间戳读取发生瞬态失败：严禁以 since=now 落盘抹除历史滞留时长，亦不得推进 last_block，留待下轮完整回溯
            hadTransient = true
            alert(
              `watchdog-history-unreadable:${index}:${asset}`,
              'Watchdog 历史区块读取失败，暂不写入 watch 以免重置滞留计时，下轮继续完整回溯',
              { index, asset, symbol, searchLo, head },
            )
            if (!existing) return
          } else {
            const since = existing ? Math.min(Number(existing.since), found.since) : found.since
            if (found.pruned) {
              historyPruned = true
              alert(
                `watchdog-history-pruned:${index}:${asset}:${since}`,
                'Watchdog 历史状态被节点裁剪或不可读，无法确认更早低于阈值时刻，按 fail-closed 保留最早达标时刻并告警',
                { index, asset, symbol, earliestAboveBlock: found.earliestAboveBlock, since, head },
              )
            }
            if (!existing) {
              this.#db.run('INSERT OR IGNORE INTO watch (idx, asset, since, pruned) VALUES (?, ?, ?, ?)', index, asset, since, found.pruned ? 1 : 0)
            } else {
              this.#db.run('UPDATE watch SET since = ?, pruned = ? WHERE idx = ? AND asset = ?', since, found.pruned ? 1 : 0, index, asset)
            }
          }
        }
      }
      const row = this.#db.get('SELECT since, level FROM watch WHERE idx = ? AND asset = ?', index, asset)
      if (!row) return
      const hours = (now - Number(row.since)) / 3600
      let level = hours >= SLA_MAX_HOURS ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
      if (historyPruned && level === 0) level = 1
      if (level <= Number(row.level)) return
      const raised: SlaAlert = { level: level === 2 ? 'breach' : 'at-risk', index, asset, symbol, hours, at: now }
      alert(`sla:${raised.level}:${index}:${asset}:${String(row.since)}`, level === 2 ? 'SLA 违约：资金滞留超过 H' : 'SLA 降级：资金滞留接近 H', { ...raised })
      // 先发出告警再记录级别：中途崩溃只会重复告警，不会漏报
      this.#db.run('UPDATE watch SET level = ? WHERE idx = ? AND asset = ?', level, index, asset)
      alerts.push(raised)
    })
    if (!hadTransient) {
      this.#db.transaction(() => {
        this.#db.run(`INSERT INTO meta (key, value) VALUES ('last_block', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, String(head))
        this.#db.run(`INSERT INTO meta (key, value) VALUES ('last_block_hash', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, block.hash)
      })
    }
    return alerts
  }

  /**
   * 从 hi 往回以指数步长定位最近一次低于 threshold 的区块，再在单调区间 [below + 1, above] 二分查找首次达标时间戳。
   * 若遇非 archive 裁剪或 RPC 错误无法确认更早低于阈值点，二分收缩到最早可读达标块并以 pruned=true 返回（fail-closed）。
   */
  async #firstAboveTimestamp(
    address: Address,
    asset: Asset,
    threshold: bigint,
    lo: number,
    hi: number,
  ): Promise<{ since: number; pruned: boolean; earliestAboveBlock: number } | null> {
    let above = hi
    let below: number | null = null
    let step = 1
    while (above > lo) {
      const probe = Math.max(lo, above - step)
      const bal = await this.#balanceQuiet(address, asset, BigInt(probe))
      if (bal.kind === 'transient') return null
      if (bal.kind === 'pruned') {
        // 历史在 probe 处被非 archive 节点裁剪：在 (probe, above) 内二分定位真实低于阈值块或裁剪边界上最早可读达标块
        let low = probe
        let high = above
        while (low + 1 < high) {
          const mid = Math.floor((low + high) / 2)
          const midBal = await this.#balanceQuiet(address, asset, BigInt(mid))
          if (midBal.kind === 'transient') return null
          if (midBal.kind === 'pruned') {
            low = mid
          } else if (midBal.value < threshold) {
            below = mid
            above = high
            break
          } else {
            high = mid
          }
        }
        if (below === null) {
          const ts = await this.#blockTimestamp(high)
          return ts.kind === 'ok' ? { since: ts.value, pruned: true, earliestAboveBlock: high } : null
        }
        break
      }
      if (bal.value < threshold) {
        below = probe
        break
      }
      above = probe
      step *= 2
    }
    if (below === null) {
      const ts = await this.#blockTimestamp(lo)
      return ts.kind === 'ok' ? { since: ts.value, pruned: false, earliestAboveBlock: lo } : null
    }
    let left = below + 1
    let right = above
    while (left < right) {
      const mid = Math.floor((left + right) / 2)
      const bal = await this.#balanceQuiet(address, asset, BigInt(mid))
      if (bal.kind === 'transient') return null
      if (bal.kind === 'pruned') {
        const ts = await this.#blockTimestamp(right)
        return ts.kind === 'ok' ? { since: ts.value, pruned: true, earliestAboveBlock: right } : null
      }
      if (bal.value >= threshold) right = mid
      else left = mid + 1
    }
    const ts = await this.#blockTimestamp(left)
    return ts.kind === 'ok' ? { since: ts.value, pruned: false, earliestAboveBlock: left } : null
  }

  /** 在 [lo, hi] 中二分查找首个时间戳 >= targetTs 的区块号（区分瞬态传输错误与缺失，RT26-01）。 */
  async #blockAtOrAfterTimestamp(
    lo: number,
    hi: number,
    targetTs: number,
  ): Promise<{ kind: 'ok'; block: number } | { kind: 'transient' } | { kind: 'missing' }> {
    if (lo > hi) return { kind: 'missing' }
    const hiTs = await this.#blockTimestamp(hi)
    if (hiTs.kind === 'transient') return { kind: 'transient' }
    if (hiTs.kind === 'missing' || hiTs.value < targetTs) return { kind: 'missing' }
    let left = lo
    let right = hi
    while (left < right) {
      const mid = Math.floor((left + right) / 2)
      const ts = await this.#blockTimestamp(mid)
      if (ts.kind === 'transient') return { kind: 'transient' }
      if (ts.kind === 'missing') return { kind: 'missing' }
      if (ts.value >= targetTs) right = mid
      else left = mid + 1
    }
    return { kind: 'ok', block: left }
  }

  /**
   * 二分查找 [lo, hi] 内最后一个仍达到 threshold 的区块时间戳：
   * - 区分「确证低于阈值」（below）与「历史裁剪/不可读」（pruned）；
   * - 当 lo 已被非 archive 节点裁剪（startBal === null）时，先在 (lo, hi] 定位未裁剪尾部，若仍存在 >= threshold 区块则精确定位离场时刻，
   *   否则返回 pruned 由调用方按 fail-closed 上报告警。
   */
  async #lastAboveTimestamp(
    address: Address,
    asset: Asset,
    threshold: bigint,
    lo: number,
    hi: number,
  ): Promise<{ kind: 'found'; at: number } | { kind: 'below' } | { kind: 'pruned' } | { kind: 'transient' }> {
    if (lo > hi) return { kind: 'below' }
    let left = lo
    let right = hi
    const startBal = await this.#balanceQuiet(address, asset, BigInt(lo))
    if (startBal.kind === 'transient') return { kind: 'transient' }
    if (startBal.kind === 'ok' && startBal.value < threshold) return { kind: 'below' }
    if (startBal.kind === 'pruned') {
      const hiBal = await this.#balanceQuiet(address, asset, BigInt(hi))
      if (hiBal.kind === 'transient') return { kind: 'transient' }
      if (hiBal.kind === 'pruned') return { kind: 'pruned' }
      if (hiBal.value >= threshold) {
        const ts = await this.#blockTimestamp(hi)
        return ts.kind === 'ok' ? { kind: 'found', at: ts.value } : ts.kind === 'transient' ? { kind: 'transient' } : { kind: 'pruned' }
      }
      let low = lo
      let high = hi
      let foundAbove: number | null = null
      while (low + 1 < high) {
        const mid = Math.floor((low + high) / 2)
        const midBal = await this.#balanceQuiet(address, asset, BigInt(mid))
        if (midBal.kind === 'transient') return { kind: 'transient' }
        if (midBal.kind === 'pruned') {
          low = mid
        } else if (midBal.value >= threshold) {
          foundAbove = mid
          break
        } else {
          high = mid
        }
      }
      if (foundAbove === null) return { kind: 'pruned' }
      left = foundAbove
      right = high - 1
    }
    while (left < right) {
      const mid = Math.ceil((left + right) / 2)
      const bal = await this.#balanceQuiet(address, asset, BigInt(mid))
      if (bal.kind === 'transient') return { kind: 'transient' }
      if (bal.kind === 'pruned') return { kind: 'pruned' }
      if (bal.value >= threshold) left = mid
      else right = mid - 1
    }
    const ts = await this.#blockTimestamp(left)
    return ts.kind === 'ok' ? { kind: 'found', at: ts.value } : ts.kind === 'transient' ? { kind: 'transient' } : { kind: 'pruned' }
  }

  async #blockTimestamp(number: number): Promise<{ kind: 'ok'; value: number } | { kind: 'transient' } | { kind: 'missing' }> {
    try {
      return { kind: 'ok', value: Number((await this.#client.getBlock({ blockNumber: BigInt(number) })).timestamp) }
    } catch (err) {
      return isTransportError(err) ? { kind: 'transient' } : { kind: 'missing' }
    }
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
