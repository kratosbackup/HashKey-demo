import type { Address } from 'viem'
import { erc20Abi, mapLimit, type Client } from '../shared/chain.ts'
import { alert, errorMessage } from '../shared/log.ts'
import type { Asset } from '../shared/protocol.ts'
import { SLA_MAX_HOURS, SLA_WARN_HOURS } from '../shared/sla.ts'
import { Database, META_SCHEMA } from '../shared/sqlite.ts'

const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS watch (
  idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (idx, asset)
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
  }

  /** 返回本次新触发的告警：每段滞留在告警线和 H 各报一次，资金离开后重新计时。 */
  async check(): Promise<SlaAlert[]> {
    const block = await this.#client.getBlock({ blockTag: 'latest' })
    const head = Number(block.number)
    const now = Number(block.timestamp)
    const prevRaw = this.#db.get(`SELECT value FROM meta WHERE key = 'last_block'`)?.value
    const prevBlock = prevRaw === undefined ? null : Number(prevRaw)
    const alerts: SlaAlert[] = []
    const pairs = this.#target.addresses.flatMap((a) => this.#target.assets.map((t) => ({ ...a, ...t })))
    await mapLimit(pairs, 16, async ({ index, address, asset, symbol, threshold }) => {
      const balance = await this.#balance(address, asset, block.number)
      // 余额读不出来时不清零计时：代币可能借此躲过告警
      if (balance !== null && balance < threshold) {
        const row = this.#db.get('SELECT since, level FROM watch WHERE idx = ? AND asset = ?', index, asset)
        if (row && Number(row.level) < 2 && (now - Number(row.since)) / 3600 >= SLA_WARN_HOURS && prevBlock !== null && prevBlock < head) {
          // 资金在两次轮询之间离场：二分查找离场前最后一个余额仍 >= T 的区块，避免跨阈值边界漏报
          const exitAt = await this.#lastAboveTimestamp(address, asset, threshold, prevBlock, head - 1)
          if (exitAt !== null) {
            const hours = (exitAt - Number(row.since)) / 3600
            const level = hours >= SLA_MAX_HOURS ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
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
      if (balance !== null) {
        const existing = this.#db.get('SELECT since FROM watch WHERE idx = ? AND asset = ?', index, asset)
        if (!existing) {
          const searchLo = prevBlock !== null && prevBlock < head ? prevBlock + 1 : Math.max(0, head - 50_000)
          const since = searchLo <= head
            ? (await this.#firstAboveTimestamp(address, asset, threshold, searchLo, head)) ?? now
            : now
          this.#db.run('INSERT OR IGNORE INTO watch (idx, asset, since) VALUES (?, ?, ?)', index, asset, since)
        }
      }
      const row = this.#db.get('SELECT since, level FROM watch WHERE idx = ? AND asset = ?', index, asset)
      if (!row) return
      const hours = (now - Number(row.since)) / 3600
      const level = hours >= SLA_MAX_HOURS ? 2 : hours >= SLA_WARN_HOURS ? 1 : 0
      if (level <= Number(row.level)) return
      const raised: SlaAlert = { level: level === 2 ? 'breach' : 'at-risk', index, asset, symbol, hours, at: now }
      alert(`sla:${raised.level}:${index}:${asset}:${String(row.since)}`, level === 2 ? 'SLA 违约：资金滞留超过 H' : 'SLA 降级：资金滞留接近 H', { ...raised })
      // 先发出告警再记录级别：中途崩溃只会重复告警，不会漏报
      this.#db.run('UPDATE watch SET level = ? WHERE idx = ? AND asset = ?', level, index, asset)
      alerts.push(raised)
    })
    this.#db.run(`INSERT INTO meta (key, value) VALUES ('last_block', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, String(head))
    return alerts
  }

  /** 从 hi 往回以指数步长定位最近一次低于 threshold 的区块，再在单调区间 [below + 1, above] 二分查找首次达标时间戳。 */
  async #firstAboveTimestamp(address: Address, asset: Asset, threshold: bigint, lo: number, hi: number): Promise<number | null> {
    let above = hi
    let below: number | null = null
    let step = 1
    while (above > lo) {
      const probe = Math.max(lo, above - step)
      const bal = await this.#balanceQuiet(address, asset, BigInt(probe))
      if (bal === null) return null
      if (bal < threshold) {
        below = probe
        break
      }
      above = probe
      step *= 2
    }
    if (below === null) return this.#blockTimestamp(lo)
    let left = below + 1
    let right = above
    while (left < right) {
      const mid = Math.floor((left + right) / 2)
      const bal = await this.#balanceQuiet(address, asset, BigInt(mid))
      if (bal === null) return null
      if (bal >= threshold) right = mid
      else left = mid + 1
    }
    return this.#blockTimestamp(left)
  }

  /** 二分查找 [lo, hi] 内最后一个仍达到 threshold 的区块时间戳；若 lo 已低于阈值或历史状态不可查则返回 null。 */
  async #lastAboveTimestamp(address: Address, asset: Asset, threshold: bigint, lo: number, hi: number): Promise<number | null> {
    if (lo > hi) return null
    const startBal = await this.#balanceQuiet(address, asset, BigInt(lo))
    if (startBal === null || startBal < threshold) return null
    let left = lo
    let right = hi
    while (left < right) {
      const mid = Math.ceil((left + right) / 2)
      const bal = await this.#balanceQuiet(address, asset, BigInt(mid))
      if (bal === null) return null
      if (bal >= threshold) left = mid
      else right = mid - 1
    }
    return this.#blockTimestamp(left)
  }

  async #blockTimestamp(number: number): Promise<number | null> {
    try {
      return Number((await this.#client.getBlock({ blockNumber: BigInt(number) })).timestamp)
    } catch {
      return null
    }
  }

  async #balanceQuiet(address: Address, asset: Asset, blockNumber: bigint): Promise<bigint | null> {
    try {
      return asset === 'native'
        ? await this.#client.getBalance({ address, blockNumber })
        : await this.#client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber })
    } catch {
      if (asset !== 'native') {
        // 历史区块早于代币合约部署高度时合约尚不存在，余额确认为 0 而非查询失败
        const code = await this.#client.getCode({ address: asset, blockNumber }).catch(() => undefined)
        if (!code || code === '0x') return 0n
      }
      return null
    }
  }

  async #balance(address: Address, asset: Asset, blockNumber: bigint): Promise<bigint | null> {
    try {
      return asset === 'native'
        ? await this.#client.getBalance({ address, blockNumber })
        : await this.#client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber })
    } catch (err) {
      alert(`watchdog-balance:${asset}`, 'Watchdog 读取余额失败，沿用原计时', { asset, error: errorMessage(err) })
      return null
    }
  }

  close(): void {
    this.#db.close()
  }
}
