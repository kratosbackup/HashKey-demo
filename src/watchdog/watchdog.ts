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
    const now = Number(block.timestamp)
    const alerts: SlaAlert[] = []
    const pairs = this.#target.addresses.flatMap((a) => this.#target.assets.map((t) => ({ ...a, ...t })))
    await mapLimit(pairs, 8, async ({ index, address, asset, symbol, threshold }) => {
      const balance = await this.#balance(address, asset, block.number)
      // 余额读不出来时不清零计时：代币可能借此躲过告警
      if (balance !== null && balance < threshold) {
        this.#db.run('DELETE FROM watch WHERE idx = ? AND asset = ?', index, asset)
        return
      }
      if (balance !== null) this.#db.run('INSERT OR IGNORE INTO watch (idx, asset, since) VALUES (?, ?, ?)', index, asset, now)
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
    return alerts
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
