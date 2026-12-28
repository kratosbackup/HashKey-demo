import type { Client } from '../shared/chain.ts'
import type { SignerStore } from './store.ts'

/**
 * 签名机唯一的时间来源，只用于滑动窗口、冷却期和限流。
 * - system：本机时钟，实际部署用它；
 * - chain：最新区块时间戳，只为让本地 Anvil 的 24 小时加速模拟与窗口同步。
 * 两者都经过持久化的高水位：时钟回拨、重组或重启都不能让时间倒流，也就不能让已占用的预算提前释放。
 */
export class Clock {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #source: 'system' | 'chain'

  constructor(client: Client, store: SignerStore, source: 'system' | 'chain') {
    this.#client = client
    this.#store = store
    this.#source = source
  }

  async now(): Promise<number> {
    const reading = this.#source === 'system'
      ? Date.now()
      : Number((await this.#client.getBlock({ blockTag: 'latest' })).timestamp) * 1000
    return this.#store.advanceClock(reading)
  }
}
