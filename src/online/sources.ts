import type { Hash } from 'viem'
import { connect, currentFees, finalHeight, type Client, type Fees, type Finality } from '../shared/chain.ts'
import { toJson } from '../shared/log.ts'

export class SourceDisagreement extends Error {}

/** 多个独立节点的一致性读取：全部成功且结果完全相同才采信，否则停止推进（宁停勿错）。 */
export class Sources {
  readonly #clients: Client[]

  constructor(urls: string[]) {
    this.#clients = urls.map(connect)
  }

  get primary(): Client {
    return this.#clients[0]!
  }

  get all(): readonly Client[] {
    return this.#clients
  }

  async agree<T>(what: string, read: (client: Client) => Promise<T>): Promise<T> {
    const results = await Promise.all(this.#clients.map(read))
    const expected = toJson(results[0])
    if (results.some((r) => toJson(r) !== expected)) throw new SourceDisagreement(`节点之间对“${what}”的结果不一致`)
    return results[0]!
  }

  /** 所有节点都认为已最终确定的高度。 */
  async finalHeight(finality: Finality): Promise<number> {
    return Math.min(...(await Promise.all(this.#clients.map((c) => finalHeight(c, finality)))))
  }

  /** 多节点一致读取区块哈希；若所有节点当前高度都低于 number（短分叉重组），返回 null。 */
  async blockHash(number: number): Promise<Hash | null> {
    const heads = await Promise.all(this.#clients.map(async (c) => Number(await c.getBlockNumber())))
    if (Math.max(...heads) < number) return null
    return this.agree(`区块 ${number}`, async (c) => (await c.getBlock({ blockNumber: BigInt(number) })).hash)
  }

  /** 汇总各节点的当前费用估计；多节点分歧过大时报错，避免单个异常主节点诱导低价或停摆。 */
  async currentFees(): Promise<Fees> {
    const all = await Promise.all(this.#clients.map((c) => currentFees(c)))
    const maxFee = all.reduce((m, f) => (f.maxFeePerGas > m ? f.maxFeePerGas : m), 0n)
    const minFee = all.reduce((m, f) => (f.maxFeePerGas < m ? f.maxFeePerGas : m), all[0]!.maxFeePerGas)
    const maxTip = all.reduce((m, f) => (f.maxPriorityFeePerGas > m ? f.maxPriorityFeePerGas : m), 0n)
    const minTip = all.reduce((m, f) => (f.maxPriorityFeePerGas < m ? f.maxPriorityFeePerGas : m), all[0]!.maxPriorityFeePerGas)
    if (maxFee > minFee * 2n + 1_000_000_000n || maxTip > minTip * 2n + 1_000_000_000n) {
      throw new SourceDisagreement('节点之间的当前网络费用估计差异过大')
    }
    return { maxFeePerGas: maxFee, maxPriorityFeePerGas: maxTip }
  }

  /** 汇总各节点的最新区块 base fee；分歧过大时报错。 */
  async latestBaseFee(): Promise<bigint> {
    const all = await Promise.all(this.#clients.map(async (c) => (await c.getBlock({ blockTag: 'latest' })).baseFeePerGas ?? 0n))
    const max = all.reduce((m, v) => (v > m ? v : m), 0n)
    const min = all.reduce((m, v) => (v < m ? v : m), all[0]!)
    if (max > min * 2n + 1_000_000_000n) throw new SourceDisagreement('节点之间的最新 base fee 差异过大')
    return max
  }
}
