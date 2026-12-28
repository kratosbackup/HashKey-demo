import { connect, finalHeight, type Client, type Finality } from '../shared/chain.ts'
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
}
