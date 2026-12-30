import { parseEventLogs, type Address, type Hash, type Log } from 'viem'
import { erc20Abi, isTransportError, mapLimit, pinnedTo, type Client } from '../shared/chain.ts'

export interface Transfer { from: Address; to: Address; value: bigint }

/** 一段区间内有 Transfer 日志可查的收支；自转不算。 */
export interface LoggedFlows {
  /** 日志自称的入账总额。 */
  incoming: bigint
  /** 每笔交易的转出额。 */
  outgoing: Map<Hash, bigint>
  /** 入账总额里有真实余额佐证的部分。要逐块读历史余额，所以只在按 incoming 核对不过时才用。 */
  credited: () => Promise<bigint>
}

const same = (a: Address, b: Address): boolean => a.toLowerCase() === b.toLowerCase()
const total = (list: Transfer[]): bigint => list.reduce((sum, t) => sum + t.value, 0n)
const clamp = (value: bigint, limit: bigint): bigint => (value < 0n ? 0n : value < limit ? value : limit)

/**
 * 按 Transfer 日志核算代币收支。签发前（#finalBasis）、整块守恒与区间守恒必须共用这一口径：
 * 任何一边漏算一项，没有日志的收支就能互相抵消，成为盗币的掩护；
 * 而有的诚实代币谁都能让它发一条假的 Transfer，照单全收又会让一条假日志误熔断它。
 * 所以日志只是线索：核对不过时，入账只认付款方余额真实减少、又没有付给别人的部分，不论付款方是谁。
 */
export class Flows {
  readonly #client: Client

  constructor(client: Client) {
    this.#client = client
  }

  /** (after, upTo] 内 owner 的收支。 */
  async between(token: Address, owner: Address, after: number, upTo: number): Promise<LoggedFlows> {
    const outgoing = new Map<Hash, bigint>()
    if (after >= upTo) return { incoming: 0n, outgoing, credited: () => Promise.resolve(0n) }
    const transfers = (args: { from: Address } | { to: Address }) => this.#client.getContractEvents({
      address: token, abi: erc20Abi, eventName: 'Transfer', args, fromBlock: BigInt(after + 1), toBlock: BigInt(upTo), strict: true,
    }).then((logs) => logs.filter((l) => !same(l.args.from, l.args.to)))
    const [received, sent] = await Promise.all([transfers({ to: owner }), transfers({ from: owner })])
    for (const { transactionHash: hash, args } of sent) outgoing.set(hash, (outgoing.get(hash) ?? 0n) + args.value)

    const inBlock = (logs: typeof received, hash: Hash) => total(logs.filter((l) => l.blockHash === hash).map((l) => l.args))
    const credited = async () => {
      const blocks = [...new Set(received.map((l) => l.blockHash))]
      const parts = await mapLimit(blocks, 8, (hash) => this.#creditedIn(token, owner, hash, inBlock(received, hash), inBlock(sent, hash)))
      return parts.reduce((sum, part) => sum + part, 0n)
    }
    return { incoming: total(received.map((l) => l.args)), outgoing, credited }
  }

  /** 一个区块里可以认定的入账：owner 自己真实多出来的，或付款方确实付出的，取较大者。历史读不到时从严，全额认定。 */
  async #creditedIn(token: Address, owner: Address, hash: Hash, claimed: bigint, sent: bigint): Promise<bigint> {
    const { parentHash } = await this.#client.getBlock({ blockHash: hash })
    const change = await this.#change(token, owner, { hash, parentHash })
    if (change === null) return claimed
    const gained = clamp(change + sent, claimed)
    if (gained === claimed) return claimed
    const proven = await this.proven(token, owner, { hash, parentHash }, transfersIn(token, await this.#client.getLogs({ address: token, blockHash: hash })))
    return gained > proven ? gained : proven
  }

  /**
   * 一个区块里付给 owner、且有付款方余额佐证的入账：只认「余额净减少 − 付给别人的」，零地址铸币也一样。
   * 任何付款地址都不例外，包括冷地址与充值地址：日志谁都能伪造，凭地址免检就等于让一条假日志误熔断诚实代币。
   * delivered 是本区块里确实执行了的本系统交付，这部分照单全收：否则代币谎报付款方余额，就能用一笔入账冒充两次交付。
   */
  async proven(
    token: Address, owner: Address, block: { hash: Hash; parentHash: Hash }, transfers: Transfer[], delivered: Transfer[] = [],
  ): Promise<bigint> {
    const payers = new Map(transfers.filter((t) => same(t.to, owner)).map((t) => [t.from.toLowerCase(), t.from]))
    const parts = await mapLimit([...payers.values()], 8, async (payer) => {
      const paid = transfers.filter((t) => same(t.from, payer))
      const claimed = total(paid.filter((t) => same(t.to, owner)))
      const signed = clamp(total(delivered.filter((t) => same(t.from, payer) && same(t.to, owner))), claimed)
      const change = await this.#change(token, payer, block)
      return change === null ? claimed : signed + clamp(-change - (total(paid) - claimed) - signed, claimed - signed)
    })
    return parts.reduce((sum, part) => sum + part, 0n)
  }

  /** 余额在一个区块里的净变化；任一端读不出来时为 null。 */
  async #change(token: Address, owner: Address, block: { hash: Hash; parentHash: Hash }): Promise<bigint | null> {
    const [was, now] = await Promise.all([block.parentHash, block.hash].map((at) =>
      pinnedTo(this.#client, at).readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner] })
        .catch((err: unknown) => {
          if (isTransportError(err)) throw err
          return null
        })))
    return was == null || now == null ? null : now - was
  }
}

/** 该代币的全部 Transfer，自转除外。 */
export function transfersIn(token: Address, logs: Log[]): (Transfer & { hash: Hash })[] {
  return parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs })
    .filter(({ address, args }) => same(address, token) && !same(args.from, args.to))
    .map((l) => ({ ...l.args, hash: l.transactionHash! }))
}
