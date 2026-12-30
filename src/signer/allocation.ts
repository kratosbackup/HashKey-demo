import type { Address } from 'viem'
import type { Transfer } from './flows.ts'
import { lower } from './token.ts'

/** 一份签名可能的去向；log 是它必须独占的那条 Transfer 日志，null 表示日志对不上任何签名。 */
export interface Claim extends Transfer { log: string | null }

/** 一份已执行的交付。authorized 表示它有签名，付款地址的真实减少（owed）可以由它来解释，数额不止一种时从 claims 里推断；没有签名的扣款什么也解释不了。 */
export interface Party { authorized: boolean; claims: Claim[] }

/** 链上看得到的事实，地址一律小写。 */
export interface Facts {
  /** 每种日志各出现几次，一条只能被认领一次。 */
  logs: ReadonlyMap<string, number>
  /** 各付款地址真实减少、必须由它签过名的交付来解释的数额。 */
  owed: ReadonlyMap<string, bigint>
  /** 收款地址的实收里还能分给这些交付的数额。 */
  room: (to: string) => bigint
  /** from 付给 to 的部分里已被 from 的真实减少证实、且已从 room 扣掉的数额，不必再占用 room。 */
  backed?: (from: string, to: string) => bigint
}

export const transferKey = ({ from, to, value }: Transfer): string => [from, to, value].join().toLowerCase()

/** 共用一份授权的签名可能写着不同的冷地址或数额，每种去向各列一次。 */
export function claimsOf(from: Address, signatures: { destination: Address; amount: bigint }[]): (Claim & { log: string })[] {
  const named = signatures.map(({ destination: to, amount: value }) => ({ from, to, value, log: transferKey({ from, to, value }) }))
  return [...new Map(named.map((c) => [c.log, c])).values()]
}

/** 每种日志各出现几次。 */
export function countLogs(keys: string[]): Map<string, number> {
  const counts = new Map<string, number>()
  for (const k of keys) counts.set(k, (counts.get(k) ?? 0) + 1)
  return counts
}

/**
 * 这些交付是否守恒：每份至少送达它可能的最小数额，付款地址真实减少得更多时送达的也要相应更多，
 * 全部送到签过名、留有日志的收款地址，且不超过各地址的实收。
 *
 * 谁都能抢先提交授权，再附上一堆付往旧冷地址或旧数额的假日志，所以究竟付给了谁、付了多少可能有歧义。
 * 逐个贪心会冤枉诚实代币；穷举组合是子集和问题，十几份授权就能耗尽任何步数上限，同样会冤枉它。
 * 这里改用最大流，多项式时间内有确定答案。代价是允许一份交付在它签过的几个冷地址之间拆开算，
 * 但离开充值地址的钱仍须全数到达签过名的冷地址，盗走的部分无处可藏；正在核对的那一份只有一个去向，不受影响。
 */
export function conserved(parties: Party[], { logs, owed, room, backed = () => 0n }: Facts): boolean {
  const network = new Network()
  const least = new Map<string, bigint>()
  let demand = 0n
  const require = (node: string, amount: bigint): void => {
    network.link(SOURCE, node, amount)
    demand += amount
  }
  for (const [i, { authorized, claims }] of parties.entries()) {
    if (claims.length === 0) return false
    const party = `party:${i}`
    const from = lower(claims[0]!.from)
    const values = claims.map((c) => c.value)
    const smallest = values.reduce((a, b) => (b < a ? b : a))
    require(party, smallest)
    if (authorized) {
      least.set(from, (least.get(from) ?? 0n) + smallest)
      network.link(`owed:${from}`, party, values.reduce((a, b) => (b > a ? b : a)) - smallest)
    }
    for (const { to: address, value, log } of claims) {
      const to = lower(address)
      if (log === null) network.link(party, `to:${to}`, value)
      else {
        const [entry, route] = [`log:${log}`, `route:${from}:${to}`]
        network.link(party, entry, value)
        network.cap(entry, route, value * BigInt(logs.get(log) ?? 0))
        network.cap(route, SINK, backed(from, to))
        network.cap(route, `to:${to}`, UNLIMITED)
      }
      network.cap(`to:${to}`, SINK, room(to))
    }
  }
  for (const [from, amount] of owed) {
    const more = amount - (least.get(from) ?? 0n)
    if (more > 0n) require(`owed:${from}`, more)
  }
  return network.flow() === demand
}

const UNLIMITED = 1n << 256n
const SOURCE = 'source'
const SINK = 'sink'

/** 最大流（Edmonds–Karp），节点以名称标识。 */
class Network {
  readonly #left = new Map<string, Map<string, bigint>>()

  /** 从 a 到 b 再增加一些容量。 */
  link(a: string, b: string, amount: bigint): void {
    this.#set(a, b, this.#get(a, b) + (amount > 0n ? amount : 0n))
    this.#set(b, a, this.#get(b, a))
  }

  /** 从 a 到 b 的容量；同一条边可能由几份交付各描述一次，取最大。 */
  cap(a: string, b: string, amount: bigint): void {
    this.link(a, b, amount - this.#get(a, b))
  }

  flow(): bigint {
    let total = 0n
    for (;;) {
      const path = this.#path()
      if (!path) return total
      const amount = path.reduce((least, [a, b]) => (this.#get(a, b) < least ? this.#get(a, b) : least), this.#get(...path[0]!))
      for (const [a, b] of path) {
        this.#set(a, b, this.#get(a, b) - amount)
        this.#set(b, a, this.#get(b, a) + amount)
      }
      total += amount
    }
  }

  /** 还有余量的一条最短路径；没有则为 null。 */
  #path(): [string, string][] | null {
    const via = new Map<string, string>([[SOURCE, '']])
    const queue = [SOURCE]
    for (let i = 0; i < queue.length && !via.has(SINK); i++) {
      for (const [next, amount] of this.#left.get(queue[i]!) ?? []) {
        if (amount <= 0n || via.has(next)) continue
        via.set(next, queue[i]!)
        queue.push(next)
      }
    }
    if (!via.has(SINK)) return null
    const path: [string, string][] = []
    for (let node = SINK; node !== SOURCE; node = via.get(node)!) path.push([via.get(node)!, node])
    return path
  }

  #get(a: string, b: string): bigint {
    return this.#left.get(a)?.get(b) ?? 0n
  }

  #set(a: string, b: string, amount: bigint): void {
    const edges = this.#left.get(a) ?? new Map<string, bigint>()
    edges.set(b, amount)
    this.#left.set(a, edges)
  }
}
