import type { Address } from 'viem'
import type { Transfer } from './flows.ts'

/** 搜索步数上限；真实交易只需几步，超出时停下，由调用方按说不通处理。 */
const MAX_STEPS = 10_000

/** 一份签名可能的去向；log 是它必须独占的那条 Transfer 日志，null 表示日志对不上任何签名。 */
export interface Claim extends Transfer { log: string | null }

export const transferKey = ({ from, to, value }: Transfer): string => [from, to, value].join().toLowerCase()

/** 共用一份授权的签名可能写着不同的冷地址或数额，每种去向各列一次。 */
export function claimsOf(from: Address, signatures: { destination: Address; amount: bigint }[]): (Claim & { log: string })[] {
  const named = signatures.map(({ destination: to, amount: value }) => ({ from, to, value, log: transferKey({ from, to, value }) }))
  return [...new Map(named.map((c) => [c.log, c])).values()]
}

/** 每种日志各出现几次。 */
export function countLogs(keys: string[]): Map<string, number> {
  const counts = new Map<string, number>()
  for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1)
  return counts
}

/**
 * 逐一列出「每方各选一个去向，每条日志至多被认领一次」的分配。
 * 逐个贪心会因为选错先后而冤枉诚实代币：谁都能抢先提交授权，再附上一条付往旧冷地址的假日志。
 * 所以调用方要找的是「存在一种分配说得通」。viable 在每选一步后剪枝，它拒绝的前缀不再往下搜。
 */
export function* assignments(parties: Claim[][], logs: ReadonlyMap<string, number>, viable: (chosen: Claim[]) => boolean = () => true): Generator<Claim[]> {
  const unclaimed = new Map(logs)
  const chosen: Claim[] = []
  let steps = MAX_STEPS
  function* search(i: number): Generator<Claim[]> {
    if (i === parties.length) return yield [...chosen]
    for (const claim of parties[i]!) {
      if (steps-- <= 0) return
      const left = claim.log === null ? 1 : unclaimed.get(claim.log) ?? 0
      if (left <= 0) continue
      if (claim.log !== null) unclaimed.set(claim.log, left - 1)
      chosen.push(claim)
      if (viable(chosen)) yield* search(i + 1)
      chosen.pop()
      if (claim.log !== null) unclaimed.set(claim.log, left)
    }
  }
  yield* search(0)
}
