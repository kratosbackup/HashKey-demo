import { randomUUID } from 'node:crypto'
import type { AccountView, Observation, TokenView } from './types.ts'

export type RawProposal = Record<string, unknown>
export interface Bid { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

const GWEI = 1_000_000_000n
/** 估算 ERC-20 transfer 的 gas 上限，只用来猜要不要先补 gas；猜错时按签名机的拒绝码修正。 */
const TRANSFER_GAS = 65_000n

export const min = (a: bigint, b: bigint): bigint => (a < b ? a : b)

export function tokenOf(o: Observation, asset: string): TokenView {
  const token = o.tokens.find((t) => t.asset === asset)
  if (!token) throw new Error(`观测里没有资产 ${asset}`)
  return token
}

/** 正常出价：优先预留 25% base fee 上涨空间并夹紧到策略上限内；仅当实际 base fee 超过策略上限时返回 null。 */
export function marketBid(o: Observation): Bid | null {
  const baseFee = BigInt(o.baseFeePerGas)
  const feeCap = BigInt(o.maxFeePerGas)
  const tipCap = BigInt(o.maxPriorityFeePerGas)
  if (baseFee > feeCap) return null
  const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
  const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
  const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
  const observedTip = o.marketPriorityFeePerGas ? BigInt(o.marketPriorityFeePerGas) : 0n
  const desiredTip = observedTip > GWEI ? observedTip : GWEI
  const tipLimit = baseFee > safeInitialFeeCap && desiredTip > safeInitialTipCap ? tipCap : safeInitialTipCap
  const tip = min(desiredTip, min(tipLimit, effectiveInitialFeeCap - baseFee))
  const maxFeePerGas = min((baseFee * 5n) / 4n + tip, effectiveInitialFeeCap)
  return { maxFeePerGas, maxPriorityFeePerGas: min(tip, maxFeePerGas) }
}

export function capBid(o: Observation): Bid {
  return { maxFeePerGas: BigInt(o.maxFeePerGas), maxPriorityFeePerGas: BigInt(o.maxPriorityFeePerGas) }
}

/** 把「归集这个账户」展开成签名机协议里的提案；没有 gas 的 ERC-20 地址先补 gas。 */
export function buildSweep(o: Observation, a: AccountView, bid: Bid, amount = BigInt(a.balance)): RawProposal {
  const { mode } = tokenOf(o, a.asset)
  const needsGas = a.lastRejection === 'NEEDS_GAS'
    || (a.lastRejection !== 'GAS_NOT_NEEDED' && BigInt(a.nativeBalance) < TRANSFER_GAS * bid.maxFeePerGas)
  const topUp = mode === 'erc20' && needsGas
  return {
    id: randomUUID(),
    attempt: 0,
    chainId: 31337,
    method: mode === 'native' ? 'native.transfer' : mode === 'eip3009' ? 'erc3009.transferWithAuthorization' : topUp ? 'gas.topUp' : 'erc20.transfer',
    index: a.index,
    asset: a.asset,
    amount: amount.toString(),
    destination: topUp ? a.address : o.destination,
    maxFeePerGas: bid.maxFeePerGas.toString(),
    maxPriorityFeePerGas: bid.maxPriorityFeePerGas.toString(),
  }
}

/** 可以发起归集的账户，按滞留时间从长到短；同一地址每轮只选一个资产，代币优先于原生币，自动跳过退避期内的账户。 */
export function candidates(o: Observation): AccountView[] {
  const seen = new Set<number>()
  const nowMs = Date.parse(o.now)
  return o.accounts
    .filter((a) =>
      a.ageHours !== null
      && !a.busy
      && !tokenOf(o, a.asset).paused
      && (!a.retryAfter || Date.parse(a.retryAfter) <= nowMs),
    )
    .sort((a, b) => b.ageHours! - a.ageHours! || a.index - b.index || Number(a.asset === 'native') - Number(b.asset === 'native'))
    .filter((a) => !seen.has(a.index) && seen.add(a.index))
}

/** 按单代币在途敞口上限排出本轮的批次（同时计入签名机已锁定的 open / reorged / suspended 在途敞口）。 */
export function batch(o: Observation, accounts: AccountView[], bid: Bid): RawProposal[] {
  const room = new Map(o.tokens.filter((t) => t.maxUnverified !== null).map((t) => {
    const pendingInFlight = o.pending
      .filter((p) => p.proposal.asset === t.asset && p.proposal.method !== 'gas.topUp')
      .reduce((sum, p) => sum + BigInt(String(p.proposal.amount)), 0n)
    const signerUnverified = BigInt(t.unverified ?? '0')
    const inFlight = signerUnverified > pendingInFlight ? signerUnverified : pendingInFlight
    const left = BigInt(t.maxUnverified!) - inFlight
    return [t.asset, left > 0n ? left : 0n]
  }))
  const out: RawProposal[] = []
  for (const a of accounts) {
    const left = room.get(a.asset)
    const cap = left === undefined ? BigInt(a.balance) : BigInt(tokenOf(o, a.asset).maxUnverified!)
    const proposal = buildSweep(o, a, bid, min(BigInt(a.balance), cap))
    if (left !== undefined && proposal.method !== 'gas.topUp') {
      const amount = min(BigInt(a.balance), left)
      if (amount < BigInt(tokenOf(o, a.asset).threshold)) continue
      proposal.amount = amount.toString()
      room.set(a.asset, left - amount)
    }
    out.push(proposal)
  }
  return out
}
