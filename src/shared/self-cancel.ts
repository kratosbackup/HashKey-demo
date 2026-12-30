import { parseTransaction, recoverTransactionAddress, type Address, type Hex, type TransactionSerialized } from 'viem'
import { authorizationExpiry } from './chain.ts'
import type { Proposal, RejectionCode, SignerStatus } from './protocol.ts'

/**
 * 自取消：发送者付给自己的 0 值空交易，只用来消费自己的 nonce，不交付任何资金，也不碰任何合约。
 * relayer 与充值地址同一判据，全仓库只有这里定义；结算、归集和派发都必须先排除它，再谈收款地址与到账。
 */
export function isSelfCancelSignature(sig: { destination: Address; amount: bigint }, sender: Address): boolean {
  return sig.amount === 0n && sig.destination.toLowerCase() === sender.toLowerCase()
}

/** 只有原始交易时的同一判据，发送者从签名恢复。 */
export async function isSelfCancelRaw(raw: Hex | null | undefined): Promise<boolean> {
  if (!raw) return false
  try {
    // 本系统只签 EIP-1559 交易；带 EIP-7702 授权列表的「空转账」并不空
    const { type, to, value, data } = parseTransaction(raw)
    if (type !== 'eip1559' || !to || (value ?? 0n) !== 0n || (data ?? '0x') !== '0x') return false
    return (await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerialized })).toLowerCase() === to.toLowerCase()
  } catch {
    return false
  }
}

/**
 * 因这些原因签不出原样的交易时，改签自取消来释放 nonce：在途操作遇到客观紧急情况，或挂起的归集再也发不出去。
 * 其余拒绝要么是瞬态，要么是提案本身有错，换成自取消都无济于事。
 */
export const CANCEL_FALLBACK_CODES: ReadonlySet<string> = new Set<RejectionCode>([
  'COST_TOO_HIGH', 'GAS_NOT_NEEDED', 'INSUFFICIENT_BALANCE', 'SIMULATION_FAILED', 'GAS_LIMIT_EXCEEDED', 'TOPUP_TOO_LARGE', 'UNECONOMIC',
  'EXPOSURE_EXCEEDED', 'BUDGET_EXCEEDED', 'RELAYER_UNDERFUNDED',
])

/** staleReason 各取值的说明，供告警使用。 */
export const STALE = { moved: '冷地址已变更', paused: '代币已熔断', expired: '授权已过期' } as const

/**
 * 这份签名为什么不能再广播，只能换签：付往旧冷地址，会调用已熔断的代币，或授权已过期、上链也只会白烧手续费。
 * 补 gas 与自取消三者都不沾。chainTime 是最新区块的时间。
 */
export async function staleReason(
  { method, asset, destination }: Proposal, raw: Hex | null | undefined, status: SignerStatus, chainTime: number,
): Promise<keyof typeof STALE | null> {
  if (method === 'gas.topUp' || (await isSelfCancelRaw(raw))) return null
  if (destination.toLowerCase() !== status.destination?.address.toLowerCase()) return 'moved'
  if (status.tokens.some((t) => t.address === asset && t.paused)) return 'paused'
  return raw && isExpired(raw, chainTime) ? 'expired' : null
}

/** EIP-3009 授权只在区块时间早于 validBefore 时有效。 */
export function isExpired(raw: Hex, chainTime: number): boolean {
  const expiry = authorizationExpiry(raw)
  return expiry !== null && BigInt(chainTime) >= expiry
}
