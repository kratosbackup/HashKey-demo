import { parseTransaction, recoverTransactionAddress, type Address, type Hex, type TransactionSerialized } from 'viem'
import type { Proposal, SignerStatus } from './protocol.ts'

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

/** staleReason 各取值的说明，供告警使用。 */
export const STALE = { moved: '冷地址已变更', paused: '代币已熔断' } as const

/** 这份签名为什么不能再广播，只能换签：付往旧冷地址，或会调用已熔断的代币。补 gas 与自取消两者都不沾。 */
export async function staleReason({ method, asset, destination }: Proposal, raw: Hex | null | undefined, status: SignerStatus): Promise<keyof typeof STALE | null> {
  if (method === 'gas.topUp' || (await isSelfCancelRaw(raw))) return null
  if (destination.toLowerCase() !== status.destination?.address.toLowerCase()) return 'moved'
  return status.tokens.some((t) => t.address === asset && t.paused) ? 'paused' : null
}
