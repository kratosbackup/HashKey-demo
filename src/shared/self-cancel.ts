import { parseTransaction, type Address, type Hex } from 'viem'
import type { Method } from './protocol.ts'

/**
 * relayer 自取消：付给 relayer 自己的 0 值空交易，只用来消费 nonce，不交付任何资金。
 * 全仓库只有这里定义它的判据；结算、归集和派发都必须先排除它，再谈收款地址与到账。
 */
export function isSelfCancelSignature(
  opMethod: Method,
  sig: { destination: Address; amount: bigint },
  relayer: Address,
): boolean {
  const relayed = opMethod === 'erc3009.transferWithAuthorization' || opMethod === 'gas.topUp'
  return relayed && sig.amount === 0n && sig.destination.toLowerCase() === relayer.toLowerCase()
}

/** 只有原始交易时的同一判据。 */
export function isSelfCancelRaw(raw: Hex | null | undefined, relayer: Address): boolean {
  if (!raw) return false
  try {
    const tx = parseTransaction(raw)
    return tx.to?.toLowerCase() === relayer.toLowerCase() && (tx.value ?? 0n) === 0n && (tx.data ?? '0x') === '0x'
  } catch {
    return false
  }
}
