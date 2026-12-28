import type { Policy } from './policy.ts'

/** 美元金额统一用 1e-6 美元的整数表示，全程向上取整。 */
export const USD_SCALE = 1_000_000n
const WEI = 10n ** 18n

export interface LossBound {
  relayer: bigint
  sweepFees: bigint
  tokens: { symbol: string; usd: bigint }[]
  total: bigint
}

/**
 * THREAT_MODEL.md 第 7 节的公式，直接从生效中的策略计算，文档与代码不会各说各话：
 *   L = P × (B_relayer + B_fee) + Σ_i E_i × p_i
 */
export function lossBound(policy: Policy): LossBound {
  const relayer = weiToUsd(policy, policy.limits.relayerDailyBudget)
  const sweepFees = weiToUsd(policy, policy.guards.sweepFeeDailyBudget)
  const tokens = policy.tokens.map((t) => ({ symbol: t.symbol, usd: ceilDiv(t.maxUnverified * t.usdCeiling, 10n ** BigInt(t.decimals)) }))
  return { relayer, sweepFees, tokens, total: relayer + sweepFees + tokens.reduce((sum, t) => sum + t.usd, 0n) }
}

/** x402 付款账户的 24 小时增量上界，与 L 分开计算：两个账户没有资金往来。未启用时为 0。 */
export function x402Bound(policy: Policy): bigint {
  const { x402 } = policy
  if (!x402) return 0n
  const token = policy.tokens.find((t) => t.address === x402.asset)!
  return ceilDiv(x402.dailyBudget * token.usdCeiling, 10n ** BigInt(token.decimals))
}

export function weiToUsd(policy: Policy, wei: bigint): bigint {
  return ceilDiv(wei * policy.guards.ethUsdCeiling, WEI)
}

export function formatUsd(value: bigint): string {
  const cents = ceilDiv(value, USD_SCALE / 100n)
  return `$${cents / 100n}.${(cents % 100n).toString().padStart(2, '0')}`
}

export function ceilDiv(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b
}
