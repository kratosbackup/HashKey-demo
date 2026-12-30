import type { RejectionCode } from '../shared/protocol.ts'

/**
 * 与出价高低有关的拒绝：手续费、补气额或预算装不下，地址上的原生币不够付，扣掉手续费后剩得太少，或超出市价太多。
 * 两个驱动（shared/recovery.ts）与确定性调度器（proposals.ts）共用这一份。放在这里是因为 Agent 进程只读得到 src/agent。
 */
export const PRICE_CODES: ReadonlySet<string | null> = new Set<RejectionCode>([
  'COST_TOO_HIGH', 'TOPUP_TOO_LARGE', 'UNECONOMIC', 'BUDGET_EXCEEDED', 'RELAYER_UNDERFUNDED', 'NEEDS_GAS', 'INSUFFICIENT_BALANCE',
  'BELOW_MINIMUM', 'FEE_ABOVE_MARKET',
])
