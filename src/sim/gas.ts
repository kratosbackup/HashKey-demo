/**
 * 24 小时 base fee 曲线（gwei，下标为模拟小时）。凌晨 2 gwei 低谷，两次 200+ gwei 尖峰。
 * 高于策略上限（50 gwei）的连续时段最长 4 小时；便宜时段之间最多隔 8 小时，这是选 H = 12 的依据。
 */
export const BASE_FEE_GWEI = [
  18, 9, 4, 2, 3, 8, 22, 45, 120, 220, 140, 60,
  28, 12, 6, 5, 14, 38, 95, 240, 160, 42, 16, 7,
] as const

export const HOURS = BASE_FEE_GWEI.length
export const baseFeeAt = (hour: number): number => BASE_FEE_GWEI[((hour % HOURS) + HOURS) % HOURS]!
export const GWEI = 1_000_000_000n
