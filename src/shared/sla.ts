/**
 * 归集 SLA。T（余额阈值）就是策略里的 minSweep / nativeMinSweep，由签名机强制，不在这里重复定义。
 * H 与告警线由 Agent 与 Watchdog 共用；论证见 docs/PART_B.md。
 */
export const SLA_MAX_HOURS = 12
export const SLA_WARN_HOURS = 9
