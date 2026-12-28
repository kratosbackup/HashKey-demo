/** 正常环境：同一份充值计划与 gas 曲线，比较成本优化调度与立即归集。 */
import { offline } from '../agent/process.ts'
import { withCleanup } from './cleanup.ts'
import { simulate, summary } from './run.ts'

/** X402=1 时，gas 预测按 x402 逐次收费。 */
const paid = process.env.X402 === '1'
const run = (strategy: 'scheduler' | 'naive') =>
  withCleanup((t) => simulate(t, { engine: offline(strategy), flavor: 'normal', paid }))
const [optimized, naive] = await Promise.all([run('scheduler'), run('naive')])

console.log(summary('成本优化调度', optimized))
console.log(summary('立即归集（对照）', naive))
const eth = (wei: bigint) => (Number(wei) / 1e18).toFixed(6)
const saved = 100 - (Number(optimized.audit.feesWei) / Number(naive.audit.feesWei)) * 100
console.log(`\n手续费：${eth(optimized.audit.feesWei)} ETH 对 ${eth(naive.audit.feesWei)} ETH，节省 ${saved.toFixed(1)}%；SLA 降级 ${optimized.audit.degraded.length} 对 ${naive.audit.degraded.length}`)
