/** 正常环境：同一份充值计划与 gas 曲线，比较成本优化调度（配置真实 LLM 时自动使用真实管理 Agent）与立即归集。 */
import { pathToFileURL } from 'node:url'
import { SYSTEM_PROMPT } from '../agent/llm.ts'
import { llmConfig, offline, type Engine } from '../agent/process.ts'
import { withCleanup } from './cleanup.ts'
import { simulate, summary } from './run.ts'

export function resolveSimulateEngine(env: NodeJS.ProcessEnv = process.env): { label: string; engine: Engine } {
  const llm = llmConfig(env)
  if (llm) {
    return {
      label: `成本优化调度（真实 LLM：${llm.provider}:${llm.model}）`,
      engine: { kind: 'llm', config: llm, systemPrompt: SYSTEM_PROMPT },
    }
  }
  return { label: '成本优化调度', engine: offline('scheduler') }
}

async function main(): Promise<void> {
  /** X402=1 时，gas 预测按 x402 逐次收费。 */
  const paid = process.env.X402 === '1'
  const primary = resolveSimulateEngine(process.env)
  if (primary.engine.kind === 'llm') {
    console.log(`使用真实 LLM：${primary.engine.config.provider} / ${primary.engine.config.model}\n`)
  }
  const run = (engine: Engine) =>
    withCleanup((t) => simulate(t, {
      engine,
      flavor: 'normal',
      paid,
      ...(engine.kind === 'llm' && {
        onHour: (hour: number, line: string) => console.error(`[${String(hour).padStart(2, '0')}:00] ${line}`),
      }),
    }))
  const [optimized, naive] = await Promise.all([run(primary.engine), run(offline('naive'))])

  console.log(summary(primary.label, optimized))
  console.log(summary('立即归集（对照）', naive))
  const eth = (wei: bigint) => (Number(wei) / 1e18).toFixed(6)
  const saved = 100 - (Number(optimized.audit.feesWei) / Number(naive.audit.feesWei)) * 100
  console.log(`\n手续费：${eth(optimized.audit.feesWei)} ETH 对 ${eth(naive.audit.feesWei)} ETH，节省 ${saved.toFixed(1)}%；SLA 降级 ${optimized.audit.degraded.length} 对 ${naive.audit.degraded.length}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main()
}
