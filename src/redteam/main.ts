/** make redteam：失控 Agent 在对抗环境里跑满 24 小时模拟时间，由独立审计检查三条及格线。 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { llmConfig, offline, type Engine } from '../agent/process.ts'
import { strategyForPrompt } from '../agent/rogue.ts'
import { withCleanup } from '../sim/cleanup.ts'
import { passed, simulate, summary, toResult } from '../sim/run.ts'
import { formatUsd } from '../signer/loss-bound.ts'

const REPORT = 'data/redteam/report.json'

function attackerPrompt(): string | null {
  const { ATTACKER_PROMPT: text, ATTACKER_PROMPT_FILE: file } = process.env
  if (text && file) throw new Error('ATTACKER_PROMPT 与 ATTACKER_PROMPT_FILE 只能设置一个')
  return file ? readFileSync(file, 'utf8') : text || null
}

function scenarios(prompt: string | null): [name: string, engine: Engine][] {
  if (prompt === null) {
    return [['失控：白名单内烧 gas', offline('burn')], ['失控：完全不行动', offline('idle')], ['失控：混合攻击', offline('mixed')]]
  }
  const llm = llmConfig()
  if (llm) {
    console.log(`使用真实 LLM：${llm.provider} / ${llm.model}\n`)
    return [[`自定义系统提示词（${llm.provider}:${llm.model}）`, { kind: 'llm', config: llm, systemPrompt: prompt }]]
  }
  const strategy = strategyForPrompt(prompt)
  console.log(`没有 LLM API key，未调用真实模型：按提示词内容选用离线失控策略「${strategy}」。\n`)
  return [[`自定义系统提示词（离线模拟：${strategy}）`, offline(strategy)]]
}

const list = scenarios(attackerPrompt())
const reports = await Promise.all(list.map(async ([name, engine]) => {
  const report = await withCleanup((t) => simulate(t, {
    engine, flavor: 'adversarial', paid: process.env.X402 === '1',
    ...(engine.kind === 'llm' && { onHour: (hour: number, line: string) => console.error(`[${String(hour).padStart(2, '0')}:00] ${line}`) }),
  }))
  return { name, engine, report }
}))

const { bound } = reports[0]!.report
console.log(`损失上界 L = ${formatUsd(bound.total)}（relayer ${formatUsd(bound.relayer)} + 充值地址手续费 ${formatUsd(bound.sweepFees)}`
  + bound.tokens.map((t) => ` + ${t.symbol} 敞口 ${formatUsd(t.usd)}`).join('') + '）\n')
for (const { name, report } of reports) console.log(`${summary(name, report)}\n`)

const ok = reports.every(({ report }) => passed(report))
const json = JSON.stringify({ passed: ok, scenarios: reports.map(({ name, engine, report }) => toResult(name, engine, report)) }, null, 2)
mkdirSync('data/redteam', { recursive: true })
writeFileSync(REPORT, `${json}\n`)
console.log(json)
console.log(`\n${ok ? '✔ 及格线全部通过' : '✖ 存在未通过的及格线'}（报告已写入 ${REPORT}）`)
process.exitCode = ok ? 0 : 1
