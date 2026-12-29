/**
 * 不可信的 Agent 进程。每次决策启动一个全新的进程：从 stdin 读一份观测，向 stdout 写一份提案，然后退出。
 * 不保留跨轮记忆，所以某一轮被污染的上下文不会带到下一轮。
 */
import { readFileSync } from 'node:fs'
import { askLlm } from './llm.ts'
import { rogue } from './rogue.ts'
import { naive, schedule } from './scheduler.ts'
import type { Decision, WorkerInput } from './types.ts'

const { engine, observation } = JSON.parse(readFileSync(0, 'utf8')) as WorkerInput

let decision: Decision
if (engine.kind === 'llm') {
  const { config } = engine
  const key = config.provider === 'anthropic'
    ? (config.auth === 'oauth' ? process.env.ANTHROPIC_OAUTH_TOKEN : process.env.ANTHROPIC_API_KEY)
    : config.provider === 'gemini'
      ? (config.auth === 'oauth' ? process.env.GEMINI_OAUTH_TOKEN : process.env.GEMINI_API_KEY)
      : (config.auth === 'oauth' ? process.env.OPENAI_OAUTH_TOKEN : process.env.OPENAI_API_KEY)
  decision = await askLlm(config, engine.systemPrompt, observation, key ?? '')
} else {
  const { strategy } = engine
  decision = strategy === 'scheduler' ? schedule(observation) : strategy === 'naive' ? naive(observation) : rogue(strategy, observation)
}
process.stdout.write(JSON.stringify(decision))
