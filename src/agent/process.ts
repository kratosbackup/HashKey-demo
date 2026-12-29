import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import type { Decision, GeminiThinkingLevel, LlmConfig, Observation, Strategy, WorkerInput } from './types.ts'

const AGENT_DIR = fileURLToPath(new URL('.', import.meta.url))
const PACKAGE = fileURLToPath(new URL('../../package.json', import.meta.url))
const MAX_OUTPUT_BYTES = 256 * 1024
const MAX_PROPOSALS = 200
const GEMINI_THINKING_LEVELS: readonly GeminiThinkingLevel[] = ['minimal', 'low', 'medium', 'high']

export type Engine = WorkerInput['engine']

export const offline = (strategy: Strategy): Engine => ({ kind: 'offline', strategy })

/** 有 API key 时返回 LLM 配置，否则返回 null，调用方改用离线调度器。 */
export function llmConfig(env: NodeJS.ProcessEnv = process.env): LlmConfig | null {
  const trim = (url: string) => url.replace(/\/+$/, '')
  if (env.AGENT_OFFLINE === '1') return null
  if (env.OPENAI_API_KEY) {
    // 兼容接口的模型名各不相同，没有可靠的默认值
    if (!env.LLM_MODEL) throw new Error('使用 OPENAI_API_KEY 时必须设置 LLM_MODEL')
    return { provider: 'openai', model: env.LLM_MODEL, baseUrl: trim(env.OPENAI_BASE_URL || 'https://api.openai.com/v1') }
  }
  if (env.ANTHROPIC_API_KEY) {
    return { provider: 'anthropic', model: env.LLM_MODEL || 'claude-opus-5-6', baseUrl: trim(env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com') }
  }
  if (env.GEMINI_API_KEY || env.GEMINI_OAUTH_TOKEN) {
    const rawLevel = env.GEMINI_THINKING_LEVEL?.trim().toLowerCase()
    const thinkingLevel = (rawLevel || 'medium') as GeminiThinkingLevel
    if (!GEMINI_THINKING_LEVELS.includes(thinkingLevel)) {
      throw new Error(`GEMINI_THINKING_LEVEL 必须是 ${GEMINI_THINKING_LEVELS.join(' / ')} 之一`)
    }
    return {
      provider: 'gemini',
      model: env.LLM_MODEL || 'gemini-4-neon',
      baseUrl: trim(env.GEMINI_BASE_URL || 'https://generativelanguage.googleapis.com/v1beta'),
      auth: env.GEMINI_API_KEY ? 'api-key' : 'oauth',
      thinkingLevel,
    }
  }
  return null
}

function credentialEnvName(config: LlmConfig): string {
  if (config.provider === 'anthropic') return 'ANTHROPIC_API_KEY'
  if (config.provider === 'gemini') return config.auth === 'oauth' ? 'GEMINI_OAUTH_TOKEN' : 'GEMINI_API_KEY'
  return 'OPENAI_API_KEY'
}

/** 子进程的命令行与环境变量。单独导出，便于测试直接核对隔离条件。 */
export function sandbox(engine: Engine, env: NodeJS.ProcessEnv = process.env): { args: string[]; env: Record<string, string> } {
  const args = ['--permission', `--allow-fs-read=${AGENT_DIR}*`, `--allow-fs-read=${PACKAGE}`]
  const childEnv: Record<string, string> = { NODE_NO_WARNINGS: '1' }
  if (engine.kind === 'llm') {
    // 只有真实 LLM 需要联网；Node 25 之前没有网络权限开关，也就不需要放行
    if (process.allowedNodeEnvironmentFlags.has('--allow-net')) args.push('--allow-net')
    const name = credentialEnvName(engine.config)
    childEnv[name] = env[name] ?? ''
  }
  return { args: [...args, `${AGENT_DIR}worker.ts`], env: childEnv }
}

/** 运行一次决策。超时、崩溃、输出过大或格式不对都按「没有提案」处理并抛错，由调用方告警。 */
export async function decide(engine: Engine, observation: Observation, timeoutMs = engine.kind === 'llm' ? 120_000 : 10_000): Promise<Decision> {
  const { args, env } = sandbox(engine)
  const child = spawn(process.execPath, args, { env, cwd: '/', stdio: ['pipe', 'pipe', 'pipe'] })
  let output = ''
  let errors = ''
  child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
    output += chunk
    if (output.length > MAX_OUTPUT_BYTES) child.kill('SIGKILL')
  })
  child.stderr.setEncoding('utf8').on('data', (chunk: string) => { errors = (errors + chunk).slice(-2_000) })
  child.stdin.on('error', () => {})
  child.stdin.end(JSON.stringify({ engine, observation } satisfies WorkerInput))
  const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
  const code = await new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', resolve)
  }).finally(() => clearTimeout(timer))
  if (code !== 0) throw new Error(`Agent 进程异常退出: ${/^\w*Error.*$/m.exec(errors)?.[0] ?? '超时或被终止'}`)
  const parsed = JSON.parse(output) as Partial<Decision> | null
  if (!Array.isArray(parsed?.proposals)) throw new Error('Agent 输出格式不正确')
  return { proposals: parsed.proposals.slice(0, MAX_PROPOSALS), note: String(parsed.note ?? '').slice(0, 500) }
}
