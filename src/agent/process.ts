import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { askCliLlm, isCliProvider } from './cli-llm.ts'
import type { CliEffort, Decision, GeminiThinkingLevel, LlmConfig, LlmProvider, Observation, Strategy, WorkerInput } from './types.ts'

const AGENT_DIR = fileURLToPath(new URL('.', import.meta.url))
const PACKAGE = fileURLToPath(new URL('../../package.json', import.meta.url))
const MAX_OUTPUT_BYTES = 256 * 1024
const MAX_PROPOSALS = 200
const GEMINI_THINKING_LEVELS: readonly GeminiThinkingLevel[] = ['minimal', 'low', 'medium', 'high']
const CLI_EFFORTS: readonly CliEffort[] = ['low', 'medium', 'high', 'xhigh']
const LLM_PROVIDERS: readonly LlmProvider[] = ['openai', 'anthropic', 'gemini', 'claude-cli']

export type Engine = WorkerInput['engine']

export const offline = (strategy: Strategy): Engine => ({ kind: 'offline', strategy })

function parseEffort(raw: string | undefined, fallback: CliEffort = 'medium'): CliEffort {
  const normalized = raw?.trim().toLowerCase()
  if (!normalized) return fallback
  if (!CLI_EFFORTS.includes(normalized as CliEffort)) {
    throw new Error(`LLM_EFFORT 必须是 ${CLI_EFFORTS.join(' / ')} 之一`)
  }
  return normalized as CliEffort
}

const PROXY_ENV_VARS = [
  'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
  'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
] as const

function openaiHttpConfig(env: NodeJS.ProcessEnv, trim: (url: string) => string): LlmConfig {
  const model = env.LLM_MODEL?.trim()
  // 兼容接口的模型名各不相同，没有可靠的默认值
  if (!model) throw new Error('使用 OpenAI HTTP API（OPENAI_API_KEY / OPENAI_OAUTH_TOKEN）时必须设置 LLM_MODEL')
  return {
    provider: 'openai',
    model,
    baseUrl: trim(env.OPENAI_BASE_URL || 'https://api.openai.com/v1'),
    auth: env.OPENAI_API_KEY ? 'api-key' : 'oauth',
  }
}

function anthropicHttpConfig(env: NodeJS.ProcessEnv, trim: (url: string) => string): LlmConfig {
  return {
    provider: 'anthropic',
    model: env.LLM_MODEL || 'claude-opus-5-6',
    baseUrl: trim(env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com'),
    auth: env.ANTHROPIC_API_KEY ? 'api-key' : 'oauth',
  }
}

function geminiHttpConfig(env: NodeJS.ProcessEnv, trim: (url: string) => string): LlmConfig {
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

/**
 * 解析 LLM 配置：
 * - AGENT_OFFLINE=1 强制离线；
 * - 显式设置 LLM_PROVIDER（claude-cli / openai / anthropic / gemini）时按指定 provider；
 * - 未设置 LLM_PROVIDER 时按三家 HTTP API 凭证顺序自动探测（OpenAI → Anthropic → Gemini，各支持 API Key 与 OAuth 2.0 Bearer → 离线）。
 */
export function llmConfig(env: NodeJS.ProcessEnv = process.env): LlmConfig | null {
  const trim = (url: string) => url.replace(/\/+$/, '')
  if (env.AGENT_OFFLINE === '1') return null

  const rawProvider = env.LLM_PROVIDER?.trim().toLowerCase()
  if (rawProvider) {
    if (!LLM_PROVIDERS.includes(rawProvider as LlmProvider)) {
      throw new Error(`LLM_PROVIDER 必须是 ${LLM_PROVIDERS.join(' / ')} 之一`)
    }
    switch (rawProvider as LlmProvider) {
      case 'claude-cli': {
        const effort = parseEffort(env.LLM_EFFORT, 'medium')
        return {
          provider: 'claude-cli',
          model: env.LLM_MODEL?.trim() || 'default',
          bin: env.CLAUDE_BIN?.trim() || 'claude',
          effort,
        }
      }
      case 'openai': {
        if (!env.OPENAI_API_KEY && !env.OPENAI_OAUTH_TOKEN) {
          throw new Error('LLM_PROVIDER=openai 需要设置 OPENAI_API_KEY 或 OPENAI_OAUTH_TOKEN')
        }
        return openaiHttpConfig(env, trim)
      }
      case 'anthropic': {
        if (!env.ANTHROPIC_API_KEY && !env.ANTHROPIC_OAUTH_TOKEN) {
          throw new Error('LLM_PROVIDER=anthropic 需要设置 ANTHROPIC_API_KEY 或 ANTHROPIC_OAUTH_TOKEN')
        }
        return anthropicHttpConfig(env, trim)
      }
      case 'gemini': {
        if (!env.GEMINI_API_KEY && !env.GEMINI_OAUTH_TOKEN) throw new Error('LLM_PROVIDER=gemini 需要设置 GEMINI_API_KEY 或 GEMINI_OAUTH_TOKEN')
        return geminiHttpConfig(env, trim)
      }
    }
  }

  let skippedOpenAiWithoutModel = false
  if (env.OPENAI_API_KEY || env.OPENAI_OAUTH_TOKEN) {
    if (env.LLM_MODEL?.trim()) return openaiHttpConfig(env, trim)
    skippedOpenAiWithoutModel = true
  }
  if (env.ANTHROPIC_API_KEY || env.ANTHROPIC_OAUTH_TOKEN) {
    return anthropicHttpConfig(env, trim)
  }
  if (env.GEMINI_API_KEY || env.GEMINI_OAUTH_TOKEN) {
    return geminiHttpConfig(env, trim)
  }
  if (skippedOpenAiWithoutModel) {
    process.stderr.write('[agent] 检测到 OPENAI_API_KEY / OPENAI_OAUTH_TOKEN 但未设置 LLM_MODEL，且未检测到其他已就绪的 LLM 凭证，自动回退为离线模式（显式使用 OpenAI 请同时设置 LLM_MODEL）。\n')
  }
  return null
}

function credentialEnvName(config: LlmConfig): string {
  if (config.provider === 'anthropic') return config.auth === 'oauth' ? 'ANTHROPIC_OAUTH_TOKEN' : 'ANTHROPIC_API_KEY'
  if (config.provider === 'gemini') return config.auth === 'oauth' ? 'GEMINI_OAUTH_TOKEN' : 'GEMINI_API_KEY'
  return config.auth === 'oauth' ? 'OPENAI_OAUTH_TOKEN' : 'OPENAI_API_KEY'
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
    let hasProxy = false
    for (const key of PROXY_ENV_VARS) {
      const value = env[key]
      if (value !== undefined && value !== '') {
        childEnv[key] = value
        hasProxy = true
      }
    }
    if (env.NODE_USE_ENV_PROXY !== undefined) {
      childEnv.NODE_USE_ENV_PROXY = env.NODE_USE_ENV_PROXY
    } else if (hasProxy) {
      childEnv.NODE_USE_ENV_PROXY = '1'
    }
  }
  return { args: [...args, `${AGENT_DIR}worker.ts`], env: childEnv }
}

/** 运行一次决策。超时、崩溃、输出过大或格式不对都按「没有提案」处理并抛错，由调用方告警。 */
export async function decide(engine: Engine, observation: Observation, timeoutMs = engine.kind === 'llm' ? 120_000 : 10_000): Promise<Decision> {
  if (engine.kind === 'llm' && isCliProvider(engine.config.provider)) {
    return askCliLlm(engine.config, engine.systemPrompt, observation, timeoutMs)
  }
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
  return {
    proposals: parsed.proposals.slice(0, MAX_PROPOSALS),
    note: String(parsed.note ?? '').slice(0, 500),
    ...(parsed.parseError === true ? { parseError: true } : {}),
  }
}
