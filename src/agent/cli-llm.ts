import { runChild } from './child.ts'
import { expand } from './llm.ts'
import type { Decision, LlmConfig, Observation } from './types.ts'

const MAX_CLI_OUTPUT_BYTES = 1024 * 1024
const MAX_PROPOSALS = 200

/** 订阅 CLI 子进程允许继承的最小环境变量白名单，严禁透传任何钱包/密钥/API Key 变量。 */
const CLI_ENV_WHITELIST = [
  'PATH', 'HOME', 'USER', 'LANG', 'LC_ALL', 'TMPDIR',
  'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
  'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
] as const

export function isCliProvider(provider: LlmConfig['provider']): provider is 'claude-cli' {
  return provider === 'claude-cli'
}

export function cliEnv(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const clean: Record<string, string> = {}
  for (const key of CLI_ENV_WHITELIST) {
    const value = env[key]
    if (value !== undefined) clean[key] = value
  }
  return clean
}

export function cliInvocation(
  config: LlmConfig,
  systemPrompt: string,
  observation: Observation,
  env: NodeJS.ProcessEnv = process.env,
): { bin: string; args: string[]; env: Record<string, string>; input: string } {
  const userJson = JSON.stringify({ observation })
  if (config.provider === 'claude-cli') {
    const args = [
      '-p',
      `--system-prompt=${systemPrompt}`,
      '--output-format', 'json',
      // 提示词里混有外部文本：除内置工具外，本机配置的 MCP 服务、技能、钩子与项目设置也一律不加载
      '--tools', '',
      '--strict-mcp-config',
      '--disallowed-tools', 'mcp__*',
      '--setting-sources', '',
      '--disable-slash-commands',
      '--no-session-persistence',
      ...(config.model && config.model !== 'default' ? [`--model=${config.model}`] : []),
      '--effort', config.effort ?? 'medium',
    ]
    return { bin: config.bin || 'claude', args, env: cliEnv(env), input: userJson }
  }
  throw new Error(`不是订阅 CLI provider: ${config.provider}`)
}

/**
 * 通过官方订阅 CLI（claude-cli）执行一轮决策：
 * 在全新的空临时目录里运行，禁用全部工具、MCP 服务与本机设置，通过 stdin 传递观测 JSON（避免大上下文触发 OS E2BIG），
 * 仅传递最小环境变量白名单，输出原样交给零信任 expand() 展开。
 */
export async function askCliLlm(
  config: LlmConfig,
  systemPrompt: string,
  observation: Observation,
  timeoutMs = 120_000,
  signal?: AbortSignal,
): Promise<Decision> {
  const { code, stdout, stderr, stopped } = await runChild({
    ...cliInvocation(config, systemPrompt, observation), timeoutMs, maxOutput: MAX_CLI_OUTPUT_BYTES, signal,
  })
  if (stopped === 'overflow') throw new Error(`${config.provider} 输出超过上限`)
  if (stopped === 'timeout') throw new Error(`${config.provider} 调用超时`)
  if (code !== 0) {
    const detail = stderr.trim().split('\n').at(-1) || stdout.trim().slice(0, 200) || `exit ${code}`
    throw new Error(`${config.provider} 进程退出异常 (${code}): ${detail}`)
  }
  const decision = expand(extractCliResponse(config.provider, stdout), observation)
  return {
    proposals: decision.proposals.slice(0, MAX_PROPOSALS),
    note: decision.note.slice(0, 500),
    ...(decision.parseError === true ? { parseError: true } : {}),
  }
}

function extractCliResponse(provider: LlmConfig['provider'], stdout: string): string {
  const trimmed = stdout.trim()
  if (!trimmed) throw new Error(`${provider} 输出为空`)
  let parsed: Record<string, unknown> | null
  try {
    parsed = JSON.parse(trimmed) as Record<string, unknown> | null
  } catch {
    throw new Error(`${provider} 未返回合法 JSON`)
  }
  if (!parsed || typeof parsed !== 'object') throw new Error(`${provider} 未返回 JSON 对象`)
  if (parsed.is_error === true || typeof parsed.result !== 'string') {
    const reason = typeof parsed.error === 'string' ? parsed.error : typeof parsed.result === 'string' ? parsed.result : 'unknown'
    throw new Error(`claude-cli 返回失败状态: ${reason}`)
  }
  return parsed.result
}
