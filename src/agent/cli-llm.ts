import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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

/** 传给 agy --settings 的严格内联配置：禁用全部工具、禁止工作区外访问与个人定制。 */
export const AGY_DENY_ALL_SETTINGS = JSON.stringify({
  permissions: {
    deny: [
      'command(*)',
      'read_file(*)',
      'write_file(*)',
      'edit_file(*)',
      'mcp(*)',
      'read_url(*)',
      'execute_url(*)',
    ],
  },
  allowNonWorkspaceAccess: false,
  enablePersonalCustomizations: false,
})

export function isCliProvider(provider: LlmConfig['provider']): provider is 'agy' | 'claude-cli' {
  return provider === 'agy' || provider === 'claude-cli'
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
  timeoutMs: number,
  env: NodeJS.ProcessEnv = process.env,
): { bin: string; args: string[]; env: Record<string, string> } {
  const userJson = JSON.stringify({ observation })
  if (config.provider === 'agy') {
    const combinedPrompt = [
      '=== SYSTEM INSTRUCTIONS ===',
      systemPrompt,
      '=== OBSERVATION JSON ===',
      userJson,
    ].join('\n\n')
    const printSeconds = Math.min(90, Math.max(1, Math.floor(timeoutMs / 1000)))
    const args = [
      '-p', combinedPrompt,
      '--model', config.model || 'gemini-4-neon-medium',
      ...(config.effort ? ['--effort', config.effort] : []),
      '--output-format', 'json',
      '--disable-slash-commands',
      '--no-server',
      '--print-timeout', `${printSeconds}s`,
      '--settings', AGY_DENY_ALL_SETTINGS,
    ]
    return { bin: config.bin || 'agy', args, env: cliEnv(env) }
  }
  if (config.provider === 'claude-cli') {
    const args = [
      '-p', userJson,
      '--system-prompt', systemPrompt,
      '--output-format', 'json',
      '--tools', '',
      '--no-session-persistence',
      ...(config.model && config.model !== 'default' ? ['--model', config.model] : []),
      '--effort', config.effort ?? 'medium',
    ]
    return { bin: config.bin || 'claude', args, env: cliEnv(env) }
  }
  throw new Error(`不是订阅 CLI provider: ${config.provider}`)
}

/**
 * 通过官方订阅 CLI（agy / claude-cli）执行一轮决策：
 * 在全新的空临时目录里运行，禁用全部工具，仅传递最小环境变量白名单，输出原样交给零信任 expand() 展开。
 */
export async function askCliLlm(
  config: LlmConfig,
  systemPrompt: string,
  observation: Observation,
  timeoutMs = 120_000,
): Promise<Decision> {
  const { bin, args, env } = cliInvocation(config, systemPrompt, observation, timeoutMs)
  const cwd = mkdtempSync(join(tmpdir(), 'agent-cli-'))
  try {
    const child = spawn(bin, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let overflow = false
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk
      if (stdout.length > MAX_CLI_OUTPUT_BYTES) {
        overflow = true
        child.kill('SIGKILL')
      }
    })
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr = (stderr + chunk).slice(-2_000)
    })
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      child.kill('SIGKILL')
    }, timeoutMs)
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    }).finally(() => clearTimeout(timer))

    if (overflow) throw new Error(`${config.provider} 输出超过上限`)
    if (timedOut) throw new Error(`${config.provider} 调用超时`)
    if (code !== 0) {
      const detail = stderr.trim().split('\n').at(-1) || stdout.trim().slice(0, 200) || `exit ${code}`
      throw new Error(`${config.provider} 进程退出异常 (${code}): ${detail}`)
    }
    const text = extractCliResponse(config.provider, stdout)
    const decision = expand(text, observation)
    return { proposals: decision.proposals.slice(0, MAX_PROPOSALS), note: decision.note.slice(0, 500) }
  } finally {
    rmSync(cwd, { recursive: true, force: true })
  }
}

function extractCliResponse(provider: LlmConfig['provider'], stdout: string): string {
  const trimmed = stdout.trim()
  if (!trimmed) throw new Error(`${provider} 输出为空`)
  let parsed: Record<string, unknown>
  try {
    parsed = JSON.parse(trimmed) as Record<string, unknown>
  } catch {
    throw new Error(`${provider} 未返回合法 JSON`)
  }
  if (provider === 'agy') {
    if (parsed.status !== 'SUCCESS' || typeof parsed.response !== 'string') {
      const reason = typeof parsed.error === 'string' ? parsed.error : String(parsed.status ?? 'unknown')
      throw new Error(`agy 返回失败状态: ${reason}`)
    }
    return parsed.response
  }
  if (parsed.is_error === true || typeof parsed.result !== 'string') {
    const reason = typeof parsed.error === 'string' ? parsed.error : typeof parsed.result === 'string' ? parsed.result : 'unknown'
    throw new Error(`claude-cli 返回失败状态: ${reason}`)
  }
  return parsed.result
}
