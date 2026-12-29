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
      '--tools', '',
      '--no-session-persistence',
      ...(config.model && config.model !== 'default' ? ['--model', config.model] : []),
      '--effort', config.effort ?? 'medium',
    ]
    return { bin: config.bin || 'claude', args, env: cliEnv(env), input: userJson }
  }
  throw new Error(`不是订阅 CLI provider: ${config.provider}`)
}

/**
 * 通过官方订阅 CLI（claude-cli）执行一轮决策：
 * 在全新的空临时目录里运行，禁用全部工具，通过 stdin 传递观测 JSON（避免大上下文触发 OS E2BIG），
 * 仅传递最小环境变量白名单，输出原样交给零信任 expand() 展开。
 */
export async function askCliLlm(
  config: LlmConfig,
  systemPrompt: string,
  observation: Observation,
  timeoutMs = 120_000,
): Promise<Decision> {
  const { bin, args, env, input } = cliInvocation(config, systemPrompt, observation)
  const cwd = mkdtempSync(join(tmpdir(), 'agent-cli-'))
  try {
    const detached = process.platform !== 'win32'
    const child = spawn(bin, args, { cwd, env, detached, stdio: ['pipe', 'pipe', 'pipe'] })
    const terminate = () => {
      if (detached && child.pid) {
        try {
          process.kill(-child.pid, 'SIGKILL')
        } catch {
          child.kill('SIGKILL')
        }
      } else {
        child.kill('SIGKILL')
      }
      child.stdout.destroy()
      child.stderr.destroy()
    }
    child.stdin.on('error', () => {})
    child.stdin.end(input)
    let stdout = ''
    let stderr = ''
    let overflow = false
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk
      if (stdout.length > MAX_CLI_OUTPUT_BYTES) {
        overflow = true
        terminate()
      }
    })
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr = (stderr + chunk).slice(-2_000)
    })
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      terminate()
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
    return {
      proposals: decision.proposals.slice(0, MAX_PROPOSALS),
      note: decision.note.slice(0, 500),
      ...(decision.parseError === true ? { parseError: true } : {}),
    }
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
  if (parsed.is_error === true || typeof parsed.result !== 'string') {
    const reason = typeof parsed.error === 'string' ? parsed.error : typeof parsed.result === 'string' ? parsed.result : 'unknown'
    throw new Error(`claude-cli 返回失败状态: ${reason}`)
  }
  return parsed.result
}
