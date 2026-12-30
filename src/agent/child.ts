import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export interface ChildOptions {
  bin: string
  args: string[]
  env: Record<string, string>
  input: string
  /** 省略时在全新的空临时目录里运行，结束后删除。 */
  cwd?: string
  timeoutMs: number
  maxOutput: number
  /** 中止时立即杀掉子进程，并抛出中止原因。 */
  signal?: AbortSignal | undefined
}

export interface ChildResult { code: number | null; stdout: string; stderr: string; stopped: 'timeout' | 'overflow' | null }

/** 仍在运行的子进程各自的清理函数。 */
const running = new Set<() => void>()

/**
 * 运行一个不可信的子进程，直到它退出、超时、输出超限或被中止。
 * 它自成一个进程组，终止时整组一起杀掉：包装脚本派生的子进程否则会占住管道，或在父进程退出后继续运行。
 * 本进程无论从哪里退出（process.exit 也算），都会先收掉仍在运行的子进程与它们的临时目录。
 */
export async function runChild({ bin, args, env, input, cwd, timeoutMs, maxOutput, signal }: ChildOptions): Promise<ChildResult> {
  signal?.throwIfAborted()
  const dir = cwd ?? mkdtempSync(join(tmpdir(), 'agent-cli-'))
  let kill = () => {}
  const cleanup = () => {
    kill()
    if (cwd === undefined) rmSync(dir, { recursive: true, force: true })
  }
  if (running.size === 0) process.on('exit', killAll)
  running.add(cleanup)
  const result: ChildResult = { code: null, stdout: '', stderr: '', stopped: null }
  let timer: NodeJS.Timeout | undefined
  const abort = () => kill()
  try {
    const child = spawn(bin, args, { cwd: dir, env, detached: true, stdio: ['pipe', 'pipe', 'pipe'] })
    kill = () => {
      if (child.pid === undefined) return
      try {
        process.kill(-child.pid, 'SIGKILL')
      } catch {
        child.kill('SIGKILL') // 整组都已退出
      }
      child.stdout.destroy()
      child.stderr.destroy()
    }
    const stop = (why: ChildResult['stopped']) => {
      result.stopped ??= why
      kill()
    }
    timer = setTimeout(stop, timeoutMs, 'timeout')
    signal?.addEventListener('abort', abort, { once: true })
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      result.stdout += chunk
      if (result.stdout.length > maxOutput) stop('overflow')
    })
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => { result.stderr = (result.stderr + chunk).slice(-2_000) })
    child.stdin.on('error', () => {})
    child.stdin.end(input)
    result.code = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', abort)
    running.delete(cleanup)
    if (running.size === 0) process.off('exit', killAll)
    cleanup()
  }
  signal?.throwIfAborted()
  return result
}

function killAll(): void {
  for (const cleanup of running) cleanup()
}
