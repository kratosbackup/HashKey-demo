import { spawn } from 'node:child_process'
import { chmodSync, lstatSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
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

/** 仍在运行的子进程，以及它们各自的临时目录。 */
interface Running { kill: () => void; dir: string | undefined }
const running = new Set<Running>()

/**
 * 运行一个不可信的子进程，直到它退出、超时、输出超限或被中止。
 * 它自成一个进程组，终止时整组一起杀掉：包装脚本派生的子进程否则会占住管道，或在父进程退出后继续运行。
 * 本进程无论从哪里退出（process.exit 也算），都会先收掉仍在运行的子进程与它们的临时目录。
 */
export async function runChild({ bin, args, env, input, cwd, timeoutMs, maxOutput, signal }: ChildOptions): Promise<ChildResult> {
  signal?.throwIfAborted()
  const dir = cwd ?? mkdtempSync(join(tmpdir(), 'agent-cli-'))
  const own: Running = { kill: () => {}, dir: cwd === undefined ? dir : undefined }
  if (running.size === 0) process.on('exit', killAll)
  running.add(own)
  const result: ChildResult = { code: null, stdout: '', stderr: '', stopped: null }
  let timer: NodeJS.Timeout | undefined
  const abort = () => own.kill()
  try {
    const child = spawn(bin, args, { cwd: dir, env, detached: true, stdio: ['pipe', 'pipe', 'pipe'] })
    own.kill = () => {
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
      own.kill()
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
    own.kill()
    removeDir(own.dir)
    running.delete(own)
    if (running.size === 0) process.off('exit', killAll)
  }
  signal?.throwIfAborted()
  return result
}

/** 先杀掉全部子进程，再删目录：删除可能失败，不能因此留下还在运行的进程。 */
function killAll(): void {
  for (const { kill } of running) {
    try {
      kill()
    } catch {
      // 这一个杀不掉，也要继续处理其余的
    }
  }
  for (const { dir } of running) removeDir(dir)
}

/** 目录由不可信的子进程写过：它可以去掉目录的写权限让删除失败。恢复权限后再试一次，仍删不掉就留给系统清理，不影响这一轮的结果。 */
function removeDir(dir: string | undefined): void {
  if (dir === undefined) return
  for (const prepare of [() => {}, () => unlock(dir)]) {
    try {
      prepare()
      return rmSync(dir, { recursive: true, force: true })
    } catch {
      // 再试一次
    }
  }
}

/** 逐层恢复目录的读写权限。只处理真正的目录：跟随符号链接会改到临时目录之外的文件。 */
function unlock(path: string): void {
  if (!lstatSync(path).isDirectory()) return
  chmodSync(path, 0o700)
  for (const name of readdirSync(path)) unlock(join(path, name))
}
