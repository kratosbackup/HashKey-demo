/** 命令行入口的清理包装：正常结束、抛错或 Ctrl-C 都会把子进程与临时目录收干净；并发作用域共享同一组信号处理器。 */
const active = new Set<() => void>()
let installed = false

function drainAndExit(code: number): void {
  const fns = [...active]
  active.clear()
  for (const fn of fns) {
    try {
      fn()
    } catch {
      // 单个作用域清理失败不影响其余作用域（如并发 Anvil 实例）释放
    }
  }
  process.exit(code)
}

function ensureHandlers(): void {
  if (installed) return
  installed = true
  process.on('SIGINT', () => drainAndExit(130))
  process.on('SIGTERM', () => drainAndExit(143))
}

export async function withCleanup<T>(fn: (t: { after: (cb: () => void) => void }) => Promise<T>): Promise<T> {
  const cleanups: (() => void)[] = []
  let done = false
  const run = () => {
    if (done) return
    done = true
    active.delete(run)
    for (const cb of cleanups.reverse()) {
      try {
        cb()
      } catch {
        // 清理阶段不覆盖主异常
      }
    }
  }
  ensureHandlers()
  active.add(run)
  try {
    return await fn({ after: (cb) => void cleanups.push(cb) })
  } finally {
    run()
  }
}
