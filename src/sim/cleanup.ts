/** 在测试框架之外复用 harness：收集清理动作，正常结束、出错或 Ctrl-C 时都会执行。 */
export async function withCleanup<T>(fn: (t: { after: (cleanup: () => void) => void }) => Promise<T>): Promise<T> {
  const cleanups: (() => void)[] = []
  const run = () => { for (const cleanup of cleanups.splice(0)) cleanup() }
  const interrupted = () => {
    run()
    process.exit(130)
  }
  process.once('SIGINT', interrupted)
  try {
    return await fn({ after: (cleanup) => void cleanups.unshift(cleanup) })
  } finally {
    process.off('SIGINT', interrupted)
    run()
  }
}
