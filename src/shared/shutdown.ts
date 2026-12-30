/** 收到停止信号后，给正在进行的一轮多少时间收尾。 */
const GRACE_MS = 5_000

/**
 * 收到 SIGINT / SIGTERM 时中止返回的 signal，让主循环收尾后自行退出。
 * 一轮可能卡在失联的节点上很久，所以到时仍未退出、或再次收到信号，就直接退出：每一步都先落盘再执行，任何时刻停下都能恢复。
 */
export function stopOnSignal(): AbortSignal {
  const stop = new AbortController()
  const exit = () => process.exit(0)
  const onSignal = () => {
    if (stop.signal.aborted) exit()
    stop.abort()
    setTimeout(exit, GRACE_MS).unref()
  }
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, onSignal)
  return stop.signal
}
