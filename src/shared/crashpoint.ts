import { writeSync } from 'node:fs'

/**
 * 崩溃测试用：到达 CRASHPOINT 指定的位置时打印标记并原地冻结，由测试进程从外部发送真实的 kill -9。
 * 它只会让进程停住，不改变任何业务逻辑。
 */
export function crashpoint(name: string): void {
  if (process.env.CRASHPOINT !== name) return
  writeSync(2, `CRASHPOINT ${name}\n`)
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0)
}
