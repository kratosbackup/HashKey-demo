import { readFileSync } from 'node:fs'
import { z } from 'zod'

/** 各入口对外部输入的统一处理：出错时只说是哪个参数、哪里不对，绝不回显内容或路径——有人会把密钥填错地方。 */

/** setTimeout 超过 2^31-1 毫秒会立即触发，把轮询变成空转；一天已远大于任何合理的间隔。 */
const MAX_INTERVAL_MS = 86_400_000

export const intervalMs = (min: number) => z.coerce.number().int().min(min).max(MAX_INTERVAL_MS)

export function checked<T extends z.ZodType>(schema: T, value: unknown, what: string): z.infer<T> {
  const parsed = schema.safeParse(value)
  if (!parsed.success) throw new Error(`${what}:\n${z.prettifyError(parsed.error)}`)
  return parsed.data
}

/** 读取并校验命令行参数指定的 JSON 文件。JSON.parse 的报错会带上文件开头的几个字符，不能原样抛出。 */
export function readJsonFile<T extends z.ZodType>(path: string, option: string, schema: T): z.infer<T> {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    throw new Error(`无法读取 ${option} 指定的文件: ${(err as NodeJS.ErrnoException).code ?? '未知原因'}`)
  }
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    throw new Error(`${option} 指定的文件不是合法 JSON`)
  }
  return checked(schema, json, `${option} 指定的文件内容错误`)
}
