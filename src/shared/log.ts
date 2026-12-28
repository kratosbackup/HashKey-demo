import { BaseError } from 'viem'

type Fields = Record<string, unknown>

/** bigint 安全的 JSON。 */
export function toJson(value: unknown, indent?: number): string {
  return JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v), indent)
}

function emit(level: 'info' | 'warn' | 'error', msg: string, fields: Fields = {}): void {
  if (process.env.LOG_LEVEL === 'silent') return
  process.stderr.write(`${toJson({ time: new Date().toISOString(), level, msg, ...fields })}\n`)
}

export const log = {
  info: (msg: string, fields?: Fields) => emit('info', msg, fields),
  warn: (msg: string, fields?: Fields) => emit('warn', msg, fields),
}

const ALERT_INTERVAL_MS = 60_000
const alerts = new Map<string, { at: number; suppressed: number }>()

/** 需要人工关注的事件。按 key 独立限流，互不压制，并补报被压制的次数。 */
export function alert(key: string, msg: string, fields: Fields = {}): void {
  const last = alerts.get(key)
  if (last && Date.now() - last.at < ALERT_INTERVAL_MS) {
    last.suppressed++
    return
  }
  alerts.set(key, { at: Date.now(), suppressed: 0 })
  emit('error', msg, { alert: key, ...(last?.suppressed ? { suppressed: last.suppressed } : {}), ...fields })
}

/** viem 的完整 message 会带 RPC URL（可能含凭证）和请求体，只取 shortMessage + details。 */
export function errorMessage(err: unknown): string {
  if (err instanceof BaseError) {
    return err.details && err.details !== err.shortMessage ? `${err.shortMessage} (${err.details})` : err.shortMessage
  }
  return err instanceof Error ? err.message : 'unknown error'
}
