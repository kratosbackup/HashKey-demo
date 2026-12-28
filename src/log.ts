import { BaseError } from 'viem'

type Fields = Record<string, unknown>

function emit(level: 'info' | 'warn' | 'error', msg: string, fields: Fields = {}): void {
  if (process.env.LOG_LEVEL === 'silent') return
  const line = JSON.stringify({ time: new Date().toISOString(), level, msg, ...fields }, (_key, value) =>
    typeof value === 'bigint' ? value.toString() : value,
  )
  if (level === 'info') console.log(line)
  else console.error(line)
}

export const log = {
  info: (msg: string, fields?: Fields) => emit('info', msg, fields),
  warn: (msg: string, fields?: Fields) => emit('warn', msg, fields),
  error: (msg: string, fields?: Fields) => emit('error', msg, fields),
}

/**
 * viem 的完整 message 会带上 RPC URL（往往含 API key），日志里只用 shortMessage + details。
 */
export function errorMessage(err: unknown): string {
  if (err instanceof BaseError) {
    return err.details && err.details !== err.shortMessage ? `${err.shortMessage} (${err.details})` : err.shortMessage
  }
  return err instanceof Error ? err.message : String(err)
}
