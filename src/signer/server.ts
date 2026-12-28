import { chmodSync, existsSync, mkdirSync, unlinkSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { dirname } from 'node:path'
import { alert, errorMessage, log, toJson } from '../shared/log.ts'
import { Rejection, requestSchema, type Response } from '../shared/protocol.ts'
import type { SignerEngine } from './engine.ts'

const MAX_REQUEST_BYTES = 64 * 1024
const IDLE_TIMEOUT_MS = 10_000

/** 只监听 Unix socket（0600，目录 0700），没有任何网络端口。调用方须先持有进程锁。 */
export async function serve(engine: SignerEngine, socketPath: string): Promise<Server> {
  mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 })
  // 已持有进程锁，残留的 socket 文件只可能来自被 kill 的旧进程
  if (existsSync(socketPath)) unlinkSync(socketPath)

  // 所有请求严格串行：nonce 分配、预算检查与落盘之间不允许交错
  let queue: Promise<unknown> = Promise.resolve()
  const enqueue = (line: string): Promise<Response> => {
    const result = queue.then(() => handle(engine, line))
    queue = result
    return result
  }

  const server = createServer({ allowHalfOpen: true }, (socket: Socket) => {
    let buffer = ''
    let done = false
    socket.setEncoding('utf8')
    socket.setTimeout(IDLE_TIMEOUT_MS, () => done || socket.destroy())
    socket.on('error', () => {})
    socket.on('data', (chunk: string) => {
      if (done) return
      buffer += chunk
      if (buffer.length > MAX_REQUEST_BYTES) return socket.destroy()
      const end = buffer.indexOf('\n')
      if (end < 0) return
      done = true
      void enqueue(buffer.slice(0, end)).then((response) => socket.end(`${toJson(response)}\n`))
    })
  })
  const mask = process.umask(0o177)
  try {
    await new Promise<void>((resolve, reject) => server.once('error', reject).listen(socketPath, resolve))
  } finally {
    process.umask(mask)
  }
  chmodSync(socketPath, 0o600)
  log.info('签名机就绪')
  return server
}

async function handle(engine: SignerEngine, line: string): Promise<Response> {
  try {
    let json: unknown
    try {
      json = JSON.parse(line)
    } catch {
      throw new Rejection('BAD_REQUEST', '不是合法的 JSON')
    }
    const parsed = requestSchema.safeParse(json)
    if (!parsed.success) {
      throw new Rejection('BAD_REQUEST', parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '))
    }
    const request = parsed.data
    switch (request.op) {
      case 'status':
        return { ok: true, result: await engine.status() }
      case 'propose':
        return { ok: true, result: await engine.propose(request.proposal) }
      case 'settle':
        return { ok: true, result: await engine.settle(request.id) }
      case 'authorizeDestination':
        return { ok: true, result: await engine.authorizeDestination(request.authorization) }
      case 'x402.pay':
        return { ok: true, result: await engine.x402.pay(request.request) }
      case 'x402.settle':
        return { ok: true, result: await engine.x402.settle(request.id) }
      case 'x402.delivered':
        engine.x402.delivered(request.id)
        return { ok: true, result: null }
    }
  } catch (err) {
    if (err instanceof Rejection) {
      log.warn('拒绝请求', { code: err.code, reason: err.message })
      return { ok: false, code: err.code, message: err.message }
    }
    alert('signer-internal', '签名机内部错误', { error: errorMessage(err) })
    return { ok: false, code: 'INTERNAL', message: errorMessage(err) }
  }
}
