import { chmodSync, lstatSync, mkdirSync, unlinkSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { dirname } from 'node:path'
import { alert, errorMessage, log, toJson } from '../shared/log.ts'
import { Rejection, requestSchema, type Response } from '../shared/protocol.ts'
import type { SignerEngine } from './engine.ts'

const MAX_REQUEST_BYTES = 64 * 1024
const IDLE_TIMEOUT_MS = 10_000
const READ_DEADLINE_MS = 10_000
const MAX_CONNECTIONS = 64
const MAX_QUEUE_DEPTH = 64
const RATE_WINDOW_MS = 60_000
/** 非 propose 端点的分档 IPC 限流（每分钟），既不影响高频测试与 24h 加速模拟，又阻断失控进程洪泛。 */
const NON_PROPOSE_LIMITS = {
  ingress: 2_000,
  badRequest: 60,
  authorizeDestination: 30,
  x402Pay: 120,
  readAndSettle: 1_500,
} as const

type RateBucket = keyof typeof NON_PROPOSE_LIMITS

class SlidingLimiter {
  readonly #hits: Record<RateBucket, number[]> = { ingress: [], badRequest: [], authorizeDestination: [], x402Pay: [], readAndSettle: [] }

  admit(bucket: RateBucket, now = Date.now()): boolean {
    const list = this.#hits[bucket]
    const cutoff = now - RATE_WINDOW_MS
    while (list.length > 0 && list[0]! <= cutoff) list.shift()
    if (list.length >= NON_PROPOSE_LIMITS[bucket]) return false
    list.push(now)
    return true
  }
}

export interface ServeOptions {
  idleTimeoutMs?: number
  readDeadlineMs?: number
}

/** 只监听 Unix socket（0600，目录 0700），没有任何网络端口。调用方须先持有进程锁。 */
export async function serve(engine: SignerEngine, socketPath: string, options?: ServeOptions): Promise<Server> {
  const idleTimeoutMs = options?.idleTimeoutMs ?? IDLE_TIMEOUT_MS
  const readDeadlineMs = options?.readDeadlineMs ?? READ_DEADLINE_MS
  mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 })
  // 已持有进程锁，残留的 socket 只可能来自被 kill 的旧进程；其他任何东西（含悬空符号链接）都不是我们留下的，不删也不跟随
  const leftover = lstatSync(socketPath, { throwIfNoEntry: false })
  if (leftover && !leftover.isSocket()) throw new Error('signer socket 路径已被其他文件占用，拒绝启动')
  if (leftover) unlinkSync(socketPath)

  // 所有请求严格串行：nonce 分配、预算检查与落盘之间不允许交错；限制队列深度并在出队前跳过已断开连接
  let queue: Promise<unknown> = Promise.resolve()
  let queued = 0
  const limiter = new SlidingLimiter()
  const enqueue = (socket: Socket, isClosed: () => boolean, line: string): Promise<Response | null> => {
    if (queued >= MAX_QUEUE_DEPTH) {
      return Promise.resolve({ ok: false, code: 'BUSY', message: '签名机请求队列已满，请稍后重试' })
    }
    queued++
    const result = queue.then(async (): Promise<Response | null> => {
      if (isClosed() || socket.destroyed || socket.readableEnded || !socket.writable) return null
      // 有并发积压时先让出一轮事件循环，确保 libuv 及时收到客户端已断开的 end/close 事件
      if (queued > 1) await new Promise<void>((r) => setImmediate(r))
      if (isClosed() || socket.destroyed || socket.readableEnded || !socket.writable) return null
      return handle(engine, line, limiter)
    })
    queue = result.finally(() => { queued-- })
    return result
  }

  const server = createServer((socket: Socket) => {
    let buffer = ''
    let done = false
    let closed = false
    const deadline = setTimeout(() => {
      if (!done) markClosed()
    }, readDeadlineMs)
    deadline.unref?.()
    const clearDeadline = () => clearTimeout(deadline)
    const markClosed = () => {
      closed = true
      clearDeadline()
      if (!socket.destroyed) socket.destroy()
    }
    socket.setEncoding('utf8')
    socket.setTimeout(idleTimeoutMs, () => done || markClosed())
    socket.on('error', markClosed)
    socket.on('end', markClosed)
    socket.on('close', () => {
      closed = true
      clearDeadline()
    })
    socket.on('data', (chunk: string) => {
      if (done || closed) return
      buffer += chunk
      if (buffer.length > MAX_REQUEST_BYTES) return markClosed()
      const end = buffer.indexOf('\n')
      if (end < 0) return
      done = true
      clearDeadline()
      void enqueue(socket, () => closed, buffer.slice(0, end)).then((response) => {
        if (response !== null && !closed && !socket.destroyed && socket.writable) socket.end(`${toJson(response)}\n`)
      })
    })
  })
  server.maxConnections = MAX_CONNECTIONS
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

async function handle(engine: SignerEngine, line: string, limiter: SlidingLimiter): Promise<Response> {
  try {
    // F-07：解析前即施加总入站速率限制，防止畸形报文绕过全部限流桶
    if (!limiter.admit('ingress')) {
      throw new Rejection('RATE_LIMITED', 'IPC 请求总频率超过上限')
    }
    let json: unknown
    try {
      json = JSON.parse(line)
    } catch {
      if (!limiter.admit('badRequest')) throw new Rejection('RATE_LIMITED', '非法请求频率超过上限')
      throw new Rejection('BAD_REQUEST', '不是合法的 JSON')
    }
    const parsed = requestSchema.safeParse(json)
    if (!parsed.success) {
      // F-07：R1 schema 拒绝的 propose 请求（如夹带 to/data/nonce）同样计入 R19 每小时提案速率上限，与 POLICY.md R19 一致
      if (typeof json === 'object' && json !== null && (json as Record<string, unknown>).op === 'propose') {
        await engine.countRejectedProposal()
      } else if (!limiter.admit('badRequest')) {
        throw new Rejection('RATE_LIMITED', '非法请求频率超过上限')
      }
      throw new Rejection('BAD_REQUEST', parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '))
    }
    const request = parsed.data
    if (request.op !== 'propose') {
      const bucket: RateBucket = request.op === 'authorizeDestination'
        ? 'authorizeDestination'
        : request.op === 'x402.pay'
          ? 'x402Pay'
          : 'readAndSettle'
      if (!limiter.admit(bucket)) {
        throw new Rejection('RATE_LIMITED', `IPC 请求 ${request.op} 频率超过上限`)
      }
    }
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
        await engine.x402.delivered(request.id)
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
