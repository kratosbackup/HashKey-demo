import type { IncomingMessage, RequestListener } from 'node:http'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

const MAX_TEXT_CHARS = 16_000

/** 限长读取响应正文；不解析。 */
export async function boundedText(response: Response): Promise<string> {
  let text = ''
  const decoder = new TextDecoder()
  for await (const chunk of response.body ?? []) {
    text += decoder.decode(chunk as Uint8Array, { stream: true })
    if (text.length > MAX_TEXT_CHARS) break // 退出循环会取消剩余的下载
  }
  // 截断可能正好落在一个代理对中间
  return text.slice(0, MAX_TEXT_CHARS).toWellFormed()
}

export async function readJson(req: IncomingMessage, maxBytes = 65_536): Promise<unknown> {
  let body = ''
  for await (const chunk of req.setEncoding('utf8')) {
    body += chunk
    if (body.length > maxBytes) throw new Error('请求体过大')
  }
  return JSON.parse(body)
}

/** 本仓库的全部 HTTP 服务都只在 127.0.0.1 的随机端口上监听。 */
export async function listenLocal(listener: RequestListener): Promise<{ url: string; close: () => void }> {
  const server = createServer(listener)
  await new Promise<void>((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => void (server.closeAllConnections(), server.close()),
  }
}
