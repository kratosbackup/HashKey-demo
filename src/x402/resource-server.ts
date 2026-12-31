import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Address } from 'viem'
import { errorMessage } from '../shared/log.ts'
import {
  decodeHeader, encodeHeader, HEADERS, NETWORK, paymentPayloadSchema, requestBinding, X402_VERSION,
  type PaymentRequirements, type SettlementResponse,
} from '../shared/x402.ts'
import { RECEIPT_TIMEOUT_MS } from './facilitator.ts'

export interface MerchantOptions {
  /** 买方看到的地址前缀；前面有反向代理时与监听地址不同。 */
  publicUrl: string
  facilitatorUrl: string
  asset: Address
  payTo: Address
  /** 提案：要求授权绑定到具体请求。默认关闭，即现行规范的行为。 */
  bindRequest?: boolean
  /** 篡改报价，只用于对抗测试。 */
  tamper?: (r: PaymentRequirements) => PaymentRequirements
}

export interface Content { status: number; body: string }

export interface PaidRoute {
  /** 最小单位。 */
  price: string
  description: string
  /** 返回 null 表示直接断开连接。 */
  produce: () => Content | null
}

/**
 * x402 v2 收费路由，严格按规范默认的 authorization 流程：verify → 执行 → settle → 响应。
 * 执行失败时不结算；结算成功之前不交出内容。
 */
export async function servePaid(req: IncomingMessage, res: ServerResponse, route: PaidRoute, merchant: MerchantOptions): Promise<void> {
  const url = `${merchant.publicUrl}${req.url}`
  const requirements: PaymentRequirements = {
    scheme: 'exact', network: NETWORK, amount: route.price, asset: merchant.asset, payTo: merchant.payTo, maxTimeoutSeconds: 60,
    extra: {
      assetTransferMethod: 'eip3009', name: 'Mock USD', version: '1',
      ...(merchant.bindRequest && requestBinding({ method: req.method!, url })),
    },
  }
  const send = (status: number, body: string, headers: Record<string, string> = {}) =>
    // 收费内容与付款凭证都不允许进入共享缓存
    void res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store, private', ...headers }).end(body)
  const demand = (error: string, settlement?: SettlementResponse) => send(402, '{}', {
    [HEADERS.required]: encodeHeader({
      x402Version: X402_VERSION, error, resource: { url, description: route.description, mimeType: 'application/json' },
      accepts: [merchant.tamper ? merchant.tamper(requirements) : requirements], extensions: {},
    }),
    ...(settlement && { [HEADERS.response]: encodeHeader(settlement) }),
  })

  try {
    const header = req.headers[HEADERS.signature]
    if (typeof header !== 'string') return demand('PAYMENT-SIGNATURE header is required')
    const parsed = paymentPayloadSchema.safeParse(decode(header))
    if (!parsed.success) return send(400, '{"error":"invalid_payload"}')
    // 常见的「资源绑定」检查。这个字段不在签名范围内，改一下就能通过
    if (parsed.data.resource?.url !== url) return demand('resource mismatch')

    const call = async <T>(path: string): Promise<T> => {
      const response = await fetch(`${merchant.facilitatorUrl}${path}`, {
        method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(RECEIPT_TIMEOUT_MS + 2_000),
        body: JSON.stringify({ x402Version: X402_VERSION, paymentPayload: parsed.data, paymentRequirements: requirements }),
      })
      if (!response.ok) throw new Error(`facilitator 返回 ${response.status}`)
      return (await response.json()) as T
    }
    const verdict = await call<{ isValid: boolean; invalidReason?: string }>('/verify')
    if (!verdict.isValid) return demand(verdict.invalidReason ?? 'unexpected_verify_error')
    const content = route.produce()
    if (!content) return void res.destroy()
    if (content.status >= 400) return send(content.status, content.body)
    const settlement = await call<SettlementResponse>('/settle')
    if (!settlement.success) return demand(settlement.errorReason ?? 'unexpected_settle_error', settlement)
    send(content.status, content.body, { [HEADERS.response]: encodeHeader(settlement) })
  } catch (err) {
    send(500, JSON.stringify({ error: errorMessage(err) }))
  }
}

function decode(header: string): unknown {
  try {
    return decodeHeader(header)
  } catch {
    return null
  }
}
