import { createHash } from 'node:crypto'
import { getAddress, isAddress, type Address, type Hex } from 'viem'
import { z } from 'zod'
import { LOCAL_CHAIN_ID } from './chain.ts'
import { uintString } from './destination.ts'

/**
 * x402 v2 的数据结构与纯函数，依据 x402-foundation/x402 的
 * specs/x402-specification-v2.md、transports-v2/http.md、schemes/exact/scheme_exact_evm.md。
 * 不访问网络、不接触密钥，签名机、付款客户端、收费服务与 facilitator 共用。
 */
export const X402_VERSION = 2
export const NETWORK = `eip155:${LOCAL_CHAIN_ID}`
export const HEADERS = { required: 'payment-required', signature: 'payment-signature', response: 'payment-response' } as const
/** 规范建议单个头不超过 8,190 字节；放宽一倍后拒收。 */
const MAX_HEADER_CHARS = 16_384

/** 协议里的地址不要求校验和格式，读入时统一成校验和格式再比较。 */
const address = z.string().refine((v) => isAddress(v, { strict: false }), '必须是地址').transform((v) => getAddress(v)) as unknown as z.ZodType<Address>
const hex32 = z.string().regex(/^0x[0-9a-f]{64}$/i) as unknown as z.ZodType<Hex>

export const requirementsSchema = z.strictObject({
  scheme: z.string().max(64),
  network: z.string().max(64),
  amount: uintString,
  asset: address,
  payTo: address,
  maxTimeoutSeconds: z.int().positive(),
  extra: z.record(z.string(), z.unknown()).default({}),
})
export type PaymentRequirements = z.infer<typeof requirementsSchema>

const resourceSchema = z.looseObject({ url: z.string().max(2048) })

export const paymentRequiredSchema = z.looseObject({
  x402Version: z.literal(X402_VERSION),
  resource: resourceSchema,
  /** 逐项解析：看不懂的选项按规范跳过，不让整份报价作废。 */
  accepts: z.array(z.unknown()).min(1).max(16),
})
export type PaymentRequired = z.infer<typeof paymentRequiredSchema>

export const paymentPayloadSchema = z.looseObject({
  x402Version: z.literal(X402_VERSION),
  resource: resourceSchema.optional(),
  accepted: requirementsSchema,
  payload: z.strictObject({
    signature: z.string().regex(/^0x[0-9a-f]{130}$/i) as unknown as z.ZodType<Hex>,
    authorization: z.strictObject({
      from: address, to: address, value: uintString, validAfter: uintString, validBefore: uintString, nonce: hex32,
    }),
    /** X402.md 提案：重建授权 nonce 所需的盐。 */
    salt: hex32.optional(),
  }),
})
export type PaymentPayload = z.infer<typeof paymentPayloadSchema>
export type TransferAuthorization = PaymentPayload['payload']['authorization']

export interface SettlementResponse {
  success: boolean
  transaction: Hex | ''
  network: string
  payer?: Address
  errorReason?: string
}

export function encodeHeader(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64')
}

export function decodeHeader(value: string): unknown {
  if (value.length > MAX_HEADER_CHARS) throw new Error('x402 头过长')
  return JSON.parse(Buffer.from(value, 'base64').toString('utf8'))
}

/** 归一化后的绝对 URL；带用户信息、片段或非 http(s) 协议时返回 null。 */
export function canonicalUrl(value: string): string | null {
  if (!URL.canParse(value)) return null
  const url = new URL(value)
  if (!/^https?:$/.test(url.protocol) || url.username || url.password || value.includes('#')) return null
  return url.href
}

export function transferTypedData(token: Address, domain: { name: string; version: string }, a: TransferAuthorization) {
  return {
    domain: { ...domain, chainId: LOCAL_CHAIN_ID, verifyingContract: token },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: { from: a.from, to: a.to, value: BigInt(a.value), validAfter: BigInt(a.validAfter), validBefore: BigInt(a.validBefore), nonce: a.nonce },
  } as const
}

// ---- 请求绑定（X402.md 第 3 节的提案） ----

/** RFC 8785 的子集：只处理字符串、数组和键为 ASCII 的对象，足够表达下面两个绑定对象。 */
type Json = string | Json[] | { [key: string]: Json }
function canonicalJson(value: Json): string {
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k]!)}`).join(',')}}`
}

const sha256 = (...parts: (string | Uint8Array)[]): string =>
  parts.reduce((hash, part) => hash.update(part), createHash('sha256')).digest('hex')

/** 现行规范 `http:1` 的请求哈希，只换域标签；这里只支持没有请求体、不绑定请求头的请求。 */
export function requestHash(request: { method: string; url: string }, method = 'eip3009'): string {
  return sha256(canonicalJson({
    bodyHash: sha256(''), domain: `x402:exact:${method}:http:1`, headers: [], method: request.method, url: request.url,
  }))
}

/** 授权 nonce = SHA-256(JCS(付款条款 + 请求哈希) || 盐)，与规范里 transaction-proof 的 commitment 模式同构。 */
export function bindingNonce(r: Pick<PaymentRequirements, 'network' | 'asset' | 'amount' | 'payTo'>, hash: string, salt: Hex): Hex {
  const binding = canonicalJson({
    domain: 'x402:exact:eip3009:1', network: r.network, asset: r.asset.toLowerCase(), amount: r.amount, payTo: r.payTo.toLowerCase(), requestHash: hash,
  })
  return `0x${sha256(binding, Buffer.from(salt.slice(2), 'hex'))}`
}

export const requestBinding = (request: { method: string; url: string }) => ({
  requestBindingProfile: 'http:1', requestBindingParams: { headers: [] }, requestHash: requestHash(request),
})
