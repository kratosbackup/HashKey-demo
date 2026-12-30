import { connect as connectSocket } from 'node:net'
import type { Address, Hash, Hex } from 'viem'
import { z } from 'zod'
import { authorizationSchema, checksumAddress, uintString, type Authorization } from './destination.ts'
import type { Finality } from './chain.ts'
import { toJson } from './log.ts'
import type { PaymentPayload } from './x402.ts'

/** 资产标识：原生币为 'native'，ERC-20 为校验和地址。 */
export type Asset = 'native' | Address

/** 签名机认识的全部动作。approve、permit、任意 calldata 都不在协议里。 */
export const METHODS = ['native.transfer', 'erc20.transfer', 'erc3009.transferWithAuthorization', 'gas.topUp'] as const
export type Method = (typeof METHODS)[number]
/** 由 relayer 发送并支付手续费；其余由充值地址自己发送。 */
export const isRelayed = (method: string): boolean => method === 'gas.topUp' || method === 'erc3009.transferWithAuthorization'
/** 补 gas 只占 relayer 的 nonce，可以与同地址的一笔归集或清理并存；其余任意两笔互斥。 */
export const conflicts = (a: Method, b: Method): boolean => (a === 'gas.topUp') === (b === 'gas.topUp')

/**
 * 归集提案。只描述意图：nonce、gas 用量、calldata 都由签名机自己决定。
 * strictObject 会拒绝任何多余字段（例如 data、to）。
 */
export const proposalSchema = z.strictObject({
  /** 幂等键：同一 id + attempt 永远得到同一份签名。 */
  id: z.uuid(),
  /** 0 为首次；+1 表示用同一 nonce 加价替换（常规替换限 <=10，11..200 保留给客观紧急救援）。 */
  attempt: z.int().min(0).max(200),
  chainId: z.int(),
  /** 保留为字符串，由策略层给出明确的 METHOD_NOT_ALLOWED。 */
  method: z.string().max(64),
  /** 充值地址序号。 */
  index: z.int().min(0),
  asset: z.union([z.literal('native'), checksumAddress]),
  /** 最小单位。原生币归集为含手续费的总额；补 gas 时为随后要归集的代币数量。 */
  amount: uintString,
  /** 提案方认为的收款地址；与签名机自己的结论不一致即拒绝。 */
  destination: checksumAddress,
  maxFeePerGas: uintString,
  maxPriorityFeePerGas: uintString,
})
export type Proposal = z.infer<typeof proposalSchema>

/** 为一次 HTTP 请求申请 x402 付款授权。required 是服务端给的报价原文，内容由签名机检查。 */
export const x402RequestSchema = z.strictObject({
  /** 逻辑请求的幂等键：同一 id 最多对应一份付款授权。 */
  id: z.uuid(),
  method: z.string().max(16),
  url: z.string().max(2048),
  required: z.unknown(),
})
export type X402Request = z.infer<typeof x402RequestSchema>

export const requestSchema = z.discriminatedUnion('op', [
  z.strictObject({ op: z.literal('status') }),
  z.strictObject({ op: z.literal('propose'), proposal: proposalSchema }),
  z.strictObject({ op: z.literal('settle'), id: z.uuid() }),
  z.strictObject({ op: z.literal('authorizeDestination'), authorization: authorizationSchema }),
  z.strictObject({ op: z.literal('x402.pay'), request: x402RequestSchema }),
  z.strictObject({ op: z.literal('x402.settle'), id: z.uuid() }),
  z.strictObject({ op: z.literal('x402.delivered'), id: z.uuid() }),
])
export type Request = z.infer<typeof requestSchema>

export interface SignerStatus {
  xpub: string
  deployment: Hex
  relayer: Address
  destination: { address: Address; nonce: number } | null
  maxIndex: number
  finality: Finality
  maxFeePerGas: string
  maxPriorityFeePerGas: string
  nativeMinSweep: string
  /** R18：同一账户两次归集至少间隔这么久；驱动据此安排批次，不必靠被拒才知道。 */
  cooldownSeconds: number
  tokens: {
    address: Address
    symbol: string
    mode: 'eip3009' | 'erc20'
    decimals: number
    minSweep: string
    /** 单代币「已签名、尚未核实到账」的总量上限；大额余额需要分批。 */
    maxUnverified: string
    /** 当前已占用且尚未核实到账的在途总量（含 open / reorged / suspended）。 */
    unverified?: string
    /** 已被熔断，只能由运维在签名机主机上恢复。 */
    paused: boolean
  }[]
  /** x402 付款账户；策略未启用时为 null。 */
  x402: X402Status | null
}

export interface X402Status {
  buyer: Address
  asset: Address
  dailyBudget: string
  /** 滑动 24 小时内已占用的预算。 */
  charged: string
  resources: { method: string; url: string; payTo: Address; suspended: boolean }[]
}

export interface X402Settlement {
  status: 'pending' | 'settled' | 'expired'
  hash: Hash | null
}

export interface SignedOperation {
  hash: Hash
  raw: Hex
  /** 实际转出的数量（原生币已扣除手续费）。 */
  amount: string
}

/** 按当前主链得出的结论；重组后再次询问，结论可能改变。 */
export type Settlement =
  | { status: 'pending' }
  /** 充值被重组带走，付款地址的余额已不够这笔交易上链；不再占用该地址。 */
  | { status: 'suspended' }
  | { status: 'settled'; hash: Hash; blockNumber: number; received: string }
  | { status: 'failed'; reason: string; blockNumber: number }

export type RejectionCode =
  | 'BAD_REQUEST' | 'WRONG_CHAIN' | 'METHOD_NOT_ALLOWED' | 'ASSET_NOT_ALLOWED' | 'INDEX_OUT_OF_RANGE'
  | 'NO_DESTINATION' | 'DESTINATION_NOT_ALLOWED' | 'DESTINATION_SUPERSEDED' | 'AUTHORIZATION_INVALID'
  | 'ID_REUSED' | 'ATTEMPT_OUT_OF_ORDER' | 'OPERATION_CLOSED' | 'INDEX_BUSY' | 'UNKNOWN_OPERATION' | 'DUPLICATE_TRANSACTION'
  | 'NONCE_CONSUMED'
  | 'FEE_TOO_HIGH' | 'FEE_ABOVE_MARKET' | 'FEE_BUMP_TOO_SMALL' | 'GAS_LIMIT_EXCEEDED' | 'COST_TOO_HIGH' | 'BELOW_MINIMUM' | 'UNECONOMIC'
  | 'INSUFFICIENT_BALANCE' | 'SIMULATION_FAILED' | 'NEEDS_GAS' | 'GAS_NOT_NEEDED'
  | 'TOPUP_TOO_LARGE' | 'BUDGET_EXCEEDED' | 'RELAYER_UNDERFUNDED' | 'INTERNAL'
  | 'RATE_LIMITED' | 'BUSY' | 'COOLDOWN' | 'TOKEN_PAUSED' | 'EXPOSURE_EXCEEDED' | 'FEE_TOO_LOW'
  | 'X402_DISABLED' | 'RESOURCE_NOT_ALLOWED' | 'QUOTE_INVALID' | 'QUOTE_UNSUPPORTED' | 'RESOURCE_MISMATCH' | 'PAYEE_NOT_ALLOWED'
  | 'PRICE_TOO_HIGH' | 'PAYMENT_PENDING' | 'ALREADY_PAID' | 'RESOURCE_SUSPENDED'

/** 签名机明确拒绝。INTERNAL 表示签名机自身出错（例如 RPC 不可用），应重试。 */
export class Rejection extends Error {
  readonly code: RejectionCode
  constructor(code: RejectionCode, message: string) {
    super(message)
    this.code = code
  }
}

/** 连不上签名机，或连接在收到完整应答前断开。结果未知，必须用同一 id 重试。 */
export class SignerUnavailable extends Error {}

export type Response = { ok: true; result: unknown } | { ok: false; code: RejectionCode; message: string }

/** 每个连接一问一答，换行结尾的 JSON，走 Unix socket。 */
export class SignerClient {
  readonly #path: string

  constructor(path: string) {
    this.#path = path
  }

  status = () => this.#call<SignerStatus>({ op: 'status' })
  propose = (proposal: Proposal) => this.#call<SignedOperation>({ op: 'propose', proposal })
  settle = (id: string) => this.#call<Settlement>({ op: 'settle', id })
  authorizeDestination = (authorization: Authorization) =>
    this.#call<{ address: Address; nonce: number }>({ op: 'authorizeDestination', authorization })

  x402Pay = (request: X402Request) => this.#call<PaymentPayload>({ op: 'x402.pay', request })
  x402Settle = (id: string) => this.#call<X402Settlement>({ op: 'x402.settle', id })
  x402Delivered = (id: string) => this.#call<null>({ op: 'x402.delivered', id })

  async #call<T>(request: Request): Promise<T> {
    const line = await new Promise<string>((resolve, reject) => {
      const socket = connectSocket(this.#path)
      let received = ''
      socket.setEncoding('utf8')
      socket.setTimeout(60_000, () => socket.destroy(new Error('签名机应答超时')))
      socket.on('connect', () => socket.write(`${toJson(request)}\n`))
      socket.on('data', (chunk: string) => (received += chunk))
      socket.on('error', (err) => reject(new SignerUnavailable(err.message)))
      socket.on('close', () => {
        if (received.endsWith('\n')) resolve(received)
        else reject(new SignerUnavailable('连接在应答完成前断开'))
      })
    })
    const response = JSON.parse(line) as Response
    if (!response.ok) throw new Rejection(response.code, response.message)
    return response.result as T
  }
}
