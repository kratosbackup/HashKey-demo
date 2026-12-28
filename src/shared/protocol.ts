import { connect as connectSocket } from 'node:net'
import type { Address, Hash, Hex } from 'viem'
import { z } from 'zod'
import { authorizationSchema, checksumAddress, uintString, type Authorization } from './destination.ts'
import type { Finality } from './chain.ts'
import { toJson } from './log.ts'

/** 资产标识：原生币为 'native'，ERC-20 为校验和地址。 */
export type Asset = 'native' | Address

/** 签名机认识的全部动作。approve、permit、任意 calldata 都不在协议里。 */
export const METHODS = ['native.transfer', 'erc20.transfer', 'erc3009.transferWithAuthorization', 'gas.topUp'] as const
export type Method = (typeof METHODS)[number]

/**
 * 归集提案。只描述意图：nonce、gas 用量、calldata 都由签名机自己决定。
 * strictObject 会拒绝任何多余字段（例如 data、to）。
 */
export const proposalSchema = z.strictObject({
  /** 幂等键：同一 id + attempt 永远得到同一份签名。 */
  id: z.uuid(),
  /** 0 为首次；+1 表示用同一 nonce 加价替换。 */
  attempt: z.int().min(0).max(50),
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

export const requestSchema = z.discriminatedUnion('op', [
  z.strictObject({ op: z.literal('status') }),
  z.strictObject({ op: z.literal('propose'), proposal: proposalSchema }),
  z.strictObject({ op: z.literal('settle'), id: z.uuid() }),
  z.strictObject({ op: z.literal('authorizeDestination'), authorization: authorizationSchema }),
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
  tokens: { address: Address; symbol: string; mode: 'eip3009' | 'erc20'; minSweep: string }[]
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
  | 'FEE_TOO_HIGH' | 'FEE_BUMP_TOO_SMALL' | 'GAS_LIMIT_EXCEEDED' | 'COST_TOO_HIGH' | 'BELOW_MINIMUM' | 'UNECONOMIC'
  | 'INSUFFICIENT_BALANCE' | 'SIMULATION_FAILED' | 'NEEDS_GAS' | 'GAS_NOT_NEEDED'
  | 'TOPUP_TOO_LARGE' | 'BUDGET_EXCEEDED' | 'RELAYER_UNDERFUNDED' | 'INTERNAL'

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
