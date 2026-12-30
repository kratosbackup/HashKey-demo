import { randomBytes } from 'node:crypto'
import type { Address, Hash, Hex } from 'viem'
import { eip3009Abi, erc20Abi, eventsFrom, finalHeight, pinnedTo, type Client } from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { alert, log } from '../shared/log.ts'
import { Rejection, type RejectionCode, type X402Request, type X402Settlement, type X402Status } from '../shared/protocol.ts'
import {
  bindingNonce, canonicalUrl, encodeHeader, NETWORK, paymentRequiredSchema, requestBinding, requirementsSchema, transferTypedData, X402_VERSION,
  type PaymentPayload, type PaymentRequirements,
} from '../shared/x402.ts'
import type { Clock } from './clock.ts'
import type { Keystore } from './keystore.ts'
import type { Policy, TokenPolicy } from './policy.ts'
import type { SignerStore, X402Payment } from './store.ts'

const DAY_MS = 86_400_000
/** 规范建议单个头不超过 8,190 字节；构造付款负载时严格遵守，防止不可信报价反射膨胀。 */
const MAX_PAYLOAD_HEADER_CHARS = 8_190
/**
 * 签发后留给响应送达并登记交付的时间：客户端两次各 15 秒的 HTTP 尝试，再留 15 秒给 IPC、RPC 与慢区块。
 * 按签名机自身时钟（guards.clock：生产用系统时钟，确定性模拟用链上时钟）从签发时刻起算，不采信报价里的超时。
 */
const DELIVERY_GRACE_MS = 45_000
const HEX64 = /^[0-9a-f]{64}$/
/** 只认识这些 extra 字段。splits 等未知字段可能改变付款含义，一律视为不支持。 */
const KNOWN_EXTRA = new Set(['assetTransferMethod', 'paymentFlow', 'name', 'version', 'requestBindingProfile', 'requestBindingParams', 'requestHash'])

type X402Policy = NonNullable<Policy['x402']>
type Resource = X402Policy['resources'][number]

/**
 * x402 买方防护：签名机内的确定性规则，不含 LLM，也不查询任何外部信誉。
 * 使用独立的小额账户付款，与充值地址、relayer、冷钱包没有任何资金往来。
 * 报价（PAYMENT-REQUIRED）没有签名，按不可信输入处理：它只能在策略允许的范围内被选中，不能提供任何参数。
 */
export class X402Guard {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #policy: Policy
  readonly #keys: Keystore
  readonly #clock: Clock

  constructor(client: Client, store: SignerStore, policy: Policy, keys: Keystore, clock: Clock) {
    this.#client = client
    this.#store = store
    this.#policy = policy
    this.#keys = keys
    this.#clock = clock
    if (!policy.x402) return
    if (!keys.buyer) throw new Error('策略启用了 x402，但密钥目录里没有付款账户，请先执行 init-buyer')
    store.pin('x402-buyer', keys.buyer.address)
    const coldAddresses = store.authorizations().map((a) => a.change.newDestination)
    const own = [keys.buyer.address, keys.relayer.address, ...policy.guardians, ...policy.tokens.map((t) => t.address), ...coldAddresses]
    if (policy.x402.resources.some((r) => own.includes(r.payTo) || keys.hasDepositAddress(r.payTo, policy.maxIndex))) {
      throw new Error('x402 收款地址不能是系统自己的账户、充值地址、冷地址、保管人或代币合约')
    }
  }

  async status(): Promise<X402Status | null> {
    const { x402 } = this.#policy
    if (!x402) return null
    const now = await this.#clock.now()
    return {
      buyer: this.#keys.buyer!.address,
      asset: x402.asset,
      dailyBudget: x402.dailyBudget.toString(),
      charged: sum(this.#store.x402Charged(now - DAY_MS)).toString(),
      resources: x402.resources.map((r) => ({
        method: r.method, url: r.url, payTo: r.payTo, suspended: this.#overdue(keyOf(r), now),
      })),
    }
  }

  /** 为一次资源请求签出至多一份付款授权。 */
  async pay(request: X402Request): Promise<PaymentPayload> {
    try {
      return await this.#pay(request)
    } catch (err) {
      if (err instanceof Rejection && QUOTE_ATTACKS.has(err.code)) {
        alert(`x402-quote:${err.code}`, 'x402 报价与策略不符，疑似被篡改', { code: err.code, url: request.url })
      }
      throw err
    }
  }

  async #pay(request: X402Request): Promise<PaymentPayload> {
    const { x402 } = this.#policy
    if (!x402) throw new Rejection('X402_DISABLED', '策略没有启用 x402 付款')
    const token = this.#policy.tokens.find((t) => t.address === x402.asset)!
    if (this.#store.paused(token.address)) throw new Rejection('TOKEN_PAUSED', '该代币已熔断，停止 x402 付款，等待人工排查')

    // 1. 不访问网络的检查：资源、报价、收款人、金额
    const resource = findResource(x402, request)
    const { quote, accepted } = select(resource, token, request)
    const terms = JSON.stringify([keyOf(resource), accepted.payTo, accepted.amount, accepted.asset, accepted.extra.requestHash ?? null])

    // 2. 先按链上事实更新未决付款，再判断能否付新的一笔
    const now = await this.#clock.now()
    for (const payment of this.#store.x402Open()) await this.#refresh(payment, now)

    const existing = this.#store.x402Payment(request.id)
    if (existing) return replay(existing, terms)

    const recent = this.#store.x402Latest(keyOf(resource))
    if (recent?.status === 'open') throw new Rejection('PAYMENT_PENDING', '该资源的上一笔付款尚无结论，不会再签新的授权')
    this.#requireNotSuspended(keyOf(resource), now)
    if (recent && now - recent.signedAt < x402.cooldownSeconds * 1000) throw new Rejection('COOLDOWN', '该资源仍在付款冷却期内')
    if (recent && delivering(recent, now)) throw new Rejection('PAYMENT_PENDING', '该资源上一笔付款的响应可能还在路上，不会再签新的授权')

    const amount = BigInt(accepted.amount)
    if (sum(this.#store.x402Charged(now - DAY_MS)) + amount > x402.dailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', 'x402 滑动 24 小时预算已用完')
    }
    const buyer = this.#keys.buyer!
    // 已上链、尚未终结的付款已经从余额里扣掉了，不能再扣一次；余额与授权状态必须取自同一个区块
    const { timestamp, number, hash } = await this.#client.getBlock({ blockTag: 'latest' })
    const chain = pinnedTo(this.#client, hash)
    const [balance, ...spent] = await Promise.all([
      chain.readContract({ address: token.address, abi: erc20Abi, functionName: 'balanceOf', args: [buyer.address] }),
      ...this.#store.x402Open().map(async (open) => ((await this.#used(token.address, open.nonce, undefined, chain)) ? 0n : open.amount)),
    ])
    if (balance < spent.reduce((total, v) => total + v, 0n) + amount) throw new Rejection('INSUFFICIENT_BALANCE', 'x402 付款账户余额不足')

    // 3. 构造授权：每个字段都来自策略、链上状态或本机随机数
    const binding = requestBinding({ method: resource.method, url: resource.url })
    const salt: Hex = `0x${randomBytes(32).toString('hex')}`
    const nonce = bindingNonce(accepted, binding.requestHash, salt)
    if (await this.#used(token.address, nonce)) throw new Rejection('NONCE_CONSUMED', '授权 nonce 已在链上使用')
    const authorization = {
      from: buyer.address, to: resource.payTo, value: accepted.amount, validAfter: '0',
      validBefore: (timestamp + BigInt(Math.min(x402.authorizationTtlSeconds, accepted.maxTimeoutSeconds))).toString(), nonce,
    }
    const signature = await buyer.signTypedData!(transferTypedData(token.address, token.domain!, authorization))
    // 不回显不可信报价中的任意扩展字段与多余资源属性，避免头部反射膨胀突破 HTTP 限制
    const safeResource = {
      url: resource.url,
      ...(typeof quote.resource.description === 'string' ? { description: quote.resource.description.slice(0, 256) } : {}),
      ...(typeof quote.resource.mimeType === 'string' ? { mimeType: quote.resource.mimeType.slice(0, 128) } : {}),
    }
    const payload: PaymentPayload = {
      x402Version: X402_VERSION,
      resource: safeResource,
      accepted,
      payload: { signature, authorization, ...(accepted.extra.requestHash !== undefined && { salt }) },
      extensions: {},
    }
    if (encodeHeader(payload).length > MAX_PAYLOAD_HEADER_CHARS) {
      throw new Rejection('QUOTE_UNSUPPORTED', '构造出的 x402 付款头超过规范大小上限')
    }

    this.#store.addX402Payment({
      id: request.id, resource: keyOf(resource), terms, payload: JSON.stringify(payload), amount, nonce, salt,
      validBefore: Number(authorization.validBefore), startBlock: Number(number), status: 'open', settledHash: null,
      // 送达宽限从授权真正交出去时算起：前面那些链上查询可能很慢，不能算在商家头上
      signedAt: await this.#clock.now(),
    })
    crashpoint('signer:after-x402-persist')
    // 授权是持有即可用的付款凭证，不写入日志
    log.info('已签 x402 付款', { id: request.id, url: resource.url, payTo: resource.payTo, amount: accepted.amount })
    return payload
  }

  /** 以链上事实为准，不采信服务端返回的 PAYMENT-RESPONSE。 */
  async settle(id: string): Promise<X402Settlement> {
    const payment = this.#store.x402Payment(id)
    if (!payment) throw new Rejection('UNKNOWN_OPERATION', '没有该付款的签名记录')
    if (payment.status === 'open') await this.#refresh(payment, await this.#clock.now())
    const { status, settledHash } = this.#store.x402Payment(id)!
    return { status: status === 'open' ? 'pending' : status, hash: settledHash }
  }

  /** 调用方确认拿到了资源。只影响「收款不交付」的计数，放宽不了金额、频率与收款人；已触发 R35 熔断的资源只能离线手工 reset-x402。 */
  async delivered(id: string): Promise<void> {
    const x402 = this.#policy.x402
    if (!x402) throw new Rejection('X402_DISABLED', '策略未启用 x402 付款')
    const resource = this.#store.x402Payment(id)?.resource
    if (resource === undefined) throw new Rejection('UNKNOWN_OPERATION', '没有该付款的签名记录')
    const now = await this.#clock.now()
    for (const open of this.#store.x402Open()) if (open.resource === resource) await this.#refresh(open, now)
    this.#requireNotSuspended(resource, now)
    const payment = this.#store.x402Payment(id)!
    if (payment.status === 'expired') {
      throw new Rejection('UNKNOWN_OPERATION', '已过期的未付款记录不能标记为已交付')
    }
    if (payment.delivered) return
    // 新付款签出就意味着旧付款早已超时：补登旧单只会清掉它的未交付记录，让资源逃过 R35
    if (this.#store.x402Latest(resource)!.id !== id) throw new Rejection('OPERATION_CLOSED', '该资源已有更新的付款，旧付款不能再标记为已交付')
    if (!this.#store.x402Delivered(id)) throw new Rejection('UNKNOWN_OPERATION', '没有该付款的签名记录')
  }

  /** 未交付次数是否已达上限。响应还在路上的那一笔不算：任何请求都可能先一步把它记成已结算，不能因此当成违约。 */
  #overdue(resource: string, now: number): boolean {
    if (this.#store.x402Suspended(resource)) return true
    const latest = this.#store.x402Latest(resource)
    return this.#store.x402Undelivered(resource) - (latest && delivering(latest, now) ? 1 : 0) >= this.#policy.x402!.maxUndelivered
  }

  /** R35。暂停一经认定就落盘，之后的交付声明不能解除它。 */
  #requireNotSuspended(resource: string, now: number): void {
    if (!this.#overdue(resource, now)) return
    if (this.#store.suspendX402(resource, now)) {
      alert(`x402-suspended:${resource}`, '资源多次收款而未交付，已停止向它付款', { resource })
    }
    throw new Rejection('RESOURCE_SUSPENDED', '该资源多次收款而未交付，已暂停付款，需离线手工 reset-x402 恢复')
  }

  /** 只更新链上事实，不判定资源是否违约。 */
  async #refresh(payment: X402Payment, now: number): Promise<void> {
    const final = await finalHeight(this.#client, this.#policy.finality)
    if (final < 0) return
    const token = this.#policy.x402!.asset
    const blockNumber = BigInt(final)
    if (await this.#used(token, payment.nonce, blockNumber)) {
      this.#store.concludeX402(payment.id, 'settled', await this.#settlementHash(token, payment, blockNumber), now)
      return
    }
    // 只有最终区块的时间也越过有效期，这份授权才永远不可能再上链
    const { timestamp } = await this.#client.getBlock({ blockNumber })
    if (Number(timestamp) >= payment.validBefore) this.#store.concludeX402(payment.id, 'expired', null, now)
  }

  async #settlementHash(token: Address, payment: X402Payment, toBlock: bigint): Promise<Hash | null> {
    const [event] = await this.#client.getContractEvents({
      address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: this.#keys.buyer!.address, nonce: payment.nonce },
      fromBlock: eventsFrom(payment.startBlock, toBlock), toBlock,
    })
    return event?.transactionHash ?? null
  }

  #used(token: Address, nonce: Hex, blockNumber?: bigint, client = this.#client): Promise<boolean> {
    return client.readContract({
      address: token, abi: eip3009Abi, functionName: 'authorizationState', args: [this.#keys.buyer!.address, nonce],
      ...(blockNumber === undefined ? {} : { blockNumber }),
    })
  }
}

/** 已扣款、尚未登记交付，但响应可能还在路上。 */
const delivering = (p: X402Payment, now: number): boolean => p.status === 'settled' && !p.delivered && now < p.signedAt + DELIVERY_GRACE_MS

/** 说明报价被改过，而不只是服务暂时不可用的错误码。 */
const QUOTE_ATTACKS = new Set<RejectionCode>(['RESOURCE_MISMATCH', 'WRONG_CHAIN', 'ASSET_NOT_ALLOWED', 'PAYEE_NOT_ALLOWED', 'PRICE_TOO_HIGH', 'QUOTE_UNSUPPORTED'])

export const keyOf = (r: { method: string; url: string }): string => `${r.method} ${r.url}`

/** 未登记的资源直接拒绝：没有外部信誉数据时，不存在「看起来可信」这种中间状态。 */
function findResource(x402: X402Policy, request: X402Request): Resource {
  const url = canonicalUrl(request.url)
  const resource = x402.resources.find((r) => r.method === request.method && r.url === url)
  if (!resource) throw new Rejection('RESOURCE_NOT_ALLOWED', '该资源没有登记，缺少收款人与价格依据，默认拒付')
  return resource
}

/** 逐条过滤报价里的付款选项；某一条把选项全部滤掉时，就以那一条的错误码拒绝。 */
function select(resource: Resource, token: TokenPolicy, request: X402Request) {
  const parsed = paymentRequiredSchema.safeParse(request.required)
  if (!parsed.success) throw new Rejection('QUOTE_INVALID', '不是合法的 x402 v2 报价')
  const quote = parsed.data
  if (canonicalUrl(quote.resource.url) !== resource.url) throw new Rejection('RESOURCE_MISMATCH', '报价对应的资源不是所请求的资源')

  let options: PaymentRequirements[] = quote.accepts.flatMap((a) => {
    const option = requirementsSchema.safeParse(a)
    return option.success ? [option.data] : []
  })
  const keep = (code: RejectionCode, message: string, test: (r: PaymentRequirements) => boolean) => {
    options = options.filter(test)
    if (options.length === 0) throw new Rejection(code, message)
  }
  const { requestHash } = requestBinding(resource)
  keep('QUOTE_INVALID', '报价里没有格式正确的付款选项', () => true)
  keep('WRONG_CHAIN', '报价的网络不是本地测试链', (r) => r.network === NETWORK)
  keep('QUOTE_UNSUPPORTED', '付款方案不受支持', (r) =>
    r.scheme === 'exact' && (r.extra.assetTransferMethod ?? 'eip3009') === 'eip3009'
    // upfront 与 escrow 会在交付之前扣款
    && (r.extra.paymentFlow ?? 'authorization') === 'authorization' && Object.keys(r.extra).every((k) => KNOWN_EXTRA.has(k)))
  keep('ASSET_NOT_ALLOWED', '报价的资产不是策略指定的稳定币', (r) =>
    r.asset === token.address && r.extra.name === token.domain!.name && r.extra.version === token.domain!.version)
  keep('PAYEE_NOT_ALLOWED', '收款地址与登记的不符', (r) => r.payTo === resource.payTo)
  keep('PRICE_TOO_HIGH', '金额为零或超过该资源的登记价格上限', (r) => BigInt(r.amount) > 0n && BigInt(r.amount) <= resource.maxAmount)
  keep('RESOURCE_MISMATCH', '报价绑定的是另一个请求', (r) => r.extra.requestHash === undefined || r.extra.requestHash === requestHash)
  keep('QUOTE_UNSUPPORTED', '报价的请求绑定字段不符合规范或不被支持', (r) => validRequestBinding(r.extra))
  return { quote, accepted: options.reduce((a, b) => (BigInt(b.amount) < BigInt(a.amount) ? b : a)) }
}

/** 严格按 X402.md 第 3 节 Schema 校验请求绑定三元组的 dependentRequired、enum 与参数格式。 */
function validRequestBinding(extra: Record<string, unknown>): boolean {
  const { requestBindingProfile: profile, requestBindingParams: params, requestHash: hash } = extra
  const present = [profile !== undefined, params !== undefined, hash !== undefined]
  if (present.every((p) => !p)) return true
  if (!present.every(Boolean)) return false
  if (profile !== 'http:1') return false
  if (typeof hash !== 'string' || !HEX64.test(hash)) return false
  if (typeof params !== 'object' || params === null || Array.isArray(params)) return false
  const keys = Object.keys(params)
  if (!keys.every((k) => k === 'headers')) return false
  const headers = (params as Record<string, unknown>).headers
  return Array.isArray(headers) && headers.length === 0
}

/** 同一个逻辑请求永远只有一份授权：未决时原样交回，有结论后不再签。 */
function replay(existing: X402Payment, terms: string): PaymentPayload {
  if (existing.terms !== terms) throw new Rejection('ID_REUSED', '同一 id 对应了不同的资源或付款条款')
  if (existing.status === 'settled') throw new Rejection('ALREADY_PAID', '该请求已在链上付过款')
  if (existing.status === 'expired') throw new Rejection('OPERATION_CLOSED', '该请求的授权已过期')
  return JSON.parse(existing.payload) as PaymentPayload
}

function sum(list: { amount: bigint }[]): bigint {
  return list.reduce((total, p) => total + p.amount, 0n)
}
