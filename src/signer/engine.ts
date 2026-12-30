import {
  decodeFunctionResult,
  encodeFunctionData,
  keccak256,
  parseSignature,
  stringToHex,
  type Address,
  type Hash,
  type Hex,
  type LocalAccount,
} from 'viem'
import {
  eip3009Abi,
  erc20Abi,
  finalHeight,
  isCanonical,
  isContractFault,
  isTransportError,
  LOCAL_CHAIN_ID,
  nonceCleanupCost,
  pinnedTo,
  rollupFee,
  type Client,
  type Fees,
} from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { checkAuthorization, deploymentId, type Authorization } from '../shared/destination.ts'
import { checkFees, maxStep, minBump, type FeePolicy, type Previous } from '../shared/fees.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import {
  METHODS,
  Rejection,
  type Method,
  type Proposal,
  type Settlement,
  type SignedOperation,
  type SignerStatus,
} from '../shared/protocol.ts'
import { isSelfCancelSignature } from '../shared/self-cancel.ts'
import { transferTypedData } from '../shared/x402.ts'
import { Clock } from './clock.ts'
import type { Keystore } from './keystore.ts'
import { tokenValue, type Policy, type TokenPolicy } from './policy.ts'
import { authorizationExpiry, authorizationUsed, loggedDeposits, sameAddress, Settler } from './settlement.ts'
import type { FaultKind, Operation, Signature, SignerStore } from './store.ts'
import { X402Guard } from './x402-guard.ts'

const DAY_MS = 86_400_000
const HOUR_MS = 3_600_000
/** 每分钟允许豁免 R19 的精确 open/reorged 重放次数上限（防止重放绕过限流洪泛）。 */
const MAX_OPEN_REPLAYS_PER_MIN = 30
const REPLAY_WINDOW_MS = 60_000
const CANCEL_GAS = 21_000n
/** relayer 操作遇到客观紧急情况、又因这些原因无法原样替换时，改签自取消交易释放 nonce。 */
const CANCEL_FALLBACK_CODES = new Set([
  'COST_TOO_HIGH', 'GAS_NOT_NEEDED', 'INSUFFICIENT_BALANCE', 'SIMULATION_FAILED', 'GAS_LIMIT_EXCEEDED', 'TOPUP_TOO_LARGE', 'UNECONOMIC',
  'EXPOSURE_EXCEEDED', 'BUDGET_EXCEEDED', 'RELAYER_UNDERFUNDED',
])

interface Cold { address: Address; nonce: number }
interface Call { to: Address; value: bigint; data: Hex }

/** 签发时的链上基准，结算时用来核对充值地址守恒。 */
type Basis = Pick<Operation, 'authNonce' | 'sourceBalance' | 'startBlock' | 'startBlockHash' | 'startFinalBlock' | 'finalBalance'>

/** 一笔操作占用的未核实敞口。 */
type Exposure = Pick<Operation, 'method' | 'sender' | 'nonce' | 'authNonce' | 'amount'>

interface Draft { basis: Basis; account: LocalAccount; call: Call; gasCap: bigint }

/** 一份可以签名的交易。 */
interface Plan {
  basis: Basis
  account: LocalAccount
  call: Call
  gas: bigint
  recipient: Address
  cost: bigint
  topUp: bigint
  sent: bigint
}

/** 签名前全部链上读取共用的区块，以及钉死在它上面的客户端。 */
interface Snapshot { number: bigint; hash: Hash; timestamp: bigint; baseFee: bigint; chain: Client }

/** 已通过不访问网络的检查的提案。 */
interface Request {
  p: Proposal
  method: Method
  relayed: boolean
  token: TokenPolicy | undefined
  tokenPaused: boolean
  existing: Operation | undefined
  last: Signature | undefined
  /** 为哪笔在途 erc20.transfer 补 gas。 */
  remedialFor: Operation | undefined
  source: LocalAccount
  recipient: Address
  cold: Address
  sender: Address
  amount: bigint
  fees: Fees
  mayCleanupNative: boolean
  fingerprint: string
  now: number
}

/** 已通过准入的提案，连同决定它能否豁免某些规则的链上事实。 */
interface Admitted extends Request {
  snap: Snapshot
  nonce: number
  /** 代币已消失的 suspended 归集：只为消费 nonce 的清理交易，及为它补的极小额 gas。 */
  nonceCleanup: boolean
  cleanupTopUp: boolean
}

/**
 * 确定性策略引擎。提案只是请求：余额、nonce、gas 用量、calldata 都由这里独立从链上读取或构造，
 * 收款地址只来自离线授权链。费率准入在 shared/fees.ts，结算核验在 settlement.ts。
 * 调用方必须串行调用（server 用互斥队列保证）。
 */
export class SignerEngine {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #policy: Policy
  readonly #feePolicy: FeePolicy
  readonly #keys: Keystore
  readonly #deployment: Hex
  readonly #clock: Clock
  readonly #settler: Settler
  readonly x402: X402Guard
  readonly #replayHits: number[] = []
  #destCache: { key: string; value: Cold | null } | null = null

  constructor(client: Client, store: SignerStore, policy: Policy, keys: Keystore) {
    this.#client = client
    this.#store = store
    this.#policy = policy
    this.#feePolicy = {
      feeCap: policy.limits.maxFeePerGasGwei,
      tipCap: policy.limits.maxPriorityFeePerGasGwei,
      baseMultiplier: policy.limits.maxFeeBaseMultiplier,
      baseBuffer: policy.limits.maxFeeBaseBufferGwei,
    }
    this.#keys = keys
    this.#deployment = deploymentId(keys.xpub)
    this.#clock = new Clock(client, store, policy.guards.clock)
    store.pin('deployment', this.#deployment)
    store.pin('relayer', keys.relayer.address)
    store.pin('guardians', [...policy.guardians].sort().join(','))
    this.x402 = new X402Guard(client, store, policy, keys, this.#clock)
    this.#settler = new Settler({
      client, store, policy, keys, clock: this.#clock,
      destination: () => this.destination(),
      fault: (asset, kind, index, operationId) => this.#fault(asset, kind, index, operationId),
    })
  }

  // ---- 冷地址 ----

  /** 每次都核对数据库中的授权链原文；仅当原文未变更时复用已验签结果，任何数据库篡改都会重新验签并拒绝签名。 */
  async destination(): Promise<Cold | null> {
    const raw = this.#store.authorizations()
    const key = JSON.stringify(raw)
    if (this.#destCache?.key === key) return this.#destCache.value
    let current: Cold | null = null
    for (const auth of raw) {
      const problem = await this.#checkAuthorization(auth, current)
      if (problem) throw new Error(`冷地址授权链校验失败，拒绝签名: ${problem}`)
      current = { address: auth.change.newDestination, nonce: auth.change.nonce }
    }
    this.#destCache = { key, value: current }
    return current
  }

  #checkAuthorization(auth: Authorization, current: Cold | null): Promise<string | null> {
    return checkAuthorization(auth, {
      deployment: this.#deployment,
      previous: current?.address ?? null,
      nonce: (current?.nonce ?? 0) + 1,
      guardians: this.#policy.guardians,
    })
  }

  async authorizeDestination(auth: Authorization): Promise<Cold> {
    const reject = (message: string) => new Rejection('AUTHORIZATION_INVALID', message)
    const problem = await this.#checkAuthorization(auth, await this.destination())
    if (problem) throw reject(problem)
    if (auth.change.expiresAt * 1000 <= Date.now()) throw reject('授权已过期')

    const target = auth.change.newDestination
    if (target === this.#keys.relayer.address) throw reject('冷地址不能是 relayer')
    if (target === this.#keys.buyer?.address) throw reject('冷地址不能是 x402 付款账户')
    if (this.#policy.guardians.includes(target)) throw reject('冷地址不能是保管人地址')
    if (this.#policy.x402?.resources.some((r) => r.payTo === target)) throw reject('冷地址不能是 x402 收款地址')
    if (this.#policy.tokens.some((t) => t.address === target)) throw reject('冷地址不能是代币合约')
    // 覆盖全部可签名的序号，包括尚未分配给用户的；分片让出事件循环避免高 maxIndex 冻结服务
    if (await this.#keys.hasDepositAddressAsync(target, this.#policy.maxIndex)) {
      throw reject('冷地址由热种子派生，等于没有冷存储')
    }

    crashpoint('signer:before-destination-persist')
    this.#store.addAuthorization(auth)
    crashpoint('signer:after-destination-persist')
    log.info('冷地址已变更', { destination: target, nonce: auth.change.nonce })
    return { address: target, nonce: auth.change.nonce }
  }

  async status(): Promise<SignerStatus> {
    const p = this.#policy
    return {
      xpub: this.#keys.xpub,
      deployment: this.#deployment,
      relayer: this.#keys.relayer.address,
      destination: await this.destination(),
      maxIndex: p.maxIndex,
      finality: p.finality,
      maxFeePerGas: p.limits.maxFeePerGasGwei.toString(),
      maxPriorityFeePerGas: p.limits.maxPriorityFeePerGasGwei.toString(),
      nativeMinSweep: p.nativeMinSweep.toString(),
      tokens: p.tokens.map((t) => ({
        address: t.address, symbol: t.symbol, mode: t.mode, decimals: t.decimals, minSweep: t.minSweep.toString(),
        maxUnverified: t.maxUnverified.toString(), unverified: this.#unverifiedExposure(t.address).toString(),
        paused: this.#store.paused(t.address),
      })),
      x402: await this.x402.status(),
    }
  }

  // ---- 结算 ----

  async settle(id: string): Promise<Settlement> {
    const op = this.#store.operation(id)
    if (!op) throw new Rejection('UNKNOWN_OPERATION', '没有该操作的签名记录')
    return this.#settler.settle(op)
  }

  // ---- 签名 ----

  /** R19：对 schema 校验失败（BAD_REQUEST，如 R1 夹带非法字段）的 propose 请求同样计入每小时提案速率上限。 */
  async countRejectedProposal(): Promise<void> {
    this.#admitRate(await this.#clock.now())
  }

  #admitRate(now: number): void {
    const limit = this.#policy.guards.maxProposalsPerHour
    if (this.#store.admitProposal(now, HOUR_MS, limit)) return
    alert('rate-limited', '提案频率超过上限，疑似提案方失控', { limit })
    throw new Rejection('RATE_LIMITED', '一小时内的提案数已达上限')
  }

  async propose(p: Proposal): Promise<SignedOperation> {
    const existing = this.#store.operation(p.id)
    const signatures = existing ? this.#store.signatures(p.id) : []
    const fingerprint = JSON.stringify(p)
    const replay = signatures.find((s) => s.attempt === p.attempt)
    const pending = existing?.status === 'open' || existing?.status === 'reorged'

    // 只有未决操作的逐字节重放（崩溃恢复）豁免 R19，另用独立限流桶；其余请求一律先计入 R19
    if (replay?.proposal === fingerprint && pending) {
      this.#admitReplay()
      return this.#reissue(existing!, replay)
    }
    const now = await this.#clock.now()
    this.#admitRate(now)
    const cold = await this.destination()
    if (replay) {
      if (replay.proposal !== fingerprint) throw new Rejection('ID_REUSED', '同一 id 与 attempt 对应了不同的提案')
      return this.#reissue(existing!, replay)
    }

    const last = signatures.at(-1)
    const mayCleanupNative = p.method === 'native.transfer'
      && (!existing || existing.method === 'native.transfer')
      && this.#store.liveOperations().some((o) => o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === p.index)
    const { method, token } = this.#checkStatic(p, cold?.address, { deferNativeMin: mayCleanupNative, replacement: existing !== undefined })
    const relayed = method === 'gas.topUp' || method === 'erc3009.transferWithAuthorization'
    const tokenPaused = token !== undefined && this.#store.paused(token.address)
    // 已熔断代币阻断一切新操作，但在途 relayer 操作仍可用自取消交易释放全局 nonce，不连累其他健康代币
    if (tokenPaused && !(existing && relayed)) throw new Rejection('TOKEN_PAUSED', '该代币已熔断，等待人工排查')
    const fees: Fees = { maxFeePerGas: BigInt(p.maxFeePerGas), maxPriorityFeePerGas: BigInt(p.maxPriorityFeePerGas) }
    const remedialFor = this.#checkSequence(p, method, existing, last, fees)

    const source = this.#keys.deposit(p.index)
    const recipient = method === 'gas.topUp' ? source.address : cold!.address
    if (p.destination !== recipient) throw new Rejection('DESTINATION_NOT_ALLOWED', '收款地址不在授权范围内')
    const sender = relayed ? this.#keys.relayer.address : source.address

    const { number, hash, timestamp, baseFeePerGas } = await this.#client.getBlock({ blockTag: 'latest' })
    const snap: Snapshot = { number, hash, timestamp, baseFee: baseFeePerGas ?? 0n, chain: pinnedTo(this.#client, hash) }
    try {
      return await this.#proposeAt(snap, {
        p, method, relayed, token, tokenPaused, existing, last, remedialFor, source, recipient, cold: cold!.address, sender,
        amount: BigInt(p.amount), fees, mayCleanupNative, fingerprint, now,
      })
    } catch (err) {
      await this.#recordSimulationFault(p, err, snap)
      throw err
    }
  }

  async #proposeAt(snap: Snapshot, request: Request): Promise<SignedOperation> {
    const { p, method, relayed, token, tokenPaused, existing, last, remedialFor, source, cold, sender, fees, mayCleanupNative, now } = request
    const { chain } = snap
    const nonce = existing?.nonce ?? (await this.#nextNonce(chain, sender))
    const admitted: Admitted = {
      ...request, snap, nonce,
      nonceCleanup: mayCleanupNative && (await this.#tokensVanished(chain, p.index, sender, nonce)),
      cleanupTopUp: !existing && !remedialFor && method === 'gas.topUp'
        && (await this.#tokensVanished(chain, p.index, source.address, await chain.getTransactionCount({ address: source.address }), token!.address)),
    }
    if (method === 'native.transfer' && !admitted.nonceCleanup && admitted.amount < this.#policy.nativeMinSweep) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    this.#checkCooldown(admitted, now)
    if (existing && (await chain.getTransactionCount({ address: sender })) > nonce) {
      throw new Rejection('NONCE_CONSUMED', '该操作的 nonce 已上链，无法替换')
    }

    const previous = existing && last ? this.#previous(existing, last, cold, snap.timestamp) : undefined
    const remedialSig = remedialFor && this.#store.signatures(remedialFor.id).at(-1)
    // 授权已被外部消费但 relayer nonce 还空着时，也必须自取消，否则留下无人认领的 nonce 空洞
    const cancelNeeded = Boolean(existing && relayed && !previous?.selfCancel
      && (tokenPaused || (await this.#authorizationTaken(chain, existing, token, source.address))))
    const { objectiveEmergency } = checkFees(this.#feePolicy, { baseFee: snap.baseFee, marketTip: await this.#marketTip() }, {
      attempt: p.attempt, fees, last: previous, cancelNeeded,
      remedialFor: remedialFor && remedialSig ? this.#previous(remedialFor, remedialSig, cold, snap.timestamp) : undefined,
    })

    const sign = (plan: Plan) => this.#sign(admitted, plan)
    if (!previous?.selfCancel && !cancelNeeded) {
      try {
        return await sign(await this.#transferPlan(admitted, { emergency: objectiveEmergency, coldMoved: previous?.coldMoved ?? false }))
      } catch (err) {
        const cancellable = existing && relayed && err instanceof Rejection && CANCEL_FALLBACK_CODES.has(err.code)
          && (objectiveEmergency || (method === 'gas.topUp' && err.code === 'GAS_NOT_NEEDED'))
        if (!cancellable) throw err
        // 自取消只是释放 nonce，代币的故障仍要照常计数
        await this.#recordSimulationFault(p, err, snap)
      }
    }
    return sign(await this.#cancelPlan(chain, existing!, nonce, fees))
  }

  /** 预算占用按全部 attempt 的最大值保留；操作与签名同一事务落盘之后，签名才允许离开进程。 */
  async #sign({ snap, p, method, relayed, existing, sender, nonce, amount, fees, fingerprint, now }: Admitted, plan: Plan): Promise<SignedOperation> {
    const topUp = maxBigInt(existing?.topUp ?? 0n, plan.topUp)
    const budget = relayed ? maxBigInt(existing?.budget ?? 0n, plan.topUp + plan.cost) : 0n
    const fee = relayed ? 0n : maxBigInt(existing?.fee ?? 0n, plan.cost)
    const charged = this.#store.chargedOperations(now - DAY_MS).filter((o) => o.id !== p.id)
    if (relayed) await this.#checkRelayerBudget(snap.chain, p, charged, topUp, budget)
    else if (sum(charged.map((o) => o.fee)) + fee > this.#policy.guards.sweepFeeDailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', '充值地址自付手续费的 24 小时总上限已用完')
    }

    const raw = await plan.account.signTransaction({ type: 'eip1559', chainId: LOCAL_CHAIN_ID, nonce, gas: plan.gas, ...plan.call, ...fees })
    const hash = keccak256(raw)
    // 重组后重新提案可能得到逐字节相同的交易；一笔交易只能归属一个操作
    if (this.#store.claimedByOther(p.id, hash)) {
      throw new Rejection('DUPLICATE_TRANSACTION', '完全相同的交易已由另一个操作签出，请继续那个操作或调整费用')
    }
    const operation: Operation = existing
      ? { ...existing, topUp, budget, fee, signedAt: now }
      : {
          ...plan.basis, id: p.id, method, index: p.index, asset: p.asset, amount, sender, nonce,
          status: 'open', topUp, budget, fee, signedAt: now, openedAt: now,
        }
    crashpoint('signer:before-persist')
    this.#store.recordSignature(operation, {
      attempt: p.attempt, proposal: fingerprint, hash, raw, destination: plan.recipient, amount: plan.sent, ...fees,
    })
    crashpoint('signer:after-persist')
    log.info('已签名', { id: p.id, attempt: p.attempt, method, index: p.index, asset: p.asset, amount: plan.sent, destination: plan.recipient, hash })
    return { hash, raw, amount: plan.sent.toString() }
  }

  /** 超速必须返回瞬态 BUSY：返回 RATE_LIMITED 会让调用方清理已签意图，造成 INDEX_BUSY / ID_REUSED 死锁。 */
  #admitReplay(): void {
    const now = Date.now()
    while (this.#replayHits.length > 0 && this.#replayHits[0]! <= now - REPLAY_WINDOW_MS) this.#replayHits.shift()
    if (this.#replayHits.length >= MAX_OPEN_REPLAYS_PER_MIN) throw new Rejection('BUSY', 'open 操作重放频率超过上限，请稍后重试')
    this.#replayHits.push(now)
  }

  async #reissue(op: Operation, sig: Signature): Promise<SignedOperation> {
    const cold = await this.destination()
    if (op.method !== 'gas.topUp' && !this.#isSelfCancel(op, sig) && sig.destination !== cold?.address) {
      throw new Rejection('DESTINATION_SUPERSEDED', '冷地址已变更，请用下一个 attempt 重新提案')
    }
    return { hash: sig.hash, raw: sig.raw, amount: sig.amount.toString() }
  }

  #isSelfCancel(op: Operation, sig: Signature): boolean {
    return isSelfCancelSignature(op.method, sig, this.#keys.relayer.address)
  }

  #previous(op: Operation, sig: Signature, cold: Address, chainTime: bigint): Previous {
    const selfCancel = this.#isSelfCancel(op, sig)
    const expiry = op.authNonce && !selfCancel ? authorizationExpiry(sig.raw) : null
    return {
      fees: { maxFeePerGas: sig.maxFeePerGas, maxPriorityFeePerGas: sig.maxPriorityFeePerGas },
      selfCancel,
      coldMoved: !selfCancel && op.method !== 'gas.topUp' && !sameAddress(sig.destination, cold),
      expiredAuth: expiry !== null && expiry <= chainTime,
    }
  }

  #marketTip(): Promise<bigint> {
    return this.#client.estimateMaxPriorityFeePerGas().catch((err: unknown) => {
      if (isTransportError(err)) throw err
      return 0n
    })
  }

  // ---- 准入检查 ----

  /** 不访问网络的检查：白名单与上限。 */
  #checkStatic(p: Proposal, cold: Address | undefined, options: { deferNativeMin: boolean; replacement: boolean }): { method: Method; token: TokenPolicy | undefined } {
    const { limits } = this.#policy
    if (p.chainId !== LOCAL_CHAIN_ID) throw new Rejection('WRONG_CHAIN', '链 ID 不匹配')
    const method = METHODS.find((m) => m === p.method)
    if (!method) throw new Rejection('METHOD_NOT_ALLOWED', '方法不在白名单内')
    if (!cold) throw new Rejection('NO_DESTINATION', '尚未通过离线授权设置冷地址')
    if (p.index > this.#policy.maxIndex) throw new Rejection('INDEX_OUT_OF_RANGE', '充值地址序号超出范围')

    const token = this.#policy.tokens.find((t) => t.address === p.asset)
    const expected = { 'native.transfer': undefined, 'erc20.transfer': 'erc20', 'gas.topUp': 'erc20', 'erc3009.transferWithAuthorization': 'eip3009' }[method]
    if (token?.mode !== expected || (method === 'native.transfer') !== (p.asset === 'native')) {
      throw new Rejection('ASSET_NOT_ALLOWED', '资产不在白名单内，或不适用于该方法')
    }
    if (!options.deferNativeMin && BigInt(p.amount) < (token?.minSweep ?? this.#policy.nativeMinSweep)) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    // 替换交易的上限取决于是否属于紧急救援，由 checkFees 判定
    const [maxFee, tip] = [BigInt(p.maxFeePerGas), BigInt(p.maxPriorityFeePerGas)]
    if (tip > maxFee || (!options.replacement && (maxFee > limits.maxFeePerGasGwei || tip > limits.maxPriorityFeePerGasGwei))) {
      throw new Rejection('FEE_TOO_HIGH', 'gas 单价超过上限')
    }
    return { method, token }
  }

  /** 首次提案要求该地址空闲，替换要求连续、同内容且加价；返回本次补 gas 所服务的在途 erc20.transfer。 */
  #checkSequence(p: Proposal, method: Method, existing: Operation | undefined, last: Signature | undefined, fees: Fees): Operation | undefined {
    if (!existing) {
      if (p.attempt !== 0) throw new Rejection('ATTEMPT_OUT_OF_ORDER', '首次提案的 attempt 必须是 0')
      const active = this.#store.pendingOperations().filter((o) => o.index === p.index)
      if (active.length === 0) return undefined
      // gas.topUp 使用 relayer nonce，与充值地址 nonce 隔离：只允许为同地址同资产的在途 open erc20.transfer 发起单笔补救
      const remedial = method === 'gas.topUp'
        && active.every((o) => o.status === 'open' && o.method === 'erc20.transfer' && o.asset === p.asset)
      if (!remedial) throw new Rejection('INDEX_BUSY', '该地址有未结算的操作')
      return active[0]
    }
    if (existing.status !== 'open' && existing.status !== 'reorged') throw new Rejection('OPERATION_CLOSED', '操作已结束')
    if (p.attempt !== last!.attempt + 1) throw new Rejection('ATTEMPT_OUT_OF_ORDER', 'attempt 必须连续')
    if (existing.method !== method || existing.index !== p.index || existing.asset !== p.asset || existing.amount !== BigInt(p.amount)) {
      throw new Rejection('ID_REUSED', '替换交易不能改变方法、地址、资产或数量')
    }
    if (fees.maxFeePerGas < minBump(last!.maxFeePerGas) || fees.maxPriorityFeePerGas < minBump(last!.maxPriorityFeePerGas)) {
      throw new Rejection('FEE_BUMP_TOO_SMALL', '替换交易至少加价 10%')
    }
    return undefined
  }

  /** R18。替换、补救补气、清理补气，以及对 suspended 归集的同 nonce 降价覆写不受冷却限制，其余规则照常适用。 */
  #checkCooldown({ p, method, token, existing, remedialFor, cleanupTopUp, source, nonce }: Admitted, now: number): void {
    const overridesSuspended = method === 'erc20.transfer'
      && this.#suspendedErc20(p.index, source.address, nonce).some((o) => o.asset === token!.address)
    if (existing || remedialFor || cleanupTopUp || overridesSuspended) return
    const lastOpened = this.#store.lastOpenedAt(p.index, p.asset, method)
    if (lastOpened !== null && now - lastOpened < this.#policy.guards.cooldownSeconds * 1000) {
      throw new Rejection('COOLDOWN', '该地址仍在归集冷却期内')
    }
  }

  #suspendedErc20(index: number, sender: Address, nonce: number): Operation[] {
    return this.#store.liveOperations().filter((o) =>
      o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === index && sameAddress(o.sender, sender) && o.nonce === nonce)
  }

  /** 该 nonce 上是否挂着代币余额已消失、再也无法执行的归集；只有这种情况才允许清理交易豁免最小额。 */
  async #tokensVanished(chain: Client, index: number, sender: Address, nonce: number, asset?: Address): Promise<boolean> {
    for (const op of this.#suspendedErc20(index, sender, nonce)) {
      if (op.asset === 'native' || (asset && op.asset !== asset)) continue
      const balance = await chain.readContract({
        address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [sender],
      }).catch(() => null)
      if (balance !== null && balance < op.amount) return true
    }
    return false
  }

  async #authorizationTaken(chain: Client, op: Operation, token: TokenPolicy | undefined, from: Address): Promise<boolean> {
    if (!op.authNonce || !token) return false
    return this.#read(chain, () => authorizationUsed(chain, token.address, from, op.authNonce!), token.address)
  }

  // ---- 交易方案 ----

  /** 付给 relayer 自己的 0 值交易：不碰代币合约，只消费 nonce，仍受 R8/R11/R14 约束。 */
  async #cancelPlan(chain: Client, existing: Operation, nonce: number, fees: Fees): Promise<Plan> {
    const recipient = this.#keys.relayer.address
    const call: Call = { to: recipient, value: 0n, data: '0x' }
    return {
      basis: existing, account: this.#keys.relayer, call, gas: CANCEL_GAS, recipient,
      cost: await this.#cost(chain, call, nonce, CANCEL_GAS, fees), topUp: 0n, sent: 0n,
    }
  }

  async #transferPlan(a: Admitted, rescue: { emergency: boolean; coldMoved: boolean }): Promise<Plan> {
    const { snap: { chain }, p, method, token, source, recipient, cold, sender, nonce, amount, fees, nonceCleanup, cleanupTopUp } = a
    const draft = await this.#draft(a)
    const { basis, account, call } = draft
    const callsToken = call.data !== '0x'
    if (callsToken) this.#checkExposure(p, token!, { method, sender, nonce, amount, authNonce: basis.authNonce })
    const gas = await this.#estimate(chain, sender, call, draft.gasCap, callsToken ? recipient : undefined)
    if (callsToken) await this.#checkEffect(chain, sender, token!, source.address, recipient, amount, call, gas)

    let topUp = 0n
    if (method === 'gas.topUp') {
      topUp = cleanupTopUp ? await this.#cleanupTopUpAmount(chain, source.address, cold, fees) : await this.#topUpAmount(a)
      call.value = topUp
    }
    const cost = await this.#cost(chain, method === 'native.transfer' ? { ...call, value: worstByteValue(amount) } : call, nonce, gas, fees)
    let sent = method === 'gas.topUp' ? topUp : amount
    if (method === 'native.transfer') {
      if (nonceCleanup) {
        if (basis.sourceBalance < cost) throw new Rejection('INSUFFICIENT_BALANCE', '余额不足以支付 nonce 清理交易手续费')
        sent = amount > cost ? minBigInt(amount, basis.sourceBalance) - cost : 0n
      } else {
        sent = amount - cost
        // 紧急替换只要付得起手续费就放行：坚持最小额会让旧签名永远占住 nonce，或流向已轮换的冷地址
        if (sent < (rescue.emergency ? 0n : this.#policy.nativeMinSweep)) throw new Rejection('BELOW_MINIMUM', '扣除手续费后低于最小归集额')
      }
      call.value = sent
    }
    // R13。补给会留在地址上供归集消耗，按全部花掉计算；清理与紧急救援的目的是释放 nonce 或改付新冷地址，不论是否划算
    const exempt = nonceCleanup || cleanupTopUp || rescue.coldMoved || (method === 'native.transfer' && rescue.emergency)
    const value = method === 'native.transfer' ? sent : tokenValue(token!, amount)
    if (!exempt && value < (cost + topUp) * this.#policy.limits.minValueToCost) {
      throw new Rejection('UNECONOMIC', '归集价值没有明显高于手续费')
    }
    if (method === 'erc20.transfer' && (await chain.getBalance({ address: source.address })) < cost) {
      throw new Rejection('NEEDS_GAS', '充值地址的原生币不足以支付手续费')
    }
    return { basis, account, call, gas, recipient, cost, topUp, sent }
  }

  /** 核对链上余额并构造交易；calldata 只可能来自这里的几个分支。 */
  async #draft({ snap, p, method, token, existing, source, recipient, nonce, amount, fees, nonceCleanup, cleanupTopUp, remedialFor }: Admitted): Promise<Draft> {
    const { gas } = this.#policy.limits
    const { chain } = snap
    const basis = { authNonce: null, startBlock: Number(snap.number), startBlockHash: snap.hash, startFinalBlock: null, finalBalance: null }
    if (method === 'native.transfer') {
      const sourceBalance = await chain.getBalance({ address: source.address })
      // 清理交易连最低手续费都付不起时，必须在预演之前就报余额不足：提案方据此改走补气
      const needed = nonceCleanup ? await nonceCleanupCost(chain, recipient, nonce, fees) : amount
      if (sourceBalance < needed) throw new Rejection('INSUFFICIENT_BALANCE', '原生币余额不足')
      // 手续费从余额里扣，估算阶段用 1 wei
      return { basis: { ...basis, sourceBalance }, account: source, call: { to: recipient, value: amount === 0n ? 0n : 1n, data: '0x' }, gasCap: gas.native }
    }

    const sourceBalance = await this.#read(
      chain, () => chain.readContract({ address: token!.address, abi: erc20Abi, functionName: 'balanceOf', args: [source.address] }), token!.address,
    )
    if (!cleanupTopUp && sourceBalance < amount) throw new Rejection('INSUFFICIENT_BALANCE', '代币余额不足')
    // 替换与补救沿用原操作签发时核对过的本金：深重组后也必须能继续推进，否则在途操作会被锁死
    const final = existing || cleanupTopUp || remedialFor ? null : await this.#finalBasis(snap, token!, source.address, sourceBalance, amount)
    if (method === 'gas.topUp') {
      return { basis: { ...basis, ...final, sourceBalance }, account: this.#keys.relayer, call: { to: recipient, value: 0n, data: '0x' }, gasCap: gas.topUp }
    }
    if (method === 'erc20.transfer') {
      return { basis: { ...basis, ...final, sourceBalance }, account: source, call: transferCall(token!, recipient, amount), gasCap: gas.erc20 }
    }

    const authNonce = existing?.authNonce ?? (await this.#authorizationNonce(chain, token!, source.address, p))
    const typedData = transferTypedData(token!.address, token!.domain!, {
      from: source.address, to: recipient, value: amount.toString(), validAfter: '0',
      validBefore: (snap.timestamp + BigInt(this.#policy.authorizationTtlSeconds)).toString(), nonce: authNonce,
    })
    const { message } = typedData
    const signature = parseSignature(await source.signTypedData!(typedData))
    const data = encodeFunctionData({
      abi: eip3009Abi,
      functionName: 'transferWithAuthorization',
      args: [
        message.from, message.to, message.value, message.validAfter, message.validBefore, message.nonce,
        27 + signature.yParity, signature.r, signature.s,
      ],
    })
    return {
      basis: { ...basis, ...final, authNonce, sourceBalance }, account: this.#keys.relayer, call: { to: token!.address, value: 0n, data }, gasCap: gas.eip3009,
    }
  }

  /**
   * 已终结区块上的余额。签发所在的区块若被重组，结算时的守恒核对只能从这里起算；
   * 而到那时标准全节点往往已裁剪这段状态，所以签发时就读出来一并落盘。
   * 只签已终结的本金：扣掉未终结的入账后仍须足额，且这部分不得多于终结时的余额（多出的没有日志可查）。
   * 未终结的入账可能被重组撤回，再由代币不留日志地补上，届时被静默盗走也查不出来。
   */
  async #finalBasis(snap: Snapshot, token: TokenPolicy, owner: Address, balance: bigint, amount: bigint): Promise<Pick<Basis, 'startFinalBlock' | 'finalBalance'>> {
    const unfinalized = () => new Rejection('INSUFFICIENT_BALANCE', '已终结的代币余额不足，等充值终结后再归集')
    const startFinalBlock = Math.min(Number(snap.number), await finalHeight(this.#client, this.#policy.finality))
    if (startFinalBlock < 0) throw unfinalized()
    const blockNumber = BigInt(startFinalBlock)
    const finalBalance = await this.#client.readContract({
      address: token.address, abi: erc20Abi, functionName: 'balanceOf', args: [owner], blockNumber,
    }).catch((err: unknown) => {
      if (isTransportError(err)) throw err
      return null
    })
    if (finalBalance === null) throw unfinalized()
    const settled = balance - (await loggedDeposits(this.#client, token.address, owner, blockNumber + 1n, snap.number))
    if (settled < amount || settled > finalBalance) throw unfinalized()
    return { startFinalBlock, finalBalance }
  }

  /**
   * 上一次的授权只要在当前主链上还没用掉，就复用同一个授权 nonce，不管它当时是失败还是已结算：
   * 旧授权可能仍在有效期内且已被他人看到（失败重试，或结算后被重组回滚），复用才能保证新旧两份在链上互斥。
   */
  async #authorizationNonce(chain: Client, token: TokenPolicy, from: Address, p: Proposal): Promise<Hex> {
    const previous = this.#store.lastRelay(p.index, p.asset)
    if (previous && !(await this.#authorizationTaken(chain, previous, token, from))) return previous.authNonce!
    return keccak256(stringToHex(`${this.#deployment}:${token.address}:${from}:${p.id}`))
  }

  /** 预演并估算 gas；预演失败就不签名。收款冷地址余额非零时额外预留 25,000，覆盖它上链前归零后的 SSTORE 0 -> nonzero。 */
  async #estimate(chain: Client, sender: Address, call: Call, gasCap: bigint, recipient?: Address): Promise<bigint> {
    const estimate = await this.#read(chain, async () => {
      if (call.data !== '0x') {
        const { data } = await chain.call({ account: sender, to: call.to, data: call.data })
        // 有的代币失败时返回 false 而不 revert；没有返回值（USDT 类）视为成功
        if (data !== undefined && data !== '0x' && BigInt(data) === 0n) throw new Rejection('SIMULATION_FAILED', '代币 transfer 返回 false')
      }
      // 区块必须显式指定（这里由 chain 钉死）：有的节点默认按 pending 估算，会把待替换的旧交易也算进去
      return chain.estimateGas({ account: sender, ...call, blockTag: 'latest' })
    }, call.to)
    const held = recipient && call.data !== '0x'
      ? await chain.readContract({ address: call.to, abi: erc20Abi, functionName: 'balanceOf', args: [recipient] }).catch(() => 0n)
      : 0n
    const proportional = (estimate * 12n) / 10n
    const gas = estimate === 21_000n
      ? estimate
      : held > 0n ? maxBigInt(proportional, minBigInt(gasCap, estimate + 25_000n)) : proportional
    if (gas > gasCap) throw new Rejection('GAS_LIMIT_EXCEEDED', `gas 用量 ${gas} 超过上限 ${gasCap}`)
    return gas
  }

  /** 预演转账前后的真实余额：扣费代币在签名之前就会被发现，不必付出任何本金。 */
  async #checkEffect(chain: Client, sender: Address, token: TokenPolicy, from: Address, to: Address, amount: bigint, call: Call, gas: bigint): Promise<void> {
    const balanceOf = (owner: Address) => ({
      account: sender, to: token.address, data: encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [owner] }),
    })
    const decode = (data: Hex): bigint => {
      if (!/^0x[0-9a-fA-F]{64}$/.test(data)) throw new Rejection('SIMULATION_FAILED', 'balanceOf 返回数据长度异常')
      return decodeFunctionResult({ abi: erc20Abi, functionName: 'balanceOf', data })
    }
    await this.#read(chain, async () => {
      const [block] = await chain.simulateBlocks({
        blocks: [{ calls: [balanceOf(from), balanceOf(to), { account: sender, ...call, gas }, balanceOf(from), balanceOf(to)] }],
      })
      const calls = block!.calls
      if (calls.some((c) => c.status !== 'success')) throw new Rejection('SIMULATION_FAILED', '余额预演执行失败')
      const [fromBefore, toBefore, fromAfter, toAfter] = [0, 1, 3, 4].map((i) => decode(calls[i]!.data)) as [bigint, bigint, bigint, bigint]
      if (toAfter - toBefore < amount || fromBefore - fromAfter > amount) {
        throw new Rejection('SIMULATION_FAILED', '预演到账金额与转账金额不符')
      }
    }, token.address)
  }

  // ---- 敞口与预算 ----

  /** 未核实敞口：共用授权 nonce 的 EIP-3009 操作、共用交易 nonce 的 erc20.transfer，链上都至多执行一笔，按最大值计；其余累加。 */
  #unverifiedExposure(asset: Address, excludeId?: string, extra?: Exposure): bigint {
    const live: Exposure[] = this.#store.liveOperations().filter((o) => o.id !== excludeId && o.asset === asset)
    const exclusive = new Map<string, bigint>()
    for (const { method, sender, nonce, authNonce, amount } of extra ? [...live, extra] : live) {
      if (method === 'gas.topUp') continue
      const key = (authNonce ?? `${sender}:${nonce}`).toLowerCase()
      exclusive.set(key, maxBigInt(exclusive.get(key) ?? 0n, amount))
    }
    return sum([...exclusive.values()])
  }

  /**
   * 在途敞口：代币在上链那一刻才变恶意时，最多只能吞掉已签名未核实的这部分。
   * 只拦截会增加敞口的提案：深重组重开旧操作可能让总量暂时超限，此时同额替换与同 nonce 覆写必须放行，否则在途操作互相锁死。
   */
  #checkExposure(p: Proposal, token: TokenPolicy, added: Exposure): void {
    const total = this.#unverifiedExposure(token.address, p.id, added)
    if (total > token.maxUnverified && total > this.#unverifiedExposure(token.address)) {
      throw new Rejection('EXPOSURE_EXCEEDED', '该代币未核实到账的在途总量超过上限')
    }
  }

  async #cost(chain: Client, call: Call, nonce: number, gas: bigint, fees: Fees): Promise<bigint> {
    const cost = gas * fees.maxFeePerGas + (await rollupFee(chain, { nonce, gas, ...call, ...fees }))
    if (cost > this.#policy.limits.maxCostPerTx) throw new Rejection('COST_TOO_HIGH', '总手续费（含 L1 费用）超过单笔上限')
    return cost
  }

  /** 按随后那笔代币归集的真实需求计算补给额；为在途归集补救时，按它下一次替换要出的价核算。 */
  async #topUpAmount({ snap: { chain }, token, source, cold, amount, fees, remedialFor }: Admitted): Promise<bigint> {
    const call = transferCall(token!, cold, amount)
    const gas = await this.#estimate(chain, source.address, call, this.#policy.limits.gas.erc20, cold)
    // 先预演后续代币转账，避免给静态扣费等异常代币白耗 relayer 原生币
    await this.#checkEffect(chain, source.address, token!, source.address, cold, amount, call, gas)
    const nonce = await chain.getTransactionCount({ address: source.address })
    const costAt = (floor: bigint) => {
      const maxFeePerGas = maxBigInt(fees.maxFeePerGas, floor)
      return this.#cost(chain, call, nonce, gas, { maxFeePerGas, maxPriorityFeePerGas: minBigInt(fees.maxPriorityFeePerGas, maxFeePerGas) })
    }
    const replaced = remedialFor && this.#store.signatures(remedialFor.id).at(-1)?.maxFeePerGas
    const cost = replaced === undefined
      ? await costAt(0n)
      : await costAt(maxStep(replaced)).catch((err: unknown) => {
          if (err instanceof Rejection && err.code === 'COST_TOO_HIGH') return costAt(minBump(replaced))
          throw err
        })
    return this.#shortOfGas(chain, source.address, cost)
  }

  /** 代币与原生币同时被重组带走时，只补够一笔 21,000 gas 的清理交易。 */
  async #cleanupTopUpAmount(chain: Client, source: Address, cold: Address, fees: Fees): Promise<bigint> {
    const nonce = await chain.getTransactionCount({ address: source })
    return this.#shortOfGas(chain, source, await this.#cost(chain, { to: cold, value: 1n, data: '0x' }, nonce, 21_000n, fees))
  }

  async #shortOfGas(chain: Client, source: Address, cost: bigint): Promise<bigint> {
    const { maxTopUp } = this.#policy.limits
    const balance = await chain.getBalance({ address: source })
    if (balance >= cost) throw new Rejection('GAS_NOT_NEEDED', '充值地址已有足够的原生币')
    if (cost - balance > maxTopUp) throw new Rejection('TOPUP_TOO_LARGE', '补 gas 金额超过单次上限')
    // 留 50% 余量，避免等待期间费用上涨导致二次补给；余量是可选的，不能因为它超限而拒绝必需的部分
    return minBigInt((cost * 3n) / 2n - balance, maxTopUp)
  }

  async #checkRelayerBudget(chain: Client, p: Proposal, recent: Operation[], topUp: bigint, budget: bigint): Promise<void> {
    const { limits } = this.#policy
    const toAddress = sum(recent.filter((o) => o.index === p.index).map((o) => o.topUp))
    if (topUp > 0n && toAddress + topUp > limits.maxTopUpPerAddressDaily) {
      throw new Rejection('BUDGET_EXCEEDED', '该地址 24 小时补 gas 累计超限')
    }
    if (sum(recent.map((o) => o.budget)) + budget > limits.relayerDailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', 'relayer 24 小时总预算耗尽')
    }
    const reserved = sum(this.#store.pendingOperations().filter((o) => o.id !== p.id).map((o) => o.budget))
    if ((await chain.getBalance({ address: this.#keys.relayer.address })) < reserved + budget) {
      throw new Rejection('RELAYER_UNDERFUNDED', 'relayer 余额不足，请充值')
    }
  }

  /** 最小的可用 nonce：跳过未结算及重组后仍未决的操作占用的，同时能填补空洞。 */
  async #nextNonce(chain: Client, sender: Address): Promise<number> {
    const taken = new Set(this.#store.pendingOperations().filter((o) => o.sender === sender).map((o) => o.nonce))
    let nonce = await chain.getTransactionCount({ address: sender })
    while (taken.has(nonce)) nonce++
    return nonce
  }

  // ---- 熔断 ----

  /** 代币自身造成的失败；达到阈值即持久化熔断并告警。 */
  async #fault(asset: Address, kind: FaultKind, index: number, operationId: string | null): Promise<void> {
    const now = await this.#clock.now()
    const reason = this.#store.recordFault(
      { asset, kind, index, operationId, at: now },
      { since: now - DAY_MS, threshold: this.#policy.guards.breakerFailures },
    )
    if (reason) alert(`token-paused:${asset}`, '代币行为异常，已自动熔断', { asset, reason, id: operationId })
  }

  /** 余额、nonce、授权状态都在同一个快照上核对过，此时预演失败只能归因于代币合约自身，除非快照本身已被重组掉。 */
  async #recordSimulationFault(p: Proposal, err: unknown, snap: Snapshot): Promise<void> {
    if (p.asset === 'native' || !(err instanceof Rejection)) return
    if (err.code !== 'SIMULATION_FAILED' && err.code !== 'GAS_LIMIT_EXCEEDED') return
    if (await isCanonical(this.#client, snap)) await this.#fault(p.asset, 'simulation', p.index, null)
    else log.warn('预演所依据的区块已被重组，不计入代币故障', { id: p.id, asset: p.asset, block: snap.number })
  }

  /** 确证为合约层故障时转成 SIMULATION_FAILED；节点与网络错误原样抛出，绝不误熔断诚实代币。 */
  async #read<T>(chain: Client, fn: () => Promise<T>, token: Address): Promise<T> {
    try {
      return await fn()
    } catch (err) {
      if (err instanceof Rejection) throw err
      if (await isContractFault(chain, token, err)) throw new Rejection('SIMULATION_FAILED', errorMessage(err))
      throw err
    }
  }
}

function transferCall(token: TokenPolicy, to: Address, amount: bigint): Call {
  return { to: token.address, value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [to, amount] }) }
}

function sum(list: bigint[]): bigint {
  return list.reduce((a, b) => a + b, 0n)
}

function maxBigInt(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}

function minBigInt(a: bigint, b: bigint): bigint {
  return a < b ? a : b
}

/** 与 n 等字节长度的全 0xff 上界值，确保 native.transfer 的 L1 数据费预估不低于最终实际发送值的编码成本。 */
function worstByteValue(n: bigint): bigint {
  if (n <= 0n) return 0n
  return BigInt(`0x${'ff'.repeat(Math.ceil(n.toString(16).length / 2))}`)
}
