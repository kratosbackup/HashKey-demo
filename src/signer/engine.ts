import {
  decodeFunctionResult,
  encodeFunctionData,
  keccak256,
  parseSignature,
  stringToHex,
  TransactionReceiptNotFoundError,
  type Address,
  type Hash,
  type Hex,
  type LocalAccount,
} from 'viem'
import {
  authorizationExpiry,
  CANCEL_GAS,
  eip3009Abi,
  erc20Abi,
  finalHeight,
  isCanonical,
  isContractFault,
  isTransportError,
  LOCAL_CHAIN_ID,
  pinnedTo,
  requiredBalance,
  rollupFee,
  worstByteValue,
  type Client,
  type Fees,
} from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { checkAuthorization, deploymentId, type Authorization } from '../shared/destination.ts'
import { checkFees, computeInitialFees, lowestReplacementFees, maxStep, minBump, type Admission, type FeePolicy, type Market, type Previous } from '../shared/fees.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import {
  conflicts,
  isRelayed,
  METHODS,
  Rejection,
  type Method,
  type Proposal,
  type RejectionCode,
  type Settlement,
  type SignedOperation,
  type SignerStatus,
} from '../shared/protocol.ts'
import { CANCEL_FALLBACK_CODES, isSelfCancelSignature } from '../shared/self-cancel.ts'
import { transferTypedData } from '../shared/x402.ts'
import { Clock } from './clock.ts'
import { Flows } from './flows.ts'
import type { Keystore } from './keystore.ts'
import { tokenValue, type Policy, type TokenPolicy } from './policy.ts'
import { Settler } from './settlement.ts'
import { isLive, type FaultKind, type Operation, type Signature, type SignerStore } from './store.ts'
import { authorizationUsed, sameAddress, TokenFault } from './token.ts'
import { X402Guard } from './x402-guard.ts'

const DAY_MS = 86_400_000
const HOUR_MS = 3_600_000
/** 每分钟允许豁免 R19 的精确 open/reorged 重放次数上限（防止重放绕过限流洪泛）。 */
const MAX_OPEN_REPLAYS_PER_MIN = 30
const REPLAY_WINDOW_MS = 60_000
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

/** 替换为什么急：emergency 是客观紧急救援，coldMoved 是其中旧签名还付往旧冷地址的那一种。 */
interface Urgency { emergency: boolean; coldMoved: boolean }

/** 充值地址还差的手续费：required 缺了就办不成，missing 够付较高的出价，wanted 另含余量。 */
interface Shortfall { required: bigint; missing: bigint; wanted: bigint }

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
  source: LocalAccount
  recipient: Address
  cold: Address
  sender: Address
  amount: bigint
  fees: Fees
  fingerprint: string
  now: number
}

/** 已通过准入的提案，连同决定它能否豁免某些规则的链上事实。 */
interface Admitted extends Request {
  snap: Snapshot
  market: Market
  /** 上一版签名要看的费率准入条件；首次签名没有。 */
  replacing: Omit<Admission, 'fees'> & { last: Previous } | undefined
  nonce: number
  /** 为哪笔在途的充值地址自付操作补 gas；首次提案与替换同一判据。 */
  remedialFor: Operation | undefined
  /** 这笔补气在救同资产一笔卡住的归集：在途付不起手续费，或已经挂起。 */
  rescue: boolean
  /** 只够充值地址付一笔自取消的补气：清理挂起归集的 nonce，或替换已无法原样加价的在途操作。全程不碰代币合约。 */
  cancelTopUp: boolean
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
  readonly #flows: Flows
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
    this.#flows = new Flows(client, store, (index) => keys.depositAddress(index))
    store.pin('deployment', this.#deployment)
    store.pin('relayer', keys.relayer.address)
    store.pin('guardians', [...policy.guardians].sort().join(','))
    this.x402 = new X402Guard(client, store, policy, keys, this.#clock)
    this.#settler = new Settler({
      client, store, policy, keys, clock: this.#clock, flows: this.#flows,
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
    // 与其他期限共用单调时钟：系统时间被回拨时，过期的授权不能复活
    const now = await this.#clock.now()
    if (auth.change.expiresAt * 1000 <= now) throw reject('授权已过期')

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
    this.#store.addAuthorization(auth, now)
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
      cooldownSeconds: p.guards.cooldownSeconds,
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
    const { method, token } = this.#checkStatic(p, cold?.address, existing !== undefined)
    const relayed = isRelayed(method)
    const tokenPaused = token !== undefined && this.#store.paused(token.address)
    const fees: Fees = { maxFeePerGas: BigInt(p.maxFeePerGas), maxPriorityFeePerGas: BigInt(p.maxPriorityFeePerGas) }
    if (existing) this.#checkReplacement(p, method, existing, last!, fees)
    else if (p.attempt !== 0) throw new Rejection('ATTEMPT_OUT_OF_ORDER', '首次提案的 attempt 必须是 0')

    const source = this.#keys.deposit(p.index)
    const recipient = method === 'gas.topUp' ? source.address : cold!.address
    if (p.destination !== recipient) throw new Rejection('DESTINATION_NOT_ALLOWED', '收款地址不在授权范围内')
    const sender = relayed ? this.#keys.relayer.address : source.address

    const { number, hash, timestamp, baseFeePerGas } = await this.#client.getBlock({ blockTag: 'latest' })
    const snap: Snapshot = { number, hash, timestamp, baseFee: baseFeePerGas ?? 0n, chain: pinnedTo(this.#client, hash) }
    try {
      return await this.#proposeAt(snap, {
        p, method, relayed, token, tokenPaused, existing, last, source, recipient, cold: cold!.address, sender,
        amount: BigInt(p.amount), fees, fingerprint, now,
      })
    } catch (err) {
      // 所依据的区块已被重组：当时得出的结论与读取错误都不成立，让调用方原样重试
      await this.#requireCanonical(snap)
      await this.#recordSimulationFault(p, err, snap)
      throw err
    }
  }

  async #requireCanonical(snap: Snapshot): Promise<void> {
    if (!(await isCanonical(this.#client, snap))) throw new Rejection('BUSY', '签发所依据的区块刚被重组，请稍后重试')
  }

  async #proposeAt(snap: Snapshot, request: Request): Promise<SignedOperation> {
    const { p, method, relayed, token, tokenPaused, existing, last, source, cold, sender, amount, fees, now } = request
    const { chain } = snap
    const mined = await chain.getTransactionCount({ address: source.address })
    const remedialFor = method === 'gas.topUp' ? this.#remedialTarget(p, mined) : undefined
    const stranded = method === 'gas.topUp' && !remedialFor
      ? this.#suspendedSelfPaid(p.index, source.address).filter((o) => o.asset === p.asset && o.nonce >= mined)
      : []
    const rescue = remedialFor !== undefined || stranded.length > 0
    // 前面留有空洞的归集必须先清理，才轮得到它自己
    const cancelTopUp = rescue && (tokenPaused || (remedialFor ? this.#cancelling(remedialFor) : stranded.some((o) => o.nonce > mined)))
    // 已熔断代币阻断一切新操作；在途操作仍可自取消，不碰代币的补气也照常放行，否则会占住 nonce、连累其他健康资产
    if (tokenPaused && !existing && !cancelTopUp) throw new Rejection('TOKEN_PAUSED', '该代币已熔断，等待人工排查')
    if (!existing && this.#store.pendingOperations().some((o) => o.index === p.index && (!remedialFor || (o.status === 'open' && conflicts(method, o.method))))) {
      throw new Rejection('INDEX_BUSY', '该地址有未结算的操作')
    }
    const nonce = existing?.nonce ?? (await this.#nextNonce(chain, sender))
    const previous = existing && last ? this.#previous(existing, last, cold, snap.timestamp) : undefined
    const market: Market = { baseFee: snap.baseFee, marketTip: await this.#marketTip() }
    const remedialSig = remedialFor && this.#store.signatures(remedialFor.id).at(-1)
    // 代币已熔断就不能再调用它；授权已被外部消费但 relayer nonce 还空着时，不自取消会留下无人认领的 nonce 空洞
    const cancelNeeded = Boolean(existing && !previous?.selfCancel
      && ((tokenPaused && !cancelTopUp) || (await this.#authorizationTaken(chain, existing, token, source.address))))
    const admission = {
      attempt: p.attempt, cancelNeeded,
      remedialFor: remedialFor && remedialSig ? this.#previous(remedialFor, remedialSig, cold, snap.timestamp) : undefined,
    }
    const admitted: Admitted = {
      ...request, snap, market, nonce, remedialFor, rescue, cancelTopUp, replacing: previous && { ...admission, last: previous },
    }
    // 0 额原生币提案只为释放 nonce，从头到尾都是自取消；其余新提案一律不得低于最小归集额
    if (method === 'native.transfer' && !existing && amount < this.#policy.nativeMinSweep
      && !(amount === 0n && this.#suspendedSelfPaid(p.index, sender).some((o) => o.nonce >= nonce))) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    this.#checkCooldown(admitted, now)
    if (existing && (relayed ? await chain.getTransactionCount({ address: sender }) : mined) > nonce) {
      throw new Rejection('NONCE_CONSUMED', '该操作的 nonce 已上链，无法替换')
    }

    const { objectiveEmergency } = checkFees(this.#feePolicy, market, { ...admission, fees, last: previous })

    if (!previous?.selfCancel && !cancelNeeded && amount > 0n) {
      const urgency = { emergency: objectiveEmergency, coldMoved: previous?.coldMoved ?? false }
      /** 眼下在尝试的那一种：补气降级为只够自取消之后，办不办得成也要按降级后的算，否则会把走得通的补气作废。 */
      let current = admitted
      const transfer = async () => this.#sign(current, await this.#transferPlan(current, urgency))
      /** 换谁来出价都办不成：连不留余量的最低出价也走不通，才轮得到退路。 */
      const hopeless = async (err: unknown): Promise<boolean> =>
        err instanceof Rejection && (CANCEL_FALLBACK_CODES.has(err.code) || err.code === 'NEEDS_GAS')
        && !(await this.#cheaperWorks(current, urgency, err.code))
      try {
        return await transfer().catch(async (err: unknown) => {
          // 被救的归集已无法原样重发（代币拉黑了该地址、余额已消失、费用超限），退一步只补一笔自取消的手续费
          if (!rescue || cancelTopUp || (err instanceof Rejection && err.code === 'GAS_NOT_NEEDED') || !(await hopeless(err))) throw err
          await this.#recordSimulationFault(p, err, snap)
          current = { ...admitted, cancelTopUp: true }
          return transfer().catch((second: unknown) => {
            // 余额早已够自取消，就把补不了气的真实原因告诉提案方，它据此改走清理；只说「不缺 gas」会让它一直等下去
            throw !existing && second instanceof Rejection && second.code === 'GAS_NOT_NEEDED' ? err : second
          })
        })
      } catch (err) {
        // 不等紧急情况也该释放的 nonce：已经不需要的补气，和旧版本签出的低于最小额的清理交易
        const moot = (method === 'gas.topUp' && err instanceof Rejection && err.code === 'GAS_NOT_NEEDED')
          || (method === 'native.transfer' && amount < this.#policy.nativeMinSweep)
        if (!existing || !(objectiveEmergency || moot) || !(await hopeless(err))) throw err
        // 自取消只是释放 nonce，代币的故障仍要照常计数
        await this.#recordSimulationFault(p, err, snap)
      }
    }
    return this.#sign(admitted, await this.#cancelPlan(admitted))
  }

  /**
   * 这次出价被拒（code）后，换成不留余量的最低合法出价是否就办得成，或缺的手续费还补得上。
   * 办得成就只退回原来的拒绝码，绝不改签自取消：否则提案方抬高出价，就能让签名机亲手作废一笔健康的归集。
   * 与价格无关的拒绝换个价仍会被拒，所以不必区分拒绝码。两个驱动被拒后都会退到这个价再试（见 shared/recovery.ts）。
   */
  async #cheaperWorks(a: Admitted, urgency: Urgency, code: RejectionCode): Promise<boolean> {
    const lowest = a.replacing ? lowestReplacementFees(this.#feePolicy, a.market, a.replacing) : computeInitialFees(this.#feePolicy, a.market, 0n)
    let refused = code
    if (lowest && lowest.maxFeePerGas < a.fees.maxFeePerGas) {
      const trial = { ...a, fees: lowest }
      try {
        await this.#reserve(trial, await this.#transferPlan(trial, urgency))
        return true
      } catch (err) {
        if (!(err instanceof Rejection)) throw err
        refused = err.code
      }
    }
    return refused === 'NEEDS_GAS' && this.#fundable(a, urgency)
  }

  /**
   * 在途归集付不起替换的手续费时，补气是否还走得通。走得通就只能补气，走不通才轮到自取消，否则旧签名永远作废不了。
   * 与 gas.topUp 提案走同一条路径，出价取不留余量的市场价：提案方无法靠抬价，或先占住一笔补气，把走得通说成走不通。
   */
  async #fundable(a: Admitted, { coldMoved }: Urgency): Promise<boolean> {
    const usual = computeInitialFees(this.#feePolicy, a.market, 0n)
    const pending = this.#store.pendingOperations().find((o) => o.index === a.p.index && o.method === 'gas.topUp')
    if (pending && (usual || this.#store.signatures(pending.id).at(-1)!.maxFeePerGas >= a.market.baseFee)) return true
    // 市价已超过策略上限，补气发不出去。旧签名若付往旧冷地址，等市价回落时它就可能先上链，不能等；其余等一等无妨
    if (!usual) return !coldMoved
    const sender = this.#keys.relayer.address
    const topUp: Admitted = {
      ...a, p: { ...a.p, id: '' }, method: 'gas.topUp', relayed: true, existing: undefined, last: undefined, replacing: undefined,
      recipient: a.source.address, sender, nonce: await this.#nextNonce(a.snap.chain, sender),
      fees: usual, remedialFor: a.existing, rescue: true,
    }
    try {
      await this.#reserve(topUp, await this.#transferPlan(topUp, { emergency: false, coldMoved: false }))
      return true
    } catch (err) {
      if (!(err instanceof Rejection) || !CANCEL_FALLBACK_CODES.has(err.code)) throw err
      return err.code === 'GAS_NOT_NEEDED' // 市价付得起，只是这次出价过高
    }
  }

  /** 这份方案要占用的预算，按全部 attempt 的最大值保留；装不下就拒绝。 */
  async #reserve(admitted: Admitted, plan: Plan): Promise<Pick<Operation, 'topUp' | 'budget' | 'fee'>> {
    const { p, relayed, existing, sender, nonce, now } = admitted
    const topUp = maxBigInt(existing?.topUp ?? 0n, plan.topUp)
    const budget = relayed ? maxBigInt(existing?.budget ?? 0n, plan.topUp + plan.cost) : 0n
    const fee = relayed ? 0n : maxBigInt(existing?.fee ?? 0n, plan.cost)
    if (relayed) await this.#checkRelayerBudget(admitted, topUp, budget)
    else if (selfPaidFees([...this.#store.chargedOperations(now - DAY_MS).filter((o) => o.id !== p.id), { sender, nonce, fee }]) > this.#policy.guards.sweepFeeDailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', '充值地址自付手续费的 24 小时总上限已用完')
    }
    return { topUp, budget, fee }
  }

  /** 操作与签名同一事务落盘之后，签名才允许离开进程。 */
  async #sign(admitted: Admitted, plan: Plan): Promise<SignedOperation> {
    const { snap, p, method, existing, sender, nonce, amount, fees, fingerprint, now } = admitted
    const reserved = await this.#reserve(admitted, plan)

    await this.#requireCanonical(snap)
    const raw = await plan.account.signTransaction({ type: 'eip1559', chainId: LOCAL_CHAIN_ID, nonce, gas: plan.gas, ...plan.call, ...fees })
    const hash = keccak256(raw)
    // 重组后重新提案可能得到逐字节相同的交易；一笔交易只能归属一个操作
    if (this.#store.claimedByOther(p.id, hash)) {
      throw new Rejection('DUPLICATE_TRANSACTION', '完全相同的交易已由另一个操作签出，请继续那个操作或调整费用')
    }
    const operation: Operation = existing
      ? { ...existing, ...reserved, signedAt: now }
      : {
          ...plan.basis, id: p.id, method, index: p.index, asset: p.asset, amount, sender, nonce,
          status: 'open', settledHash: null, settledBlockHash: null, ...reserved, signedAt: now, openedAt: now, concludedAt: null,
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
    return isSelfCancelSignature(sig, op.sender)
  }

  /** 最新一版签名已是自取消；此后的替换只会继续自取消。 */
  #cancelling(op: Operation): boolean {
    const last = this.#store.signatures(op.id).at(-1)
    return last !== undefined && this.#isSelfCancel(op, last)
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
  #checkStatic(p: Proposal, cold: Address | undefined, replacement: boolean): { method: Method; token: TokenPolicy | undefined } {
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
    // 原生币的下限取决于是不是清理交易，稍后再查
    if (token && BigInt(p.amount) < token.minSweep) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    // 替换交易的上限取决于是否属于紧急救援，由 checkFees 判定
    const [maxFee, tip] = [BigInt(p.maxFeePerGas), BigInt(p.maxPriorityFeePerGas)]
    if (tip > maxFee || (!replacement && (maxFee > limits.maxFeePerGasGwei || tip > limits.maxPriorityFeePerGasGwei))) {
      throw new Rejection('FEE_TOO_HIGH', 'gas 单价超过上限')
    }
    return { method, token }
  }

  /**
   * 这笔补 gas 服务于哪笔在途操作。它用 relayer 的 nonce，与充值地址隔离，所以允许在地址被占用时补一笔。
   * 重组后同一地址可能同时有几笔未决操作，只有 nonce 最小且尚未上链的那笔在挡路，补给它：
   * 同资产的 erc20.transfer，或正在为同资产挂起归集疏通 nonce 的清理交易。
   */
  #remedialTarget(p: Proposal, mined: number): Operation | undefined {
    const [head] = this.#store.pendingOperations()
      .filter((o) => o.index === p.index && !isRelayed(o.method) && o.nonce >= mined)
      .sort((a, b) => a.nonce - b.nonce)
    if (!head) return undefined
    const serves = head.method === 'erc20.transfer'
      ? head.asset === p.asset
      : this.#cancelling(head) && this.#suspendedSelfPaid(p.index, head.sender).some((o) => o.asset === p.asset && o.nonce >= head.nonce)
    return serves ? head : undefined
  }

  /** 替换要求连续、同内容且加价。 */
  #checkReplacement(p: Proposal, method: Method, existing: Operation, last: Signature, fees: Fees): void {
    if (existing.status !== 'open' && existing.status !== 'reorged') throw new Rejection('OPERATION_CLOSED', '操作已结束')
    if (p.attempt !== last.attempt + 1) throw new Rejection('ATTEMPT_OUT_OF_ORDER', 'attempt 必须连续')
    if (existing.method !== method || existing.index !== p.index || existing.asset !== p.asset || existing.amount !== BigInt(p.amount)) {
      throw new Rejection('ID_REUSED', '替换交易不能改变方法、地址、资产或数量')
    }
    if (fees.maxFeePerGas < minBump(last.maxFeePerGas) || fees.maxPriorityFeePerGas < minBump(last.maxPriorityFeePerGas)) {
      throw new Rejection('FEE_BUMP_TOO_SMALL', '替换交易至少加价 10%')
    }
  }

  /** R18。替换、救援补气，以及对 suspended 归集的清理与同 nonce 覆写不受冷却限制，其余规则照常适用。 */
  #checkCooldown({ p, method, relayed, existing, rescue, source, nonce, amount }: Admitted, now: number): void {
    // 0 额提案能走到这里，就已确认有挂起的归集在等它
    const recovers = !relayed && (amount === 0n
      || this.#suspendedSelfPaid(p.index, source.address).some((o) => o.nonce === nonce && o.asset === p.asset))
    if (existing || rescue || recovers) return
    const lastOpened = this.#store.lastOpenedAt(p.index, p.asset, method)
    if (lastOpened !== null && now - lastOpened < this.#policy.guards.cooldownSeconds * 1000) {
      throw new Rejection('COOLDOWN', '该地址仍在归集冷却期内')
    }
  }

  /**
   * 该地址挂起的自付归集。它们的旧签名仍可能上链，一直占着敞口与手续费预算，直到 nonce 被消费掉，
   * 所以只要还有一笔排在某个 nonce 上或其后，就允许 0 额清理那个 nonce，不问挂起的原因：
   * 逐一列举（代币消失、熔断、余额不可读、地址被拉黑、冷地址轮换……）总会漏掉一种，漏掉的那种就永远占着预算。
   * 放开是安全的：清理不转出任何本金，每笔挂起操作至多换来一次，手续费与它要作废的签名共用同一份预算。
   */
  #suspendedSelfPaid(index: number, sender: Address): Operation[] {
    return this.#store.liveOperations().filter((o) =>
      o.status === 'suspended' && !isRelayed(o.method) && o.index === index && sameAddress(o.sender, sender))
  }

  async #authorizationTaken(chain: Client, op: Operation, token: TokenPolicy | undefined, from: Address): Promise<boolean> {
    if (!op.authNonce || !token) return false
    return this.#read(chain, () => authorizationUsed(chain, token.address, { authorizer: from, nonce: op.authNonce! }), token.address)
  }

  // ---- 交易方案 ----

  /** 发送者付给自己的 0 值交易：不碰代币合约，只消费 nonce，仍受 R8/R11/R14/R15 约束。 */
  async #cancelPlan({ snap, relayed, existing, source, sender, nonce, fees }: Admitted): Promise<Plan> {
    const call = selfCall(sender)
    const [cost, sourceBalance] = await Promise.all([
      this.#cost(snap.chain, call, nonce, CANCEL_GAS, fees), snap.chain.getBalance({ address: sender }),
    ])
    // relayer 的余额与其他在途占用一起核对；充值地址付不起时提案方据此改走补气
    if (!relayed && sourceBalance < cost) throw new Rejection('INSUFFICIENT_BALANCE', '充值地址的原生币不足以支付自取消手续费')
    return {
      basis: existing ?? { ...startOf(snap), sourceBalance }, account: relayed ? this.#keys.relayer : source,
      call, gas: CANCEL_GAS, recipient: sender, cost, topUp: 0n, sent: 0n,
    }
  }

  async #transferPlan(a: Admitted, { emergency, coldMoved }: Urgency): Promise<Plan> {
    const { snap: { chain }, p, method, token, source, recipient, sender, nonce, amount, fees, existing, cancelTopUp } = a
    const draft = await this.#draft(a)
    const { basis, account, call } = draft
    const callsToken = call.data !== '0x'
    if (callsToken) this.#checkExposure(p, token!, { method, sender, nonce, amount, authNonce: basis.authNonce })
    const gas = await this.#estimate(chain, sender, call, draft.gasCap, callsToken ? recipient : undefined)
    if (callsToken) await this.#checkEffect(chain, sender, token!, source.address, recipient, amount, call, gas)

    const shortfall = method === 'gas.topUp' ? await this.#gasShortfall(a) : null
    // 旧版本签出过低于最小额的清理交易，它们的替换也按救援处理
    const salvage = method === 'native.transfer' && (emergency || (existing !== undefined && existing.amount < this.#policy.nativeMinSweep))
    // 实际转出多少要等手续费算完才知道，先按同字节数的上界估 L1 费用
    const atMost = shortfall?.wanted ?? (method === 'native.transfer' ? amount : 0n)
    const cost = await this.#cost(chain, { ...call, value: worstByteValue(atMost) }, nonce, gas, fees)
    let sent = amount
    if (method === 'native.transfer') {
      // 首签时余额必须足额；替换时可能已被浅重组带走一部分，只转还在的
      sent = minBigInt(amount, basis.sourceBalance) - cost
      // R12 只看扣费前的数额，与看门狗计时的门槛是同一个：若要求扣费后仍不低于 T，刚过 T 的余额就一直计时却永远归集不了。
      // 归集划不划算由 R13 把关；什么都转不出才轮到自取消
      if (sent <= 0n) throw new Rejection('UNECONOMIC', '余额扣除手续费后什么都转不出')
      call.value = sent
    }
    // R13。补给会留在地址上供归集消耗，按全部花掉计算；清理与紧急救援的目的是释放 nonce 或改付新冷地址，不论是否划算
    const exempt = cancelTopUp || coldMoved || salvage
    const value = method === 'native.transfer' ? sent : tokenValue(token!, amount)
    const { minValueToCost } = this.#policy.limits
    const topUp = shortfall ? await this.#affordableTopUp(a, shortfall, cost, exempt ? null : value / minValueToCost) : 0n
    if (shortfall) call.value = sent = topUp
    if (!exempt && value < (cost + topUp) * minValueToCost) {
      throw new Rejection('UNECONOMIC', '归集价值没有明显高于手续费')
    }
    if (method === 'erc20.transfer' && (await chain.getBalance({ address: source.address })) < cost) {
      throw new Rejection('NEEDS_GAS', '充值地址的原生币不足以支付手续费')
    }
    return { basis, account, call, gas, recipient, cost, topUp, sent }
  }

  /** 核对链上余额并构造交易；calldata 只可能来自这里的几个分支。 */
  async #draft({ snap, p, method, token, existing, source, recipient, amount, cancelTopUp, remedialFor }: Admitted): Promise<Draft> {
    const { gas } = this.#policy.limits
    const { chain } = snap
    const basis = startOf(snap)
    if (method === 'native.transfer') {
      const sourceBalance = await chain.getBalance({ address: source.address })
      if (!existing) await this.#requireFinalNative(source.address, sourceBalance, amount)
      // 手续费从余额里扣，估算阶段用 1 wei
      return { basis: { ...basis, sourceBalance }, account: source, call: { to: recipient, value: 1n, data: '0x' }, gasCap: gas.native }
    }
    const topUp = { account: this.#keys.relayer, call: { to: recipient, value: 0n, data: '0x' }, gasCap: gas.topUp } as const
    if (cancelTopUp) return { basis: { ...basis, sourceBalance: 0n }, ...topUp }

    const sourceBalance = await this.#read(
      chain, () => chain.readContract({ address: token!.address, abi: erc20Abi, functionName: 'balanceOf', args: [source.address] }), token!.address,
    )
    if (sourceBalance < amount) throw new Rejection('INSUFFICIENT_BALANCE', '代币余额不足')
    // 替换与补救沿用原操作签发时核对过的本金：深重组后也必须能继续推进，否则在途操作会被锁死
    const final = existing || remedialFor ? null : await this.#finalBasis(snap, token!, source.address, sourceBalance, amount)
    if (method === 'gas.topUp') return { basis: { ...basis, ...final, sourceBalance }, ...topUp }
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

  /** 原生币同样只签已终结的本金：一次浅重组若能带走它，签出的归集就会挂起，而地址上连清理它的手续费都没有。 */
  async #requireFinalNative(owner: Address, balance: bigint, amount: bigint): Promise<void> {
    const final = await finalHeight(this.#client, this.#policy.finality)
    const settled = final < 0 ? 0n : await this.#client.getBalance({ address: owner, blockNumber: BigInt(final) })
    if (minBigInt(balance, settled) < amount) throw new Rejection('INSUFFICIENT_BALANCE', '已终结的原生币余额不足')
  }

  /**
   * 已终结区块上的余额。签发所在的区块若被重组，结算时的守恒核对只能从这里起算；
   * 而到那时标准全节点往往已裁剪这段状态，所以签发时就读出来一并落盘。
   * 只签已终结的本金：当前余额扣掉未终结的入账后仍须足额，且不得多于终结余额减去未终结的转出——多出的没有日志可查。
   * 收支与结算时的守恒核对用同一口径（Flows），所以签发时成立，之后任何静默盗币就都会让结算不守恒。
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
    const { incoming, credited, signedOut } = await this.#flows.between(token.address, owner, startFinalBlock, Number(snap.number))
    const settled = balance - incoming >= amount ? balance - incoming : balance - (await this.#read(this.#client, credited, token.address))
    // 结算时能拿来解释扣款的只有本系统签出的转出，所以这里必须先扣掉，也只扣这些
    if (settled < amount || settled > finalBalance - (await this.#read(this.#client, signedOut, token.address))) throw unfinalized()
    // 以上按高度读取，与钉死在快照上的余额未必同属一条链
    await this.#requireCanonical(snap)
    return { startFinalBlock, finalBalance }
  }

  /**
   * 同一地址同一代币任一时刻至多一个未证实的授权 nonce。只信本地账本与链上的真实变化，不信代币自报的 authorizationState：
   * - 还有未结案的操作（含 suspended），就复用它的 nonce，新旧两份在链上互斥；代币说它已用掉，也要核实到它确实把钱交到了冷地址，才另签一个。
   * - 已结算、结算交易仍在原区块上的，nonce 就已用掉，代币改口说没用过也不复用；结算交易已被重组移走的，等同未结案。
   * - 只有已失败的（授权早已过期），才在链上确认没用掉时复用：旧授权可能已被他人看到。
   */
  async #authorizationNonce(chain: Client, token: TokenPolicy, from: Address, p: Proposal): Promise<Hex> {
    const last = this.#store.lastRelay(p.index, p.asset)
    const live = this.#store.liveOperations().filter((o) => o.index === p.index && o.asset === p.asset && o.authNonce !== null)
    for (const nonce of new Set([...live.map((o) => o.authNonce!), ...(last ? [last.authNonce!] : [])])) {
      const shared = this.#store.operationsByAuthNonce(p.asset, nonce)
      const settled = shared.filter((o) => o.status === 'settled')
      if ((await Promise.all(settled.map((o) => this.#landed(o)))).includes(true)) continue
      if (settled.length > 0) return nonce
      const pending = shared.filter(isLive)
      const taken = await this.#authorizationTaken(chain, pending[0] ?? last!, token, from)
      if (!taken) return nonce
      if (pending.length > 0 && !(await Promise.all(pending.map((o) => this.#settler.delivered(o)))).includes(true)) return nonce
    }
    return keccak256(stringToHex(`${this.#deployment}:${token.address}:${from}:${p.id}`))
  }

  /** 已结算操作的交易是否仍在原来的区块上成功执行。 */
  async #landed({ settledHash, settledBlockHash }: Operation): Promise<boolean> {
    if (!settledHash) return true
    const receipt = await this.#client.getTransactionReceipt({ hash: settledHash }).catch((err: unknown) => {
      if (err instanceof TransactionReceiptNotFoundError) return null
      throw err
    })
    return receipt?.status === 'success' && (settledBlockHash === null || receipt.blockHash === settledBlockHash)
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

  /**
   * 随后那笔代币归集（或自取消）还差多少手续费。required 缺了就办不成；wanted 含可选的余量，避免等待期间费用上涨导致二次补给。
   * 为在途操作补救时，required 按它下一次替换的最低合法出价核算，wanted 按允许的最大加价。
   */
  async #gasShortfall({ snap: { chain, baseFee, timestamp }, market, token, source, cold, amount, fees, remedialFor, cancelTopUp }: Admitted): Promise<Shortfall> {
    const { maxTopUp, maxCostPerTx } = this.#policy.limits
    const call = cancelTopUp ? selfCall(source.address) : transferCall(token!, cold, amount)
    const gas = cancelTopUp ? CANCEL_GAS : await this.#estimate(chain, source.address, call, this.#policy.limits.gas.erc20, cold)
    // 先预演后续代币转账，避免给静态扣费等异常代币白耗 relayer 原生币
    if (!cancelTopUp) await this.#checkEffect(chain, source.address, token!, source.address, cold, amount, call, gas)
    const nonce = await chain.getTransactionCount({ address: source.address })
    /** 这个出价的总手续费；超过单笔上限时为 null。 */
    const costOf = ({ maxFeePerGas, maxPriorityFeePerGas }: Fees) =>
      this.#cost(chain, call, nonce, gas, { maxFeePerGas, maxPriorityFeePerGas: minBigInt(maxPriorityFeePerGas, maxFeePerGas) }).catch((err: unknown) => {
        if (err instanceof Rejection && err.code === 'COST_TOO_HIGH') return null
        throw err
      })
    const replaced = remedialFor && this.#store.signatures(remedialFor.id).at(-1)
    let lowest: bigint | null
    let ample: bigint | null
    if (!replaced) lowest = ample = await costOf(fees)
    else {
      const last = this.#previous(remedialFor!, replaced, cold, timestamp)
      const bid = lowestReplacementFees(this.#feePolicy, market, {
        attempt: replaced.attempt + 1, last, cancelNeeded: !last.selfCancel && this.#store.paused(remedialFor!.asset),
      })
      lowest = await costOf(bid)
      const ceiling = maxBigInt(maxStep(replaced.maxFeePerGas), maxBigInt(fees.maxFeePerGas, bid.maxFeePerGas))
      ample = lowest === null ? null : await costOf({ ...fees, maxFeePerGas: ceiling })
      // 再加价就超过单笔上限，而旧签名仍可上链时，只补旧签名自己需要的
      if (lowest === null && replaced.maxFeePerGas >= baseFee
        && (this.#isSelfCancel(remedialFor!, replaced) || (!cancelTopUp && sameAddress(replaced.destination, cold)))) {
        lowest = await requiredBalance(chain, replaced.raw)
        if (lowest > maxCostPerTx) lowest = null
      }
    }
    if (lowest === null) throw new Rejection('COST_TOO_HIGH', '总手续费（含 L1 费用）超过单笔上限')
    const balance = await chain.getBalance({ address: source.address })
    const target = maxBigInt(ample ?? 0n, lowest)
    if (balance >= target) throw new Rejection('GAS_NOT_NEEDED', '充值地址已有足够的原生币')
    if (lowest - balance > maxTopUp) throw new Rejection('TOPUP_TOO_LARGE', '补 gas 金额超过单次上限')
    return { required: maxBigInt(lowest - balance, 0n), missing: target - balance, wanted: minBigInt((target * 3n) / 2n - balance, maxTopUp) }
  }

  /** 余量是可选的：日预算、relayer 余额或归集价值（worth）装不下时只削减余量，绝不因此拒绝必需的部分。 */
  async #affordableTopUp(a: Admitted, { required, missing, wanted }: Shortfall, cost: bigint, worth: bigint | null): Promise<bigint> {
    const { address, day, funds } = await this.#relayerRoom(a)
    const room = [address, day - cost, funds - cost, ...(worth === null ? [] : [worth - cost])].reduce(minBigInt, wanted)
    if (required > 0n) return maxBigInt(required, room)
    // 已付得起最低出价，再补一点点也到不了更高的出价：让提案方直接按最低价重发
    if (room < missing) throw new Rejection('GAS_NOT_NEEDED', '充值地址的原生币已够支付最低合法出价')
    return room
  }

  /** relayer 还能为这笔提案花多少：该地址的补 gas 日额度、全局日预算、除去其他在途占用后的余额。 */
  async #relayerRoom({ snap: { chain }, p, now }: Admitted): Promise<{ address: bigint; day: bigint; funds: bigint }> {
    const { limits } = this.#policy
    const charged = this.#store.chargedOperations(now - DAY_MS).filter((o) => o.id !== p.id)
    const reserved = sum(this.#store.pendingOperations().filter((o) => o.id !== p.id).map((o) => o.budget))
    return {
      address: limits.maxTopUpPerAddressDaily - sum(charged.filter((o) => o.index === p.index).map((o) => o.topUp)),
      day: limits.relayerDailyBudget - sum(charged.map((o) => o.budget)),
      funds: (await chain.getBalance({ address: this.#keys.relayer.address })) - reserved,
    }
  }

  async #checkRelayerBudget(a: Admitted, topUp: bigint, budget: bigint): Promise<void> {
    const { address, day, funds } = await this.#relayerRoom(a)
    if (topUp > 0n && topUp > address) throw new Rejection('BUDGET_EXCEEDED', '该地址 24 小时补 gas 累计超限')
    if (budget > day) throw new Rejection('BUDGET_EXCEEDED', 'relayer 24 小时总预算耗尽')
    if (budget > funds) throw new Rejection('RELAYER_UNDERFUNDED', 'relayer 余额不足，请充值')
  }

  /**
   * 最小的可用 nonce：跳过未结算及重组后仍未决的操作占用的，同时能填补空洞。
   * relayer 发出的操作只在 nonce 已被消费后才会挂起；深重组让这个 nonce 重新空出来时，它的签名又能上链，同样要跳过。
   * 充值地址挂起的归集则正等着同 nonce 的新交易来覆盖它。
   */
  async #nextNonce(chain: Client, sender: Address): Promise<number> {
    const pending = sender === this.#keys.relayer.address ? this.#store.liveOperations() : this.#store.pendingOperations()
    const taken = new Set(pending.filter((o) => o.sender === sender).map((o) => o.nonce))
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
      if (err instanceof TokenFault || (await isContractFault(chain, token, err))) throw new Rejection('SIMULATION_FAILED', errorMessage(err))
      throw err
    }
  }
}

/** 自取消：付给自己的空转账。 */
const selfCall = (sender: Address): Call => ({ to: sender, value: 0n, data: '0x' })

/** 签发基准中只取决于快照的部分。 */
const startOf = (snap: Snapshot) =>
  ({ authNonce: null, startBlock: Number(snap.number), startBlockHash: snap.hash, startFinalBlock: null, finalBalance: null })

function transferCall(token: TokenPolicy, to: Address, amount: bigint): Call {
  return { to: token.address, value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [to, amount] }) }
}

/** 自付手续费总额：同一地址同一 nonce 的交易至多上链一笔，按其中最贵的计，否则清理交易会被它要作废的签名占满的预算挡住。 */
function selfPaidFees(ops: Pick<Operation, 'sender' | 'nonce' | 'fee'>[]): bigint {
  const byNonce = new Map<string, bigint>()
  for (const { sender, nonce, fee } of ops) {
    const key = `${sender}:${nonce}`.toLowerCase()
    byNonce.set(key, maxBigInt(byNonce.get(key) ?? 0n, fee))
  }
  return sum([...byNonce.values()])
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
