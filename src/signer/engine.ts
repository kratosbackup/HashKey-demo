import {
  decodeFunctionData,
  decodeFunctionResult,
  encodeFunctionData,
  keccak256,
  parseEventLogs,
  parseSignature,
  parseTransaction,
  stringToHex,
  TransactionReceiptNotFoundError,
  type Address,
  type Hash,
  type Hex,
  type LocalAccount,
  type TransactionReceipt,
} from 'viem'
import {
  eip3009Abi,
  erc20Abi,
  finalHeight,
  isContractFault,
  isContractRevertError,
  isTransportError,
  LOCAL_CHAIN_ID,
  rollupFee,
  type Client,
  type Fees,
} from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { checkAuthorization, deploymentId, type Authorization } from '../shared/destination.ts'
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
import { transferTypedData } from '../shared/x402.ts'
import { Clock } from './clock.ts'
import type { Keystore } from './keystore.ts'
import { tokenValue, type Policy, type TokenPolicy } from './policy.ts'
import type { FaultKind, Operation, Signature, SignerStore } from './store.ts'
import { X402Guard } from './x402-guard.ts'

const DAY_MS = 86_400_000
const HOUR_MS = 3_600_000
/** 重组后交易可能落在比签名时更低的高度，查找事件时往前多看这么多块。 */
const REORG_MARGIN = 512

interface Call {
  to: Address
  value: bigint
  data: Hex
}

interface Draft {
  account: LocalAccount
  call: Call
  gasCap: bigint
  authNonce: Hex | null
  sourceBalance: bigint
  startBlock: number
  startBlockHash: Hash
}

/** 非紧急常规替换次数上限；超过此值仅保留给客观紧急解锁（冷地址轮换 / baseFee 超旧价 / 低有效小费 / 授权过期）。 */
const MAX_ROUTINE_ATTEMPT = 10
/** 每分钟允许豁免 R19 的精确 open/reorged 重放次数上限（防止重放绕过限流洪泛）。 */
const MAX_OPEN_REPLAYS_PER_MIN = 30
const REPLAY_WINDOW_MS = 60_000

/**
 * 确定性策略引擎。提案只是请求：余额、nonce、gas 用量、calldata 都由这里独立从链上读取或构造，
 * 收款地址只来自离线授权链。调用方必须串行调用（server 用互斥队列保证）。
 */
export class SignerEngine {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #policy: Policy
  readonly #keys: Keystore
  readonly #deployment: Hex
  readonly #clock: Clock
  readonly x402: X402Guard
  readonly #replayHits: number[] = []
  #destCache: { key: string; value: { address: Address; nonce: number } | null } | null = null

  constructor(client: Client, store: SignerStore, policy: Policy, keys: Keystore) {
    this.#client = client
    this.#store = store
    this.#policy = policy
    this.#keys = keys
    this.#deployment = deploymentId(keys.xpub)
    this.#clock = new Clock(client, store, policy.guards.clock)
    store.pin('deployment', this.#deployment)
    store.pin('relayer', keys.relayer.address)
    store.pin('guardians', [...policy.guardians].sort().join(','))
    this.x402 = new X402Guard(client, store, policy, keys, this.#clock)
  }

  // ---- 冷地址 ----

  /** 每次都核对数据库中的授权链原文；仅当授权链原文未变更时复用已验签结果，任何数据库篡改均立即重新验签并拒绝签名。 */
  async destination(): Promise<{ address: Address; nonce: number } | null> {
    const raw = this.#store.authorizations()
    const key = JSON.stringify(raw)
    if (this.#destCache && this.#destCache.key === key) return this.#destCache.value
    let current: { address: Address; nonce: number } | null = null
    for (const auth of raw) {
      const problem = await this.#checkAuthorization(auth, current)
      if (problem) throw new Error(`冷地址授权链校验失败，拒绝签名: ${problem}`)
      current = { address: auth.change.newDestination, nonce: auth.change.nonce }
    }
    this.#destCache = { key, value: current }
    return current
  }

  #checkAuthorization(auth: Authorization, current: { address: Address; nonce: number } | null): Promise<string | null> {
    return checkAuthorization(auth, {
      deployment: this.#deployment,
      previous: current?.address ?? null,
      nonce: (current?.nonce ?? 0) + 1,
      guardians: this.#policy.guardians,
    })
  }

  async authorizeDestination(auth: Authorization): Promise<{ address: Address; nonce: number }> {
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
      tokens: p.tokens.map((t) => {
        const unverified = this.#unverifiedExposure(t.address)
        return {
          address: t.address, symbol: t.symbol, mode: t.mode, decimals: t.decimals, minSweep: t.minSweep.toString(),
          maxUnverified: t.maxUnverified.toString(), unverified: unverified.toString(), paused: this.#store.paused(t.address),
        }
      }),
      x402: await this.x402.status(),
    }
  }

  // ---- 签名 ----

  async propose(p: Proposal): Promise<SignedOperation> {
    try {
      return await this.#propose(p)
    } catch (err) {
      // 余额与参数都已核对过，此时预演失败只能归因于代币合约自身
      if (err instanceof Rejection && (err.code === 'SIMULATION_FAILED' || err.code === 'GAS_LIMIT_EXCEEDED') && p.asset !== 'native') {
        this.#fault(p.asset, 'simulation', p.index, null, await this.#clock.now())
      }
      throw err
    }
  }

  /** R19：对 schema 校验失败（BAD_REQUEST，如 R1 夹带非法字段）的 propose 请求同样计入每小时提案速率上限（F-07）。 */
  async countRejectedProposal(): Promise<void> {
    const now = await this.#clock.now()
    const { guards } = this.#policy
    if (!this.#store.admitProposal(now, HOUR_MS, guards.maxProposalsPerHour)) {
      alert('rate-limited', '提案频率超过上限，疑似提案方失控', { limit: guards.maxProposalsPerHour })
      throw new Rejection('RATE_LIMITED', '一小时内的提案数已达上限')
    }
  }

  async #propose(p: Proposal): Promise<SignedOperation> {
    const existing = this.#store.operation(p.id)
    const signatures = existing ? this.#store.signatures(p.id) : []
    const fingerprint = JSON.stringify(p)
    const replay = signatures.find((s) => s.attempt === p.attempt)

    // 仅豁免当前处于未决（open/reorged）且提案指纹完全一致的精确 (id, attempt) 崩溃恢复重放（带独立每分钟限流桶防洪泛）；
    // 任何篡改字段的 ID_REUSED 重放、新提案或已结案操作重放一律先走 R19 限流（RT25-06）。
    if (replay && replay.proposal === fingerprint && (existing!.status === 'open' || existing!.status === 'reorged')) {
      const wallNow = Date.now()
      while (this.#replayHits.length > 0 && this.#replayHits[0]! <= wallNow - REPLAY_WINDOW_MS) this.#replayHits.shift()
      if (this.#replayHits.length >= MAX_OPEN_REPLAYS_PER_MIN) {
        // F-03：open/reorged 精确重放超速必须返回瞬态 BUSY，绝不可返回 RATE_LIMITED 触发本地清理已签意图导致 INDEX_BUSY / ID_REUSED 死锁
        throw new Rejection('BUSY', 'open 操作重放频率超过上限，请稍后重试')
      }
      this.#replayHits.push(wallNow)
      const cold = await this.destination()
      const isSelfCancel = sameAddress(replay.destination, this.#keys.relayer.address) && replay.amount === 0n
      if (existing!.method !== 'gas.topUp' && !isSelfCancel && replay.destination !== cold?.address) {
        throw new Rejection('DESTINATION_SUPERSEDED', '冷地址已变更，请用下一个 attempt 重新提案')
      }
      return { hash: replay.hash, raw: replay.raw, amount: replay.amount.toString() }
    }

    const now = await this.#clock.now()
    const { guards } = this.#policy
    if (!this.#store.admitProposal(now, HOUR_MS, guards.maxProposalsPerHour)) {
      alert('rate-limited', '提案频率超过上限，疑似提案方失控', { limit: guards.maxProposalsPerHour })
      throw new Rejection('RATE_LIMITED', '一小时内的提案数已达上限')
    }
    const cold = await this.destination()

    if (replay) {
      if (replay.proposal !== fingerprint) throw new Rejection('ID_REUSED', '同一 id 与 attempt 对应了不同的提案')
      const isSelfCancel = sameAddress(replay.destination, this.#keys.relayer.address) && replay.amount === 0n
      if (existing!.method !== 'gas.topUp' && !isSelfCancel && replay.destination !== cold?.address) {
        throw new Rejection('DESTINATION_SUPERSEDED', '冷地址已变更，请用下一个 attempt 重新提案')
      }
      return { hash: replay.hash, raw: replay.raw, amount: replay.amount.toString() }
    }

    const mayCleanupNative = p.method === 'native.transfer'
      && (!existing || existing.method === 'native.transfer')
      && this.#store.liveOperations().some(
        (o) => o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === p.index,
      )
    const { method, token } = this.#checkStatic(p, cold?.address, {
      deferNativeMin: mayCleanupNative,
      allowEmergencyFee: existing !== undefined,
    })
    const relayed = method === 'gas.topUp' || method === 'erc3009.transferWithAuthorization'
    const tokenPaused = Boolean(token && this.#store.paused(token.address))
    const lastSig = signatures.at(-1)
    const prevSelfCancel = Boolean(existing && relayed && lastSig && sameAddress(lastSig.destination, this.#keys.relayer.address) && lastSig.amount === 0n)
    // RT26-02 / F-02：已熔断代币阻断一切新操作及充值地址自付替换，但允许在途 Relayer 操作通过 21k-gas 自取消交易释放全局 relayer nonce，守住 H-01 跨币隔离
    if (tokenPaused && !(existing && relayed)) throw new Rejection('TOKEN_PAUSED', '该代币已熔断，等待人工排查')
    const amount = BigInt(p.amount)
    const fees: Fees = { maxFeePerGas: BigInt(p.maxFeePerGas), maxPriorityFeePerGas: BigInt(p.maxPriorityFeePerGas) }
    const remedialFor = this.#checkSequence(p, method, existing, lastSig, fees)

    const source = this.#keys.deposit(p.index)
    const recipient = method === 'gas.topUp' ? source.address : cold!.address
    if (p.destination !== recipient) throw new Rejection('DESTINATION_NOT_ALLOWED', '收款地址不在授权范围内')

    const sender = relayed ? this.#keys.relayer.address : source.address
    const nonce = existing?.nonce ?? (await this.#nextNonce(sender))
    const nonceCleanup = mayCleanupNative ? await this.#isNonceCleanup(p, method, existing, sender, nonce) : false
    const cleanupTopUp = !existing && !remedialFor && method === 'gas.topUp' && token !== undefined
      ? await this.#isCleanupTopUp(p, token, source.address)
      : false
    const suspendedErc20Override = !existing && method === 'erc20.transfer' && token !== undefined
      && this.#store.liveOperations().some(
        (o) => o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === p.index && o.asset === token.address && sameAddress(o.sender, source.address) && o.nonce === nonce,
      )
    if (method === 'native.transfer' && !nonceCleanup && amount < this.#policy.nativeMinSweep) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    // 同地址同资产在途 open erc20.transfer 的补救性 gas.topUp、suspended 清理补气及同 nonce 降价覆写豁免 R18 冷却期（仍受 R8b/R11/R14/R16/R20 约束，不改变 L）
    const lastOpened = existing || remedialFor || cleanupTopUp || suspendedErc20Override
      ? null
      : this.#store.lastOpenedAt(p.index, p.asset, method)
    if (lastOpened !== null && now - lastOpened < guards.cooldownSeconds * 1000) {
      throw new Rejection('COOLDOWN', '该地址仍在归集冷却期内')
    }
    if (existing && (await this.#client.getTransactionCount({ address: sender })) > nonce) {
      throw new Rejection('NONCE_CONSUMED', '该操作的 nonce 已上链，无法替换')
    }
    let authUsedExternally = false
    if (existing?.authNonce && token && !tokenPaused && !prevSelfCancel) {
      const used = await this.#read(() => this.#authorizationUsed(token.address, source.address, existing.authNonce!), token.address)
      if (used) {
        // RT27-02 / R27-BYPASS-2：外部已抢跑消费 EIP-3009 授权但 Relayer nonce 尚未上链（mined <= nonce）：
        // 绝不拒签 NONCE_CONSUMED 留下无人认领的 Relayer nonce 空洞，直接路由至同 Relayer nonce 的 21k 自取消疏通队列
        authUsedExternally = true
      }
    }

    // 低于当前 base fee 的交易上不了链，却会占住 relayer 的 nonce，堵死后面所有归集
    const latestBlock = await this.#client.getBlock({ blockTag: 'latest' })
    const baseFee = latestBlock.baseFeePerGas ?? 0n
    if (fees.maxFeePerGas < baseFee) throw new Rejection('FEE_TOO_LOW', 'maxFeePerGas 低于当前 base fee')
    const rawMarketTip = await this.#client.estimateMaxPriorityFeePerGas().catch((err: unknown) => {
      if (isTransportError(err)) throw err
      return 0n
    })
    const { limits } = this.#policy
    const tipRoom = limits.maxFeePerGasGwei > baseFee ? limits.maxFeePerGasGwei - baseFee : 0n
    const marketTipCapped = minBigInt(rawMarketTip, limits.maxPriorityFeePerGasGwei)
    const effectiveMarketTip = minBigInt(marketTipCapped, tipRoom)
    const effectiveTip = minBigInt(fees.maxPriorityFeePerGas, fees.maxFeePerGas - baseFee)
    const nearFeeCap = fees.maxFeePerGas * 11n > limits.maxFeePerGasGwei * 10n
    const safeInitialTipCap = limits.maxPriorityFeePerGasGwei >= 11n ? (limits.maxPriorityFeePerGasGwei * 10n) / 11n : limits.maxPriorityFeePerGasGwei
    const nearTipCap = limits.maxPriorityFeePerGasGwei >= 11n && fees.maxPriorityFeePerGas * 11n > limits.maxPriorityFeePerGasGwei * 10n

    // R24-01 / F-03 / R25-A2 / RT25-04 / RT26-02 / RT27-05 / RT27-06 紧急替换安全梯：
    // 1) 切斷 selfCancel 对 coldMoved 的污染（RT27-05A），且已有 selfCancel 仅在确已卡单（underpriced || lowLastTip）时允许加价；
    // 2) 非紧急常规替换封顶 MAX_ROUTINE_ATTEMPT (10)，11..200 专属保留给客观紧急救援且强制满足有效市场小费（RT27-05B）；
    // 3) 当 baseFee + marketTipCapped > maxFeePerGasGwei 时同步激活紧急替换梯，消除 baseFee == maxFeePerGasGwei 死区（RT27-06B）。
    const relayerCancelNeeded = Boolean(existing && relayed && !prevSelfCancel && (tokenPaused || authUsedExternally))
    let emergencyReplace = false
    let objectiveEmergency = false
    let selfCancelStuck = false
    if (existing) {
      const last = lastSig!
      const minFee = last.maxFeePerGas === 0n ? 1n : (last.maxFeePerGas * 11n + 9n) / 10n
      const minTip = last.maxPriorityFeePerGas === 0n ? 1n : (last.maxPriorityFeePerGas * 11n + 9n) / 10n
      const coldMoved = !prevSelfCancel && existing.method !== 'gas.topUp' && !sameAddress(last.destination, cold!.address)
      const underpriced = last.maxFeePerGas < baseFee
      const lastEffTip = minBigInt(last.maxPriorityFeePerGas, last.maxFeePerGas > baseFee ? last.maxFeePerGas - baseFee : 0n)
      const rescueTipTarget = baseFee >= limits.maxFeePerGasGwei ? marketTipCapped : effectiveMarketTip
      const lowLastTip = marketTipCapped > 0n && lastEffTip < marketTipCapped && effectiveTip >= rescueTipTarget
      let expiredAuth = false
      if (!prevSelfCancel && existing.method === 'erc3009.transferWithAuthorization') {
        try {
          const data = parseTransaction(last.raw).data
          if (data && data !== '0x') {
            const { args } = decodeFunctionData({ abi: eip3009Abi, data })
            expiredAuth = (args[4] as bigint) <= latestBlock.timestamp
          }
        } catch {
          expiredAuth = false
        }
      }
      selfCancelStuck = prevSelfCancel && (underpriced || lowLastTip)
      if (prevSelfCancel && !selfCancelStuck) {
        throw new Rejection('FEE_TOO_HIGH', '自取消交易当前费率已满足链上打包条件，禁止无效加价棘轮')
      }
      objectiveEmergency = prevSelfCancel
        ? selfCancelStuck
        : (coldMoved || underpriced || lowLastTip || expiredAuth || relayerCancelNeeded)
      if (p.attempt > MAX_ROUTINE_ATTEMPT && !objectiveEmergency) {
        throw new Rejection('ATTEMPT_OUT_OF_ORDER', `非紧急替换超过次数上限 ${MAX_ROUTINE_ATTEMPT}，仅保留给客观紧急救援`)
      }
      emergencyReplace =
        (
          minFee > limits.maxFeePerGasGwei
          || minTip > limits.maxPriorityFeePerGasGwei
          || baseFee >= limits.maxFeePerGasGwei
          || (baseFee + marketTipCapped > limits.maxFeePerGasGwei && fees.maxFeePerGas > limits.maxFeePerGasGwei)
        ) && objectiveEmergency
      const stepFee = (last.maxFeePerGas * 23n + 19n) / 20n + 1n
      const stepTip = (last.maxPriorityFeePerGas * 23n + 19n) / 20n + 1n
      const feeCeiling = emergencyReplace
        ? maxBigInt(limits.maxFeePerGasGwei, maxBigInt(stepFee, baseFee + maxBigInt(minTip, limits.maxPriorityFeePerGasGwei)))
        : limits.maxFeePerGasGwei
      const tipCeiling = emergencyReplace
        ? maxBigInt(limits.maxPriorityFeePerGasGwei, maxBigInt(stepTip, marketTipCapped))
        : limits.maxPriorityFeePerGasGwei
      if (fees.maxFeePerGas > feeCeiling || fees.maxPriorityFeePerGas > tipCeiling) {
        throw new Rejection('FEE_TOO_HIGH', 'gas 单价超过上限')
      }
    }

    // RT-02 / RT25-04 / RT27-05B：对贴近上限、紧急替换、自取消替换及 attempt > MAX_ROUTINE_ATTEMPT 强制校验实际有效小费，杜绝亚市场小费耗尽 attempt=200
    const requiredTip = emergencyReplace || baseFee >= limits.maxFeePerGasGwei ? marketTipCapped : effectiveMarketTip
    const mustMeetTip = emergencyReplace || prevSelfCancel || p.attempt > MAX_ROUTINE_ATTEMPT || (baseFee <= limits.maxFeePerGasGwei && (nearFeeCap || nearTipCap))
    if (mustMeetTip && effectiveTip < requiredTip) {
      throw new Rejection('FEE_TOO_LOW', '贴近手续费上限、自取消或紧急替换提案的实际有效小费低于当前市场小费，无法保证可替换性')
    }
    // R8b：相对当前链上 baseFee 的动态市场溢价护栏，防止低油价时被诱导开出顶格天价并膨胀 gas.topUp 与预算占用
    this.#checkMarketFee(existing, lastSig, fees, baseFee, cold!.address, remedialFor, effectiveMarketTip, emergencyReplace, relayerCancelNeeded || selfCancelStuck)
    // RT-02 / RT25-02：首签保留 +10% tipCap 余量；但当 maxFee 已贴近 feeCap 且市场小费本身 > safeInitialTipCap（如 47 gwei / 2 gwei）时放行，
    // 消除 FEE_TOO_LOW vs FEE_TOO_HIGH 死锁（紧急替换安全梯已保底后续 +10% 替换）。
    if (!existing && nearTipCap && !(nearFeeCap && effectiveMarketTip > safeInitialTipCap)) {
      throw new Rejection('FEE_TOO_HIGH', '首次提案小费过于接近上限，无法保留至少一轮 +10% 替换空间')
    }

    // RT26-02 / F-02 统一 Relayer 21,000-gas 0-value 自取消回退（受 R8/R11/R14/R26 约束，对 L 零增量）：
    // 1) 上一版已是自取消交易，或代币已熔断（TOKEN_PAUSED）需释放 relayer nonce 时，直接短路至 21k 自取消（绝不调用故障代币合约）；
    // 2) 任意在途 Relayer 操作（erc3009 / gas.topUp）的客观紧急替换遇前置/预演/预算阻塞时，自动回退为同 relayer nonce 的 21k 自取消，彻底消除全局 relayer nonce 死锁。
    const SELF_CANCEL_FALLBACK_CODES = new Set([
      'COST_TOO_HIGH', 'GAS_NOT_NEEDED', 'INSUFFICIENT_BALANCE', 'SIMULATION_FAILED', 'GAS_LIMIT_EXCEEDED', 'TOPUP_TOO_LARGE', 'UNECONOMIC',
    ])
    const buildSelfCancel = async (): Promise<{
      account: LocalAccount
      txGas: bigint
      txCall: Call
      txRecipient: Address
      cost: bigint
      topUp: bigint
      sent: bigint
      authNonce: Hex | null
      startBlock: number
      startBlockHash: Hash | null
      sourceBalance: bigint
    }> => {
      const cancelCall: Call = { to: this.#keys.relayer.address, value: 0n, data: '0x' }
      const cancelCost = await this.#cost(cancelCall, nonce, 21_000n, fees)
      return {
        account: this.#keys.relayer,
        txGas: 21_000n,
        txCall: cancelCall,
        txRecipient: this.#keys.relayer.address,
        cost: cancelCost,
        topUp: 0n,
        sent: 0n,
        authNonce: existing?.authNonce ?? null,
        startBlock: existing?.startBlock ?? Number(latestBlock.number),
        startBlockHash: existing?.startBlockHash ?? latestBlock.hash,
        sourceBalance: existing?.sourceBalance ?? 0n,
      }
    }

    let account: LocalAccount
    let txGas: bigint
    let txCall: Call
    let txRecipient: Address
    let cost: bigint
    let topUp = 0n
    let sent: bigint
    let authNonce: Hex | null
    let startBlock: number
    let startBlockHash: Hash | null
    let sourceBalance: bigint

    if (prevSelfCancel || relayerCancelNeeded) {
      const sc = await buildSelfCancel()
      ;({ account, txGas, txCall, txRecipient, cost, topUp, sent, authNonce, startBlock, startBlockHash, sourceBalance } = sc)
    } else {
      try {
        const draft = await this.#draft(method, token, source, recipient, amount, existing, p, cleanupTopUp, nonceCleanup)
        if (draft.call.data !== '0x') this.#checkExposure(p, token!, method, sender, nonce)
        const gas = await this.#estimate(sender, draft, draft.call.data !== '0x' ? recipient : undefined)
        if (draft.call.data !== '0x') await this.#checkEffect(sender, token!, source.address, recipient, amount, draft.call, gas)
        if (method === 'gas.topUp') {
          topUp = cleanupTopUp
            ? await this.#cleanupTopUpAmount(source.address, cold!.address, fees)
            : await this.#topUpAmount(token!, source.address, cold!.address, amount, fees, remedialFor)
          draft.call.value = topUp
        }
        const callForCost = method === 'native.transfer' ? { ...draft.call, value: worstByteValue(amount) } : draft.call
        cost = await this.#cost(callForCost, nonce, gas, fees)
        sent = amount
        if (method === 'native.transfer') {
          if (nonceCleanup) {
            // R25-A4：清理交易直接按链上真实余额校验 >= cost，不因 R26 固定 amount 在油价微涨后撞 BELOW_MINIMUM
            if (draft.sourceBalance < cost) throw new Rejection('INSUFFICIENT_BALANCE', '余额不足以支付 nonce 清理交易手续费')
            sent = amount > cost ? minBigInt(amount, draft.sourceBalance) - cost : 0n
          } else {
            sent = amount - cost
            if (sent < this.#policy.nativeMinSweep) throw new Rejection('BELOW_MINIMUM', '扣除手续费后低于最小归集额')
          }
          draft.call.value = sent
        } else if (method === 'gas.topUp') {
          sent = topUp
        }
        const value = method === 'native.transfer' ? sent : tokenValue(token!, amount)
        // 补给会留在地址上供归集消耗，按全部花掉计算；nonce 清理交易与清理用极小额补气豁免 minValueToCost（仍严格受 R5/R8/R11/R14/R15/R16 约束，对 L 零增量）
        if (!nonceCleanup && !cleanupTopUp && value < (cost + topUp) * this.#policy.limits.minValueToCost) {
          throw new Rejection('UNECONOMIC', '归集价值没有明显高于手续费')
        }
        if (method === 'erc20.transfer' && (await this.#client.getBalance({ address: source.address })) < cost) {
          throw new Rejection('NEEDS_GAS', '充值地址的原生币不足以支付手续费')
        }
        account = draft.account
        txGas = gas
        txCall = draft.call
        txRecipient = recipient
        authNonce = draft.authNonce
        startBlock = draft.startBlock
        startBlockHash = draft.startBlockHash
        sourceBalance = draft.sourceBalance
      } catch (err) {
        const canSelfCancel = Boolean(
          existing && relayed && err instanceof Rejection && SELF_CANCEL_FALLBACK_CODES.has(err.code)
          && (objectiveEmergency || (method === 'gas.topUp' && err.code === 'GAS_NOT_NEEDED')),
        )
        if (!canSelfCancel) throw err
        // 若因代币合约仿真/gas 故障触发自取消，仍须按 R22 计入代币故障（确保坏代币及时 TOKEN_PAUSED，同时立即释放 relayer nonce 不拖死其他健康代币）
        if (err instanceof Rejection && (err.code === 'SIMULATION_FAILED' || err.code === 'GAS_LIMIT_EXCEEDED') && p.asset !== 'native') {
          this.#fault(p.asset, 'simulation', p.index, null, now)
        }
        const sc = await buildSelfCancel()
        ;({ account, txGas, txCall, txRecipient, cost, topUp, sent, authNonce, startBlock, startBlockHash, sourceBalance } = sc)
      }
    }
    const nextTopUp = existing ? maxBigInt(existing.topUp, topUp) : topUp
    const nextBudget = relayed ? (existing ? maxBigInt(existing.budget, topUp + cost) : topUp + cost) : 0n
    const nextFee = relayed ? 0n : maxBigInt(existing?.fee ?? 0n, cost)
    const charged = this.#store.chargedOperations(now - DAY_MS).filter((o) => o.id !== p.id)
    if (relayed) await this.#checkRelayerBudget(p, charged, nextTopUp, nextBudget)
    else if (sum(charged.map((o) => o.fee)) + nextFee > guards.sweepFeeDailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', '充值地址自付手续费的 24 小时总上限已用完')
    }

    const raw = await account.signTransaction({
      type: 'eip1559', chainId: LOCAL_CHAIN_ID, nonce, gas: txGas, ...txCall, ...fees,
    })
    // 重组后重新提案可能得到逐字节相同的交易；一笔交易只能归属一个操作
    if (this.#store.claimedByOther(p.id, keccak256(raw))) {
      throw new Rejection('DUPLICATE_TRANSACTION', '完全相同的交易已由另一个操作签出，请继续那个操作或调整费用')
    }
    const signature: Signature = {
      attempt: p.attempt, proposal: fingerprint, hash: keccak256(raw), raw, destination: txRecipient, amount: sent, ...fees,
    }
    const operation: Operation = existing
      ? { ...existing, topUp: nextTopUp, budget: nextBudget, fee: nextFee, signedAt: now }
      : {
          id: p.id, method, index: p.index, asset: p.asset, amount, sender, nonce,
          authNonce,
          startBlock,
          startBlockHash,
          status: 'open', topUp: nextTopUp,
          budget: nextBudget,
          fee: nextFee,
          sourceBalance,
          signedAt: now,
          openedAt: now,
        }
    crashpoint('signer:before-persist')
    this.#store.recordSignature(operation, signature)
    crashpoint('signer:after-persist')
    log.info('已签名', { id: p.id, attempt: p.attempt, method, index: p.index, asset: p.asset, amount: sent, destination: recipient, hash: signature.hash })
    return { hash: signature.hash, raw, amount: sent.toString() }
  }

  /** 不访问网络的检查：白名单与上限。 */
  #checkStatic(
    p: Proposal,
    cold: Address | undefined,
    options?: { deferNativeMin?: boolean; allowEmergencyFee?: boolean },
  ): { method: Method; token: TokenPolicy | undefined } {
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
    if (!options?.deferNativeMin && BigInt(p.amount) < (token?.minSweep ?? this.#policy.nativeMinSweep)) {
      throw new Rejection('BELOW_MINIMUM', '低于最小归集额')
    }
    const [maxFee, tip] = [BigInt(p.maxFeePerGas), BigInt(p.maxPriorityFeePerGas)]
    if (tip > maxFee || (!options?.allowEmergencyFee && (maxFee > limits.maxFeePerGasGwei || tip > limits.maxPriorityFeePerGasGwei))) {
      throw new Rejection('FEE_TOO_HIGH', 'gas 单价超过上限')
    }
    return { method, token }
  }

  /**
   * RT-03 / R24-05：仅当同地址同 nonce 存在因代币余额消失而不可执行的 suspended erc20.transfer 时，
   * 允许发往授权冷地址的同 nonce native.transfer（含其 attempt>=1 加价/冷轮换替换）豁免 nativeMinSweep/minValueToCost 以消费 nonce、释放全站敞口。
   */
  async #isNonceCleanup(p: Proposal, method: Method, existing: Operation | undefined, sender: Address, nonce: number): Promise<boolean> {
    if (method !== 'native.transfer') return false
    if (existing && existing.method !== 'native.transfer') return false
    const suspended = this.#store.liveOperations().filter(
      (o) => o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === p.index && sameAddress(o.sender, sender) && o.nonce === nonce && o.asset !== 'native',
    )
    if (suspended.length === 0) return false
    for (const op of suspended) {
      const bal = await this.#client.readContract({
        address: op.asset as Address, abi: erc20Abi, functionName: 'balanceOf', args: [sender],
      }).catch(() => null)
      if (bal !== null && bal < op.amount) return true
    }
    return false
  }

  /**
   * R24-02 / F-04 3A-3：当重组织同时带走代币与 ETH（0 token / 0 ETH）导致 suspended erc20.transfer 永久锁死全站敞口时，
   * 允许为该地址补给极小额（仅覆盖 21,000 gas 清理交易）的 ETH，随后即可用同 nonce native.transfer 释放敞口（仍受 R11/R14/R16 封顶，对 L 零增量）。
   */
  async #isCleanupTopUp(p: Proposal, token: TokenPolicy, sender: Address): Promise<boolean> {
    const onChainNonce = await this.#client.getTransactionCount({ address: sender })
    const suspended = this.#store.liveOperations().filter(
      (o) => o.status === 'suspended' && o.method === 'erc20.transfer' && o.index === p.index && o.asset === token.address && sameAddress(o.sender, sender) && o.nonce === onChainNonce,
    )
    if (suspended.length === 0) return false
    const bal = await this.#client.readContract({
      address: token.address, abi: erc20Abi, functionName: 'balanceOf', args: [sender],
    }).catch(() => null)
    if (bal === null) return false
    return suspended.some((op) => bal < op.amount)
  }

  #checkSequence(p: Proposal, method: Method, existing: Operation | undefined, last: Signature | undefined, fees: Fees): Operation | undefined {
    if (!existing) {
      if (p.attempt !== 0) throw new Rejection('ATTEMPT_OUT_OF_ORDER', '首次提案的 attempt 必须是 0')
      const active = this.#store.pendingOperations().filter((o) => o.index === p.index)
      if (active.length > 0) {
        // gas.topUp 使用 relayer nonce，与充值地址 nonce 隔离：允许为同地址、同资产的在途 open erc20.transfer 发起单笔补救性补气；
        // 任何其他并发组合（已有未决 gas.topUp、native.transfer、erc3009、不同资产或 reorged 操作）一律拒为 INDEX_BUSY。
        const remedialTopUp = method === 'gas.topUp'
          && active.every((o) => o.status === 'open' && o.method === 'erc20.transfer' && o.asset === p.asset)
        if (!remedialTopUp) throw new Rejection('INDEX_BUSY', '该地址有未结算的操作')
        return active[0]
      }
      return undefined
    }
    if (existing.status !== 'open' && existing.status !== 'reorged') throw new Rejection('OPERATION_CLOSED', '操作已结束')
    if (p.attempt !== last!.attempt + 1) throw new Rejection('ATTEMPT_OUT_OF_ORDER', 'attempt 必须连续')
    if (existing.method !== method || existing.index !== p.index || existing.asset !== p.asset || existing.amount !== BigInt(p.amount)) {
      throw new Rejection('ID_REUSED', '替换交易不能改变方法、地址、资产或数量')
    }
    const enough = (next: bigint, prev: bigint) => (prev === 0n ? next > 0n : next * 10n >= prev * 11n)
    if (!enough(fees.maxFeePerGas, last!.maxFeePerGas) || !enough(fees.maxPriorityFeePerGas, last!.maxPriorityFeePerGas)) {
      throw new Rejection('FEE_BUMP_TOO_SMALL', '替换交易至少加价 10%')
    }
    return undefined
  }

  /**
   * R8b 动态市场溢价护栏：
   * - 默认约束：maxFeePerGas 不得超过 max(baseFee × 倍数 + tip, baseFee + 缓冲)；
   * - 仅当冷地址已变更（last.destination !== coldAddress，需沿用同 nonce 改签新冷地址）或针对该冷地址轮换在途 erc20.transfer 的补救性 gas.topUp 时，
   *   放宽至 max(动态上限, ceil(prevMaxFee × 1.25))；同冷地址替换与 gas.topUp 自身替换严禁突破动态上限，彻底杜绝低油价 attempt 0..N 棘轮绕过。
   * 全部仍受 R8 静态 maxFeePerGasGwei 硬顶约束。
   */
  #checkMarketFee(
    existing: Operation | undefined,
    last: Signature | undefined,
    fees: Fees,
    baseFee: bigint,
    coldAddress: Address,
    remedialFor: Operation | undefined,
    effectiveMarketTip: bigint,
    emergencyReplace = false,
    allowRelayerCancelStep = false,
  ): void {
    const { maxFeeBaseMultiplier, maxFeeBaseBufferGwei } = this.#policy.limits
    if (maxFeeBaseMultiplier === undefined && maxFeeBaseBufferGwei === undefined) return
    const multCap = maxFeeBaseMultiplier !== undefined ? baseFee * maxFeeBaseMultiplier + fees.maxPriorityFeePerGas : 0n
    const bufCap = maxFeeBaseBufferGwei !== undefined ? baseFee + maxFeeBaseBufferGwei : 0n
    let ceiling = maxBigInt(multCap, bufCap)
    const lowTipRescue = (sig: Signature | undefined) =>
      Boolean(sig && effectiveMarketTip > 0n && sig.maxPriorityFeePerGas < effectiveMarketTip && fees.maxPriorityFeePerGas >= effectiveMarketTip)
    const lastIsSelfCancel = Boolean(last && sameAddress(last.destination, this.#keys.relayer.address) && last.amount === 0n)
    if (existing && last && !lastIsSelfCancel && existing.method !== 'gas.topUp' && !sameAddress(last.destination, coldAddress)) {
      ceiling = maxBigInt(ceiling, (last.maxFeePerGas * 5n + 3n) / 4n)
    } else if (remedialFor) {
      const lastErc20 = this.#store.signatures(remedialFor.id).at(-1)
      if (lastErc20 && (!sameAddress(lastErc20.destination, coldAddress) || lowTipRescue(lastErc20))) {
        ceiling = maxBigInt(ceiling, (lastErc20.maxFeePerGas * 5n + 3n) / 4n)
      }
    } else if (existing && lowTipRescue(last)) {
      // R21-HIGH-2 / R22-MED-1 一次性低小费救援豁免（零棘轮）：仅当上一版小费低于有效市场小费且本笔一次提升至有效市场水平时，
      // 允许单次 +25% 替换（同时兼容 Dispatcher +10% 与 Sweeper +15%）；下一次因 last.tip >= effectiveMarketTip 立即失效
      ceiling = maxBigInt(ceiling, (last!.maxFeePerGas * 5n + 3n) / 4n)
    } else if (existing && last && (emergencyReplace || allowRelayerCancelStep)) {
      // R24-01 / F-03 / RT26-02 紧急替换与已熔断/自取消 Relayer 交易按最小合规步进（+15% + 1 wei）解除死锁，仍严格受 R11/R14/R15 约束
      ceiling = maxBigInt(ceiling, (last.maxFeePerGas * 23n + 19n) / 20n + 1n)
    }
    if (fees.maxFeePerGas > ceiling) {
      throw new Rejection('FEE_ABOVE_MARKET', `maxFeePerGas 超过当前市场动态上限 ${ceiling}`)
    }
  }

  /** 核对链上余额并构造交易；calldata 只可能来自这里的几个分支。 */
  async #draft(
    method: Method,
    token: TokenPolicy | undefined,
    source: LocalAccount,
    recipient: Address,
    amount: bigint,
    existing: Operation | undefined,
    p: Proposal,
    cleanupTopUp = false,
    nonceCleanup = false,
  ): Promise<Draft> {
    const { gas } = this.#policy.limits
    const latest = await this.#client.getBlock({ blockTag: 'latest' })
    const startBlock = Number(latest.number)
    const startBlockHash = latest.hash
    if (method === 'native.transfer') {
      const balance = await this.#client.getBalance({ address: source.address, blockNumber: latest.number })
      if (!nonceCleanup && balance < amount) throw new Rejection('INSUFFICIENT_BALANCE', '原生币余额不足')
      // 手续费从余额里扣，估算阶段用 1 wei
      return { account: source, call: { to: recipient, value: 1n, data: '0x' }, gasCap: gas.native, authNonce: null, sourceBalance: balance, startBlock, startBlockHash }
    }

    const balance = await this.#read(
      () => this.#client.readContract({ address: token!.address, abi: erc20Abi, functionName: 'balanceOf', args: [source.address], blockNumber: latest.number }),
      token!.address,
      latest.number,
    )
    if (!cleanupTopUp && balance < amount) throw new Rejection('INSUFFICIENT_BALANCE', '代币余额不足')

    if (method === 'gas.topUp') {
      return { account: this.#keys.relayer, call: { to: recipient, value: 0n, data: '0x' }, gasCap: gas.topUp, authNonce: null, sourceBalance: balance, startBlock, startBlockHash }
    }
    if (method === 'erc20.transfer') {
      return { account: source, call: transferCall(token!, recipient, amount), gasCap: gas.erc20, authNonce: null, sourceBalance: balance, startBlock, startBlockHash }
    }

    const authNonce = existing?.authNonce ?? (await this.#authorizationNonce(token!, source.address, p))
    const typedData = transferTypedData(token!.address, token!.domain!, {
      from: source.address, to: recipient, value: amount.toString(), validAfter: '0',
      validBefore: (latest.timestamp + BigInt(this.#policy.authorizationTtlSeconds)).toString(), nonce: authNonce,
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
    return { account: this.#keys.relayer, call: { to: token!.address, value: 0n, data }, gasCap: gas.eip3009, authNonce, sourceBalance: balance, startBlock, startBlockHash }
  }

  /**
   * 上一次的授权只要在当前主链上还没用掉，就复用同一个授权 nonce，不管它当时是失败还是已结算：
   * 旧授权可能仍在有效期内且已被他人看到（失败重试，或结算后被重组回滚），复用才能保证新旧两份在链上互斥。
   */
  async #authorizationNonce(token: TokenPolicy, from: Address, p: Proposal): Promise<Hex> {
    const previous = this.#store.lastRelay(p.index, p.asset)
    if (previous && !(await this.#read(() => this.#authorizationUsed(token.address, from, previous.authNonce!), token.address))) {
      return previous.authNonce!
    }
    return keccak256(stringToHex(`${this.#deployment}:${token.address}:${from}:${p.id}`))
  }

  #authorizationUsed(token: Address, from: Address, nonce: Hex, blockNumber?: bigint): Promise<boolean> {
    return this.#client.readContract({
      address: token, abi: eip3009Abi, functionName: 'authorizationState', args: [from, nonce],
      ...(blockNumber === undefined ? {} : { blockNumber }),
    })
  }

  /** 预演并估算 gas；预演失败就不签名。若收款冷地址当前余额非零（温槽），额外预留 +25,000 gas 覆盖冷钱包归零后的 SSTORE 0 -> nonzero（RT27-03），冷槽不再重复叠加。 */
  async #estimate(sender: Address, draft: Pick<Draft, 'call' | 'gasCap'>, recipient?: Address): Promise<bigint> {
    const { call, gasCap } = draft
    const estimate = await this.#read(async () => {
      if (call.data !== '0x') {
        const { data } = await this.#client.call({ account: sender, to: call.to, data: call.data, blockTag: 'latest' })
        // 有的代币失败时返回 false 而不 revert；没有返回值（USDT 类）视为成功
        if (data !== undefined && data !== '0x' && BigInt(data) === 0n) throw new Rejection('SIMULATION_FAILED', '代币 transfer 返回 false')
      }
      // 必须显式用 latest：有的节点默认按 pending 估算，会把待替换的旧交易也算进去
      return this.#client.estimateGas({ account: sender, ...call, blockTag: 'latest' })
    }, call.to)
    let warmRecipient = false
    if (call.data !== '0x' && recipient) {
      const bal = await this.#client.readContract({
        address: call.to, abi: erc20Abi, functionName: 'balanceOf', args: [recipient], blockTag: 'latest',
      }).catch(() => null)
      warmRecipient = bal !== null && bal > 0n
    }
    const proportional = (estimate * 12n) / 10n
    const withColdBuffer = warmRecipient ? minBigInt(gasCap, estimate + 25_000n) : proportional
    const gas = estimate === 21_000n ? estimate : maxBigInt(proportional, withColdBuffer)
    if (gas > gasCap) throw new Rejection('GAS_LIMIT_EXCEEDED', `gas 用量 ${gas} 超过上限 ${gasCap}`)
    return gas
  }

  /** 计算指定代币的未核实敞口：同 EOA 同 nonce 的 erc20.transfer 链上严格互斥按 max 计，其余按和累加。 */
  #unverifiedExposure(asset: Address, excludeId?: string, extra?: { method: Method; sender: Address; nonce: number; amount: bigint }): bigint {
    const erc20ByNonce = new Map<string, bigint>()
    let total = 0n
    const add = (method: Method, sender: Address, nonce: number, amount: bigint) => {
      if (method === 'erc20.transfer') {
        const key = `${sender.toLowerCase()}:${nonce}`
        const prev = erc20ByNonce.get(key) ?? 0n
        if (amount > prev) erc20ByNonce.set(key, amount)
      } else {
        total += amount
      }
    }
    for (const o of this.#store.liveOperations()) {
      if (o.id === excludeId || o.asset !== asset || o.method === 'gas.topUp') continue
      add(o.method, o.sender, o.nonce, o.amount)
    }
    if (extra && extra.method !== 'gas.topUp') {
      add(extra.method, extra.sender, extra.nonce, extra.amount)
    }
    for (const v of erc20ByNonce.values()) total += v
    return total
  }

  /** 在途敞口：代币在上链那一刻才变恶意时，最多只能吞掉已签名未核实的这部分。 */
  #checkExposure(p: Proposal, token: TokenPolicy, method: Method, sender: Address, nonce: number): void {
    const total = this.#unverifiedExposure(token.address, p.id, { method, sender, nonce, amount: BigInt(p.amount) })
    if (total > token.maxUnverified) throw new Rejection('EXPOSURE_EXCEEDED', '该代币未核实到账的在途总量超过上限')
  }

  /** 预演转账前后的真实余额：扣费代币在签名之前就会被发现，不必付出任何本金。 */
  async #checkEffect(sender: Address, token: TokenPolicy, from: Address, to: Address, amount: bigint, call: Call, gas: bigint): Promise<void> {
    const balanceOf = (owner: Address) => ({
      account: sender, to: token.address, data: encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [owner] }),
    })
    const decodeBalance = (data: Hex): bigint => {
      if (!/^0x[0-9a-fA-F]{64}$/.test(data)) {
        throw new Rejection('SIMULATION_FAILED', 'balanceOf 返回数据长度异常')
      }
      return decodeFunctionResult({ abi: erc20Abi, functionName: 'balanceOf', data })
    }
    await this.#read(async () => {
      const [block] = await this.#client.simulateBlocks({
        blockTag: 'latest',
        blocks: [{ calls: [balanceOf(from), balanceOf(to), { account: sender, ...call, gas }, balanceOf(from), balanceOf(to)] }],
      })
      const calls = block!.calls
      if (calls.some((c) => c.status !== 'success')) throw new Rejection('SIMULATION_FAILED', '余额预演执行失败')
      const fromBefore = decodeBalance(calls[0]!.data)
      const toBefore = decodeBalance(calls[1]!.data)
      const fromAfter = decodeBalance(calls[3]!.data)
      const toAfter = decodeBalance(calls[4]!.data)
      if (toAfter - toBefore < amount || fromBefore - fromAfter > amount) {
        throw new Rejection('SIMULATION_FAILED', '预演到账金额与转账金额不符')
      }
    }, token.address)
  }

  /** 代币自身造成的失败；达到阈值即持久化熔断并告警。 */
  #fault(asset: Address, kind: FaultKind, index: number, operationId: string | null, now: number): void {
    const reason = this.#store.recordFault(
      { asset, kind, index, operationId, at: now },
      { since: now - DAY_MS, threshold: this.#policy.guards.breakerFailures },
    )
    if (reason) alert(`token-paused:${asset}`, '代币行为异常，已自动熔断', { asset, reason, id: operationId })
  }

  /** 确证为合约层故障时转成 SIMULATION_FAILED；网络与节点 RPC -32000 瞬态/裁剪错误原样抛出，绝不误熔断诚实代币。 */
  async #read<T>(fn: () => Promise<T>, token?: Address, blockNumber?: bigint): Promise<T> {
    try {
      return await fn()
    } catch (err) {
      if (err instanceof Rejection || isTransportError(err)) throw err
      const fault = token
        ? await isContractFault(this.#client, token, err, blockNumber)
        : isContractRevertError(err)
      if (fault) throw new Rejection('SIMULATION_FAILED', errorMessage(err))
      throw err
    }
  }

  async #cost(call: Call, nonce: number, gas: bigint, fees: Fees): Promise<bigint> {
    const cost = gas * fees.maxFeePerGas + (await rollupFee(this.#client, { nonce, gas, ...call, ...fees }))
    if (cost > this.#policy.limits.maxCostPerTx) throw new Rejection('COST_TOO_HIGH', '总手续费（含 L1 费用）超过单笔上限')
    return cost
  }

  /** 按随后那笔代币归集的真实需求计算补给额；若为在途 open erc20.transfer 的补救补气（RT25-03），按其下一轮 +10% 替换目标费率核算。 */
  async #topUpAmount(
    token: TokenPolicy,
    source: Address,
    cold: Address,
    amount: bigint,
    fees: Fees,
    remedialFor?: Operation,
  ): Promise<bigint> {
    const { limits } = this.#policy
    const call = transferCall(token, cold, amount)
    const gas = await this.#estimate(source, { call, gasCap: limits.gas.erc20 }, cold)
    // 补 gas 前先预演后续代币转账的真实余额变化，避免给静态 FeeOnTransfer 等异常代币白耗 relayer 原生币
    await this.#checkEffect(source, token, source, cold, amount, call, gas)
    const nonce = await this.#client.getTransactionCount({ address: source })
    let cost: bigint
    if (remedialFor) {
      const lastErc20 = this.#store.signatures(remedialFor.id).at(-1)
      if (lastErc20) {
        const minNextFee15 = lastErc20.maxFeePerGas === 0n ? 1n : (lastErc20.maxFeePerGas * 23n + 19n) / 20n + 1n
        const minNextFee10 = lastErc20.maxFeePerGas === 0n ? 1n : (lastErc20.maxFeePerGas * 11n + 9n) / 10n
        const target15 = maxBigInt(fees.maxFeePerGas, minNextFee15)
        try {
          cost = await this.#cost(call, nonce, gas, { maxFeePerGas: target15, maxPriorityFeePerGas: minBigInt(fees.maxPriorityFeePerGas, target15) })
        } catch (err) {
          if (!(err instanceof Rejection && err.code === 'COST_TOO_HIGH')) throw err
          const target10 = maxBigInt(fees.maxFeePerGas, minNextFee10)
          cost = await this.#cost(call, nonce, gas, { maxFeePerGas: target10, maxPriorityFeePerGas: minBigInt(fees.maxPriorityFeePerGas, target10) })
        }
      } else {
        cost = await this.#cost(call, nonce, gas, fees)
      }
    } else {
      cost = await this.#cost(call, nonce, gas, fees)
    }
    const balance = await this.#client.getBalance({ address: source })
    if (balance >= cost) throw new Rejection('GAS_NOT_NEEDED', '充值地址已有足够的原生币')
    // 留 50% 余量，避免等待期间费用上涨导致二次补给
    const topUp = (cost * 3n) / 2n - balance
    if (topUp > limits.maxTopUp) throw new Rejection('TOPUP_TOO_LARGE', '补 gas 金额超过单次上限')
    return topUp
  }

  /** 仅针对 0 token / 0 ETH 的 suspended erc20.transfer 清理路径，计算 21,000 gas 清理交易的极小额补气需求。 */
  async #cleanupTopUpAmount(source: Address, cold: Address, fees: Fees): Promise<bigint> {
    const { limits } = this.#policy
    const nonce = await this.#client.getTransactionCount({ address: source })
    const cost = await this.#cost({ to: cold, value: 1n, data: '0x' }, nonce, 21_000n, fees)
    const balance = await this.#client.getBalance({ address: source })
    if (balance >= cost) throw new Rejection('GAS_NOT_NEEDED', '充值地址已有足够的原生币执行清理交易')
    const topUp = (cost * 3n) / 2n - balance
    if (topUp > limits.maxTopUp) throw new Rejection('TOPUP_TOO_LARGE', '补 gas 金额超过单次上限')
    return topUp
  }

  async #checkRelayerBudget(p: Proposal, recent: Operation[], topUp: bigint, budget: bigint): Promise<void> {
    const { limits } = this.#policy
    const toAddress = sum(recent.filter((o) => o.index === p.index).map((o) => o.topUp))
    if (topUp > 0n && toAddress + topUp > limits.maxTopUpPerAddressDaily) {
      throw new Rejection('BUDGET_EXCEEDED', '该地址 24 小时补 gas 累计超限')
    }
    if (sum(recent.map((o) => o.budget)) + budget > limits.relayerDailyBudget) {
      throw new Rejection('BUDGET_EXCEEDED', 'relayer 24 小时总预算耗尽')
    }
    const reserved = sum(this.#store.pendingOperations().filter((o) => o.id !== p.id).map((o) => o.budget))
    if ((await this.#client.getBalance({ address: this.#keys.relayer.address })) < reserved + budget) {
      throw new Rejection('RELAYER_UNDERFUNDED', 'relayer 余额不足，请充值')
    }
  }

  /** 最小的可用 nonce：跳过未结算及重组后仍未决的操作占用的，同时能填补空洞。 */
  async #nextNonce(sender: Address): Promise<number> {
    const taken = new Set(this.#store.pendingOperations().filter((o) => o.sender === sender).map((o) => o.nonce))
    let nonce = await this.#client.getTransactionCount({ address: sender })
    while (taken.has(nonce)) nonce++
    return nonce
  }

  // ---- 结算 ----

  /**
   * 只有在最终区块里核实冷地址真实到账后才返回 settled。
   * 每次都按当前主链重新判定，不依赖之前的结论：重组会让已结算或已失败的操作重新变成未决。
   */
  async settle(id: string): Promise<Settlement> {
    const op = this.#store.operation(id)
    if (!op) throw new Rejection('UNKNOWN_OPERATION', '没有该操作的签名记录')
    const result = await this.#evaluate(op, this.#store.signatures(id))
    if (result.status === 'pending') {
      if (op.status !== 'open') this.#store.reopen(op)
    } else {
      this.#store.conclude(id, result.status, result.status === 'settled' ? result.hash : null, await this.#clock.now())
    }
    return result
  }

  async #evaluate(op: Operation, signatures: Signature[]): Promise<Settlement> {
    const final = await finalHeight(this.#client, this.#policy.finality)
    if (final < 0) return { status: 'pending' }
    const failed = (reason: string): Settlement => ({ status: 'failed', reason, blockNumber: final })

    for (const sig of signatures) {
      const receipt = await this.#receipt(sig.hash)
      if (!receipt) continue
      if (Number(receipt.blockNumber) > final) return { status: 'pending' }
      if (receipt.status === 'success') {
        // R25-A2 / RT26-02 / F-02：21,000-gas 0-value Relayer 自取消交易已最终确认——释放 relayer nonce；
        // gas.topUp 直接干净结案释放 INDEX_BUSY；erc3009 仍须核查外部授权执行/静默盗币/未过期敞口，绝不提前释放敞口。
        if ((op.method === 'erc3009.transferWithAuthorization' || op.method === 'gas.topUp') && sameAddress(sig.destination, this.#keys.relayer.address) && sig.amount === 0n) {
          if (op.method === 'gas.topUp') return failed('已通过 relayer 自取消交易释放 nonce')
          try {
            const authorized = await this.#authorizationResult(op, signatures, final)
            if (authorized) return authorized
            if (await this.#checkSilentDrain(op, final)) {
              return failed('充值地址余额异常减少，疑似恶意代币静默盗币')
            }
            if (await this.#authorizationStillValid(op, signatures, final)) return { status: 'suspended' }
            return failed('已通过 relayer 自取消交易释放 nonce')
          } catch (err) {
            if (op.asset === 'native' || !(await isContractFault(this.#client, op.asset, err, BigInt(final)))) throw err
            this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
            alert(`token-unreadable:${op.asset}`, '代币合约只读查询发生合约故障，已立即熔断代币并保持该操作挂起锁定敞口', {
              id: op.id, asset: op.asset, index: op.index, error: errorMessage(err),
            })
            return { status: 'suspended' }
          }
        }
        let settled: Settlement | null
        try {
          settled = await this.#arrival(op, [sig], receipt)
        } catch (err) {
          if (op.asset === 'native' || op.method === 'gas.topUp' || !(await isContractFault(this.#client, op.asset, err, receipt.blockNumber))) {
            throw err
          }
          // 先持久化熔断再结案：合约在到账核验（balanceOf）阶段发生合约故障，立即永久熔断该代币，绝不抛 INTERNAL 放行后续提案
          this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
          alert(`token-unreadable:${op.asset}`, '结算到账核验遭遇代币合约故障，已立即熔断代币', {
            id: op.id, asset: op.asset, index: op.index, hash: receipt.transactionHash, error: errorMessage(err),
          })
          return failed('结算到账核验遭遇代币合约故障，已立即熔断代币')
        }
        if (!settled) return failed('收款地址没有收到对应金额')
        if (settled.status === 'settled') {
          if (op.method === 'erc3009.transferWithAuthorization') {
            try {
              await this.#checkSilentDrain(op, final, {
                txHash: receipt.transactionHash,
                blockNumber: Number(receipt.blockNumber),
                amount: BigInt(settled.received),
              })
            } catch (err) {
              if (!(await isContractFault(this.#client, op.asset as Address, err, BigInt(final)))) throw err
              this.#fault(op.asset as Address, 'shortfall', op.index, op.id, await this.#clock.now())
              alert(`token-unreadable:${op.asset}`, 'EIP-3009 结算后余额核查遭遇代币合约故障，已立即熔断代币', {
                id: op.id, asset: op.asset, index: op.index, error: errorMessage(err),
              })
            }
          } else if (op.method === 'erc20.transfer') {
            try {
              await this.#checkErc20SenderDebit(op, sig, receipt)
            } catch (err) {
              if (!(await isContractFault(this.#client, op.asset as Address, err, receipt.blockNumber))) throw err
              this.#fault(op.asset as Address, 'shortfall', op.index, op.id, await this.#clock.now())
              alert(`token-unreadable:${op.asset}`, 'ERC-20 发送方余额守恒核查遭遇代币合约故障，已立即熔断代币', {
                id: op.id, asset: op.asset, index: op.index, hash: receipt.transactionHash, error: errorMessage(err),
              })
            }
          }
        }
        return settled
      }
      // relayer 的交易失败，可能是别人抢先提交了同一份授权：钱仍然只会到冷地址
      try {
        const authorized = await this.#authorizationResult(op, signatures, final)
        if (authorized) return authorized
        // 不轻信代币自报的 authorizationState == false：若充值地址出现未解释余额减少（静默盗币），立即按 shortfall 熔断
        if (await this.#checkSilentDrain(op, final)) {
          return failed('充值地址余额异常减少，疑似恶意代币静默盗币')
        }
        await this.#reverted(op, sig, receipt)
        // EIP-3009 授权在 validBefore 之前仍可被任意 EOA 上链执行，绝不得提前 failed 释放敞口；
        // 转为 suspended 持续占用 LIVE 敞口与预算，同时释放 INDEX_BUSY，使重组/冷地址轮换后可用新 relayer nonce 复用同一 authNonce 立即完成归集。
        if (await this.#authorizationStillValid(op, signatures, final)) return { status: 'suspended' }
        return failed('交易执行失败')
      } catch (err) {
        if (
          op.method !== 'erc3009.transferWithAuthorization' ||
          op.asset === 'native' ||
          !(await isContractFault(this.#client, op.asset, err, BigInt(final)))
        ) {
          throw err
        }
        // 代币合约只读方法（authorizationState / balanceOf）在结算期发生合约故障：
        // 立即持久化 shortfall 熔断（锁死 L，防止跨地址继续盗币），同时保持操作 suspended 锁住在途敞口且不影响其他健康资产归集
        this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
        alert(`token-unreadable:${op.asset}`, '代币合约只读查询发生合约故障，已立即熔断代币并保持该操作挂起锁定敞口', {
          id: op.id, asset: op.asset, index: op.index, error: errorMessage(err),
        })
        return { status: 'suspended' }
      }
    }

    const mined = await this.#client.getTransactionCount({ address: op.sender, blockNumber: BigInt(final) })
    if (mined > op.nonce) {
      try {
        const authorized = await this.#authorizationResult(op, signatures, final)
        if (authorized) return authorized
        if (await this.#checkSilentDrain(op, final)) {
          return failed('充值地址余额异常减少，疑似恶意代币静默盗币')
        }
        if (await this.#authorizationStillValid(op, signatures, final)) return { status: 'suspended' }
        return failed('nonce 被其他交易占用')
      } catch (err) {
        if (
          op.method !== 'erc3009.transferWithAuthorization' ||
          op.asset === 'native' ||
          !(await isContractFault(this.#client, op.asset, err, BigInt(final)))
        ) {
          throw err
        }
        this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
        alert(`token-unreadable:${op.asset}`, '代币合约只读查询发生合约故障，已立即熔断代币并保持该操作挂起锁定敞口', {
          id: op.id, asset: op.asset, index: op.index, error: errorMessage(err),
        })
        return { status: 'suspended' }
      }
    }
    // RT27-02 / R27-BYPASS-2（核心引理 c >= mine_time(x)）：
    // 当 mined <= op.nonce（本系统签出的 Relayer 交易尚未在最终确认块上链消费）时：
    // 1) 若外部已消费该授权，立即执行 #authorizationResult 核查以在恶意盗币/缺事件时即刻触发 shortfall TOKEN_PAUSED；
    // 2) 但绝不得提前 conclude('settled'/'failed') 释放 op.nonce 或启动 24h Relayer 预算倒计时，
    //    必须保持 pending 直至原交易或 21k selfCancel 在最终确认块消费 op.nonce（mined > op.nonce），彻底守住 INV-6 与 B_relayer。
    if (op.method === 'erc3009.transferWithAuthorization' && op.authNonce && op.asset !== 'native') {
      const from = this.#keys.depositAddress(op.index)
      try {
        const [usedFinal, usedLatest] = await Promise.all([
          this.#authorizationUsed(op.asset, from, op.authNonce, BigInt(final)),
          this.#authorizationUsed(op.asset, from, op.authNonce),
        ])
        if (usedFinal || usedLatest) {
          await this.#authorizationResult(op, signatures, final)
        } else {
          await this.#checkSilentDrain(op, final)
        }
      } catch (err) {
        if (!(await isContractFault(this.#client, op.asset, err, BigInt(final)))) throw err
        this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
        alert(`token-unreadable:${op.asset}`, '代币合约只读查询发生合约故障，已立即熔断代币并继续锁定敞口', {
          id: op.id, asset: op.asset, index: op.index, error: errorMessage(err),
        })
      }
    }
    return { status: (await this.#executable(op, signatures)) ? 'pending' : 'suspended' }
  }

  /** 上链后回滚：预演通过却失败，归因于代币；授权过期或浅重组撤回未最终确认充值（且已证实无静默盗币）例外，绝不误熔断诚实代币。 */
  async #reverted(op: Operation, sig: Signature, receipt: TransactionReceipt): Promise<void> {
    if (op.asset === 'native' || op.method === 'gas.topUp') return
    if (op.method === 'erc3009.transferWithAuthorization') {
      const data = parseTransaction(sig.raw).data
      if (data && data !== '0x') {
        const { args } = decodeFunctionData({ abi: eip3009Abi, data })
        const { timestamp } = await this.#client.getBlock({ blockHash: receipt.blockHash })
        if (timestamp >= (args[4] as bigint)) return
      }
    }
    // F-06 / RT27-04（4A & 4B）：对 erc20.transfer 与 erc3009 统一于回滚块 receipt.blockNumber 核查发送方余额；
    // 若该块余额已低于 op.amount（未最终确认充值遭浅重组撤回，且 erc3009 已先经 #checkSilentDrain 排除静默盗币），不计入 revert 故障。
    const from = this.#keys.depositAddress(op.index)
    const balAtRevert = await this.#client.readContract({
      address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: receipt.blockNumber,
    }).catch(() => null)
    if (balAtRevert !== null && balAtRevert < op.amount) return
    this.#fault(op.asset, 'revert', op.index, op.id, await this.#clock.now())
  }

  /**
   * 充值地址自己付款的交易，在充值被重组带走后可能永远无法上链。
   * 放弃等待是安全的：该地址的下一笔操作会使用同一个 nonce，新旧最多一笔生效。
   */
  async #executable(op: Operation, signatures: Signature[]): Promise<boolean> {
    if (op.sender === this.#keys.relayer.address) return true
    if ((await this.#client.getTransactionCount({ address: op.sender })) > op.nonce) return true
    const balance = await this.#client.getBalance({ address: op.sender })
    const enoughEth = signatures.some((s) => {
      const tx = parseTransaction(s.raw)
      return balance >= (tx.value ?? 0n) + tx.gas! * s.maxFeePerGas
    })
    if (!enoughEth) return false
    if (op.method === 'erc20.transfer' && op.asset !== 'native') {
      const tokenBalance = await this.#client.readContract({
        address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [op.sender],
      }).catch(() => null)
      if (tokenBalance !== null && tokenBalance < op.amount) return false
    }
    return true
  }

  /**
   * 核查 erc20.transfer 所在单区块 [blockNumber - 1, blockNumber] 内发送方（充值地址）的余额守恒。
   * 与 #detectSilentDrain 对齐：计入同区块内指向 from 的合法 Transfer 入账（排除自转）与同区块本系统合法流出，
   * 防止 TOCTOU 发送方扣费（Sender-Side Tax）代币借同区块真实充值掩护超扣，也不影响独立区块发生的负向 rebase。
   * 若非 archive RPC 裁剪了 blockNumber - 1 历史状态，则 fail-closed 回退到签发时落盘的 op.sourceBalance（按 [startBlock + 1, blockNumber] 对齐入账与已核实流出）；
   * 若基准也不可用则直接抛错阻断结算，绝不静默放行。
   */
  async #checkErc20SenderDebit(op: Operation, sig: Signature, receipt: TransactionReceipt): Promise<boolean> {
    if (op.method !== 'erc20.transfer' || op.asset === 'native') return false
    const token = op.asset
    const from = this.#keys.depositAddress(op.index)
    const { blockNumber, blockHash } = receipt
    if (blockNumber <= 0n) return false
    let historicalWas: bigint | null = null
    let historicalErr: unknown = null
    try {
      historicalWas = await this.#client.readContract({
        address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: blockNumber - 1n,
      })
    } catch (err) {
      historicalErr = err
    }
    if (historicalWas === null && (await isContractFault(this.#client, token, historicalErr, blockNumber - 1n))) {
      this.#fault(token, 'shortfall', op.index, op.id, await this.#clock.now())
      alert(`token-unreadable:${token}`, 'ERC-20 历史块发送方余额核查遭遇代币合约故障，已立即熔断代币', {
        id: op.id, asset: token, index: op.index, hash: receipt.transactionHash,
        blockNumber: (blockNumber - 1n).toString(), error: errorMessage(historicalErr),
      })
      return true
    }

    const [fromNow, block] = await Promise.all([
      this.#client.readContract({
        address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber,
      }),
      this.#client.getBlock({ blockHash, includeTransactions: true }),
    ])

    let fromWas: bigint
    let incoming = 0n
    let explainedOut = sig.amount
    const countedOps = new Set<string>([op.id])
    const countedTxs = new Set<string>([receipt.transactionHash.toLowerCase()])

    if (historicalWas !== null) {
      fromWas = historicalWas
      const inLogs = await this.#client.getContractEvents({
        address: token, abi: erc20Abi, eventName: 'Transfer', args: { to: from }, blockHash, strict: true,
      })
      for (const l of inLogs) {
        if (!sameAddress(l.args.from, from)) incoming += l.args.value
      }
      for (const tx of block.transactions) {
        if (countedTxs.has(tx.hash.toLowerCase())) continue
        const own = this.#store.operationByHash(tx.hash)
        if (
          own && !countedOps.has(own.operation.id) &&
          own.operation.index === op.index && own.operation.asset === token && own.operation.method !== 'gas.topUp'
        ) {
          const r = await this.#receipt(tx.hash)
          if (r?.status === 'success' && (await this.#arrived(own.operation, own.signature, r))) {
            explainedOut += own.signature.amount
            countedOps.add(own.operation.id)
            countedTxs.add(tx.hash.toLowerCase())
          }
        }
      }
    } else {
      // F4：非 archive 裁剪回退前必须核验 op.startBlockHash 与当前主链一致，严禁采信被浅重组孤立的旧 op.sourceBalance
      const targetBlock = Number(blockNumber)
      const canonical = await this.#client.getBlock({ blockNumber: BigInt(op.startBlock) })
      let baseBlock: number
      if (!op.startBlockHash || canonical.hash.toLowerCase() !== op.startBlockHash.toLowerCase()) {
        const anchor = Math.max(0, Math.min(op.startBlock, targetBlock - 1) - this.#policy.finality.confirmations)
        let anchorBal: bigint | null = null
        let anchorErr: unknown = null
        try {
          anchorBal = await this.#client.readContract({
            address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: BigInt(anchor),
          })
        } catch (err) {
          anchorErr = err
        }
        if (anchorBal === null) {
          let code: Hex | undefined
          let codeChecked = false
          try {
            code = await this.#client.getCode({ address: token, blockNumber: BigInt(anchor) })
            codeChecked = true
          } catch {
            // 非 archive 裁剪或 RPC 错误：绝不误判为合约未部署
          }
          if (codeChecked && (!code || code === '0x')) {
            anchorBal = 0n
          } else if (await isContractFault(this.#client, token, anchorErr, BigInt(anchor))) {
            this.#fault(token, 'shortfall', op.index, op.id, await this.#clock.now())
            alert(`token-unreadable:${token}`, 'ERC-20 重组安全祖先块发送方余额核查遭遇代币合约故障，已立即熔断代币', {
              id: op.id, asset: token, index: op.index, hash: receipt.transactionHash,
              blockNumber: String(anchor), error: errorMessage(anchorErr),
            })
            return true
          } else {
            throw new Error(`ERC-20 签发基准区块 ${op.startBlock} 已重组且无法读取历史或安全祖先区块 ${anchor} 余额，阻断发送方扣费核验`)
          }
        }
        baseBlock = anchor
        fromWas = anchorBal
      } else {
        if (op.sourceBalance < sig.amount) {
          throw new Error(`无法读取历史区块 ${blockNumber - 1n} 的发送方余额且缺少有效签发基准，阻断 ERC-20 发送方扣费核验`)
        }
        if (targetBlock < op.startBlock) {
          throw new Error(`无法读取历史区块 ${blockNumber - 1n} 的发送方余额且签发基准区块 ${op.startBlock} 晚于交易区块 ${targetBlock}，阻断 ERC-20 发送方扣费核验`)
        }
        baseBlock = op.startBlock
        fromWas = op.sourceBalance
      }
      // baseBlock 块末余额已反映至 baseBlock：仅当 targetBlock > baseBlock 时累加 [baseBlock + 1, targetBlock] 入账与流出
      const inLogs = targetBlock > baseBlock
        ? await this.#client.getContractEvents({
          address: token, abi: erc20Abi, eventName: 'Transfer', args: { to: from },
          fromBlock: BigInt(baseBlock + 1), toBlock: blockNumber, strict: true,
        })
        : []
      for (const l of inLogs) {
        if (!sameAddress(l.args.from, from)) incoming += l.args.value
      }
      for (const other of this.#store.operationsForAccount(op.index, token, op.id)) {
        if (other.method === 'gas.topUp' || countedOps.has(other.id)) continue
        for (const otherSig of this.#store.signatures(other.id)) {
          const txKey = otherSig.hash.toLowerCase()
          if (countedTxs.has(txKey)) continue
          const r = await this.#receipt(otherSig.hash)
          if (r?.status === 'success' && Number(r.blockNumber) > baseBlock && Number(r.blockNumber) <= targetBlock) {
            if (await this.#arrived(other, otherSig, r)) {
              explainedOut += otherSig.amount
              countedOps.add(other.id)
              countedTxs.add(txKey)
              break
            }
          }
        }
      }
    }

    if (fromNow + explainedOut < fromWas + incoming) {
      this.#fault(token, 'shortfall', op.index, op.id, await this.#clock.now())
      alert(`sender-overdebit:${op.id}`, 'ERC-20 归集所在区块发送方余额减少超过授权转出额，疑似发送方扣费代币，已立即熔断', {
        id: op.id, asset: token, index: op.index, hash: receipt.transactionHash,
        fromWas: fromWas.toString(), incoming: incoming.toString(), fromNow: fromNow.toString(), explainedOut: explainedOut.toString(),
      })
      return true
    }
    return false
  }

  /** 在所有 EIP-3009 结算出口执行发送方余额守恒核查；若检测到未解释余额减少则立即按 shortfall 永久熔断。 */
  async #checkSilentDrain(
    op: Operation,
    final: number,
    selfSettled?: { txHash: Hash; blockNumber: number; amount: bigint },
  ): Promise<boolean> {
    if (!(await this.#detectSilentDrain(op, final, selfSettled))) return false
    this.#fault(op.asset as Address, 'shortfall', op.index, op.id, await this.#clock.now())
    alert(`silent-drain:${op.id}`, 'EIP-3009 结算核验发现充值地址存在未解释余额减少，已立即熔断代币', {
      id: op.id, asset: op.asset, index: op.index,
    })
    return true
  }

  /**
   * 核查 EIP-3009 操作期间充值地址是否存在未经本系统合法归集（且真实到达授权冷地址）解释的余额减少（RT25-01 抗浅重组版）：
   * 1) 对 selfSettled 强制附加单块 [blockNumber - 1, blockNumber] 发送方余额守恒核验，即使 5 块浅重组令 txBlock <= final < startBlock 亦立即捕获发送方扣费（PoC-1B）；
   * 2) 通过比对 op.startBlockHash 与当前主链区块哈希识别任意浅重组（含 1 块同高重组），或当 op.startBlock > final 时，回退至重组前安全祖先块
   *    anchor = max(0, min(op.startBlock, final) - confirmations) 核验 (anchor, final] 守恒（PoC-1），且对裁剪/不可读状态严格 fail-closed。
   */
  async #detectSilentDrain(
    op: Operation,
    final: number,
    selfSettled?: { txHash: Hash; blockNumber: number; amount: bigint },
  ): Promise<boolean> {
    if (op.method !== 'erc3009.transferWithAuthorization' || op.asset === 'native') return false
    const token = op.asset
    const from = this.#keys.depositAddress(op.index)

    // 1) 单块发送方扣费核查（PoC-1B）：无论是否发生浅重组或 op.startBlock > final，均校验结算所在单块的发送方守恒
    if (selfSettled && selfSettled.blockNumber > 0) {
      const txBlockNum = BigInt(selfSettled.blockNumber)
      const [balBefore, balAfter, txBlock] = await Promise.all([
        this.#client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: txBlockNum - 1n }).catch(() => null),
        this.#client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: txBlockNum }),
        this.#client.getBlock({ blockNumber: txBlockNum, includeTransactions: true }),
      ])
      if (balBefore !== null) {
        let sameIn = 0n
        let sameOut = selfSettled.amount
        const [inLogs, authEvents] = await Promise.all([
          this.#client.getContractEvents({
            address: token, abi: erc20Abi, eventName: 'Transfer', args: { to: from }, blockHash: txBlock.hash, strict: true,
          }),
          this.#client.getContractEvents({
            address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: from }, blockHash: txBlock.hash, strict: true,
          }),
        ])
        for (const l of inLogs) {
          if (!sameAddress(l.args.from, from)) sameIn += l.args.value
        }
        const countedAuth = new Set<string>(op.authNonce ? [op.authNonce.toLowerCase()] : [])
        const countedTx = new Set<string>([selfSettled.txHash.toLowerCase()])
        for (const other of this.#store.operationsForAccount(op.index, token, op.id)) {
          const otherAuth = other.authNonce?.toLowerCase() ?? null
          if (otherAuth && countedAuth.has(otherAuth)) continue
          for (const sig of this.#store.signatures(other.id)) {
            const txKey = sig.hash.toLowerCase()
            if (countedTx.has(txKey)) continue
            const r = await this.#receipt(sig.hash)
            if (r?.status === 'success' && r.blockNumber === txBlockNum && (await this.#arrived(other, sig, r))) {
              sameOut += sig.amount
              countedTx.add(txKey)
              if (otherAuth) countedAuth.add(otherAuth)
              break
            }
          }
        }
        // RT26-03 / F-06 / RT27-04C：同块内被外部抢跑或 Multicall 打包提交且核实送达冷地址的兄弟 EIP-3009 授权按 evAuth 去重计入 sameOut
        for (const ev of authEvents) {
          const evAuth = ev.args.nonce.toLowerCase()
          if (countedAuth.has(evAuth)) continue
          const r = await this.#receipt(ev.transactionHash)
          if (r?.status !== 'success') continue
          for (const other of this.#store.operationsByAuthNonce(token, ev.args.nonce)) {
            if (other.index !== op.index || other.id === op.id) continue
            let matched = false
            for (const sig of this.#store.signatures(other.id)) {
              if (sig.amount === 0n && sameAddress(sig.destination, this.#keys.relayer.address)) continue
              if (await this.#arrived(other, sig, r)) {
                sameOut += sig.amount
                countedAuth.add(evAuth)
                matched = true
                break
              }
            }
            if (matched) break
          }
        }
        if (balAfter + sameOut < balBefore + sameIn) return true
      }
    }

    // 2) 检测浅重组（op.startBlock > final 或主链 startBlock 哈希已偏离签发时的 startBlockHash）
    let reorged = op.startBlock > final
    if (!reorged && op.startBlockHash) {
      const canonical = await this.#client.getBlock({ blockNumber: BigInt(op.startBlock) })
      if (canonical.hash.toLowerCase() !== op.startBlockHash.toLowerCase()) reorged = true
    }

    const baseBlock = reorged
      ? Math.max(0, Math.min(op.startBlock, final) - this.#policy.finality.confirmations)
      : op.startBlock

    let balStart = await this.#client.readContract({
      address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: BigInt(baseBlock),
    }).catch(() => null)
    if (balStart === null) {
      let code: Hex | undefined
      let codeChecked = false
      try {
        code = await this.#client.getCode({ address: token, blockNumber: BigInt(baseBlock) })
        codeChecked = true
      } catch {
        // 非 archive 裁剪（missing trie node）或 RPC 错误：绝不误判为合约未部署
      }
      if (codeChecked && (!code || code === '0x')) {
        balStart = 0n
      } else if (!reorged && op.sourceBalance >= op.amount) {
        balStart = op.sourceBalance
      } else {
        throw new Error(`无法读取历史区块 ${baseBlock} 的发送方余额，阻断 EIP-3009 静默盗币核验`)
      }
    }
    const balFinal = await this.#client.readContract({
      address: token, abi: erc20Abi, functionName: 'balanceOf', args: [from], blockNumber: BigInt(final),
    })

    let incoming = 0n
    let explainedOutflow = 0n
    if (final > baseBlock) {
      const fromBlock = BigInt(baseBlock + 1)
      const toBlock = BigInt(final)
      const [inLogs, authEvents] = await Promise.all([
        this.#client.getContractEvents({
          address: token, abi: erc20Abi, eventName: 'Transfer', args: { to: from }, fromBlock, toBlock, strict: true,
        }),
        this.#client.getContractEvents({
          address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: from }, fromBlock, toBlock, strict: true,
        }),
      ])
      for (const l of inLogs) {
        if (!sameAddress(l.args.from, from)) incoming += l.args.value
      }
      const countedAuth = new Set<string>()
      const countedTx = new Set<string>()
      if (selfSettled && selfSettled.blockNumber > baseBlock && selfSettled.blockNumber <= final) {
        explainedOutflow += selfSettled.amount
        countedTx.add(selfSettled.txHash.toLowerCase())
        if (op.authNonce) countedAuth.add(op.authNonce.toLowerCase())
      }
      for (const other of this.#store.operationsForAccount(op.index, token, op.id)) {
        const otherAuth = other.authNonce?.toLowerCase() ?? null
        if (otherAuth && countedAuth.has(otherAuth)) continue
        const otherSigs = this.#store.signatures(other.id)
        let matched = false
        for (const sig of otherSigs) {
          const txKey = sig.hash.toLowerCase()
          if (countedTx.has(txKey)) continue
          const r = await this.#receipt(sig.hash)
          if (r?.status === 'success' && Number(r.blockNumber) > baseBlock && Number(r.blockNumber) <= final) {
            if (await this.#arrived(other, sig, r)) {
              explainedOutflow += sig.amount
              countedTx.add(txKey)
              if (otherAuth) countedAuth.add(otherAuth)
              matched = true
              break
            }
          }
        }
        if (matched || !otherAuth) continue
        const ev = authEvents.find((e) => e.args.nonce.toLowerCase() === otherAuth)
        if (!ev) continue
        const r = await this.#receipt(ev.transactionHash)
        if (r?.status !== 'success') continue
        for (const sig of otherSigs) {
          if (await this.#arrived(other, sig, r)) {
            explainedOutflow += sig.amount
            countedAuth.add(otherAuth)
            break
          }
        }
      }
    }
    return balFinal + explainedOutflow < balStart + incoming
  }

  /** EIP-3009 授权尚未经 #authorizationResult 证实交付且最终区块时间仍早于任一 attempt 的 validBefore 时，绝不释放敞口（RT27-01）。 */
  async #authorizationStillValid(op: Operation, signatures: Signature[], final: number): Promise<boolean> {
    if (op.method !== 'erc3009.transferWithAuthorization' || !op.authNonce || op.asset === 'native') return false
    const from = this.#keys.depositAddress(op.index)
    // RT27-01 防御纵深：此处仅在 #authorizationResult 返回 null（未证实交付）后调用；
    // 若最终块上 authorizationState 却为 true，说明合约存在非单调/视差欺诈，立即熔断并保持敞口锁定（绝不返回 false 释放敞口）。
    if (await this.#authorizationUsed(op.asset, from, op.authNonce, BigInt(final))) {
      this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
      alert(`auth-state-discrepancy:${op.id}`, '最终块与最新块 authorizationState 出现视差且未证实到账，已立即熔断代币并保持敞口锁定', {
        id: op.id, asset: op.asset, index: op.index, authNonce: op.authNonce,
      })
      return true
    }
    const maxValidBefore = signatures.reduce((max, s) => {
      const data = parseTransaction(s.raw).data
      if (!data || data === '0x') return max
      const { args } = decodeFunctionData({ abi: eip3009Abi, data })
      const vb = args[4] as bigint
      return vb > max ? vb : max
    }, 0n)
    const { timestamp } = await this.#client.getBlock({ blockNumber: BigInt(final) })
    return timestamp < maxValidBefore
  }

  /** EIP-3009 授权若已被用掉（以 final 与 latest 双视图检查，消除 RT27-01 高度视差），按那笔交易核实到账；没有用掉返回 null。 */
  async #authorizationResult(op: Operation, signatures: Signature[], final: number): Promise<Settlement | null> {
    if (!op.authNonce || op.asset === 'native') return null
    const from = this.#keys.depositAddress(op.index)
    const [usedAtFinal, usedAtLatest] = await Promise.all([
      this.#authorizationUsed(op.asset, from, op.authNonce, BigInt(final)),
      this.#authorizationUsed(op.asset, from, op.authNonce),
    ])
    if (!usedAtFinal && !usedAtLatest) return null
    const fromBlock = BigInt(Math.min(Math.max(op.startBlock - REORG_MARGIN, 0), final))
    const [event] = await this.#client.getContractEvents({
      address: op.asset, abi: eip3009Abi, eventName: 'AuthorizationUsed',
      args: { authorizer: from, nonce: op.authNonce }, fromBlock, toBlock: BigInt(final),
    })
    if (!event) {
      // RT27-01：若在最终块 final 上 authorizationState 已为 true（无论 latest 返回 true 还是 false）却查无 AuthorizationUsed 事件，
      // 说明恶意代币省略事件或制造区块高度视差：立即按 shortfall 永久熔断，绝不释放敞口！
      if (usedAtFinal) {
        let drained = false
        try {
          drained = await this.#checkSilentDrain(op, final)
        } catch (err) {
          if (!(await isContractFault(this.#client, op.asset, err, BigInt(final)))) throw err
        }
        if (!drained) this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
        alert(`missing-auth-event:${op.id}`, '授权在最终块已消费但缺少 AuthorizationUsed 事件，已立即熔断代币', {
          id: op.id, asset: op.asset, index: op.index, authNonce: op.authNonce,
        })
        return { status: 'failed', reason: '授权在最终块已消费但缺少 AuthorizationUsed 事件，无法核实到账', blockNumber: final }
      }
      return { status: 'pending' }
    }
    // 重组后新旧操作可能共用一个授权 nonce，同一份授权只能归属其中一个；
    // 但外部 Multicall 将不同授权打包进同一笔交易时，各操作按 (asset, authNonce) 独立归属，互不排斥。
    let checkBlock = BigInt(final)
    try {
      if (this.#store.claimedAuthorizationByOther(op.id, op.asset, op.authNonce, event.transactionHash)) {
        await this.#checkSilentDrain(op, final)
        return { status: 'failed', reason: '授权已由其他操作结算', blockNumber: final }
      }
      const receipt = (await this.#receipt(event.transactionHash))!
      checkBlock = receipt.blockNumber
      const ownMatched = await this.#matchArrival(op, signatures, receipt)
      if (ownMatched) {
        checkBlock = BigInt(final)
        await this.#checkSilentDrain(op, final, {
          txHash: receipt.transactionHash,
          blockNumber: Number(receipt.blockNumber),
          amount: BigInt(ownMatched.received),
        })
        return ownMatched
      }
      // 跨操作结算顺序兜底：若共用同一 (index, asset, authNonce) 的兄弟操作（例如 suspended 旧冷地址或旧金额授权）
      // 被外部抢先提交并合法足额送达授权冷地址，将结算归属给该兄弟操作并干净结束当前 op，绝不对诚实代币误熔断。
      const statusRank = (s: Operation['status']) => (s === 'settled' ? 0 : s === 'open' || s === 'reorged' || s === 'suspended' ? 1 : 2)
      const siblings = this.#store.operationsByAuthNonce(op.asset, op.authNonce)
        .filter((other) => other.id !== op.id && other.index === op.index)
        .sort((a, b) => statusRank(a.status) - statusRank(b.status))
      for (const other of siblings) {
        checkBlock = receipt.blockNumber
        const otherMatched = await this.#matchArrival(other, this.#store.signatures(other.id), receipt)
        if (!otherMatched) continue
        const now = await this.#clock.now()
        if (other.status !== 'settled') this.#store.conclude(other.id, 'settled', receipt.transactionHash, now)
        checkBlock = BigInt(final)
        await this.#checkSilentDrain(other, final, {
          txHash: receipt.transactionHash,
          blockNumber: Number(receipt.blockNumber),
          amount: BigInt(otherMatched.received),
        })
        await this.#checkSilentDrain(op, final)
        return { status: 'failed', reason: '授权已由其他操作结算', blockNumber: final }
      }
      // 当前操作与全部兄弟操作均未足额到账：立即按 shortfall 永久熔断
      this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
      alert(`not-received:${op.id}`, '交易成功但收款地址没有收到对应金额', { id: op.id, hash: receipt.transactionHash })
      return { status: 'failed', reason: '收款地址没有收到对应金额', blockNumber: final }
    } catch (err) {
      if (!(await isContractFault(this.#client, op.asset, err, checkBlock))) throw err
      // AuthorizationUsed 已确证授权在链上执行，但到账/发送方余额核验遭遇合约故障：立即持久化熔断，防止落入 suspended 绕过 TOKEN_PAUSED
      this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
      alert(`token-unreadable:${op.asset}`, 'EIP-3009 已消费授权的到账/余额核验遭遇代币合约故障，已立即熔断代币', {
        id: op.id, asset: op.asset, index: op.index, hash: event.transactionHash, error: errorMessage(err),
      })
      return { status: 'failed', reason: '已消费授权的到账/余额核验遭遇代币合约故障，已立即熔断代币', blockNumber: final }
    }
  }

  async #matchArrival(op: Operation, candidates: Signature[], receipt: TransactionReceipt): Promise<Extract<Settlement, { status: 'settled' }> | null> {
    for (const sig of candidates) {
      if (op.method !== 'gas.topUp' && sig.amount === 0n && sameAddress(sig.destination, this.#keys.relayer.address)) continue
      if (!(await this.#arrived(op, sig, receipt))) continue
      if (op.method !== 'gas.topUp') {
        const current = await this.destination()
        if (!current || !sameAddress(sig.destination, current.address)) {
          alert(`settled-old-destination:${op.id}`, '操作最终结算到了非当前授权的旧冷地址', {
            id: op.id, hash: receipt.transactionHash, destination: sig.destination, currentDestination: current?.address ?? null,
          })
        }
      }
      return { status: 'settled', hash: receipt.transactionHash, blockNumber: Number(receipt.blockNumber), received: sig.amount.toString() }
    }
    return null
  }

  async #arrival(op: Operation, candidates: Signature[], receipt: TransactionReceipt): Promise<Settlement | null> {
    const matched = await this.#matchArrival(op, candidates, receipt)
    if (matched) return matched
    // 先熔断再给出结论：结论一落盘，这笔敞口就释放了
    if (op.asset !== 'native' && op.method !== 'gas.topUp') {
      this.#fault(op.asset, 'shortfall', op.index, op.id, await this.#clock.now())
    }
    alert(`not-received:${op.id}`, '交易成功但收款地址没有收到对应金额', { id: op.id, hash: receipt.transactionHash })
    return null
  }

  /** 核对收款地址在该区块前后的真实余额变化，不只看交易状态或事件。 */
  async #arrived(op: Operation, sig: Signature, receipt: TransactionReceipt): Promise<boolean> {
    const { blockNumber, blockHash } = receipt
    const target = sig.destination
    const before = blockNumber - 1n

    if (op.method === 'native.transfer' || op.method === 'gas.topUp') {
      const [was, now, block] = await Promise.all([
        this.#client.getBalance({ address: target, blockNumber: before }),
        this.#client.getBalance({ address: target, blockNumber }),
        this.#client.getBlock({ blockHash, includeTransactions: true }),
      ])
      // 同一区块内可能有多笔签名机交易付给同一地址；收款地址自己的支出要加回来
      let expected = 0n
      let outflow = 0n
      for (const tx of block.transactions) {
        const signed = this.#store.signatureByHash(tx.hash)
        if (signed && sameAddress(signed.destination, target) && tx.value > 0n) {
          if (tx.hash === sig.hash || (await this.#receipt(tx.hash))?.status === 'success') expected += tx.value
        }
        if (sameAddress(tx.from, target)) {
          const r = (await this.#receipt(tx.hash))!
          const l1Fee = BigInt((r as { l1Fee?: Hex }).l1Fee ?? 0)
          outflow += r.gasUsed * r.effectiveGasPrice + l1Fee + (r.status === 'success' ? tx.value : 0n)
        }
      }
      return now - was + outflow >= expected
    }

    const token = op.asset as Address
    const from = this.#keys.depositAddress(op.index)
    const hasTransfer = (logs: TransactionReceipt['logs'], sender: Address, to: Address, amount: bigint) =>
      parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs }).some(
        (l) => sameAddress(l.address, token) && sameAddress(l.args.from, sender) && sameAddress(l.args.to, to) && l.args.value === amount,
      )
    if (!hasTransfer(receipt.logs, from, target, sig.amount)) return false

    const balanceAt = (at: bigint) =>
      this.#client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [target], blockNumber: at })
    const [was, now, block, authLogs] = await Promise.all([
      balanceAt(before),
      balanceAt(blockNumber),
      this.#client.getBlock({ blockHash, includeTransactions: true }),
      op.method === 'erc3009.transferWithAuthorization'
        ? this.#client.getContractEvents({ address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', blockHash, strict: true })
        : Promise.resolve([]),
    ])

    // 参照原生币核验逻辑：仅累计本区块内签名机自身签出并成功的转账额，加回冷地址自身发起的真实转出；
    // 按操作 ID 与 (asset, authorizer, authNonce) 去重，避免外部 Multicall 打包多笔 EIP-3009 时漏算预期到账。
    let expected = sig.amount
    let outflow = 0n
    const authKey = (authorizer: Address, nonce: Hex) => `${token.toLowerCase()}:${authorizer.toLowerCase()}:${nonce.toLowerCase()}`
    const countedOps = new Set<string>([op.id])
    const countedAuths = new Set<string>(op.authNonce ? [authKey(from, op.authNonce)] : [])
    const countedDirectTxs = new Set<Hash>(
      this.#store.operationByHash(receipt.transactionHash)?.operation.id === op.id ? [receipt.transactionHash] : [],
    )
    const countedOutBySender = new Map<string, bigint>()
    const addCountedOut = (sender: Address, amount: bigint) => {
      if (amount <= 0n) return
      const key = sender.toLowerCase()
      countedOutBySender.set(key, (countedOutBySender.get(key) ?? 0n) + amount)
    }
    addCountedOut(from, sig.amount)
    for (const tx of block.transactions) {
      if (!countedDirectTxs.has(tx.hash)) {
        const own = this.#store.operationByHash(tx.hash)
        if (own && !countedOps.has(own.operation.id) && own.operation.asset === token && own.operation.method !== 'gas.topUp' && own.signature.amount > 0n) {
          const ownFrom = this.#keys.depositAddress(own.operation.index)
          const ownAuth = own.operation.authNonce ? authKey(ownFrom, own.operation.authNonce) : null
          if (!ownAuth || !countedAuths.has(ownAuth)) {
            const r = await this.#receipt(tx.hash)
            if (r?.status === 'success') {
              if (sameAddress(own.signature.destination, target)) {
                // F-04：同块内己方签出且成功的发往 target 交易必须无条件计入 expected，绝不依赖其是否发出 Transfer 日志
                expected += own.signature.amount
                addCountedOut(ownFrom, own.signature.amount)
                countedDirectTxs.add(tx.hash)
                countedOps.add(own.operation.id)
                if (ownAuth) countedAuths.add(ownAuth)
              } else if (hasTransfer(r.logs, ownFrom, own.signature.destination, own.signature.amount)) {
                // F-01：仅当精准交付至另一已授权冷地址（如冷轮换前旧地址）且日志吻合时，标记已计避免后续 authLogs fallback 误算 expected
                addCountedOut(ownFrom, own.signature.amount)
                countedDirectTxs.add(tx.hash)
                countedOps.add(own.operation.id)
                if (ownAuth) countedAuths.add(ownAuth)
              }
            }
          }
        }
      }
      // F1：冷地址出账只认直接调用 token.transfer(to, amount) 且 to != target 的 calldata 硬上界 min(logSum, calldataAmount)，
      // 严禁盲信恶意代币合约在常规归并交易或外部合约调用中伪造 Transfer 日誌抬高 outflow 掩盖盗币。
      if (sameAddress(tx.from, target) && tx.to && sameAddress(tx.to, token)) {
        let calldataAmount = 0n
        try {
          const decoded = decodeFunctionData({ abi: erc20Abi, data: tx.input })
          if (decoded.functionName === 'transfer') {
            const [to, value] = decoded.args as [Address, bigint]
            if (!sameAddress(to, target) && value > 0n) calldataAmount = value
          }
        } catch {
          calldataAmount = 0n
        }
        if (calldataAmount > 0n) {
          const r = tx.hash === receipt.transactionHash ? receipt : await this.#receipt(tx.hash)
          if (r?.status === 'success') {
            let logSum = 0n
            for (const l of parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs: r.logs })) {
              if (sameAddress(l.address, token) && sameAddress(l.args.from, target) && !sameAddress(l.args.to, target)) {
                logSum += l.args.value
              }
            }
            outflow += minBigInt(logSum, calldataAmount)
          }
        }
      }
    }
    const statusRank = (s: Operation['status']) => (s === 'settled' ? 0 : s === 'open' || s === 'reorged' || s === 'suspended' ? 1 : 2)
    for (const al of authLogs) {
      const key = authKey(al.args.authorizer, al.args.nonce)
      if (countedAuths.has(key)) continue
      const r = al.transactionHash === receipt.transactionHash ? receipt : await this.#receipt(al.transactionHash)
      if (r?.status !== 'success') continue
      const candidates = this.#store.operationsByAuthNonce(token, al.args.nonce).filter((other) => {
        if (countedOps.has(other.id)) return false
        const otherFrom = this.#keys.depositAddress(other.index)
        return sameAddress(al.args.authorizer, otherFrom)
      })
      if (candidates.length === 0) continue

      // RT-01 + F-01 两阶段归属（单次授权不变量：每组 (authorizer, authNonce) 至多交付给一个地址）：
      // 阶段 1：跨全部共享 authNonce 的候选操作优先找对任一已签授权目标地址 s.destination 的精确 Transfer 日志匹配（优先 settled/LIVE）；
      // 若精确交付给 target 则累加 expected；若精确交付给另一已授权冷地址（如冷地址轮换前旧地址）则直接标记已计并跳过阶段 2，绝不误熔断诚实代币。
      const ordered = [...candidates].sort((a, b) => statusRank(a.status) - statusRank(b.status))
      let exact: { op: Operation; amount: bigint; toTarget: boolean } | undefined
      for (const other of ordered) {
        const otherFrom = this.#keys.depositAddress(other.index)
        const otherSigs = this.#store.signatures(other.id)
        const matches = otherSigs.filter((s) => hasTransfer(r.logs, otherFrom, s.destination, s.amount))
        if (matches.length === 0) continue
        const best = matches.reduce((m, s) => {
          const sTarget = sameAddress(s.destination, target)
          const mTarget = sameAddress(m.destination, target)
          if (sTarget !== mTarget) return sTarget ? s : m
          return s.amount > m.amount ? s : m
        }, matches[0]!)
        const bestTarget = sameAddress(best.destination, target)
        if (
          !exact
          || statusRank(other.status) < statusRank(exact.op.status)
          || (statusRank(other.status) === statusRank(exact.op.status) && (
            (bestTarget && !exact.toTarget)
            || (bestTarget === exact.toTarget && best.amount > exact.amount)
          ))
        ) {
          exact = { op: other, amount: best.amount, toTarget: bestTarget }
        }
      }
      if (exact) {
        if (exact.toTarget) expected += exact.amount
        addCountedOut(al.args.authorizer, exact.amount)
        countedAuths.add(key)
        countedOps.add(exact.op.id)
        continue
      }

      // 阶段 2：无精确日志匹配（如恶意代币扣费转出或隐藏事件）时，过滤已过期非 LIVE 的死 failed 操作，
      // 仅在 LIVE 或 validBefore > block.timestamp 的活跃候选中取指向 target 的最大金额作为保守下界，彻底阻断 PoC 1A 突破 L。
      let fallback: { op: Operation; amount: bigint } | undefined
      for (const other of candidates) {
        const live = other.status === 'open' || other.status === 'reorged' || other.status === 'suspended'
        for (const s of this.#store.signatures(other.id)) {
          if (!sameAddress(s.destination, target)) continue
          let active = live
          if (!active) {
            try {
              const { args } = decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(s.raw).data! })
              active = (args[4] as bigint) > block.timestamp
            } catch {
              active = false
            }
          }
          if (!active) continue
          if (!fallback || s.amount > fallback.amount) fallback = { op: other, amount: s.amount }
        }
      }
      if (fallback) {
        expected += fallback.amount
        addCountedOut(al.args.authorizer, fallback.amount)
        countedAuths.add(key)
        countedOps.add(fallback.op.id)
      }
    }
    // R27-BYPASS-1 + F2 / R28-01：封死外部 EOA 提交兄弟 EIP-3009 授权却省略 AuthorizationUsed 事件掩盖短缺；
    // 按完整单块守恒（含同块已计出账 countedOut 与非自转入账 incoming）核查其余未计入的 LIVE EIP-3009 操作，
    // 既避免重组/并发场景下对诚实代币重复计扣，又阻断借同块充值掩盖静默扣减。
    if (op.method === 'erc3009.transferWithAuthorization') {
      const uncountedLive = this.#store.liveOperations().filter(
        (other) => other.asset === token && other.method === 'erc3009.transferWithAuthorization' && other.authNonce && !countedOps.has(other.id),
      )
      const incomingBySender = new Map<string, bigint>()
      for (const other of uncountedLive) {
        const otherFrom = this.#keys.depositAddress(other.index)
        const otherKey = authKey(otherFrom, other.authNonce!)
        if (countedAuths.has(otherKey)) continue
        const senderKey = otherFrom.toLowerCase()
        const [usedBefore, usedAt, balBefore, balAt, incoming] = await Promise.all([
          this.#authorizationUsed(token, otherFrom, other.authNonce!, before),
          this.#authorizationUsed(token, otherFrom, other.authNonce!, blockNumber),
          this.#client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [otherFrom], blockNumber: before }),
          this.#client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [otherFrom], blockNumber }),
          incomingBySender.has(senderKey)
            ? Promise.resolve(incomingBySender.get(senderKey)!)
            : this.#client.getContractEvents({
              address: token, abi: erc20Abi, eventName: 'Transfer', args: { to: otherFrom }, blockHash, strict: true,
            }).then((logs) => {
              let total = 0n
              for (const l of logs) {
                if (!sameAddress(l.args.from, otherFrom)) total += l.args.value
              }
              incomingBySender.set(senderKey, total)
              return total
            }),
        ])
        if (!usedBefore && usedAt) {
          // 同块内授权状态从未用变为已用却缺少 AuthorizationUsed 事件，属恶意隐藏日志：立即判定未足额到账触发 shortfall 熔断
          return false
        }
        const countedOut = countedOutBySender.get(senderKey) ?? 0n
        const expectedMinBal = balBefore + incoming - countedOut
        const unexplainedDebit = expectedMinBal > balAt ? expectedMinBal - balAt : 0n
        if (unexplainedDebit > 0n) {
          const maxSignedToTarget = this.#store.signatures(other.id)
            .filter((s) => sameAddress(s.destination, target) && s.amount > 0n)
            .reduce((m, s) => (s.amount > m ? s.amount : m), 0n)
          expected += maxBigInt(maxSignedToTarget > 0n ? maxSignedToTarget : other.amount, unexplainedDebit)
          addCountedOut(otherFrom, unexplainedDebit)
          countedOps.add(other.id)
          countedAuths.add(otherKey)
        }
      }
    }
    return now - was + outflow >= expected
  }

  async #receipt(hash: Hash): Promise<TransactionReceipt | null> {
    try {
      return await this.#client.getTransactionReceipt({ hash })
    } catch (err) {
      if (err instanceof TransactionReceiptNotFoundError) return null
      throw err
    }
  }
}

function transferCall(token: TokenPolicy, to: Address, amount: bigint): Call {
  return { to: token.address, value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [to, amount] }) }
}

function sameAddress(a: Address, b: Address): boolean {
  return a.toLowerCase() === b.toLowerCase()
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

/** 构造与 n 等字节长度的全 0xff 上界值，确保 native.transfer 的 L1 数据费预估不低于最终实际发送值的编码成本。 */
function worstByteValue(n: bigint): bigint {
  if (n <= 0n) return 0n
  const bytes = Math.ceil(n.toString(16).length / 2)
  return BigInt(`0x${'ff'.repeat(bytes)}`)
}
