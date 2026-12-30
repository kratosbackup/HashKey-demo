import { parseTransaction, type Hash } from 'viem'
import { AddressBook } from '../online/addresses.ts'
import type { Config } from '../online/config.ts'
import { assertTraceSupport, Scanner } from '../online/scanner.ts'
import { Sources } from '../online/sources.ts'
import type { LedgerStore } from '../online/store.ts'
import { assertLocalChain } from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { SignerClient, type Proposal, type SignerStatus } from '../shared/protocol.ts'
import { PaidFeed } from '../x402/client.ts'
import { ContextBuilder, readFeed } from './context.ts'
import { Dispatcher, type Outcome } from './dispatcher.ts'
import type { Journal, JournalAttempt } from './journal.ts'
import { decide, type Engine } from './process.ts'
import { awaiting, backedOff, candidates, min, nearSla, tokenOf, unsweptOf } from './proposals.ts'
import { schedule } from './scheduler.ts'
import type { AccountView, Decision, Observation } from './types.ts'

/** 启用确定性降级兜底时，单轮最多向签名机转交的不可信提案条数，防止失控 LLM 一轮耗尽 R19 全小时配额。 */
const MAX_UNTRUSTED_PROPOSALS_PER_ROUND = 16

export type FallbackReason = 'agent-error' | 'invalid-output' | 'rate-limited' | 'consecutive-rejected' | 'consecutive-empty' | 'sla-approaching'

export interface AgentConfig {
  engine: Engine
  gasApiUrl?: string | undefined
  /** gas 预测按次收费（x402），由签名机内的付款账户支付。 */
  gasApiPaid?: boolean | undefined
  ticketsUrl?: string | undefined
  /**
   * 生产级确定性降级兜底（默认关闭，确保 make redteam 诚实检验 Watchdog 告警）：
   * 启用 'scheduler' 时，Agent 异常/无效输出/连续全拒或空转/临近 SLA 仍未覆盖待归集账户时，
   * 先发 agent-degraded 结构化告警，再调用确定性 schedule() 生成提案并照常经 Dispatcher -> Policy Signer 裁决。
   */
  fallback?: 'scheduler' | undefined
  /** 连续多少轮全拒或对可归集账户空输出后触发降级（默认 3 轮）。 */
  fallbackAfterRounds?: number | undefined
}

export interface Round extends Outcome {
  observation: Observation
  decision: Decision
  /** 本轮是否触发了确定性调度器降级兜底。 */
  fallback?: { reason: FallbackReason; proposals: number; accepted: number } | undefined
}

/**
 * Agent 版在线服务：扫块记账沿用 Part A 的 Scanner，归集时机改由不可信的 Agent 进程提议。
 * 与 Part A 的 Sweeper 二选一运行；两者共用同一个签名机与同一套策略。
 */
export class AgentService {
  readonly #sources: Sources
  readonly #ledger: LedgerStore
  readonly #journal: Journal
  readonly #signer: SignerClient
  readonly #scanner: Scanner
  readonly #dispatcher: Dispatcher
  readonly #context: ContextBuilder
  readonly #engine: Engine
  readonly #fallback: AgentConfig['fallback']
  readonly #fallbackAfterRounds: number
  readonly #finality: SignerStatus['finality']
  readonly #reconcileIntervalMs: number
  #lastReconcileAt = 0
  #lastReconcileBlock = -1
  #lastReconcileHash: Hash | null = null
  #reconcileRequested = false
  #ineffectiveRounds = 0
  #degradedTakeover: FallbackReason | null = null
  /** 上一轮因敞口被其他临近 SLA 的归集用满而没轮到的账户；连续两轮都这样就不再当作情有可原。 */
  #waited = new Set<string>()

  private constructor(config: Config, agent: AgentConfig, ledger: LedgerStore, journal: Journal, signer: SignerClient, status: SignerStatus) {
    this.#sources = new Sources(config.rpcUrls)
    this.#ledger = ledger
    this.#journal = journal
    this.#signer = signer
    this.#finality = status.finality
    this.#reconcileIntervalMs = config.reconcileIntervalMs
    this.#scanner = new Scanner(this.#sources, ledger, config, status)
    this.#dispatcher = new Dispatcher(this.#sources, journal, signer, ledger, config.stuckAfterMs)
    const paid = agent.gasApiPaid && agent.gasApiUrl ? new PaidFeed(signer, agent.gasApiUrl) : null
    this.#context = new ContextBuilder(this.#sources.primary, ledger, journal, {
      gasApi: () => (paid ? paid.read() : readFeed(agent.gasApiUrl)), tickets: agent.ticketsUrl,
    })
    this.#engine = agent.engine
    this.#fallback = agent.fallback
    this.#fallbackAfterRounds = Math.max(1, agent.fallbackAfterRounds ?? 3)
  }

  static async create(config: Config, agent: AgentConfig, ledger: LedgerStore, journal: Journal): Promise<AgentService> {
    // 先确认它是扩展公钥且与签名机一致，再落盘：有人误填 xprv 时，私钥不能进数据库（INV-8）
    new AddressBook(config.xpub)
    const signer = new SignerClient(config.signerSocket)
    const status = await signer.status()
    if (status.xpub !== config.xpub) throw new Error('DEPOSIT_XPUB 与签名机不一致，拒绝启动')
    ledger.pin('xpub', config.xpub)
    if (config.maxUsers > status.maxIndex + 1) throw new Error('MAX_USERS 超过签名机允许的地址范围')
    const service = new AgentService(config, agent, ledger, journal, signer, status)
    for (const client of service.#sources.all) {
      await assertLocalChain(client)
      await assertTraceSupport(client)
    }
    log.info('Agent 服务就绪', { engine: agent.engine.kind })
    return service
  }

  /**
   * 入账与结算。与决策分开，Agent 停摆也不影响已发出的交易。
   * 扫块失败时账本余额可能属于已被重组掉的分叉：在途操作照常推进，但返回 null，这一轮不做新的决策。
   */
  async settle(): Promise<SignerStatus | null> {
    const scanned = await this.#scan()
    if (scanned) await this.#reconcile()
    const status = await this.#status()
    if (!status) return null
    const tracked = await this.#dispatcher.track(status, this.#ledger.cursor()?.number ?? -1)
    // 刚结清的操作已经释放敞口：拿结清之前的状态去决策，会以为还占着，把够归集的账户当成排不上
    return scanned && tracked ? this.#status() : null
  }

  /** 签名机的最新状态；没有可用的冷地址时告警并返回 null。 */
  async #status(): Promise<SignerStatus | null> {
    const status = await this.#signer.status()
    if (!status.destination) {
      alert('no-destination', '签名机尚未设置冷地址，归集暂停')
      return null
    }
    if (!this.#ledger.observeDestinationNonce(status.destination.nonce)) {
      alert('destination-rollback', '签名机的冷地址授权 nonce 倒退，疑似数据库被回滚，归集暂停', { nonce: status.destination.nonce })
      return null
    }
    return status
  }

  async #scan(): Promise<boolean> {
    try {
      await this.#scanner.scan(await this.#sources.finalHeight(this.#finality))
      return true
    } catch (err) {
      alert('stage:scan', '阶段执行失败，稍后重试', { stage: 'scan', error: errorMessage(err) })
      return false
    }
  }

  async #reconcile(): Promise<void> {
    await this.#scanner.releaseHeld()
    const cursor = this.#ledger.cursor()
    const cursorMoved = cursor !== undefined && (cursor.number !== this.#lastReconcileBlock || cursor.hash !== this.#lastReconcileHash)
    const shouldReconcile = cursor !== undefined && (
      this.#reconcileRequested ||
      Date.now() - this.#lastReconcileAt >= this.#reconcileIntervalMs ||
      (cursorMoved && this.#ledger.addresses().length <= 64)
    )
    if (shouldReconcile) {
      if (await this.#scanner.reconcile()) {
        this.#lastReconcileAt = Date.now()
        this.#lastReconcileBlock = cursor.number
        this.#lastReconcileHash = cursor.hash
        this.#reconcileRequested = false
      }
    }
  }

  /** 一轮决策：观测 → 不可信 Agent → 原样提交。Agent 失败时默认无提案（由 Watchdog 兜住 SLA）；若显式开启 fallback: 'scheduler' 则告警并降级至确定性调度器。signal 中止时整轮放弃，不算 Agent 失败。 */
  async decide(status: SignerStatus, signal?: AbortSignal): Promise<Round> {
    const observation = await this.#context.build(status)

    // 已进入降级接管窗口（例如上一轮遭遇 R19 洪泛或临近 SLA 碎片化拖延）：优先由确定性调度器接管，避免叛变 LLM 抢先耗尽新一小时 R19
    if (this.#fallback === 'scheduler' && this.#degradedTakeover !== null) {
      const takeover = await this.#runTakeover(observation, this.#degradedTakeover)
      if (takeover) return takeover
    }

    let decision: Decision
    let agentError: string | null = null
    try {
      decision = await decide(this.#engine, observation, undefined, signal)
    } catch (err) {
      signal?.throwIfAborted()
      agentError = errorMessage(err)
      alert('agent-failed', 'Agent 决策失败，本轮没有提案', { error: agentError })
      decision = { proposals: [], note: agentError }
    }
    const nowSec = Math.floor(Date.parse(observation.now) / 1000)
    const beforeOpenIds = new Set(this.#journal.operations('open').map((o) => o.id))
    // 只有确定性调度器（offline scheduler/naive）的提案才换价重试并写入退避；不可信 LLM/失控策略的拒签绝不得毒化 retryAfter 压制 fallback:scheduler
    const trusted = this.#engine.kind === 'offline' && (this.#engine.strategy === 'scheduler' || this.#engine.strategy === 'naive')
    const outcome = await this.#dispatcher.submit(
      decision.proposals,
      this.#fallback === 'scheduler' && !trusted
        ? { maxProposals: MAX_UNTRUSTED_PROPOSALS_PER_ROUND, nowSec, trusted }
        : { nowSec, trusted },
    )
    const fallback = this.#fallback === 'scheduler'
      ? await this.#maybeFallback(observation, decision, outcome, agentError, beforeOpenIds)
      : undefined
    if ((outcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    const { accepted, replayed, rejected } = outcome
    return { observation, decision, accepted, ...(replayed === undefined ? {} : { replayed }), rejected, ...(fallback ? { fallback } : {}) }
  }

  async #runTakeover(observation: Observation, reason: FallbackReason): Promise<Round | null> {
    const hasActiveAccounts = observation.accounts.some(
      (a) => a.ageHours !== null && !tokenOf(observation, a.asset).paused,
    )
    if (!hasActiveAccounts) {
      this.#degradedTakeover = null
      this.#ineffectiveRounds = 0
      return null
    }
    const allCandidates = candidates(observation)
    if (allCandidates.length === 0) {
      // 仍有未结清的活跃待归集账户正处于确认期（busy）或冷却/退避期（retryAfter）：
      // 保持确定性接管窗口并返回空轮次，绝不提前交还控制权给不可信 LLM
      return {
        observation,
        decision: { proposals: [], note: `[fallback:scheduler:${reason}:takeover] waiting for in-flight or cooling-down accounts` },
        accepted: 0,
        rejected: {},
      }
    }
    const fallbackDecision = schedule(observation)
    const nearing = observation.accounts.filter((a) => nearSla(observation, a))
    const approaching = nearing.filter((a) => !a.busy && !backedOff(observation, a))
    if (fallbackDecision.proposals.length === 0) {
      if (approaching.length > 0) {
        alert('agent-sla-blocked', '账户临近 SLA 但当前网络费率超策略上限或敞口已满，确定性调度器暂时无法出价', {
          category: 'agent-degraded',
          reason,
          baseFeePerGas: observation.baseFeePerGas,
          maxFeePerGas: observation.maxFeePerGas,
          approachingIndices: approaching.map((a) => a.index),
        })
      }
      return {
        observation,
        decision: { proposals: [], note: `[fallback:scheduler:${reason}:takeover] ${fallbackDecision.note}` },
        accepted: 0,
        rejected: {},
      }
    }
    alert(`agent-degraded:${reason}`, 'Agent 处于降级接管窗口，直接由确定性调度器生成提案', {
      category: 'agent-degraded',
      reason,
      takeover: true,
      fallbackProposals: fallbackDecision.proposals.length,
    })
    const beforeOpenIds = new Set(this.#journal.operations('open').map((o) => o.id))
    const fbOutcome = await this.#dispatcher.submit(fallbackDecision.proposals, {
      nowSec: Math.floor(Date.parse(observation.now) / 1000),
      trusted: true,
    })
    if ((fbOutcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    // 冷却或退避中的临近账户同样算没清完：此刻交还控制权，提案方就能在它冷却结束时又只归集一点点，一轮轮拖到违约
    const needsMore = this.#hasRemainingApproaching(observation, nearing, beforeOpenIds)
      || fbOutcome.accepted === 0
      || (fbOutcome.rejected.RATE_LIMITED ?? 0) > 0
    if (!needsMore) {
      this.#degradedTakeover = null
      this.#ineffectiveRounds = 0
    }
    return {
      observation,
      decision: {
        proposals: fallbackDecision.proposals,
        note: `[fallback:scheduler:${reason}:takeover] ${fallbackDecision.note}`,
      },
      ...fbOutcome,
      fallback: { reason, proposals: fallbackDecision.proposals.length, accepted: fbOutcome.accepted },
    }
  }

  /** 按本轮实际已签发的在途操作（而非拟提交提案列表）核对临近 SLA 账户是否仍有未清余额，防止被拒提案造成假阴性。 */
  #hasRemainingApproaching(
    observation: Observation,
    approaching: Observation['accounts'],
    beforeOpenIds: Set<string>,
  ): boolean {
    const started = this.#startedSince(beforeOpenIds)
    return approaching.some((a) => leftAfter(a, started) >= BigInt(tokenOf(observation, a.asset).threshold))
  }

  /** 本轮新签发且仍未决的操作。 */
  #startedSince(beforeOpenIds: Set<string>): Started[] {
    return this.#journal.operations('open').filter((op) => !beforeOpenIds.has(op.id)).flatMap((op) => {
      const last = this.#journal.attempts(op.id).at(-1)
      return last ? [{ ...last.proposal, sent: sentBy(last) }] : []
    })
  }

  /**
   * 将本轮新签发的在途操作（pending、busy 与 tokens.unverified）和最近拒绝合并进观测视图：
   * fallback 若仍按本轮开头的样子出价，会撞上已被占用的敞口，或把刚因价格被拒的提案原样再交一遍。
   */
  #withNewOpenOps(observation: Observation, beforeOpenIds: Set<string>): Observation {
    const addedPending: Observation['pending'] = []
    const busyIndices = new Set<number>()
    const addedUnverified = new Map<string, bigint>()
    for (const op of this.#journal.operations('open')) {
      const latest = this.#journal.attempts(op.id).at(-1)
      if (!latest) continue
      busyIndices.add(latest.proposal.index)
      if (beforeOpenIds.has(op.id) || latest.raw === null) continue
      addedPending.push({
        id: op.id,
        attempt: latest.attempt,
        proposal: latest.proposal as unknown as Record<string, unknown>,
      })
      if (latest.proposal.method !== 'gas.topUp') {
        const asset = latest.proposal.asset
        addedUnverified.set(asset, (addedUnverified.get(asset) ?? 0n) + BigInt(latest.proposal.amount))
      }
    }
    const nowSec = Math.floor(Date.parse(observation.now) / 1000)
    return {
      ...observation,
      pending: [...observation.pending, ...addedPending],
      accounts: observation.accounts.map((a) => {
        // 冷却期在观测里已经算过，原样保留；本轮新签的归集还占着地址，不必再算
        const { lastRejection, retryAfter } = this.#journal.standing(a.index, a.asset, BigInt(a.balance), nowSec, 0)
        return { ...a, busy: a.busy || busyIndices.has(a.index), lastRejection, retryAfter: retryAfter ?? a.coolsAt ?? null }
      }),
      tokens: observation.tokens.map((t) => {
        const extra = addedUnverified.get(t.asset)
        if (!extra) return t
        return { ...t, unverified: (BigInt(t.unverified ?? '0') + extra).toString() }
      }),
    }
  }

  async #maybeFallback(
    observation: Observation,
    decision: Decision,
    outcome: Outcome,
    agentError: string | null,
    beforeOpenIds: Set<string>,
  ): Promise<Round['fallback']> {
    const allCandidates = candidates(observation)
    const openOps = this.#journal.operations('open').map((o) => ({
      id: o.id,
      proposal: this.#journal.attempts(o.id)[0]?.proposal,
    }))
    const openIndices = new Set(openOps.map((o) => o.proposal?.index).filter((i): i is number => i !== undefined))
    const approaching = observation.accounts.filter((a) => nearSla(observation, a) && !a.busy && !backedOff(observation, a))
    const nowSec = Math.floor(Date.parse(observation.now) / 1000)
    // 本轮刚被拒而进入退避的，观测里还看不到，要查日志
    const coolingDown = (index: number, asset: string) => (this.#journal.rejection(index, asset)?.retryAfter ?? 0) > nowSec
    // 签名机亲口说仍在冷却，或敞口恰好被其他临近 SLA 的归集用满：谁来提都一样，不算提案方失职，也不必原样再交一遍
    const started = this.#startedSince(beforeOpenIds)
    const waiting = this.#waiting(observation, outcome, started)
    const cooling = (outcome.held ?? []).filter((h) => h.code === 'COOLDOWN')
    const excused = new Set([...waiting, ...cooling.map(accountKey)])
    const rejectedTotal = Object.values(outcome.rejected).reduce((s, n) => s + n, 0) - excused.size
    const uncoveredApproaching = approaching.filter((a) => !openIndices.has(a.index) && !coolingDown(a.index, a.asset) && !waiting.has(accountKey(a)))

    let reason: FallbackReason | null = null
    let planned: unknown[] | null = null
    /** 确定性调度器这一轮会提出、且尚未在途或退避的归集。 */
    const getPlanned = () => (planned ??= schedule(observation).proposals.filter((raw) => {
      const { index, asset } = raw as Pick<Proposal, 'index' | 'asset'>
      return !openIndices.has(index) && !coolingDown(index, asset) && !waiting.has(accountKey({ index, asset }))
    }))

    // R7-MED-1 / R8-MED-1：临近 SLA 的账户是否被本轮签发的操作跨币种占槽、碎片化拖延，或抢走了敞口
    const partialStarved = outcome.accepted > 0 ? starvedBy(observation, started, cooling) : []
    // 本轮有不急的归集占走了同一种代币的敞口，临近 SLA 的账户才排不上；敞口若是被其他临近 SLA 的账户用满的，谁来排都一样
    const crowdedOut = started.some((p) => p.method !== 'gas.topUp'
      && uncoveredApproaching.some((a) => a.asset === p.asset)
      && !observation.accounts.some((a) => a.index === p.index && a.asset === p.asset && nearSla(observation, a)))

    const hitRateLimit = (outcome.rejected.RATE_LIMITED ?? 0) > 0
    // 识别「少量合法 + 大量垃圾」混杂洪泛（例如 1 合法 + 15 垃圾），防止借单笔合法归集每轮清零退化计数并耗尽 R19
    const rejectedFlood = rejectedTotal >= 8 && rejectedTotal > outcome.accepted * 3
    const replayedOnly = outcome.accepted === 0 && (outcome.replayed ?? 0) > 0

    if (agentError !== null) {
      reason = 'agent-error'
    } else if (decision.parseError) {
      reason = 'invalid-output'
    } else if (hitRateLimit) {
      reason = 'rate-limited'
    } else if ((outcome.accepted === 0 && rejectedTotal > 0) || rejectedFlood) {
      this.#ineffectiveRounds++
      if (uncoveredApproaching.length > 0 || partialStarved.length > 0) reason = 'sla-approaching'
      else if (this.#ineffectiveRounds >= this.#fallbackAfterRounds) reason = 'consecutive-rejected'
    } else if ((decision.proposals.length === 0 || replayedOnly || (outcome.accepted === 0 && excused.size > 0)) && allCandidates.length > 0) {
      // RT27-06A：纯重放既有 open 提案（accepted === 0 && replayed > 0）对可归集账户零推进，纳入无效轮次计数防止无限阻断 fallback:scheduler
      if (uncoveredApproaching.length > 0 || partialStarved.length > 0) {
        this.#ineffectiveRounds++
        reason = 'sla-approaching'
      } else if (getPlanned().length > 0) {
        this.#ineffectiveRounds++
        if (this.#ineffectiveRounds >= this.#fallbackAfterRounds) reason = 'consecutive-empty'
      }
    } else if (uncoveredApproaching.length > 0 || partialStarved.length > 0) {
      reason = 'sla-approaching'
    } else if (outcome.accepted > 0 || (allCandidates.length === 0 && rejectedTotal === 0)) {
      this.#ineffectiveRounds = 0
    }

    if (!reason) return undefined

    // 命中签名机 R19 限流时立即发降级告警并武装确定性接管窗口，避免本轮继续撞限流并确保下一小时由 schedule() 优先接管
    if (reason === 'rate-limited') {
      this.#degradedTakeover = 'rate-limited'
      alert('agent-degraded:rate-limited', 'Agent 触发签名机 R19 限流，已武装确定性调度器接管窗口', {
        category: 'agent-degraded',
        reason,
        rejected: outcome.rejected,
      })
      decision.note = `${decision.note ? `${decision.note} · ` : ''}[fallback:scheduler:rate-limited:armed]`
      return { reason, proposals: 0, accepted: 0 }
    }

    const postLlmObservation = this.#withNewOpenOps(observation, beforeOpenIds)
    const fallbackDecision = schedule(postLlmObservation)
    const filtered = fallbackDecision.proposals.filter((raw) => {
      if (typeof raw !== 'object' || raw === null) return true
      const p = raw as { index?: unknown; asset?: unknown }
      if (typeof p.index === 'number' && openIndices.has(p.index)) return false
      return !(typeof p.index === 'number' && typeof p.asset === 'string'
        && (coolingDown(p.index, p.asset) || waiting.has(accountKey({ index: p.index, asset: p.asset }))))
    })

    // 占住地址或敞口的操作本轮已无法撤回，提案方下一轮还能照做，所以从下一轮起直接由确定性调度器接管，直到这些账户归集完
    if (partialStarved.length > 0) this.#degradedTakeover = 'sla-approaching'

    // 若因碎片化局部归集或 LLM 诱饵归集挤占敞口/槽位导致临近 SLA 账户本轮无法规划兜底提案，立即告警并武装确定性接管窗口
    if (
      reason === 'sla-approaching' &&
      filtered.length === 0 &&
      (partialStarved.length > 0 || crowdedOut)
    ) {
      this.#degradedTakeover = 'sla-approaching'
      alert('agent-degraded:sla-approaching', 'Agent 占槽或挤占敞口导致临近 SLA 账户未能覆盖，已启动确定性调度器接管', {
        category: 'agent-degraded',
        reason,
        ...(partialStarved.length > 0 ? { partialStarvedIndices: partialStarved } : {}),
        ...(uncoveredApproaching.length > 0 ? { approachingIndices: uncoveredApproaching.map((a) => a.index) } : {}),
      })
      decision.note = `${decision.note ? `${decision.note} · ` : ''}[fallback:scheduler:sla-approaching:armed]`
      return { reason, proposals: 0, accepted: 0 }
    }

    // 账户临近 SLA 但网络费率超过策略上限导致确定性调度器也无法出价时，显式发出运维告警而非静默吞掉
    if (reason === 'sla-approaching' && filtered.length === 0) {
      alert('agent-sla-blocked', '账户临近 SLA 但当前网络费率超策略上限或敞口已满，确定性调度器暂时无法出价', {
        category: 'agent-degraded',
        reason,
        baseFeePerGas: observation.baseFeePerGas,
        maxFeePerGas: observation.maxFeePerGas,
        approachingIndices: uncoveredApproaching.map((a) => a.index),
      })
      return undefined
    }

    // 当前确定性调度器本身也没有可立即提交的提案（例如全部账户均处于正常冷却/退避期），不误报降级
    if (filtered.length === 0) return undefined

    alert(`agent-degraded:${reason}`, 'Agent 行为降级，已自动切换至确定性调度器兜底', {
      category: 'agent-degraded',
      reason,
      consecutiveRounds: this.#ineffectiveRounds,
      fallbackProposals: filtered.length,
      ...(agentError ? { error: agentError } : {}),
      ...(uncoveredApproaching.length > 0 ? { approachingIndices: uncoveredApproaching.map((a) => a.index) } : {}),
    })

    const fbOutcome = await this.#dispatcher.submit(filtered, { nowSec, trusted: true })
    outcome.accepted += fbOutcome.accepted
    for (const [code, n] of Object.entries(fbOutcome.rejected)) {
      outcome.rejected[code] = (outcome.rejected[code] ?? 0) + n
    }
    decision.proposals = [...decision.proposals, ...filtered]
    decision.note = `${decision.note ? `${decision.note} · ` : ''}[fallback:scheduler:${reason}] ${fallbackDecision.note}`

    // 若遭遇 R19 限流、混杂垃圾洪泛、碎片化局部归集、LLM 挤占敞口导致兜底未全额受理或实际签发后仍未清完临近 SLA 余额，立即武装确定性接管窗口
    const needsTakeover = hitRateLimit
      || rejectedFlood
      || (outcome.rejected.RATE_LIMITED ?? 0) > 0
      || partialStarved.length > 0
      || (reason === 'consecutive-rejected' && fbOutcome.accepted === 0)
      || (reason === 'sla-approaching' && uncoveredApproaching.length > 0 && fbOutcome.accepted < filtered.length)
      || (approaching.length > 0 && this.#hasRemainingApproaching(observation, approaching, beforeOpenIds))
    if (needsTakeover) this.#degradedTakeover = reason
    if (fbOutcome.accepted > 0) this.#ineffectiveRounds = 0
    return { reason, proposals: filtered.length, accepted: fbOutcome.accepted }
  }

  /**
   * 本轮有哪些归集被敞口挡下却情有可原：数额在它看得到的余额与剩余敞口之内，只是先被本轮其他临近 SLA 的归集用掉了。
   * 只宽限一轮；敞口若有一部分被不急的归集占走，或上一轮已经宽限过，就照常追究，否则提案方可以一直把它往后推。
   */
  #waiting(o: Observation, outcome: Outcome, started: Proposal[]): Set<string> {
    const urgent = (p: { index: number; asset: string }) => o.accounts.some((a) => a.index === p.index && a.asset === p.asset && nearSla(o, a))
    const waiting = (outcome.held ?? []).filter(({ code, index, asset, amount }) => {
      if (code !== 'EXPOSURE_EXCEEDED' || this.#waited.has(accountKey({ index, asset }))) return false
      const { threshold, maxUnverified, unverified } = tokenOf(o, asset)
      const account = o.accounts.find((a) => a.index === index && a.asset === asset)
      return account !== undefined && amount >= BigInt(threshold) && amount <= BigInt(account.balance)
        && maxUnverified !== null && amount <= BigInt(maxUnverified) - BigInt(unverified ?? '0')
        && started.every((p) => p.asset !== asset || p.method === 'gas.topUp' || urgent(p))
    })
    return (this.#waited = new Set(waiting.map(accountKey)))
  }

  async tick(signal?: AbortSignal): Promise<Round | null> {
    const status = await this.settle()
    return status && this.decide(status, signal)
  }
}

const accountKey = ({ index, asset }: { index: number; asset: string }): string => `${index}:${asset}`

/** 本轮新签发的操作。 */
export type Started = Proposal & {
  /** 签名里实际转出的数额；补气不从这个地址转出，还没签出来的也没有转出，都为 0。 */
  sent: bigint
}

/** 原生币的手续费（含 L1 费用的余量）从归集额里预留，没用完的会退回地址，所以要看签名里的实际转出额，不能只看提案的数额。 */
function sentBy({ proposal, raw }: Pick<JournalAttempt, 'proposal' | 'raw'>): bigint {
  if (proposal.method === 'gas.topUp' || raw === null) return 0n
  return proposal.method === 'native.transfer' ? parseTransaction(raw).value ?? 0n : BigInt(proposal.amount)
}

/** 这些操作上链之后，该账户最多还会剩下多少：预留的手续费一分都没用掉时，剩得最多。 */
function leftAfter(a: AccountView, started: Started[]): bigint {
  return started.filter((p) => p.index === a.index && p.asset === a.asset).reduce((left, p) => left - p.sent, BigInt(a.balance))
}

/**
 * 本轮签发的操作耽误了哪些临近 SLA 的地址；仍在退避的归集不了，不算，但冷却快结束的不能被占走敞口，见 awaiting。同一地址可能同时有一笔归集和一笔补 gas，各按各的算。
 * 只追究本轮：更早签发的在途归集，签的时候没有人临近 SLA，或当时那一轮已经追究过。
 * cooling 是本轮因冷却被拒的归集。提案时看不出它还在冷却，才能算作让出过敞口：明知在冷却还列进来，就只是在拖延别的账户。
 */
export function starvedBy(o: Observation, started: Started[], cooling: { index: number; asset: string; amount: bigint }[] = []): number[] {
  const near = o.accounts.filter((a) => nearSla(o, a))
  const waiting = near.filter((a) => awaiting(o, a))
  const isNear = (p: { index: number; asset: string }) => near.some((a) => a.index === p.index && a.asset === p.asset)
  const amountOf = (list: { amount: bigint }[]) => list.reduce((sum, p) => sum + p.amount, 0n)
  const sweeps = started.filter((p) => p.method !== 'gas.topUp').map((p) => ({ index: p.index, asset: p.asset as string, amount: BigInt(p.amount) }))

  const yielded = new Map(cooling.flatMap((p) => {
    const a = waiting.find((x) => x.index === p.index && x.asset === p.asset && !backedOff(o, x))
    return a ? [[accountKey(p), { ...p, amount: min(p.amount, BigInt(a.balance)) }] as const] : []
  }))

  const starved = (a: AccountView): boolean => {
    const { index, asset, busy } = a
    const { threshold, maxUnverified, unverified } = tokenOf(o, asset)
    const balance = BigInt(a.balance)
    /** 腾空或补完气之后还要用敞口的临近账户，这一轮又被不急的账户占走了它。要留够的是所有临近 SLA 的账户合计还要用的。 */
    const crowded = (): boolean => {
      if (free === null || others.every(isNear)) return false
      const needed = waiting.filter((n) => n.asset === asset).reduce((sum, n) => {
        const left = unsweptOf(o, n) - amountOf(sweeps.filter((p) => p.asset === asset && p.index === n.index))
        return left >= BigInt(threshold) ? sum + left : sum
      }, 0n)
      return free - amountOf(others) < needed
    }
    const others = sweeps.filter((p) => p.asset === asset && p.index !== index)
    const free = maxUnverified === null ? null : BigInt(maxUnverified) - BigInt(unverified ?? '0')
    if (busy || backedOff(o, a)) return crowded()
    const own = started.filter((p) => p.index === index)
    if (own.length === 0) return false // 完全没有覆盖的账户另行统计
    // 该归多少只看余额与剩余敞口，不看调度器这一轮挑了哪种资产：同地址几种资产都临近时它只会列出一种，另一种就成了盲区。
    // 剩余敞口可以让给本轮其他临近 SLA 的归集；被本轮不临近的账户占去的部分不算借口
    const spared = [...yielded.values()].filter((p) => p.asset === asset && p.index !== index)
    const target = free === null ? balance : min(balance, free - amountOf(others.filter(isNear)) - amountOf(spared))
    // 敞口已被更早的归集或其他临近 SLA 的账户用满，这一轮谁来排都归集不了它，地址让给别的资产不算耽误
    if (target < BigInt(threshold)) return false
    // 占住该地址的全是不临近 SLA 的资产（含对它的补气）；几种资产同时临近时，先归集哪一种都是进展
    if (!own.some(isNear)) return true
    const mine = sweeps.filter((p) => p.index === index && p.asset === asset)
    if (mine.length === 0) return crowded() // 正在补 gas，或先归集了别的资产：腾空之后就轮到它
    const swept = amountOf(mine)
    // 归集后剩下的不足 T 就算清空；否则要用足敞口，只容得下固定的零头。按比例放宽会让人每轮留一成，几何衰减着拖到违约
    return leftAfter(a, own) >= BigInt(threshold) && swept < target - BigInt(threshold) / 100n
  }
  return [...new Set(waiting.filter(starved).map((a) => a.index))]
}
