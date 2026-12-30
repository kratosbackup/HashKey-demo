import type { Hash } from 'viem'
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
import type { Journal } from './journal.ts'
import { decide, type Engine } from './process.ts'
import { backedOff, candidates, min, nearSla, tokenOf, unsweptOf } from './proposals.ts'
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
    const status = await this.#signer.status()
    if (!status.destination) {
      alert('no-destination', '签名机尚未设置冷地址，归集暂停')
      return null
    }
    if (!this.#ledger.observeDestinationNonce(status.destination.nonce)) {
      alert('destination-rollback', '签名机的冷地址授权 nonce 倒退，疑似数据库被回滚，归集暂停', { nonce: status.destination.nonce })
      return null
    }
    const tracked = await this.#dispatcher.track(status, this.#ledger.cursor()?.number ?? -1)
    return scanned && tracked ? status : null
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
    // 仅允许确定性调度器（offline scheduler/naive）写入账户级 retryAfter 退避；不可信 LLM/失控策略的拒签绝不得毒化 retryAfter 压制 fallback:scheduler
    const trustedDeterministic = this.#engine.kind === 'offline' && (this.#engine.strategy === 'scheduler' || this.#engine.strategy === 'naive')
    const outcome = await this.#dispatcher.submit(
      decision.proposals,
      this.#fallback === 'scheduler'
        ? { maxProposals: MAX_UNTRUSTED_PROPOSALS_PER_ROUND, nowSec, recordBackoff: trustedDeterministic }
        : { nowSec, recordBackoff: trustedDeterministic },
    )
    const fallback = this.#fallback === 'scheduler'
      ? await this.#maybeFallback(observation, decision, outcome, agentError, beforeOpenIds)
      : undefined
    if ((outcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    return { observation, decision, ...outcome, ...(fallback ? { fallback } : {}) }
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
    const activeApproaching = observation.accounts.filter((a) => nearSla(observation, a) && !backedOff(observation, a))
    const approaching = activeApproaching.filter((a) => !a.busy)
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
      recordBackoff: true,
    })
    if ((fbOutcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    const needsMore = this.#hasRemainingApproaching(observation, activeApproaching, beforeOpenIds)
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
    const signedByAccount = new Map<string, bigint>()
    for (const op of this.#journal.operations('open')) {
      if (beforeOpenIds.has(op.id)) continue
      const latest = this.#journal.attempts(op.id).at(-1)
      if (!latest || latest.raw === null || latest.proposal.method === 'gas.topUp') continue
      const key = `${latest.proposal.index}:${latest.proposal.asset}`
      signedByAccount.set(key, (signedByAccount.get(key) ?? 0n) + BigInt(latest.proposal.amount))
    }
    return approaching.some((a) => {
      const swept = signedByAccount.get(`${a.index}:${a.asset}`) ?? 0n
      const remaining = BigInt(a.balance) - swept
      return remaining >= BigInt(tokenOf(observation, a.asset).threshold)
    })
  }

  /** 将本轮 LLM 新签发的在途操作合并进观测视图（同步更新 pending、busy 与 tokens.unverified），避免 fallback 使用过期敞口撞 EXPOSURE_EXCEEDED 毒化退避。 */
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
    if (addedPending.length === 0 && busyIndices.size === 0) return observation
    return {
      ...observation,
      pending: [...observation.pending, ...addedPending],
      accounts: observation.accounts.map((a) => (busyIndices.has(a.index) ? { ...a, busy: true } : a)),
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
    const rejectedTotal = Object.values(outcome.rejected).reduce((s, n) => s + n, 0)
    const allCandidates = candidates(observation)
    const openOps = this.#journal.operations('open').map((o) => ({
      id: o.id,
      proposal: this.#journal.attempts(o.id)[0]?.proposal,
    }))
    const openIndices = new Set(openOps.map((o) => o.proposal?.index).filter((i): i is number => i !== undefined))
    const approaching = observation.accounts.filter((a) => nearSla(observation, a) && !a.busy && !backedOff(observation, a))
    const nowSec = Math.floor(Date.parse(observation.now) / 1000)
    // 确定性路径本轮刚被拒而进入退避的，观测里还看不到，要查日志
    const coolingDown = (index: number, asset: string) => (this.#journal.rejection(index, asset)?.retryAfter ?? 0) > nowSec
    const uncoveredApproaching = approaching.filter((a) => !openIndices.has(a.index) && !coolingDown(a.index, a.asset))

    let reason: FallbackReason | null = null
    let planned: Decision | null = null
    const getPlanned = () => (planned ??= schedule(observation))

    // R7-MED-1 / R8-MED-1：临近 SLA 的账户是否被本轮签发的操作跨币种占槽、碎片化拖延，或抢走了敞口
    const started = openOps.flatMap(({ id, proposal }) => (proposal && !beforeOpenIds.has(id) ? [proposal] : []))
    const partialStarved = outcome.accepted > 0 ? starvedBy(observation, started) : []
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
    } else if ((decision.proposals.length === 0 || replayedOnly) && allCandidates.length > 0) {
      // RT27-06A：纯重放既有 open 提案（accepted === 0 && replayed > 0）对可归集账户零推进，纳入无效轮次计数防止无限阻断 fallback:scheduler
      if (uncoveredApproaching.length > 0 || partialStarved.length > 0) {
        this.#ineffectiveRounds++
        reason = 'sla-approaching'
      } else if (getPlanned().proposals.length > 0) {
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
      return !(typeof p.index === 'number' && typeof p.asset === 'string' && coolingDown(p.index, p.asset))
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

    const fbOutcome = await this.#dispatcher.submit(filtered, { nowSec, recordBackoff: true })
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

  async tick(signal?: AbortSignal): Promise<Round | null> {
    const status = await this.settle()
    return status && this.decide(status, signal)
  }
}

/**
 * 本轮签发的操作耽误了哪些临近 SLA 的地址；仍在退避的归集不了，不算。同一地址可能同时有一笔归集和一笔补 gas，各按各的算。
 * 只追究本轮：更早签发的在途归集，签的时候没有人临近 SLA，或当时那一轮已经追究过。
 */
export function starvedBy(o: Observation, started: Proposal[]): number[] {
  const near = o.accounts.filter((a) => nearSla(o, a))
  const waiting = near.filter((a) => !backedOff(o, a))
  const isNear = (p: { index: number; asset: string }) => near.some((a) => a.index === p.index && a.asset === p.asset)
  const amountOf = (list: { amount: bigint }[]) => list.reduce((sum, p) => sum + p.amount, 0n)
  const sweeps = started.filter((p) => p.method !== 'gas.topUp').map((p) => ({ index: p.index, asset: p.asset as string, amount: BigInt(p.amount) }))

  const starved = (a: AccountView): boolean => {
    const { index, asset, busy } = a
    const { threshold, maxUnverified, unverified } = tokenOf(o, asset)
    const balance = BigInt(a.balance)
    const others = sweeps.filter((p) => p.asset === asset && p.index !== index)
    const free = maxUnverified === null ? null : BigInt(maxUnverified) - BigInt(unverified ?? '0')
    if (busy) {
      // 上一笔还没结清，腾空后剩下的部分还要用敞口：不急的账户这一轮又占走了它。要留够的是所有临近 SLA 的账户合计还要用的
      if (free === null || others.every(isNear)) return false
      const needed = waiting.filter((n) => n.asset === asset).reduce((sum, n) => {
        const left = unsweptOf(o, n) - amountOf(sweeps.filter((p) => p.asset === asset && p.index === n.index))
        return left >= BigInt(threshold) ? sum + left : sum
      }, 0n)
      return free - amountOf(others) < needed
    }
    const own = started.filter((p) => p.index === index)
    if (own.length === 0) return false // 完全没有覆盖的账户另行统计
    // 该归多少只看余额与剩余敞口，不看调度器这一轮挑了哪种资产：同地址几种资产都临近时它只会列出一种，另一种就成了盲区。
    // 剩余敞口可以让给本轮其他临近 SLA 的归集；被本轮不临近的账户占去的部分不算借口
    const target = free === null ? balance : min(balance, free - amountOf(others.filter(isNear)))
    // 敞口已被更早的归集或其他临近 SLA 的账户用满，这一轮谁来排都归集不了它，地址让给别的资产不算耽误
    if (target < BigInt(threshold)) return false
    // 占住该地址的全是不临近 SLA 的资产（含对它的补气）；几种资产同时临近时，先归集哪一种都是进展
    if (!own.some(isNear)) return true
    const mine = sweeps.filter((p) => p.index === index && p.asset === asset)
    if (mine.length === 0) return false // 正在补 gas
    const swept = amountOf(mine)
    // 归集后剩下的不足 T 就算清空，手续费预留也在其中；否则要用足敞口，只容得下固定的零头。按比例放宽会让人每轮留一成，几何衰减着拖到违约
    return balance - swept >= BigInt(threshold) && swept < target - BigInt(threshold) / 100n
  }
  return [...new Set(waiting.filter(starved).map((a) => a.index))]
}
