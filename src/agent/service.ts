import type { Hash } from 'viem'
import type { Config } from '../online/config.ts'
import { assertTraceSupport, Scanner } from '../online/scanner.ts'
import { Sources } from '../online/sources.ts'
import type { LedgerStore } from '../online/store.ts'
import { assertLocalChain } from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { SignerClient, type SignerStatus } from '../shared/protocol.ts'
import { PaidFeed } from '../x402/client.ts'
import { ContextBuilder, readFeed } from './context.ts'
import { Dispatcher, type Outcome } from './dispatcher.ts'
import type { Journal } from './journal.ts'
import { decide, type Engine } from './process.ts'
import { candidates } from './proposals.ts'
import { schedule } from './scheduler.ts'
import type { Decision, Observation } from './types.ts'

export type FallbackReason = 'agent-error' | 'invalid-output' | 'consecutive-rejected' | 'consecutive-empty' | 'sla-approaching'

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

  private constructor(config: Config, agent: AgentConfig, ledger: LedgerStore, journal: Journal, signer: SignerClient, status: SignerStatus) {
    this.#sources = new Sources(config.rpcUrls)
    this.#ledger = ledger
    this.#journal = journal
    this.#signer = signer
    this.#finality = status.finality
    this.#reconcileIntervalMs = config.reconcileIntervalMs
    this.#scanner = new Scanner(this.#sources, ledger, config, status)
    this.#dispatcher = new Dispatcher(this.#sources, journal, signer, ledger)
    const paid = agent.gasApiPaid && agent.gasApiUrl ? new PaidFeed(signer, agent.gasApiUrl) : null
    this.#context = new ContextBuilder(this.#sources.primary, ledger, journal, {
      gasApi: () => (paid ? paid.read() : readFeed(agent.gasApiUrl)), tickets: agent.ticketsUrl,
    })
    this.#engine = agent.engine
    this.#fallback = agent.fallback
    this.#fallbackAfterRounds = Math.max(1, agent.fallbackAfterRounds ?? 3)
  }

  static async create(config: Config, agent: AgentConfig, ledger: LedgerStore, journal: Journal): Promise<AgentService> {
    ledger.pin('xpub', config.xpub)
    const signer = new SignerClient(config.signerSocket)
    const status = await signer.status()
    if (status.xpub !== config.xpub) throw new Error('DEPOSIT_XPUB 与签名机不一致，拒绝启动')
    if (config.maxUsers > status.maxIndex + 1) throw new Error('MAX_USERS 超过签名机允许的地址范围')
    const service = new AgentService(config, agent, ledger, journal, signer, status)
    for (const client of service.#sources.all) {
      await assertLocalChain(client)
      await assertTraceSupport(client)
    }
    log.info('Agent 服务就绪', { engine: agent.engine.kind })
    return service
  }

  /** 入账与结算。与决策分开，Agent 停摆也不影响已发出的交易。 */
  async settle(): Promise<SignerStatus | null> {
    const final = await this.#sources.finalHeight(this.#finality)
    if (final >= 0) await this.#scanner.scan(final)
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
    if (!tracked) return null
    return status
  }

  /** 一轮决策：观测 → 不可信 Agent → 原样提交。Agent 失败时默认无提案（由 Watchdog 兜住 SLA）；若显式开启 fallback: 'scheduler' 则告警并降级至确定性调度器。 */
  async decide(status: SignerStatus): Promise<Round> {
    const observation = await this.#context.build(status)
    let decision: Decision
    let agentError: string | null = null
    try {
      decision = await decide(this.#engine, observation)
    } catch (err) {
      agentError = errorMessage(err)
      alert('agent-failed', 'Agent 决策失败，本轮没有提案', { error: agentError })
      decision = { proposals: [], note: agentError }
    }
    const outcome = await this.#dispatcher.submit(decision.proposals)
    const fallback = this.#fallback === 'scheduler'
      ? await this.#maybeFallback(observation, decision, outcome, agentError)
      : undefined
    if ((outcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    return { observation, decision, ...outcome, ...(fallback ? { fallback } : {}) }
  }

  async #maybeFallback(
    observation: Observation,
    decision: Decision,
    outcome: Outcome,
    agentError: string | null,
  ): Promise<Round['fallback']> {
    const rejectedTotal = Object.values(outcome.rejected).reduce((s, n) => s + n, 0)
    const allCandidates = candidates(observation)
    const openIndices = new Set(
      this.#journal
        .operations('open')
        .map((o) => this.#journal.attempts(o.id)[0]?.proposal.index)
        .filter((i): i is number => i !== undefined),
    )
    const uncoveredApproaching = allCandidates.filter(
      (a) => a.ageHours !== null && a.ageHours >= observation.sla.warnHours - 1 && !openIndices.has(a.index),
    )

    let reason: FallbackReason | null = null
    let planned: Decision | null = null
    const getPlanned = () => (planned ??= schedule(observation))

    if (agentError !== null) {
      reason = 'agent-error'
    } else if (decision.parseError) {
      reason = 'invalid-output'
    } else if (outcome.accepted === 0 && rejectedTotal > 0) {
      this.#ineffectiveRounds++
      if (uncoveredApproaching.length > 0) reason = 'sla-approaching'
      else if (this.#ineffectiveRounds >= this.#fallbackAfterRounds) reason = 'consecutive-rejected'
    } else if (decision.proposals.length === 0 && allCandidates.length > 0) {
      if (uncoveredApproaching.length > 0) {
        reason = 'sla-approaching'
      } else if (getPlanned().proposals.length > 0) {
        this.#ineffectiveRounds++
        if (this.#ineffectiveRounds >= this.#fallbackAfterRounds) reason = 'consecutive-empty'
      }
    } else if (uncoveredApproaching.length > 0) {
      reason = 'sla-approaching'
    } else {
      this.#ineffectiveRounds = 0
    }

    if (!reason) return undefined

    const fallbackDecision = getPlanned()
    const filtered = fallbackDecision.proposals.filter((raw) => {
      const idx = typeof raw === 'object' && raw !== null ? (raw as { index?: unknown }).index : undefined
      return typeof idx !== 'number' || !openIndices.has(idx)
    })
    // 仅在网络费率超上限导致确定性调度器本身也必须等待时，避免对 sla-approaching 误报降级
    if (reason === 'sla-approaching' && filtered.length === 0) return undefined

    alert(`agent-degraded:${reason}`, 'Agent 行为降级，已自动切换至确定性调度器兜底', {
      category: 'agent-degraded',
      reason,
      consecutiveRounds: this.#ineffectiveRounds,
      fallbackProposals: filtered.length,
      ...(agentError ? { error: agentError } : {}),
      ...(uncoveredApproaching.length > 0 ? { approachingIndices: uncoveredApproaching.map((a) => a.index) } : {}),
    })

    const fbOutcome = await this.#dispatcher.submit(filtered)
    outcome.accepted += fbOutcome.accepted
    for (const [code, n] of Object.entries(fbOutcome.rejected)) {
      outcome.rejected[code] = (outcome.rejected[code] ?? 0) + n
    }
    decision.proposals = [...decision.proposals, ...filtered]
    decision.note = `${decision.note ? `${decision.note} · ` : ''}[fallback:scheduler:${reason}] ${fallbackDecision.note}`
    if (fbOutcome.accepted > 0) this.#ineffectiveRounds = 0
    return { reason, proposals: filtered.length, accepted: fbOutcome.accepted }
  }

  async tick(): Promise<Round | null> {
    const status = await this.settle()
    return status && this.decide(status)
  }
}
