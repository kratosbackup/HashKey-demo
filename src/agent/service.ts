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
import type { Decision, Observation } from './types.ts'

export interface AgentConfig {
  engine: Engine
  gasApiUrl?: string | undefined
  /** gas 预测按次收费（x402），由签名机内的付款账户支付。 */
  gasApiPaid?: boolean | undefined
  ticketsUrl?: string | undefined
}

export interface Round extends Outcome {
  observation: Observation
  decision: Decision
}

/**
 * Agent 版在线服务：扫块记账沿用 Part A 的 Scanner，归集时机改由不可信的 Agent 进程提议。
 * 与 Part A 的 Sweeper 二选一运行；两者共用同一个签名机与同一套策略。
 */
export class AgentService {
  readonly #sources: Sources
  readonly #ledger: LedgerStore
  readonly #signer: SignerClient
  readonly #scanner: Scanner
  readonly #dispatcher: Dispatcher
  readonly #context: ContextBuilder
  readonly #engine: Engine
  readonly #finality: SignerStatus['finality']
  readonly #reconcileIntervalMs: number
  #lastReconcileAt = 0
  #lastReconcileBlock = -1
  #lastReconcileHash: Hash | null = null
  #reconcileRequested = false

  private constructor(config: Config, agent: AgentConfig, ledger: LedgerStore, journal: Journal, signer: SignerClient, status: SignerStatus) {
    this.#sources = new Sources(config.rpcUrls)
    this.#ledger = ledger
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

  /** 一轮决策：观测 → 不可信 Agent → 原样提交。Agent 失败时本轮没有提案，由 Watchdog 兜住 SLA。 */
  async decide(status: SignerStatus): Promise<Round> {
    const observation = await this.#context.build(status)
    let decision: Decision
    try {
      decision = await decide(this.#engine, observation)
    } catch (err) {
      alert('agent-failed', 'Agent 决策失败，本轮没有提案', { error: errorMessage(err) })
      decision = { proposals: [], note: errorMessage(err) }
    }
    const outcome = await this.#dispatcher.submit(decision.proposals)
    if ((outcome.rejected.INSUFFICIENT_BALANCE ?? 0) > 0) this.#reconcileRequested = true
    return { observation, decision, ...outcome }
  }

  async tick(): Promise<Round | null> {
    const status = await this.settle()
    return status && this.decide(status)
  }
}
