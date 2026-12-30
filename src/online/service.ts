import { setTimeout as sleep } from 'node:timers/promises'
import { assertLocalChain, type Finality } from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { SignerClient } from '../shared/protocol.ts'
import { AddressBook } from './addresses.ts'
import type { Config } from './config.ts'
import { assertTraceSupport, Scanner } from './scanner.ts'
import { Sources } from './sources.ts'
import type { LedgerStore } from './store.ts'
import { Sweeper } from './sweeper.ts'

export class OnlineService {
  readonly #sources: Sources
  readonly #config: Config
  readonly #finality: Finality
  readonly #scanner: Scanner
  readonly #sweeper: Sweeper
  #lastReconcile = 0

  private constructor(sources: Sources, config: Config, finality: Finality, scanner: Scanner, sweeper: (onMismatch: () => void) => Sweeper) {
    this.#sources = sources
    this.#config = config
    this.#finality = finality
    this.#scanner = scanner
    this.#sweeper = sweeper(() => { this.#lastReconcile = 0 })
  }

  static async create(config: Config, store: LedgerStore): Promise<OnlineService> {
    // 先确认它是扩展公钥且与签名机一致，再绑定账本：填错的 xpub 一旦落盘，改对之后反而再也起不来
    new AddressBook(config.xpub)
    const sources = new Sources(config.rpcUrls)
    for (const client of sources.all) {
      await assertLocalChain(client)
      await assertTraceSupport(client)
    }
    const signer = new SignerClient(config.signerSocket)
    const status = await signer.status()
    // 环境变量里的 xpub 被替换时，充值地址会落到攻击者手里，所以必须与签名机核对
    if (status.xpub !== config.xpub) throw new Error('DEPOSIT_XPUB 与签名机不一致，拒绝启动')
    store.pin('xpub', config.xpub)
    if (config.maxUsers > status.maxIndex + 1) throw new Error('MAX_USERS 超过签名机允许的地址范围')
    log.info('在线服务就绪', { relayer: status.relayer, destination: status.destination, tokens: status.tokens.map((t) => t.symbol) })
    return new OnlineService(
      sources, config, status.finality,
      new Scanner(sources, store, config, status),
      (onMismatch) => new Sweeper(sources, store, config, signer, onMismatch),
    )
  }

  /**
   * 推进一轮。各阶段互相隔离：对账失败不影响归集，签名机不可用不影响入账。
   * 放行、对账与发起新归集都以账本余额为准，只有扫块成功（游标确认在主链上）才执行；在途操作照常推进。
   */
  async tick(): Promise<void> {
    const scanned = await this.#stage('scan', async () => {
      await this.#scanner.scan(await this.#sources.finalHeight(this.#finality))
    })
    if (scanned) await this.#stage('release', () => this.#scanner.releaseHeld())
    if (scanned && Date.now() - this.#lastReconcile >= this.#config.reconcileIntervalMs) {
      await this.#stage('reconcile', async () => {
        if (await this.#scanner.reconcile()) this.#lastReconcile = Date.now()
      })
    }
    await this.#stage('sweep', () => this.#sweeper.run(scanned))
  }

  async #stage(name: string, fn: () => Promise<void>): Promise<boolean> {
    try {
      await fn()
      return true
    } catch (err) {
      alert(`stage:${name}`, '阶段执行失败，稍后重试', { stage: name, error: errorMessage(err) })
      return false
    }
  }

  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      await this.tick()
      await sleep(this.#config.pollIntervalMs, undefined, { signal }).catch(() => {})
    }
  }
}
