import { setTimeout as sleep } from 'node:timers/promises'
import type { Address } from 'viem'
import { connect, currentFees, erc20Abi, isOpStack, mapLimit, type Client } from './chain.ts'
import type { Config } from './config.ts'
import type { Asset, NewDeposit, Store } from './db.ts'
import type { HdWallet } from './hd.ts'
import { errorMessage, log } from './log.ts'
import { Scanner } from './scanner.ts'
import { Sweeper } from './sweeper.ts'

export class Collector {
  readonly #client: Client
  readonly #store: Store
  readonly #config: Config
  readonly #scanner: Scanner
  readonly #sweeper: Sweeper
  #lastReconcile = 0

  private constructor(client: Client, store: Store, config: Config, scanner: Scanner, sweeper: Sweeper) {
    this.#client = client
    this.#store = store
    this.#config = config
    this.#scanner = scanner
    this.#sweeper = sweeper
  }

  /** 启动前校验：链 ID、冷地址、代币合约、费用机制；任何一项不对都拒绝启动。 */
  static async create(config: Config, store: Store, wallet: HdWallet): Promise<Collector> {
    store.bind(config.chainId, wallet)
    const client = connect(config.rpcUrl, config.chainId)
    const actual = await client.getChainId()
    if (actual !== config.chainId) throw new Error(`RPC 的链 ID 是 ${actual}，配置为 ${config.chainId}`)

    if (config.coldAddress === wallet.gasStation || store.addresses().some((a) => a.address === config.coldAddress)) {
      throw new Error('冷地址由本服务的助记词派生，等于没有冷存储')
    }
    if (config.tokens.some((t) => t.address === config.coldAddress)) throw new Error('冷地址不能是代币合约')

    await currentFees(client)
    const decimals = new Map<Address, number>()
    for (const t of config.tokens) {
      decimals.set(t.address, await client.readContract({ address: t.address, abi: erc20Abi, functionName: 'decimals' }))
    }
    const opStack = await isOpStack(client)

    log.info('归集服务就绪', {
      chainId: config.chainId,
      coldAddress: config.coldAddress,
      gasStation: wallet.gasStation,
      tokens: config.tokens.map((t) => t.symbol),
      confirmations: config.confirmations,
      nativeDetection: config.nativeDetection,
      opStack,
    })
    return new Collector(
      client,
      store,
      config,
      new Scanner(client, store, config, wallet.gasStation),
      new Sweeper(client, store, config, wallet, { opStack, decimals }),
    )
  }

  /** 推进一轮：扫块 → 跟踪在途交易 → 余额对账 → 发起归集。返回新入账的充值。 */
  async tick(): Promise<NewDeposit[]> {
    const head = Number(await this.#client.getBlockNumber())
    const safe = head - this.#config.confirmations
    if (safe < 0) return []
    const deposits = await this.#scanner.scan(safe)
    await this.#sweeper.track(head, safe)
    if (Date.now() - this.#lastReconcile >= this.#config.reconcileIntervalMs) {
      await this.#reconcile(safe)
      this.#lastReconcile = Date.now()
    }
    await this.#sweeper.process(head)
    return deposits
  }

  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      try {
        await this.tick()
      } catch (err) {
        log.error('本轮执行失败，稍后重试', { error: errorMessage(err) })
      }
      await sleep(this.#config.pollIntervalMs, undefined, { signal }).catch(() => {})
    }
  }

  /**
   * 兜底：直接检查所有地址的余额，把扫块没看到的资金（合约内部转账、
   * START_BLOCK 之前的余额、之前低于门槛的零钱）也送进归集队列。
   */
  async #reconcile(safe: number): Promise<void> {
    const blockNumber = BigInt(safe)
    await mapLimit(this.#store.addresses(), 8, async ({ index, address }) => {
      const balances: [Asset, bigint][] = [['native', await this.#client.getBalance({ address, blockNumber })]]
      for (const t of this.#config.tokens) {
        balances.push([
          t.address,
          await this.#client.readContract({ address: t.address, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber }),
        ])
      }
      // 是否达到门槛由归集环节统一判断
      for (const [asset, balance] of balances) if (balance > 0n) this.#store.enqueue(index, asset)
    })
  }
}
