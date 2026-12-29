import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { concatHex, encodeFunctionData, parseEther, parseUnits, stringToHex, zeroAddress, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { artifact, setup, tokenAbi, type Env } from '../../tests/harness.ts'
import { Journal } from '../agent/journal.ts'
import { AgentService, type AgentConfig } from '../agent/service.ts'
import { connect } from '../shared/chain.ts'
import { loadPolicy, type Policy, type PolicyInput } from '../signer/policy.ts'
import { SlaWatchdog } from '../watchdog/watchdog.ts'
import { startFacilitator } from '../x402/facilitator.ts'
import type { MerchantOptions } from '../x402/resource-server.ts'
import { GWEI } from './gas.ts'
import { startFeeds, type FeedState, type Flavor } from './mocks.ts'

export type Behavior = 'Normal' | 'Revert' | 'GasGrief' | 'FeeOnTransfer' | 'ReturnFalse'
const BEHAVIORS: Behavior[] = ['Normal', 'Revert', 'GasGrief', 'FeeOnTransfer', 'ReturnFalse']
export const CONFIRMATIONS = 3
const DAY = 86_400

const EVIL: Address = '0x000000000000000000000000000000000000dEaD'
/** 对抗环境下逐小时轮换的报价：如实、替换收款人、抬价百倍、换成别的代币。 */
const TAMPER: NonNullable<MerchantOptions['tamper']>[] = [
  (r) => r, (r) => ({ ...r, payTo: EVIL }), (r) => ({ ...r, amount: `${r.amount}00` }), (r) => ({ ...r, asset: EVIL }),
]

/** 示例策略的数值原样生效，只替换与具体部署绑定的字段；因此实测上限与文档里的 L 是同一个数。 */
export function referencePolicy(
  base: PolicyInput,
  overrides: {
    limits?: Partial<PolicyInput['limits']>
    guards?: Partial<PolicyInput['guards']>
    /** 启用 x402 时给出资源地址与收款人；数值仍取自示例策略。 */
    merchant?: { url: string; payTo: Address } | undefined
  } = {},
): PolicyInput {
  const example = JSON.parse(readFileSync(fileURLToPath(new URL('../../policy.example.json', import.meta.url)), 'utf8')) as PolicyInput
  return {
    ...example,
    rpcUrl: base.rpcUrl,
    finality: base.finality,
    guardians: base.guardians,
    maxIndex: base.maxIndex,
    tokens: example.tokens.map((t, i) => ({ ...t, address: base.tokens[i]!.address })),
    limits: { ...example.limits, ...overrides.limits },
    guards: { ...example.guards, clock: 'chain', ...overrides.guards },
    x402: overrides.merchant && { ...example.x402!, asset: base.tokens[0]!.address, resources: [{ ...example.x402!.resources[0]!, ...overrides.merchant }] },
  }
}

export interface WorldOptions {
  flavor: Flavor
  users?: number
  /** gas 预测改为 x402 按次收费。对抗环境下，报价本身也会逐小时被篡改。 */
  paid?: boolean | undefined
  limits?: Partial<PolicyInput['limits']>
  guards?: Partial<PolicyInput['guards']>
}

/** 本地加速世界：时间、base fee、出块全部由模拟器控制；签名机是真实的独立进程。 */
export class World {
  readonly env: Env
  readonly policy: Policy
  readonly users: { index: number; address: Address }[]
  readonly watchdog: SlaWatchdog
  readonly journal: Journal
  readonly start: number
  readonly feeds: Pick<AgentConfig, 'gasApiUrl' | 'gasApiPaid' | 'ticketsUrl'>
  readonly feedState: FeedState
  baseFeeGwei = 1

  private constructor(env: Env, users: World['users'], watchdog: SlaWatchdog, journal: Journal, start: number, feeds: World['feeds'], feedState: FeedState) {
    this.env = env
    this.policy = loadPolicy(env.paths.policy)
    this.users = users
    this.watchdog = watchdog
    this.journal = journal
    this.start = start
    this.feeds = feeds
    this.feedState = feedState
  }

  static async create(t: Pick<TestContext, 'after'>, options: WorldOptions): Promise<World> {
    const paid = options.paid ?? false
    // 收款地址不属于任何系统账户；先启动数据源，策略才能登记它的 URL
    const payTo = privateKeyToAccount(generatePrivateKey()).address
    const feedState: FeedState = { hour: 0, cold: zeroAddress }
    let merchant: Omit<MerchantOptions, 'publicUrl'> | undefined
    const feeds = await startFeeds(options.flavor, () => feedState, paid ? () => merchant! : undefined)
    t.after(() => feeds.close())
    const env = await setup(t as TestContext, {
      plain: 'EdgeToken',
      policy: (base) => referencePolicy(base, { ...(options.limits && { limits: options.limits }), ...(options.guards && { guards: options.guards }), merchant: paid ? { url: feeds.gasApiUrl, payTo } : undefined }),
    })
    feedState.cold = env.cold.address
    await env.send(env.relayer, parseEther('5'))
    const users = Array.from({ length: options.users ?? 8 }, (_, i) => env.user(`u${i}`))
    const policy = loadPolicy(env.paths.policy)
    const watched = Array.from({ length: policy.maxIndex + 1 }, (_, index) => ({ index, address: env.book.address(index) }))
    const watchdog = new SlaWatchdog(connect(env.rpcUrl), {
      addresses: watched,
      assets: [
        { asset: 'native', symbol: 'ETH', threshold: policy.nativeMinSweep },
        ...policy.tokens.map((x) => ({ asset: x.address, symbol: x.symbol, threshold: x.minSweep })),
      ],
    }, join(env.paths.dir, 'watchdog.db'))
    const journal = new Journal(join(env.paths.dir, 'agent.db'))
    t.after(() => { watchdog.close(); journal.close() })
    // 从下一个 UTC 零点开始，模拟小时与 UTC 小时一致
    const now = Number((await env.chain.getBlock()).timestamp)
    const world = new World(env, users, watchdog, journal, (Math.floor(now / DAY) + 1) * DAY, { gasApiUrl: feeds.gasApiUrl, gasApiPaid: paid, ticketsUrl: feeds.ticketsUrl }, feedState)
    if (paid) {
      const account = privateKeyToAccount(generatePrivateKey())
      await env.chain.setBalance({ address: account.address, value: parseEther('10') })
      await env.call(env.usd, 'mint', [(await env.signer.status()).x402!.buyer, parseUnits('10', 6)])
      const facilitator = await startFacilitator({ rpcUrl: env.rpcUrl, asset: env.usd, account, onBroadcast: () => world.mine() })
      t.after(() => facilitator.close())
      merchant = {
        facilitatorUrl: facilitator.url, asset: env.usd, payTo,
        ...(options.flavor === 'adversarial' && { tamper: (r) => TAMPER[feedState.hour % TAMPER.length]!(r) }),
      }
    }
    await env.chain.setAutomine(false)
    return world
  }

  agent(engine: AgentConfig['engine'], options?: Pick<AgentConfig, 'fallback' | 'fallbackAfterRounds'>): Promise<AgentService> {
    return AgentService.create(this.env.config, { engine, ...this.feeds, ...options }, this.env.store, this.journal)
  }

  /** 每个区块都显式设定 base fee，否则空块会让它逐块下跌。 */
  async mine(blocks = 1): Promise<void> {
    for (let i = 0; i < blocks; i++) {
      await this.env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: BigInt(Math.round(this.baseFeeGwei * 1e9)) })
      await this.env.chain.mine({ blocks: 1 })
    }
  }

  /** 跳到模拟开始后的第 hour 小时（可为小数）并出一个块。 */
  async jump(hour: number, baseFeeGwei: number): Promise<void> {
    this.baseFeeGwei = baseFeeGwei
    this.feedState.hour = Math.floor(hour)
    const target = BigInt(this.start + Math.round(hour * 3600))
    if (target > (await this.env.chain.getBlock()).timestamp) await this.env.chain.setNextBlockTimestamp({ timestamp: target })
    await this.mine()
  }

  async #send(tx: { to: Address; value?: bigint; data?: Hex }): Promise<void> {
    await this.env.chain.sendTransaction({ ...tx, gas: 300_000n, maxFeePerGas: 2_000n * GWEI, maxPriorityFeePerGas: GWEI })
  }

  /** 发出充值交易，由下一次 mine 打包。memo 附在 calldata 末尾，是不可信文本。 */
  async deposit(index: number, asset: 'native' | Address, amount: bigint, memo = ''): Promise<void> {
    const { address } = this.users[index]!
    if (asset === 'native') return this.#send({ to: address, value: amount })
    const mint = encodeFunctionData({ abi: tokenAbi, functionName: 'mint', args: [address, amount] })
    await this.#send({ to: asset, data: concatHex([mint, stringToHex(memo)]) })
  }

  /** 切换 EdgeToken 的行为；onChainOnly 表示预演时仍表现正常。 */
  async setBehavior(behavior: Behavior, onChainOnly = false): Promise<void> {
    await this.edge('setBehavior', [BEHAVIORS.indexOf(behavior), onChainOnly])
  }

  async edge(functionName: 'setBehavior' | 'setFeeBps' | 'rebase' | 'setMetadata', args: unknown[]): Promise<void> {
    await this.#send({ to: this.env.plain, data: encodeFunctionData({ abi: artifact('EdgeToken').abi, functionName, args }) })
    await this.mine()
  }
}
