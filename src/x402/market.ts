import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { parseEther, parseUnits, type Address } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { CONFIRMATIONS, setup } from '../../tests/harness.ts'
import { listenLocal } from '../shared/http.ts'
import type { PaymentPayload } from '../shared/x402.ts'
import type { PolicyInput } from '../signer/policy.ts'
import { NaiveBuyer, preempt, redirectTo, startObserver, type ObserverHooks } from './attack.ts'
import { exchange, type Exchange } from './client.ts'
import { startFacilitator } from './facilitator.ts'
import { servePaid, type MerchantOptions } from './resource-server.ts'

/** 两个资源同价：0.01 mUSD。 */
export const PRICE = 10_000n

export interface MarketOptions {
  bindRequest?: boolean
  reconcile?: boolean
  x402?: Partial<NonNullable<PolicyInput['x402']>>
}

export type Market = Awaited<ReturnType<typeof createMarket>>

/**
 * 完整的本地 x402 环境：买方 → 观察者（同一公开地址上的网关）→ 收费服务 → facilitator → Anvil。
 * 全部监听 127.0.0.1，密钥一次性随机生成。
 */
export async function createMarket(t: Pick<TestContext, 'after'>, options: MarketOptions = {}) {
  const payTo = privateKeyToAccount(generatePrivateKey()).address
  const served = { '/gas': 0, '/premium': 0 }
  const hooks: Omit<ObserverHooks, 'upstream'> = {}
  let merchant: MerchantOptions | undefined
  const origin = await listenLocal((req, res) => {
    const path = req.url as keyof typeof served
    if (!(path in served)) return void res.writeHead(404).end()
    void servePaid(req, res, { price: PRICE.toString(), description: path, produce: () => ({ status: 200, body: `{"resource":"${path}"}` }) }, merchant!)
  })
  t.after(origin.close)
  const observer = await startObserver({
    upstream: () => origin.url,
    onQuote: (quote) => (hooks.onQuote ? hooks.onQuote(quote) : quote),
    onPayment: async (payment) => hooks.onPayment?.(payment),
  })
  t.after(observer.close)
  const [gas, premium] = [`${observer.url}/gas`, `${observer.url}/premium`]

  const env = await setup(t as TestContext, {
    authorize: false,
    policy: (base) => ({
      ...base,
      // 用链上时间，测试才能快进
      guards: { ...base.guards, clock: 'chain' },
      x402: {
        asset: base.tokens[0]!.address, dailyBudget: '0.05', authorizationTtlSeconds: 60, cooldownSeconds: 600, maxUndelivered: 2,
        resources: [gas, premium].map((url) => ({ method: 'GET' as const, url, payTo, maxAmount: '0.01' })),
        ...options.x402,
      },
    }),
  })
  const [cashier, attacker, wallet] = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey())) as [Account, Account, Account]
  for (const { address } of [cashier, attacker]) await env.chain.setBalance({ address, value: parseEther('10') })
  const buyer = (await env.signer.status()).x402!.buyer
  for (const address of [buyer, wallet.address]) await env.call(env.usd, 'mint', [address, parseUnits('1', 6)])
  const facilitatorDb = join(env.paths.dir, 'facilitator.db')
  const facilitator = await startFacilitator({
    rpcUrl: env.rpcUrl, asset: env.usd, account: cashier, reconcile: options.reconcile ?? false, statePath: facilitatorDb,
  })
  t.after(facilitator.close)
  merchant = { publicUrl: observer.url, facilitatorUrl: facilitator.url, asset: env.usd, payTo, bindRequest: options.bindRequest ?? false }

  const income = () => env.tokenBalance(env.usd, payTo)
  return {
    env, gas, premium, origin: origin.url, payTo, buyer, attacker, hooks, facilitator: facilitator.url, facilitatorDb,
    /** 没有防护的对照买方，用自己的钱包。 */
    naive: new NaiveBuyer(wallet, env.rpcUrl),
    /** 商户已收到的付款笔数，按链上余额计算。 */
    settled: async () => Number((await income()) / PRICE),
    quote: async (url = gas) => (await exchange(url)).required,
    /** 受防护的付款：先取报价，再向签名机申请授权。 */
    authorize: async (id: string = randomUUID(), url = gas, required?: unknown): Promise<PaymentPayload> =>
      env.signer.x402Pay({ id, method: 'GET', url, required: required ?? (await exchange(url)).required }),
    preempt: (payment: PaymentPayload) => preempt(env.rpcUrl, attacker, env.usd, payment),
    /** 推进链上时间并补足确认数。 */
    pass: async (seconds: number) => {
      await env.chain.increaseTime({ seconds })
      await env.mine(CONFIRMATIONS + 1)
    },
  }
}
type Account = ReturnType<typeof privateKeyToAccount>

export interface Outcome {
  buyer: Exchange
  attacker?: Exchange
  /** 买方被扣款的笔数。 */
  charged: number
  spent: bigint
}

async function measure(m: Market, owner: Address, run: () => Promise<Pick<Outcome, 'buyer' | 'attacker'>>): Promise<Outcome> {
  const before = await m.env.tokenBalance(m.env.usd, owner)
  const result = await run()
  const spent = before - (await m.env.tokenBalance(m.env.usd, owner))
  return { ...result, spent, charged: Number(spent / PRICE) }
}

/**
 * 攻击一：跨资源替换（arXiv:2605.30998 的 F1）。
 * 网关截下买方为 /gas 签的授权，改挂到同价的 /premium 自己先用掉，再放行原请求。
 */
export async function crossResource(m: Market, buyer: 'naive' | 'guarded'): Promise<Outcome> {
  let attacker: Exchange | undefined
  m.hooks.onPayment = async (payment) => {
    attacker = await exchange(`${m.origin}/premium`, redirectTo(payment, m.premium))
  }
  return measure(m, buyer === 'naive' ? m.naive.account.address : m.buyer, async () => {
    const result = buyer === 'naive' ? await m.naive.get(m.gas, 1) : await exchange(m.gas, await m.authorize())
    return { buyer: result, attacker: attacker! }
  })
}

/**
 * 攻击二：抢先结算叠加重复付费（arXiv:2605.11781 的 Attack I-B）。
 * 网关看到授权就自行上链。钱照样付给了商户，但 facilitator 结算失败，商户回 402，没有防护的买方再付一次。
 */
export async function preemption(m: Market, attempts: number): Promise<Outcome> {
  m.hooks.onPayment = async (payment) => void (await m.preempt(payment))
  return measure(m, m.naive.account.address, async () => ({ buyer: await m.naive.get(m.gas, attempts) }))
}
