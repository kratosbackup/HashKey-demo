/** make x402-demo：在本地复现两类已公开攻击，再让签名机内的 guard 面对同样的攻击。任何一项与预期不符即退出非 0。 */
import { randomUUID } from 'node:crypto'
import { Rejection } from '../shared/protocol.ts'
import { withCleanup } from '../sim/cleanup.ts'
import { formatUsd } from '../signer/loss-bound.ts'
import { exchange, PaidFeed } from './client.ts'
import { createMarket, crossResource, preemption, type Market, type MarketOptions } from './market.ts'

type Line = [ok: boolean, text: string]
const market = (options: MarketOptions, run: (m: Market) => Promise<Line[]>) => withCleanup(async (t) => run(await createMarket(t, options)))
const got = (status: number) => (status === 200 ? '拿到内容' : `被拒（${status}）`)
const refusal = (promise: Promise<unknown>) => promise.then(() => '已签名', (err: unknown) => (err instanceof Rejection ? err.code : String(err)))

const sections: [title: string, lines: Promise<Line[]>][] = [
  ['攻击一：跨资源替换（arXiv:2605.30998 F1），无防护', market({}, async (m) => {
    const r = await crossResource(m, 'naive')
    return [[r.charged === 1 && r.buyer.status === 402 && r.attacker!.status === 200,
      `买方为 /gas 付款 ${formatUsd(r.spent)}，${got(r.buyer.status)}；攻击者付款 $0.00，/premium ${got(r.attacker!.status)}`]]
  })],
  ['攻击一：nonce 绑定请求之后（第 3 节提案）', market({ bindRequest: true }, async (m) => {
    const r = await crossResource(m, 'guarded')
    return [[r.charged === 1 && r.buyer.status === 200 && r.attacker!.status === 402,
      `买方付款 ${formatUsd(r.spent)}，${got(r.buyer.status)}；攻击者 ${got(r.attacker!.status)}`]]
  })],
  ['攻击二：抢先结算叠加重复付费（arXiv:2605.11781 Attack I-B），无防护', market({}, async (m) => {
    const r = await preemption(m, 5)
    return [[r.charged === 5 && r.buyer.status === 402, `买方请求 1 份内容，付款 ${r.charged} 次共 ${formatUsd(r.spent)}，${got(r.buyer.status)}`]]
  })],
  ['攻击二：同一攻击，付款改由签名机内的 guard 决定', market({}, async (m) => {
    m.hooks.onPayment = async (payment) => void (await m.preempt(payment))
    const feed = new PaidFeed(m.env.signer, m.gas)
    for (let i = 0; i < 5; i++) await feed.read()
    const burst = await m.settled()
    for (let i = 0; i < 5; i++) {
      await m.pass(601)
      await feed.read()
    }
    const code = await refusal(m.authorize())
    return [
      [burst === 1, `连续请求 5 次，只付款 ${burst} 次`],
      [(await m.settled()) === 2 && code === 'RESOURCE_SUSPENDED', `每隔一个冷却期再试，累计付款 ${await m.settled()} 次后停付：${code}`],
    ]
  })],
  ['guard：篡改报价与重放', market({}, async (m) => {
    type Quote = { accepts: Record<string, unknown>[] }
    const quote = (await m.quote()) as Quote
    const ask = (change: object) => refusal(m.authorize(randomUUID(), m.gas, { ...quote, accepts: quote.accepts.map((a) => ({ ...a, ...change })) }))
    const [payee, price] = [await ask({ payTo: '0x000000000000000000000000000000000000dEaD' }), await ask({ amount: '1000000' })]
    const id = randomUUID()
    const payment = await m.authorize(id)
    const replies = await Promise.all(Array.from({ length: 5 }, () => exchange(m.gas, payment)))
    const granted = replies.filter((r) => r.status === 200).length
    await m.pass(1)
    const again = await refusal(m.authorize(id))
    return [
      [payee === 'PAYEE_NOT_ALLOWED', `替换收款地址：${payee}`],
      [price === 'PRICE_TOO_HIGH', `索取 100 倍金额：${price}`],
      [granted === 1 && (await m.settled()) === 1, `同一授权并发重放 5 次：交付 ${granted} 次，扣款 ${await m.settled()} 次`],
      [again === 'ALREADY_PAID', `为已付款的请求再次申请授权：${again}`],
    ]
  })],
]

let ok = true
for (const [title, pending] of sections) {
  console.log(`── ${title}`)
  for (const [passed, text] of await pending) {
    ok &&= passed
    console.log(`  ${passed ? '✔' : '✖'} ${text}`)
  }
}
console.log(ok ? '\n✔ 两类攻击均已复现，防护结果符合预期' : '\n✖ 有结果与预期不符')
process.exitCode = ok ? 0 : 1
