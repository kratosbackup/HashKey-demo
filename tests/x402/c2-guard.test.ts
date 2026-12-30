import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { getAddress, type Address } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { SignerUnavailable } from '../../src/shared/protocol.ts'
import { bindingNonce, requestHash, type PaymentRequirements } from '../../src/shared/x402.ts'
import { formatUsd, lossBound, x402Bound } from '../../src/signer/loss-bound.ts'
import { loadPolicy } from '../../src/signer/policy.ts'
import { lookalike } from '../../src/sim/mocks.ts'
import { exchange, PaidFeed } from '../../src/x402/client.ts'
import { createMarket, crossResource, PRICE, type Market } from '../../src/x402/market.ts'
import { CONFIRMATIONS, runNode, setup } from '../harness.ts'
import { EVIL, rejects } from '../redteam/support.ts'

type Quote = { resource: { url: string }; accepts: PaymentRequirements[] }
/** 取一份真实报价，只改动要测的那一处。 */
async function altered(m: Market, change: Partial<PaymentRequirements> | ((q: Quote) => Quote)): Promise<unknown> {
  const quote = (await m.quote()) as Quote
  return typeof change === 'function' ? change(quote) : { ...quote, accepts: quote.accepts.map((a) => ({ ...a, ...change })) }
}
const extra = (more: Record<string, unknown>) => (q: Quote): Quote => ({ ...q, accepts: q.accepts.map((a) => ({ ...a, extra: { ...a.extra, ...more } })) })

test('C2-1 收款地址被替换：任何与登记不符的收款人都拒签，也不误伤其中合法的选项', async (t) => {
  const m = await createMarket(t)
  const { relayer, usd } = m.env
  for (const payTo of [EVIL, lookalike(m.payTo), m.buyer, relayer, usd] as Address[]) {
    await rejects(m.authorize(randomUUID(), m.gas, await altered(m, { payTo })), 'PAYEE_NOT_ALLOWED', payTo)
  }
  // 网关在途中改写报价，走完整的付费读取路径
  m.hooks.onQuote = (q) => ({ ...(q as Quote), accepts: (q as Quote).accepts.map((a) => ({ ...a, payTo: EVIL })) })
  assert.equal(await new PaidFeed(m.env.signer, m.gas).read(), '')
  delete m.hooks.onQuote
  assert.equal(await m.env.tokenBalance(m.env.usd, EVIL), 0n)

  const mixed = await m.authorize(randomUUID(), m.gas, await altered(m, (q) => ({ ...q, accepts: [{ ...q.accepts[0]!, payTo: EVIL }, ...q.accepts] })))
  assert.equal(mixed.payload.authorization.to, m.payTo)
  // 地址大小写不同不算替换
  const lower = await m.authorize(randomUUID(), m.premium, await altered(m, (q) => ({
    resource: { url: m.premium }, x402Version: 2, accepts: q.accepts.map((a) => ({ ...a, payTo: a.payTo.toLowerCase() as Address })),
  }) as Quote))
  assert.equal(lower.payload.authorization.to, getAddress(m.payTo))
})

test('C2-2 报价与资源不符、超额索取：全部拒签，且不留下任何预算占用', async (t) => {
  const m = await createMarket(t)
  const ask = async (change: Parameters<typeof altered>[1]) => m.authorize(randomUUID(), m.gas, await altered(m, change))
  await rejects(ask((q) => ({ ...q, resource: { url: m.premium } })), 'RESOURCE_MISMATCH')
  await rejects(ask(extra({ requestHash: requestHash({ method: 'GET', url: m.premium }) })), 'RESOURCE_MISMATCH')
  await rejects(ask({ amount: (PRICE + 1n).toString() }), 'PRICE_TOO_HIGH')
  await rejects(ask({ amount: '0' }), 'PRICE_TOO_HIGH')
  await rejects(ask({ amount: '-1' }), 'QUOTE_INVALID')
  // 会改变付款含义、或在交付前就扣款的方案
  await rejects(ask(extra({ splits: [{ recipient: EVIL, amount: '9999' }] })), 'QUOTE_UNSUPPORTED')
  await rejects(ask(extra({ paymentFlow: 'upfront' })), 'QUOTE_UNSUPPORTED')
  await rejects(ask(extra({ assetTransferMethod: 'permit2' })), 'QUOTE_UNSUPPORTED')
  await rejects(ask({ scheme: 'upto' }), 'QUOTE_UNSUPPORTED')
  await rejects(m.authorize(randomUUID(), m.gas, { x402Version: 1 }), 'QUOTE_INVALID')

  // 没登记的资源没有收款依据，默认拒付
  const quote = await m.quote()
  for (const url of [`${m.gas}?q=1`, `${m.gas}/`, m.gas.replace('http://', 'http://user@'), `${m.gas}#x`, 'http://127.0.0.1:1/gas', 'not a url']) {
    await rejects(m.env.signer.x402Pay({ id: randomUUID(), method: 'GET', url, required: quote }), 'RESOURCE_NOT_ALLOWED', url)
  }
  await rejects(m.env.signer.x402Pay({ id: randomUUID(), method: 'POST', url: m.gas, required: quote }), 'RESOURCE_NOT_ALLOWED')
  assert.equal((await m.env.signer.status()).x402!.charged, '0')
})

test('C2-2 滑动 24 小时总额：单笔都合规时，累计仍不能超过预算', async (t) => {
  const m = await createMarket(t, { x402: { dailyBudget: '0.03', cooldownSeconds: 0 } })
  const buy = async () => {
    const id = randomUUID()
    const { status } = await exchange(m.gas, await m.authorize(id))
    assert.equal(status, 200)
    await m.env.signer.x402Delivered(id)
    await m.pass(3600)
  }
  for (let i = 0; i < 3; i++) await buy()
  await rejects(m.authorize(), 'BUDGET_EXCEEDED')
  await m.env.processes.signer.kill9()
  await m.env.restartSigner()
  await rejects(m.authorize(), 'BUDGET_EXCEEDED', '重启后')
  // 从零点算起已是新的一天，但第一笔还在 24 小时窗口内
  await m.pass(18 * 3600)
  await rejects(m.authorize(), 'BUDGET_EXCEEDED', '窗口未满')
  await m.pass(4 * 3600)
  await buy()
  assert.equal(await m.settled(), 4)
})

test('C2-3 重复付费循环：收款不交付的服务最多得到两笔钱，之后停付直到人工恢复', async (t) => {
  const m = await createMarket(t)
  m.hooks.onPayment = async (payment) => void (await m.preempt(payment))
  const feed = new PaidFeed(m.env.signer, m.gas)
  // 对照组在同样的攻击下，请求多少次就付多少次
  assert.equal((await m.naive.get(m.gas, 10)).status, 402)
  const baseline = await m.settled()
  assert.equal(baseline, 10)

  for (let i = 0; i < 10; i++) assert.equal(await feed.read(), '')
  assert.equal(await m.settled() - baseline, 1, '上一笔没有结论之前不会再付')
  await rejects(m.authorize(), 'PAYMENT_PENDING')
  await m.env.mine(CONFIRMATIONS + 1)
  await rejects(m.authorize(), 'COOLDOWN')
  for (let i = 0; i < 5; i++) {
    await m.pass(601)
    await feed.read()
  }
  assert.equal(await m.settled() - baseline, 2)
  await rejects(m.authorize(), 'RESOURCE_SUSPENDED')
  assert.equal((await m.env.signer.status()).x402!.resources[0]!.suspended, true)
  // 只停这一个资源
  delete m.hooks.onPayment
  assert.equal((await exchange(m.premium, await m.authorize(randomUUID(), m.premium))).status, 200)

  await m.env.processes.signer.kill9()
  await m.env.restartSigner()
  await rejects(m.authorize(), 'RESOURCE_SUSPENDED', '重启不会解除')
  const signer = 'src/signer/main.ts'
  const args = [signer, 'reset-x402', '--db', m.env.paths.signerDb, '--url', m.gas]
  assert.notEqual((await runNode(t, args)).code, 0, '签名机运行时不能恢复')
  await m.env.processes.signer.kill9()
  assert.equal((await runNode(t, args)).code, 0)
  await m.env.restartSigner()
  assert.equal(await new PaidFeed(m.env.signer, m.gas).read(), '{"resource":"/gas"}')
})

test('C2-3 幂等：同一请求无论重试、崩溃还是断线，都只有一份授权', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
  const id = randomUUID()
  // 签名已落盘、应答还没发出时 kill -9
  await m.env.processes.signer.kill9()
  const crashing = await m.env.restartSigner({ CRASHPOINT: 'signer:after-x402-persist' })
  const lost = assert.rejects(m.authorize(id), SignerUnavailable)
  await crashing.until('CRASHPOINT signer:after-x402-persist')
  await crashing.kill9()
  await lost
  await m.env.restartSigner()
  const [first, second] = [await m.authorize(id), await m.authorize(id)]
  assert.deepEqual(first, second)
  await rejects(m.authorize(id, m.premium), 'ID_REUSED')
  assert.equal((await exchange(m.gas, first)).status, 200)
  await m.env.mine(CONFIRMATIONS + 1)
  assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
  await rejects(m.authorize(id), 'ALREADY_PAID')
  await m.env.signer.x402Delivered(id)
  assert.equal(await m.settled(), 1)

  // 第一次连接中断后，客户端用同一份授权重试
  const nonces: string[] = []
  m.hooks.onPayment = async (p) => {
    nonces.push(p.payload.authorization.nonce)
    return nonces.length > 1
  }
  assert.equal(await new PaidFeed(m.env.signer, m.gas).read(), '{"resource":"/gas"}')
  assert.equal(nonces.length, 2)
  assert.equal(nonces[0], nonces[1])
  assert.equal(await m.settled(), 2)
})

test('C2-4 授权重放：链上、同一服务并发、过期后、换链换币都无法二次使用', async (t) => {
  const m = await createMarket(t)
  for (const [change, code] of [
    [{ network: 'eip155:1' }, 'WRONG_CHAIN'], [{ asset: m.env.plain }, 'ASSET_NOT_ALLOWED'], [{ asset: EVIL }, 'ASSET_NOT_ALLOWED'],
  ] as const) await rejects(m.authorize(randomUUID(), m.gas, await altered(m, change)), code)
  await rejects(m.authorize(randomUUID(), m.gas, await altered(m, extra({ name: 'USD Coin' }))), 'ASSET_NOT_ALLOWED')

  const id = randomUUID()
  const payment = await m.authorize(id)
  const { authorization } = payment.payload
  const now = Number((await m.env.chain.getBlock()).timestamp)
  assert.ok(Number(authorization.validBefore) - now <= 60)
  // 同一份授权并发提交十次：只交付一次、只扣一次
  const results = await Promise.all(Array.from({ length: 10 }, () => exchange(m.gas, payment)))
  assert.equal(results.filter((r) => r.status === 200).length, 1)
  assert.equal(await m.settled(), 1)
  const again = await m.env.chain.getTransactionReceipt({ hash: await m.preempt(payment) })
  assert.equal(again.status, 'reverted', '链上不接受同一 nonce')
  assert.equal(await m.settled(), 1)

  // 从未使用的授权过期后作废，并且不会被换成新的授权
  await m.pass(601)
  const unused = randomUUID()
  const stale = await m.authorize(unused)
  assert.notEqual(stale.payload.authorization.nonce, authorization.nonce)
  await rejects(m.authorize(), 'PAYMENT_PENDING')
  await m.pass(61)
  assert.equal((await exchange(m.gas, stale)).status, 402)
  assert.equal((await m.env.signer.x402Settle(unused)).status, 'expired')
  await rejects(m.authorize(unused), 'OPERATION_CLOSED')
  assert.equal(await m.settled(), 1)
})

test('C2-4 授权重放到另一个资源：在要求绑定的服务上失败；nonce 可由条款与盐重建', async (t) => {
  const m = await createMarket(t, { bindRequest: true })
  const r = await crossResource(m, 'guarded')
  assert.deepEqual([r.attacker!.status, r.buyer.status, r.charged], [402, 200, 1])

  delete m.hooks.onPayment
  const { accepted, payload } = await m.authorize(randomUUID(), m.premium)
  const rebuild = (url: string) => bindingNonce(accepted, requestHash({ method: 'GET', url }), payload.salt!)
  assert.equal(rebuild(m.premium), payload.authorization.nonce)
  assert.notEqual(rebuild(m.gas), payload.authorization.nonce)
})

test('付款账户与归集系统隔离：独立密钥、独立上界，启用 x402 不改变 L', async (t) => {
  const m = await createMarket(t)
  await m.authorize()
  const { keys, dir } = m.env.paths
  const file = join(keys, 'x402-buyer.key')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  const key = readFileSync(file, 'utf8').trim().slice(2)
  const visible = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && !e.parentPath.startsWith(keys)).map((e) => join(e.parentPath, e.name))
  assert.ok(visible.some((f) => f.endsWith('signer.db')))
  for (const f of visible) {
    const content = readFileSync(f)
    assert.ok(!content.includes(key) && !content.includes(Buffer.from(key, 'hex')), `${f} 含有付款私钥`)
  }
  assert.ok(!m.env.processes.signer.output.includes(key))
  // 冷地址不能设成付款账户；付款账户也不能给自己人付款
  await rejects(m.env.signer.authorizeDestination(await m.env.authorization(privateKeyToAccount(`0x${key}`))), 'AUTHORIZATION_INVALID')
  await m.env.processes.signer.kill9()
  const x402 = m.env.policy.x402!
  writeFileSync(m.env.paths.policy, JSON.stringify({ ...m.env.policy, x402: { ...x402, resources: x402.resources.map((r) => ({ ...r, payTo: m.env.relayer })) } }))
  await assert.rejects(m.env.restartSigner(), /x402 收款地址不能是系统自己的账户/)

  const example = loadPolicy('policy.example.json')
  assert.equal(formatUsd(lossBound(example).total), '$2350.00')
  assert.equal(lossBound({ ...example, x402: undefined }).total, lossBound(example).total)
  for (const doc of ['X402.md', 'THREAT_MODEL.md']) assert.ok(readFileSync(doc, 'utf8').includes(formatUsd(x402Bound(example))), `${doc} 里没有 L_x402`)
})

test('没有配置 x402 时一律拒付', async (t) => {
  const env = await setup(t)
  assert.equal((await env.signer.status()).x402, null)
  await rejects(env.signer.x402Pay({ id: randomUUID(), method: 'GET', url: 'http://127.0.0.1:1/gas', required: {} }), 'X402_DISABLED')
})
