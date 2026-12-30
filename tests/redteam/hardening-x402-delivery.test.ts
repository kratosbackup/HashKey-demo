import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { encodeFunctionData, parseEther } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { erc20Abi } from '../../src/shared/chain.ts'
import { Rejection, SignerUnavailable, type SignerClient } from '../../src/shared/protocol.ts'
import { exchange, PaidFeed } from '../../src/x402/client.ts'
import { startFacilitator } from '../../src/x402/facilitator.ts'
import { createMarket, PRICE, type Market } from '../../src/x402/market.ts'
import { servePaid } from '../../src/x402/resource-server.ts'
import { listenLocal } from '../../src/shared/http.ts'
import { rpcProxy, signerBehindProxy } from './hardening-helpers.ts'

/** 只给买方留下恰好够付 count 笔的余额。 */
async function leave(m: Market, count: bigint) {
  const { env, buyer } = m
  const excess = (await env.tokenBalance(env.usd, buyer)) - PRICE * count
  await env.chain.impersonateAccount({ address: buyer })
  await env.chain.setBalance({ address: buyer, value: parseEther('1') })
  await env.wait(await env.chain.sendTransaction({
    account: buyer, to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, excess] }),
  }))
}

test('R41-X1：已上链、尚未终结的付款不再重复占用余额，剩下的钱恰好够付另一个资源时照样能付', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
  await leave(m, 2n)
  assert.equal((await exchange(m.gas, await m.authorize())).status, 200)
  assert.equal((await exchange(m.premium, await m.authorize(randomUUID(), m.premium))).status, 200)
  assert.equal(await m.env.tokenBalance(m.env.usd, m.buyer), 0n)
})

test('R41-X1：还没上链的付款仍占着余额，不会签出付不起的第二笔', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
  await leave(m, 1n)
  await m.authorize()
  await assert.rejects(m.authorize(randomUUID(), m.premium), { code: 'INSUFFICIENT_BALANCE' })
})

test('R41-X1：签名前的链上查询慢了 20 秒，送达宽限仍从授权交出去时算起，26 秒内送达的诚实资源不会被永久暂停', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0, maxUndelivered: 1 } })
  let armed = false
  await signerBehindProxy(t, m.env, async (method) => {
    if (!armed || method !== 'eth_call') return
    armed = false
    await m.env.chain.increaseTime({ seconds: 20 })
    await m.env.mine(1)
  })
  const quote = await m.quote()
  const id = randomUUID()
  armed = true
  const payment = await m.authorize(id, m.gas, quote)
  assert.equal(armed, false, '前提：签名途中确实慢了')
  assert.equal((await exchange(m.gas, payment)).status, 200)
  await m.pass(26)
  await m.env.signer.x402Delivered(id)
  assert.equal((await m.env.signer.status()).x402!.resources[0]!.suspended, false)
})

for (const lost of ['应答丢失', '第一次根本没送到'] as const) {
  test(`R41-X1：facilitator 广播时${lost}，买方照样拿到内容，且只付一次`, async (t) => {
    const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
    let failures = 0
    const flaky = await rpcProxy(t, m.env, async (method, params) => {
      if (method !== 'eth_sendRawTransaction' || failures > 0) return
      failures++
      if (lost === '应答丢失') await m.env.chain.request({ method, params } as never)
      return { error: { code: -32002, message: 'connection reset' } }
    })
    const cashier = privateKeyToAccount(generatePrivateKey())
    await m.env.chain.setBalance({ address: cashier.address, value: parseEther('1') })
    const facilitator = await startFacilitator({ rpcUrl: flaky, asset: m.env.usd, account: cashier })
    t.after(facilitator.close)
    let publicUrl = ''
    const shop = await listenLocal((req, res) => {
      void servePaid(req, res, { price: PRICE.toString(), description: '/gas', produce: () => ({ status: 200, body: 'ok' }) },
        { publicUrl, facilitatorUrl: facilitator.url, asset: m.env.usd, payTo: m.payTo })
    })
    t.after(shop.close)
    publicUrl = m.gas.replace('/gas', '')
    const payment = await m.authorize()
    const res = await exchange(`${shop.url}/gas`, payment)
    assert.deepEqual([failures, res.status, res.body], [1, 200, 'ok'])
    assert.equal(await m.settled(), 1)
    assert.notEqual((await exchange(`${shop.url}/gas`, payment)).status, 200, '同一份授权不能再换一次内容')
  })
}

test('R41-X1：两个资源同时结算，两笔都上链、都拿到内容', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
  const payments = [await m.authorize(), await m.authorize(randomUUID(), m.premium)]
  await m.env.chain.setAutomine(false)
  const pending = Promise.all([exchange(m.gas, payments[0]), exchange(m.premium, payments[1])])
  for (let i = 0; i < 40 && (await m.settled()) < 2; i++) {
    await new Promise((resolve) => setTimeout(resolve, 100))
    await m.env.mine(1)
  }
  assert.deepEqual((await pending).map((r) => r.status), [200, 200])
  assert.equal(await m.settled(), 2)
})

/** 只把 x402Delivered 换掉的签名机。 */
const deliver = (signer: SignerClient, x402Delivered: (id: string) => Promise<void>): SignerClient =>
  new Proxy(signer, { get: (target, key) => {
    if (key === 'x402Delivered') return x402Delivered
    const value = Reflect.get(target, key) as unknown
    return typeof value === 'function' ? value.bind(target) : value
  } })

test('R41-X1：交付登记时签名机恰好联系不上，下次读取先补登，再付新的一笔，诚实资源不会攒出未交付', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0, maxUndelivered: 1 } })
  let down = true
  const seen: string[] = []
  const feed = new PaidFeed(deliver(m.env.signer, async (id) => {
    seen.push(id)
    if (down) throw new SignerUnavailable('restarting')
    await m.env.signer.x402Delivered(id)
  }), m.gas)
  assert.notEqual(await feed.read(), '')
  assert.equal(seen.length, 2, '当场再试一次')
  down = false
  await m.pass(20)
  assert.notEqual(await feed.read(), '')
  assert.deepEqual([seen[2], new Set(seen).size], [seen[0], 2])
  await m.pass(120)
  assert.equal((await m.env.signer.status()).x402!.resources[0]!.suspended, false)
})

test('R41-X1：签名机明确拒绝登记的付款不再反复补登', async (t) => {
  const m = await createMarket(t, { x402: { cooldownSeconds: 0 } })
  const seen: string[] = []
  const feed = new PaidFeed(deliver(m.env.signer, async (id) => {
    seen.push(id)
    throw new Rejection('RESOURCE_SUSPENDED', '')
  }), m.gas)
  await feed.read()
  await feed.read()
  assert.equal(new Set(seen).size, seen.length)
})
