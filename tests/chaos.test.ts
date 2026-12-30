import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { parseEther, parseGwei, parseTransaction, parseUnits, type Address } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { listenLocal, readJson } from '../src/shared/http.ts'
import { Rejection, SignerClient, type Proposal } from '../src/shared/protocol.ts'
import { exchange } from '../src/x402/client.ts'
import { createMarket } from '../src/x402/market.ts'
import { signerBehindProxy } from './redteam/hardening-helpers.ts'
import { CONFIRMATIONS, setup, type Env } from './harness.ts'

/** 节点抖动与真实并发下的基线：服务可以变慢、可以拒绝，但不能算错账，也不能一去不回。 */

const usd = (v: string) => parseUnits(v, 6)

const sweep = (env: Env, index: number, amount: bigint, destination: Address = env.cold.address): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: env.usd,
  amount: amount.toString(), destination, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
})

const codeOf = (err: unknown): string => (err instanceof Rejection ? err.code : String(err))

test('双节点之一断线、落后、扫块中途 trace 失败时，游标与账本都不动；恢复后充值一笔不漏、一笔不重', async (t: TestContext) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  let fault: 'down' | 'lagging' | 'traceless' | null = null
  const flaky = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { id: unknown; method: string }
    if (fault === 'down' || (fault === 'traceless' && body.method === 'debug_traceBlockByHash')) return void res.writeHead(503).end()
    const reply = await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json() as { result: string }
    if (fault === 'lagging' && body.method === 'eth_blockNumber') reply.result = `0x${(BigInt(reply.result) - 5n).toString(16)}`
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reply))
  })
  t.after(flaky.close)
  const service = await env.online({ rpcUrls: [env.rpcUrl, flaky.url] })
  await env.mine(CONFIRMATIONS + 1)
  await service.tick()
  const cursor = () => env.store.cursor()!.number
  const before = cursor()

  const users = ['a', 'b'].map((ref) => env.user(ref))
  for (const u of users) await env.call(env.usd, 'mint', [u.address, usd('300')])
  await env.mine(CONFIRMATIONS + 1)
  for (const broken of ['down', 'traceless'] as const) {
    fault = broken
    await service.tick()
    assert.equal(cursor(), before, broken)
    assert.equal(env.store.balance(users[0]!.index, env.usd), 0n, broken)
  }
  fault = 'lagging'
  await service.tick()
  assert.ok(cursor() <= Number(await env.chain.getBlockNumber()) - 5 - CONFIRMATIONS, '只扫到两个节点都确认的高度')
  fault = null
  for (let i = 0; i < 12; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), usd('600'))
  assert.equal(env.store.operations('open').length, 0)
})

test('多个客户端同时提案、查询、付款：relayer nonce 连续不重复，同一资源只签出一份付款', async (t) => {
  const m = await createMarket(t)
  const { env } = m
  await env.signer.authorizeDestination(await env.authorization(env.cold))
  await env.send(env.relayer, parseEther('10'))
  const users = Array.from({ length: 8 }, (_, i) => env.user(`user-${i}`))
  for (const u of users) await env.call(env.usd, 'mint', [u.address, usd('150')])
  await env.mine(CONFIRMATIONS + 1)
  const client = () => new SignerClient(env.paths.socket)
  const proposals = users.map((u) => sweep(env, u.index, usd('150')))
  const required = await m.quote()
  const [signed, , paid] = await Promise.all([
    Promise.all(proposals.map((p) => client().propose(p))),
    Promise.all(Array.from({ length: 16 }, () => client().status())),
    Promise.all(Array.from({ length: 4 }, () => client().x402Pay({ id: randomUUID(), method: 'GET', url: m.gas, required }).then(() => 'paid', codeOf))),
  ])
  assert.deepEqual(signed.map((s) => parseTransaction(s.raw).nonce ?? 0).sort((a, b) => a - b), [0, 1, 2, 3, 4, 5, 6, 7])
  assert.deepEqual(paid.sort(), ['PAYMENT_PENDING', 'PAYMENT_PENDING', 'PAYMENT_PENDING', 'paid'])
  for (const { raw } of signed) await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await env.mine(CONFIRMATIONS + 1)
  const settled = await Promise.all(proposals.map((p) => client().settle(p.id)))
  assert.deepEqual(new Set(settled.map((s) => s.status)), new Set(['settled']))
})

test('节点卡住时 80 个请求涌入签名机：超出的被拒绝或断开，节点恢复后立即照常签名', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('u')
  await env.call(env.usd, 'mint', [user.address, usd('200')])
  await env.mine(CONFIRMATIONS + 1)
  let gate: Promise<void> = Promise.resolve()
  await signerBehindProxy(t, env, () => gate)
  let open!: () => void
  gate = new Promise((r) => { open = r })
  const p = sweep(env, user.index, usd('200'))
  const stuck = env.signer.propose(p)
  await sleep(50)
  const flood = Array.from({ length: 80 }, () => new SignerClient(env.paths.socket).status().then(() => 'ok', () => 'refused'))
  await sleep(300)
  open()
  const outcomes = await Promise.all(flood)
  assert.ok(outcomes.includes('ok') && outcomes.includes('refused'), '前提：确实超出了连接与队列上限')
  assert.equal((await env.signer.propose(p)).raw, (await stuck).raw)
  await env.chain.sendRawTransaction({ serializedTransaction: (await stuck).raw })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p.id)).status, 'settled')
})

test('两个资源同时争抢最后一份 x402 预算，只签出一笔，链上扣款不超过上限，诚实资源不被暂停', async (t) => {
  const m = await createMarket(t, { reconcile: true, x402: { dailyBudget: '0.03', cooldownSeconds: 10 } })
  const { signer } = m.env
  const race = () => Promise.all([m.gas, m.premium].map(async (url) => {
    const id = randomUUID()
    const required = await m.quote(url)
    try {
      const payment = await signer.x402Pay({ id, method: 'GET', url, required })
      assert.equal((await exchange(url, payment)).status, 200)
      await signer.x402Delivered(id)
      return 'paid'
    } catch (err) {
      return codeOf(err)
    }
  }))
  assert.deepEqual(await race(), ['paid', 'paid'])
  await m.pass(15)
  assert.deepEqual((await race()).sort(), ['BUDGET_EXCEEDED', 'paid'])
  await m.pass(15)
  assert.equal(await m.settled(), 3)
  assert.ok((await signer.status()).x402!.resources.every((r) => !r.suspended))
})

test('生产级叠加混沌：冷地址轮换、费用先超限再回落、第二节点先断线后撒谎、签名机被杀、充值被深重组，最后全部归到新冷地址', async (t) => {
  const env = await setup(t, {
    policy: (base) => ({
      ...base,
      limits: { ...base.limits, maxPriorityFeePerGasGwei: '2', maxFeeBaseMultiplier: 3, maxFeeBaseBufferGwei: '20' },
      guards: { ...base.guards, clock: 'chain' },
    }),
  })
  await env.send(env.relayer, parseEther('5'))
  let fault: 'none' | 'down' | 'lying' = 'none'
  const second = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { method: string }
    if (fault === 'down') return void res.writeHead(503).end()
    const reply = await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json() as { result?: unknown }
    if (fault === 'lying' && body.method === 'eth_getBalance') reply.result = '0xdeadbeef'
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reply))
  })
  t.after(second.close)
  const mineAt = async (gwei: string, blocks: number) => {
    for (let i = 0; i < blocks; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
      await env.mine(1)
    }
  }
  const service = await env.online({ rpcUrls: [env.rpcUrl, second.url], stuckAfterMs: 50 })
  const [a, b, c] = [env.user('usd'), env.user('plain'), env.user('eth')]
  await env.call(env.usd, 'mint', [a.address, usd('300')])
  await env.call(env.plain, 'mint', [b.address, parseEther('300')])
  await env.send(b.address, parseEther('0.005'))
  await env.send(c.address, parseEther('0.5'))
  await mineAt('2', CONFIRMATIONS + 1)
  const funded = await env.chain.snapshot()
  await env.chain.setAutomine(false)
  await service.tick()
  assert.equal(env.store.operations('open').length, 3, '前提：三种资产都已签出')
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setAutomine(true)

  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  await mineAt('65', 2)
  for (fault of ['down', 'lying'] as const) await service.tick()
  await env.processes.signer.kill9()
  await service.tick()
  await env.restartSigner()
  await env.chain.revert({ id: funded })
  await mineAt('65', 2)
  await service.tick()
  fault = 'none'
  await env.call(env.usd, 'mint', [a.address, usd('200')])
  await mineAt('2', CONFIRMATIONS + 2)
  const done = async () => env.store.operations().every((o) => o.status === 'settled' || o.status === 'failed')
    && (await env.tokenBalance(env.usd, cold.address)) === usd('500') && (await env.tokenBalance(env.plain, cold.address)) === parseEther('300')
  for (let i = 0; i < 30 && !(await done()); i++) {
    await service.tick()
    await mineAt('2', 1)
    await sleep(60)
  }
  assert.ok(await done(), JSON.stringify(env.store.operations().map((o) => [o.method, o.index, o.status])))
  assert.ok((await env.balance(cold.address)) > parseEther('0.49'))
  const retired = env.cold.address
  assert.deepEqual([await env.tokenBalance(env.usd, retired), await env.tokenBalance(env.plain, retired), await env.balance(retired)], [0n, 0n, 0n])
})
