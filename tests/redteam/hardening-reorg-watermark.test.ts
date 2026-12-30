import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseEther, parseGwei } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { Scanner } from '../../src/online/scanner.ts'
import { Sources } from '../../src/online/sources.ts'
import { SignerUnavailable, type Proposal, type SignerClient } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { rpcProxy } from './hardening-helpers.ts'
import { createWorld, USD } from './support.ts'

const relay = (env: Env, index: number): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: env.usd,
  amount: USD('200').toString(), destination: env.cold.address,
  maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
})

/** 一笔归集在分叉 A 上结算完毕；fork 退回到它上链之前。 */
async function settledOnForkA(t: TestContext) {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain' } }) })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('w0')
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  const path = join(env.paths.dir, 'journal.db')
  const journal = new Journal(path)
  t.after(() => journal.close())
  const sources = new Sources([env.rpcUrl])
  const status = await env.signer.status()
  const scanner = new Scanner(sources, env.store, { ...env.config, startBlock: 0 }, status)
  const scan = async () => scanner.scan(await sources.finalHeight(status.finality))
  const dispatcher = (signer: SignerClient = env.signer) => new Dispatcher(sources, journal, signer, env.store)
  const track = async (d = dispatcher()) => d.track(await env.signer.status(), env.store.cursor()!.number)
  await scan()
  const before = await env.chain.snapshot()
  const p = relay(env, user.index)
  assert.equal((await dispatcher().submit([p])).accepted, 1)
  const raw = journal.attempts(p.id)[0]!.raw!
  await env.mine(CONFIRMATIONS + 1)
  await scan()
  await track()
  const concluded = () => journal.operations().find((o) => o.id === p.id)!
  const settledAt = concluded().blockNumber!
  assert.equal(concluded().status, 'settled')
  const fork = async () => {
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await env.chain.revert({ id: before })
  }
  return { env, journal, concluded, scan, dispatcher, track, raw, settledAt, fork }
}

test('R36-L3-04：游标一次追很多块、新结论所在的区块还没扫到时，下一轮必须再查，不能让旧块高掉出复查窗口', async (t) => {
  const { env, concluded, scan, track, raw, settledAt, fork } = await settledOnForkA(t)
  await fork()
  await env.mine(514)
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
  await env.mine(CONFIRMATIONS + 2)
  await scan()
  assert.equal(await track(), true)
  assert.equal(concluded().status, 'open', '前提：账本还没扫到新结论所在的区块，地址继续显示为占用')
  await scan()
  assert.ok(env.store.cursor()!.number > settledAt + 512, '前提：旧块高已落在游标 512 块之外')
  await track()
  assert.ok(concluded().blockNumber! > settledAt + 512)
})

test('R36-L3-04：签名机已重开操作、Dispatcher 却在落盘前崩溃，重启后仍会补查，relayer nonce 不留空洞', async (t) => {
  const { env, concluded, scan, dispatcher, track, settledAt, fork } = await settledOnForkA(t)
  await fork()
  await env.mine(520)
  await scan()
  const crashing = Object.assign(Object.create(env.signer) as SignerClient, {
    settle: async (id: string) => {
      await env.signer.settle(id)
      throw new SignerUnavailable('crash before the journal write')
    },
  })
  assert.equal(await track(dispatcher(crashing)), false)
  await scan()
  assert.ok(env.store.cursor()!.number > settledAt + 512)
  assert.equal(await track(), true)
  assert.equal(concluded().status, 'open')
  await env.mine(CONFIRMATIONS + 1)
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'))
})

test('R36-L3-04：Agent 停机期间的重组超过 512 块，恢复后仍会补查；复查完毕后不再每轮重查旧结论', async (t) => {
  const { env, journal, concluded, scan, track, fork } = await settledOnForkA(t)
  await fork()
  await env.mine(1100)
  for (let i = 0; i < 3; i++) await scan()
  await track()
  assert.equal(concluded().status, 'open')
  await env.mine(CONFIRMATIONS + 1)
  await scan()
  await track()
  assert.equal(concluded().status, 'settled')
  const cursor = env.store.cursor()!.number
  await track()
  assert.equal(journal.recheckedAt(), cursor)
})

test('R36-L3-05：同一地址两种资产同时临近 SLA，诚实 LLM 先归集其中一种不算拖延，不触发降级告警；拿小额资产占位仍算', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('300'))
  await world.deposit(0, 'native', parseEther('0.2'))
  await world.mine(CONFIRMATIONS + 1)
  let sweeps: unknown[] = [{ index: 0, asset: env.usd, amount: USD('300').toString(), maxFeeGwei: 5, tipGwei: 1 }]
  const llm = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ sweeps, note: '' }) } }] }))
  })
  await new Promise<void>((r) => llm.listen(0, '127.0.0.1', r))
  t.after(() => { llm.closeAllConnections(); llm.close() })
  const saved = { ...process.env }
  t.after(() => { process.env = saved })
  process.env.OPENAI_API_KEY = 'sk-r36'
  process.env.NO_PROXY = '127.0.0.1,localhost'
  const baseUrl = `http://127.0.0.1:${(llm.address() as AddressInfo).port}`
  const service = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'dual', baseUrl, auth: 'api-key' }, systemPrompt: 'dual' },
    { fallback: 'scheduler', fallbackAfterRounds: 3 },
  )
  await world.jump(8.5, 2)
  await world.mine(CONFIRMATIONS + 1)
  const first = await service.decide((await service.settle())!)
  assert.equal(first.accepted, 1)
  assert.equal(first.fallback, undefined)

  // 只剩原生币临近 SLA；此时再拿刚入账的 mUSD 占住地址，就是在拖延
  await world.mine(CONFIRMATIONS + 1)
  await world.deposit(0, env.usd, USD('100'))
  await world.mine(CONFIRMATIONS + 1)
  sweeps = [{ index: 0, asset: env.usd, amount: USD('100').toString(), maxFeeGwei: 5, tipGwei: 1 }]
  const second = await service.decide((await service.settle())!)
  assert.equal(second.accepted, 1)
  assert.equal(second.fallback?.reason, 'sla-approaching')
})

test('R39 基线：扫块失败时不发起新归集，但在途归集仍照常换签到轮换后的冷地址', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  let failing = false
  const second = await rpcProxy(t, env, async (method) => (failing && method === 'debug_traceBlockByHash' ? { error: { code: -32000, message: 'trace unavailable' } } : undefined))
  const online = await env.online({ rpcUrls: [env.rpcUrl, second] })
  await env.call(env.usd, 'mint', [env.user('pending').address, USD('200')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  await online.tick()
  const [op] = env.store.operations('open')
  assert.ok(op)
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setAutomine(true)

  const late = env.user('late')
  await env.call(env.usd, 'mint', [late.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  failing = true
  await online.tick()
  assert.equal(env.store.attempts(op.id).at(-1)!.proposal.destination, cold.address)
  assert.equal(env.store.operations().filter((o) => o.index === late.index).length, 0)

  failing = false
  for (let i = 0; i < 4; i++) {
    await env.mine(CONFIRMATIONS)
    await online.tick()
  }
  assert.equal(await env.tokenBalance(env.usd, cold.address), USD('400'), '恢复后两笔都归集到新冷地址')
})
