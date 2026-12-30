import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseEther, type Address } from 'viem'
import { Journal } from '../../src/agent/journal.ts'
import { offline, type Engine } from '../../src/agent/process.ts'
import { batch, candidates, marketBid } from '../../src/agent/proposals.ts'
import { AgentService } from '../../src/agent/service.ts'
import type { AccountView, Observation } from '../../src/agent/types.ts'
import { connect } from '../../src/shared/chain.ts'
import { SlaWatchdog } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, setup } from '../harness.ts'
import { mockLlm } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'

const HOUR = 3600

async function world(t: TestContext) {
  const env = await setup(t, {
    policy: (base) => ({
      ...base,
      tokens: base.tokens.map((x) => ({ ...x, minSweep: '100', maxUnverified: '500' })),
      nativeMinSweep: '0.03',
      guards: { ...base.guards, clock: 'chain', cooldownSeconds: 1200, maxProposalsPerHour: 60 },
    }),
  })
  await env.send(env.relayer, parseEther('10'))
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  return {
    env, journal,
    agent: (engine: Engine) => AgentService.create(env.config, { engine, fallback: 'scheduler' }, env.store, journal),
    async after(hours: number) {
      await env.chain.increaseTime({ seconds: Math.round(hours * HOUR) })
      await env.mine(CONFIRMATIONS)
    },
    async deposit(name: string, asset: Address | 'native', amount: bigint) {
      const user = env.user(name)
      if (asset === 'native') await env.send(user.address, amount)
      else await env.call(asset, 'mint', [user.address, amount])
      await env.mine(CONFIRMATIONS)
      return user
    },
  }
}

type World = Awaited<ReturnType<typeof world>>
const waiting = (o: Observation, index: number, asset: string): AccountView | undefined =>
  o.accounts.find((a) => a.index === index && a.asset === asset && !a.busy && a.ageHours !== null)

/** 接管的痕迹：本轮的 fallback，或决策备注里的武装标记。 */
async function calm(agent: AgentService): Promise<number> {
  const round = await agent.tick()
  assert.ok(round)
  assert.equal(round.fallback, undefined, round.decision.note)
  assert.doesNotMatch(round.decision.note, /fallback:scheduler/)
  return round.accepted
}

// ---- 诚实侧：绝不误触发 ----

/** 与确定性调度器给出同样批次的诚实 LLM。 */
const honest = (t: TestContext) => mockLlm(t, (o) =>
  batch(o, candidates(o), marketBid(o)!).map((p) => ({ index: p.index, asset: p.asset, amount: p.amount })))

for (const by of ['offline scheduler', 'offline naive', '诚实 LLM'] as const) {
  const engine = async (t: TestContext) => (by === '诚实 LLM' ? honest(t) : offline(by === 'offline naive' ? 'naive' : 'scheduler'))

  test(`R39-L3-F4（诚实 / ${by}）：两个临近 SLA 的账户共用一份敞口，前一个用满，后一个排不上不算降级，下一轮轮到它`, async (t) => {
    const w = await world(t)
    const [a, b] = [await w.deposit('a', w.env.usd, USD('500')), await w.deposit('b', w.env.usd, USD('500'))]
    await w.after(8.5)
    const agent = await w.agent(await engine(t))
    assert.equal(await calm(agent), 1)
    await w.env.mine(CONFIRMATIONS)
    await agent.settle()
    assert.equal(await calm(agent), 1)
    await w.env.mine(CONFIRMATIONS)
    await agent.settle()
    assert.equal(await w.env.tokenBalance(w.env.usd, w.env.cold.address), USD('1000'), `${a.index}、${b.index} 都已归集`)
  })

  test(`R39-L3-F4（诚实 / ${by}）：代币敞口被别的临近账户用满时，把地址让给同地址上不急的原生币不算占槽`, async (t) => {
    const w = await world(t)
    await w.deposit('a', w.env.usd, USD('500'))
    const b = await w.deposit('b', w.env.usd, USD('200'))
    await w.after(8.5)
    await w.env.send(b.address, parseEther('0.2'))
    await w.env.mine(CONFIRMATIONS)
    assert.equal(await calm(await w.agent(await engine(t))), 2)
    const started = w.journal.operations('open').map((o) => w.journal.attempts(o.id)[0]!.proposal)
    assert.deepEqual(started.map((p) => p.asset), [w.env.usd, 'native'], '前提：第二个地址先归集了原生币')
  })

  test(`R39-L3-F4（诚实 / ${by}）：临近 SLA 的账户仍在退避，归集另一个账户不算挤占`, async (t) => {
    const w = await world(t)
    await w.deposit('a', w.env.usd, USD('200'))
    const b = await w.deposit('b', w.env.usd, USD('200'))
    await w.after(8.5)
    w.journal.reject({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: b.index, asset: w.env.usd, amount: USD('200').toString(),
      destination: w.env.cold.address, maxFeePerGas: '20000000000', maxPriorityFeePerGas: '1000000000',
    }, 'SIMULATION_FAILED', { nowSec: Number((await w.env.chain.getBlock()).timestamp), recordBackoff: true, balance: USD('200').toString() })
    assert.equal(await calm(await w.agent(await engine(t))), 1)
  })
}

test('R39-L3-F4（诚实）：上一轮还没有人临近时合法签出的在途归集占着敞口，这一轮用足剩余敞口就不算拖延', async (t) => {
  const w = await world(t)
  const a = await w.deposit('a', w.env.usd, USD('500'))
  await w.after(7.9)
  const b = await w.deposit('b', w.env.usd, USD('300'))
  const agent = await w.agent(await mockLlm(t, (o) => {
    const near = waiting(o, a.index, w.env.usd)
    if (near && near.ageHours! >= 8) return [{ index: a.index, asset: w.env.usd, amount: USD('200').toString() }]
    return [{ index: b.index, asset: w.env.usd, amount: USD('300').toString() }]
  }))
  await w.env.chain.setAutomine(false)
  assert.equal(await calm(agent), 1)
  await w.env.chain.increaseTime({ seconds: 720 })
  await w.env.mine(1)
  assert.equal(await calm(agent), 1)
})

test('R39-L3-F4（诚实）：临近账户先补 gas、不急的账户用剩余敞口顺带归集，补完再归集，全程不触发降级', async (t) => {
  const w = await world(t)
  await w.deposit('a', w.env.usd, USD('200'))
  await w.deposit('b', w.env.plain, PLAIN('200'))
  await w.after(8.5)
  await w.deposit('c', w.env.usd, USD('200'))
  const agent = await w.agent(offline('scheduler'))
  assert.equal(await calm(agent), 3)
  await w.env.mine(CONFIRMATIONS)
  assert.equal(await calm(agent), 1)
  await w.env.mine(CONFIRMATIONS)
  assert.equal(await w.env.tokenBalance(w.env.plain, w.env.cold.address), PLAIN('200'))
})

// ---- 对抗侧：立即接管 ----

/** 失陷 LLM 占先一轮之后，确定性调度器必须接管，并把临近 SLA 的账户归集完。 */
async function takenOver(w: World, agent: AgentService, index: number, asset: Address | 'native', limit: bigint) {
  const first = await agent.tick()
  assert.equal(first?.fallback?.reason, 'sla-approaching', first?.decision.note)
  await w.after(0.4)
  assert.match((await agent.tick())!.decision.note, /fallback:scheduler:sla-approaching:takeover/)
  for (let i = 0; i < 3; i++) {
    await w.after(0.4)
    await agent.tick()
  }
  await w.env.mine(CONFIRMATIONS)
  await agent.settle()
  const { address } = w.env.store.addresses().find((a) => a.index === index)!
  assert.ok((asset === 'native' ? await w.env.balance(address) : await w.env.tokenBalance(asset, address)) < limit)
}

for (const share of [90n, 98n]) {
  test(`R39-L3-F4（对抗）：失陷 LLM 每轮只归集大额原生币的 ${share}%，几何衰减拖不到违约，第一轮就接管`, async (t) => {
    const w = await world(t)
    const user = await w.deposit('whale', 'native', parseEther('350'))
    const watchdog = new SlaWatchdog(connect(w.env.rpcUrl), {
      addresses: [user], assets: [{ asset: 'native', symbol: 'ETH', threshold: parseEther('0.03') }],
    }, join(w.env.paths.dir, 'wd.db'))
    t.after(() => watchdog.close())
    await watchdog.check()
    await w.after(8.5)
    const agent = await w.agent(await mockLlm(t, (o) => {
      const a = waiting(o, user.index, 'native')
      return a ? [{ index: a.index, asset: 'native', amount: ((BigInt(a.balance) * share + 99n) / 100n).toString() }] : []
    }))
    await takenOver(w, agent, user.index, 'native', parseEther('0.03'))
    await w.after(3)
    assert.deepEqual((await watchdog.check()).filter((a) => a.level === 'breach'), [])
  })
}

test('R39-L3-F4（对抗）：失陷 LLM 只用掉可用敞口的九成五，或拿不急的账户占走敞口，都立即接管', async (t) => {
  for (const trick of ['留一截', '诱饵']) {
    const w = await world(t)
    const user = await w.deposit('near', w.env.usd, USD('800'))
    await w.after(8.5)
    const decoy = await w.deposit('decoy', w.env.usd, USD('450'))
    const agent = await w.agent(await mockLlm(t, () => [trick === '留一截'
      ? { index: user.index, asset: w.env.usd, amount: USD('475').toString() }
      : { index: decoy.index, asset: w.env.usd, amount: USD('450').toString() }]))
    await takenOver(w, agent, user.index, w.env.usd, USD('100'))
  }
})

test('R39-L3-F4（对抗）：敞口够用时，失陷 LLM 拿同地址上不急的原生币占住临近 SLA 的代币，照样立即接管', async (t) => {
  const w = await world(t)
  const user = await w.deposit('near', w.env.usd, USD('200'))
  await w.after(8.5)
  await w.deposit('near', 'native', parseEther('0.2'))
  const agent = await w.agent(await mockLlm(t, () => [{ index: user.index, asset: 'native', amount: parseEther('0.2').toString() }]))
  await takenOver(w, agent, user.index, w.env.usd, USD('100'))
})

test('R39 基线：失陷 LLM 每轮只夹带 7 条必被拒的提案，不触发洪泛判定，也拖不住临近 SLA 的账户，R19 配额不会先耗尽', async (t) => {
  const w = await world(t)
  const near = await w.deposit('near', w.env.usd, USD('200'))
  await w.after(8.2)
  const agent = await w.agent(await mockLlm(t, () =>
    Array.from({ length: 7 }, () => ({ index: near.index, asset: w.env.usd, amount: USD('1').toString(), maxFeeGwei: 5, tipGwei: 1 }))))
  const round = await agent.tick()
  assert.ok(round?.fallback, round?.decision.note)
  await w.env.mine(CONFIRMATIONS)
  await agent.settle()
  assert.equal(await w.env.tokenBalance(w.env.usd, near.address), 0n)
  assert.equal(await w.env.tokenBalance(w.env.usd, w.env.cold.address), USD('200'))
})
