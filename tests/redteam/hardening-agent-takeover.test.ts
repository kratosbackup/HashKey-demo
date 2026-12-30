import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseEther, parseGwei, type Address } from 'viem'
import { Journal } from '../../src/agent/journal.ts'
import { offline, type Engine } from '../../src/agent/process.ts'
import { batch, candidates, marketBid } from '../../src/agent/proposals.ts'
import { AgentService } from '../../src/agent/service.ts'
import type { AccountView, Observation } from '../../src/agent/types.ts'
import { connect, OP_GAS_PRICE_ORACLE } from '../../src/shared/chain.ts'
import type { PolicyInput } from '../../src/signer/policy.ts'
import { SlaWatchdog } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, setup } from '../harness.ts'
import { bid, mineAt, propose } from './drivers.ts'
import { BYTE_LENGTH_ORACLE_SOL, compileSolidity, mockLlm } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'

const HOUR = 3600

async function world(t: TestContext, limits: Partial<PolicyInput['limits']> = {}, token: Partial<PolicyInput['tokens'][number]> = {}) {
  const env = await setup(t, {
    policy: (base) => ({
      ...base,
      tokens: base.tokens.map((x) => ({ ...x, minSweep: '100', maxUnverified: '500', ...token })),
      nativeMinSweep: '0.03',
      limits: { ...base.limits, ...limits },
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
    w.journal.backOff({ index: b.index, asset: w.env.usd }, 'SIMULATION_FAILED', Number((await w.env.chain.getBlock()).timestamp), USD('200'))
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

// ---- R40：原生币没有归集不了的死区 ----

const T = parseEther('0.03')
const FEES = { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' }

/** 失陷 LLM：合法归集一笔原生币，算准没用完的手续费退回后，余额恰好仍不低于 T。 */
const refundTrap = (t: TestContext, index: number) => mockLlm(t, (o) => {
  const a = waiting(o, index, 'native')
  return a ? [{ index, asset: 'native', amount: (BigInt(a.balance) - parseEther('0.02993')).toString(), maxFeeGwei: 7, tipGwei: 1 }] : []
})

test('R40-L3-1（攻击）：利用退回的手续费把余额停在 T 上方一点点，当轮就被识破并接管；冷却后照常归集，不违约也不耗尽提案配额', async (t) => {
  const w = await world(t, FEES)
  const whale = await w.deposit('whale', 'native', parseEther('1'))
  const watchdog = new SlaWatchdog(connect(w.env.rpcUrl), { addresses: [whale], assets: [{ asset: 'native', symbol: 'ETH', threshold: T }] }, join(w.env.paths.dir, 'watch.db'))
  t.after(() => watchdog.close())
  await watchdog.check()
  await w.after(8.5)
  await mineAt(w.env, '2')
  const agent = await w.agent(await refundTrap(t, whale.index))
  const round = await agent.tick()
  assert.equal(round?.accepted, 1)
  assert.match(round!.decision.note, /fallback:scheduler:sla-approaching/)
  await mineAt(w.env, '2')
  await agent.settle()
  const left = await w.env.balance(whale.address)
  assert.ok(left >= T && left < T + 21_000n * parseGwei('4'), '前提：剩余恰好落在 T 上方不到一笔手续费')

  const rejected: Record<string, number> = {}
  for (let i = 0; i < 20 && (await w.env.balance(whale.address)) >= T; i++) {
    await w.env.chain.increaseTime({ seconds: 120 })
    await mineAt(w.env, '2')
    for (const [code, n] of Object.entries((await agent.tick())?.rejected ?? {})) rejected[code] = (rejected[code] ?? 0) + n
    await mineAt(w.env, '2')
  }
  assert.ok((await w.env.balance(whale.address)) < T, '冷却一过就归集掉')
  assert.equal(rejected.BELOW_MINIMUM ?? 0, 0)
  assert.equal(rejected.RATE_LIMITED ?? 0, 0)
  await w.after(4)
  assert.deepEqual((await watchdog.check()).filter((a) => a.level === 'breach'), [])
})

test('R40-L3-1：看门狗开始计时的每一个原生币余额，签名机都受理归集；低于 T 一 wei 就不受理', async (t) => {
  const w = await world(t, FEES)
  for (const [i, extra] of [0n, 1n, 21_000n * parseGwei('1'), 21_000n * parseGwei('30')].entries()) {
    const user = await w.deposit(`edge-${i}`, 'native', T + extra)
    const amount = (T + extra).toString()
    await w.env.signer.propose(propose(w.env, user, 'native.transfer', { amount, ...bid('40', '1') }))
  }
  const short = await w.deposit('short', 'native', T - 1n)
  await assert.rejects(w.env.signer.propose(propose(w.env, short, 'native.transfer', { amount: (T - 1n).toString() })), { code: 'BELOW_MINIMUM' })
})

// ---- R40：诚实侧绝不误触发 ----

test('R40-L3-6（诚实 LLM）：大额分批归集，第二批赶上正常冷却不算降级，不提交明知会被拒的，也不锁定接管；冷却后由它自己归集完', async (t) => {
  const w = await world(t)
  await w.deposit('big', w.env.usd, USD('800'))
  await w.after(8.2)
  const agent = await w.agent(await honest(t))
  assert.equal(await calm(agent), 1)
  await w.env.chain.increaseTime({ seconds: 60 })
  await w.env.mine(CONFIRMATIONS + 1)
  const status = await agent.settle()
  assert.equal(status?.tokens.find((x) => x.address === w.env.usd)?.unverified, '0', '结案后立即看到释放的敞口')
  const round = await agent.decide(status!)
  assert.deepEqual([round.accepted, round.rejected, round.fallback], [0, {}, undefined])
  assert.doesNotMatch(round.decision.note, /fallback/)
  // 冷却一直写在观测里，随后几轮也不提它
  for (let i = 0; i < 4; i++) assert.equal(await calm(agent), 0)
  await w.after(0.4)
  assert.equal(await calm(agent), 1)
  await w.env.mine(CONFIRMATIONS)
  assert.equal(await w.env.tokenBalance(w.env.usd, w.env.cold.address), USD('800'))
})

test('R40-L3-6（诚实 LLM）：两个临近账户各按余额提案、合计超出敞口，后一个等一轮，不算降级', async (t) => {
  const w = await world(t)
  await w.deposit('a', w.env.usd, USD('400'))
  await w.deposit('b', w.env.usd, USD('400'))
  await w.after(8.5)
  const agent = await w.agent(await mockLlm(t, (o) => candidates(o).map(({ index, asset, balance }) => ({ index, asset, amount: balance }))))
  assert.equal(await calm(agent), 1)
  await w.env.mine(CONFIRMATIONS)
  await agent.settle()
  assert.equal(await calm(agent), 1)
})

test('R40-L3-6（攻击）：总说敞口不够只能宽限一轮，下一轮照样由确定性调度器归集', async (t) => {
  const w = await world(t)
  await w.deposit('small', w.env.usd, USD('110'))
  await w.deposit('small-2', w.env.usd, USD('110'))
  const victim = await w.deposit('victim', w.env.usd, USD('500'))
  await w.after(8.5)
  // 每轮只归集一个小户，再替 victim 提一份注定超出敞口的归集
  const agent = await w.agent(await mockLlm(t, (o) => {
    const [small, big] = [candidates(o).find((a) => a.index !== victim.index), waiting(o, victim.index, w.env.usd)]
    return [...(small ? [{ index: small.index, asset: small.asset, amount: small.balance }] : []), ...(big ? [{ index: big.index, asset: big.asset, amount: big.balance }] : [])]
  }))
  const [first, second] = [await agent.tick(), await agent.tick()]
  const swept = w.journal.operations().some((o) => w.journal.attempts(o.id)[0]?.proposal.index === victim.index)
  assert.ok(swept, JSON.stringify([first?.rejected, second?.decision.note]))
})

test('R40-L3-6（攻击）：用必然被拒的提案或补气的冷却，都不能让 victim 进入退避', async (t) => {
  const w = await world(t)
  const victim = await w.deposit('victim', w.env.usd, USD('400'))
  const gasless = await w.deposit('gasless', w.env.plain, PLAIN('400'))
  // 同一地址刚补过气：再提补气会撞冷却，归集却没有冷却
  const topUp = propose(w.env, gasless, 'gas.topUp', { amount: PLAIN('400').toString() })
  await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: (await w.env.signer.propose(topUp)).raw }))
  await w.env.mine(CONFIRMATIONS)
  assert.equal((await w.env.signer.settle(topUp.id)).status, 'settled')
  const agent = await w.agent(await mockLlm(t, () => [
    { index: victim.index, asset: w.env.usd, amount: USD('501').toString() }, { index: victim.index, asset: w.env.usd, amount: '1' },
    { index: gasless.index, asset: w.env.plain, amount: PLAIN('400').toString(), method: 'gas.topUp', destination: gasless.address },
  ]))
  const round = await agent.tick()
  assert.equal(round?.rejected.COOLDOWN, 1, '前提：补气撞上冷却')
  for (const [user, asset] of [[victim, w.env.usd], [gasless, w.env.plain]] as const) {
    assert.equal(w.journal.rejection(user.index, asset)?.retryAfter ?? 0, 0)
  }
})

for (const strategy of ['scheduler', 'naive'] as const) {
  test(`R40-L3-6（offline ${strategy}）：带余量的价不划算时，同一轮就按不留余量的价归集，不把自己判成降级`, async (t) => {
    // 100 枚值 0.01 ETH，手续费最多 0.0025 ETH：22 gwei 划算，27.25 gwei 不划算
    const w = await world(t, { ...FEES, minValueToCost: 4 }, { nativePerToken: '0.0001' })
    await w.deposit('thin', w.env.usd, USD('100'))
    await w.after(8.5)
    await mineAt(w.env, '21')
    await w.env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('21') })
    assert.equal(await calm(await w.agent(offline(strategy))), 1)
  })

  test(`R40-L3-6（offline ${strategy}）：怎样出价都不划算时按次数加倍退避，不报降级，也不耗尽提案配额；降价后归集`, async (t) => {
    const w = await world(t, { ...FEES, minValueToCost: 4 }, { nativePerToken: '0.0001' })
    await w.deposit('thin', w.env.usd, USD('100'))
    await w.after(8.5)
    const agent = await w.agent(offline(strategy))
    for (let i = 0; i < 40; i++) {
      await w.env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
      await w.env.mine(1)
      const round = await agent.tick()
      assert.equal(round?.fallback, undefined)
      assert.equal(round?.rejected.RATE_LIMITED ?? 0, 0)
    }
    await w.env.chain.increaseTime({ seconds: 1300 })
    await mineAt(w.env, '2')
    assert.equal(await calm(agent), 1)
  })
}

test('R40-L3-A3（攻击）：给临近 SLA 的地址补气，同时用不急的归集占满它随后要用的敞口，当轮武装接管', async (t) => {
  const w = await world(t)
  const near = await w.deposit('near', w.env.plain, PLAIN('400'))
  await w.after(8.5)
  const decoy = await w.deposit('decoy', w.env.plain, PLAIN('500'))
  await w.env.send(decoy.address, parseEther('0.05'))
  await w.env.mine(CONFIRMATIONS)
  const agent = await w.agent(await mockLlm(t, (o) => [near, decoy].flatMap(({ index }) => {
    const a = waiting(o, index, w.env.plain)
    return a ? [{ index, asset: a.asset, amount: a.balance }] : []
  })))
  const round = await agent.tick()
  assert.equal(round?.accepted, 2, '前提：一笔补气、一笔诱饵归集')
  assert.equal(round.fallback?.reason, 'sla-approaching')
})

// ---- R40：补气与归集不再轮流被拒 ----

for (const mode of ['scheduler', 'naive', 'fallback', '诚实 LLM'] as const) {
  test(`R40-L1-F4（${mode}）：只补得起不留余量的 gas 时，补气跟着降到同一个价，归集最终到账`, async (t) => {
    const env = await setup(t, { limits: { ...FEES, maxTopUp: '0.0005', maxTopUpPerAddressDaily: '0.0005' } })
    await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: compileSolidity(BYTE_LENGTH_ORACLE_SOL, 'ByteLengthOracle').runtime })
    await env.send(env.relayer, parseEther('1'))
    const user = env.user('ping-pong')
    await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
    await env.send(user.address, parseEther('0.00205'))
    await mineAt(env, '30')
    const engine = mode === '诚实 LLM' ? await mockLlm(t, (o) => candidates(o).map(({ index, asset }) => ({ index, asset }))) : offline(mode === 'fallback' ? 'idle' : mode)
    const journal = new Journal(join(env.paths.dir, 'ping.db'))
    t.after(() => journal.close())
    const agent = await AgentService.create(env.config, { engine, ...(mode === 'fallback' ? { fallback: 'scheduler' as const } : {}) }, env.store, journal)
    for (let i = 0; i < 10 && (await env.tokenBalance(env.plain, env.cold.address)) === 0n; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
      await agent.tick()
      await env.chain.increaseTime({ seconds: i === 0 ? 6 * 3600 : 1500 })
      await mineAt(env, '30', 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('100'))
  })
}

// ---- R41：冷却不是交还控制权的理由 ----

const FIXED_L1_ORACLE_SOL = `
pragma solidity ^0.8.20;
contract FixedL1Oracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.003 ether; }
    function getOperatorFee(uint256) external pure returns (uint256) { return 0; }
}`

const watchdogOf = (t: TestContext, w: World, index: number, asset: Address | 'native', threshold: bigint) => {
  const wd = new SlaWatchdog(connect(w.env.rpcUrl), {
    addresses: [{ index, address: w.env.book.address(index) }], assets: [{ asset, symbol: 'X', threshold }],
  }, join(w.env.paths.dir, 'watch.db'))
  t.after(() => wd.close())
  return wd
}

for (const asset of ['mUSD', 'ETH'] as const) {
  test(`R41-A1（${asset}）：失控 LLM 每次只归集一点点，再趁账户冷却时等接管自行解除：接管会一直守到清完，绝不违约`, async (t) => {
    const w = await world(t)
    const [id, amount, crumb, threshold] = asset === 'mUSD'
      ? [w.env.usd, USD('2000'), USD('100'), USD('100')] as const
      : ['native', parseEther('1'), parseEther('0.03'), parseEther('0.03')] as const
    const victim = await w.deposit('victim', id, amount)
    const watchdog = watchdogOf(t, w, victim.index, id, threshold)
    await watchdog.check()
    if (asset === 'mUSD') {
      await w.after(4)
      await w.deposit('traffic', w.env.usd, USD('10000'))
      await w.after(4.1)
    } else await w.after(8.1)
    const agent = await w.agent(await mockLlm(t, (o) => {
      const v = waiting(o, victim.index, id)
      return v ? [{ index: v.index, asset: id, amount: crumb.toString() }] : []
    }))
    const breaches = []
    const step = async (hours: number) => {
      await w.after(hours)
      await agent.tick()
      await w.env.mine(CONFIRMATIONS)
      await agent.settle()
    }
    for (let i = 0; i < 84 && breaches.length === 0; i++) {
      // 冷却期内恰好有别的充值进来，让接管找得到事做，趁机解除
      if (asset === 'ETH') {
        await step(0)
        await step(0.004)
        await w.deposit(`traffic-${i}`, w.env.usd, USD('150'))
        await step(0.004)
        await w.after(0.328)
        if (i >= 13) break
      } else await step(0.05)
      breaches.push(...(await watchdog.check()).filter((a) => a.level === 'breach'))
    }
    assert.deepEqual(breaches, [])
    const left = asset === 'mUSD' ? await w.env.tokenBalance(w.env.usd, victim.address) : await w.env.balance(victim.address)
    assert.ok(left < threshold, `还剩 ${left}`)
  })
}

test('R41-A1：刚归集过的账户在观测里就写明何时冷却结束，不必等被拒才知道', async (t) => {
  const w = await world(t)
  const user = await w.deposit('u', w.env.usd, USD('800'))
  const agent = await w.agent(offline('scheduler'))
  await w.after(0.1)
  assert.equal((await agent.tick())!.accepted, 1)
  await w.env.mine(CONFIRMATIONS)
  await agent.settle()
  const round = await agent.tick()
  const view = round!.observation.accounts.find((a) => a.index === user.index)!
  assert.equal(view.busy, false)
  assert.ok(Date.parse(view.retryAfter!) > Date.parse(round!.observation.now))
  assert.deepEqual([round!.accepted, round!.rejected], [0, {}], '不再提交明知会被拒的归集')
})

test('R41-A2：确定性调度器一轮里有 17 个以上临近 SLA 的账户，全部提交，不触发降级', async (t) => {
  const w = await world(t)
  for (let i = 0; i < 20; i++) await w.env.send(w.env.user(`u${i}`).address, parseEther('0.05'))
  await w.after(8.5)
  assert.equal(await calm(await w.agent(offline('scheduler'))), 20)
})

test('R41-A2：确定性调度器带着冷却、不划算与多个临近账户连续运转，从不误报降级，也从不撞上提案限频，最终全部归集', async (t) => {
  const w = await world(t, { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', minValueToCost: 4 }, { nativePerToken: '0.0001' })
  for (const [name, amount] of [['big0', '800'], ['big1', '800'], ['thin', '100']] as const) await w.deposit(name, w.env.usd, USD(amount))
  await w.after(8.2)
  await mineAt(w.env, '30')
  const agent = await w.agent(offline('scheduler'))
  for (const [gwei, seconds] of [...Array(8).fill(['30', 120]), ...Array(8).fill(['2', 300])] as [string, number][]) {
    await w.env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
    const round = await agent.tick()
    assert.equal(round!.fallback, undefined, round!.decision.note)
    assert.equal(round!.rejected.RATE_LIMITED, undefined)
    await w.env.chain.increaseTime({ seconds })
    await mineAt(w.env, gwei, CONFIRMATIONS)
  }
  assert.equal(await w.env.tokenBalance(w.env.usd, w.env.cold.address), USD('1700'))
})

test('R41-A3（OP Stack）：LLM 算好让 L1 费用的预留退回之后余额仍不低于 T，照样判出并接管', async (t) => {
  const w = await world(t, { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' })
  await w.env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: compileSolidity(FIXED_L1_ORACLE_SOL, 'FixedL1Oracle').runtime })
  const whale = await w.deposit('whale', 'native', parseEther('1'))
  await w.after(8.5)
  await mineAt(w.env, '2')
  const agent = await w.agent(await mockLlm(t, (o) => {
    const a = waiting(o, whale.index, 'native')
    return a ? [{ index: a.index, asset: 'native', amount: (BigInt(a.balance) - parseEther('0.0295')).toString(), maxFeeGwei: 3, tipGwei: 1 }] : []
  }))
  assert.equal((await agent.tick())!.fallback?.reason, 'sla-approaching')
})

test('R41-A3：同一地址两种代币都临近 SLA，LLM 只给其中一种补气，又让不急的账户占满另一种的敞口，照样判出并接管', async (t) => {
  const w = await world(t)
  const near = await w.deposit('near', w.env.plain, PLAIN('400'))
  await w.deposit('near', w.env.usd, USD('400'))
  await w.after(8.5)
  const decoy = await w.deposit('decoy', w.env.usd, USD('500'))
  const agent = await w.agent(await mockLlm(t, (o) => {
    const [a, d] = [waiting(o, near.index, w.env.plain), waiting(o, decoy.index, w.env.usd)]
    return [a, d].flatMap((x) => (x ? [{ index: x.index, asset: x.asset, amount: x.balance }] : []))
  }))
  const round = await agent.tick()
  assert.equal(round!.accepted, 2)
  assert.equal(round!.fallback?.reason, 'sla-approaching')
})
