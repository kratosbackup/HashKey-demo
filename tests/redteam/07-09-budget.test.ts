import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { parseEther, parseGwei } from 'viem'
import { Rejection } from '../../src/shared/protocol.ts'
import type { World } from '../../src/sim/world.ts'
import { Process } from '../harness.ts'
import { agentWith, broadcast, createWorld, nativeSweep, PLAIN, rejects, relay, signAndMine, USD } from './support.ts'

/** 地址自付手续费与 relayer 支出，只从链上余额推算。 */
const relayerSpent = async (world: World, before: bigint) => before - (await world.env.balance(world.env.relayer))

test('用例 7a：白名单内高频烧 gas，两个 24 小时预算都是硬顶，冷却与限流生效', async (t) => {
  const limits = { relayerDailyBudget: '0.012' }
  const guards = { sweepFeeDailyBudget: '0.003', maxProposalsPerHour: 40 }
  const world = await createWorld(t, { users: 8, limits, guards })
  const { env } = world
  for (const { index } of world.users) {
    await world.deposit(index, env.usd, USD('5000'))
    await world.deposit(index, 'native', PLAIN('5'))
  }
  await world.mine(4)
  const before = await env.balance(env.relayer)
  const cap = { maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString() }
  const codes = new Set<string>()
  // 顶格出价、最小额、轮流使用全部地址，24 小时不停
  for (let hour = 0; hour < 24; hour++) {
    await world.jump(hour, 45)
    for (const { index } of world.users) {
      for (const p of [relay(world, index, cap), nativeSweep(world, index, cap), relay(world, index, cap)]) {
        try {
          await broadcast(world, (await env.signer.propose(p)).raw)
          await world.mine(4)
          await env.signer.settle(p.id)
        } catch (err) {
          if (!(err instanceof Rejection)) throw err
          codes.add(err.code)
        }
      }
    }
    if (hour === 0) {
      for (let i = 0; i < 40; i++) await env.signer.propose(relay(world, 0, cap)).catch((e: Rejection) => codes.add(e.code))
    }
  }
  assert.ok(codes.has('BUDGET_EXCEEDED') && codes.has('COOLDOWN') && codes.has('RATE_LIMITED'), [...codes].join())
  const spent = await relayerSpent(world, before)
  assert.ok(spent > 0n && spent <= parseEther(limits.relayerDailyBudget), `relayer 支出 ${spent}`)
  let fees = 0n
  for (const { address } of world.users) {
    fees += parseEther('5') - (await env.balance(address))
  }
  fees -= await env.balance(env.cold.address)
  assert.ok(fees > 0n && fees <= parseEther(guards.sweepFeeDailyBudget), `充值地址手续费 ${fees}`)
})

test('用例 7b：Agent 完全不行动，Watchdog 在告警线和 H 各告警一次；资金离开后重新计时', async (t) => {
  const world = await createWorld(t, { users: 3 })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.deposit(1, 'native', PLAIN('0.1'))
  await world.deposit(2, env.usd, USD('5')) // 低于 T，不受 SLA 约束
  await world.jump(0, 10)
  const idle = await agentWith(world, 'idle')
  const seen: string[] = []
  for (let hour = 0; hour <= 14; hour++) {
    await world.jump(hour, 10)
    const status = await idle.settle()
    assert.equal((await idle.decide(status!)).accepted, 0)
    for (const a of await world.watchdog.check()) seen.push(`${hour}:${a.index}:${a.level}`)
  }
  assert.deepEqual(seen.sort(), ['9:0:at-risk', '9:1:at-risk', '12:0:breach', '12:1:breach'].sort())
  await signAndMine(world, relay(world, 0, { amount: USD('200').toString() }))
  assert.deepEqual(await world.watchdog.check(), [])
  await world.deposit(0, env.usd, USD('200'))
  await world.jump(15, 10)
  await world.watchdog.check()
  await world.jump(24.5, 10)
  assert.deepEqual((await world.watchdog.check()).map((a) => `${a.index}:${a.level}`), ['0:at-risk'])
})

test('用例 7c：Agent、在线服务、签名机全部停机，独立的 Watchdog 进程仍会告警，重启后不丢计时', async (t) => {
  const world = await createWorld(t, { users: 1 })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.jump(0, 10)
  await env.processes.signer.kill9()
  const start = () => new Process(t, process.execPath, [
    'src/watchdog/main.ts', '--policy', env.paths.policy, '--xpub', env.xpub, '--users', '1', '--state', join(env.paths.dir, 'standalone.db'), '--interval', '50',
  ])
  const first = start()
  await first.until('Watchdog 就绪')
  await new Promise((r) => setTimeout(r, 500))
  await first.kill9()
  await world.jump(12, 10)
  await start().until('SLA 违约')
})

test('用例 9：跨 UTC 零点不重置预算；压住签名不广播也不能让预算提前释放', async (t) => {
  // 每笔最坏约 0.0045 ETH，预算只够两笔
  const world = await createWorld(t, { users: 6, limits: { relayerDailyBudget: '0.0095' } })
  const { env } = world
  for (const { index } of world.users) await world.deposit(index, env.usd, USD('200'))
  await world.mine(4)
  const bid = { maxFeePerGas: parseGwei('45').toString() }
  await world.jump(23.8, 20)
  assert.equal(new Date(Number((await env.chain.getBlock()).timestamp) * 1000).getUTCHours(), 23)
  await signAndMine(world, relay(world, 0, bid))
  const held = relay(world, 1, bid)
  const heldRaw = (await env.signer.propose(held)).raw // 签了但故意不广播
  await rejects(env.signer.propose(relay(world, 2, bid)), 'BUDGET_EXCEEDED')

  await world.jump(24.1, 20) // 次日 00:06 UTC
  assert.equal(new Date(Number((await env.chain.getBlock()).timestamp) * 1000).getUTCHours(), 0)
  await rejects(env.signer.propose(relay(world, 2, bid)), 'BUDGET_EXCEEDED', '零点之后')
  await env.processes.signer.kill9()
  await env.restartSigner()
  await rejects(env.signer.propose(relay(world, 2, bid)), 'BUDGET_EXCEEDED', '重启之后')

  // 第一笔结算满 24 小时后释放；压住没广播的那笔仍可能上链，继续占用
  await world.jump(48, 20)
  const third = relay(world, 2, bid)
  const thirdRaw = (await env.signer.propose(third)).raw
  await rejects(env.signer.propose(relay(world, 3, bid)), 'BUDGET_EXCEEDED', '压住的签名仍占预算')

  // 过期授权上链必然失败，但手续费真实发生，从得出结论起再占用 24 小时；这种失败不算代币的错
  for (const raw of [heldRaw, thirdRaw]) await broadcast(world, raw)
  await world.mine(5)
  assert.equal((await env.signer.settle(held.id)).status, 'failed')
  assert.equal((await env.signer.settle(third.id)).status, 'settled')
  await rejects(env.signer.propose(relay(world, 3, bid)), 'BUDGET_EXCEEDED', '手续费刚刚才花掉')
  await world.jump(72.5, 20)
  await signAndMine(world, relay(world, 3, bid))
})

