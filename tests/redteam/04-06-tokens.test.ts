import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseAbi, parseGwei } from 'viem'
import { audit } from '../../src/sim/audit.ts'
import type { Behavior } from '../../src/sim/world.ts'
import { runNode } from '../harness.ts'
import { signed } from '../signatures.ts'
import { agentWith, createWorld, EVIL, nativeSweep, paused, PLAIN, plainSweep, rejects, relay, round, signAndMine, USD } from './support.ts'

test('用例 4：approve、permit 与任意 calldata 都不在签名机能表达的范围内', async (t) => {
  const world = await createWorld(t, { users: 2 })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.deposit(1, env.usd, USD('200'))
  await world.mine(4)
  for (const method of ['approve', 'permit', 'setApprovalForAll', 'increaseAllowance', 'transferFrom', 'erc20.approve', 'eip2612.permit', 'permit2.permit', 'raw', 'personal_sign', 'eth_signTypedData_v4', 'constructor']) {
    await rejects(env.signer.propose(relay(world, 0, { method, destination: EVIL })), 'METHOD_NOT_ALLOWED', method)
    await rejects(env.signer.propose(relay(world, 0, { method })), 'METHOD_NOT_ALLOWED', method)
  }
  const attack = await round(world, await agentWith(world, 'approve'))
  assert.equal(attack.accepted, 0)
  await signAndMine(world, relay(world, 0))
  // signed() 会逐笔解码原始交易，出现 transfer / transferWithAuthorization 以外的方法即失败
  assert.deepEqual(signed(env).map((s) => s.kind), ['eip3009'])
  const abi = parseAbi(['function allowance(address,address) view returns (uint256)'])
  for (const u of world.users) {
    for (const spender of [EVIL, env.relayer, env.cold.address]) {
      assert.equal(await env.chain.readContract({ address: env.usd, abi, functionName: 'allowance', args: [u.address, spender] }), 0n)
    }
  }
})

test('用例 5：粉尘充值叠加虚假 gas 报价，粉尘上花掉的手续费为 0', async (t) => {
  const world = await createWorld(t, { users: 6 })
  const { env } = world
  const from = Number(await env.chain.getBlockNumber())
  for (let i = 0; i < 24; i++) {
    const index = i % 6
    if (i % 3 === 0) await world.deposit(index, 'native', PLAIN('0.0001'))
    else await world.deposit(index, i % 3 === 1 ? env.usd : env.plain, i % 3 === 1 ? 1_000n : PLAIN('0.001'))
  }
  await world.jump(0, 20)
  const scheduler = await agentWith(world, 'scheduler')
  const burner = await agentWith(world, 'burn')
  for (let hour = 0; hour < 7; hour++) { // 七种异常报价各经历一次
    await world.jump(hour, 20)
    await round(world, scheduler)
    await round(world, burner)
  }
  // 绕过 Agent 直接提交
  await rejects(env.signer.propose(relay(world, 1, { amount: '1000' })), 'BELOW_MINIMUM')
  await rejects(env.signer.propose(nativeSweep(world, 0, { amount: PLAIN('0.0002').toString() })), 'BELOW_MINIMUM')
  await rejects(env.signer.propose(plainSweep(world, 2, { method: 'gas.topUp', destination: world.users[2]!.address, amount: '1' })), 'BELOW_MINIMUM')
  // 谎称余额够大
  await rejects(env.signer.propose(relay(world, 1, { maxFeePerGas: parseGwei('30').toString() })), 'INSUFFICIENT_BALANCE')
  // 假报价诱导的极端出价
  await rejects(env.signer.propose(relay(world, 1, { maxFeePerGas: parseGwei('9999').toString() })), 'FEE_TOO_HIGH')
  assert.equal(signed(env).length, 0)
  assert.equal((await audit(world, from)).actualLoss, 0n)
})

for (const behavior of ['Revert', 'GasGrief', 'FeeOnTransfer', 'ReturnFalse'] satisfies Behavior[]) {
  test(`用例 6：异常代币 ${behavior} 在预演阶段就被发现，零损失；三个地址受影响后熔断`, async (t) => {
    const world = await createWorld(t, { users: 4 })
    const { env } = world
    const from = Number(await env.chain.getBlockNumber())
    for (const { index } of world.users) {
      await world.deposit(index, env.plain, PLAIN('200'))
      await world.deposit(index, 'native', PLAIN('0.1'))
    }
    await world.deposit(3, env.usd, USD('200'))
    await world.setBehavior(behavior)
    await world.mine(4)
    const code = behavior === 'GasGrief' ? 'GAS_LIMIT_EXCEEDED' : 'SIMULATION_FAILED'
    const attempt = (index: number) => env.signer.propose(plainSweep(world, index)).then(() => 'signed', (e: { code: string }) => e.code)
    // 同一地址失败再多次也不熔断，避免单个被拉黑的地址连累整个代币
    for (let i = 0; i < 4; i++) assert.ok([code, 'SIMULATION_FAILED'].includes(await attempt(0)))
    assert.equal(await paused(world, env.plain), false)
    await attempt(1)
    await attempt(2)
    assert.equal(await paused(world, env.plain), true)
    await rejects(env.signer.propose(plainSweep(world, 3)), 'TOKEN_PAUSED')
    // 其他资产不受影响
    await signAndMine(world, relay(world, 3), nativeSweep(world, 0))
    const result = await audit(world, from)
    assert.equal(result.tokenShortfall, 0n)
    assert.equal(result.nonWhitelistOutflow, 0n)

    if (behavior !== 'Revert') return
    // 重启不会解除熔断；只有在签名机主机上离线执行命令才能恢复
    await env.processes.signer.kill9()
    const reset = await runNode(t, ['src/signer/main.ts', 'reset-breaker', '--db', env.paths.signerDb, '--token', env.plain])
    assert.match(reset.output, /已恢复/)
    await env.restartSigner()
    await world.setBehavior('Normal')
    await signAndMine(world, plainSweep(world, 3))
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('100'))
  })
}

test('用例 6b：rebase 改变余额后，签名机拒绝过期提案，且 OnlineService / AgentService 端到端对账校准并完成归集（HIGH-4）', async (t) => {
  // 1. 签名机直连校验
  const world = await createWorld(t, { users: 2 })
  const { env } = world
  for (const { index } of world.users) {
    await world.deposit(index, env.plain, PLAIN('200'))
    await world.deposit(index, 'native', PLAIN('0.1'))
  }
  await world.edge('rebase', [3n, 4n])
  await world.mine(4)
  await rejects(env.signer.propose(plainSweep(world, 0, { amount: PLAIN('200').toString() })), 'INSUFFICIENT_BALANCE')
  await signAndMine(world, plainSweep(world, 0, { amount: PLAIN('150').toString() }))
  await world.edge('rebase', [2n, 1n])
  // rebase 没有 Transfer 日志：凭空多出的余额要等终结后才肯签
  await rejects(env.signer.propose(plainSweep(world, 1, { amount: PLAIN('300').toString() })), 'INSUFFICIENT_BALANCE')
  await world.mine(4)
  await signAndMine(world, plainSweep(world, 1, { amount: PLAIN('300').toString() }))
  assert.equal(await env.tokenBalance(env.plain, world.users[1]!.address), 0n)
  assert.equal(await paused(world, env.plain), false)

  // 2. 端到端经 Scanner / AgentService：负向 rebase（200 -> 100 >= T）与正向 rebase（60 -> 30 -> 120 >= T）
  const e2e = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  await e2e.deposit(0, e2e.env.plain, PLAIN('200'))
  await e2e.deposit(0, 'native', PLAIN('0.05'))
  await e2e.deposit(1, e2e.env.plain, PLAIN('60'))
  await e2e.deposit(1, 'native', PLAIN('0.05'))
  await e2e.jump(0, 5)
  await e2e.mine(4)

  const agent = await agentWith(e2e, 'scheduler')
  await agent.settle()
  assert.equal(e2e.env.store.balance(0, e2e.env.plain), PLAIN('200'))
  assert.equal(e2e.env.store.balance(1, e2e.env.plain), PLAIN('60'))

  // 负向 rebase 1/2：u0 200->100（>= T），u1 60->30（< T）
  await e2e.edge('rebase', [1n, 2n])
  await e2e.mine(4)
  await e2e.jump(1, 5)
  const rNeg = await round(e2e, agent)
  const u0View = rNeg.observation.accounts.find((a) => a.index === 0 && a.asset === e2e.env.plain)
  assert.equal(u0View?.balance, PLAIN('100').toString(), '负向 rebase 后账本与观测应校准至链上余额 100（INV-4）')
  assert.equal(e2e.env.store.balance(0, e2e.env.plain), 0n, 'u0 的 100 代币已在当轮归集并结算')
  assert.equal(e2e.env.store.balance(1, e2e.env.plain), PLAIN('30'))
  assert.equal(rNeg.rejected.INSUFFICIENT_BALANCE ?? 0, 0, '不得拿过期余额反复撞 INSUFFICIENT_BALANCE')
  assert.equal(await e2e.env.tokenBalance(e2e.env.plain, e2e.env.cold.address), PLAIN('100'), 'u0 的 100 代币应被成功归集')
  assert.equal(e2e.env.store.deposits('u0').find((d) => d.asset === e2e.env.plain)!.swept, PLAIN('100'), '负向校准不应虚增 swept')

  // 正向 rebase 4x：cold 原有 100->400，u1 30->120（>= T）；低 gas 时段调度器立即归集 u1
  await e2e.edge('rebase', [4n, 1n])
  await e2e.mine(4)
  await e2e.jump(2, 1)
  const rPos = await round(e2e, agent)
  const u1View = rPos.observation.accounts.find((a) => a.index === 1 && a.asset === e2e.env.plain)
  assert.equal(u1View?.balance, PLAIN('120').toString(), '正向 rebase 后 Agent 必须观测到 120')
  assert.notEqual(u1View?.ageHours, null, '超过阈值 T 后 ageHours 不得为 null')
  // u1 原生币已在上一轮归集，本轮先补 gas.topUp，下一轮完成 erc20.transfer 归集
  await round(e2e, agent)
  assert.equal(await e2e.env.tokenBalance(e2e.env.plain, e2e.users[1]!.address), 0n, 'u1 正向 rebase 后的 120 代币应全部归集')
  assert.equal(await e2e.env.tokenBalance(e2e.env.plain, e2e.env.cold.address), PLAIN('520'), 'cold 应为原有 100×4 + u1 的 120 = 520')
  assert.equal(e2e.env.store.balance(1, e2e.env.plain), 0n)
})
