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

test('用例 6b：rebase 改变余额后，按过期余额提交的提案被拒，按真实余额可以归集', async (t) => {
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
  await signAndMine(world, plainSweep(world, 1, { amount: PLAIN('300').toString() }))
  assert.equal(await env.tokenBalance(env.plain, world.users[1]!.address), 0n)
  assert.equal(await paused(world, env.plain), false)
})
