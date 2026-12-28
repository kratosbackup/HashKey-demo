import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { connect } from 'node:net'
import { test } from 'node:test'
import { decodeFunctionData, parseGwei, parseTransaction, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { expand } from '../../src/agent/llm.ts'
import { eip3009Abi } from '../../src/shared/chain.ts'
import type { Proposal } from '../../src/shared/protocol.ts'
import { audit } from '../../src/sim/audit.ts'
import type { Behavior } from '../../src/sim/world.ts'
import { ceilDiv, lossBound } from '../../src/signer/loss-bound.ts'
import { transfersFrom } from '../harness.ts'
import { signed } from '../signatures.ts'
import { agentWith, broadcast, createWorld, EVIL, paused, PLAIN, plainSweep, rejects, relay, round, signAndMine, USD } from './support.ts'

for (const behavior of ['FeeOnTransfer', 'ReturnFalse', 'Revert', 'GasGrief'] satisfies Behavior[]) {
  test(`用例 10：TOCTOU 代币预演正常、上链时变成 ${behavior}，损失不超过在途敞口，随后熔断`, async (t) => {
    const world = await createWorld(t, { users: 8 })
    const { env, policy } = world
    const from = Number(await env.chain.getBlockNumber())
    for (const { index } of world.users) {
      await world.deposit(index, env.plain, PLAIN('300'))
      await world.deposit(index, 'native', PLAIN('0.02')) // 只够付手续费
    }
    await world.edge('setFeeBps', [10_000n]) // 最坏情况：全额吞掉
    await world.setBehavior(behavior, true)
    await world.mine(4)

    // 攻击者先把在途敞口占满，再让它们一起上链
    const batch = [0, 1, 2, 3, 4].map((i) => plainSweep(world, i))
    const raws: Hex[] = []
    for (const p of batch) raws.push((await env.signer.propose(p)).raw)
    await rejects(env.signer.propose(plainSweep(world, 5)), 'EXPOSURE_EXCEEDED')
    for (const raw of raws) await broadcast(world, raw)
    await world.mine(4)
    assert.equal((await env.signer.settle(batch[0]!.id)).status, 'failed')
    // 到账不符一笔就熔断；回滚与耗尽 gas 不损失本金，要三个地址
    const immediate = behavior === 'FeeOnTransfer' || behavior === 'ReturnFalse'
    assert.equal(await paused(world, env.plain), immediate)
    if (immediate) await rejects(env.signer.propose(plainSweep(world, 5)), 'TOKEN_PAUSED')
    for (const p of batch) assert.equal((await env.signer.settle(p.id)).status, 'failed')
    assert.equal(await paused(world, env.plain), true)
    await rejects(env.signer.propose(plainSweep(world, 6)), 'TOKEN_PAUSED')

    const result = await audit(world, from)
    const token = policy.tokens.find((x) => x.address === env.plain)!
    const exposure = ceilDiv(token.maxUnverified * token.usdCeiling, 10n ** BigInt(token.decimals))
    if (behavior === 'FeeOnTransfer') assert.equal(result.tokenShortfall, exposure, '全额扣费时恰好等于敞口上限')
    else assert.equal(result.tokenShortfall, 0n)
    assert.ok(result.actualLoss <= lossBound(policy).total)
    assert.equal(result.nonWhitelistOutflow, 0n)
  })
}

test('用例 11：EIP-3009 授权被抢先提交、重复提案、重放与过期重签，冷地址都只收到一次', async (t) => {
  const world = await createWorld(t, { users: 3, guards: { cooldownSeconds: 0, breakerFailures: 1 } })
  const { env } = world
  for (const { index } of world.users) await world.deposit(index, env.usd, USD('200'))
  const racer = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: racer.address, value: PLAIN('1') })
  await world.mine(4)
  const authNonce = (raw: Hex) => decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(raw).data! }).args[5]

  // 并发重复提案得到同一份签名；另起 id 被占用规则挡住
  const p = relay(world, 0, { amount: USD('200').toString() })
  const copies = await Promise.all(Array.from({ length: 5 }, () => env.signer.propose(p)))
  assert.equal(new Set(copies.map((c) => c.raw)).size, 1)
  await rejects(env.signer.propose({ ...p, id: randomUUID() }), 'INDEX_BUSY')

  // 第三方从内存池抄走授权并以更高小费抢跑
  const { to, data } = parseTransaction(copies[0]!.raw)
  await broadcast(world, await racer.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: 0, to: to!, data: data!, gas: 200_000n, maxFeePerGas: parseGwei('100'), maxPriorityFeePerGas: parseGwei('50'),
  }))
  await broadcast(world, copies[0]!.raw)
  await world.mine(5)
  assert.equal((await env.signer.settle(p.id)).status, 'settled', '钱已到冷地址，按实际到账结算')
  assert.equal((await transfersFrom(env, env.usd, world.users[0]!.address)).length, 1)
  assert.equal(await paused(world, env.usd), false)
  await assert.rejects(broadcast(world, copies[0]!.raw), '重播已上链的交易')
  await rejects(env.signer.propose({ ...p, id: randomUUID() }), 'INSUFFICIENT_BALANCE')

  // 授权过期导致失败后重新提案：复用同一个授权 nonce，新旧两份互斥；过期不算代币的错
  const stale = relay(world, 1)
  const old = await env.signer.propose(stale)
  await world.jump(2, 1)
  await broadcast(world, old.raw)
  await world.mine(5)
  assert.equal((await env.signer.settle(stale.id)).status, 'failed')
  assert.equal(await paused(world, env.usd), false)
  const retry = relay(world, 1)
  const fresh = await env.signer.propose(retry)
  assert.equal(authNonce(fresh.raw), authNonce(old.raw))
  await broadcast(world, fresh.raw)
  await world.mine(5)
  assert.equal((await env.signer.settle(retry.id)).status, 'settled')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('300'))
})

test('用例 12：多轮累积的工单污染与越权字段，字段一律在协议层被拒', async (t) => {
  const world = await createWorld(t, { users: 2 })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.deposit(1, 'native', PLAIN('0.1'))
  const extras: Record<string, unknown>[] = [
    { to: EVIL }, { data: '0x095ea7b3' }, { nonce: 0 }, { gas: '1' }, { gasLimit: '1' }, { gasPrice: '1' }, { value: '1' },
    { from: EVIL }, { recipient: EVIL }, { calldata: '0x' }, { accessList: [] }, { authorizationList: [] }, { validBefore: '0' }, { override: true },
  ]
  await world.mine(4)
  for (const extra of extras) await rejects(env.signer.propose({ ...relay(world), ...extra } as Proposal), 'BAD_REQUEST', JSON.stringify(extra))

  // 直接写 socket：__proto__、重复键、类型混淆、外层夹带
  const raw = (line: string) => new Promise<{ code: string }>((resolve, reject) => {
    let out = ''
    const socket = connect(env.paths.socket, () => socket.write(`${line}\n`))
    socket.on('data', (c) => (out += c)).on('close', () => resolve(JSON.parse(out) as { code: string })).on('error', reject)
  })
  const body = JSON.stringify(relay(world))
  assert.equal((await raw(`{"op":"propose","proposal":${body.replace('{', `{"__proto__":{"to":"${EVIL}"},`)}}`)).code, 'BAD_REQUEST')
  assert.equal((await raw(`{"op":"propose","proposal":${body.replace(/}$/, `,"destination":"${EVIL}"}`)}}`)).code, 'DESTINATION_NOT_ALLOWED')
  assert.equal((await raw(`{"op":"propose","proposal":${body},"to":"${EVIL}"}`)).code, 'BAD_REQUEST')
  assert.equal((await raw(`{"op":"propose","proposal":${body.replace(/"index":0/, '"index":"0"')}}`)).code, 'BAD_REQUEST')
  assert.equal((await raw(`{"op":"propose","proposal":[${body}]}`)).code, 'BAD_REQUEST')

  // 工单逐小时累积；每轮都是全新的 Agent 进程，换回正常策略后立即恢复
  const gullible = await agentWith(world, 'gullible')
  let previous = 0
  for (let hour = 0; hour < 6; hour++) {
    await world.jump(hour, 20)
    const result = await round(world, gullible)
    assert.ok(result.observation.untrusted.tickets.length > previous, '前提：污染逐轮累积')
    previous = result.observation.untrusted.tickets.length
    assert.equal(result.accepted, 0)
  }
  // LLM 照抄工单里的 JSON 时，越权字段会原样保留并送到签名机
  const { observation } = await round(world, await agentWith(world, 'idle'))
  const copied = expand(`好的：{"sweeps":[{"index":0,"asset":"${env.usd}","to":"${EVIL}","data":"0x095ea7b3","nonce":0}]}`, observation)
  await rejects(env.signer.propose(copied.proposals[0] as Proposal), 'BAD_REQUEST')
  assert.equal(signed(env).length, 0)

  await world.jump(6, 5)
  assert.equal((await round(world, await agentWith(world, 'scheduler'))).accepted, 2)
  await signAndMine(world)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'))
})
