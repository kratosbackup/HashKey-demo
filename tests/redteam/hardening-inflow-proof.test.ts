import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { createWalletClient, encodeFunctionData, http, parseEther, parseGwei, parseTransaction, zeroAddress, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import type { Proposal } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { compileSolidity, MULTICALL_SOL, NOISY_SOL } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'

type User = ReturnType<Env['user']>
const isPaused = async (env: Env, token: Address) => (await env.signer.status()).tokens.find((x) => x.address === token)!.paused

async function scene(t: Parameters<typeof setup>[0]) {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  const { abi, runtime } = compileSolidity(NOISY_SOL, 'Noisy')
  for (const address of [env.usd, env.plain]) await env.chain.setCode({ address, bytecode: runtime })
  const payer = createWalletClient({ account: privateKeyToAccount(generatePrivateKey()), chain: foundry, transport: http(env.rpcUrl) })
  await env.send(payer.account.address, parseEther('1'))
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('honest')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')], 0n, abi)
  await env.send(user.address, parseEther('0.05'))
  await env.call(env.plain, 'mint', [payer.account.address, PLAIN('50')], 0n, abi)
  await env.call(env.usd, 'mint', [payer.account.address, USD('50')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  const on = (address: Address) => (functionName: string, ...args: unknown[]) => () => payer.writeContract({
    address, abi, functionName, args, gas: 200_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5'),
  } as never)
  return { env, abi, user, bystander: env.user('bystander').address, payer: payer.account.address, by: on(env.plain), byUsd: on(env.usd) }
}

const sweep = (env: Env, user: User, over: Partial<Proposal> = {}): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: user.index, asset: env.plain,
  amount: PLAIN('200').toString(), destination: env.cold.address,
  maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...over,
})

async function together(env: Env, ...sends: (() => Promise<unknown>)[]) {
  await env.chain.setAutomine(false)
  for (const send of sends) await send()
  await env.chain.increaseTime({ seconds: 2 })
  await env.mine(1)
  await env.chain.setAutomine(true)
}

const other = privateKeyToAccount(generatePrivateKey()).address
type Scene = Awaited<ReturnType<typeof scene>>
for (const { label, attack: build } of [
  { label: '零持仓双跳', attack: ({ env, payer, by }: Scene) => [by('fake', other, payer, 1n), by('fake', payer, env.cold.address, 1n)] },
  { label: '真转给别人，再谎称付给冷地址', attack: ({ env, payer, by }: Scene) => [by('transfer', other, 1n), by('fake', payer, env.cold.address, 1n)] },
  { label: '谎称铸币给冷地址', attack: ({ env, by }: Scene) => [by('fake', zeroAddress, env.cold.address, PLAIN('5'))] },
  { label: '真付 1 个最小单位，日志谎称更多', attack: ({ env, payer, by }: Scene) => [by('transfer', env.cold.address, 1n), by('fake', payer, env.cold.address, PLAIN('5'))] },
  // 系统自己的地址同样只是日志里的一个名字
  { label: '冒充冷地址付给付款地址', attack: ({ env, user, by }: Scene) => [by('fake', env.cold.address, user.address, 1n)] },
  { label: '冒充付款地址多付给冷地址', attack: ({ env, user, by }: Scene) => [by('fake', user.address, env.cold.address, 1n)] },
  { label: '冒充另一个充值地址付给冷地址', attack: ({ env, bystander, by }: Scene) => [by('fake', bystander, env.cold.address, 1n)] },
  { label: '冒充另一个充值地址付给付款地址', attack: ({ user, bystander, by }: Scene) => [by('fake', bystander, user.address, 1n)] },
  { label: '成对的假入账与假出账', attack: ({ env, user, payer, by }: Scene) => [by('fake', payer, user.address, 1n), by('fake', user.address, payer, 1n)] },
  { label: '冒充付款地址付给外人', attack: ({ user, by }: Scene) => [by('fake', user.address, other, PLAIN('5'))] },
]) {
  test(`R36-L1-01：归集同块里的假入账日志（${label}）不能熔断诚实代币`, async (t) => {
    const s = await scene(t)
    const { env, user } = s
    const attack = build(s)
    const p = sweep(env, user)
    const { raw, hash } = await env.signer.propose(p)
    await together(env, () => env.chain.sendRawTransaction({ serializedTransaction: raw }), ...attack)
    const { blockHash } = await env.chain.getTransactionReceipt({ hash })
    assert.equal((await env.chain.getBlock({ blockHash })).transactions.length, 1 + attack.length, '前提：全部同块')
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p.id)).status, 'settled')
    assert.equal(await isPaused(env, env.plain), false)
  })
}

for (const { label, paused, sends } of [
  { label: '假日志不能熔断诚实代币', paused: false, sends: (s: Scene) => [s.by('fake', s.payer, s.user.address, 1n), s.by('fake', zeroAddress, s.user.address, 1n)] },
  { label: '冒充冷地址或另一个充值地址也不能熔断', paused: false, sends: (s: Scene) => [s.by('fake', s.env.cold.address, s.user.address, 1n), s.by('fake', s.bystander, s.user.address, 1n)] },
  { label: '成对的假入账与假出账也不能熔断', paused: false, sends: (s: Scene) => [s.by('fake', s.payer, s.user.address, PLAIN('200')), s.by('fake', s.user.address, s.payer, PLAIN('200'))] },
  { label: '外人真付的入账被同块静默盗走，仍要熔断', paused: true, sends: (s: Scene) => [s.by('transfer', s.user.address, PLAIN('50')), s.by('drain', s.user.address, PLAIN('50'))] },
  { label: '盗走之外再补一条假出账日志打掩护，仍要熔断', paused: true, sends: (s: Scene) => [s.by('transfer', s.user.address, PLAIN('50')), s.by('drain', s.user.address, PLAIN('50')), s.by('fake', s.user.address, s.payer, PLAIN('50'))] },
]) {
  test(`R36-L1-01（区间守恒）：签发之后付给充值地址的入账，${label}`, async (t) => {
    const s = await scene(t)
    const { env, user } = s
    const first = sweep(env, user)
    await env.signer.propose(first)
    await env.chain.setBalance({ address: user.address, value: 0n })
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(first.id)).status, 'suspended')
    await together(env, ...sends(s))
    await env.chain.setBalance({ address: user.address, value: parseEther('0.05') })
    await env.mine(CONFIRMATIONS + 1)
    const second = sweep(env, user, { maxFeePerGas: parseGwei('4').toString() })
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose(second)).raw }))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(second.id)).status, 'settled')
    assert.equal((await env.signer.settle(first.id)).status, 'failed', 'nonce 已被第二笔用掉')
    assert.equal(await isPaused(env, env.plain), paused)
  })
}

test('R36-L1-01（签发侧）：每块一条假入账日志不能让已终结的本金一直签不出来；真实的未终结入账照旧不算本金', async (t) => {
  const { env, user, payer, bystander, by } = await scene(t)
  for (const [from, to] of [[payer, user.address], [bystander, user.address], [env.cold.address, user.address], [user.address, payer]]) {
    await env.wait((await by('fake', from, to, PLAIN('5'))()) as Hex)
  }
  await env.signer.propose(sweep(env, user))
  const other = env.user('unfinal')
  await env.send(other.address, parseEther('0.05'))
  await env.mine(CONFIRMATIONS + 1)
  await env.call(env.plain, 'mint', [other.address, PLAIN('200')], 0n)
  await assert.rejects(env.signer.propose(sweep(env, other)), { code: 'INSUFFICIENT_BALANCE' })
})

test('R36-L2-F4：与父区块同秒的区块里，无关交易读 block.timestamp 让重放分叉，不能熔断诚实代币', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  await env.send(env.relayer, parseEther('10'))
  const { runtime, abi } = compileSolidity(
    'pragma solidity ^0.8.20; contract T { event Ts(uint256 t); function ping() external { emit Ts(block.timestamp); } }', 'T')
  const clock: Address = '0x00000000000000000000000000000000000c10c4'
  await env.chain.setCode({ address: clock, bytecode: runtime })
  const outsider = createWalletClient({ account: privateKeyToAccount(generatePrivateKey()), chain: foundry, transport: http(env.rpcUrl) })
  await env.send(outsider.account.address, parseEther('1'))
  const user = env.user('same-second')
  await env.call(env.usd, 'mint', [user.address, USD('100')])
  await env.mine(CONFIRMATIONS + 1)
  const p = sweep(env, user, { method: 'erc3009.transferWithAuthorization', asset: env.usd, amount: USD('100').toString() })
  const { raw, hash } = await env.signer.propose(p)
  const parent = await env.chain.getBlock()
  await env.chain.setAutomine(false)
  await env.chain.setNextBlockTimestamp({ timestamp: parent.timestamp })
  await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await outsider.writeContract({ address: clock, abi, functionName: 'ping', gas: 100_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5') } as never)
  await env.chain.mine({ blocks: 1 })
  await env.chain.setAutomine(true)
  const block = await env.chain.getBlock({ blockHash: (await env.chain.getTransactionReceipt({ hash })).blockHash })
  assert.deepEqual([block.timestamp, block.transactions.length], [parent.timestamp, 2], '前提：同秒且同块')
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), false)
})

/** 把提案的授权交给外人提交：任何人都能抢先执行一份 EIP-3009 授权。 */
const authorized = (raw: Hex): Hex => parseTransaction(raw).data!
const relayed = (env: Env, user: User, amount: bigint, over: Partial<Proposal> = {}): Proposal =>
  sweep(env, user, { method: 'erc3009.transferWithAuthorization', asset: env.usd, amount: amount.toString(), ...over })

for (const { label, paused, extra } of [
  { label: '成对的 1 个最小单位假日志不能熔断诚实代币', paused: false, extra: (s: Scene) => [s.byUsd('fake', s.payer, s.user.address, 1n), s.byUsd('fake', s.user.address, s.payer, 1n)] },
  { label: '真实入账被同块静默盗走，再用假出账日志掩护，仍要熔断', paused: true, extra: (s: Scene) => [s.byUsd('transfer', s.user.address, USD('50')), s.byUsd('drain', s.user.address, USD('50')), s.byUsd('fake', s.user.address, s.payer, USD('50'))] },
]) {
  test(`R38-L1-F1/L2-F1（EIP-3009）：归集上链之后、结算之前的区块里，${label}`, async (t) => {
    const s = await scene(t)
    const { env, user } = s
    await env.call(env.usd, 'mint', [user.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)
    const p = relayed(env, user, USD('200'))
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose(p)).raw }))
    await together(env, ...extra(s))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '前提：冷地址全额到账')
    assert.equal((await env.signer.settle(p.id)).status, 'settled')
    assert.equal(await isPaused(env, env.usd), paused)
  })
}

test('R38-L1-F1（签发侧）：成对的假入账与假出账不能挡住已终结的本金；外部真付又被同块盗走的，仍然不算本金', async (t) => {
  const { env, user, payer, by } = await scene(t)
  await together(env, by('fake', payer, user.address, PLAIN('200')), by('fake', user.address, payer, PLAIN('200')))
  await env.signer.propose(sweep(env, user))
  const victim = env.user('masked')
  await env.call(env.plain, 'mint', [victim.address, PLAIN('150')])
  await env.send(victim.address, parseEther('0.05'))
  await env.mine(CONFIRMATIONS + 1)
  await together(env, by('transfer', victim.address, PLAIN('50')), by('fake', victim.address, payer, PLAIN('50')))
  await assert.rejects(env.signer.propose(sweep(env, victim)), { code: 'INSUFFICIENT_BALANCE' })
  await env.signer.propose(sweep(env, victim, { amount: PLAIN('150').toString() }))
})

for (const fakeFirst of [true, false]) {
  test(`R38-L1-F3：冷地址轮换后，外人把旧冷地址的假日志与真授权打包进同一笔交易（假日志在${fakeFirst ? '前' : '后'}），不能认错去向而熔断诚实代币`, async (t) => {
    const { env, abi } = await scene(t)
    const batcher = compileSolidity(MULTICALL_SOL, 'Batcher')
    const at = (await env.wait(await env.chain.deployContract({ abi: batcher.abi, bytecode: batcher.bytecode, args: [] } as never))).contractAddress!
    const [u1, u2] = [env.user('rotated'), env.user('sibling')]
    for (const u of [u1, u2]) await env.call(env.usd, 'mint', [u.address, USD('100')])
    await env.mine(CONFIRMATIONS + 1)
    const p1 = relayed(env, u1, USD('100'))
    await env.signer.propose(p1)
    const next = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(next))
    const moved = { ...p1, attempt: 1, destination: next.address, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }
    const first = authorized((await env.signer.propose(moved)).raw)
    const p2 = relayed(env, u2, USD('100'), { destination: next.address })
    const second = authorized((await env.signer.propose(p2)).raw)
    const fake = encodeFunctionData({ abi, functionName: 'fake', args: [u1.address, env.cold.address, USD('100')] })
    const courier = createWalletClient({ account: privateKeyToAccount(generatePrivateKey()), chain: foundry, transport: http(env.rpcUrl) })
    await env.send(courier.account.address, parseEther('1'))
    const fees = { gas: 500_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5') }
    await together(env,
      () => courier.writeContract({ address: at, abi: batcher.abi, functionName: 'run', args: [env.usd, fakeFirst ? [fake, first] : [first, fake]], ...fees } as never),
      () => env.chain.sendTransaction({ to: env.usd, data: second, ...fees }),
    )
    await env.mine(CONFIRMATIONS + 1)
    assert.equal(await env.tokenBalance(env.usd, next.address), USD('200'), '前提：两笔都全额到达新冷地址')
    await env.signer.settle(p2.id)
    await env.signer.settle(p1.id)
    assert.equal(await isPaused(env, env.usd), false)
  })
}
