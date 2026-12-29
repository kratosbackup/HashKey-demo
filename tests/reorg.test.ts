import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, parseEther, parseGwei, parseTransaction, parseUnits, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import type { OnlineService } from '../src/online/service.ts'
import { Scanner } from '../src/online/scanner.ts'
import { Sources } from '../src/online/sources.ts'
import { Sweeper } from '../src/online/sweeper.ts'
import { SignerUnavailable, type SignerClient } from '../src/shared/protocol.ts'
import { randomUUID } from 'node:crypto'
import { signed } from './signatures.ts'
import { drain, setup, tokenAbi, transfersFrom, type Env } from './harness.ts'

/** 全部使用 anvil_rollback 真实丢弃区块：余额、回执、区块哈希都会回到分叉点，再在上面长出新分叉。 */
const USD = (v: string) => parseUnits(v, 6)
const finality = (confirmations: number) => ({ finality: { tag: 'latest', confirmations } as const })

/** 每笔充值用一次性付款人，原始交易可以在新分叉上原样重放（txHash 不变）。 */
async function payment(env: Env, to: Address, data?: Hex, value = 0n, tip = '1'): Promise<{ raw: Hex; send: () => Promise<Hex> }> {
  const payer = privateKeyToAccount(generatePrivateKey())
  const raw = await payer.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: 0, to, value, gas: 300_000n,
    maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei(tip), ...(data ? { data } : {}),
  })
  const send = async () => {
    // 回滚会把付款人的余额也退回去，每次发送前重新注资
    await env.chain.setBalance({ address: payer.address, value: value + parseEther('1') })
    return env.chain.sendRawTransaction({ serializedTransaction: raw })
  }
  return { raw, send }
}

const mint = (to: Address, amount: bigint) => encodeFunctionData({ abi: tokenAbi, functionName: 'mint', args: [to, amount] })

async function ledgerMatchesChain(env: Env): Promise<void> {
  const blockNumber = BigInt(env.store.cursor()!.number)
  for (const { index, address } of env.store.addresses()) {
    assert.equal(env.store.balance(index, 'native'), await env.chain.getBalance({ address, blockNumber }), `原生币账实不符: ${index}`)
    for (const token of [env.usd, env.plain]) {
      const actual = await env.chain.readContract({ address: token, abi: tokenAbi, functionName: 'balanceOf', args: [address], blockNumber })
      assert.equal(env.store.balance(index, token), actual, `代币账实不符: ${index}`)
    }
  }
}

/** 换分叉之后第一轮负责发现并回滚，第二轮重新扫描。 */
async function rescan(service: OnlineService): Promise<void> {
  await service.tick()
  await service.tick()
}

for (const depth of [1, 6, 12]) {
  test(`回滚 ${depth} 块（确认数 12 以内）：从未提前入账；重新上链的记一次，消失的不记`, async (t) => {
    // 归集门槛设高，只观察入账
    const env = await setup(t, { ...finality(12), policy: { nativeMinSweep: '100' } })
    const [kept, lost, settled] = [env.user('kept'), env.user('lost'), env.user('settled')]
    const service = await env.online()
    // 分叉点之前的充值不受影响
    await (await payment(env, settled.address, undefined, 7n)).send()
    await env.mine(12)
    const fork = await env.chain.getBlockNumber()
    const [a, b] = [await payment(env, kept.address, undefined, 5n), await payment(env, lost.address, undefined, 9n)]
    await env.chain.setAutomine(false)
    await a.send()
    await b.send()
    await env.mine(depth)
    await service.tick()
    const before = env.store.deposits().map((d) => d.index)
    assert.ok(!before.includes(kept.index) && !before.includes(lost.index), '未达确认数不得入账')

    await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
    assert.equal(await env.chain.getBlockNumber(), fork)
    await a.send()
    await env.mine(depth + 13)
    await rescan(service)
    assert.deepEqual(env.store.deposits().map((d) => [d.index, d.delta, d.status]), [[settled.index, 7n, 'final'], [kept.index, 5n, 'final']])
    await ledgerMatchesChain(env)
  })
}

for (const depth of [6, 12]) {
  test(`深度重组 ${depth} 块（确认数只有 3）：已入账的变 orphaned，重新上链后恢复为同一笔`, async (t) => {
    const env = await setup(t, { ...finality(3), policy: { nativeMinSweep: '100' } })
    const [kept, lost] = [env.user('kept'), env.user('lost')]
    const service = await env.online()
    await env.mine(15)
    const [a, b] = [await payment(env, kept.address, undefined, 5n), await payment(env, lost.address, undefined, 9n)]
    await env.chain.setAutomine(false)
    await a.send()
    await b.send()
    await env.mine(depth)
    await service.tick()
    const keys = env.store.deposits().map((d) => [d.txHash, d.position])
    assert.equal(keys.length, 2, '前提：两笔都已入账')

    await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
    await env.mine(depth + 4)
    await rescan(service)
    assert.deepEqual(env.store.deposits().map((d) => d.status), ['orphaned', 'orphaned'])
    assert.deepEqual([env.store.balance(0, 'native'), env.store.balance(1, 'native')], [0n, 0n])

    await a.send()
    await env.mine(4)
    await service.tick()
    assert.deepEqual(new Map(env.store.deposits().map((d) => [d.index, d.status])), new Map([[kept.index, 'final'], [lost.index, 'orphaned']]))
    assert.deepEqual(env.store.deposits().map((d) => [d.txHash, d.position]), keys, '幂等键不变，业务侧不会重复入账')
    await ledgerMatchesChain(env)
  })
}

test('深度重组 12 块且同一笔交易的 logIndex 偏移：不错记、不重复', async (t) => {
  const env = await setup(t, { ...finality(3), limits: { minValueToCost: 1_000_000 } })
  const [alice, bob] = [env.user('alice'), env.user('bob')]
  const service = await env.online()
  await env.mine(15)
  const both = await payment(env, env.plain, encodeFunctionData({ abi: tokenAbi, functionName: 'mintTwo', args: [alice.address, 100n, bob.address, 200n] }))
  await env.chain.setAutomine(false)
  const hash = await both.send()
  await env.mine(12)
  await service.tick()
  const logIndexes = async () => (await env.chain.getTransactionReceipt({ hash })).logs.map((l) => l.logIndex)
  assert.deepEqual(await logIndexes(), [0, 1])
  const view = () => env.store.deposits().map((d) => [d.position, d.index, d.delta, d.status])
  const before = view()
  assert.equal(before.length, 2)

  await env.chain.request({ method: 'anvil_rollback', params: [12] } as never)
  // 小费更高的交易排在前面，把区块级 logIndex 往后推
  await (await payment(env, env.plain, mint(env.relayer, 1n), 0n, '9')).send()
  await both.send()
  await env.mine(16)
  assert.deepEqual(await logIndexes(), [1, 2], '前提：logIndex 确实变了')
  await rescan(service)
  assert.deepEqual(view(), before)
  await ledgerMatchesChain(env)
})

type Kind = 'native' | 'usd' | 'plain'
const amounts = { native: parseEther('1'), usd: USD('10'), plain: parseEther('10') }

async function fundedUser(env: Env, kind: Kind) {
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  await env.mine(20) // relayer 的资金在分叉点之前
  const deposit = kind === 'native' ? await payment(env, alice.address, undefined, amounts.native) : await payment(env, env[kind], mint(alice.address, amounts[kind]))
  return { alice, deposit }
}

/** 当前主链上恰好归集一次，冷地址全额收到，账本与链一致。 */
async function sweptOnce(env: Env, kind: Kind, address: Address): Promise<void> {
  if (kind === 'native') {
    const [out] = env.store.movements().filter((m) => m.kind === 'out' && m.status === 'final')
    assert.equal(await env.chain.getTransactionCount({ address }), 1)
    assert.equal(await env.balance(env.cold.address), -out!.delta)
  } else {
    assert.equal((await transfersFrom(env, env[kind], address)).length, 1)
    assert.equal(await env.tokenBalance(env[kind], env.cold.address), amounts[kind])
  }
  const [deposit, ...others] = env.store.deposits()
  assert.equal(others.length, 0)
  assert.equal(deposit!.status, 'final')
  // 原生币会留下未用完的手续费零头，其余必须全部转出
  const left = env.store.balance(deposit!.index, deposit!.asset)
  assert.equal(deposit!.delta - deposit!.swept, left)
  const sweeps = env.store.operations('settled').filter((o) => o.method !== 'gas.topUp')
  assert.equal(sweeps.length, 1, '只应有一笔有效的归集记录')
  assert.equal((await env.chain.getTransactionReceipt({ hash: sweeps[0]!.hash! })).status, 'success')
  await ledgerMatchesChain(env)
}

async function reorgAfterSweep(t: TestContext, kind: Kind, replayOldSweep: boolean): Promise<void> {
  const env = await setup(t, finality(1))
  const { alice, deposit } = await fundedUser(env, kind)
  const service = await env.online()
  const fork = await env.chain.getBlockNumber()
  await deposit.send()
  await drain(service, env)
  await sweptOnce(env, kind, alice.address)
  const oldSweeps = env.store.operations('settled').map((o) => env.store.attempts(o.id).find((a) => a.hash === o.hash)!.raw!)

  // 充值、补 gas、归集全部被回滚
  const depth = Number((await env.chain.getBlockNumber()) - fork)
  assert.ok(depth <= 12, `回滚深度 ${depth}`)
  await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
  await env.chain.setAutomine(false)
  await deposit.send()
  await env.mine(1)
  if (replayOldSweep) {
    // 旧的归集交易从内存池重新上链
    for (const raw of oldSweeps) {
      await env.chain.sendRawTransaction({ serializedTransaction: raw })
      await env.mine(1)
    }
  }
  await env.mine(depth + 2)
  await env.chain.setAutomine(true)
  await rescan(service)
  await drain(service, env)
  await sweptOnce(env, kind, alice.address)
}

for (const kind of ['native', 'usd', 'plain'] as const) {
  test(`归集完成后充值与归集一起被回滚，新分叉上重新归集且只有一次：${kind}`, (t) => reorgAfterSweep(t, kind, false))
  test(`归集完成后被回滚，旧归集交易在新分叉重新上链，不再归集第二次：${kind}`, (t) => reorgAfterSweep(t, kind, true))

  test(`归集在途时被回滚 1 块，重播同一份签名：${kind}`, async (t) => {
    const env = await setup(t, finality(3))
    const { alice, deposit } = await fundedUser(env, kind)
    const service = await env.online()
    await deposit.send()
    await env.mine(3)
    // 推进到归集交易刚上链、尚未最终确定
    for (let i = 0; i < 20 && !env.store.operations('open').some((o) => o.method !== 'gas.topUp'); i++) {
      await service.tick()
      await env.mine(1)
    }
    const [op] = env.store.operations('open')
    const { hash } = env.store.attempts(op!.id)[0]!
    assert.equal((await env.chain.getTransactionReceipt({ hash: hash! })).status, 'success', '前提：已上链')
    const { blockNumber } = await env.chain.getTransactionReceipt({ hash: hash! })
    await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - blockNumber) + 1] } as never)
    await env.mine(1)
    await drain(service, env)
    await sweptOnce(env, kind, alice.address)
    assert.equal(env.store.operations('settled').find((o) => o.id === op!.id)!.hash, hash, '应重播原签名而不是另签一笔')
  })
}

test('同一笔 EIP-3009 归集被回滚后，旧授权与新授权不能都生效', async (t) => {
  const env = await setup(t, finality(1))
  const { alice, deposit } = await fundedUser(env, 'usd')
  const service = await env.online()
  const fork = await env.chain.getBlockNumber()
  await deposit.send()
  await drain(service, env)
  const [old] = env.store.operations('settled')
  const oldInput = (await env.chain.getTransaction({ hash: old!.hash! })).input

  const depth = Number((await env.chain.getBlockNumber()) - fork)
  await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
  // 新分叉上到账翻倍：如果两份授权互相独立，旧授权就能再转走一笔
  await deposit.send()
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.mine(depth + 2)
  await rescan(service)
  await drain(service, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('20'))
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  const replay = await payment(env, env.usd, oldInput)
  const receipt = await env.chain.waitForTransactionReceipt({ hash: await replay.send() })
  assert.equal(receipt.status, 'reverted', '旧授权必须已经失效')
})

test('重组后新分叉还没长过游标：先回滚，不把差额误记为来源不明的资金', async (t) => {
  const env = await setup(t, { ...finality(3), policy: { nativeMinSweep: '100' } })
  const alice = env.user('alice')
  await env.mine(15)
  const [a, b] = [await payment(env, alice.address, undefined, 5n), await payment(env, alice.address, undefined, 9n)]
  await env.chain.setAutomine(false)
  await a.send()
  await env.mine(6)
  await (await env.online()).tick()
  const cursor = env.store.cursor()!
  await env.chain.request({ method: 'anvil_rollback', params: [6] } as never)
  await b.send()
  await env.mine(3)
  assert.equal(Number(await env.chain.getBlockNumber()), cursor.number, '前提：新分叉与游标等高，没有新的最终区块')
  await (await env.online()).tick() // 刚启动的服务第一轮必定对账
  assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0)
  assert.deepEqual(env.store.deposits().map((d) => d.status), ['orphaned'])
  await env.mine(3)
  await (await env.online()).tick()
  assert.deepEqual(env.store.deposits().filter((d) => d.status === 'final').map((d) => d.delta), [9n])
  await ledgerMatchesChain(env)
})

test('充值被重组带走后，无法上链的归集不会永久占住该地址，后续充值照常归集', async (t) => {
  const env = await setup(t, finality(1))
  const { alice, deposit } = await fundedUser(env, 'native')
  const service = await env.online()
  const fork = await env.chain.getBlockNumber()
  await deposit.send()
  await env.mine(1)
  await env.chain.setAutomine(false)
  await service.tick()
  const [stuck] = env.store.operations('open')
  assert.ok(stuck, '前提：归集已签名并广播')
  await env.chain.dropTransaction({ hash: env.store.attempts(stuck.id)[0]!.hash! })
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.setAutomine(true)
  await env.send(alice.address, parseEther('0.5'))
  await env.mine(4)
  env.store.run('UPDATE accounts SET next_at = 0')
  for (let i = 0; i < 12; i++) {
    await service.tick()
    env.store.run('UPDATE accounts SET next_at = 0')
    await env.mine(1)
  }
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.49'))
  assert.equal(await env.chain.getTransactionCount({ address: alice.address }), 1)
  assert.notEqual(env.store.operations().find((o) => o.id === stuck.id)!.status, 'open')
  await ledgerMatchesChain(env)
})

test('签名机尚未得知重组时收到新提案：仍复用已回滚的 EIP-3009 授权 nonce，新旧授权互斥', async (t) => {
  const env = await setup(t, finality(1))
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('10'))
  await env.call(env.usd, 'mint', [alice.address, USD('500')])
  await env.mine(3)
  const fork = await env.chain.getBlockNumber()
  const propose = (gwei: string) => env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index, asset: env.usd, amount: USD('250').toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei(gwei).toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const old = await propose('3')
  await env.chain.sendRawTransaction({ serializedTransaction: old.raw })
  await env.mine(3)
  const [first] = signed(env)
  assert.equal((await env.signer.settle(first!.operation)).status, 'settled')

  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  // 分叉点的时间与 nonce 都没变，同样的费用会得到逐字节相同的交易
  await assert.rejects(propose('3'), { code: 'DUPLICATE_TRANSACTION' })
  const next = await propose('4')
  const nonces = signed(env).map((s) => s.authNonce)
  assert.equal(nonces.length, 2)
  assert.equal(nonces[0], nonces[1], '余额足够两次，只有共用授权 nonce 才能防止重复转账')
  await env.chain.sendRawTransaction({ serializedTransaction: next.raw })
  await env.mine(3)

  // 任何人都可以拿旧授权再提交一次，必须失败
  const replay = await payment(env, env.usd, parseTransaction(old.raw).data)
  const receipt = await env.chain.waitForTransactionReceipt({ hash: await replay.send() })
  assert.equal(receipt.status, 'reverted')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('250'))
})

test('深重组后已结算操作因同地址被 open 占用无法 reopen：清除 settled_hash 且避免 relayer nonce 冲突', async (t) => {
  const env = await setup(t, finality(1))
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('10'))
  await env.send(alice.address, parseEther('1'))
  await env.call(env.usd, 'mint', [alice.address, USD('100')])
  await env.call(env.usd, 'mint', [bob.address, USD('100')])
  await env.mine(3)
  const fork = await env.chain.getBlockNumber()

  const op1Id = randomUUID()
  const op1 = await env.signer.propose({
    id: op1Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index, asset: env.usd,
    amount: USD('50').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const op1Nonce = parseTransaction(op1.raw).nonce!
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: op1.raw }))
  await env.mine(2)
  assert.equal((await env.signer.settle(op1Id)).status, 'settled')

  // op2 在同一地址打开（使用 deposit(alice) 自己的 nonce），占据 idx=0 的 open 锁
  const op2Id = randomUUID()
  const op2 = await env.signer.propose({
    id: op2Id, attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
    amount: parseEther('0.5').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })

  // 深重组把 op1 回滚出链
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), op1Nonce, '前提：relayer nonce 已回滚')
  assert.equal((await env.signer.settle(op1Id)).status, 'pending')

  const readOp1 = () => {
    const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
    try {
      const row = db.prepare('SELECT status, settled_hash FROM operations WHERE id = ?').get(op1Id) as { status: string; settled_hash: string | null }
      return { status: row.status, settled_hash: row.settled_hash }
    } finally {
      db.close()
    }
  }
  assert.deepEqual(readOp1(), { status: 'reorged', settled_hash: null }, '不得保留陈旧的 settled 状态和 settled_hash')

  // 为另一地址 bob 提案 relayer 交易：不得分配已被 op1 占用的 relayer nonce
  const op3Id = randomUUID()
  const op3 = await env.signer.propose({
    id: op3Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: bob.index, asset: env.usd,
    amount: USD('50').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.notEqual(parseTransaction(op3.raw).nonce, op1Nonce, 'relayer nonce 不得与回滚后仍未决的 op1 冲突')

  // op2 上链结算释放 idx=0 后，op1 再次 settle 应正常恢复为 open；随后 op1 与 op3 可无冲突同时上链结算
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: op2.raw }))
  await env.mine(2)
  assert.equal((await env.signer.settle(op2Id)).status, 'settled')
  assert.equal((await env.signer.settle(op1Id)).status, 'pending')
  assert.deepEqual(readOp1(), { status: 'open', settled_hash: null })

  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: op1.raw }))
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: op3.raw }))
  await env.mine(2)
  assert.equal((await env.signer.settle(op1Id)).status, 'settled')
  assert.equal((await env.signer.settle(op3Id)).status, 'settled')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('100'))
})

test('重组后同一位置记录若 counterparty 变化，不恢复旧记录而是另立新版本', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  const [senderA, senderB] = [privateKeyToAccount(generatePrivateKey()).address, privateKeyToAccount(generatePrivateKey()).address]
  const txHash = `0x${'ab'.repeat(32)}` as Hex
  const blockHash1 = `0x${'11'.repeat(32)}` as Hex
  const blockHash2 = `0x${'22'.repeat(32)}` as Hex
  env.store.commit([{ number: 0, hash: `0x${'00'.repeat(32)}` as Hex }], [], new Set())
  env.store.commit(
    [{ number: 1, hash: blockHash1 }],
    [{ txHash, position: 'log:0', index: alice.index, asset: env.plain, kind: 'deposit', delta: 100n, counterparty: senderA, blockNumber: 1, blockHash: blockHash1 }],
    new Set(),
  )
  env.store.rollbackTo(0)
  env.store.commit(
    [{ number: 1, hash: blockHash2 }],
    [{ txHash, position: 'log:0', index: alice.index, asset: env.plain, kind: 'deposit', delta: 100n, counterparty: senderB, blockNumber: 1, blockHash: blockHash2 }],
    new Set(),
  )
  assert.deepEqual(
    env.store.deposits().map((d) => [d.position, d.counterparty, d.status]),
    [
      ['log:0', senderA, 'orphaned'],
      ['log:0#2', senderB, 'final'],
    ],
  )
  assert.equal(env.store.balance(alice.index, env.plain), 100n)
})

test('Sweeper.run 中 #recheck 暂时失败时跳过本轮 #plan，避免分配冲突的 relayer nonce', async (t) => {
  const env = await setup(t, finality(1))
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('10'))
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.mine(5)
  const fork = await env.chain.getBlockNumber()

  const service = await env.online()
  await drain(service, env)
  const [op1] = env.store.operations('settled')
  assert.ok(op1 && op1.method === 'erc3009.transferWithAuthorization')
  const op1Nonce = signed(env)[0]!.nonce

  // 深重组回滚 op1，随后给另一地址 bob 充值并让新分叉长过原游标
  const depth = Number((await env.chain.getBlockNumber()) - fork)
  await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
  await env.call(env.usd, 'mint', [bob.address, USD('10')])
  await env.mine(depth + 2)

  const sources = new Sources([env.rpcUrl])
  const status = await env.signer.status()
  const scanner = new Scanner(sources, env.store, env.config, status)
  await scanner.scan(await sources.finalHeight(status.finality))
  await scanner.scan(await sources.finalHeight(status.finality))
  assert.equal(env.store.operations('reorged').length, 1, '前提：op1 已在账本标记为 reorged')
  assert.equal(env.store.balance(bob.index, env.usd), USD('10'), '前提：bob 新充值已入账可归集')

  // 模拟本轮 #recheck(op1) 遇到签名机临时通信异常
  let failOnce = true
  const flakySigner = {
    status: () => env.signer.status(),
    propose: (p: Parameters<SignerClient['propose']>[0]) => env.signer.propose(p),
    authorizeDestination: (a: Parameters<SignerClient['authorizeDestination']>[0]) => env.signer.authorizeDestination(a),
    settle: async (id: string) => {
      if (failOnce && id === op1.id) {
        failOnce = false
        throw new SignerUnavailable('simulated transient socket error')
      }
      return env.signer.settle(id)
    },
  } as unknown as SignerClient
  const sweeper = new Sweeper(sources, env.store, env.config, flakySigner)

  await sweeper.run()
  assert.equal(env.store.operations('open').length, 0, '#recheck 失败时必须跳过本轮 #plan，不得为 bob 发起新提案')
  assert.ok(signed(env).every((s) => s.index === alice.index), '签名机不应在同步前把回滚的 relayer nonce 分配给 bob')

  // 下一轮通信恢复：先同步重开 op1（占住 nonce 0），再为 bob 分配不冲突的新 nonce
  await sweeper.run()
  const bobSigned = signed(env).find((s) => s.index === bob.index)
  assert.ok(bobSigned, '恢复后应正常为 bob 发起归集')
  assert.notEqual(bobSigned.nonce, op1Nonce, 'bob 的 relayer nonce 不得与 op1 冲突')

  await drain(service, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('20'))
})
