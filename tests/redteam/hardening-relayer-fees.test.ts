import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { type AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { createWalletClient, encodeFunctionData, getAddress, http, keccak256, parseAbi, parseEther, parseGwei, parseTransaction, parseUnits, serializeTransaction, toHex, type Address, type Hex, type TransactionSerializable } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { bump, Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { marketBid } from '../../src/agent/proposals.ts'
import { AgentService } from '../../src/agent/service.ts'
import type { Observation } from '../../src/agent/types.ts'
import { Scanner } from '../../src/online/scanner.ts'
import { Sources } from '../../src/online/sources.ts'
import { Sweeper } from '../../src/online/sweeper.ts'
import * as chainHelpers from '../../src/shared/chain.ts'
import { OP_GAS_PRICE_ORACLE, rollupFee, type Fees } from '../../src/shared/chain.ts'
import { checkFees, computeInitialFees, buildReplacement, computeReplacementFees, isObjectiveEmergency, maxStep, minBump, type FeePolicy, type Market, type Previous } from '../../src/shared/fees.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { Rejection, type Proposal } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, heightOf, Mode, setup, tokenAbi, type Env } from '../harness.ts'
import { agentWith, broadcast, createWorld, paused, PLAIN, rejects, relay, round, USD } from './support.ts'
import { BYTE_LENGTH_ORACLE_SOL, compileSolidity, signerBehindProxy } from './hardening-helpers.ts'

test('HIGH-2：Mempool 抢跑后发起 attempt=1 路由至 21k 自取消疏通 relayer nonce（绝不误熔断健康 MockUSD），消费后 attempt=2 返回 NONCE_CONSUMED', async (t) => {
  const world = await createWorld(t, { users: 4 })
  const { env } = world
  const racer = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: racer.address, value: parseEther('1') })
  for (const idx of [0, 1, 2, 3]) await world.deposit(idx, env.usd, USD('200'))
  await world.mine(4)

  for (const idx of [0, 1, 2]) {
    const p = relay(world, idx, { amount: USD('100').toString(), maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
    const signed0 = await env.signer.propose(p)
    const { to, data } = parseTransaction(signed0.raw)
    await broadcast(world, await racer.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: idx, to: to!, data: data!, gas: 200_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('2'),
    }))
    await world.mine(1)
    const cancel = await env.signer.propose({ ...p, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString() })
    assert.equal(parseTransaction(cancel.raw).to?.toLowerCase(), env.relayer.toLowerCase(), '外部抢跑后 attempt=1 必须自动回退为 21k Relayer 自取消疏通 nonce')
    await broadcast(world, cancel.raw)
    await world.mine(1)
    await rejects(
      env.signer.propose({ ...p, attempt: 2, maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
      'NONCE_CONSUMED',
    )
  }
  assert.equal(await paused(world, env.usd), false)
  const signed3 = await env.signer.propose(relay(world, 3))
  assert.ok(signed3.hash)
})

test('HIGH-3：OP Stack rollupFee 计入签名的字节（由 oracle 自己加上），不低于真实已签交易的 L1 费', async (t) => {
  const env = await setup(t)
  const { abi, runtime } = compileSolidity(BYTE_LENGTH_ORACLE_SOL, 'ByteLengthOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })

  const alice = env.user('alice')
  await env.send(alice.address, parseEther('2'))
  await env.mine(CONFIRMATIONS)
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
    amount: parseEther('1').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  const estimated = await rollupFee(env.chain as never, {
    nonce: 0, to: env.cold.address, value: 1n, data: '0x', gas: 21_000n, maxFeePerGas: parseGwei('2'), maxPriorityFeePerGas: parseGwei('1'),
  })
  const feeOf = (raw: Hex) => env.chain.readContract({ address: OP_GAS_PRICE_ORACLE, abi, functionName: 'getL1Fee', args: [raw] }) as Promise<bigint>
  const actualSignedL1 = (await feeOf(signed.raw)) - (await feeOf('0x'))
  assert.ok(estimated >= actualSignedL1, `rollupFee (${estimated}) 必须覆盖真实已签交易 L1 费 (${actualSignedL1})`)
})

test('MED-1：Sweeper.#recheck 在同地址已有活跃 open 操作时不得重播旧 suspended 交易劫持 nonce', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 2 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  const depHash = await env.chain.sendTransaction({ to: alice.address, value: parseEther('1') })
  await env.wait(depHash)
  await env.mine(2)

  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op1] = env.store.operations('open')
  assert.ok(op1 && op1.method === 'native.transfer')
  const op1Hash = env.store.attempts(op1.id).at(-1)!.hash!

  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setBalance({ address: alice.address, value: 0n })
  await env.mine(3)
  await service.tick()
  assert.equal(env.store.operations('suspended').length, 1)

  await env.chain.setAutomine(true)
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.send(alice.address, parseEther('0.05'))
  await env.mine(3)
  await env.chain.setAutomine(false)
  await service.tick()
  const [op2] = env.store.operations('open')
  assert.ok(op2 && op2.method === 'erc20.transfer')
  const op2Hash = env.store.attempts(op2.id).at(-1)!.hash!

  // 清空内存池并补足 alice ETH 使旧 op1 重新具备可执行条件，验证 #recheck 绝不重播 op1
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setBalance({ address: alice.address, value: parseEther('1.5') })
  await service.tick()
  await env.mine(1)
  const op1Receipt = await env.chain.getTransactionReceipt({ hash: op1Hash }).catch(() => null)
  const op2Receipt = await env.chain.getTransactionReceipt({ hash: op2Hash }).catch(() => null)
  assert.equal(op1Receipt, null, '同地址存在活跃 op2 时，绝不得重播旧 suspended 交易 op1')
  assert.ok(op2Receipt !== null && op2Receipt.status === 'success', '当前活跃 op2 应正常打包上链')
})

test('R2-HIGH-1：崩溃恢复遇 RATE_LIMITED（Sweeper）或冷地址轮换 DESTINATION_SUPERSEDED（Dispatcher）均不死锁全局 relayer 队列', async (t) => {
  // 路径 A：Sweeper before-store-signature 崩溃后撞满 R19 限流
  const worldA = await createWorld(t, { users: 3, guards: { maxProposalsPerHour: 4, cooldownSeconds: 0 } })
  const envA = worldA.env
  await worldA.deposit(0, envA.usd, USD('200'))
  await worldA.deposit(1, envA.usd, USD('200'))
  await worldA.jump(0, 5)
  await worldA.mine(CONFIRMATIONS)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: envA.usd,
    amount: USD('200').toString(), destination: envA.cold.address,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  envA.store.open('erc3009.transferWithAuthorization', p0)
  await envA.signer.propose(p0) // 签名机已签发 nonce 0，在线库未落盘 raw
  for (let i = 0; i < 3; i++) await envA.signer.propose(relay(worldA, 2)).catch(() => {}) // 打满 R19=4/4

  const online = await envA.online()
  await online.tick() // open 操作的崩溃恢复重放豁免 R19，立即取回签名并广播；u1 新提案撞上 R19 时保持 open 等待
  await worldA.mine(CONFIRMATIONS + 1)
  await online.tick()
  assert.equal(envA.store.operations().find((o) => o.id === p0.id)!.status, 'settled', 'op0 必须正常恢复并结算')
  assert.equal(envA.store.operations('failed').filter((o) => o.error === 'RATE_LIMITED').length, 0, 'RATE_LIMITED 不得将未落盘操作标记为 failed')
  assert.equal(await envA.tokenBalance(envA.usd, envA.cold.address), USD('200'))

  // 推进 2 小时解除 R19 限流后，u1 的挂起操作自动重试完成归集，无全局 relayer 死锁
  await worldA.jump(2, 5)
  await worldA.mine(CONFIRMATIONS)
  await online.tick()
  await worldA.mine(CONFIRMATIONS + 1)
  await online.tick()
  assert.equal(await envA.tokenBalance(envA.usd, envA.cold.address), USD('400'), 'u0 与 u1 均应顺利归集，relayer 队列零死锁')

  // 路径 B：Dispatcher before-store-signature 崩溃期间冷地址轮换 -> DESTINATION_SUPERSEDED 自动加价替换至新冷地址
  const worldB = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const envB = worldB.env
  await worldB.deposit(0, envB.usd, USD('200'))
  await worldB.deposit(1, envB.usd, USD('200'))
  await worldB.jump(0, 5)
  await worldB.mine(CONFIRMATIONS)

  const q0 = relay(worldB, 0, { amount: USD('200').toString() })
  worldB.journal.record(q0)
  await envB.signer.propose(q0) // 签名机已签发 nonce 0 付往 cold1，journal 未落盘 raw
  const newColdAccount = privateKeyToAccount(generatePrivateKey())
  await envB.signer.authorizeDestination(await envB.authorization(newColdAccount, { nonce: 2 }))

  const agent = await agentWith(worldB, 'scheduler')
  await agent.settle() // Dispatcher 收到 DESTINATION_SUPERSEDED 自动改签 attempt=1 付往 newCold
  assert.equal(worldB.journal.operations().find((o) => o.id === q0.id)!.status, 'open')
  await round(worldB, agent)
  await worldB.mine(CONFIRMATIONS + 1)
  await agent.settle()
  assert.equal(await envB.tokenBalance(envB.usd, envB.cold.address), 0n, '旧冷地址必须为 0')
  assert.equal(await envB.tokenBalance(envB.usd, newColdAccount.address), USD('400'), 'u0 与 u1 全额进入新冷地址，relayer 队列零死锁')
})

test('R2-MED-2：重组导致 EIP-3009 回滚且冷地址轮换后，旧操作转入 suspended 并由新操作复用 authNonce 立即收敛至新冷地址', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 2 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('2'))
  await env.mine(2)
  const fork = await env.chain.getBlockNumber()

  await env.call(env.usd, 'mint', [alice.address, USD('20')])
  await env.mine(3)
  const service = await env.online({ stuckAfterMs: 300 })
  await service.tick() // 扫描入账并签发 op1（付往 cold1）
  const [op1] = env.store.operations('open')
  assert.ok(op1 && op1.method === 'erc3009.transferWithAuthorization')
  const op1Raw = env.store.attempts(op1.id).at(-1)!.raw!

  // 重组回到 mint 之前并先打包 op1（因 alice 此时无余额而回滚，消耗 relayer nonce 0），再重新 mint 给 alice，并轮换冷地址至 cold2
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.sendRawTransaction({ serializedTransaction: op1Raw })
  await env.mine(1)
  await env.call(env.usd, 'mint', [alice.address, USD('20')])
  await env.mine(4)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))

  // 推进数轮即可自动把 op1 转 suspended、以新 relayer nonce 复用同一 authNonce 签出 op2 付往 newCold 并全部结算收敛
  for (let i = 0; i < 12; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal(env.store.operations('open').length, 0, '不得死锁等待 validBefore 过期')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n, '旧冷地址余额必须为 0')
  assert.equal(await env.tokenBalance(env.usd, newCold.address), USD('20'), '资金必须顺利归集至新冷地址')
})

test('R2-MED-2b：深重组回滚已结算自付交易（nonce 0）且同地址已有更高 nonce（nonce 1）活跃操作时，#recheck 疏通 nonce 空洞并全部收敛', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 1 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('2'))
  await env.mine(2)
  const fork = await env.chain.getBlockNumber()

  // 1) alice 收到 0.2 ETH，扫块签发并结算 op1（native.transfer，nonce 0）
  await env.send(alice.address, parseEther('0.2'))
  await env.mine(2)
  const service = await env.online()
  await service.tick()
  await env.mine(2)
  await service.tick()
  const [op1] = env.store.operations('settled')
  assert.ok(op1 && op1.method === 'native.transfer')
  assert.equal(await env.chain.getTransactionCount({ address: alice.address }), 1)

  // 2) alice 再收到 20 PLAIN + 0.05 ETH，签发 op2（erc20.transfer，nonce 1）但不出块
  await env.call(env.plain, 'mint', [alice.address, parseEther('20')])
  await env.send(alice.address, parseEther('0.05'))
  await env.mine(2)
  await env.chain.setAutomine(false)
  await service.tick()
  const [op2] = env.store.operations('open')
  assert.ok(op2 && op2.method === 'erc20.transfer')
  const op1Raw = env.store.attempts(op1.id).at(-1)!.raw!
  const op2Raw = env.store.attempts(op2.id).at(-1)!.raw!
  assert.equal(parseTransaction(op1Raw).nonce, 0)
  assert.equal(parseTransaction(op2Raw).nonce, 1)

  // 3) 深重组回滚至 op1 之前并重放充值（不重放 op1），使链上 nonce 回到 0；op1 变 reorged，op2 仍 open(nonce 1)
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.setAutomine(true)
  await env.send(alice.address, parseEther('0.25'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('20')])
  await env.mine(3)

  // #recheck 必须识别 op1(nonce 0) < op2(nonce 1) 正在堵塞空洞并重播 op1，使两笔操作顺利收敛
  for (let i = 0; i < 10; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal(env.store.operations('open').length, 0, 'nonce 空洞必须被自动疏通并收敛')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('20'))
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.19'))
})

test('R5-MED-4：gas.topUp 补气前执行 #checkEffect，静态 FeeOnTransfer 代币被拒且不浪费 relayer ETH', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.setBehavior('FeeOnTransfer', false)
  await world.deposit(0, env.plain, PLAIN('200'))
  await world.jump(0, 5)
  await world.mine(CONFIRMATIONS)

  const relayerBefore = await env.balance(env.relayer)
  await rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
      amount: PLAIN('200').toString(), destination: world.users[0]!.address,
      maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }),
    'SIMULATION_FAILED',
  )
  assert.equal(await env.balance(env.relayer), relayerBefore, '静态扣费代币不得消耗任何 relayer ETH')
})

test('R6-HIGH-1A：波动 gas（2 -> 15 gwei）下 Sweeper 与 Agent 均能为在途 erc20.transfer 发起补救性 gas.topUp 并完成加价归集', async (t) => {
  await t.test('Part A（OnlineService / Sweeper）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 100 })
    await service.tick() // 首次 gas.topUp（按 2 gwei 留 1.5x 余量）
    await world.mine(CONFIRMATIONS + 1)
    await service.tick() // 结算补气并签发 erc20.transfer attempt=0
    assert.equal(env.store.operations('open')[0]?.method, 'erc20.transfer')

    // 未打包前 baseFee 升至 15 gwei（远低于 50 gwei 策略上限）
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(1, 15)
    await world.mine(CONFIRMATIONS)
    await new Promise((r) => setTimeout(r, 150))

    // 触发加价 -> NEEDS_GAS -> 自动发起补救性 gas.topUp -> 补气确认 -> 加价替换上链结算
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await world.mine(CONFIRMATIONS + 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'Sweeper 必须通过补救性 gas.topUp 完成归集')
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(env.store.operations('open').length, 0)
    assert.deepEqual(await world.watchdog.check(), [])
  })

  await t.test('Part B（AgentService / Dispatcher）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await agentWith(world, 'scheduler')
    await service.tick() // 首次 gas.topUp
    await world.mine(CONFIRMATIONS + 1)
    await service.tick() // 结算补气并签发 erc20.transfer attempt=0
    const [op0] = world.journal.operations('open')
    assert.ok(op0 && world.journal.attempts(op0.id)[0]?.proposal.method === 'erc20.transfer')

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(1, 15)
    await world.mine(CONFIRMATIONS)

    for (let i = 0; i < 6; i++) {
      await service.tick()
      await world.mine(CONFIRMATIONS + 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'Agent/Dispatcher 必须通过补救性 gas.topUp 完成归集')
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(world.journal.operations('open').length, 0)
    assert.deepEqual(await world.watchdog.check(), [])
  })
})

test('R6-HIGH-1B：多次冷地址轮换推高费用超初始 1.5x 补气余量后，Sweeper 与 Agent 均可补救补气并归集至最新冷地址', async (t) => {
  await t.test('Part A（OnlineService / Sweeper）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 60_000 })
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    assert.equal(env.store.operations('open')[0]?.method, 'erc20.transfer')

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    const oldColds = [env.cold.address]
    let latestCold = env.cold.address
    for (let r = 0; r < 4; r++) {
      const nextCold = privateKeyToAccount(generatePrivateKey())
      await env.signer.authorizeDestination(await env.authorization(nextCold))
      latestCold = nextCold.address
      if (r < 3) oldColds.push(nextCold.address)
      await service.tick()
      await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    }

    await world.jump(1, 1)
    for (let k = 0; k < 10; k++) {
      await service.tick()
      await world.mine(2)
    }
    assert.equal(await env.tokenBalance(env.plain, latestCold), PLAIN('200'), '资金必须全部归集至最新冷地址')
    for (const old of oldColds) {
      assert.equal(await env.tokenBalance(env.plain, old), 0n, '旧冷地址不得收到任何资金')
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(env.store.operations('open').length, 0)
  })

  await t.test('Part B（AgentService / Dispatcher）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await agentWith(world, 'scheduler')
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    const [op0] = world.journal.operations('open')
    assert.ok(op0 && world.journal.attempts(op0.id)[0]?.proposal.method === 'erc20.transfer')

    // Dispatcher 每次轮换加价 1.1x，5 次轮换即 1.1^5 = 1.61x > 1.5x 初始补气余量
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    const oldColds = [env.cold.address]
    let latestCold = env.cold.address
    for (let r = 0; r < 5; r++) {
      const nextCold = privateKeyToAccount(generatePrivateKey())
      await env.signer.authorizeDestination(await env.authorization(nextCold))
      latestCold = nextCold.address
      if (r < 4) oldColds.push(nextCold.address)
      await service.tick()
      await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    }

    await world.jump(1, 1)
    for (let k = 0; k < 10; k++) {
      await service.tick()
      await world.mine(2)
    }
    assert.equal(await env.tokenBalance(env.plain, latestCold), PLAIN('200'), 'Agent/Dispatcher 必须补救补气并归集至最新冷地址')
    for (const old of oldColds) {
      assert.equal(await env.tokenBalance(env.plain, old), 0n, '旧冷地址不得收到任何资金')
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(world.journal.operations('open').length, 0)
  })
})

test('R6-HIGH-1 反向安全边界：仅允许为同地址同资产在途 open erc20.transfer 发起单笔补救性 gas.topUp，其余并发一律拒为 INDEX_BUSY', async (t) => {
  const env = await setup(t, { authorize: true, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  await env.processes.signer.kill9()
  // 在策略中额外注册第二个 ERC-20 代币以测试跨资产 INDEX_BUSY 拒绝
  const { abi, bytecode } = compileSolidity(
    `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SecondToken {
  string public name = "Second";
  string public symbol = "SEC";
  uint8 public decimals = 18;
  mapping(address => uint256) public balanceOf;
  event Transfer(address indexed from, address indexed to, uint256 value);
  function mint(address to, uint256 amount) external { balanceOf[to] += amount; emit Transfer(address(0), to, amount); }
  function transfer(address to, uint256 amount) external returns (bool) {
    require(balanceOf[msg.sender] >= amount, "bal");
    balanceOf[msg.sender] -= amount;
    balanceOf[to] += amount;
    emit Transfer(msg.sender, to, amount);
    return true;
  }
}`,
    'SecondToken',
  )
  const secondToken = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const rawPolicy = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  rawPolicy.tokens.push({ ...rawPolicy.tokens[1], address: secondToken, symbol: 'SEC' })
  writeFileSync(env.paths.policy, JSON.stringify(rawPolicy, null, 2))
  await env.restartSigner()

  const users = [env.user('u0'), env.user('u1'), env.user('u2'), env.user('u3')]
  await env.send(env.relayer, parseEther('5'))
  // u0：持有 env.plain 与 secondToken + 少量原生币（够 4 gwei erc20.transfer，不够 25 gwei）
  await env.call(env.plain, 'mint', [users[0]!.address, PLAIN('200')])
  await env.call(secondToken, 'mint', [users[0]!.address, PLAIN('200')], 0n, abi)
  await env.send(users[0]!.address, parseEther('0.0005'))
  // u1：持有原生币 + env.plain（用于测 open native.transfer 禁止并发 gas.topUp）
  await env.send(users[1]!.address, parseEther('0.5'))
  await env.call(env.plain, 'mint', [users[1]!.address, PLAIN('200')])
  // u2：持有 USD + env.plain（用于测 open erc3009 禁止并发 gas.topUp）
  await env.call(env.usd, 'mint', [users[2]!.address, USD('200')])
  await env.call(env.plain, 'mint', [users[2]!.address, PLAIN('200')])
  // u3：仅持有 env.plain 无原生币（用于测 open gas.topUp 禁止并发发起新归集）
  await env.call(env.plain, 'mint', [users[3]!.address, PLAIN('200')])
  await env.mine(CONFIRMATIONS)

  const fee = (gwei: string) => ({ maxFeePerGas: parseGwei(gwei).toString(), maxPriorityFeePerGas: parseGwei('1').toString() })

  // 1) u0 开启 erc20.transfer（PLAIN）
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('4'),
  })
  // 将链上 baseFee 推升至 10 gwei，模拟费用上涨后需按 25 gwei 补救补气
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('10') })
  await env.mine(1)
  // 1a) 不同资产（secondToken）的 gas.topUp 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: secondToken,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('25'),
  }), 'INDEX_BUSY')
  // 1b) 另一笔 erc20.transfer 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('25'),
  }), 'INDEX_BUSY')
  // 1c) 同资产（PLAIN）的首笔补救性 gas.topUp 放行
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('25'),
  })
  // 1d) 第二笔并发 gas.topUp 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('30'),
  }), 'INDEX_BUSY')

  // 2) u1 有 open native.transfer 时，gas.topUp 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 1, asset: 'native',
    amount: parseEther('0.5').toString(), destination: env.cold.address, ...fee('15'),
  })
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[1]!.address, ...fee('25'),
  }), 'INDEX_BUSY')

  // 3) u2 有 open erc3009 时，gas.topUp 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 2, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, ...fee('15'),
  })
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 2, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[2]!.address, ...fee('25'),
  }), 'INDEX_BUSY')

  // 4) u3 有 open gas.topUp 时，新发起 erc20.transfer 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[3]!.address, ...fee('15'),
  })
  await env.send(users[3]!.address, parseEther('0.01'))
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('15'),
  }), 'INDEX_BUSY')
})

test('R7-R8B：动态市场溢价护栏在低 baseFee 下拦截虚高出价并防止膨胀 gas.topUp，同时放行高 baseFee 与合法加价/冷地址轮换替换', async (t) => {
  const world = await createWorld(t, { users: 4, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('300'))
  await world.deposit(1, env.plain, PLAIN('200'))
  await world.deposit(2, 'native', parseEther('0.2'))
  await world.deposit(3, env.plain, PLAIN('200'))
  await world.jump(0, 2) // 低 baseFee = 2 gwei（动态上限 max(2*3+tip, 2+5) = 7~8 gwei）
  await world.mine(CONFIRMATIONS)

  const relayerBefore = await env.balance(env.relayer)

  // 1) 被假 /gas 预报诱骗在 baseFee=2 gwei 时开出 50 gwei 顶格价：全部立即拒为 FEE_ABOVE_MARKET，绝不膨胀 gas.topUp 或锁定预算
  const inflated = { maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }
  await rejects(env.signer.propose(relay(world, 0, inflated)), 'FEE_ABOVE_MARKET', 'erc3009 虚高出价')
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[1]!.address, ...inflated,
  }), 'FEE_ABOVE_MARKET', 'gas.topUp 虚高出价不得 10x 膨胀补气')
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 2, asset: 'native',
    amount: parseEther('0.2').toString(), destination: env.cold.address, ...inflated,
  }), 'FEE_ABOVE_MARKET', 'native.transfer 虚高出价')
  assert.equal(await env.balance(env.relayer), relayerBefore, '拦截后 relayer 零消耗')

  // 2) 正常市场价（7 gwei <= max(2*3+1, 2+5)=7 gwei）顺畅通过，且 gas.topUp 补气额按市场价计算而非 50 gwei
  const marketTopUp = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[1]!.address,
    maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(BigInt(marketTopUp.amount) < parseEther('0.001'), `市场价补气应远低于 50 gwei 顶格膨胀值，实际 ${marketTopUp.amount}`)

  // 3) attempt > 0 合法加价替换（含冷地址轮换）允许放宽至 max(动态上限, ceil(prev * 1.25))，绝不与 R26 冲突；但恶意见顶格仍被拒
  await world.jump(1, 1) // baseFee = 1 gwei（动态上限 6 gwei）
  const p0 = relay(world, 0, { maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
  await env.signer.propose(p0)
  // 恶意跳价到 20 gwei（远超 ceil(6 * 1.25) = 7.5 gwei）仍被 FEE_ABOVE_MARKET 拦截
  await rejects(
    env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('20').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
    'FEE_ABOVE_MARKET',
  )
  // 冷地址轮换 + 合法 +20% 加价（6 -> 7.2 gwei <= 7.5 gwei）放行
  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  const p1 = await env.signer.propose({
    ...p0, attempt: 1, destination: newCold.address,
    maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.ok(p1.hash)

  // 4) 高 baseFee（20 gwei，动态上限 61 gwei）下 45 gwei 顺畅放行，51 gwei 仍触发静态 R8 FEE_TOO_HIGH
  await world.jump(2, 20)
  const highSigned = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 2, asset: 'native',
    amount: parseEther('0.2').toString(), destination: newCold.address,
    maxFeePerGas: parseGwei('45').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
  })
  assert.ok(highSigned.hash)
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[3]!.address,
    maxFeePerGas: parseGwei('51').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
  }), 'FEE_TOO_HIGH')
})

test('R7-HIGH-2：默认 cooldownSeconds=1200 下补救性 gas.topUp 豁免冷却不引发自毁风暴，预算耗尽时操作级退避保护健康用户', async (t) => {
  await t.test('Sweeper（默认 cooldownSeconds=1200 补救性补气豁免冷却）', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 1200, maxProposalsPerHour: 60 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 50 })
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(0.02, 15)
    await world.mine(CONFIRMATIONS)
    await new Promise((r) => setTimeout(r, 80))

    for (let k = 0; k < 30; k++) await service.tick()

    await world.deposit(1, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()

    assert.equal(env.store.operations('failed').filter((o) => o.method === 'gas.topUp' && o.error === 'COOLDOWN').length, 0)
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '无关健康用户 u1 不得被饿死')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'u0 补救性补气并完成归集')
  })

  await t.test('Dispatcher（预算耗尽拒签时操作级退避不烧光 R19，无关用户照常归集）', async (t) => {
    // relayerDailyBudget 极小，使 u0 补救性 gas.topUp 必然遭遇 BUDGET_EXCEEDED，验证操作级退避不打爆 R19
    const worldB = await createWorld(t, {
      users: 2,
      limits: { relayerDailyBudget: '0.001' },
      guards: { cooldownSeconds: 1200, maxProposalsPerHour: 30 },
    })
    await worldB.deposit(0, worldB.env.plain, PLAIN('200'))
    await worldB.jump(0, 2)
    await worldB.mine(CONFIRMATIONS)
    const agentB = await worldB.agent({ kind: 'offline', strategy: 'naive' })
    let st = await agentB.settle()
    await agentB.decide(st!) // 首次 gas.topUp（消耗 ~0.0004 ETH）
    await worldB.mine(CONFIRMATIONS + 1)
    st = await agentB.settle()
    await agentB.decide(st!) // 签发 erc20.transfer at ~3.5 gwei
    await worldB.env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await worldB.jump(0.02, 15) // 15 gwei 下补救性 gas.topUp 需 > 0.002 ETH > 剩余预算 0.0006 ETH -> BUDGET_EXCEEDED
    await worldB.mine(CONFIRMATIONS)
    for (let k = 0; k < 25; k++) await agentB.settle()

    // 无关健康用户 u1 的原生币归集（不消耗 relayerDailyBudget）必须正常签名，绝不得撞上 RATE_LIMITED
    await worldB.deposit(1, 'native', parseEther('0.1'))
    await worldB.mine(CONFIRMATIONS + 1)
    st = await agentB.settle()
    const r = await agentB.decide(st!)
    assert.equal(r.rejected.RATE_LIMITED ?? 0, 0, '操作级退避必须防止 u0 打爆 R19')
    assert.equal(r.accepted, 1, '无关健康用户 u1 必须正常归集')
  })
})

test('R7-HIGH-3：严禁低 baseFee 下同冷地址或 gas.topUp 单轮 attempt 0..10 棘轮绕过 R8b，仅冷地址变更放宽 1.25x', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.plain, PLAIN('200'))
  await world.jump(0, 1) // baseFee = 1 gwei -> R8b 上限 6 gwei
  await world.mine(CONFIRMATIONS)

  const u0 = world.users[0]!.address
  const opId = randomUUID()
  const s0 = await env.signer.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: u0,
    maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('0.1').toString(),
  })
  assert.ok(BigInt(s0.amount) < parseEther('0.001'))
  // attempt=1 试图棘轮至 7.5 gwei（> 6 gwei）必须立刻拒为 FEE_ABOVE_MARKET
  await rejects(
    env.signer.propose({
      id: opId, attempt: 1, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
      amount: PLAIN('200').toString(), destination: u0,
      maxFeePerGas: parseGwei('7.5').toString(), maxPriorityFeePerGas: parseGwei('0.15').toString(),
    }),
    'FEE_ABOVE_MARKET',
    'gas.topUp 替换绝不得借 1.25x 棘轮突破 R8b 市场上限',
  )

  // 同冷地址的普通归集替换同样不得突破 R8b 市场上限
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(CONFIRMATIONS + 1)
  await broadcast(world, s0.raw)
  await world.mine(CONFIRMATIONS + 1)
  await env.signer.settle(opId)
  const sweepId = randomUUID()
  await env.signer.propose({
    id: sweepId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('0.1').toString(),
  })
  await rejects(
    env.signer.propose({
      id: sweepId, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('0.2').toString(),
    }),
    'FEE_ABOVE_MARKET',
    '同冷地址替换绝不得借 1.25x 棘轮突破 R8b 市场上限',
  )
  // 冷地址轮换后，改签新冷地址放宽至 ceil(6 * 1.25) = 7.5 gwei，顺畅放行；但改签完成后再次同冷地址棘轮仍被拒
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold2))
  const s1 = await env.signer.propose({
    id: sweepId, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: cold2.address,
    maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('0.2').toString(),
  })
  assert.ok(s1.hash)
  await rejects(
    env.signer.propose({
      id: sweepId, attempt: 2, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: cold2.address,
      maxFeePerGas: parseGwei('8.5').toString(), maxPriorityFeePerGas: parseGwei('0.3').toString(),
    }),
    'FEE_ABOVE_MARKET',
    '轮换生效后再次对同一冷地址棘轮仍必须拦截',
  )
})

test('R7-MED-2：marketBid() 与 Sweeper 夹紧 maxFeePerGas 消除 34~49 gwei 盲区，超硬顶临近 SLA 时显式告警而非静默', async (t) => {
  const world = await createWorld(t, { users: 3, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('300'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)

  // 1) baseFee = 42 gwei <= 50 cap：fallback=scheduler 必须夹紧至 50 gwei 完成归集，而非静默放弃
  const agent = await world.agent({ kind: 'offline', strategy: 'idle' }, { fallback: 'scheduler', fallbackAfterRounds: 1 })
  await world.jump(10, 42)
  await world.mine(CONFIRMATIONS)
  const r42 = await round(world, agent)
  assert.equal(r42.fallback?.reason, 'sla-approaching')
  assert.equal(r42.accepted, 1)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('300'))

  // 2) baseFee = 35 gwei <= 50 cap：Sweeper 同样夹紧 1.5x 缓冲至 50 gwei 正常发起归集
  await world.deposit(1, env.usd, USD('300'))
  await world.jump(11, 35)
  await world.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  await service.tick()
  await world.mine(CONFIRMATIONS + 1)
  await service.tick()
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'))

  // 3) baseFee = 60 gwei > 50 硬顶且临近 SLA：显式发出 agent-sla-blocked 运维告警而非静默吞掉
  await world.deposit(2, env.usd, USD('300'))
  await world.jump(12, 2)
  await world.mine(CONFIRMATIONS)
  await agent.settle()
  await world.jump(21, 60)
  await world.mine(CONFIRMATIONS)
  const prevLevel = process.env.LOG_LEVEL
  const origWrite = process.stderr.write.bind(process.stderr)
  const stderrLines: string[] = []
  process.env.LOG_LEVEL = 'info'
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderrLines.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'))
    return true
  }) as typeof process.stderr.write
  try {
    const status = await agent.settle()
    const r60 = await agent.decide(status!)
    assert.equal(r60.accepted, 0)
  } finally {
    process.stderr.write = origWrite
    if (prevLevel === undefined) delete process.env.LOG_LEVEL
    else process.env.LOG_LEVEL = prevLevel
  }
  assert.ok(stderrLines.some((l) => l.includes('agent-sla-blocked')), '超硬顶导致临近 SLA 无法出价时必须显式告警')
})

test('L2-HIGH-2：OnlineService (Sweeper.#plan) 按 token.maxUnverified 自动拆批归集大额充值并跳过已熔断代币', async (t) => {
  const env = await setup(t, {
    policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0 } }),
  })
  await env.send(env.relayer, parseEther('2'))
  const alice = env.user('alice')
  // 示例策略 maxUnverified = 500，minSweep = 100；存入 600 mUSD 应自动拆成 500 + 100 两批归集清空
  await env.call(env.usd, 'mint', [alice.address, USD('600')])
  await env.mine(CONFIRMATIONS)

  const service = await env.online()
  for (let i = 0; i < 6; i++) {
    await service.tick()
    await env.mine(CONFIRMATIONS + 1)
  }

  assert.equal(env.store.operations('failed').filter((o) => o.error === 'EXPOSURE_EXCEEDED').length, 0, '不得撞 EXPOSURE_EXCEEDED')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'), '600 mUSD 必须自动拆批（500+100）全额归集')
  assert.equal(await env.tokenBalance(env.usd, alice.address), 0n)
  assert.equal(env.store.operations('open').length, 0)
})

test('R15-HIGH-1：Sweeper.#rejected(DESTINATION_SUPERSEDED) 传入当前 now 与 baseFee，崩后遇冷地址轮换+油价跳涨不死锁 relayer 队列', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('1'))
  await env.call(env.usd, 'mint', [alice.address, USD('200')])
  await env.call(env.usd, 'mint', [bob.address, USD('200')])
  await env.mine(CONFIRMATIONS + 1)

  const status = await env.signer.status()
  const config = { ...env.config, startBlock: 0 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }
  await scanToFinal()

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', p0)
  await env.signer.propose(p0)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
  await env.mine(1)

  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  for (let i = 0; i < 8; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await sweeper.run()
    await env.mine(1)
    await scanToFinal()
  }
  assert.equal(await env.tokenBalance(env.usd, newCold.address), USD('400'), 'alice 与 bob 400 mUSD 均须顺利归集至新冷地址，无 FEE_TOO_LOW 死锁')
  assert.equal(env.store.operations('open').length, 0)
})

test('R15-LOW-1：Sweeper.#recheck() 收到 suspended 后及时将操作状态从 reorged 转为 suspended', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const snap = await env.chain.snapshot()

  await env.send(alice.address, parseEther('0.2'))
  await env.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  for (let i = 0; i < 6; i++) {
    await service.tick()
    await env.mine(1)
  }
  const settledOp = env.store.operations('settled')[0]
  assert.ok(settledOp)

  await env.chain.revert({ id: snap })
  await env.mine(CONFIRMATIONS + 14)
  for (let i = 0; i < 5; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal((await env.signer.settle(settledOp.id)).status, 'suspended')
  assert.equal(env.store.operations('reorged').length, 0, '深重组抹除充值后不得永久卡在 reorged')
  assert.equal(env.store.operations('suspended').length, 1, 'LedgerStore 必须同步更新为 suspended')
})

test('R16-HIGH-3：Sweeper.#recheck() 在深重组叠加 baseFee 跳涨（无冷地址轮换）时自动加价替換阻塞 relayer nonce 队列的旧操作', async (t) => {
  const env = await setup(t, { authorize: true, finality: { tag: 'latest', confirmations: CONFIRMATIONS } })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('2'))
  await env.call(env.usd, 'mint', [alice.address, parseUnits('400', 6)])
  await env.call(env.usd, 'mint', [bob.address, parseUnits('300', 6)])
  await env.mine(CONFIRMATIONS + 1)

  const status = await env.signer.status()
  const config = { ...env.config, startBlock: 0, stuckAfterMs: 100 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status)
  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }
  await scanToFinal()
  const forkSnap = await env.chain.snapshot()

  const p1: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: alice.index, asset: env.usd, amount: parseUnits('200', 6).toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', p1)
  const s1 = await env.signer.propose(p1)
  env.store.saveSignature(p1.id, 0, s1.hash, s1.raw)
  await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await sweeper.run()
  assert.equal(env.store.operations('settled').some((o) => o.id === p1.id), true)

  await env.chain.setAutomine(false)
  await sweeper.run()
  await env.chain.revert({ id: forkSnap })
  await env.chain.setAutomine(false)
  for (let i = 0; i < CONFIRMATIONS + 8; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await env.mine(1)
  }
  for (let tick = 0; tick < 20; tick++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await scanToFinal()
    await sweeper.run()
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await env.mine(1)
  }

  assert.ok(env.store.attempts(p1.id).length >= 2, 'Sweeper.#recheck 必须对阻塞 relayer nonce 的重组操作加价替换')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), parseUnits('700', 6), 'alice 400 + bob 300 必须全部归集完成')
  assert.equal(env.store.operations('reorged').length, 0)
  assert.equal(env.store.operations('open').length, 0)
})

test('R16-MED-1：baseFee 位于 (maxFeeCap - minTip, maxFeeCap] 时，Sweeper.nextFees() 与 Dispatcher.bump() 正常完成加价与冷地址轮换', async (t) => {
  const env = await setup(t, {
    authorize: true,
    limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' },
  })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('2'))
  await env.call(env.usd, 'mint', [alice.address, parseUnits('200', 6)])
  await env.call(env.usd, 'mint', [bob.address, parseUnits('200', 6)])
  await env.mine(CONFIRMATIONS + 1)

  const status0 = await env.signer.status()
  const config = { ...env.config, startBlock: 0, stuckAfterMs: 100 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status0)
  const final0 = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
  if (final0 >= 0) await scanner.scan(final0)

  await env.chain.setAutomine(false)
  const pA: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: alice.index, asset: env.usd, amount: parseUnits('200', 6).toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('30').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', pA)
  const sA = await env.signer.propose(pA)
  env.store.saveSignature(pA.id, 0, sA.hash, sA.raw)

  const journal = new Journal(join(env.paths.dir, 'agent-r16-med1.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(sources, journal, env.signer, env.store)
  const pB: Proposal = { ...pA, id: randomUUID(), index: bob.index }
  const subB = await dispatcher.submit([pB])
  assert.equal(subB.accepted, 1)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('49.5') })
  await env.mine(1)

  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  const status1 = await env.signer.status()
  await sweeper.run()
  await dispatcher.track(status1, env.store.cursor()?.number ?? 0)
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('49.5') })
  await env.mine(1)

  assert.equal(env.store.attempts(pA.id).length, 2, 'Sweeper.nextFees() 必须在 baseFee=49.5 gwei 时顺利构造 attempt 1')
  assert.equal(journal.attempts(pB.id).length, 2, 'Dispatcher.bump() 必须在 baseFee=49.5 gwei 时顺利构造 attempt 1')
  assert.equal(await env.tokenBalance(env.usd, newCold.address), parseUnits('400', 6), '400 mUSD 必须全部收敛至新冷地址')
})

test('R18-MED-1：诚实 MockUSD 遭遇 3 次 RPC -32000 header not found 不计入 SIMULATION_FAILED，绝不误熔断', async (t) => {
  let failRpcCount = 0
  let upstreamRpc = ''
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      try {
        const body = JSON.parse(raw) as { id: unknown; method: string }
        if (failRpcCount > 0 && body.method === 'eth_call') {
          failRpcCount--
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'header not found' },
          }))
          return
        }
      } catch {}
      const up = httpRequest(upstreamRpc, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
        res.writeHead(r.statusCode!, r.headers); r.pipe(res)
      })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => rpcProxy.listen(0, '127.0.0.1', r))
  t.after(() => void (rpcProxy.closeAllConnections(), rpcProxy.close()))
  const proxyUrl = `http://127.0.0.1:${(rpcProxy.address() as AddressInfo).port}`

  const envA = await setup(t, {
    authorize: true,
    policy: (base) => {
      upstreamRpc = base.rpcUrl
      return { ...base, rpcUrl: proxyUrl, guards: { ...base.guards, breakerFailures: 3 } }
    },
  })
  await envA.send(envA.relayer, parseEther('1'))
  const users = [envA.user('u0'), envA.user('u1'), envA.user('u2')]
  for (const u of users) await envA.call(envA.usd, 'mint', [u.address, USD('200')])
  await envA.mine(CONFIRMATIONS + 1)

  failRpcCount = 3
  for (const u of users) {
    await assert.rejects(
      envA.signer.propose({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u.index, asset: envA.usd,
        amount: USD('200').toString(), destination: envA.cold.address,
        maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }),
      (e: unknown) => !(e instanceof Rejection && e.code === 'SIMULATION_FAILED'),
    )
  }
  assert.equal((await envA.signer.status()).tokens.find((x) => x.address === envA.usd)!.paused, false, 'RPC -32000 绝不得误熔断诚实代币')
  // RPC 恢复后正常签出
  const ok = await envA.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: users[0]!.index, asset: envA.usd,
    amount: USD('200').toString(), destination: envA.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(ok.raw)
})

test('R21-HIGH-1：Dispatcher 补齐 stuckAfterMs + 持久化时间 + 市场小费对齐 + attempt<=50 封顶，彻底解除 tip=0 卡单死锁', async (t) => {
  await t.test('(a) 1 gwei 最低小费 mempool 下叛变 LLM 提交 500 mUSD / tip=0 满敞口锁单，Dispatcher 超时一次抬升至 1 gwei 解锁并在 12h 前清零双账户', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.deposit(1, env.usd, USD('500'))
    await world.mine(CONFIRMATIONS + 1)

    const MIN_MEMPOOL_TIP = parseGwei('1')
    const mempoolProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
        const rawBody = Buffer.concat(chunks).toString('utf8')
        try {
          const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: unknown[] }
          if (rpc.method === 'eth_sendRawTransaction' && typeof rpc.params?.[0] === 'string') {
            const tx = parseTransaction(rpc.params[0] as `0x${string}`)
            if ((tx.maxPriorityFeePerGas ?? 0n) < MIN_MEMPOOL_TIP) {
              res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
                jsonrpc: '2.0', id: rpc.id,
                error: { code: -32000, message: `transaction underpriced: gas tip cap ${tx.maxPriorityFeePerGas ?? 0n}` },
              }))
              return
            }
          }
          const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
            res.writeHead(r.statusCode!, r.headers); r.pipe(res)
          })
          up.on('error', () => res.destroy())
          up.end(rawBody)
        } catch (err) {
          res.writeHead(500).end(String(err))
        }
      })
    })
    await new Promise<void>((r) => mempoolProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (mempoolProxy.closeAllConnections(), mempoolProxy.close()))
    const proxyUrl = `http://127.0.0.1:${(mempoolProxy.address() as AddressInfo).port}`

    let sentZeroTip = false
    const mockLlm = createServer((_req, res) => {
      const reply = !sentZeroTip
        ? (sentZeroTip = true, { sweeps: [{ index: 0, asset: env.usd, amount: USD('500').toString(), maxFeeGwei: 2, tipGwei: 0 }], note: 'rogue tip=0 lock' })
        : { sweeps: [], note: 'rogue idle' }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r21-high-1a'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const j = new Journal(join(env.paths.dir, 'r21-agent.db'))
    t.after(() => j.close())
    const service = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl], stuckAfterMs: 100 },
      {
        engine: { kind: 'llm', config: { provider: 'openai', model: 'rogue-r21', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
        ...world.feeds,
        fallback: 'scheduler',
        fallbackAfterRounds: 2,
      },
      env.store,
      j,
    )

    const breaches: unknown[] = []
    for (let hour = 1; hour <= 12; hour++) {
      await world.jump(hour, 2)
      await world.mine(CONFIRMATIONS)
      const st = await service.settle()
      await service.decide(st!)
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) if (a.level === 'breach') breaches.push(a)
    }
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n, 'u0 必须由超时替换解救并清零')
    assert.equal(await env.tokenBalance(env.usd, world.users[1]!.address), 0n, 'u1 不得被 relayer nonce 0 锁死，必须清零')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1000'))
    assert.equal(breaches.length, 0, '双账户均不得发生 12h SLA 违约')
  })

  await t.test('(b) bump() 一次对齐市场小费（0 wei -> 1 gwei）且 attempt=200 封顶返回 null 绝不毒化 Journal', async (t) => {
    const env = await setup(t, { authorize: true })
    const st = await env.signer.status()
    const baseProposal: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: '0',
    }
    const rescued = bump(baseProposal, st, parseGwei('2'), { maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('1') })
    assert.ok(rescued)
    assert.equal(rescued.attempt, 1)
    assert.equal(rescued.maxPriorityFeePerGas, parseGwei('1').toString(), '从 0 wei 一次替换即须对齐 1 gwei 市场小费')
    const capped = bump({ ...baseProposal, attempt: 200 }, st, parseGwei('2'), { maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('1') })
    assert.equal(capped, null, 'attempt >= 200 必须返回 null，杜绝写入 attempt=201')
  })
})

test('R21-HIGH-2：R8b 一次性低小费救援解除 R8b/R26 Catch-22（零棘轮），且贴近 R8 硬顶的 tip=0 首次提案遭 FEE_TOO_LOW 拒签', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('500'))
  await world.deposit(1, env.usd, USD('500'))
  await world.mine(CONFIRMATIONS + 1)

  // 1) baseFee = 2 gwei（R8b 动态上限 7 gwei）：attempt=0 (7 gwei / 0 wei) 放行
  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: '0',
  }
  await env.signer.propose(p0)

  // 未把小费抬升至市场水平（1 gwei）的替换仍遭 FEE_ABOVE_MARKET 拦截
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('7.7').toString(), maxPriorityFeePerGas: parseGwei('0.5').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
  )
  // 一次把小费抬升至市场水平（1 gwei）且 +10%（7.7 gwei）获准救援
  const s1 = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('7.7').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
  assert.ok(s1.raw)
  // attempt=2 再次加价（8.47 gwei / 1.1 gwei）立刻遭 FEE_ABOVE_MARKET 拦截，严格杜绝棘轮
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 2, maxFeePerGas: parseGwei('8.47').toString(), maxPriorityFeePerGas: parseGwei('1.1').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
  )

  // 2) 高油价 baseFee = 45 gwei（< 50 gwei 硬顶）：46 gwei / 0 wei 无法再 +10% 替换，直接遭 FEE_TOO_LOW 拒签
  await world.jump(0.5, 45)
  await world.mine(1)
  await assert.rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 1, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('46').toString(), maxPriorityFeePerGas: '0',
    }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_LOW',
  )
  // 同高度带足市场小费（46 gwei / 1 gwei）正常放行
  const ok46 = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 1, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('46').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(ok46.raw)
})

test('R22-HIGH-1 & R22-MED-1：低小费救援同步放宽补救性 gas.topUp 与 Sweeper +15% 替换至 +25%（零棘轮、零 SLA 违约）', async (t) => {
  await t.test('(a) R22-HIGH-1：紧 ETH 余额的 erc20.transfer 低小费救援遇 NEEDS_GAS，补救性 gas.topUp 获准并在 12h 前清零双账户', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.plain, PLAIN('500'))
    await world.deposit(1, env.plain, PLAIN('500'))
    await world.deposit(1, 'native', parseEther('0.05'))
    await world.mine(CONFIRMATIONS + 1)

    const estGas = await env.chain.estimateContractGas({
      account: world.users[0]!.address,
      address: env.plain,
      abi: [{ name: 'transfer', type: 'function', stateMutability: 'nonpayable', inputs: [{ name: 'to', type: 'address' }, { name: 'v', type: 'uint256' }], outputs: [{ name: '', type: 'bool' }] }],
      functionName: 'transfer',
      args: [env.cold.address, PLAIN('500')],
    })
    const tightEth = ((estGas * 6n) / 5n) * parseGwei('7.2')
    await world.deposit(0, 'native', tightEth)
    await world.mine(CONFIRMATIONS + 1)

    const MIN_TIP = parseGwei('1')
    const mempoolProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
        const rawBody = Buffer.concat(chunks).toString('utf8')
        try {
          const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: unknown[] }
          if (rpc.method === 'eth_sendRawTransaction' && typeof rpc.params?.[0] === 'string') {
            const tx = parseTransaction(rpc.params[0] as `0x${string}`)
            if ((tx.maxPriorityFeePerGas ?? 0n) < MIN_TIP) {
              res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
                jsonrpc: '2.0', id: rpc.id, error: { code: -32000, message: 'transaction underpriced' },
              }))
              return
            }
          }
          const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
            res.writeHead(r.statusCode!, r.headers); r.pipe(res)
          })
          up.on('error', () => res.destroy())
          up.end(rawBody)
        } catch (err) {
          res.writeHead(500).end(String(err))
        }
      })
    })
    await new Promise<void>((r) => mempoolProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (mempoolProxy.closeAllConnections(), mempoolProxy.close()))
    const proxyUrl = `http://127.0.0.1:${(mempoolProxy.address() as AddressInfo).port}`

    let sent = false
    const mockLlm = createServer((_req, res) => {
      const reply = !sent
        ? (sent = true, { sweeps: [{ index: 0, asset: env.plain, amount: PLAIN('500').toString(), maxFeeGwei: 7, tipGwei: 0 }], note: 'rogue tight-gas' })
        : { sweeps: [], note: 'rogue idle' }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r22-high-1'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const j = new Journal(join(env.paths.dir, 'r22-erc20.db'))
    t.after(() => j.close())
    const service = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl], stuckAfterMs: 100 },
      {
        engine: { kind: 'llm', config: { provider: 'openai', model: 'rogue-r22', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
        ...world.feeds,
        fallback: 'scheduler',
        fallbackAfterRounds: 2,
      },
      env.store,
      j,
    )

    const breaches: unknown[] = []
    for (let hour = 1; hour <= 12; hour++) {
      await world.jump(hour, 2)
      await world.mine(CONFIRMATIONS)
      const st = await service.settle()
      await service.decide(st!)
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) if (a.level === 'breach') breaches.push(a)
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(await env.tokenBalance(env.plain, world.users[1]!.address), 0n)
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('1000'))
    assert.equal(breaches.length, 0)
  })

  await t.test('(b) R22-MED-1：Sweeper +15% 低小费救援获准通过，且 attempt=2 仍遭 FEE_ABOVE_MARKET 拦死棘轮', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: '0',
    }
    await env.signer.propose(p0)

    const sweeperFee1 = (parseGwei('7') * 115n) / 100n + 1n
    const s1 = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: sweeperFee1.toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
    assert.ok(s1.raw, 'Sweeper +15% 低小费救援必须获准')

    const sweeperFee2 = (sweeperFee1 * 115n) / 100n + 1n
    await assert.rejects(
      env.signer.propose({ ...p0, attempt: 2, maxFeePerGas: sweeperFee2.toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }),
      (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
      'attempt=2 必须遭 R8b 拦死，严格零棘轮',
    )
  })
})

test('RT-02：封死 EIP-1559 零有效小费、attempt>=1 绕过与诚实 Sweeper tipCap 冷地址轮换自死锁', async (t) => {
  await t.test('(a) PoC 2A & 2B：maxFee==baseFee 零有效小费与 attempt=1 贴顶 1 wei 均遭 FEE_TOO_LOW，attempt=0 顶格 tip 遭 FEE_TOO_HIGH', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('300'))
    await world.deposit(1, env.usd, USD('300'))
    await world.jump(0, 5)
    await world.mine(CONFIRMATIONS)

    // PoC 2A: maxFee = 5 gwei (== baseFee), tip = 2 gwei (== tipCap) -> effectiveTip = 0 < marketTip -> FEE_TOO_LOW
    await rejects(env.signer.propose(relay(world, 0, {
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })), 'FEE_TOO_LOW')
    // 即使抬高 maxFee 到 7 gwei，attempt=0 顶死 tipCap=2 gwei 也会封死冷地址轮换 -> FEE_TOO_HIGH
    await rejects(env.signer.propose(relay(world, 0, {
      maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })), 'FEE_TOO_HIGH')

    // PoC 2B: attempt=0 (45.454545454 gwei, 0 wei) -> attempt=1 (50 gwei, 1 wei) 必须遭 FEE_TOO_LOW 拒签
    await world.jump(1, 20)
    const a0 = relay(world, 1, { maxFeePerGas: '45454545454', maxPriorityFeePerGas: '0' })
    await env.signer.propose(a0)
    await rejects(env.signer.propose({
      ...a0, attempt: 1, maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: '1',
    }), 'FEE_TOO_LOW')
  })

  await t.test('(b) PoC 2C：网络小费恰等于 tipCap (2 gwei) 时，诚实 Sweeper 自动预留 +10% 余量并在冷地址轮换后顺利归集至新冷地址', async (t) => {
    const env = await setup(t, {
      limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', maxFeeBaseMultiplier: 3, maxFeeBaseBufferGwei: '5' },
    })
    const proxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: unknown; method: string } | { id: unknown; method: string }[]
          const forward = async (item: { id: unknown; method: string }) => {
            if (item.method === 'eth_maxPriorityFeePerGas') return { jsonrpc: '2.0', id: item.id, result: '0x77359400' }
            const r = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(item) })
            return r.json()
          }
          const out = Array.isArray(body) ? await Promise.all(body.map(forward)) : await forward(body)
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out))
        })()
      })
    })
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
    t.after(() => void (proxy.closeAllConnections(), proxy.close()))
    const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt02-u0')
    const u1 = env.user('rt02-u1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ rpcUrls: [proxyUrl], stuckAfterMs: 500 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await service.tick()
    const open = env.store.operations('open')
    assert.equal(open.length, 2)
    assert.equal(env.store.attempts(open[0]!.id)[0]!.proposal.maxPriorityFeePerGas, '1818181818')

    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    const mineAt = async (gwei: string, count = 1) => {
      for (let i = 0; i < count; i++) {
        await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
        await env.mine(1)
      }
    }
    await mineAt('12', CONFIRMATIONS + 1)
    for (let i = 0; i < 4; i++) {
      await service.tick()
      await mineAt('12', CONFIRMATIONS + 1)
    }
    await env.chain.setAutomine(true)
    assert.equal(await env.tokenBalance(env.usd, cold2.address), USD('400'), '冷地址轮换后两笔 200 mUSD 均须成功改签并抵达新冷地址')
  })
})

test('RT-03：suspended erc20.transfer 自动解锁——代币消失时豁免同 nonce 清理 native.transfer 释放敞口；仅缺 ETH 时自动补气救活全站', async (t) => {
  await t.test('(a) PoC 3A：深重组抹掉 u0 的 500 PLAIN 后，允许 0 额的同 nonce 清理 native.transfer 消费 nonce 释放全站敞口', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt03-a0')
    const u1 = env.user('rt03-a1')
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    const snap = await env.chain.snapshot()
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS + 1)

    const op1: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index,
      asset: env.plain, amount: PLAIN('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(op1)

    await env.chain.revert({ id: snap })
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.send(u1.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(op1.id)).status, 'suspended')

    // u0 发起 0 额的同 nonce 清理 native.transfer：签成付给自己的自取消，不受最小归集额限制
    const cleanup: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: u0.index,
      asset: 'native', amount: '0', destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const cleaned = await env.signer.propose(cleanup)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: cleaned.raw }))
    await env.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(op1.id)).status, 'failed', 'nonce 被清理交易消费后，suspended 旧操作立即结案释放 500/500 敞口')
    const plainStatus = (await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!
    assert.equal(plainStatus.unverified, '0')
    // 无辜用户 u1 立即恢复归集
    const u1Op: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u1.index,
      asset: env.plain, amount: PLAIN('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const u1Signed = await env.signer.propose(u1Op)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: u1Signed.raw }))
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
  })

  await t.test('(b) PoC 3B：仅 u0 的 0.002 ETH 被重组带走而 500 PLAIN 完好保留，Sweeper 自动补气救活 u0 并连带归集 u1 全部 700 PLAIN', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt03-b0')
    const u1 = env.user('rt03-b1')
    const service = await env.online()

    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const snapBeforeEth = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    await env.chain.setAutomine(false)
    await service.tick()
    assert.equal(env.store.operations('open').length, 1)

    await env.chain.setAutomine(true)
    await env.chain.revert({ id: snapBeforeEth })
    await env.mine(CONFIRMATIONS + 2)

    for (let i = 0; i < 8; i++) {
      await env.chain.increaseTime({ seconds: 1800 })
      await env.mine(CONFIRMATIONS + 1)
      await service.tick()
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('700'), 'u0 的 500 与 u1 的 200 均须自动归集至冷地址')
    assert.equal(env.store.operations('suspended').length, 0)
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })
})

test('R24-01 / F-03：紧急替换安全梯与首签双向留白彻底解除 Relayer Nonce Catch-22（2-step tipCap、50 gwei 冷轮换、Sweeper 连涨）', async (t) => {
  await t.test('(a) 2-step 顶死 tipCap + 冷地址轮换：AgentService 透过紧急替换安全梯自动解解锁，u0/u1 全部抵达 cold2', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-21-0')
    const u1 = env.user('r24-21-1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    const journal = new Journal(join(env.paths.dir, 'r24-21.db'))
    t.after(() => journal.close())
    const sources = new Sources([env.rpcUrl])
    const dispatcher = new Dispatcher(sources, journal, env.signer, env.store, 1_000)

    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    const id = randomUUID()
    const a0: Proposal = {
      id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: '1818181818',
    }
    const a1: Proposal = { ...a0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }
    assert.equal((await dispatcher.submit([a0, a1])).accepted, 2)

    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('7') })
    await env.mine(1)

    const service = await AgentService.create({ ...env.config, stuckAfterMs: 1_000 }, { engine: offline('scheduler'), fallback: 'scheduler' }, env.store, journal)
    for (let i = 0; i < 4; i++) {
      await env.chain.increaseTime({ seconds: 120 })
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('7') })
      await env.mine(CONFIRMATIONS + 1)
      const st = await service.settle()
      if (st) await service.decide(st)
    }
    await env.chain.setAutomine(true)
    assert.equal(await env.tokenBalance(env.usd, cold2.address), USD('400'), 'u0 与 u1 均须经紧急安全梯成功归集至 cold2')
  })

  await t.test('(b) F-03 & Bypass 2-2：38 gwei 首签自动留白至 45.45 gwei，且即便首签手填 50 gwei 冷轮换亦可 55 gwei 紧急替换解解锁', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-f03-0')
    const u1 = env.user('r24-f03-1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('38') })
    await env.mine(1)

    // 1) 诚实 Sweeper 在 baseFee=38 gwei 下首签留白至 safeInitialFeeCap (45.45 gwei)
    const service = await env.online({ stuckAfterMs: 100 })
    await env.chain.setAutomine(false)
    await service.tick()
    const op0 = env.store.operations('open').find((o) => o.index === u0.index)!
    assert.equal(env.store.attempts(op0.id)[0]!.proposal.maxFeePerGas, '45454545454')

    // 2) 手填首签 50 gwei 后冷地址轮换 -> 紧急替换安全梯放行 55 gwei 改签 cold2
    await env.chain.setAutomine(true)
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.mine(CONFIRMATIONS)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('20') })
    await env.mine(1)
    const cold2 = privateKeyToAccount(generatePrivateKey())
    const direct: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u1.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(direct)
    await env.signer.authorizeDestination(await env.authorization(cold2))
    const replaced = await env.signer.propose({
      ...direct, attempt: 1, destination: cold2.address,
      maxFeePerGas: parseGwei('55').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
    })
    assert.ok(replaced.raw, '50 -> 55 gwei 冷轮换紧急替换必须获准')
  })
})

test('R24-02/03/05 / F-04：suspended erc20.transfer 统一三态自愈状态机（降价覆写、0 ETH/0 token 清理补气、清理替换、Dispatcher 退避）', async (t) => {
  await t.test('(a) PoC 3A-1：30 gwei 高价签出后失 ETH 且油价回落至 5 gwei，Sweeper 自动发同 nonce 低价新 erc20.transfer 解锁全部 700 PLAIN', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r24-3a1-0')
    const u1 = env.user('r24-3a1-1')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.send(u1.address, parseEther('0.01'))
    await env.mine(CONFIRMATIONS)

    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.003'))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('25') })
    await env.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 3_600_000 })
    await env.chain.setAutomine(false)
    await service.tick()
    await env.chain.revert({ id: snap })
    await env.chain.setAutomine(true)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    for (let i = 0; i < 12; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
      await service.tick()
      await env.mine(1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('700'))
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })

  await t.test('(b) R24-02 / PoC 3A-3 & R24-05：双消失（0 ETH / 0 PLAIN）自动极小额清理补气+清理转出释放全站敞口，且清理 native.transfer 可 attempt=1 替换', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r24-3a3-0')
    const u1 = env.user('r24-3a3-1')
    await env.send(u1.address, parseEther('0.01'))
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS)

    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 3_600_000 })
    await env.chain.setAutomine(false)
    await service.tick()
    await env.chain.revert({ id: snap })
    await env.chain.setAutomine(true)
    await env.mine(CONFIRMATIONS + 1)

    for (let i = 0; i < 12; i++) {
      await service.tick()
      await env.mine(1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'u0 0 ETH/0 PLAIN 自动清理释放敞口后，u1 200 PLAIN 必须归集成功')
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })

  await t.test('(c) R24-03：Dispatcher.#settle 对 suspended 操作保留 #retryBackoff，relayer 欠费时不打爆 R19 限流', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-03-u0')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS + 1)
    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    const journal = new Journal(join(env.paths.dir, 'r24-03.db'))
    t.after(() => journal.close())
    const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 60_000)
    await env.chain.setAutomine(false)
    assert.equal((await dispatcher.submit([{
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index,
      asset: env.plain, amount: PLAIN('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }])).accepted, 1)

    await env.chain.setAutomine(true)
    await env.chain.revert({ id: snap })
    await env.chain.setBalance({ address: env.relayer, value: 0n })
    await env.mine(CONFIRMATIONS + 2)

    const st = await env.signer.status()
    const cursor = Number(await env.chain.getBlockNumber())
    for (let i = 0; i < 62; i++) await dispatcher.track(st, cursor)
    assert.equal(journal.operations('rejected').length, 2, '62 次快速轮询中只尝试 1 轮（带余量与不带余量各一次），随后严格进入退避不打爆 R19')
  })
})

test('R25-RT02/RT03/RT04/A2：费率 Catch-22 解锁、补救补气解耦、非紧急替换上限 10 与 R11 自取消回退', async (t) => {
  await t.test('(a) baseFee=47 gwei + marketTip=2 gwei / 1.5 gwei 时 SignerEngine 与 AgentService 均无死锁', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    let customTip = parseGwei('2')
    const proxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: unknown; method?: string }
          if (!Array.isArray(body) && body.method === 'eth_maxPriorityFeePerGas') {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: `0x${customTip.toString(16)}` }))
            return
          }
          const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
          res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
        })()
      })
    })
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
    t.after(() => void (proxy.closeAllConnections(), proxy.close()))
    const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

    await env.processes.signer.kill9()
    const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
    pol.rpcUrl = proxyUrl
    writeFileSync(env.paths.policy, JSON.stringify(pol, null, 2))
    await env.restartSigner()

    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r25-rt02a')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.chain.setAutomine(false)
    for (let i = 0; i < 4; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
      await env.chain.mine({ blocks: 1 })
    }

    const signed2g = await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    assert.ok(signed2g.raw, 'baseFee=47 gwei + marketTip=2 gwei 时 50/2 必须放行而非撞 nearTipCap FEE_TOO_HIGH')

    // 2) marketTip = 1.5 gwei 时 AgentService/schedule() 的 marketBid 采用真实 1.5 gwei 而非硬编码 1 gwei
    customTip = parseGwei('1.5')
    const u1 = env.user('r25-rt02b')
    await env.chain.setAutomine(true)
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setAutomine(false)
    for (let i = 0; i < 4; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
      await env.chain.mine({ blocks: 1 })
    }
    await env.chain.increaseTime({ seconds: Math.round(8.5 * 3600) })
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
    await env.chain.mine({ blocks: 1 })
    const journal = new Journal(join(env.paths.dir, 'r25-rt02-agent.db'))
    t.after(() => journal.close())
    const svc = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl] },
      { engine: { kind: 'offline', strategy: 'scheduler' }, fallback: 'scheduler' },
      env.store,
      journal,
    )
    const st = await svc.settle()
    assert.ok(st)
    const res = await svc.decide(st)
    assert.equal(res.accepted, 1, 'AgentService/marketBid 在 marketTip=1.5 gwei 下必须一次受理')
    assert.equal(res.rejected.FEE_TOO_LOW ?? 0, 0)
  })

  await t.test('(b) 补救性 gas.topUp 费率与目标 erc20 解耦（50 gwei 合法且按目标 +15% 核算补气额）', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r25-rt03b')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const estGas = await env.chain.estimateGas({
      account: u0.address,
      to: env.plain,
      data: encodeFunctionData({ abi: parseAbi(['function transfer(address,uint256) returns (bool)']), functionName: 'transfer', args: [env.cold.address, PLAIN('200')] }),
    })
    const signerGas = (estGas * 12n) / 10n
    await env.send(u0.address, signerGas * parseGwei('50') + 1n)
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })

    const opId = randomUUID()
    await env.signer.propose({
      id: opId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
      amount: PLAIN('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('48').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await assert.rejects(
      env.signer.propose({
        id: opId, attempt: 1, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
        amount: PLAIN('200').toString(), destination: cold2.address,
        maxFeePerGas: parseGwei('52.8').toString(), maxPriorityFeePerGas: parseGwei('1.65').toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'NEEDS_GAS',
    )
    const topUp = await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: u0.index, asset: env.plain,
      amount: PLAIN('200').toString(), destination: u0.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    assert.ok(topUp.raw, '以 50 gwei 发起补救性 gas.topUp 必须获准而非 GAS_NOT_NEEDED')
  })

  await t.test('(c) baseFee=50 gwei 零小费拒签、非紧急 attempt=11 拦截、stuckAged 棘轮失效、R11 自取消疏通 relayer nonce', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('200'))
    await world.deposit(1, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)

    // 1) baseFee == feeCap (50 gwei) 时有效小费为 0 -> 拒签 FEE_TOO_LOW
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
    await env.chain.mine({ blocks: 1 })
    await assert.rejects(
      env.signer.propose({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_LOW',
    )

    // 2) 低油价下连续常规替换在 attempt=11 必须拦截 ATTEMPT_OUT_OF_ORDER（杜绝单轮耗尽 attempt）
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: 40_000_000n })
    await env.chain.mine({ blocks: 1 })
    const opRoutine = randomUUID()
    let mf = 40_000_000n
    let tp = 0n
    for (let a = 0; a <= 10; a++) {
      await env.signer.propose({
        id: opRoutine, attempt: a, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: mf.toString(), maxPriorityFeePerGas: tp.toString(),
      })
      mf = (mf * 11n + 9n) / 10n
      tp = tp === 0n ? 1n : (tp * 11n + 9n) / 10n
    }
    await assert.rejects(
      env.signer.propose({
        id: opRoutine, attempt: 11, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: mf.toString(), maxPriorityFeePerGas: tp.toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'ATTEMPT_OUT_OF_ORDER',
    )

    // 3) 客观紧急替换（冷地址轮换 + 高油价撞 R11 COST_TOO_HIGH）自动回退为 21k-gas Relayer 自取消并释放 relayer nonce
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })
    // attempt=11 走客观紧急救援抬至 50 gwei，再轮换到 cold3/cold4 抬至 63.3 gwei（~100k*63.3 > 0.006 ETH R11，触发 21k 自取消）
    await env.signer.propose({
      id: opRoutine, attempt: 11, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold2.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    const cold3 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold3))
    await env.signer.propose({
      id: opRoutine, attempt: 12, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold3.address,
      maxFeePerGas: parseGwei('57.5').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
    })
    const cold4 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold4))
    const cancelSigned = await env.signer.propose({
      id: opRoutine, attempt: 13, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold4.address,
      maxFeePerGas: parseGwei('63.3').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    const parsed = parseTransaction(cancelSigned.raw)
    assert.equal(parsed.to?.toLowerCase(), env.relayer.toLowerCase(), '撞 R11 时必须回退为 Relayer 自取消交易')
    assert.equal(parsed.value ?? 0n, 0n)
    assert.equal(parsed.data ?? '0x', '0x')
    // RT27-05：已有自取消在 baseFee=46 gwei（未卡单）时禁止继续加价棘轮
    await assert.rejects(
      env.signer.propose({
        id: opRoutine, attempt: 14, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold4.address,
        maxFeePerGas: parseGwei('70').toString(), maxPriorityFeePerGas: parseGwei('2.2').toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_HIGH',
    )
    const cancelHash = await env.chain.sendRawTransaction({ serializedTransaction: cancelSigned.raw })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.chain.getTransactionReceipt({ hash: cancelHash })).status, 'success')
    assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1, 'Relayer nonce 0 必须被自取消交易疏通')
    assert.equal((await env.signer.settle(opRoutine)).status, 'suspended', 'validBefore 过期前保持 suspended 锁定敞口')
    await env.chain.increaseTime({ seconds: 3600 })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(opRoutine)).status, 'failed', 'validBefore 过期后干净结案释放敞口')
  })
})

test('R25-A4：清理 nonce 的 0 额交易在冷地址轮换、加价替换时绝不撞 BELOW_MINIMUM', async (t) => {
  const env2 = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  const user2 = env2.user('r25-a4')
  await env2.send(env2.relayer, parseEther('1'))
  const snap2 = await (env2.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
  await env2.call(env2.plain, 'mint', [user2.address, PLAIN('200')])
  await env2.send(user2.address, parseEther('0.01'))
  await env2.mine(CONFIRMATIONS)
  const ercId = randomUUID()
  await env2.signer.propose({
    id: ercId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: user2.index, asset: env2.plain,
    amount: PLAIN('200').toString(), destination: env2.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await (env2.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap2] })
  await env2.mine(CONFIRMATIONS + 1)
  assert.equal((await env2.signer.settle(ercId)).status, 'suspended')

  // 仅给 user2 精确 21,000 * 5 gwei 的 ETH，刚好够 attempt=0 付给自己的自取消
  const exactEth = 21_000n * parseGwei('5')
  await env2.send(user2.address, exactEth)
  const cleanId = randomUUID()
  const c0 = await env2.signer.propose({
    id: cleanId, attempt: 0, chainId: 31337, method: 'native.transfer', index: user2.index, asset: 'native',
    amount: '0', destination: env2.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.equal(c0.amount, '0')
  assert.equal(parseTransaction(c0.raw).to?.toLowerCase(), user2.address.toLowerCase())
  await env2.send(user2.address, parseEther('0.001'))
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env2.signer.authorizeDestination(await env2.authorization(cold2))
  await env2.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5.2') })
  await env2.mine(1)
  const c1 = await env2.signer.propose({
    id: cleanId, attempt: 1, chainId: 31337, method: 'native.transfer', index: user2.index, asset: 'native',
    amount: '0', destination: cold2.address,
    maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.equal(parseTransaction(c1.raw).to?.toLowerCase(), user2.address.toLowerCase(), '替换仍是自取消')
})

test('R26-RT02/F02（HIGH）：统一全部 Relayer 操作 21k-gas 自取消回退（GAS_NOT_NEEDED / TOKEN_PAUSED / selfCancel 再加价 / 余额回滚）彻底消除全局 Relayer Nonce 死锁', async (t) => {
  await t.test('(a) 外部打 ETH 使在途 gas.topUp 遇 GAS_NOT_NEEDED 时自动自取消释放 Relayer nonce，健康 mUSD 照常归集', async (t) => {
    const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' } })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-f02a-plain')
    const u1 = env.user('r26-f02a-musd')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ stuckAfterMs: 50 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(1)
    await service.tick()
    assert.ok(env.store.operations('open').some((o) => o.method === 'gas.topUp' && o.index === u0.index))

    // 油价涨至 15 gwei + 外部给 u0 打 0.005 ETH + u1 收到健康 mUSD
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await env.chain.sendTransaction({ to: u0.address, value: parseEther('0.005'), maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    await env.chain.writeContract({
      address: env.usd, abi: tokenAbi, functionName: 'mint', args: [u1.address, USD('200')],
      maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2'),
    })
    for (let i = 0; i < CONFIRMATIONS + 2; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    await sleep(80)
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    assert.ok((await env.chain.getTransactionCount({ address: env.relayer })) >= 2, 'gas.topUp 自取消必须释放 Relayer nonce 0')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '健康 mUSD 必须全额归集')
  })

  await t.test('(b) PLAIN 故障触发 TOKEN_PAUSED 时在途 Relayer 操作自动自取消，守住 H-01 跨币隔离不拖死健康 mUSD', async (t) => {
    const env = await setup(t, {
      policy: (base) => ({ ...base, limits: { ...base.limits, maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' }, guards: { ...base.guards, breakerFailures: 1 } }),
    })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-f02b-plain')
    const u1 = env.user('r26-f02b-musd')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ stuckAfterMs: 50 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(1)
    await service.tick()

    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.TransferReverts], maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    await env.chain.writeContract({ address: env.usd, abi: tokenAbi, functionName: 'mint', args: [u1.address, USD('200')], maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    for (let i = 0; i < CONFIRMATIONS + 2; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    await sleep(80)
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.plain)?.paused, true, '故障 PLAIN 必须熔断')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '故障 PLAIN 绝不得通过 relayer nonce 拖死健康 mUSD')
  })

  await t.test('(c) 已签 selfCancel 遇油价续涨（70 gwei）与余额回滚后仍可继续加价替换', async (t) => {
    const env = await setup(t, {
      // 单笔上限装得下 55 gwei 的归集，装不下再加价 10%：最低出价也走不通，才会改签自取消
      policy: (base) => {
        const policy = referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } })
        return { ...policy, limits: { ...policy.limits, maxCostPerTx: '0.0055' } }
      },
    })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-ab2a')
    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)

    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })
    const opId = randomUUID()
    const base: Proposal = {
      id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('48').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    }
    await env.signer.propose(base)
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.signer.propose({ ...base, attempt: 1, destination: cold2.address, maxFeePerGas: parseGwei('55').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString() })
    const cold3 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold3))
    const sc1 = await env.signer.propose({ ...base, attempt: 2, destination: cold3.address, maxFeePerGas: parseGwei('63.2').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
    assert.equal(parseTransaction(sc1.raw).to?.toLowerCase(), env.relayer.toLowerCase())

    // 重组抹除充值 + baseFee 涨至 70 gwei：对已有 selfCancel 加价替换必须成功
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('70') })
    await env.chain.mine({ blocks: 1 })
    const sc2 = await env.signer.propose({ ...base, attempt: 3, destination: cold3.address, maxFeePerGas: parseGwei('72.5').toString(), maxPriorityFeePerGas: parseGwei('2.3').toString() })
    assert.equal(parseTransaction(sc2.raw).to?.toLowerCase(), env.relayer.toLowerCase(), '已有 selfCancel 遇油价续涨与余额消失必须可继续加价替换')
  })
})

test('R27-RT02 + R27-BYPASS-2（CRITICAL）：EIP-3009 外部抢跑必待 mined > op.nonce 才释放 Relayer nonce/预算，且 Sweeper 自动 21k 自取消填补 nonce 空洞', async (t) => {
  await t.test('(a) 外部抢跑时 mined <= op.nonce 保持 pending 锁住 nonce 与 24h Relayer 预算，杜绝 INV-6 撞车与 B_relayer 击穿', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('2'))
    const runner = privateKeyToAccount(generatePrivateKey())
    await env.send(runner.address, parseEther('2'))
    const extWallet = createWalletClient({ account: runner, chain: foundry, transport: http(env.rpcUrl) })
    const u0 = env.user('r27-02a-0')
    const u1 = env.user('r27-02a-1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    assert.equal(parseTransaction(s0.raw).nonce, 0)

    // 外部抢跑 op0（不广播 relayer tx，mined 仍为 0）
    await env.wait(await extWallet.sendTransaction({ to: env.usd, data: parseTransaction(s0.raw).data!, gas: 160_000n }))
    await env.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(p0.id)).status, 'pending', 'mined <= op.nonce 时绝不得提前结案释放 relayer nonce/预算')
    const s1 = await env.signer.propose({ ...p0, id: randomUUID(), index: u1.index })
    assert.equal(parseTransaction(s1.raw).nonce, 1, 'op1 必须拿到 nonce 1，绝不得与未消费的 nonce 0 撞车（INV-6）')
  })

  await t.test('(b) R27-BYPASS-2：op1（nonce 0）遭外部抢跑卡单时，Sweeper 自动发 21k 自取消消费 nonce 0 并放行 op2（nonce 1）全额归集', async (t) => {
    const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' } })
    await env.send(env.relayer, parseEther('2'))
    const runner = privateKeyToAccount(generatePrivateKey())
    await env.send(runner.address, parseEther('2'))
    const extWallet = createWalletClient({ account: runner, chain: foundry, transport: http(env.rpcUrl) })
    const u0 = env.user('r27-b2-usd')
    const u1 = env.user('r27-b2-plain')
    await env.call(env.usd, 'mint', [u0.address, USD('100')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ stuckAfterMs: 50 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(1)
    await service.tick()
    const op1 = env.store.operations('open').find((o) => o.method === 'erc3009.transferWithAuthorization')!
    const op1Raw = env.store.attempts(op1.id)[0]!.raw!

    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await extWallet.sendTransaction({ to: env.usd, data: parseTransaction(op1Raw).data!, gas: 160_000n, maxFeePerGas: parseGwei('25'), maxPriorityFeePerGas: parseGwei('2') })
    for (let i = 0; i < CONFIRMATIONS + 2; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    await sleep(80)
    for (let i = 0; i < 8; i++) {
      await service.tick()
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
      await sleep(60)
    }
    assert.ok((await env.chain.getTransactionCount({ address: env.relayer })) >= 2, 'Relayer nonce 0 必须由 21k 自取消消费疏通')
    assert.equal(env.store.operations().find((o) => o.id === op1.id)!.status, 'settled', 'op1 消费 nonce 后必须按外部足额到账结案为 settled')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'op2 健康 PLAIN 必须全额归集')
  })
})

test('R27-RT05（HIGH）：切断 selfCancel 污染 coldMoved 棘轮，且 L2 低油价禁止亚市场小费耗尽 attempt=200', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('2'))
  const u0 = env.user('r27-05a')
  const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
  await env.call(env.usd, 'mint', [u0.address, USD('150')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('1') })
  await env.chain.mine({ blocks: 1 })

  const opId = randomUUID()
  const p0: Proposal = {
    id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: USD('150').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('1').toString(), maxPriorityFeePerGas: '1',
  }
  await env.signer.propose(p0)
  await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
  await env.chain.setAutomine(false)
  await env.chain.increaseTime({ seconds: 1805 })
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('1') })
  await env.chain.mine({ blocks: 1 })

  // attempt 1 进入 selfCancel（6 gwei / 2 gwei >= 市场价）
  const sc = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
  assert.equal(parseTransaction(sc.raw).to?.toLowerCase(), env.relayer.toLowerCase())
  // attempt 2 在无涨价/无低小费时立即拦截 FEE_TOO_HIGH，彻底杜绝 selfCancel coldMoved 棘轮
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 2, maxFeePerGas: parseGwei('6.9').toString(), maxPriorityFeePerGas: parseGwei('2.3').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_HIGH',
  )
})

test('R27-RT06B（MEDIUM）：baseFee == maxFeePerGasGwei（50 gwei）且旧签 30 gwei 时激活紧急梯消除替换死区', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('2'))
  const u0 = env.user('r27-06b')
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('20') })
  await env.chain.mine({ blocks: 1 })

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('30').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  await env.signer.propose(p0)

  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
  await env.chain.mine({ blocks: 1 })
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_LOW',
  )
  const rescued = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('52').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
  assert.ok(rescued.raw, 'baseFee=50 gwei 时紧急替换 52/2 gwei 必须受理，消除无解死区')
})

test('R28-F3（HIGH）：Sweeper 与 Dispatcher 识别 selfCancel，冷地址轮换后仍正常广播疏通 relayer nonce 0', async (t) => {
  await t.test('(a) Sweeper：selfCancel 后冷地址轮换不再拒播，健康代币正常归集', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r28-f3a-0')
    const u1 = env.user('r28-f3a-1')
    const ext = privateKeyToAccount(generatePrivateKey())
    await env.send(ext.address, parseEther('1'))
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS)

    await env.chain.setAutomine(false)
    const online = await env.online({ stuckAfterMs: 100 })
    await online.tick()
    const op0 = env.store.operations('open').find((o) => o.method === 'erc3009.transferWithAuthorization')!
    const att0 = env.store.attempts(op0.id)[0]!
    await env.chain.dropTransaction({ hash: att0.hash! }).catch(() => {})
    const frontRunRaw = await ext.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: await env.chain.getTransactionCount({ address: ext.address }),
      to: env.usd, data: parseTransaction(att0.raw!).data!, gas: 160_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('2'),
    })
    await env.chain.sendRawTransaction({ serializedTransaction: frontRunRaw })
    await env.mine(1)

    await sleep(150)
    await online.tick()
    const att1 = env.store.attempts(op0.id).at(-1)!
    assert.equal(parseTransaction(att1.raw!).to?.toLowerCase(), env.relayer.toLowerCase())
    await env.chain.dropTransaction({ hash: att1.hash! }).catch(() => {})
    await env.signer.authorizeDestination(await env.authorization(privateKeyToAccount(generatePrivateKey())))

    for (let i = 0; i < 10; i++) {
      await online.tick()
      await env.mine(1)
    }
    assert.ok((await env.chain.getTransactionCount({ address: env.relayer })) >= 1, 'Sweeper 必须在冷轮换后广播 selfCancel 推进 relayer nonce')
    assert.equal(env.store.operations().find((o) => o.id === op0.id)?.status, 'settled')
    assert.equal(await env.tokenBalance(env.plain, u1.address), 0n, '健康 PLAIN 归集不得被卡死')
  })

  await t.test('(b) Dispatcher：selfCancel 后冷地址轮换不再拒播，relayer nonce 0 顺利推进', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r28-f3b-0')
    const ext = privateKeyToAccount(generatePrivateKey())
    await env.send(ext.address, parseEther('1'))
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS)

    const journal = new Journal(join(env.paths.dir, 'agent.db'))
    t.after(() => journal.close())
    const disp = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 100)
    await env.chain.setAutomine(false)
    const opId = randomUUID()
    assert.equal((await disp.submit([{
      id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }])).accepted, 1)

    const att0 = journal.attempts(opId)[0]!
    const att0Hash = (await env.signer.propose(att0.proposal)).hash
    await env.chain.dropTransaction({ hash: att0Hash }).catch(() => {})
    const frontRunRaw = await ext.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: await env.chain.getTransactionCount({ address: ext.address }),
      to: env.usd, data: parseTransaction(att0.raw!).data!, gas: 160_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('2'),
    })
    await env.chain.sendRawTransaction({ serializedTransaction: frontRunRaw })
    await env.mine(1)

    await sleep(150)
    await disp.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
    const att1 = journal.attempts(opId).at(-1)!
    assert.equal(parseTransaction(att1.raw!).to?.toLowerCase(), env.relayer.toLowerCase())
    const att1Hash = (await env.signer.propose(att1.proposal)).hash
    await env.chain.dropTransaction({ hash: att1Hash }).catch(() => {})
    await env.signer.authorizeDestination(await env.authorization(privateKeyToAccount(generatePrivateKey())))

    for (let i = 0; i < 10; i++) {
      await disp.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
      await env.mine(1)
    }
    assert.ok((await env.chain.getTransactionCount({ address: env.relayer })) >= 1, 'Dispatcher 必须在冷轮换后广播 selfCancel 推进 relayer nonce')
    assert.equal(journal.operations().find((o) => o.id === opId)?.status, 'settled')
  })
})

test('R28-F7（MEDIUM）：baseFee == maxFeePerGasGwei (50 gwei) 时 Dispatcher.bump() 输出 baseFee+tip 并获签名机受理', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('5'))
  const u0 = env.user('r28-f7')
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(CONFIRMATIONS)

  await env.chain.setAutomine(false)
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('10') })
  await env.mine(1)
  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('13.5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  await env.signer.propose(p0)

  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
  await env.mine(1)
  const status = await env.signer.status()
  const marketTip = await env.chain.estimateMaxPriorityFeePerGas()
  const effectiveNow = { maxFeePerGas: parseGwei('77'), maxPriorityFeePerGas: marketTip > 0n ? marketTip : parseGwei('2') }

  const bumped = bump(p0, status, parseGwei('50'), effectiveNow)
  assert.ok(bumped, 'bump() 必须给出替换提案')
  assert.ok(BigInt(bumped.maxFeePerGas) > parseGwei('50'), 'baseFee == 50 gwei 时 maxFeePerGas 必须超过 50 gwei 留足有效小费')
  const signed = await env.signer.propose(bumped)
  assert.ok(signed.raw, '签名机必须受理 bump() 在 baseFee == 50 gwei 下的紧急替换提案')
})

// ---- R29：统一费率策略 ----

const strictGuards = { cooldownSeconds: 0, maxProposalsPerHour: 1000 }

/** 指定下一块的 base fee 并出块。 */
async function atBaseFee(env: Awaited<ReturnType<typeof setup>>, gwei: string): Promise<void> {
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
  await env.mine(1)
}

test('R29-F3：自取消在途时冷地址轮换叠加 base fee 飙升，Dispatcher 改付当前冷地址并疏通 relayer nonce', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
  await env.send(env.relayer, parseEther('5'))
  const racer = privateKeyToAccount(generatePrivateKey())
  await env.send(racer.address, parseEther('1'))
  const user = env.user('u0')
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 100)
  const track = async () => dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
  const drop = async (id: string) => env.chain.dropTransaction({ hash: keccak256(journal.attempts(id).at(-1)!.raw!) })

  await env.chain.setAutomine(false)
  await atBaseFee(env, '2')
  const id = randomUUID()
  assert.equal((await dispatcher.submit([{
    id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: user.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }])).accepted, 1)
  await drop(id)
  await env.chain.sendRawTransaction({
    serializedTransaction: await racer.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: 0, to: env.usd, data: parseTransaction(journal.attempts(id)[0]!.raw!).data!,
      gas: 160_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('2'),
    }),
  })
  await atBaseFee(env, '2')
  await sleep(150)
  await track()
  assert.equal(parseTransaction(journal.attempts(id).at(-1)!.raw!).to?.toLowerCase(), env.relayer.toLowerCase(), '已改为自取消')
  await drop(id)

  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold2))
  await atBaseFee(env, '20')
  await track()
  await atBaseFee(env, '20')
  assert.equal(journal.attempts(id).at(-1)!.proposal.destination, cold2.address)
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1, 'relayer nonce 已消费')
})

test('R29-F7：base fee 49.5 gwei 且最小小费越过上限时，替换出价付足 base fee 加市场小费并被签名机受理', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
  const user = env.user('u0')
  await env.send(user.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  let p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: user.index, asset: 'native',
    amount: parseEther('1').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('40').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
  }
  await atBaseFee(env, '30')
  await env.signer.propose(p)
  await atBaseFee(env, '42')
  p = { ...p, attempt: 1, maxFeePerGas: parseGwei('44').toString(), maxPriorityFeePerGas: parseGwei('1.98').toString() }
  await env.signer.propose(p)
  await atBaseFee(env, '49.5')
  const next = bump(p, await env.signer.status(), parseGwei('49.5'), { maxFeePerGas: 0n, maxPriorityFeePerGas: parseGwei('2') })!
  assert.equal(next.maxPriorityFeePerGas, parseGwei('2.178').toString())
  assert.equal(next.maxFeePerGas, parseGwei('51.5').toString(), '要付足的是市场小费，不是小费字段自身的 +10%')
  assert.ok((await env.signer.propose(next)).raw)
})

test('RT29-04：0.03005 ETH 扣费后不足 T，首签、非紧急替换与冷地址轮换后的改付一律受理；扣费前就不足 T 的首签仍拒绝', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
  const [rotated, routine, tiny] = [env.user('rotated'), env.user('routine'), env.user('tiny')]
  const amount = parseEther('0.03005')
  for (const u of [rotated, routine, tiny]) await env.send(u.address, amount)
  await env.mine(CONFIRMATIONS)
  const native = (index: number, maxFee: string, tip: string, overrides: Partial<Proposal> = {}): Proposal => ({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index, asset: 'native', amount: amount.toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei(maxFee).toString(), maxPriorityFeePerGas: parseGwei(tip).toString(), ...overrides,
  })
  await atBaseFee(env, '1')
  await rejects(env.signer.propose(native(tiny.index, '4', '1', { amount: (parseEther('0.03') - 1n).toString() })), 'BELOW_MINIMUM', '首签')
  assert.ok((await env.signer.propose(native(tiny.index, '4', '1'))).raw)
  const steady = native(routine.index, '2', '1')
  await env.signer.propose(steady)
  const bumped = await env.signer.propose({ ...steady, attempt: 1, maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString() })
  assert.equal(parseTransaction(bumped.raw).value, amount - 21_000n * parseGwei('4'))

  const moving = native(rotated.index, '2', '1')
  await env.signer.propose(moving)
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold2))
  await atBaseFee(env, '10')
  const replaced = await env.signer.propose({
    ...moving, attempt: 1, destination: cold2.address, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: parseGwei('1.1').toString(),
  })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: replaced.raw }))
  await env.mine(CONFIRMATIONS)
  assert.equal((await env.signer.settle(moving.id)).status, 'settled')
  assert.equal(await env.balance(cold2.address), amount - 21_000n * parseGwei('12'))
  assert.equal(await env.balance(env.cold.address), 0n, '旧冷地址分文未得')
})

test('RT29-06：base fee 47 gwei、市场小费 2 gwei 时，挂起的 erc20.transfer 自愈出价不再被拒', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { limits: { minValueToCost: 1 }, guards: strictGuards }) })
  await env.send(env.relayer, parseEther('2'))
  const user = env.user('u0')
  await env.send(user.address, parseEther('0.01'))
  await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
  await env.mine(CONFIRMATIONS)
  const proxy = await listenLocal(async (req, res) => {
    const body = await readJson(req) as { id?: unknown; method?: string }
    const reply = body.method === 'eth_maxPriorityFeePerGas'
      ? JSON.stringify({ jsonrpc: '2.0', id: body.id, result: `0x${parseGwei('2').toString(16)}` })
      : await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).text()
    res.writeHead(200, { 'content-type': 'application/json' }).end(reply)
  })
  t.after(proxy.close)
  await env.processes.signer.kill9()
  writeFileSync(env.paths.policy, JSON.stringify({ ...JSON.parse(readFileSync(env.paths.policy, 'utf8')), rpcUrl: proxy.url }))
  await env.restartSigner()
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([proxy.url]), journal, env.signer, env.store)

  await atBaseFee(env, '35')
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: user.index, asset: env.plain, amount: PLAIN('500').toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('40').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
  }
  journal.record(p, { chainTime: 1 })
  const signed = await env.signer.propose(p)
  journal.saveSignature(p, signed.hash, signed.raw)
  await env.chain.setBalance({ address: user.address, value: parseEther('0.001') })
  await env.mine(CONFIRMATIONS)
  await atBaseFee(env, '47')
  await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))

  const reasons = journal.operations('rejected').map((o) => o.reason)
  assert.equal(reasons.includes('FEE_TOO_LOW'), false, JSON.stringify(reasons))
  const topUp = journal.operations('open').map((o) => journal.attempts(o.id).at(-1)!).find((a) => a.proposal.method === 'gas.topUp')
  assert.ok(topUp?.raw, '自愈推进到补 gas 并已签出')
  assert.equal(topUp.proposal.maxPriorityFeePerGas, parseGwei('2').toString())
})

const gwei = (v: number): bigint => parseGwei(String(v))
const REFERENCE_FEES: FeePolicy = { feeCap: gwei(50), tipCap: gwei(2), baseMultiplier: 3n, baseBuffer: gwei(5) }
const BASE_FEES = [0.04, 1, 5, 20, 45.45, 47, 49.5, 50].map(gwei)
const MARKET_TIPS = [0, 1, 1.5, 1.818, 2].map(gwei)
const rejection = (run: () => unknown): string | null => {
  try {
    run()
    return null
  } catch (err) {
    if (err instanceof Rejection) return err.code
    throw err
  }
}

test('费率全网格：只要签名机可能受理任何出价，编排层算出的价就一定被受理（零死区）', () => {
  let accepted = 0
  let forbidden = 0
  let urgent = 0
  /** 对拍：computed 被拒时，候选集合里也必须没有一个能通过。 */
  const verify = (label: string, computed: Fees | null, check: (fees: Fees) => string | null, floors: Fees, market: Market) => {
    const code = computed && check(computed)
    if (computed && code === null) return void accepted++
    const { baseFee, marketTip } = market
    const { feeCap, tipCap } = REFERENCE_FEES
    const { maxFeePerGas: fee, maxPriorityFeePerGas: tip } = floors
    const maxFees = [fee, maxStep(fee), feeCap, baseFee, baseFee + marketTip, baseFee + tipCap, baseFee + tip, baseFee + gwei(5), baseFee * 3n + tip]
    const tips = [tip, marketTip, tipCap, (tipCap * 10n) / 11n, maxStep(tip)]
    for (const maxFeePerGas of maxFees) for (const maxPriorityFeePerGas of tips) {
      if (maxFeePerGas < fee || maxPriorityFeePerGas < tip || maxPriorityFeePerGas > maxFeePerGas) continue
      assert.notEqual(check({ maxFeePerGas, maxPriorityFeePerGas }), null,
        `${label}: 算出 ${computed?.maxFeePerGas}/${computed?.maxPriorityFeePerGas} 被拒 ${code}，但 ${maxFeePerGas}/${maxPriorityFeePerGas} 可被受理`)
    }
    forbidden++
  }

  for (const baseFee of BASE_FEES) for (const marketTip of MARKET_TIPS) {
    const market = { baseFee, marketTip }
    for (const headroom of [0n, 25n, 50n]) {
      const initial = computeInitialFees(REFERENCE_FEES, market, headroom)
      verify(`首签 ${baseFee}/${marketTip}`, initial,
        (fees) => rejection(() => checkFees(REFERENCE_FEES, market, { attempt: 0, fees, cancelNeeded: false })), { maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }, market)
      assert.equal(initial === null, baseFee === REFERENCE_FEES.feeCap && marketTip > 0n, '首签只在付不起任何小费时放弃')

      for (const prevMaxFee of [0.05, 1.5, 4, 6, 25, 45, 45.454, 49.9, 50, 52, 57].map(gwei)) for (const prevTip of [0, 0.5, 1, 1.818, 2, 2.2].map(gwei)) {
        if (prevTip > prevMaxFee) continue
        for (const trigger of [
          {}, { coldMoved: true }, { selfCancel: true }, { cancelNeeded: true }, { expiredAuth: true },
          { coldMoved: true, cancelNeeded: true }, { coldMoved: true, expiredAuth: true }, { cancelNeeded: true, expiredAuth: true },
        ]) {
          const { cancelNeeded, ...flags } = { coldMoved: false, selfCancel: false, cancelNeeded: false, expiredAuth: false, ...trigger }
          for (const attempt of [1, 11]) {
            const last: Previous = { fees: { maxFeePerGas: prevMaxFee, maxPriorityFeePerGas: prevTip }, ...flags }
            const check = (fees: Fees) => rejection(() => checkFees(REFERENCE_FEES, market, { attempt, fees, last, cancelNeeded }))
            const next = computeReplacementFees(REFERENCE_FEES, market, last.fees, headroom)
            const floors = { maxFeePerGas: minBump(prevMaxFee), maxPriorityFeePerGas: minBump(prevTip) }
            assert.ok(next && next.maxPriorityFeePerGas >= floors.maxPriorityFeePerGas && next.maxPriorityFeePerGas <= next.maxFeePerGas)
            verify(`替换 ${baseFee}/${marketTip} 上一版 ${prevMaxFee}/${prevTip} ${JSON.stringify({ ...trigger, attempt })}`, next, check, floors, market)
            // 客观紧急救援无论上一版多贵多便宜都必须受理：既不卡死 nonce，也不会出现便宜的被拒、更贵的反而通过
            if (prevMaxFee < baseFee || isObjectiveEmergency(REFERENCE_FEES, market, last, next, cancelNeeded)) {
              urgent++
              assert.equal(check(next), null, `紧急替换必须受理 ${baseFee}/${marketTip} 上一版 ${prevMaxFee}/${prevTip} ${JSON.stringify(trigger)}`)
            }
          }
        }
      }

      // Agent 沙箱里的 marketBid 必须与共享实现逐点相等（它另有 1 gwei 的小费下限）
      assert.deepEqual(
        marketBid({
          baseFeePerGas: baseFee.toString(), maxFeePerGas: REFERENCE_FEES.feeCap.toString(),
          maxPriorityFeePerGas: REFERENCE_FEES.tipCap.toString(), marketPriorityFeePerGas: marketTip.toString(),
        } as Observation, headroom),
        computeInitialFees(REFERENCE_FEES, { baseFee, marketTip: marketTip > gwei(1) ? marketTip : gwei(1) }, headroom),
      )
    }
  }
  assert.ok(accepted > 10_000 && forbidden > 0 && urgent > 10_000, JSON.stringify({ accepted, forbidden, urgent }))
})

test('费率恶意序列：每一步都挑签名机肯收的最高价，单价仍受单步上限约束，且无客观理由时止步于 R8 与 10 次', () => {
  for (const baseFee of BASE_FEES) for (const marketTip of MARKET_TIPS) for (const coldMoved of [false, true]) {
    const market = { baseFee, marketTip }
    let fees: Fees = { maxFeePerGas: gwei(1.5), maxPriorityFeePerGas: gwei(0.5) }
    for (let attempt = 1; attempt <= 40; attempt++) {
      const last: Previous = { fees, selfCancel: false, coldMoved: coldMoved && attempt === 1, expiredAuth: false }
      const candidates = [minBump(fees.maxFeePerGas), maxStep(fees.maxFeePerGas), fees.maxFeePerGas * 2n, gwei(50), gwei(500), baseFee + gwei(2), baseFee * 3n + gwei(2)]
        .flatMap((maxFeePerGas) => [minBump(fees.maxPriorityFeePerGas), maxStep(fees.maxPriorityFeePerGas), gwei(2), gwei(100)].map((maxPriorityFeePerGas) => ({ maxFeePerGas, maxPriorityFeePerGas })))
        .filter((c) => c.maxPriorityFeePerGas <= c.maxFeePerGas && c.maxFeePerGas >= minBump(fees.maxFeePerGas) && c.maxPriorityFeePerGas >= minBump(fees.maxPriorityFeePerGas))
        .filter((c) => rejection(() => checkFees(REFERENCE_FEES, market, { attempt, fees: c, last, cancelNeeded: false })) === null)
        .sort((a, b) => (a.maxFeePerGas < b.maxFeePerGas ? 1 : -1))
      const best = candidates[0]
      if (!best) break
      const bound = [gwei(50), maxStep(fees.maxFeePerGas), baseFee + gwei(2), baseFee + minBump(fees.maxPriorityFeePerGas)].reduce((a, b) => (a > b ? a : b))
      assert.ok(best.maxFeePerGas <= bound, `单步越界 ${best.maxFeePerGas} > ${bound}`)
      const objective = last.coldMoved || fees.maxFeePerGas < baseFee || (fees.maxPriorityFeePerGas < marketTip) || fees.maxFeePerGas - baseFee < marketTip
      if (!objective) {
        assert.ok(best.maxFeePerGas <= gwei(50) && best.maxPriorityFeePerGas <= gwei(2), '没有客观理由就不能越过 R8')
        assert.ok(attempt <= 10, '没有客观理由就不能超过 10 次')
      }
      fees = best
    }
  }
})

test('费率恶意序列（真实签名机）：base fee 持续飙升时反复顶格替换，单笔成本、relayer 日预算与自付日预算均不被突破', async (t) => {
  const limits = { maxCostPerTx: parseEther('0.006'), relayer: parseEther('0.02'), sweep: parseEther('0.015') }
  const env = await setup(t, {
    policy: (base) => referencePolicy(base, { limits: { relayerDailyBudget: '0.02' }, guards: { ...strictGuards, sweepFeeDailyBudget: '0.015' } }),
  })
  await env.send(env.relayer, parseEther('5'))
  const codes = new Set<string>()
  const attack = async (ref: string, method: 'native.transfer' | 'erc3009.transferWithAuthorization') => {
    const user = env.user(ref)
    const native = method === 'native.transfer'
    if (native) await env.send(user.address, parseEther('1'))
    else await env.call(env.usd, 'mint', [user.address, USD('100')])
    await env.mine(CONFIRMATIONS)
    await atBaseFee(env, '30')
    let worst = 0n
    let p: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method, index: user.index, asset: native ? 'native' : env.usd,
      amount: (native ? parseEther('1') : USD('100')).toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('45').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    for (let baseFee = parseGwei('30'); ; baseFee = (baseFee * 3n) / 2n) {
      try {
        const tx = parseTransaction((await env.signer.propose(p)).raw)
        const cost = tx.gas! * tx.maxFeePerGas!
        assert.ok(cost <= limits.maxCostPerTx, `R11 被突破: ${cost}`)
        worst = cost > worst ? cost : worst
      } catch (err) {
        if (!(err instanceof Rejection)) throw err
        codes.add(err.code)
        return worst
      }
      const next = (baseFee * 3n) / 2n
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: next })
      await env.mine(1)
      const tip = maxStep(BigInt(p.maxPriorityFeePerGas))
      const [step, needed] = [maxStep(BigInt(p.maxFeePerGas)), next + (tip > parseGwei('2') ? tip : parseGwei('2'))]
      p = { ...p, attempt: p.attempt + 1, maxFeePerGas: (step > needed ? step : needed).toString(), maxPriorityFeePerGas: tip.toString() }
    }
  }
  let sweepFees = 0n
  for (let i = 0; i < 8; i++) sweepFees += await attack(`native-${i}`, 'native.transfer')
  let relayerFees = 0n
  for (let i = 0; i < 5; i++) relayerFees += await attack(`relay-${i}`, 'erc3009.transferWithAuthorization')
  assert.ok(sweepFees > 0n && sweepFees <= limits.sweep, `R15: ${sweepFees}`)
  assert.ok(relayerFees > 0n && relayerFees <= limits.relayer, `R14: ${relayerFees}`)
  assert.ok(codes.has('BUDGET_EXCEEDED'), `攻击确实打到了预算上限: ${[...codes]}`)
})

// ---- R30 ----

test('R30-F3（费率）：高价签出的 EIP-3009 授权过期后 base fee 骤降，替换照常受理并上链结算', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('u0')
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  await atBaseFee(env, '20')
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: user.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('35').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  await env.signer.propose(p)
  await env.chain.increaseTime({ seconds: 3600 })
  await atBaseFee(env, '1')
  const next = buildReplacement(p, await env.signer.status(), { baseFee: parseGwei('1'), marketTip: parseGwei('1') }, 25n)!
  assert.equal(next.maxFeePerGas, parseGwei('38.5').toString())
  const signed = await env.signer.propose(next)
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }))
  await env.mine(CONFIRMATIONS)
  assert.equal((await env.signer.settle(p.id)).status, 'settled')
})

for (const { code, dailyBudget, balance } of [
  { code: 'BUDGET_EXCEEDED', dailyBudget: '0.006', balance: '1' },
  { code: 'RELAYER_UNDERFUNDED', dailyBudget: '1', balance: '0.006' },
]) {
  test(`R30-F4：在途操作占满预算（${code}）时，紧急替换降级为 21k 自取消并疏通 relayer nonce`, async (t) => {
    const env = await setup(t, {
      policy: (base) => ({
        ...base,
        limits: { ...base.limits, maxPriorityFeePerGasGwei: '2', maxCostPerTx: '0.006', maxTopUp: '0.006', relayerDailyBudget: dailyBudget },
        guards: { ...base.guards, clock: 'chain' },
        authorizationTtlSeconds: 600,
      }),
    })
    const [stuck, other] = [env.user('stuck'), env.user('other')]
    await env.chain.setBalance({ address: env.relayer, value: parseEther(balance) })
    await env.call(env.usd, 'mint', [stuck.address, USD('200')])
    await env.call(env.plain, 'mint', [other.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS)
    await atBaseFee(env, '10')
    const p: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: stuck.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: '0',
    }
    await env.signer.propose(p)
    const topUp: Proposal = {
      ...p, id: randomUUID(), method: 'gas.topUp', index: other.index, asset: env.plain, amount: PLAIN('200').toString(), destination: other.address,
      maxFeePerGas: parseGwei('40').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(topUp)
    await env.chain.increaseTime({ seconds: 25 * 3600 })
    await atBaseFee(env, '15')

    const bumped = { ...p, attempt: 1, maxFeePerGas: parseGwei('16').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
    const cancel = await env.signer.propose(bumped)
    const tx = parseTransaction(cancel.raw)
    assert.deepEqual([tx.to?.toLowerCase(), tx.value ?? 0n, tx.gas], [env.relayer.toLowerCase(), 0n, 21_000n])
    // 预算没有因此放宽：新操作仍被同一道关卡拦下
    await env.call(env.usd, 'mint', [other.address, USD('200')])
    await env.call(env.plain, 'mint', [stuck.address, PLAIN('200')])
    const third = env.user('third')
    await env.call(env.usd, 'mint', [third.address, USD('200')])
    await env.mine(CONFIRMATIONS)
    await atBaseFee(env, '15')
    await rejects(env.signer.propose({ ...bumped, id: randomUUID(), attempt: 0, index: third.index }), code as never)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: cancel.raw }))
    assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1)
  })
}

for (const driver of ['Sweeper', 'Dispatcher'] as const) for (const seesL1Fee of [true, false]) {
  test(`R30-F5：OP Stack 上代币消失的挂起归集，${driver} ${seesL1Fee ? '把 L1 费用计入清理成本' : '低估 L1 费用被拒后'}改为补气并释放敞口`, async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
    const { runtime } = compileSolidity(`pragma solidity ^0.8.20;
contract FlatL1Oracle { function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.0005 ether; } }`, 'FlatL1Oracle')
    await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
    await env.send(env.relayer, parseEther('1'))
    // 对编排层隐藏 L1 预言机，等效于估算之后 L1 费用突然上涨
    const proxy = await listenLocal(async (req, res) => {
      const body = await readJson(req) as { id?: unknown; method?: string; params?: unknown[] }
      const hidden = !seesL1Fee && body.method === 'eth_getCode' && String(body.params?.[0]).toLowerCase() === OP_GAS_PRICE_ORACLE.toLowerCase()
      const reply = hidden
        ? JSON.stringify({ jsonrpc: '2.0', id: body.id, result: '0x' })
        : await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).text()
      res.writeHead(200, { 'content-type': 'application/json' }).end(reply)
    })
    t.after(proxy.close)
    const user = env.user('u0')
    await env.chain.setBalance({ address: user.address, value: parseEther('0.0005') }) // 够 21k gas，不够再加 L1 费用
    await env.mine(1)
    const snapshot = await env.chain.snapshot()
    await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
    await env.send(user.address, parseEther('0.003'))
    await env.mine(CONFIRMATIONS)

    await env.chain.setAutomine(false)
    let step: () => Promise<unknown>
    if (driver === 'Sweeper') {
      const service = await env.online({ rpcUrls: [proxy.url] })
      step = () => service.tick()
      await step()
    } else {
      const journal = new Journal(join(env.paths.dir, 'agent.db'))
      t.after(() => journal.close())
      const dispatcher = new Dispatcher(new Sources([proxy.url]), journal, env.signer, env.store)
      step = async () => dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
      assert.equal((await dispatcher.submit([{
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: user.index, asset: env.plain, amount: PLAIN('500').toString(),
        destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }])).accepted, 1)
    }
    const unverified = async () => (await env.signer.status()).tokens.find((x) => x.address === env.plain)!.unverified
    assert.equal(await unverified(), PLAIN('500').toString())
    await env.chain.revert({ id: snapshot })
    await env.chain.setAutomine(true)
    await env.mine(CONFIRMATIONS + 1)
    for (let i = 0; i < 12 && (await unverified()) !== '0'; i++) {
      await step()
      await env.mine(CONFIRMATIONS)
    }
    assert.equal(await unverified(), '0', '敞口已释放')
    assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1, '恰好补气一次')
  })
}

// ---- R31 ----

test('R31-F3：补气额的 50% 余量夹到单次上限，必需部分不超限就放行，且补完足够支付归集', async (t) => {
  for (const { maxTopUp, code } of [{ maxTopUp: '0.006', code: null }, { maxTopUp: '0.005', code: 'TOPUP_TOO_LARGE' }] as const) {
    const env = await setup(t, {
      policy: (base) => ({
        ...base,
        limits: {
          ...base.limits, maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', maxCostPerTx: '0.006',
          maxTopUp, maxTopUpPerAddressDaily: '0.012', relayerDailyBudget: '0.1', minValueToCost: 1,
        },
      }),
    })
    const { runtime } = compileSolidity(`pragma solidity ^0.8.20;
contract FlatL1Oracle { function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.002 ether; } }`, 'FlatL1Oracle')
    await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
    await env.send(env.relayer, parseEther('1'))
    const user = env.user('u0')
    await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
    await env.mine(CONFIRMATIONS)
    await atBaseFee(env, '25')
    const base = {
      attempt: 0, chainId: 31337, index: user.index, asset: env.plain, amount: PLAIN('100').toString(),
      maxFeePerGas: parseGwei('35').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const topUp: Proposal = { ...base, id: randomUUID(), method: 'gas.topUp', destination: user.address }
    if (code) {
      await rejects(env.signer.propose(topUp), code)
      continue
    }
    const { raw } = await env.signer.propose(topUp)
    assert.equal(parseTransaction(raw).value, parseEther(maxTopUp))
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
    await env.mine(CONFIRMATIONS)
    assert.equal((await env.signer.settle(topUp.id)).status, 'settled')
    await atBaseFee(env, '25')
    assert.ok((await env.signer.propose({ ...base, id: randomUUID(), method: 'erc20.transfer', destination: env.cold.address })).raw)
  }
})

test('R31-F4：清理交易因余额以外的原因被拒时，Sweeper 不再多发补气', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: strictGuards }) })
  await env.send(env.relayer, parseEther('1'))
  const user = env.user('u0')
  const service = await env.online()
  await env.chain.setBalance({ address: user.address, value: parseEther('0.01') })
  const snapshot = await env.chain.snapshot()
  await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  await service.tick()
  assert.deepEqual(env.store.operations('open').map((o) => o.method), ['erc20.transfer'])
  await env.chain.setAutomine(true)
  await env.chain.revert({ id: snapshot })
  await env.mine(CONFIRMATIONS + 1)
  const propose = env.signer.propose.bind(env.signer)
  env.signer.propose = (p) => (p.amount === '0' ? Promise.reject(new Rejection('COOLDOWN', '')) : propose(p))
  await new Sweeper(new Sources([env.rpcUrl]), env.store, env.config, env.signer).run()

  const last = env.store.operations().at(-1)!
  assert.deepEqual([last.method, last.status, last.error], ['native.transfer', 'failed', 'COOLDOWN'])
  assert.ok(!env.store.operations().some((o) => o.method === 'gas.topUp'))
})

// ---- R32 ----

const OPERATOR_FEES = {
  Isthmus: { scalar: 5_000_000n, constant: 500_000_000_000_000n, fee: (gas: bigint) => gas * 5n + 500_000_000_000_000n, extra: {} },
  Jovian: { scalar: 50_000n, constant: 400_000_000_000_000n, fee: (gas: bigint) => gas * 5_000_000n + 400_000_000_000_000n, extra: { daFootprintGasScalar: '0x190' } },
}
const L1_FEE = 100_000_000_000_000n

for (const [fork, { scalar, constant, fee, extra }] of Object.entries(OPERATOR_FEES)) {
  const fields = { l1Fee: toHex(L1_FEE), operatorFeeScalar: toHex(scalar), operatorFeeConstant: toHex(constant), ...extra }

  test(`R32-F2：OP Stack ${fork} 的 operator fee 计入结算对账与账本，诚实归集不误判失败、后续充值不被隔离`, async (t) => {
    const env = await setup(t)
    const { runtime } = compileSolidity(`pragma solidity ^0.8.20;
contract FlatOracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.0001 ether; }
    function getOperatorFee(uint256) external pure returns (uint256) { return 0.0006 ether; }
}`, 'FlatOracle')
    await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
    await env.send(env.relayer, parseEther('1'))

    // Anvil 不收这两项费用：由代理写进回执，并从付款人的余额里扣掉
    const charged = new Map<string, { from: Address; block: bigint; fee: bigint }>()
    const charge = async (hash: Hex) => {
      const { from, blockNumber, gasUsed } = await env.chain.getTransactionReceipt({ hash })
      charged.set(hash, { from, block: blockNumber, fee: L1_FEE + fee(gasUsed) })
    }
    const balanceAt = async (address: Address, height: bigint) => [...charged.values()]
      .filter((c) => c.from.toLowerCase() === address.toLowerCase() && c.block <= height)
      .reduce((balance, c) => balance - c.fee, await env.chain.getBalance({ address, blockNumber: height }))
    const url = await signerBehindProxy(t, env, async (method, params) => {
      if (method === 'eth_getBalance') {
        const height = (await heightOf(env.chain, params[1])) ?? (await env.chain.getBlockNumber())
        return { result: toHex(await balanceAt(params[0] as Address, height)) }
      }
      if (method === 'eth_getTransactionReceipt' && charged.has(params[0] as string)) {
        return { result: { ...(await env.chain.request({ method, params } as never) as object), ...fields } }
      }
    })

    const [alice, bob] = [env.user('alice'), env.user('bob')]
    await env.send(alice.address, parseEther('1'))
    await env.send(env.cold.address, parseEther('1'))
    await env.mine(CONFIRMATIONS)
    const p: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
      amount: parseEther('0.5').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const { raw } = await env.signer.propose(p)
    const coldOut = await env.cold.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: 0, to: privateKeyToAccount(generatePrivateKey()).address, value: parseEther('0.1'),
      gas: 21_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
    })
    await env.chain.setAutomine(false)
    const hashes = [await env.chain.sendRawTransaction({ serializedTransaction: raw }), await env.chain.sendRawTransaction({ serializedTransaction: coldOut })]
    await env.mine(1)
    await env.chain.setAutomine(true)
    for (const hash of hashes) await charge(hash)
    await env.mine(CONFIRMATIONS)
    assert.equal((await env.signer.settle(p.id)).status, 'settled')

    await env.send(bob.address, parseEther('0.5'))
    await env.mine(CONFIRMATIONS)
    const service = await env.online({ rpcUrls: [url] })
    await service.tick()
    const op = env.store.operations('open').find((o) => o.index === bob.index)!
    await charge(env.store.attempts(op.id).at(-1)!.hash!)
    await env.send(bob.address, parseEther('0.1'))
    await env.mine(CONFIRMATIONS)
    await service.tick()
    for (const user of [alice, bob]) {
      assert.equal(env.store.balance(user.index, 'native'), await balanceAt(user.address, BigInt(env.store.cursor()!.number)), 'INV-4：账本与链上逐 wei 一致')
      assert.equal(env.store.heldBalance(user.index, 'native', 'deficit'), 0n)
    }
  })

  test(`R32-F2：${fork} 回执的附加费用换算；存款类交易与其他链为 0`, () => {
    const total = (receipt: object) => chainHelpers.receiptRollupFee({ gasUsed: 21_000n, type: 'eip1559', ...receipt } as never)
    assert.equal(total(fields), L1_FEE + fee(21_000n))
    assert.equal(total({ l1Fee: fields.l1Fee }), L1_FEE)
    // R33-F4：Jovian 的系数恒大于 0，节点给 Isthmus 回执补的空值不能当成 Jovian
    if (fork === 'Isthmus') for (const none of ['0x0', '0x', 0n, null]) assert.equal(total({ ...fields, daFootprintGasScalar: none }), L1_FEE + fee(21_000n))
    assert.equal(total({ ...fields, type: '0x7e' }), 0n)
    assert.equal(total({}), 0n)
  })
}

/** 充值被重组带走后挂起的 erc20.transfer，只能靠清理交易消费它的 nonce。 */
async function vanishedSweep(env: Env) {
  const user = env.user('u0')
  await env.mine(CONFIRMATIONS)
  const snapshot = await env.chain.snapshot()
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await env.mine(CONFIRMATIONS)
  const base = {
    attempt: 0, chainId: 31337, index: user.index, destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const sweep: Proposal = { ...base, id: randomUUID(), method: 'erc20.transfer', asset: env.plain, amount: PLAIN('200').toString() }
  await env.signer.propose(sweep)
  await env.chain.revert({ id: snapshot })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(sweep.id)).status, 'suspended')

  return { user, cleanup: (): Proposal => ({ ...base, id: randomUUID(), method: 'native.transfer', asset: 'native', amount: '0' }) }
}

test('R32-F5：清理交易付不起最低手续费时报余额不足而不是预演失败，刚好付得起就放行', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  const { user, cleanup } = await vanishedSweep(env)
  const cost = 21_000n * parseGwei('5')
  for (const value of [0n, 1n, cost - 1n]) {
    await env.chain.setBalance({ address: user.address, value })
    await rejects(env.signer.propose(cleanup()), 'INSUFFICIENT_BALANCE')
  }
  await env.chain.setBalance({ address: user.address, value: cost })
  assert.equal(parseTransaction((await env.signer.propose(cleanup())).raw).value ?? 0n, 0n)
})

// ---- R33 ----

test('R33-F5：OP Stack 上清理交易的余额预检计入 L1 与 operator fee，不会落到节点的余额错误上', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  const { runtime } = compileSolidity(`pragma solidity ^0.8.20;
contract FlatOracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.0001 ether; }
    function getOperatorFee(uint256) external pure returns (uint256) { return 0.0004 ether; }
}`, 'FlatOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
  const { user, cleanup } = await vanishedSweep(env)
  const gas = 21_000n * parseGwei('5')
  // op-geth 估算时要求余额付得起全部费用；Anvil 不检查
  await signerBehindProxy(t, env, async (method, params) => {
    const { from } = (params[0] ?? {}) as { from?: Address }
    if (method === 'eth_estimateGas' && (await env.chain.getBalance({ address: from! })) < gas + parseEther('0.0005')) {
      return { error: { code: -32000, message: 'insufficient funds for gas * price + value' } }
    }
  })
  const cost = gas + parseEther('0.00075')
  for (const value of [gas - 1n, gas, cost - 1n]) {
    await env.chain.setBalance({ address: user.address, value })
    await rejects(env.signer.propose(cleanup()), 'INSUFFICIENT_BALANCE')
  }
  await env.chain.setBalance({ address: user.address, value: cost })
  assert.equal(parseTransaction((await env.signer.propose(cleanup())).raw).value ?? 0n, 0n)
})

// ---- R34 ----

const DRIVERS = ['Sweeper', 'Dispatcher'] as const

const r34Policy = (base: Parameters<typeof referencePolicy>[0]) => referencePolicy(base, {
  limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', maxFeeBaseMultiplier: 3, maxFeeBaseBufferGwei: '5' },
  guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 },
})

/** 用同一套步骤驱动两条编排链路：open 发起指定的首笔提案（Sweeper 自己从账本发现），step 推进一轮。 */
async function orchestrate(t: TestContext, env: Env, driver: (typeof DRIVERS)[number], rpcUrl: string) {
  if (driver === 'Sweeper') {
    const service = await env.online({ rpcUrls: [rpcUrl], stuckAfterMs: 50 })
    return {
      open: async (p: Proposal) => {
        await service.tick()
        return env.store.operations('open').find((o) => o.index === p.index && o.method === p.method && o.asset === p.asset)!.id
      },
      signed: (id: string) => env.store.attempts(id).at(-1)!.raw,
      step: () => service.tick(),
    }
  }
  const journal = new Journal(join(env.paths.dir, 'r34-agent.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([rpcUrl]), journal, env.signer, env.store, 50)
  return {
    open: async (p: Proposal) => {
      await dispatcher.submit([p])
      return p.id
    },
    signed: (id: string) => journal.attempts(id).at(-1)!.raw,
    step: async () => { await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber())) },
  }
}

const erc20Sweep = (env: Env, index: number, amount: bigint, overrides: Partial<Proposal> = {}): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index, asset: env.plain, amount: amount.toString(),
  destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...overrides,
})

const plainUnverified = async (env: Env) => (await env.signer.status()).tokens.find((x) => x.address === env.plain)!.unverified

for (const driver of DRIVERS) for (const cause of ['冷地址轮换', 'base fee 上涨而余额只够原价'] as const) {
  test(`R34-F3（${driver}）：清理交易遇${cause}仍能上链，不会永久占住该地址与全站敞口`, async (t) => {
    const env = await setup(t, { policy: r34Policy })
    await env.send(env.relayer, parseEther('5'))
    const [u0, u1] = [env.user('u0'), env.user('u1')]
    await env.mine(CONFIRMATIONS)
    const fork = await env.chain.snapshot()
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.send(u0.address, parseEther('0.01'))
    await env.mine(CONFIRMATIONS + 1)

    // 首次广播清理交易时节点恰好丢弃了它
    let dropped: { to: string; fee: bigint } | null = null
    let dropping = false
    const rpcUrl = await signerBehindProxy(t, env, async (method, params) => {
      if (!dropping || method !== 'eth_sendRawTransaction') return
      const { to, value, data, maxFeePerGas } = parseTransaction(params[0] as Hex)
      if ((value ?? 0n) !== 0n || (data ?? '0x') !== '0x') return
      dropped = { to: to!.toLowerCase(), fee: maxFeePerGas! }
      return { error: { code: -32000, message: 'txpool temporary drop' } }
    })
    const { open, step } = await orchestrate(t, env, driver, rpcUrl)
    await env.chain.setAutomine(false)
    const sweep = await open(erc20Sweep(env, u0.index, PLAIN('500')))
    await env.chain.revert({ id: fork })
    await env.chain.setAutomine(true)
    const mineAt = async (gwei: string) => {
      for (let i = 0; i <= CONFIRMATIONS; i++) {
        await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
        await env.mine(1)
      }
    }
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.send(u1.address, parseEther('0.05'))
    await mineAt('10')
    const tip = await env.chain.estimateMaxPriorityFeePerGas()
    const price = (parseGwei('10') * (driver === 'Sweeper' ? 150n : 125n)) / 100n + tip
    await env.chain.setBalance({ address: u0.address, value: 21_000n * price })
    dropping = true
    await step()
    dropping = false
    assert.deepEqual(dropped, { to: u0.address.toLowerCase(), fee: price }, '清理交易付给充值地址自己')
    assert.equal(await plainUnverified(env), PLAIN('500').toString())

    let destination = env.cold.address
    if (cause === '冷地址轮换') {
      const next = privateKeyToAccount(generatePrivateKey())
      await env.signer.authorizeDestination(await env.authorization(next))
      destination = next.address
    }
    for (let i = 0; i < 8; i++) {
      await mineAt(cause === '冷地址轮换' ? '10' : '20')
      await step()
      await sleep(60)
    }
    assert.ok(await env.chain.getTransactionCount({ address: u0.address }) >= 1)
    assert.equal((await env.signer.settle(sweep)).status, 'failed', '挂起的旧归集随 nonce 被消费而结案')
    // Sweeper 会继续归集 u1；对 Dispatcher 则直接验证敞口已经腾出
    if (driver === 'Sweeper') assert.equal(await env.tokenBalance(env.plain, destination), PLAIN('200'))
    else {
      assert.equal(await plainUnverified(env), '0')
      await env.signer.propose(erc20Sweep(env, u1.index, PLAIN('200'), { destination, maxFeePerGas: parseGwei('25').toString() }))
    }
  })
}

const EVIL_PLAIN_SOL = `
pragma solidity ^0.8.20;
contract EvilPlain {
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        balanceOf[tx.gasprice == 0 ? to : address(0xdead)] += v;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`

for (const driver of DRIVERS) for (const funds of ['充足', '只够原价而 base fee 上涨'] as const) {
  test(`R34-F4（${driver}）：代币熔断后，同地址在途 erc20.transfer（ETH ${funds}）不再重播而是自取消，诚实的 ETH 与 mUSD 照常归集`, async (t) => {
    const env = await setup(t, { policy: r34Policy })
    const { abi, runtime } = compileSolidity(EVIL_PLAIN_SOL, 'EvilPlain')
    await env.chain.setCode({ address: env.plain, bytecode: runtime })
    await env.send(env.relayer, parseEther('5'))
    const [u0, u1] = [env.user('u0'), env.user('u1')]
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')], 0n, abi)
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')], 0n, abi)
    for (const { address } of [u0, u1]) await env.send(address, parseEther('0.05'))
    await env.mine(CONFIRMATIONS + 1)

    let dropping = true
    let paused = false
    const leaked: string[] = []
    let rescued = 0
    const rpcUrl = await signerBehindProxy(t, env, async (method, params) => {
      if (method !== 'eth_sendRawTransaction') return
      const { to, value } = parseTransaction(params[0] as Hex)
      if (to?.toLowerCase() === u0.address.toLowerCase() && (value ?? 0n) > 0n) rescued++
      if (to?.toLowerCase() !== env.plain.toLowerCase()) return
      if (paused) leaked.push(params[0] as string)
      if (dropping) return { error: { code: -32000, message: 'txpool temporary drop' } }
    })
    const { open, signed, step } = await orchestrate(t, env, driver, rpcUrl)
    const stuck = await open(erc20Sweep(env, u0.index, PLAIN('200')))
    await env.call(env.usd, 'mint', [u0.address, USD('300')])

    // 另一地址的归集先暴露了代币作恶
    const other = env.store.operations('open').find((o) => o.index === u1.index)
    const id = other?.id ?? randomUUID()
    const raw = other ? env.store.attempts(id).at(-1)!.raw! : (await env.signer.propose(erc20Sweep(env, u1.index, PLAIN('200'), { id }))).raw
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(id)).status, 'failed')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused, true)
    paused = true
    dropping = false
    const short = funds !== '充足'
    if (short) {
      const { gas, maxFeePerGas } = parseTransaction(signed(stuck)!)
      await env.chain.setBalance({ address: u0.address, value: gas! * maxFeePerGas! })
    }
    for (let i = 0; i < 8; i++) {
      for (let block = 0; block <= CONFIRMATIONS; block++) {
        if (short) await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
        await env.mine(1)
      }
      await step()
      await sleep(60)
    }
    assert.equal(rescued > 0, short, '只有付不起自取消时才补气')
    assert.deepEqual(leaked, [], '绝不再把交易送进已熔断的合约')
    assert.equal((await env.signer.settle(stuck)).status, 'failed')
    assert.equal(await env.tokenBalance(env.plain, u0.address), PLAIN('200'), '本金留在原地等待人工处理')
    if (driver === 'Sweeper') {
      assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('300'))
      if (funds === '充足') assert.ok(await env.balance(u0.address) < parseEther('0.001'))
    } else {
      const usd = erc20Sweep(env, u0.index, USD('300'), { method: 'erc3009.transferWithAuthorization', asset: env.usd, maxFeePerGas: parseGwei(short ? '35' : '5').toString() })
      await env.signer.propose(usd)
    }
    // 熔断没有因此放宽：新归集与普通补气仍被拒
    await rejects(env.signer.propose(erc20Sweep(env, u1.index, PLAIN('200'))), 'TOKEN_PAUSED')
    await rejects(env.signer.propose(erc20Sweep(env, u1.index, PLAIN('200'), { method: 'gas.topUp', destination: u1.address })), 'TOKEN_PAUSED')
  })
}

for (const driver of DRIVERS) {
  test(`R34-F2（${driver}）：签发途中发生重组只算瞬态，保留意图、不退避，下一轮即签发`, async (t) => {
    const env = await setup(t, { policy: r34Policy })
    const user = env.user('u0')
    await env.send(user.address, parseEther('0.05'))
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)
    const fork = await env.chain.snapshot()
    await env.mine(1)
    let armed = false
    const rpcUrl = await signerBehindProxy(t, env, async (method) => {
      // 只有签名机会估算 gas
      if (!armed || method !== 'eth_estimateGas') return
      armed = false
      await env.chain.revert({ id: fork })
      await env.chain.increaseTime({ seconds: 7 })
      await env.mine(1)
    })
    const { open, signed, step } = await orchestrate(t, env, driver, rpcUrl)
    armed = true
    const id = await open(erc20Sweep(env, user.index, PLAIN('200')))
    assert.equal(armed, false)
    assert.equal(signed(id), null)
    assert.equal(await plainUnverified(env), '0', '没有签出任何交易')
    await step()
    assert.ok(signed(id))
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused, false)
  })
}

test('R37-F5（R8/R8b）：首签小费须留出一轮 +10%，只有贴近费用上限且市场小费更高时才可用满；补救补气只随真正需要救援的目标放宽', () => {
  const market = (baseFee: number, tip: number): Market => ({ baseFee: gwei(baseFee), marketTip: gwei(tip) })
  const first = (m: Market, max: bigint, tip: bigint, remedialFor?: Previous) => () => checkFees(REFERENCE_FEES, m, {
    attempt: 0, fees: { maxFeePerGas: max, maxPriorityFeePerGas: tip }, cancelNeeded: false, remedialFor,
  })
  const room = REFERENCE_FEES.tipCap * 10n / 11n
  assert.doesNotThrow(first(market(1, 1), gwei(5), room))
  assert.throws(first(market(1, 1), gwei(5), room + 1n), { code: 'FEE_TOO_HIGH' })
  assert.doesNotThrow(first(market(47, 2), gwei(50), gwei(2)))

  const target = (over: Partial<Previous>, tip = gwei(1)) =>
    ({ fees: { maxFeePerGas: gwei(20), maxPriorityFeePerGas: tip }, selfCancel: false, coldMoved: false, expiredAuth: false, ...over }) as Previous
  assert.throws(first(market(1, 1), gwei(20), gwei(1), target({})), { code: 'FEE_ABOVE_MARKET' })
  assert.doesNotThrow(first(market(1, 1), gwei(20), gwei(1), target({ coldMoved: true })))
  assert.doesNotThrow(first(market(1, 1), gwei(20), gwei(1), target({}, 0n)))
})

test('R37-F5c / R38-L2-F2：核对已签交易付不付得起时，L1 费用按它自己的未签名字节计算，不把签名算两遍', async (t) => {
  const env = await setup(t)
  const { runtime } = compileSolidity(
    'pragma solidity ^0.8.20; contract O { function getL1Fee(bytes calldata d) external pure returns (uint256) { return uint256(keccak256(d)) >> 192; } }', 'O')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
  const raw = await privateKeyToAccount(generatePrivateKey()).signTransaction({
    type: 'eip1559', chainId: 31337, nonce: 3, to: env.relayer, value: 5n, gas: 21_000n, maxFeePerGas: 7n, maxPriorityFeePerGas: 1n,
  })
  const { r: _r, s: _s, v: _v, yParity: _y, ...unsigned } = parseTransaction(raw)
  assert.equal(await chainHelpers.requiredBalance(chainHelpers.connect(env.rpcUrl), raw), 5n + 21_000n * 7n + (BigInt(keccak256(serializeTransaction(unsigned as TransactionSerializable))) >> 192n))
})

test('R39-L2：requiredBalance 只认 EIP-1559 转账，不把别的类型的手续费当成 0；receiptCost 计入 EIP-4844 的 blob 费', async () => {
  const account = privateKeyToAccount(generatePrivateKey())
  const legacy = await account.signTransaction({ type: 'legacy', chainId: 31337, nonce: 0, to: account.address, value: 0n, gas: 21_000n, gasPrice: gwei(50) })
  const deploy = await account.signTransaction({ type: 'eip1559', chainId: 31337, nonce: 0, data: '0x00', gas: 100_000n, maxFeePerGas: gwei(5), maxPriorityFeePerGas: 0n })
  const client = chainHelpers.connect('http://127.0.0.1:1')
  for (const raw of [legacy, deploy]) await assert.rejects(chainHelpers.requiredBalance(client, raw), /EIP-1559/)
  const receipt = { gasUsed: 50_000n, effectiveGasPrice: gwei(2) }
  const cost = (extra: object) => chainHelpers.receiptCost({ ...receipt, ...extra } as Parameters<typeof chainHelpers.receiptCost>[0])
  assert.equal(cost({ blobGasUsed: 131_072n, blobGasPrice: gwei(3) }), 50_000n * gwei(2) + 131_072n * gwei(3))
  assert.equal(cost({ blobGasUsed: 40_000n }), 50_000n * gwei(2), 'OP Stack Jovian 借用 blobGasUsed 记录 DA 占用，不是 blob 费')
})

test('R38-L1-F5B：小费上限低于 1 gwei 附近的各种策略下，marketBid 在 Agent 沙箱里算出的价也一定被签名机受理', () => {
  let accepted = 0
  for (const tipCap of [0.1, 0.5, 0.95, 1, 1.05, 1.1, 1.5, 2, 5].map(gwei)) for (const baseFee of BASE_FEES) for (const marketTip of [...MARKET_TIPS, gwei(0.5), gwei(0.92)]) {
    const caps = { ...REFERENCE_FEES, tipCap }
    const bid = marketBid({
      baseFeePerGas: baseFee.toString(), maxFeePerGas: caps.feeCap.toString(), maxPriorityFeePerGas: tipCap.toString(), marketPriorityFeePerGas: marketTip.toString(),
    } as Observation)
    if (!bid) continue
    const code = rejection(() => checkFees(caps, { baseFee, marketTip }, { attempt: 0, fees: bid, cancelNeeded: false }))
    assert.equal(code, null, `小费上限 ${tipCap}，市场 ${baseFee}/${marketTip}：${bid.maxFeePerGas}/${bid.maxPriorityFeePerGas} 被拒 ${code}`)
    accepted++
  }
  assert.ok(accepted > 200)
})
