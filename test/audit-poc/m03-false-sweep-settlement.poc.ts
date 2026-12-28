import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseEther, parseGwei } from 'viem'
import { COLD, CONFIRMATIONS, drain, setup, tokenAbi } from '../helpers.ts'

test('PoC M-03（路径 A）：归集预演通过后合约转为返回 false，回执 status=success 被误判为“归集完成”', async (t) => {
  const env = await setup(t)
  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)

  // 给 alice 留足原生币作为 gas，避免等待补给
  await env.send(alice.address, parseEther('0.1'))
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('100')])
  await env.mine(CONFIRMATIONS)

  const collector = await env.collector({
    tokens: [{ symbol: 'TKN', address: tkn, minSweep: '10' }],
  })

  // 关闭自动出块，让归集交易先进入内存池（此时 returnsFalse=false，#simulate 通过）
  await env.chain.setAutomine(false)
  await collector.tick()
  const [pendingSweep] = env.store.txs('pending')
  assert.ok(pendingSweep)
  assert.equal(pendingSweep.asset, tkn)

  // 在归集交易打包前，以更高 priority fee 插入 setReturnsFalse(true)，使其在同块中先执行
  await env.chain.writeContract({
    address: tkn,
    abi: tokenAbi,
    functionName: 'setReturnsFalse',
    args: [true],
    maxFeePerGas: parseGwei('50'),
    maxPriorityFeePerGas: parseGwei('10'),
  })

  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)

  // 结算该笔实际未转出任何代币的归集交易
  await collector.tick()

  const settled = env.store.txs().find((tx) => tx.id === pendingSweep.id)!
  // 验证 1：账面记录该归集交易为 confirmed，且充值记录已关联该 sweepTxId
  assert.equal(settled.status, 'confirmed')
  const tokenDeposit = env.store.deposits('alice').find((d) => d.asset === tkn)!
  assert.equal(tokenDeposit.sweepTxId, settled.id)

  // 验证 2：链上冷地址实际收到 0 代币，100 代币全部仍滞留在热地址
  assert.equal(await env.tokenBalance(tkn, COLD), 0n)
  assert.equal(await env.tokenBalance(tkn, alice.address), parseEther('100'))
})

test('PoC M-03（路径 B）：代币归集加价重发沿用旧金额却更新 snapshotBlock，新到账小额充值被误标已归集且永久滞留', async (t) => {
  const env = await setup(t, { stuckAfterMs: 1, nativeMinSweep: parseEther('10') })
  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)

  // minSweep = 10；先充 100 TKN（高于门槛）+ 0.2 ETH 用于付 gas
  await env.send(alice.address, parseEther('0.2'))
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('100')])
  await env.mine(CONFIRMATIONS)

  const collector = await env.collector({
    tokens: [{ symbol: 'TKN', address: tkn, minSweep: '10' }],
  })

  // 关闭自动出块，发出第 1 次归集尝试（amount = 100 TKN）
  await env.chain.setAutomine(false)
  await collector.tick()
  const [tx] = env.store.txs('pending')
  assert.ok(tx)
  assert.equal(tx.amount, parseEther('100'))

  // 抬高 baseFee 使第 1 次尝试卡住，同时新到账第 2 笔充值 5 TKN（低于门槛 10 TKN）并打包进新块
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
  await env.chain.writeContract({
    address: tkn,
    abi: tokenAbi,
    functionName: 'mint',
    args: [alice.address, parseEther('5')],
    maxFeePerGas: parseGwei('60'),
    maxPriorityFeePerGas: parseGwei('5'),
  })
  await env.mine(1)
  await env.chain.setAutomine(true)

  // 推进直至加价重发（第 2 次尝试）确认且队列清空
  await drain(collector, env)

  const [settled] = env.store.txs('confirmed')
  assert.ok(settled)
  const attempts = env.store.attempts(settled.id)
  assert.ok(attempts.length >= 2, '预期至少发生一次加价重发')

  const tokenDeposits = env.store.deposits('alice').filter((d) => d.asset === tkn)
  assert.equal(tokenDeposits.length, 2)

  // 验证 1：两笔充值（100 TKN 和 5 TKN）都被关联到同一笔 sweepTxId
  assert.ok(tokenDeposits.every((d) => d.sweepTxId === settled.id))

  // 验证 2：实际只归集了 100 TKN 到冷地址，5 TKN 仍滞留热地址且因低于门槛已被移出队列
  assert.equal(await env.tokenBalance(tkn, COLD), parseEther('100'))
  assert.equal(await env.tokenBalance(tkn, alice.address), parseEther('5'))
  assert.equal(env.store.queueSize(), 0)
})
