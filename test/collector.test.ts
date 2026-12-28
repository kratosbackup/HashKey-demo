import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseEther, parseGwei, parseUnits, type Address } from 'viem'
import { OP_GAS_PRICE_ORACLE } from '../src/chain.ts'
import { artifact, COLD, CONFIRMATIONS, disperserAbi, drain, setup, tokenAbi } from './helpers.ts'

const token = (address: Address, minSweep = '1') => ({ symbol: 'TKN', address, minSweep })

test('原生币：达到确认数才入账，随后归集到冷地址并关联充值', async (t) => {
  const env = await setup(t)
  const alice = env.store.allocateAddress('alice', env.wallet)
  const collector = await env.collector()

  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS - 1)
  assert.equal((await collector.tick()).length, 0)
  await env.mine(1)
  const [deposit] = await collector.tick()
  assert.deepEqual([deposit!.asset, deposit!.amount, deposit!.addressIndex], ['native', parseEther('1'), 0])

  await drain(collector, env)
  const [sweep] = env.store.txs('confirmed')
  assert.equal(await env.chain.getBalance({ address: COLD }), sweep!.amount)
  assert.ok(sweep!.amount > parseEther('0.999'))
  assert.equal(env.store.deposits('alice')[0]!.sweepTxId, sweep!.id)
  assert.equal(env.store.txs().length, 1)
})

test('ERC-20 与 USDT 类代币：自动补 gas 后全额归集，补 gas 不算充值', async (t) => {
  const env = await setup(t)
  const tkn = await env.deploy('TestToken')
  const usdt = await env.deploy('UsdtLike')
  const alice = env.store.allocateAddress('alice', env.wallet)
  const bob = env.store.allocateAddress('bob', env.wallet)
  await env.send(env.wallet.gasStation, parseEther('1'))
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('100')])
  await env.write(usdt, tokenAbi, 'mint', [alice.address, parseUnits('50', 6)])
  await env.write(usdt, tokenAbi, 'mint', [bob.address, parseUnits('70', 6)])
  await env.mine(CONFIRMATIONS)

  const collector = await env.collector({ tokens: [token(tkn), token(usdt)] })
  await drain(collector, env)

  assert.equal(await env.tokenBalance(tkn, COLD), parseEther('100'))
  assert.equal(await env.tokenBalance(usdt, COLD), parseUnits('120', 6))
  const deposits = env.store.deposits()
  assert.equal(deposits.length, 3)
  assert.ok(deposits.every((d) => d.asset !== 'native' && d.sweepTxId !== null))
  assert.ok(env.store.txs().some((x) => x.kind === 'topup'))
  assert.ok(env.store.txs().every((x) => x.status === 'confirmed'))
})

test('地址上已有原生币时先归集代币，不动用 gas 站', async (t) => {
  const env = await setup(t)
  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(alice.address, parseEther('1'))
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('5')])
  await env.mine(CONFIRMATIONS)
  await drain(await env.collector({ tokens: [token(tkn)] }), env)

  assert.deepEqual(env.store.txs().map((x) => [x.kind, x.asset]), [['sweep', tkn], ['sweep', 'native']])
  assert.equal(await env.tokenBalance(tkn, COLD), parseEther('5'))
  assert.ok((await env.chain.getBalance({ address: COLD })) > parseEther('0.99'))
})

test('低于门槛先不归集，累计达到后一次归集', async (t) => {
  const env = await setup(t)
  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(env.wallet.gasStation, parseEther('1'))
  const collector = await env.collector({ tokens: [token(tkn, '10')] })

  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('6')])
  await env.mine(CONFIRMATIONS)
  await drain(collector, env)
  assert.equal(env.store.deposits().length, 1)
  assert.equal(env.store.txs().length, 0)

  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('6')])
  await env.mine(CONFIRMATIONS)
  await drain(collector, env)
  assert.equal(await env.tokenBalance(tkn, COLD), parseEther('12'))
  assert.equal(new Set(env.store.deposits().map((d) => d.sweepTxId)).size, 1)
})

test('合约内部转账：toplevel 模式靠对账归集，trace 模式能入账', async (t) => {
  for (const nativeDetection of ['toplevel', 'trace'] as const) {
    await t.test(nativeDetection, async (t) => {
      const env = await setup(t, { nativeDetection })
      const disperser = await env.deploy('Disperser')
      const alice = env.store.allocateAddress('alice', env.wallet)
      await env.write(disperser, disperserAbi, 'pay', [alice.address], parseEther('2'))
      await env.mine(CONFIRMATIONS)
      await drain(await env.collector(), env)

      assert.ok((await env.chain.getBalance({ address: COLD })) > parseEther('1.99'))
      const deposits = env.store.deposits()
      if (nativeDetection === 'trace') {
        assert.deepEqual(deposits.map((d) => [d.position, d.amount]), [['native:0', parseEther('2')]])
      } else {
        assert.equal(deposits.length, 0)
      }
    })
  }
})

test('代币 revert 或返回 false：不发交易、进入退避，不影响原生币', async (t) => {
  for (const setter of ['setPaused', 'setReturnsFalse']) {
    await t.test(setter, async (t) => {
      const env = await setup(t)
      const tkn = await env.deploy('TestToken')
      const alice = env.store.allocateAddress('alice', env.wallet)
      await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('5')])
      await env.write(tkn, tokenAbi, setter, [true])
      await env.send(alice.address, parseEther('1'))
      await env.mine(CONFIRMATIONS)
      const collector = await env.collector({ tokens: [token(tkn)] })
      for (let i = 0; i < 8; i++) {
        await collector.tick()
        await env.mine(1)
      }
      assert.deepEqual(env.store.txs().map((x) => [x.asset, x.status]), [['native', 'confirmed']])
      assert.equal(env.store.queueSize(), 1)
      assert.equal(env.store.dueEntries(Date.now()).length, 0)
    })
  }
})

test('广播丢失后重启：重播同一份签名，只归集一次', async (t) => {
  const env = await setup(t)
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  await (await env.collector()).tick()
  const [tx] = env.store.txs('pending')
  const [attempt] = env.store.attempts(tx!.id)
  await env.chain.dropTransaction({ hash: attempt!.hash })
  await env.mine(1)
  assert.equal(await env.chain.getBalance({ address: COLD }), 0n)

  await drain(await env.collector(), env)
  assert.equal(env.store.txs().length, 1)
  assert.equal(env.store.txs()[0]!.hash, attempt!.hash)
  assert.equal(await env.chain.getBalance({ address: COLD }), attempt!.amount)
})

test('base fee 上涨导致卡住：同 nonce 加价重发，最终只到账一次', async (t) => {
  const env = await setup(t, { stuckAfterMs: 1 })
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  const collector = await env.collector()
  await collector.tick()
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
  await env.mine(1)

  await drain(collector, env)
  const [tx] = env.store.txs()
  const attempts = env.store.attempts(tx!.id)
  assert.ok(attempts.length >= 2)
  assert.notEqual(tx!.hash, attempts[0]!.hash)
  assert.equal(env.store.txs().length, 1)
  assert.equal(await env.chain.getBalance({ address: COLD }), tx!.amount)
})

test('费用高于上限时暂停归集，回落后继续', async (t) => {
  const env = await setup(t)
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const paused = await env.collector({ maxFeePerGas: 1n })
  await paused.tick()
  assert.equal(env.store.deposits().length, 1)
  assert.equal(env.store.txs().length, 0)
  await drain(await env.collector(), env)
  assert.equal(env.store.txs('confirmed').length, 1)
})

test('gas 站没钱时等待，充值后自动继续', async (t) => {
  const env = await setup(t)
  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('5')])
  await env.mine(CONFIRMATIONS)
  const collector = await env.collector({ tokens: [token(tkn)] })
  await collector.tick()
  assert.equal(env.store.txs().length, 0)
  await env.send(env.wallet.gasStation, parseEther('1'))
  await drain(collector, env)
  assert.equal(await env.tokenBalance(tkn, COLD), parseEther('5'))
})

test('深度重组：被回滚的充值标记为 orphaned', async (t) => {
  const env = await setup(t, { nativeMinSweep: parseEther('10') })
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.mine(3)
  const snapshot = await env.chain.snapshot()
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS + 1)
  const collector = await env.collector()
  await collector.tick()
  assert.equal(env.store.deposits()[0]!.status, 'confirmed')

  await env.chain.revert({ id: snapshot })
  await env.chain.increaseTime({ seconds: 1_000 })
  await env.send(alice.address, parseEther('2'))
  await env.mine(CONFIRMATIONS + 5)
  await collector.tick()
  await collector.tick()
  assert.deepEqual(
    env.store.deposits().map((d) => [d.amount, d.status]),
    [[parseEther('1'), 'orphaned'], [parseEther('2'), 'confirmed']],
  )
})

test('OP Stack：归集时预留 L1 费用', async (t) => {
  const env = await setup(t)
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: artifact('L1FeeOracle').runtime })
  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await drain(await env.collector(), env)
  const [tx] = env.store.txs('confirmed')
  const [attempt] = env.store.attempts(tx!.id)
  const l1Reserve = (10n ** 14n * 3n) / 2n
  assert.equal(tx!.amount, parseEther('1') - tx!.gas * attempt!.maxFeePerGas - l1Reserve)
})

test('启动校验：链 ID 不符、冷地址由本助记词派生都拒绝启动', async (t) => {
  const env = await setup(t)
  const alice = env.store.allocateAddress('alice', env.wallet)
  await assert.rejects(env.collector({ coldAddress: alice.address }), /冷地址/)
  await assert.rejects(env.collector({ coldAddress: env.wallet.gasStation }), /冷地址/)
  await assert.rejects(env.collector({ chainId: 1 }), /不匹配|链 ID/)
})
