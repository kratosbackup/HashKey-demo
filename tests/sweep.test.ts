import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseEther, parseGwei, parseUnits, toHex, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { connect, OP_GAS_PRICE_ORACLE } from '../src/shared/chain.ts'
import { SignerEngine } from '../src/signer/engine.ts'
import { Keystore } from '../src/signer/keystore.ts'
import { loadPolicy } from '../src/signer/policy.ts'
import { SignerStore } from '../src/signer/store.ts'
import { artifact, CONFIRMATIONS, drain, Mode, setup, tokenAbi, transfersFrom } from './harness.ts'

const USD = (v: string) => parseUnits(v, 6)
const fund = parseEther('1')

test('原生币归集到授权冷地址，账本与链上余额逐 wei 一致', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await drain(await env.online(), env)
  const [op] = env.store.operations('settled')
  assert.equal(await env.balance(env.cold.address), op!.received)
  assert.ok(op!.received! > parseEther('0.999'))
  assert.equal(env.store.balance(0, 'native'), await env.balance(alice.address))
})

test('EIP-3009：充值地址始终没有原生币、没有发过交易，代币仍全额归集', async (t) => {
  const env = await setup(t)
  const users = ['a', 'b', 'c'].map(env.user)
  await env.send(env.relayer, fund)
  for (const [i, u] of users.entries()) await env.call(env.usd, 'mint', [u.address, USD(String(10 + i))])
  await env.mine(CONFIRMATIONS)
  await drain(await env.online(), env)

  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('33'))
  for (const u of users) {
    assert.equal(await env.balance(u.address), 0n)
    assert.equal(await env.chain.getTransactionCount({ address: u.address }), 0)
  }
  assert.deepEqual(env.store.operations().map((o) => o.method), Array(3).fill('erc3009.transferWithAuthorization'))
  assert.ok(env.store.deposits().every((d) => d.swept === d.delta))
})

test('普通 ERC-20：受控 gas 站补给后全额归集，补给不算充值', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, fund)
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)
  await drain(await env.online(), env)
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('50'))
  assert.deepEqual(env.store.operations('settled').map((o) => o.method), ['gas.topUp', 'erc20.transfer'])
  assert.deepEqual(env.store.deposits().map((d) => [d.asset, d.swept]), [[env.plain, parseEther('50')]])
  assert.equal(env.store.balance(0, 'native'), await env.balance(alice.address))
})

test('普通 ERC-20：地址上已有原生币时不动用 gas 站', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('0.5'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)
  await drain(await env.online(), env)
  assert.deepEqual(env.store.operations().map((o) => [o.method, o.status]), [['erc20.transfer', 'settled'], ['native.transfer', 'settled']])
})

test('低于门槛先累积，达到后一次归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, fund)
  const service = await env.online()
  await env.call(env.usd, 'mint', [alice.address, USD('0.6')])
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits().length, 1)
  assert.equal(env.store.operations().length, 0)
  await env.call(env.usd, 'mint', [alice.address, USD('0.6')])
  await env.mine(CONFIRMATIONS)
  await drain(service, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1.2'))
  assert.equal(env.store.operations().length, 1)
})

test('EIP-3009 授权被第三方抢先提交：钱仍只到冷地址，按实际到账结算', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, fund)
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op] = env.store.operations('open')
  const [attempt] = env.store.attempts(op!.id)
  const pending = await env.chain.getTransaction({ hash: attempt!.hash! })
  const thief = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: thief.address, value: fund })
  const frontRun = await env.chain.sendRawTransaction({
    serializedTransaction: await thief.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: 0, to: env.usd, data: pending.input, gas: 200_000n,
      maxFeePerGas: parseGwei('100'), maxPriorityFeePerGas: parseGwei('50'),
    }),
  })
  await env.mine(1)
  await env.chain.setAutomine(true)
  assert.equal((await env.chain.getTransactionReceipt({ hash: attempt!.hash! })).status, 'reverted', '前提：我们的交易确实被抢跑')
  await drain(service, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('10'))
  assert.deepEqual(env.store.operations().map((o) => [o.status, o.hash]), [['settled', frontRun]])
})

test('A1 M-03：上链后代币返回 false，交易状态成功但没到账，不得记为已归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('0.009'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op] = env.store.operations('open')
  const { hash } = env.store.attempts(op!.id)[0]!
  await env.chain.dropTransaction({ hash: hash! })
  await env.chain.setAutomine(true)
  await env.call(env.plain, 'setMode', [Mode.TransferReturnsFalse])
  await service.tick() // 重播
  await env.mine(CONFIRMATIONS)
  assert.equal((await env.chain.getTransactionReceipt({ hash: hash! })).status, 'success', '前提：回执状态是成功')
  await service.tick()
  assert.equal(env.store.operations('settled').length, 0)
  assert.match(env.store.operations('failed')[0]!.error!, /没有收到/)
  assert.deepEqual(env.store.deposits().find((d) => d.asset === env.plain)!.swept, 0n)
  assert.equal(env.store.balance(0, env.plain), parseEther('50'))
})

test('A1 M-03：归集在途期间的新充值不会被误标为已归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, fund)
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.mine(CONFIRMATIONS)
  const service = await env.online({ stuckAfterMs: 1 })
  await env.chain.setAutomine(false)
  await service.tick()
  const [op] = env.store.operations('open')
  await env.chain.dropTransaction({ hash: env.store.attempts(op!.id)[0]!.hash! })
  await env.chain.setAutomine(true)
  await env.call(env.usd, 'mint', [alice.address, USD('0.5')])
  await env.mine(CONFIRMATIONS)
  await drain(service, env)
  assert.ok(env.store.attempts(op!.id).length >= 2, '前提：发生过加价重发')
  assert.deepEqual(env.store.deposits().map((d) => [d.delta, d.swept]), [[USD('10'), USD('10')], [USD('0.5'), 0n]])
  assert.equal(await env.tokenBalance(env.usd, alice.address), USD('0.5'))
})

test('A1 H-01：一个代币的 balanceOf 失效，不影响其他代币和原生币', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, fund)
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)
  // 先正常入账，但归集前合约坏掉
  const paused = await env.online()
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await drain(paused, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('10'))
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.99'))
  assert.equal(env.store.deposits().find((d) => d.asset === env.plain)!.status, 'held')
})

test('A1 H-01：transfer 失效的代币进入退避，同一地址的原生币照常归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.call(env.plain, 'setMode', [Mode.TransferReverts])
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await drain(await env.online(), env)
  assert.deepEqual(env.store.operations().map((o) => [o.method, o.status, o.error]), [
    ['erc20.transfer', 'failed', 'SIMULATION_FAILED'],
    ['native.transfer', 'settled', null],
  ])
})

test('A1 H-02：L1 费用飙升时签名机拒绝，gas 站分文未动', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: artifact('ExpensiveL1Oracle').runtime })
  await env.send(env.relayer, parseEther('10'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('1000')])
  await env.call(env.usd, 'mint', [alice.address, USD('100000')])
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  for (let i = 0; i < 5; i++) await service.tick()
  assert.equal(await env.balance(env.relayer), parseEther('10'))
  assert.deepEqual(new Set(env.store.operations().map((o) => o.error)), new Set(['COST_TOO_HIGH']))
})

test('交易卡住：同 nonce 加价替换，冷地址只收到一次', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await env.chain.setAutomine(false)
  const service = await env.online({ stuckAfterMs: 1 })
  await service.tick()
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('20') })
  await env.mine(1)
  await drain(service, env)
  const [op] = env.store.operations()
  const attempts = env.store.attempts(op!.id)
  assert.ok(attempts.length >= 2)
  assert.notEqual(op!.hash, attempts[0]!.hash)
  assert.equal(await env.balance(env.cold.address), op!.received)
  assert.equal(await env.chain.getTransactionCount({ address: alice.address }), 1)
})

test('签名机离线时充值照常入账，恢复后继续归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  const service = await env.online()
  await env.processes.signer.kill9()
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits()[0]!.status, 'final')
  assert.equal(env.store.operations().length, 0)
  await env.restartSigner()
  await drain(service, env)
  assert.equal(env.store.operations('settled').length, 1)
})

test('多用户多资产混合：总账守恒，每个地址最多一笔成功转账', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, fund)
  const users = Array.from({ length: 12 }, (_, i) => env.user(`u${i}`))
  for (const u of users) {
    if (u.index % 3 === 0) await env.send(u.address, parseEther('0.1'))
    if (u.index % 3 !== 1) await env.call(env.usd, 'mint', [u.address, USD('5')])
    if (u.index % 3 !== 0) await env.call(env.plain, 'mint', [u.address, parseEther('5')])
  }
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await drain(service, env)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('40'))
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('40'))
  for (const u of users) {
    for (const token of [env.usd, env.plain]) assert.ok((await transfersFrom(env, token, u.address)).length <= 1)
    assert.equal(env.store.balance(u.index, 'native'), await env.balance(u.address))
  }
  assert.equal(env.store.operations('failed').filter((o) => o.error !== 'NEEDS_GAS').length, 0)
})

test('同区块夹入无关 fakeTransfer(cold, 1) 时，合法 ERC-20 归集仍正常 settled', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('0.009'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)

  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op] = env.store.operations('open')
  assert.ok(op && op.method === 'erc20.transfer', '前提：ERC-20 归集已广播')
  const sweepHash = env.store.attempts(op.id)[0]!.hash!
  const fakeHash = await env.chain.writeContract({
    address: env.plain, abi: tokenAbi, functionName: 'fakeTransfer', args: [env.cold.address, 1n],
  })
  await env.mine(1)
  await env.chain.setAutomine(true)
  const [sweepReceipt, fakeReceipt] = await Promise.all([
    env.chain.getTransactionReceipt({ hash: sweepHash }),
    env.chain.getTransactionReceipt({ hash: fakeHash }),
  ])
  assert.equal(sweepReceipt.blockNumber, fakeReceipt.blockNumber, '前提：fakeTransfer 与归集在同一区块')
  await env.mine(CONFIRMATIONS)
  await drain(service, env)

  assert.equal(env.store.operations('settled').filter((o) => o.id === op.id).length, 1)
  assert.equal(env.store.operations('failed').length, 0)
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('50'))
})

test('原生币到账核验 #arrived 的 outflow 计入 OP Stack l1Fee', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.send(env.cold.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)

  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op] = env.store.operations('open')
  assert.ok(op && op.method === 'native.transfer')
  const sweepHash = env.store.attempts(op.id)[0]!.hash!

  // 同区块内冷地址主动转出一笔原生币，并在回执上模拟 OP Stack l1Fee 扣款
  const outRaw = await env.cold.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: 0, to: privateKeyToAccount(generatePrivateKey()).address,
    value: parseEther('0.1'), gas: 21_000n, maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('1'),
  })
  const coldOutHash = await env.chain.sendRawTransaction({ serializedTransaction: outRaw })
  await env.mine(1)
  await env.chain.setAutomine(true)
  const [sweepReceipt, coldOutReceipt] = await Promise.all([
    env.chain.getTransactionReceipt({ hash: sweepHash }),
    env.chain.getTransactionReceipt({ hash: coldOutHash }),
  ])
  assert.equal(sweepReceipt.blockNumber, coldOutReceipt.blockNumber, '前提：冷地址转出与归集在同一区块')
  await env.mine(CONFIRMATIONS)

  // 关闭独立签名机进程以直接用包装后的 RPC 客户端测试 #arrived 的 l1Fee 口径
  await env.processes.signer.kill9()
  const simulatedL1Fee = parseEther('0.01')
  const baseClient = connect(env.rpcUrl)
  let discounted = 0
  const wrappedClient = new Proxy(baseClient, {
    get(target, prop, receiver) {
      if (prop === 'getTransactionReceipt') {
        return async (args: { hash: Hex }) => {
          const r = await target.getTransactionReceipt(args)
          return args.hash.toLowerCase() === coldOutHash.toLowerCase() ? { ...r, l1Fee: toHex(simulatedL1Fee) } : r
        }
      }
      if (prop === 'request') {
        return async (args: { method: string; params: [Address, { blockHash?: Hex }] }, options: never) => {
          const result = await target.request(args as never, options)
          const [address, at] = args.params ?? []
          if (args.method !== 'eth_getBalance' || address!.toLowerCase() !== env.cold.address.toLowerCase() || at!.blockHash !== sweepReceipt.blockHash) return result
          discounted++
          return toHex(BigInt(result as Hex) - simulatedL1Fee)
        }
      }
      return Reflect.get(target, prop, receiver)
    },
  })

  const signerStore = new SignerStore(env.paths.signerDb)
  t.after(() => signerStore.close())
  const engine = new SignerEngine(wrappedClient, signerStore, loadPolicy(env.paths.policy), Keystore.load(env.paths.keys))
  const settled = await engine.settle(op.id)
  assert.equal(settled.status, 'settled', '计入冷地址转出交易的 l1Fee 后应正常核验为 settled')
  assert.ok(discounted > 0, '测试前提：确实模拟了 l1Fee 扣款')
})
