import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseEther, parseGwei, parseTransaction, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { AgentService } from '../../src/agent/service.ts'
import { Sources } from '../../src/online/sources.ts'
import type { Proposal } from '../../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import type { PolicyInput } from '../../src/signer/policy.ts'
import { CONFIRMATIONS, Mode, setup, type Env } from '../harness.ts'
import { bid, drive, DRIVERS, mineAt, nonceOf, plainStatus, propose, type Driver } from './drivers.ts'
import { mockLlm, rpcProxy } from './hardening-helpers.ts'
import { PLAIN, rejects, USD } from './support.ts'

const limits = (over: Partial<PolicyInput['limits']>) => ({ maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', ...over })
/** 只装得下不留余量的补气：31 gwei 下约 0.0019 ETH，带余量则要 0.0024 ETH 以上。 */
const tightTopUp = limits({ maxTopUp: '0.0022', maxTopUpPerAddressDaily: '0.0022' })
const newCold = () => privateKeyToAccount(generatePrivateKey())
const drop = (env: Env) => env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)

async function agentOn(t: TestContext, env: Env, engine: Parameters<typeof AgentService.create>[1]['engine'] = offline('naive')) {
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  return { journal, agent: await AgentService.create(env.config, { engine }, env.store, journal) }
}

// ---- 首签与补气 ----

for (const by of ['Sweeper', 'Agent 确定性调度', '诚实 LLM'] as const) {
  test(`R39-L1-F2（${by}）：relayer 只补得起不留余量的 gas，补完后归集也退到不留余量的价发出，不会一直以为还缺`, async (t) => {
    const env = await setup(t, { limits: tightTopUp })
    const user = env.user('tight')
    await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
    await env.send(env.relayer, parseEther('1'))
    await mineAt(env, '30')
    const service = by === 'Sweeper' ? await env.online() : null
    const engine = by === '诚实 LLM'
      ? await mockLlm(t, (o) => o.accounts.filter((a) => a.ageHours !== null && !a.busy).map(({ index, asset }) => ({ index, asset })))
      : offline('naive')
    const agent = service ? null : (await agentOn(t, env, engine)).agent
    for (let i = 0; i < 12 && (await env.tokenBalance(env.plain, env.cold.address)) === 0n; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
      await (service ?? agent!).tick()
      env.store.clearBackoff(user.index, env.plain)
      await env.chain.increaseTime({ seconds: 1_200 }) // 等 Agent 日志里的退避期满
      await mineAt(env, '30', 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('100'))
  })
}

test('R39 零余量（原生币）：带余量的手续费让归集不划算时，退到不留余量的价照样归集', async (t) => {
  const env = await setup(t, { limits: limits({ minValueToCost: 12 }) })
  const user = env.user('thin-native')
  // 31 gwei × 21000 = 0.00065 ETH，归集价值是它的 15 倍；46 gwei 则要 0.00097 ETH，只有 10 倍
  await env.send(user.address, parseEther('0.0108'))
  await mineAt(env, '30')
  const service = await env.online()
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
  await service.tick()
  await mineAt(env, '30')
  assert.ok((await env.balance(env.cold.address)) >= parseEther('0.01'))
})

// ---- 挂起的归集 ----

/** 40 gwei 签出后原生币被重组带走，归集挂起；市场价 30 gwei。 */
async function suspendedAt40(t: TestContext, env: Env, driver: Driver) {
  await env.send(env.relayer, parseEther('1'))
  const user = env.user('suspended')
  await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
  await env.send(user.address, parseEther('0.005'))
  await mineAt(env, '30')
  const d = await drive(t, env, driver)
  const op = propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString(), ...bid('40') })
  if (driver === 'Sweeper') env.store.open('erc20.transfer', op)
  const signed = await env.signer.propose(op)
  if (driver === 'Sweeper') env.store.saveSignature(op.id, 0, signed.hash, signed.raw)
  else d.signed(op, signed)
  await env.chain.setBalance({ address: user.address, value: 0n })
  await mineAt(env, '30', 1)
  return { user, op, d }
}

for (const driver of DRIVERS) {
  test(`R39-L1-F2（${driver}）：挂起的代币归集靠不留余量的补气复活，随后按同样的价重发到账`, async (t) => {
    const env = await setup(t, { limits: tightTopUp })
    const { user, d } = await suspendedAt40(t, env, driver)
    for (let i = 0; i < 12 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '30', 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('100'))
  })

  test(`R39-L1-F2（${driver}）：代币熔断后，挂起归集的清理交易只付得起不留余量的价时照样发出，释放 nonce 与敞口`, async (t) => {
    // 21000 × 31 gwei = 0.000651 ETH 装得下，带余量的装不下
    const env = await setup(t, {
      limits: limits({ maxTopUp: '0.0007', maxTopUpPerAddressDaily: '0.0007' }),
      policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 1 } }),
    })
    const { user, op, d } = await suspendedAt40(t, env, driver)
    const other = env.user('tripwire')
    await env.call(env.plain, 'mint', [other.address, PLAIN('100')])
    await env.send(other.address, parseEther('0.01'))
    await mineAt(env, '30')
    assert.equal((await env.signer.settle(op.id)).status, 'suspended')
    await env.call(env.plain, 'setMode', [Mode.TransferReverts])
    await env.signer.propose(propose(env, other, 'erc20.transfer', { amount: PLAIN('100').toString(), ...bid('40') })).catch(() => {})
    assert.equal((await plainStatus(env)).paused, true, '前提：PLAIN 已熔断')
    for (let i = 0; i < 12 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '30', 1)
    }
    await mineAt(env, '30')
    assert.equal(await nonceOf(env, user), 1)
    assert.equal((await env.signer.settle(op.id)).status, 'failed', '敞口随之释放')
  })
}

// ---- 替换 ----

/** 首签成功后从交易池丢弃，base fee 改为 gwei；stuckAfterMs 为 0 时立即算卡单。 */
async function droppedSweep(t: TestContext, env: Env, driver: Driver, native: string, from: string, to: string, stuckAfterMs: number) {
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('replaced')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther(native))
  await mineAt(env, from)
  await env.chain.setAutomine(false)
  const d = await drive(t, env, driver, { stuckAfterMs })
  if (driver === 'Sweeper') await d.step()
  else {
    const p = propose(env, user, 'erc20.transfer', bid(String(Number(from) * 1.25 + 1)))
    d.signed(p, await env.signer.propose(p))
  }
  const id = d.open(user.index, 'erc20.transfer')!.id
  await drop(env)
  await mineAt(env, to, 1)
  assert.equal(await nonceOf(env, user), 0, '前提：首版没有上链')
  return { user, d, id }
}

for (const driver of DRIVERS) {
  test(`R39-L3-F3（${driver}）：卡单替换带余量超出单笔上限、不留余量又缺手续费，同一轮就发起补气，不被提前记下的退避挡住`, async (t) => {
    const [maxCostPerTx, native] = driver === 'Sweeper' ? ['0.00235', '0.00205'] : ['0.00200', '0.00175']
    const env = await setup(t, { limits: limits({ maxCostPerTx }) })
    const { user, d } = await droppedSweep(t, env, driver, native, '20', '25', 0)
    await d.step()
    assert.ok(d.open(user.index, 'gas.topUp'))
  })

  test(`R39-L3-F3（${driver}）：冷地址轮换后带余量的替换超出单笔上限，改按不留余量的价付往新冷地址，签名机不得抢先自取消`, async (t) => {
    const env = await setup(t, { limits: limits({ maxCostPerTx: '0.0023' }) })
    const { d, id } = await droppedSweep(t, env, driver, '0.0022', '10', '32', 3_600_000)
    const cold = newCold()
    await env.signer.authorizeDestination(await env.authorization(cold))
    await d.step()
    const { proposal, raw } = d.attempts(id).at(-1)!
    assert.equal(proposal.destination, cold.address)
    assert.equal(await isSelfCancelRaw(raw), false)
    await mineAt(env, '32')
    assert.equal(await env.tokenBalance(env.plain, cold.address), PLAIN('200'))
  })
}

// ---- 签名机不受抬价摆布 ----

test('R39-L1-F3：失陷 Agent 在合法范围内抬高出价，签名机只拒绝，不会亲手作废付得起的归集；换成市场价照常替换', async (t) => {
  const env = await setup(t, {
    limits: limits({ maxFeeBaseMultiplier: 3, maxFeeBaseBufferGwei: '5', maxCostPerTx: '0.006', minValueToCost: 4 }),
    policy: (base) => ({ ...base, tokens: base.tokens.map((x) => ({ ...x, minSweep: '100', nativePerToken: '0.0001' })) }),
  })
  const [plain, usd, coin] = [env.user('bid-plain'), env.user('bid-usd'), env.user('bid-native')]
  await env.call(env.plain, 'mint', [plain.address, PLAIN('100')])
  await env.call(env.usd, 'mint', [usd.address, USD('100')])
  await env.send(plain.address, parseEther('0.1'))
  await env.send(coin.address, parseEther('0.0112'))
  await env.send(env.relayer, parseEther('1'))
  await mineAt(env, '14')
  const ops = [
    propose(env, plain, 'erc20.transfer', { amount: PLAIN('100').toString(), ...bid('14.5') }),
    propose(env, usd, 'erc3009.transferWithAuthorization', { amount: USD('100').toString(), ...bid('14.5') }),
    propose(env, coin, 'native.transfer', { amount: parseEther('0.0112').toString(), ...bid('14.5') }),
  ]
  for (const p of ops) assert.equal(await isSelfCancelRaw((await env.signer.propose(p)).raw), false)
  await mineAt(env, '15', 1)
  for (const p of ops.slice(0, 2)) {
    await rejects(env.signer.propose({ ...p, attempt: 1, ...bid('46', '1.5') }), 'UNECONOMIC')
    assert.equal(await isSelfCancelRaw((await env.signer.propose({ ...p, attempt: 1, ...bid('16.5', '1.2') })).raw), false)
  }
  // 原生币的紧急替换只要还转得出就放行，抬价同样换不来自取消
  const { raw } = await env.signer.propose({ ...ops[2]!, attempt: 1, ...bid('46', '1.5') })
  assert.equal(parseTransaction(raw).to!.toLowerCase(), env.cold.address.toLowerCase())
})

test('R39-L1-F3：抬价同样不能把足额的补救补气降成只够自取消，或让原生币归集只剩手续费', async (t) => {
  const env = await setup(t, { limits: limits({ maxTopUp: '0.0021', maxTopUpPerAddressDaily: '0.0021' }) })
  await env.send(env.relayer, parseEther('1'))
  const [user, coin] = [env.user('rescued'), env.user('rescued-native')]
  await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
  await env.send(user.address, parseEther('0.0004'))
  await env.send(coin.address, parseEther('0.0108'))
  await mineAt(env, '2')
  await env.signer.propose(propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString(), ...bid('4') }))
  const native = propose(env, coin, 'native.transfer', { amount: parseEther('0.0108').toString(), ...bid('4') })
  await env.signer.propose(native)
  // 重组带走大部分原生币：市场价还转得出，抬到上限就只剩手续费
  await env.chain.setBalance({ address: coin.address, value: parseEther('0.0009') })
  await mineAt(env, '30', 1)
  const topUp = propose(env, user, 'gas.topUp', { amount: PLAIN('100').toString(), destination: user.address })
  const { raw } = await env.signer.propose({ ...topUp, ...bid('48') })
  assert.ok(parseTransaction(raw).value! + parseEther('0.0004') > 60_000n * parseGwei('31'), '补的是足额，不是自取消的手续费')
  await rejects(env.signer.propose({ ...native, attempt: 1, ...bid('48', '1.2') }), 'UNECONOMIC')
  const paid = await env.signer.propose({ ...native, attempt: 1, ...bid('31', '1.2') })
  assert.equal(parseTransaction(paid.raw).to!.toLowerCase(), env.cold.address.toLowerCase())
})

/** base fee 已高于上限、旧签名上不了链时的三笔归集；maxFee 为合法紧急出价的最低与最高价。 */
async function spiked(t: TestContext) {
  const env = await setup(t, {
    limits: limits({ maxCostPerTx: '0.006', minValueToCost: 4 }),
    // 55 gwei 时三者都划算，57.5 gwei 时都差一点
    policy: (base) => ({ ...base, tokens: base.tokens.map((x) => ({ ...x, minSweep: '100', nativePerToken: x.symbol === 'mUSD' ? '0.00022' : '0.000145' })) }),
  })
  await env.send(env.relayer, parseEther('1'))
  const [usd, plain, coin] = [env.user('spike-usd'), env.user('spike-plain'), env.user('spike-native')]
  await env.call(env.usd, 'mint', [usd.address, USD('100')])
  await env.call(env.plain, 'mint', [plain.address, PLAIN('100')])
  await env.send(plain.address, parseEther('0.1'))
  await env.send(coin.address, parseEther('0.03'))
  await mineAt(env, '46')
  const opening = bid('50', '1.8')
  const ops = [
    propose(env, usd, 'erc3009.transferWithAuthorization', { amount: USD('100').toString(), ...opening }),
    propose(env, plain, 'erc20.transfer', { amount: PLAIN('100').toString(), ...opening }),
    propose(env, coin, 'native.transfer', { amount: parseEther('0.03').toString(), ...opening }),
  ]
  for (const p of ops) await env.signer.propose(p)
  // 原生币被重组带走大半：57.5 gwei 时恰好什么都转不出，自取消却还付得起
  await env.chain.setBalance({ address: coin.address, value: 21_000n * parseGwei('57.5') })
  await mineAt(env, '51', 1)
  return { env, ops }
}

test('R40-L1-F2：base fee 高于上限时，失陷 Agent 按紧急区间顶格出价，签名机只拒绝，不亲手作废三种归集；最低合法价照常替换', async (t) => {
  const { env, ops } = await spiked(t)
  for (const p of ops) {
    await rejects(env.signer.propose({ ...p, attempt: 1, ...bid('57.5', '2') }), 'UNECONOMIC')
    assert.equal(await isSelfCancelRaw((await env.signer.propose({ ...p, attempt: 1, ...bid('55', '2') })).raw), false, p.method)
  }
})

test('R40-L1-F2：base fee 高于上限又逢冷地址轮换，地址上的手续费只够最低紧急价时，抬价同样换不来自取消', async (t) => {
  const env = await setup(t, { limits: limits({}) })
  const user = env.user('spike-moved')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await mineAt(env, '46')
  const p = propose(env, user, 'erc20.transfer', bid('50', '1.8'))
  const { gas } = parseTransaction((await env.signer.propose(p)).raw)
  const cold = newCold()
  await env.signer.authorizeDestination(await env.authorization(cold))
  await env.chain.setBalance({ address: user.address, value: gas! * parseGwei('56') })
  await mineAt(env, '51', 1)
  const next = { ...p, attempt: 1, destination: cold.address }
  await rejects(env.signer.propose({ ...next, ...bid('57.5', '2') }), 'NEEDS_GAS')
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose({ ...next, ...bid('55', '2') })).raw }))
  assert.equal(await env.tokenBalance(env.plain, cold.address), PLAIN('200'))
})

for (const driver of DRIVERS) {
  test(`R40-L1-F3（${driver}）：崩溃前签给旧冷地址的归集，轮换后带余量的换签超出单笔上限，同一轮就退到不留余量的价付往新地址`, async (t) => {
    const env = await setup(t, { limits: limits({ maxCostPerTx: '0.0023' }) })
    const user = env.user('superseded')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.01'))
    await mineAt(env, '10')
    const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
    const p = propose(env, user, 'erc20.transfer', bid('16'))
    if (driver === 'Sweeper') env.store.open('erc20.transfer', p)
    else d.unsigned(p)
    await env.signer.propose(p)
    const cold = newCold()
    await env.signer.authorizeDestination(await env.authorization(cold))
    await mineAt(env, '32', 1)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('32') })
    await d.step()
    await mineAt(env, '32', 1)
    assert.equal(await env.tokenBalance(env.plain, cold.address), PLAIN('200'))
  })
}

// ---- 广播前复核 ----

for (const driver of DRIVERS) {
  for (const reason of ['代币已熔断', '冷地址已轮换'] as const) {
    test(`R39-L1-F5（${driver} / ${reason}）：崩溃前签出、还没存下的旧签名，重启后取回也不广播`, async (t) => {
      const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 1 } }) })
      const [user, other] = [env.user('crashed'), env.user('tripwire')]
      for (const u of [user, other]) {
        await env.call(env.plain, 'mint', [u.address, PLAIN('100')])
        await env.send(u.address, parseEther('0.1'))
      }
      await mineAt(env, '2')
      const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
      const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString() })
      if (driver === 'Sweeper') env.store.open('erc20.transfer', p)
      else d.unsigned(p)
      const lost = await env.signer.propose(p)
      if (reason === '代币已熔断') {
        await env.call(env.plain, 'setMode', [Mode.TransferReverts])
        await env.signer.propose(propose(env, other, 'erc20.transfer', { amount: PLAIN('100').toString() })).catch(() => {})
        await env.call(env.plain, 'setMode', [Mode.Normal])
        assert.equal((await plainStatus(env)).paused, true, '前提：PLAIN 已熔断')
      } else await env.signer.authorizeDestination(await env.authorization(newCold()))
      for (let i = 0; i < 6; i++) {
        await d.step()
        await mineAt(env, '2', 1)
      }
      assert.equal(await env.chain.getTransactionReceipt({ hash: lost.hash }).catch(() => null), null)
      assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n)
      if (reason === '代币已熔断') assert.ok((await nonceOf(env, user)) >= 1, '旧签名已被自取消作废')
    })
  }
}

// ---- 新结论还没扫到 ----

test('R39-L3-F5：短分叉后归集已在新主链结算、账本却还没扫到那个区块，Sweeper 不重复发起，也不误退避', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('short-fork')
  await env.mine(2)
  const before = await env.chain.snapshot()
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await service.tick()
  await env.mine(CONFIRMATIONS + 4)
  await service.tick()
  const [op] = env.store.operations('settled')
  const raw = env.store.attempts(op!.id)[0]!.raw as Hex

  await env.chain.revert({ id: before })
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
  await env.mine(CONFIRMATIONS)
  const slowHead = `0x${((await env.chain.getBlockNumber()) - 1n).toString(16)}` as const
  const slow = await rpcProxy(t, env, async (method, params) => {
    if (method === 'eth_blockNumber') return { result: slowHead }
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') return { result: await env.chain.request({ method, params: [slowHead, Boolean(params[1])] } as never) }
  })
  const dual = await env.online({ rpcUrls: [env.rpcUrl, slow] })
  await dual.tick()
  assert.deepEqual(env.store.operations().map((o) => [o.id, o.error ?? null]), [[op!.id, null]], '没有多出一笔操作')
  await env.mine(CONFIRMATIONS)
  await service.tick()
  await service.tick()
  assert.equal(env.store.operations().length, 1)
  assert.equal(env.store.operations('settled').length, 1)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'))
})

test('R39-L3-F5（Dispatcher 对称）：新结论所在区块还没扫到时，日志把操作重新标为未决，地址继续显示占用；扫到后恢复结论', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('short-fork')
  await env.mine(2)
  const before = await env.chain.snapshot()
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.mine(CONFIRMATIONS)
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store)
  const track = async (cursor: number) => dispatcher.track(await env.signer.status(), cursor)
  const p: Proposal = propose(env, user, 'erc3009.transferWithAuthorization', { amount: USD('200').toString() })
  assert.equal((await dispatcher.submit([p])).accepted, 1)
  await env.mine(CONFIRMATIONS + 4)
  await track(Number(await env.chain.getBlockNumber()))
  assert.equal(journal.operation(p.id)!.status, 'settled')
  const raw = journal.attempts(p.id)[0]!.raw as Hex

  await env.chain.revert({ id: before })
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  const { blockNumber } = await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
  await env.mine(CONFIRMATIONS)
  await track(Number(blockNumber) - 1)
  assert.equal(journal.operation(p.id)!.status, 'open')
  await track(Number(blockNumber))
  assert.equal(journal.operation(p.id)!.status, 'settled')
  assert.equal(journal.operation(p.id)!.blockNumber, Number(blockNumber))
})

test('R40-L3-8：短分叉后归集已在新主链失败、账本却还没扫到那个区块，Sweeper 不拿过期余额重复发起；扫到后才结案并退避', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('fork-fail')
  await env.mine(2)
  const before = await env.chain.snapshot()
  await env.send(user.address, parseEther('0.05'))
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await service.tick()
  await env.mine(CONFIRMATIONS + 4)
  await service.tick()
  const [op] = env.store.operations('settled')

  await env.chain.revert({ id: before })
  await env.send(user.address, parseEther('0.05'))
  await env.mine(1)
  await env.chain.impersonateAccount({ address: user.address })
  // 新分叉上另一笔交易先用掉了 nonce，也花掉了一点手续费
  await env.wait(await env.chain.sendTransaction({ account: user.address, to: user.address, value: 0n, gas: 21_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') }))
  await env.mine(CONFIRMATIONS)
  const slowHead = `0x${((await env.chain.getBlockNumber()) - 1n).toString(16)}` as const
  const slow = await rpcProxy(t, env, async (method, params) => {
    if (method === 'eth_blockNumber') return { result: slowHead }
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') return { result: await env.chain.request({ method, params: [slowHead, Boolean(params[1])] } as never) }
  })
  const dual = await env.online({ rpcUrls: [env.rpcUrl, slow] })
  await dual.tick()
  assert.deepEqual(env.store.operations().map((o) => o.id), [op!.id], '没有多出一笔操作')
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.operations()[0]!.status, 'failed')
  assert.deepEqual(env.store.sweepable(Date.now()), [], '失败后先退避')
})
