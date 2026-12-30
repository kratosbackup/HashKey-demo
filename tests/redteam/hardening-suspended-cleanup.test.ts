import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { numberToHex, parseEther, parseGwei, parseTransaction, serializeTransaction, type Hex, type TransactionSerializable } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { Sources } from '../../src/online/sources.ts'
import { OP_GAS_PRICE_ORACLE, rollupFee } from '../../src/shared/chain.ts'
import type { Method, Proposal } from '../../src/shared/protocol.ts'
import { recoverSuspended } from '../../src/shared/recovery.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { BYTE_LENGTH_ORACLE_SOL, compileSolidity, signerBehindProxy } from './hardening-helpers.ts'
import { PLAIN, rejects } from './support.ts'

type User = ReturnType<Env['user']>
type Driver = 'Sweeper' | 'Dispatcher'
const DRIVERS: Driver[] = ['Sweeper', 'Dispatcher']

type Limits = Record<string, string>
const policy = (limits: Limits = {}, guards: Limits = {}) => (base: Parameters<typeof referencePolicy>[0]) => referencePolicy(base, {
  limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', ...limits },
  guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain', ...guards },
})

/** 可以拉黑单个地址、也可以让 balanceOf 一律回滚的代币。 */
const MOODY_SOL = `
pragma solidity ^0.8.20;
contract Moody {
    mapping(address => uint256) held; mapping(address => bool) banned; bool dark;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function ban(address a) external { banned[a] = true; }
    function darken() external { dark = true; }
    function balanceOf(address a) external view returns (uint256) { require(!dark, "dark"); return held[a]; }
    function mint(address to, uint256 v) external { held[to] += v; emit Transfer(address(0), to, v); }
    function transfer(address to, uint256 v) external returns (bool) {
        require(!banned[msg.sender], "banned");
        held[msg.sender] -= v; held[to] += v; emit Transfer(msg.sender, to, v); return true;
    }
}`

async function moodyPlain(env: Env) {
  const { abi, runtime } = compileSolidity(MOODY_SOL, 'Moody')
  await env.chain.setCode({ address: env.plain, bytecode: runtime })
  return (fn: string, ...args: unknown[]) => env.call(env.plain, fn, args, 0n, abi)
}

async function oracle(env: Env, fee: string) {
  const { runtime } = compileSolidity(
    `pragma solidity ^0.8.20; contract O { function getL1Fee(bytes calldata) external pure returns (uint256) { return ${parseEther(fee)}; } }`, 'O')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
}

async function mineAt(env: Env, gwei: string, count = CONFIRMATIONS + 1) {
  for (let i = 0; i < count; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
    await env.mine(1)
  }
}

const bid = (max: string, tip = '1') => ({ maxFeePerGas: parseGwei(max).toString(), maxPriorityFeePerGas: parseGwei(tip).toString() })

function propose(env: Env, user: User, method: Method, over: Partial<Proposal> = {}): Proposal {
  return {
    id: randomUUID(), attempt: 0, chainId: 31337, method, index: user.index,
    asset: method === 'native.transfer' ? 'native' : env.plain,
    amount: (method === 'native.transfer' ? 0n : PLAIN('200')).toString(),
    destination: method === 'gas.topUp' ? user.address : env.cold.address, ...bid('5'), ...over,
  }
}

const nonceOf = (env: Env, user: User) => env.chain.getTransactionCount({ address: user.address })
const drop = (env: Env) => env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)

async function rotate(env: Env) {
  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  return cold.address
}

/** 重组超出最终性：丢弃交易池并退回快照。 */
async function fork(env: Env, id: Hex) {
  await drop(env)
  await env.chain.revert({ id })
  await env.chain.setAutomine(true)
}

async function pausePlain(env: Env) {
  await env.processes.signer.kill9()
  const db = new DatabaseSync(env.paths.signerDb)
  db.prepare('INSERT INTO guard_paused (asset, reason, at) VALUES (?, ?, ?)').run(env.plain, 'test', Date.now())
  db.close()
  await env.restartSigner()
}

async function drive(t: TestContext, env: Env, driver: Driver, rpcUrl = env.rpcUrl) {
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const service = driver === 'Sweeper' ? await env.online({ rpcUrls: [rpcUrl], stuckAfterMs: 50 }) : null
  const dispatcher = new Dispatcher(new Sources([rpcUrl]), journal, env.signer, env.store, 50)
  return {
    raw: (id: string) => (service ? env.store.attempts(id) : journal.attempts(id)).findLast((a) => a.raw !== null)!.raw!,
    step: async () => {
      if (service) await service.tick()
      else await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
    },
    /** 再签一版更贵的，同样不让它上链。 */
    async replace(id: string, fees: ReturnType<typeof bid>): Promise<Hex> {
      const last = (service ? env.store.attempts(id) : journal.attempts(id)).at(-1)!.proposal
      const next = { ...last, attempt: last.attempt + 1, ...fees }
      const { hash, raw } = await env.signer.propose(next)
      if (service) env.store.addAttempt(next)
      else journal.record(next)
      if (service) env.store.saveSignature(id, next.attempt, hash, raw)
      else journal.saveSignature(next, hash, raw)
      return raw
    },
    /** 签出但不让它上链。 */
    async sign(user: User, method: Method, amount: bigint, fees = bid('5')): Promise<string> {
      await env.chain.setAutomine(false)
      if (service) await service.tick()
      else assert.equal((await dispatcher.submit([propose(env, user, method, { amount: amount.toString(), ...fees })])).accepted, 1)
      await drop(env)
      await env.chain.setAutomine(true)
      const all = service ? env.store.operations('open') : journal.operations('open')
      return all.find((o) => {
        const p = (service ? env.store.attempts(o.id) : journal.attempts(o.id))[0]!.proposal
        return p.index === user.index && p.method === method
      })!.id
    },
  }
}

for (const driver of DRIVERS) {
  for (const { label, spoil } of [
    { label: '代币已熔断', spoil: async (env: Env) => pausePlain(env) },
    { label: 'balanceOf 一律回滚', spoil: async (_: Env, call: Awaited<ReturnType<typeof moodyPlain>>) => call('darken') },
    { label: '该地址被代币拉黑', spoil: async (_: Env, call: Awaited<ReturnType<typeof moodyPlain>>, user: User) => call('ban', user.address) },
  ]) {
    test(`R36-L3-01（${driver}）：挂起的归集余额仍在、${label}时自动补气并自取消，不再占住敞口与手续费预算`, async (t) => {
      // 预算只够挂起的那一笔：清理交易若与它要作废的签名各算一份，就永远签不出来
      const env = await setup(t, { policy: policy({}, { sweepFeeDailyBudget: '0.00035' }) })
      await env.send(env.relayer, parseEther('5'))
      const call = await moodyPlain(env)
      const [user, honest] = [env.user('stuck'), env.user('honest')]
      await call('mint', user.address, PLAIN('200'))
      await env.send(user.address, parseEther('0.01'))
      await mineAt(env, '2')
      const d = await drive(t, env, driver)
      const id = await d.sign(user, 'erc20.transfer', PLAIN('200'))
      await env.chain.setBalance({ address: user.address, value: 0n })
      await spoil(env, call, user)
      for (let i = 0; i < 8 && (await nonceOf(env, user)) === 0; i++) {
        await mineAt(env, '2')
        await d.step()
      }
      await mineAt(env, '2')
      await d.step()
      assert.equal(await nonceOf(env, user), 1, 'nonce 已被自取消消费')
      assert.equal((await env.signer.settle(id)).status, 'failed')
      assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.unverified, '0')
      await rejects(env.signer.propose(propose(env, user, 'native.transfer')), 'BELOW_MINIMUM', '每笔挂起操作只换来一次清理')

      await env.send(honest.address, parseEther('1'))
      await env.chain.increaseTime({ seconds: 25 * 3600 })
      await mineAt(env, '2')
      await env.signer.propose(propose(env, honest, 'native.transfer', { amount: parseEther('1').toString(), ...bid('6') }))
    })
  }

  test(`R36-L2-F1（${driver}）：深重组让原生币归集挂起后，一有够付手续费的小额入账就自取消；轮换前的旧签名不能再把后续充值带去旧冷地址`, async (t) => {
    const env = await setup(t, { policy: policy() })
    const user = env.user('native')
    const before = await env.chain.snapshot()
    await env.send(user.address, parseEther('0.1'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver)
    const id = await d.sign(user, 'native.transfer', parseEther('0.1'))
    const old = d.raw(id)
    await fork(env, before)
    await mineAt(env, '2')
    const retired = env.cold.address
    await rotate(env)
    await d.step()
    assert.equal((await env.signer.settle(id)).status, 'suspended')
    await env.send(user.address, parseEther('0.001'))
    for (let i = 0; i < 3; i++) {
      await mineAt(env, '2')
      await d.step()
    }
    assert.equal(await nonceOf(env, user), 1, '低于最小归集额的入账也够自取消')
    assert.equal((await env.signer.settle(id)).status, 'failed')
    await env.send(user.address, parseEther('0.1'))
    await assert.rejects(env.chain.sendRawTransaction({ serializedTransaction: old }), /nonce/i)
    assert.equal(await env.balance(retired), 0n)
  })

  for (const { label, eth, gwei } of [{ label: '付得起自取消', eth: '0.5', gwei: '2' }, { label: '要先补气', eth: '0.0005', gwei: '30' }]) {
    test(`R36-L3-02（${driver}）：在途归集的地址被代币拉黑又遇冷地址轮换，${label}，自取消释放 nonce，同地址其他资产照常归集`, async (t) => {
      const env = await setup(t, { policy: policy() })
      await env.send(env.relayer, parseEther('5'))
      const call = await moodyPlain(env)
      const user = env.user('banned')
      await call('mint', user.address, PLAIN('200'))
      await env.send(user.address, parseEther(eth))
      await mineAt(env, '2')
      const d = await drive(t, env, driver)
      const id = await d.sign(user, 'erc20.transfer', PLAIN('200'))
      await call('ban', user.address)
      const cold = await rotate(env)
      await mineAt(env, gwei)
      for (let i = 0; i < 6 && (await nonceOf(env, user)) === 0; i++) {
        await d.step()
        await mineAt(env, gwei)
      }
      assert.equal((await env.signer.settle(id)).status, 'failed')
      assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused, false, '单地址故障不熔断')
      await env.send(user.address, parseEther('0.5'))
      await mineAt(env, gwei)
      if (driver === 'Sweeper') {
        for (let i = 0; i < 3; i++) {
          await d.step()
          await mineAt(env, gwei)
        }
        assert.ok((await env.balance(cold)) > parseEther('0.4'))
      } else {
        await env.signer.propose(propose(env, user, 'native.transfer', { amount: parseEther('0.5').toString(), destination: cold, ...bid(gwei === '2' ? '6' : '45') }))
      }
    })
  }

  test(`R36-L3-03（${driver}）：OP Stack 上原生币被重组带走一小部分，旧签名仍付得起却不能再广播时，替换只转还在的余额`, async (t) => {
    const env = await setup(t, { policy: policy() })
    await oracle(env, '0.001')
    const user = env.user('op')
    await env.send(user.address, parseEther('0.1995'))
    await mineAt(env, '2')
    const before = await env.chain.snapshot()
    await env.send(user.address, parseEther('0.0005'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver)
    const id = await d.sign(user, 'native.transfer', parseEther('0.2'))
    await fork(env, before)
    const cold = await rotate(env)
    await mineAt(env, '20')
    assert.equal((await env.signer.settle(id)).status, 'pending', '前提：旧签名仍付得起')
    for (let i = 0; i < 3; i++) {
      await d.step()
      await mineAt(env, '20')
    }
    const settled = await env.signer.settle(id)
    assert.equal(settled.status, 'settled')
    assert.ok((await env.balance(cold)) > parseEther('0.19'))
  })
}

test('R36-L3-02：诚实代币的归集签在单笔上限附近，冷地址轮换后加价超限，改签自取消而不是锁死地址', async (t) => {
  const env = await setup(t, { policy: policy() })
  await oracle(env, '0.002')
  const user = env.user('edge')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.5'))
  await mineAt(env, '40')
  const p = propose(env, user, 'erc20.transfer', bid('45'))
  await env.signer.propose(p)
  const next = { ...p, attempt: 1, ...bid('50', '1.2') }
  await rejects(env.signer.propose(next), 'COST_TOO_HIGH', '旧签名仍有效时不得自取消')
  const { raw } = await env.signer.propose({ ...next, destination: await rotate(env) })
  assert.equal(await isSelfCancelRaw(raw), true)
})

test('R36-L1-02：余额付得起 L2 却付不起 L1 费用的签名要挂起；L1 费用在余量内上涨时不得挂起原生币归集', async (t) => {
  const env = await setup(t, { policy: policy() })
  await oracle(env, '0.001')
  const [token, native] = [env.user('l1-token'), env.user('l1-native')]
  await env.call(env.plain, 'mint', [token.address, PLAIN('200')])
  await env.send(token.address, parseEther('0.005'))
  await env.send(native.address, parseEther('0.2'))
  await mineAt(env, '2')
  const [a, b] = [propose(env, token, 'erc20.transfer'), propose(env, native, 'native.transfer', { amount: parseEther('0.2').toString() })]
  await env.signer.propose(a)
  await env.signer.propose(b)
  await env.chain.setBalance({ address: token.address, value: parseEther('0.0008') })
  await oracle(env, '0.0014')
  await mineAt(env, '2')
  assert.equal((await env.signer.settle(a.id)).status, 'suspended')
  assert.equal((await env.signer.settle(b.id)).status, 'pending')
})

test('R36-L1-02：最新一版签名付不起、加价又超过单笔上限时，补气只补到这版签名自己够用', async (t) => {
  const env = await setup(t, { policy: policy({ maxCostPerTx: '0.0026' }) })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('ceiling')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await mineAt(env, '35')
  const p = propose(env, user, 'erc20.transfer', bid('36'))
  await env.signer.propose(p)
  await mineAt(env, '39')
  const { raw } = await env.signer.propose({ ...p, attempt: 1, ...bid('40', '1.1') })
  const { gas, maxFeePerGas } = parseTransaction(raw)
  assert.ok(gas! * maxFeePerGas! * 11n / 10n > parseEther('0.0026'), '前提：再加价就超过单笔上限')
  await env.chain.setBalance({ address: user.address, value: gas! * maxFeePerGas! - 1n })
  await mineAt(env, '30')
  assert.equal((await env.signer.settle(p.id)).status, 'pending', '前提：前一版仍付得起')
  const topUp = await env.signer.propose(propose(env, user, 'gas.topUp', bid('35')))
  assert.ok(BigInt(topUp.amount) >= 1n)
})

test('R36-L2-F1：原生币也只签已终结的本金，浅重组不会再留下挂起的归集', async (t) => {
  const env = await setup(t, { policy: policy() })
  const user = env.user('fresh')
  await env.send(user.address, parseEther('0.1'))
  const p = propose(env, user, 'native.transfer', { amount: parseEther('0.1').toString() })
  await rejects(env.signer.propose(p), 'INSUFFICIENT_BALANCE')
  await env.mine(CONFIRMATIONS)
  await env.signer.propose({ ...p, id: randomUUID() })
})

// ---- R37：足额补气走不通时，绝不能一直等一笔来不了的钱 ----

for (const driver of DRIVERS) {
  for (const { label, relayer } of [{ label: '该地址当日补气额度连最低合法出价也不够', relayer: '5' }, { label: 'relayer 只够付自取消的那一份', relayer: '0.0018' }]) {
    test(`R37-L1-F1（${driver}）：挂起的归集补不起足额的气（${label}），退而自取消，敞口释放，其他用户照常归集`, async (t) => {
      const spent = relayer === '5'
      const env = await setup(t, { policy: policy(spent ? { maxTopUpPerAddressDaily: '0.0012' } : {}) })
      await env.send(env.relayer, parseEther(relayer))
      const [user, honest] = [env.user('stuck'), env.user('honest')]
      await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
      await env.send(user.address, parseEther('0.01'))
      await env.send(honest.address, parseEther('0.05'))
      await mineAt(env, '25')
      const d = await drive(t, env, driver)
      const id = await d.sign(user, 'erc20.transfer', PLAIN('500'), bid('38'))
      await env.chain.setBalance({ address: user.address, value: 0n })
      await env.call(env.plain, 'mint', [honest.address, PLAIN('200')])
      await mineAt(env, '25')
      assert.equal((await env.signer.settle(id)).status, 'suspended')
      for (let i = 0; i < 10 && (await nonceOf(env, user)) === 0; i++) {
        await d.step()
        await mineAt(env, '25')
        await sleep(60)
      }
      assert.equal(await nonceOf(env, user), 1, '已收到自取消所需的 gas，就必须真的自取消')
      assert.equal((await env.signer.settle(id)).status, 'failed')
      assert.equal(await env.tokenBalance(env.plain, user.address), PLAIN('500'), '本金还在，没有被旧签名带走')
      if (driver === 'Dispatcher') await env.signer.propose(propose(env, honest, 'erc20.transfer', bid('38')))
    })
  }

  test(`R37-L1-F1（${driver}）：在途归集遇冷地址轮换，余额够自取消、不够加价、又补不了气，自取消作废付往旧冷地址的签名`, async (t) => {
    const env = await setup(t, { policy: policy() })
    await env.send(env.relayer, parseEther('0.0005'))
    const user = env.user('rotated')
    await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
    await env.send(user.address, parseEther('0.0012'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver)
    const id = await d.sign(user, 'erc20.transfer', PLAIN('500'))
    const old = d.raw(id)
    await rotate(env)
    await mineAt(env, '25')
    assert.equal((await env.signer.settle(id)).status, 'pending', '前提：旧签名仍付得起，不会挂起')
    for (let i = 0; i < 10 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '25')
      await sleep(60)
    }
    assert.equal((await env.signer.settle(id)).status, 'failed')
    await assert.rejects(env.chain.sendRawTransaction({ serializedTransaction: old }), /nonce/i)
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n, '一分钱也没有流向已退役的冷地址')
  })
}

test('R37-L1-F1：Agent 不能借 NEEDS_GAS 自取消；只有遇到紧急情况、且足额补气确实走不通时才放行', async (t) => {
  const env = await setup(t, { policy: policy() })
  const user = env.user('agent')
  await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
  await env.send(user.address, parseEther('0.0012'))
  await mineAt(env, '2')
  const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('500').toString() })
  const { gas, maxFeePerGas } = parseTransaction((await env.signer.propose(p)).raw)
  await env.chain.setBalance({ address: user.address, value: gas! * maxFeePerGas! })
  await rejects(env.signer.propose({ ...p, attempt: 1, ...bid('6', '1.2') }), 'NEEDS_GAS', '旧签名仍上得了链，relayer 没钱也不算紧急')

  await env.chain.setBalance({ address: user.address, value: parseEther('0.0012') })
  await mineAt(env, '25')
  const next = { ...p, attempt: 1, ...bid('38', '1.2') }
  const destination = await rotate(env)
  await env.send(env.relayer, parseEther('5'))
  await rejects(env.signer.propose({ ...next, destination }), 'NEEDS_GAS', 'relayer 足额补得起')
  await env.signer.propose(propose(env, user, 'gas.topUp', { amount: PLAIN('500').toString(), ...bid('38') }))
  await env.chain.setBalance({ address: env.relayer, value: 0n })
  await rejects(env.signer.propose({ ...next, destination }), 'NEEDS_GAS', '补气已在路上，不能抢先自取消')
})

test('R37-L1-F1：紧急情况下 relayer 已补不起气，同一笔替换改签自取消', async (t) => {
  const env = await setup(t, { policy: policy() })
  const user = env.user('agent')
  await env.call(env.plain, 'mint', [user.address, PLAIN('500')])
  await env.send(user.address, parseEther('0.0012'))
  await mineAt(env, '2')
  const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('500').toString() })
  await env.signer.propose(p)
  const destination = await rotate(env)
  await mineAt(env, '25')
  const { raw } = await env.signer.propose({ ...p, attempt: 1, destination, ...bid('38', '1.2') })
  assert.equal(await isSelfCancelRaw(raw), true)
})

test('R37：OP Stack 上挂起的原生币归集，余额恰好落在「够清理」与「够归集」之间时先清理，不干等一笔发不出去的归集', async (t) => {
  const env = await setup(t, { policy: policy() })
  const { runtime } = compileSolidity(BYTE_LENGTH_ORACLE_SOL, 'ByteLengthOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
  const user = env.user('narrow')
  await env.send(user.address, parseEther('0.2'))
  await mineAt(env, '2')
  const p = propose(env, user, 'native.transfer', { amount: parseEther('0.2').toString() })
  const { raw } = await env.signer.propose(p)
  const status = await env.signer.status()
  const fees = { maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') }
  const cost = async (to: `0x${string}`, value: bigint) =>
    21_000n * fees.maxFeePerGas + (await rollupFee(env.chain as never, { nonce: 0, to, value, data: '0x', gas: 21_000n, ...fees }))
  const [clean, full] = [await cost(user.address, 0n), await cost(env.cold.address, 0xffffffffffffffn)]
  assert.ok(full > clean, '前提：带金额的转账 L1 费用更高')
  const attempt = async (value: bigint) => {
    await env.chain.setBalance({ address: user.address, value })
    const started: string[] = []
    await recoverSuspended(env.chain as never, { proposal: p, raw }, user.address, fees, status, async (method, own) => {
      started.push(`${method}:${own.amount}`)
      return null
    })
    return started
  }
  const minimum = BigInt(status.nativeMinSweep)
  assert.deepEqual(await attempt(minimum + (clean + full) / 2n), ['native.transfer:0'])
  assert.deepEqual(await attempt(minimum + full + parseEther('0.001')), [], '够常规归集时由它覆盖旧签名')
})

test('R37-L1-F3：代币已熔断时，补气只能补给自取消，不能退回去替它凑足旧转账的手续费', async (t) => {
  const env = await setup(t, { policy: policy() })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('paused')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await mineAt(env, '10')
  await env.signer.propose(propose(env, user, 'erc20.transfer', bid('15')))
  await pausePlain(env)
  // 1.5 倍余量后：补气交易自己恰好不超单笔上限，自取消的替换却超了，只剩「按旧签名原价补足」这一档
  await oracle(env, '0.0038')
  await env.chain.setBalance({ address: user.address, value: parseEther('0.004') })
  await mineAt(env, '5')
  await rejects(env.signer.propose(propose(env, user, 'gas.topUp', bid('10'))), 'COST_TOO_HIGH')
})

// ---- R38：补气与自取消必须用同一个价判断，否则两边都不肯动 ----

/** 签名机与驱动都看到指定的市场小费。 */
async function withTip(t: TestContext, env: Env, tip: string) {
  return signerBehindProxy(t, env, async (method) => {
    if (method === 'eth_maxPriorityFeePerGas') return { result: numberToHex(parseGwei(tip)) }
  })
}

for (const driver of DRIVERS) {
  test(`R38-L1-F2（${driver}）：小费已触顶、base fee 又涨到上限附近，余额恰好落在费率上限与紧急价之间，仍能补气并完成归集`, async (t) => {
    const env = await setup(t, { policy: policy({ maxCostPerTx: '0.006' }) })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('gap')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.02'))
    await mineAt(env, '5')
    const rpcUrl = await withTip(t, env, '2')
    const d = await drive(t, env, driver, rpcUrl)
    const id = await d.sign(user, 'erc20.transfer', PLAIN('200'), bid('10', '1.8'))
    const signed = await d.replace(id, bid('12', '2'))
    const gas = parseTransaction(signed).gas!
    await env.chain.setBalance({ address: user.address, value: (gas * parseGwei('505')) / 10n })
    await mineAt(env, '49')
    for (let i = 0; i < 8 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '49')
      await sleep(60)
    }
    assert.equal((await env.signer.settle(id)).status, 'settled')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
  })

  test(`R38-L1-F5A（${driver}）：市场小费高于策略上限时照样能补气，冷地址轮换后的归集不会停在旧签名上`, async (t) => {
    const env = await setup(t, { policy: policy() })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('tip')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.0004'))
    await mineAt(env, '2')
    const rpcUrl = await withTip(t, env, '3')
    const d = await drive(t, env, driver, rpcUrl)
    const id = await d.sign(user, 'erc20.transfer', PLAIN('200'))
    const cold = await rotate(env)
    await mineAt(env, '10')
    for (let i = 0; i < 8 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '10')
      await sleep(60)
    }
    assert.equal((await env.signer.settle(id)).status, 'settled')
    assert.equal(await env.tokenBalance(env.plain, cold), PLAIN('200'))
  })

  test(`R38-L1-F6（${driver}）：base fee 恰好顶到费率上限、任何补气都签不出来时，够付自取消就立即作废付往旧冷地址的签名`, async (t) => {
    const env = await setup(t, { policy: policy({ maxCostPerTx: '0.008' }) })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('ceiling')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.01'))
    await mineAt(env, '46')
    const rpcUrl = await withTip(t, env, '2')
    const d = await drive(t, env, driver, rpcUrl)
    const id = await d.sign(user, 'erc20.transfer', PLAIN('200'), bid('49', '2'))
    const old = d.raw(id)
    await rotate(env)
    await env.chain.setBalance({ address: user.address, value: parseTransaction(old).gas! * parseTransaction(old).maxFeePerGas! })
    await mineAt(env, '50')
    await rejects(env.signer.propose(propose(env, user, 'gas.topUp', bid('50', '1.8'))), 'FEE_TOO_LOW', '前提：补气签不出来')
    for (let i = 0; i < 6 && (await nonceOf(env, user)) === 0; i++) {
      await d.step()
      await mineAt(env, '50')
      await sleep(60)
    }
    assert.equal((await env.signer.settle(id)).status, 'failed')
    await assert.rejects(env.chain.sendRawTransaction({ serializedTransaction: old }), /nonce/i)
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n, '一分钱也没有流向已退役的冷地址')
  })
}

test('R38-L1-F4：补得起与否只看市场价，Agent 单方面抬价不能把补得起的归集变成自取消；余量装不下时缩减，不拒绝必需的部分', async (t) => {
  const env = await setup(t, { policy: policy({ maxTopUp: '0.0003' }) })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('lure')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await mineAt(env, '5')
  const p = propose(env, user, 'erc20.transfer', bid('8'))
  const gas = parseTransaction((await env.signer.propose(p)).raw).gas!
  await withTip(t, env, '1')
  await mineAt(env, '20')
  // 按市场价 21 gwei 补得起，按 1.5 倍价 31 gwei 则超过单次补气上限；而余额够付 31 gwei 的自取消
  const balance = gas * parseGwei('21') - parseEther('0.00015')
  assert.ok(gas * parseGwei('31') - balance > parseEther('0.0003') && balance > 21_000n * parseGwei('31'), '前提')
  await env.chain.setBalance({ address: user.address, value: balance })
  await rejects(env.signer.propose({ ...p, attempt: 1, ...bid('31', '1.2') }), 'NEEDS_GAS', '不得签出自取消')
  const topUp = await env.signer.propose(propose(env, user, 'gas.topUp', bid('31')))
  assert.equal(BigInt(topUp.amount), parseEther('0.0003'), '想补的余量超过单次上限，缩到上限为止')
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: topUp.raw }))
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose({ ...p, attempt: 1, ...bid('21.1', '1.1') })).raw }))
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
})

test('R38-L2-F2：OP Stack 上余额恰好够付真实的 L1 费用时，在途签名仍是未决；少 1 wei 才挂起', async (t) => {
  const env = await setup(t, { policy: policy() })
  const { abi, runtime } = compileSolidity(BYTE_LENGTH_ORACLE_SOL, 'ByteLengthOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })
  const user = env.user('exact')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.01'))
  await mineAt(env, '2')
  const p = propose(env, user, 'erc20.transfer')
  const { raw } = await env.signer.propose(p)
  const { r: _r, s: _s, v: _v, yParity: _y, ...unsigned } = parseTransaction(raw)
  const l1Fee = await env.chain.readContract({
    address: OP_GAS_PRICE_ORACLE, abi, functionName: 'getL1Fee', args: [serializeTransaction(unsigned as TransactionSerializable)],
  }) as bigint
  const exact = unsigned.gas! * unsigned.maxFeePerGas! + l1Fee
  for (const [value, status] of [[exact, 'pending'], [exact - 1n, 'suspended']] as const) {
    await env.chain.setBalance({ address: user.address, value })
    await env.mine(1)
    assert.equal((await env.signer.settle(p.id)).status, status)
  }
})
