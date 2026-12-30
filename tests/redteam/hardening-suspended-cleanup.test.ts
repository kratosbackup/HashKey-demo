import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { parseEther, parseGwei, parseTransaction, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { Sources } from '../../src/online/sources.ts'
import { OP_GAS_PRICE_ORACLE } from '../../src/shared/chain.ts'
import type { Method, Proposal } from '../../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { compileSolidity } from './hardening-helpers.ts'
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

async function drive(t: TestContext, env: Env, driver: Driver) {
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const service = driver === 'Sweeper' ? await env.online({ stuckAfterMs: 50 }) : null
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 50)
  return {
    raw: (id: string) => (service ? env.store.attempts(id) : journal.attempts(id)).findLast((a) => a.raw !== null)!.raw!,
    step: async () => {
      if (service) await service.tick()
      else await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
    },
    /** 签出但不让它上链。 */
    async sign(user: User, method: Method, amount: bigint): Promise<string> {
      await env.chain.setAutomine(false)
      if (service) await service.tick()
      else assert.equal((await dispatcher.submit([propose(env, user, method, { amount: amount.toString() })])).accepted, 1)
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
