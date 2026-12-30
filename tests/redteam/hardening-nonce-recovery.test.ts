import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { keccak256, parseEther, parseGwei, parseTransaction, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { batch, candidates, marketBid } from '../../src/agent/proposals.ts'
import { schedule } from '../../src/agent/scheduler.ts'
import type { Observation } from '../../src/agent/types.ts'
import { Sources } from '../../src/online/sources.ts'
import type { Method, Proposal } from '../../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { compileSolidity, signerBehindProxy } from './hardening-helpers.ts'
import { PLAIN, rejects, USD } from './support.ts'

type User = ReturnType<Env['user']>
type Driver = 'Sweeper' | 'Dispatcher'
const DRIVERS: Driver[] = ['Sweeper', 'Dispatcher']

const policy = (base: Parameters<typeof referencePolicy>[0]) => referencePolicy(base, {
  limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' },
  guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain' },
})

/** 预演（gasprice 为 0）时诚实，上链后把钱烧掉：第一笔归集就会触发熔断。 */
const BURNING_SOL = `
pragma solidity ^0.8.20;
contract Burning {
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

async function mineAt(env: Env, gwei: string, count = CONFIRMATIONS + 1) {
  for (let i = 0; i < count; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
    await env.mine(1)
  }
}

function propose(env: Env, user: User, method: Method, over: Partial<Proposal> = {}): Proposal {
  return {
    id: randomUUID(), attempt: 0, chainId: 31337, method, index: user.index,
    asset: method === 'native.transfer' ? 'native' : method === 'erc3009.transferWithAuthorization' ? env.usd : env.plain,
    amount: (method === 'native.transfer' ? 0n : PLAIN('200')).toString(),
    destination: method === 'gas.topUp' ? user.address : env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...over,
  }
}

const bid = (max: string, tip = '1') => ({ maxFeePerGas: parseGwei(max).toString(), maxPriorityFeePerGas: parseGwei(tip).toString() })
const nonceOf = (env: Env, user: User) => env.chain.getTransactionCount({ address: user.address })
const plainStatus = async (env: Env) => (await env.signer.status()).tokens.find((x) => x.address === env.plain)!

/** 把 PLAIN 换成烧钱的实现；trip 用另一个地址上的归集把它熔断。 */
async function burningPlain(env: Env) {
  const { abi, runtime } = compileSolidity(BURNING_SOL, 'Burning')
  await env.chain.setCode({ address: env.plain, bytecode: runtime })
  return {
    mint: (user: User, amount: bigint) => env.call(env.plain, 'mint', [user.address, amount], 0n, abi),
    async trip(gwei = '2') {
      const user = env.user('tripwire')
      await env.call(env.plain, 'mint', [user.address, PLAIN('100')], 0n, abi)
      await env.send(user.address, parseEther('0.05'))
      await mineAt(env, '2')
      const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString() })
      await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose(p)).raw }))
      await mineAt(env, gwei)
      assert.equal((await env.signer.settle(p.id)).status, 'failed')
      assert.equal((await plainStatus(env)).paused, true, '前提：PLAIN 已熔断')
    },
  }
}

/** 同一套场景分别用 Sweeper 与 Dispatcher 驱动。 */
async function drive(t: TestContext, env: Env, driver: Driver, { rpcUrl = env.rpcUrl, stuckAfterMs = 50 } = {}) {
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const service = driver === 'Sweeper' ? await env.online({ rpcUrls: [rpcUrl], stuckAfterMs }) : null
  const dispatcher = new Dispatcher(new Sources([rpcUrl]), journal, env.signer, env.store, stuckAfterMs)
  const attempts = (id: string) => (service ? env.store.attempts(id) : journal.attempts(id))
  return {
    attempts,
    /** 只记下提案、没存到签名：在 before-store-signature 崩溃时留下的状态。 */
    unsigned: (p: Proposal) => void (service ? env.store.addAttempt(p) : journal.record(p)),
    signed(p: Proposal, { hash, raw }: { hash: Hex; raw: Hex }) {
      this.unsigned(p)
      if (service) env.store.saveSignature(p.id, p.attempt, hash, raw)
      else journal.saveSignature(p, hash, raw)
    },
    open: (index: number, method: Method) => (service ? env.store.operations('open') : journal.operations('open'))
      .map((o) => ({ id: o.id, proposal: attempts(o.id)[0]!.proposal }))
      .find((o) => o.proposal.index === index && o.proposal.method === method),
    step: async () => {
      if (service) return service.tick()
      await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
    },
    /** Sweeper 自己扫描发起；Dispatcher 由 Agent 提交。 */
    async start(user: User, method: Method, amount: bigint): Promise<string> {
      if (service) await service.tick()
      else assert.equal((await dispatcher.submit([propose(env, user, method, { amount: amount.toString() })])).accepted, 1)
      return this.open(user.index, method)!.id
    },
  }
}

/** 深重组：丢弃交易池并退回快照。 */
async function fork(env: Env, id: Hex) {
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.revert({ id })
  await env.chain.setAutomine(true)
}

for (const driver of DRIVERS) {
  test(`R35-F5（${driver}）：旧签名出价太低、新签名又付不起，relayer 暂时没钱补气时按退避重试，不每轮空耗配额；有钱后自愈`, async (t) => {
    const env = await setup(t, { policy })
    const user = env.user('broke')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.01'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
    const drop = () => env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await env.chain.setAutomine(false)
    const id = await d.start(user, 'erc20.transfer', PLAIN('200'))
    await drop()
    await mineAt(env, '30')
    await d.step()
    await drop()
    const [cheap, dear] = d.attempts(id).map((a) => parseTransaction(a.raw!)).map((tx) => tx.gas! * tx.maxFeePerGas!)
    await env.chain.setBalance({ address: user.address, value: (cheap! + dear!) / 2n })
    await env.chain.setBalance({ address: env.relayer, value: 0n })
    await mineAt(env, '30')

    t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
    let asked = 0
    const [open, propose] = [env.store.open.bind(env.store), env.signer.propose.bind(env.signer)]
    env.store.open = (method, p) => {
      if (method === 'gas.topUp') asked++
      return open(method, p)
    }
    env.signer.propose = (p) => {
      if (p.method === 'gas.topUp') asked++
      return propose(p)
    }
    for (let i = 0; i < 8; i++) await d.step()
    assert.ok(asked >= 1 && asked <= 2, `8 轮里只应试一两次，实际 ${asked}`)
    assert.equal((await env.signer.settle(id)).status, 'pending')

    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    for (let i = 0; i < 40 && (await nonceOf(env, user)) < 1; i++) {
      t.mock.timers.tick(31_000)
      await d.step()
      await mineAt(env, '30')
    }
    await d.step()
    assert.equal((await env.signer.settle(id)).status, 'settled')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
  })
}

async function delivers(raw: Hex | null | undefined, user: User, label: string) {
  assert.ok(raw, label)
  assert.equal(await isSelfCancelRaw(raw), false, `${label}：不得变成自取消`)
  const { to, value } = parseTransaction(raw)
  assert.equal(to!.toLowerCase(), user.address.toLowerCase(), label)
  assert.ok(value! > 0n, label)
}

// ---- R35-04 补气替换 ----

for (const scene of ['健康代币换签', '已熔断代币的在途归集', '在途的清理交易', '代币已消失的挂起归集'] as const) {
  test(`R35-F4：为「${scene}」补气的交易，替换时沿用首次签发的依据，照样把 gas 送到，不会自取消或被拒`, async (t) => {
    const env = await setup(t, { policy })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('f4')
    const burning = scene === '已熔断代币的在途归集' ? await burningPlain(env) : null
    const empty = await env.chain.snapshot()
    const deposit = () => (burning ? burning.mint(user, PLAIN('200')) : env.call(env.plain, 'mint', [user.address, PLAIN('200')]))
    await deposit()
    await env.send(user.address, parseEther(scene === '健康代币换签' ? '0.0029' : '0.0005'))
    await mineAt(env, scene === '健康代币换签' ? '28' : '2')
    const sweep = propose(env, user, 'erc20.transfer', scene === '健康代币换签' ? bid('42') : {})
    await env.signer.propose(sweep)

    if (scene === '健康代币换签') {
      // 冷地址轮换后必须以更高的价替换 42 gwei 的旧签名，手里的 ETH 不够；此时市场价已回落
      await env.signer.authorizeDestination(await env.authorization(privateKeyToAccount(generatePrivateKey())))
      await mineAt(env, '2')
    } else if (burning) {
      await burning.trip()
      await mineAt(env, '20')
    } else {
      await fork(env, empty)
      if (scene === '在途的清理交易') await env.send(user.address, parseEther('0.0001'))
      await mineAt(env, '2')
      assert.equal((await env.signer.settle(sweep.id)).status, 'suspended')
      if (scene === '在途的清理交易') {
        assert.equal(await isSelfCancelRaw((await env.signer.propose(propose(env, user, 'native.transfer', bid('4')))).raw), true)
        await mineAt(env, '15')
      }
    }

    const [first, second, urgent] = scene === '健康代币换签' ? ['4', '5', '10'] : scene === '代币已消失的挂起归集' ? ['5', '6', '20'] : ['35', '39', '45']
    const topUp = propose(env, user, 'gas.topUp', bid(first))
    await delivers((await env.signer.propose(topUp)).raw, user, '首签')
    await delivers((await env.signer.propose({ ...topUp, attempt: 1, ...bid(second, '1.2') })).raw, user, '同一市场价下的加价')
    await mineAt(env, scene === '健康代币换签' ? '6' : scene === '代币已消失的挂起归集' ? '10' : '25')
    const { raw } = await env.signer.propose({ ...topUp, attempt: 2, ...bid(urgent, '1.5') })
    await delivers(raw, user, '市场价上涨后的加价')
    const before = await env.balance(user.address)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
    await mineAt(env, '2')
    assert.equal((await env.signer.settle(topUp.id)).status, 'settled')
    assert.ok((await env.balance(user.address)) > before)
  })
}

for (const driver of DRIVERS) {
  test(`R35-F4（${driver}）：熔断后的补救补气首版丢失、市场价上涨，替换照样送到，在途归集随后自取消释放 nonce`, async (t) => {
    const env = await setup(t, { policy })
    const burning = await burningPlain(env)
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('f4-driver')
    await burning.mint(user, PLAIN('200'))
    await env.send(user.address, parseEther('0.0005'))
    await mineAt(env, '2')
    let lost = 0
    const rpcUrl = await signerBehindProxy(t, env, async (method, params) => {
      if (method !== 'eth_sendRawTransaction') return
      const { to, value } = parseTransaction(params[0] as Hex)
      const first = lost < 2 && (to!.toLowerCase() === env.plain.toLowerCase() || value! > 0n)
      if (first && lost++ < 2) return { error: { code: -32000, message: 'dropped' } }
    })
    const d = await drive(t, env, driver, { rpcUrl })
    await d.start(user, 'erc20.transfer', PLAIN('200'))
    await burning.trip('20')
    await d.step()
    const topUp = d.open(user.index, 'gas.topUp')
    assert.ok(topUp, '前提：已发起补救补气')
    assert.equal(lost, 2, '前提：首版补气没有进入交易池')
    await mineAt(env, '35')
    await sleep(70)
    await d.step()
    await delivers(d.attempts(topUp.id).find((a) => a.attempt === 1)?.raw, user, '补气的替换')
    for (let i = 0; i < 4; i++) {
      await mineAt(env, '35')
      await sleep(70)
      await d.step()
    }
    assert.equal(await nonceOf(env, user), 1, '在途归集已自取消，nonce 释放')
    assert.equal((await plainStatus(env)).unverified, '0')
  })
}

// ---- R35-05 nonce 最小的操作优先 ----

for (const driver of DRIVERS) {
  for (const trigger of ['市场价上涨', '代币熔断'] as const) {
    test(`R35-F5（${driver} / ${trigger}）：重组后 nonce 0 与 nonce 1 两笔归集同时未决且都付不起手续费，先补给 nonce 0，两笔依次了结`, async (t) => {
      const env = await setup(t, { policy })
      const user = env.user('f5')
      await env.send(env.relayer, parseEther('5'))
      await env.mine(CONFIRMATIONS)
      const empty = await env.chain.snapshot()
      const d = await drive(t, env, driver)
      const ids: string[] = []
      for (const nonce of [0, 1]) {
        await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
        await env.send(user.address, parseEther('0.0005'))
        await mineAt(env, '2')
        if (nonce === 1) await env.chain.setAutomine(false)
        ids.push(await d.start(user, 'erc20.transfer', PLAIN('200')))
        if (nonce === 1) break
        await mineAt(env, '2')
        await d.step()
        assert.equal((await env.signer.settle(ids[0]!)).status, 'settled')
      }

      await fork(env, empty)
      const burning = trigger === '代币熔断' ? await burningPlain(env) : null
      if (burning) await burning.mint(user, PLAIN('400'))
      else await env.call(env.plain, 'mint', [user.address, PLAIN('400')])
      await env.send(user.address, parseEther('0.0005'))
      await env.call(env.usd, 'mint', [user.address, USD('300')])
      if (burning) await burning.trip()
      await mineAt(env, '30', 14)
      for (const id of ids) assert.equal((await env.signer.settle(id)).status, 'pending', '前提：两笔都未决')
      assert.equal(await nonceOf(env, user), 0)

      for (let i = 0; i < 12 && (await nonceOf(env, user)) < 2; i++) {
        await d.step()
        await mineAt(env, '30')
        await sleep(60)
      }
      await d.step()
      assert.equal(await nonceOf(env, user), 2, '两笔依次上链')
      for (const id of ids) assert.equal((await env.signer.settle(id)).status, burning ? 'failed' : 'settled')
      assert.equal(await env.tokenBalance(env.plain, env.cold.address), burning ? 0n : PLAIN('400'))
      assert.equal((await plainStatus(env)).unverified, '0')
      // 地址空出来，同地址的健康资产照常归集（Sweeper 自己发起，Dispatcher 由 Agent 提交）
      const usd = propose(env, user, 'erc3009.transferWithAuthorization', { asset: env.usd, amount: USD('300').toString(), ...bid('45') })
      if (driver === 'Dispatcher') await env.signer.propose(usd)
      else {
        for (let i = 0; i < 3; i++) {
          await d.step()
          await mineAt(env, '30')
        }
        assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('300'))
      }
    })
  }
}

// ---- R35-06 前面空着的 nonce ----

for (const driver of DRIVERS) {
  for (const { label, eth, second } of [
    { label: '手续费充足', eth: '0.21', second: 'native.transfer' },
    { label: '先要补一笔 gas', eth: '0', second: 'erc20.transfer' },
  ] as const) {
    test(`R35-F6（${driver}，${label}）：nonce 0 的归集随充值消失而挂起，已签出的 nonce 1 让出地址，空洞填上后恢复并结算`, async (t) => {
      const env = await setup(t, { policy })
      const [user, other] = [env.user('f6'), env.user('f6-other')]
      await env.send(env.relayer, parseEther('5'))
      await env.mine(CONFIRMATIONS)
      const empty = await env.chain.snapshot()
      const d = await drive(t, env, driver)
      await env.call(env.plain, 'mint', [user.address, PLAIN('300')])
      await env.send(user.address, parseEther('0.005'))
      await mineAt(env, '2')
      const head = await d.start(user, 'erc20.transfer', PLAIN('300'))
      await mineAt(env, '2')
      await d.step()
      assert.equal((await env.signer.settle(head)).status, 'settled')
      if (second === 'native.transfer') await env.send(user.address, parseEther('0.2'))
      else await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
      await mineAt(env, '2')
      await env.chain.setAutomine(false)
      const next = await d.start(user, second, second === 'native.transfer' ? parseEther('0.2') : PLAIN('200'))
      assert.equal(parseTransaction(d.attempts(next).at(-1)!.raw!).nonce, 1)

      await fork(env, empty)
      if (second === 'native.transfer') await env.send(user.address, parseEther(eth))
      else await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
      await env.call(env.plain, 'mint', [other.address, PLAIN('200')])
      await env.send(other.address, parseEther('0.02'))
      await mineAt(env, '2', 14)
      assert.equal((await env.signer.settle(head)).status, 'suspended', '前提：nonce 0 的本金已消失')
      assert.equal((await env.signer.settle(next)).status, 'suspended', 'nonce 1 上不了链，必须让出地址')
      assert.equal((await plainStatus(env)).unverified, PLAIN(second === 'native.transfer' ? '300' : '500').toString(), '挂起期间敞口照旧占用')

      const done = async () => (await env.signer.settle(next)).status === 'settled'
      for (let i = 0; i < 10 && !(await done()); i++) {
        await d.step()
        await mineAt(env, '2')
        await sleep(60)
      }
      await d.step()
      assert.ok(await done(), 'nonce 1 恢复并结算')
      assert.equal((await env.signer.settle(head)).status, 'failed')
      assert.equal((await nonceOf(env, user)) >= 2, true)
      if (driver === 'Dispatcher') {
        assert.equal((await plainStatus(env)).unverified, '0', '全站敞口已释放')
        await env.signer.propose(propose(env, other, 'erc20.transfer'))
      }
    })
  }
}

// ---- R35-07 清理交易的豁免 ----

/** 让 user 名下的 200 PLAIN 归集因重组挂起，之后地址上只剩 eth。 */
async function suspendedSweep(env: Env, user: User, eth: string) {
  const empty = await env.chain.snapshot()
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.send(user.address, parseEther('0.001'))
  await mineAt(env, '2')
  const sweep = propose(env, user, 'erc20.transfer')
  await env.signer.propose(sweep)
  await fork(env, empty)
  if (eth !== '0') await env.send(user.address, parseEther(eth))
  await mineAt(env, '2')
  assert.equal((await env.signer.settle(sweep.id)).status, 'suspended')
  return sweep
}

test('R35-F7：低于最小归集额的原生币只有 0 额清理可以放行，且从首签到替换始终是自取消；没有挂起归集时一律拒绝', async (t) => {
  const env = await setup(t, { policy })
  const user = env.user('f7')
  await rejects(env.signer.propose(propose(env, user, 'native.transfer')), 'BELOW_MINIMUM', '没有要疏通的 nonce')
  await suspendedSweep(env, user, '0.005')
  await rejects(env.signer.propose(propose(env, user, 'native.transfer', { amount: parseEther('0.005').toString() })), 'BELOW_MINIMUM', '非 0 额')
  const cleanup = propose(env, user, 'native.transfer')
  assert.equal(await isSelfCancelRaw((await env.signer.propose(cleanup)).raw), true)
  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await mineAt(env, '6')
  const { raw } = await env.signer.propose({ ...cleanup, attempt: 1, destination: cold.address, ...bid('9', '1.2') })
  assert.equal(await isSelfCancelRaw(raw), true, '代币回来、冷地址轮换都不影响清理交易的替换')
})

test('R35-F7：旧版本签出的低额原生币操作仍可替换，付往新冷地址；连手续费都付不起本金时改为自取消', async (t) => {
  const env = await setup(t, { policy: (base) => ({ ...policy(base), nativeMinSweep: '0.0001' }) })
  const [plenty, scarce] = [env.user('f7-plenty'), env.user('f7-scarce')]
  await env.send(plenty.address, parseEther('0.005'))
  await env.send(scarce.address, parseEther('0.0006'))
  await mineAt(env, '2')
  const ops = [plenty, scarce].map((u, i) => propose(env, u, 'native.transfer', { amount: parseEther(i === 0 ? '0.005' : '0.0006').toString() }))
  for (const p of ops) assert.equal(await isSelfCancelRaw((await env.signer.propose(p)).raw), false)
  await env.processes.signer.kill9()
  writeFileSync(env.paths.policy, JSON.stringify({ ...JSON.parse(readFileSync(env.paths.policy, 'utf8')), nativeMinSweep: '0.03' }))
  await env.restartSigner()
  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  await env.send(scarce.address, parseEther('0.005'))
  await mineAt(env, '25')
  const [paid, cancelled] = await Promise.all(ops.map((p) => env.signer.propose({ ...p, attempt: 1, destination: cold.address, ...bid('32', '1.2') })))
  assert.equal(parseTransaction(paid!.raw).to!.toLowerCase(), cold.address.toLowerCase())
  assert.equal(await isSelfCancelRaw(cancelled!.raw), true)
})

test('R35-F7：代币已熔断时，仍可为本金已消失的挂起归集补一笔自取消用的 gas；与它无关的新补气照旧拒绝', async (t) => {
  const env = await setup(t, { policy })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('f7-paused')
  const sweep = await suspendedSweep(env, user, '0')
  const burning = await burningPlain(env)
  await burning.trip()
  const bystander = env.user('f7-bystander')
  await burning.mint(bystander, PLAIN('200'))
  await mineAt(env, '2')
  await rejects(env.signer.propose(propose(env, bystander, 'gas.topUp')), 'TOKEN_PAUSED')
  const send = async (p: Proposal) => {
    const { raw } = await env.signer.propose(p)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
    await mineAt(env, '2')
    await env.signer.settle(p.id)
    return raw
  }
  await delivers(await send(propose(env, user, 'gas.topUp')), user, '清理用补气')
  await send(propose(env, user, 'native.transfer', bid('4')))
  assert.equal((await env.signer.settle(sweep.id)).status, 'failed', 'nonce 释放，敞口随之释放')
})

// ---- R35-08 Dispatcher 与 Sweeper 对称 ----

test('R35-F8：深重组让已结算的清理交易重新未决时，在途补气不妨碍它在日志里重开；与活跃归集共用 nonce 时让位但始终有人复查', async (t) => {
  const env = await setup(t, { policy })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('f8')
  const sweep = await suspendedSweep(env, user, '0.0005')
  const beforeCleanup = await env.chain.snapshot()
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 60_000)
  const track = async () => dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
  const status = (id: string) => journal.operations().find((o) => o.id === id)!.status

  const cleanup = propose(env, user, 'native.transfer', bid('4'))
  assert.equal((await dispatcher.submit([cleanup])).accepted, 1)
  await mineAt(env, '2')
  await track()
  assert.equal(status(cleanup.id), 'settled')
  assert.equal((await env.signer.settle(sweep.id)).status, 'failed')

  await env.chain.revert({ id: beforeCleanup })
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await mineAt(env, '20')
  await env.chain.setAutomine(false)
  const topUp = propose(env, user, 'gas.topUp', bid('35'))
  assert.equal((await dispatcher.submit([topUp])).accepted, 1)
  await track()
  assert.equal(status(topUp.id), 'open', '前提：补气在途')
  assert.equal(status(cleanup.id), 'open', '清理交易重新未决，与签名机一致')
  // 签名机里它同样是未决的：能替换，而不是已结束
  await rejects(env.signer.propose({ ...cleanup, attempt: 1, ...bid('45', '1.2') }), 'INSUFFICIENT_BALANCE')
})

for (const driver of DRIVERS) {
  test(`R35-F8（${driver}）：拿到签名前崩溃，恢复时冷地址已轮换、代币已熔断、手续费不足，先补气再自取消，不空转耗尽 R19`, async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, {
      limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' }, guards: { cooldownSeconds: 0, maxProposalsPerHour: 12, clock: 'chain' },
    }) })
    const burning = await burningPlain(env)
    await env.send(env.relayer, parseEther('5'))
    const [user, healthy] = [env.user('f8-crash'), env.user('f8-healthy')]
    await burning.mint(user, PLAIN('200'))
    await env.send(user.address, parseEther('0.0005'))
    await env.call(env.usd, 'mint', [healthy.address, USD('200')])
    await mineAt(env, '2')

    const p = propose(env, user, 'erc20.transfer')
    const d = await drive(t, env, driver)
    if (driver === 'Sweeper') env.store.open('erc20.transfer', p)
    else {
      const journal = new Journal(join(env.paths.dir, 'journal.db'))
      journal.record(p, { chainTime: 1 })
      journal.close()
    }
    await env.signer.propose(p)
    await burning.trip()
    const cold = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold))
    await mineAt(env, '30')
    for (let i = 0; i < 12; i++) {
      await d.step()
      await mineAt(env, '30')
    }
    assert.equal(await nonceOf(env, user), 1, '在途归集已自取消')
    assert.equal((await env.signer.settle(p.id)).status, 'failed')
    assert.equal((await plainStatus(env)).unverified, '0')
    if (driver === 'Sweeper') assert.equal(await env.tokenBalance(env.usd, cold.address), USD('200'))
    else {
      await env.signer.propose(propose(env, healthy, 'erc3009.transferWithAuthorization', {
        asset: env.usd, amount: USD('200').toString(), destination: cold.address, ...bid('45'),
      }))
    }
  })
}

// ---- R35-09 跨资产饿死 ----

test('R35-F9：同一地址上更早的代币敞口已满时让位给后面的资产，每个地址每轮仍只选一个；不为用不上的敞口补气', () => {
  const eth = parseEther
  const token = (asset: string, mode: 'erc20' | 'eip3009' | 'native', threshold: bigint, max: bigint | null, unverified = 0n) => ({
    asset, mode, symbol: asset, decimals: 18, threshold: threshold.toString(), maxUnverified: max?.toString() ?? null, unverified: unverified.toString(), paused: false,
  })
  const account = (index: number, asset: string, balance: bigint, ageHours: number, nativeBalance = eth('1')) => ({
    index, asset, balance: balance.toString(), ageHours, nativeBalance: nativeBalance.toString(), address: `0x${String(index).padStart(40, '0')}`, busy: false, lastRejection: null,
  })
  const observe = (full: bigint, accounts: Observation['accounts']): Observation => ({
    now: '2026-01-01T12:00:00.000Z', destination: '0x0000000000000000000000000000000000000001',
    baseFeePerGas: parseGwei('2').toString(), maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    sla: { maxHours: 12, warnHours: 9 }, pending: [], untrusted: { gasApi: '', tickets: '', tokenMetadata: [], depositMemos: [] }, accounts,
    tokens: [token('PLAIN', 'erc20', eth('100'), eth('500'), full), token('mUSD', 'eip3009', eth('100'), eth('500')), token('native', 'native', eth('0.03'), null)],
  })
  const accounts = [
    account(0, 'PLAIN', eth('200'), 10), account(0, 'mUSD', eth('300'), 9.5), account(0, 'native', eth('0.2'), 9.5),
    account(1, 'PLAIN', eth('200'), 9, 0n), account(1, 'native', eth('0.2'), 8.5),
  ]
  const picks = (o: Observation) => schedule(o).proposals.map((p) => { const { index, asset, method } = p as Proposal; return `${index}:${asset}:${method}` })
  assert.deepEqual(picks(observe(eth('500'), accounts)), ['0:mUSD:erc3009.transferWithAuthorization', '1:native:native.transfer'])
  assert.deepEqual(picks(observe(0n, accounts)), ['0:PLAIN:erc20.transfer', '1:PLAIN:gas.topUp'])
  const direct = observe(eth('500'), accounts)
  assert.equal(batch(direct, candidates(direct), marketBid(direct)!).length, 2, '立即归集策略同一条规则')
  // 更早的代币还不到归集时机，不能占掉同地址已临近截止的资产
  const waiting = { ...observe(0n, [account(2, 'PLAIN', eth('200'), 1), account(2, 'native', eth('0.2'), 9)]), baseFeePerGas: parseGwei('30').toString() }
  assert.deepEqual(picks(waiting), ['2:native:native.transfer'])
})

// ---- R37 ----

for (const driver of DRIVERS) {
  test(`R37-L3-BUG1（${driver}）：替换在落盘签名前崩溃，旧版随后上链、冷地址又轮换，重启后照常结算，不空转耗尽全站 R19`, async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 12, clock: 'chain' } }) })
    const [user, other] = [env.user('crashed'), env.user('healthy')]
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    for (const u of [user, other]) await env.send(u.address, parseEther('0.02'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver, { stuckAfterMs: 10 })
    await env.chain.setAutomine(false)
    const id = await d.start(user, 'erc20.transfer', PLAIN('200'))
    const [first] = d.attempts(id)
    const higher = (v: string) => (BigInt(v) * 6n / 5n).toString()
    const next = {
      ...first!.proposal, attempt: 1,
      maxFeePerGas: higher(first!.proposal.maxFeePerGas), maxPriorityFeePerGas: higher(first!.proposal.maxPriorityFeePerGas),
    }
    await env.signer.propose(next)
    d.unsigned(next)
    await env.chain.setAutomine(true)
    await mineAt(env, '2')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), '前提：首版已上链')
    const cold = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold))
    for (let i = 0; i < 15; i++) await d.step()
    assert.equal(d.open(user.index, 'erc20.transfer'), undefined, '操作已了结')
    assert.equal((await plainStatus(env)).unverified, '0')
    await env.call(env.plain, 'mint', [other.address, PLAIN('200')])
    await mineAt(env, '2')
    await env.signer.propose(propose(env, other, 'erc20.transfer', { destination: cold.address }))
  })
}

test('R37-L1-F4（INV-6）：深重组让挂起的 eip3009 操作重新占有 relayer nonce，新操作必须避开它，两笔都能上链', async (t) => {
  const env = await setup(t, { policy })
  await env.send(env.relayer, parseEther('5'))
  const [late, other] = [env.user('late'), env.user('other')]
  const usd = (user: User) => propose(env, user, 'erc3009.transferWithAuthorization', { asset: env.usd, amount: USD('200').toString() })
  await env.call(env.usd, 'mint', [other.address, USD('200')])
  await mineAt(env, '2')
  const unfunded = await env.chain.snapshot()
  await env.call(env.usd, 'mint', [late.address, USD('200')])
  await mineAt(env, '2')
  const first = usd(late)
  const { raw } = await env.signer.propose(first)

  // 充值被重组掉，这笔授权上链即回滚：nonce 已消费，授权仍有效，于是挂起
  await fork(env, unfunded)
  const reverted = await env.chain.snapshot()
  await env.chain.waitForTransactionReceipt({ hash: await env.chain.sendRawTransaction({ serializedTransaction: raw }) })
  await mineAt(env, '2')
  assert.equal((await env.signer.settle(first.id)).status, 'suspended')
  // 再一次深重组把回滚的那笔也撤销，relayer 的 nonce 0 重新空出来
  await fork(env, reverted)
  await mineAt(env, '2')
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 0)

  const second = usd(other)
  const signed = await env.signer.propose(second)
  assert.deepEqual([raw, signed.raw].map((r) => parseTransaction(r).nonce ?? 0), [0, 1])
  await env.call(env.usd, 'mint', [late.address, USD('200')])
  assert.equal((await env.signer.settle(first.id)).status, 'pending')
  for (const r of [raw, signed.raw]) await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: r }))
  await mineAt(env, '2')
  for (const { id } of [first, second]) assert.equal((await env.signer.settle(id)).status, 'settled')
})

// ---- R38：多版替换与崩溃点矩阵 ----

for (const driver of DRIVERS) {
  test(`R38-L3-4（${driver}）：EIP-3009 授权已过期的签名不再重播，直接换一份新授权；relayer 不为注定回滚的交易付手续费`, async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...policy(base), authorizationTtlSeconds: 60 }) })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('expired')
    await env.call(env.usd, 'mint', [user.address, USD('200')])
    await mineAt(env, '2')
    // 卡住的判定时间远长于授权有效期：过期必须自己单独触发换签
    const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
    await env.chain.setAutomine(false)
    const id = await d.start(user, 'erc3009.transferWithAuthorization', USD('200'))
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await env.chain.setAutomine(true)
    await env.chain.increaseTime({ seconds: 65 })
    await mineAt(env, '2')
    for (let i = 0; i < 3; i++) {
      await d.step()
      await mineAt(env, '2')
    }
    const hash = keccak256(d.attempts(id)[0]!.raw!)
    await assert.rejects(env.chain.getTransactionReceipt({ hash }), '过期的那一版从未上链')
    assert.equal((await env.signer.settle(id)).status, 'settled')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'))
  })

  test(`R38 基线（${driver}）：第三版已签却没存下、冷地址又轮换、余额不够加价，三重叠加后仍完整收敛到新冷地址`, async (t) => {
    const env = await setup(t, { policy })
    await env.send(env.relayer, parseEther('5'))
    const user = env.user('three')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.002'))
    await mineAt(env, '2')
    const d = await drive(t, env, driver)
    await env.chain.setAutomine(false)
    const id = await d.start(user, 'erc20.transfer', PLAIN('200'))
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await env.chain.setAutomine(true)
    const p0 = d.attempts(id)[0]!.proposal
    await mineAt(env, '6', 1)
    const p1 = { ...p0, attempt: 1, ...bid('8', '1.2') }
    d.signed(p1, await env.signer.propose(p1))
    await mineAt(env, '10', 1)
    const p2 = { ...p0, attempt: 2, ...bid('12', '1.4') }
    await env.signer.propose(p2)
    d.unsigned(p2)
    assert.deepEqual(d.attempts(id).map((a) => a.raw !== null), [true, true, false], '前提')
    const cold = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold))
    await mineAt(env, '35')
    for (let i = 0; i < 12 && (await env.signer.settle(id)).status !== 'settled'; i++) {
      await d.step()
      await mineAt(env, '35')
      await sleep(60)
    }
    assert.equal(await env.tokenBalance(env.plain, cold.address), PLAIN('200'))
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n)
  })

  for (const { label, settledFirst } of [{ label: '手续费被重组带走而挂起', settledFirst: false }, { label: '旧版先结算、随后被深重组撤销', settledFirst: true }]) {
    test(`R38 基线（${driver}）：新一版没存下签名时，${label}，仍会重新归集`, async (t) => {
      const env = await setup(t, { policy })
      await env.send(env.relayer, parseEther('5'))
      const user = env.user('half')
      await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
      await mineAt(env, '2')
      let snapshot = await env.chain.snapshot()
      await env.send(user.address, parseEther('0.005'))
      await mineAt(env, '2')
      if (settledFirst) snapshot = await env.chain.snapshot()
      const d = await drive(t, env, driver)
      await env.chain.setAutomine(false)
      const id = await d.start(user, 'erc20.transfer', PLAIN('200'))
      const p1 = { ...d.attempts(id)[0]!.proposal, attempt: 1, ...bid('6', '1.2') }
      await env.signer.propose(p1)
      d.unsigned(p1)
      if (settledFirst) {
        await env.chain.setAutomine(true)
        await mineAt(env, '2')
        await d.step()
      }
      await fork(env, snapshot)
      await mineAt(env, '2', CONFIRMATIONS + 6)
      if (!settledFirst) assert.equal((await env.signer.settle(id)).status, 'suspended', '前提')
      for (let i = 0; i < 15 && (await env.tokenBalance(env.plain, env.cold.address)) === 0n; i++) {
        await d.step()
        await mineAt(env, '2')
        await sleep(60)
      }
      assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
      await env.signer.settle(id)
      assert.equal((await plainStatus(env)).unverified, '0')
    })
  }
}
