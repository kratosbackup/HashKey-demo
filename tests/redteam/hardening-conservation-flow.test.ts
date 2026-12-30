import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, parseEther, parseGwei, parseTransaction, type Abi, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import type { Proposal } from '../../src/shared/protocol.ts'
import type { PolicyInput } from '../../src/signer/policy.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { compileSolidity, MULTICALL_SOL, NOISY_SOL } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'

type User = ReturnType<Env['user']>
const newCold = () => privateKeyToAccount(generatePrivateKey())
const isPaused = async (env: Env, token: Address) => (await env.signer.status()).tokens.find((x) => x.address === token)!.paused

function relayed(env: Env, user: User, amount: bigint, over: Partial<Proposal> = {}): Proposal {
  return {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: user.index, asset: env.usd,
    amount: amount.toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...over,
  }
}

const token = (index: number, over: Partial<PolicyInput['tokens'][number]>, more: Partial<PolicyInput> = {}) =>
  (base: PolicyInput): PolicyInput => ({ ...base, tokens: base.tokens.map((x, i) => (i === index ? { ...x, ...over } : x)), ...more })

/** mUSD 换成谁都能让它发假日志的诚实代币，另有一份能在同一笔交易里连续调用它的合约。 */
async function noisyWorld(t: TestContext, policy: (base: PolicyInput) => PolicyInput = (base) => base) {
  const env = await setup(t, { policy })
  const noisy = compileSolidity(NOISY_SOL, 'Noisy')
  await env.chain.setCode({ address: env.usd, bytecode: noisy.runtime })
  const batcher = compileSolidity(MULTICALL_SOL, 'Batcher')
  const { contractAddress } = await env.wait(await env.chain.deployContract({ abi: batcher.abi, bytecode: batcher.bytecode, args: [] } as never))
  await env.send(env.relayer, parseEther('5'))
  return {
    env,
    mint: (user: User, amount: bigint) => env.call(env.usd, 'mint', [user.address, amount], 0n, noisy.abi as Abi),
    fake: (from: Address, to: Address, amount: bigint): Hex => encodeFunctionData({ abi: noisy.abi, functionName: 'fake', args: [from, to, amount] }),
    transferTo: (to: Address, amount: bigint): Hex => encodeFunctionData({ abi: noisy.abi, functionName: 'transfer', args: [to, amount] }),
    batch: (calls: Hex[]) => env.chain.writeContract({
      address: contractAddress!, abi: batcher.abi, functionName: 'run', args: [env.usd, calls], gas: 10_000_000n, maxFeePerGas: parseGwei('50'), maxPriorityFeePerGas: parseGwei('5'),
    } as never),
    batcher: contractAddress!,
    async rotate() {
      const cold = newCold()
      await env.signer.authorizeDestination(await env.authorization(cold))
      return cold.address
    },
  }
}

const bumped = { attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }

for (const shape of ['同一笔交易', '同一区块的另一笔交易'] as const) {
  test(`R39-L1-F1（冷地址轮换一次 / ${shape}）：14 份授权各附一条付往旧冷地址的假日志，诚实代币照常结算，不误熔断`, async (t) => {
    const w = await noisyWorld(t)
    const { env } = w
    const users = Array.from({ length: 14 }, (_, i) => env.user(`rotated-${i}`))
    for (const u of users) await w.mint(u, USD('100'))
    await env.mine(CONFIRMATIONS)
    const ops = users.map((u) => relayed(env, u, USD('100')))
    for (const p of ops) await env.signer.propose(p)
    const cold = await w.rotate()
    const signed: Hex[] = []
    for (const p of ops) signed.push((await env.signer.propose({ ...p, ...bumped, destination: cold })).raw)

    const own = shape === '同一笔交易' ? [parseTransaction(signed[0]!).data!] : []
    const calls = [...own, ...users.slice(1).flatMap((u, i) => [w.fake(u.address, env.cold.address, USD('100')), parseTransaction(signed[i + 1]!).data!])]
    await env.chain.setAutomine(false)
    if (own.length === 0) await env.chain.sendRawTransaction({ serializedTransaction: signed[0]! })
    const hash = await w.batch(calls)
    await env.chain.increaseTime({ seconds: 2 })
    await env.mine(1)
    await env.chain.setAutomine(true)
    await env.wait(hash)
    await env.mine(CONFIRMATIONS + 1)
    assert.equal(await env.tokenBalance(env.usd, cold), USD('1400'), '前提：新冷地址如数收到')

    const { status } = await env.signer.settle(ops[0]!.id)
    assert.equal(await isPaused(env, env.usd), false)
    // 外部抢跑时 relayer 的 nonce 还没消费，不能提前结案
    assert.equal(status, own.length === 0 ? 'settled' : 'pending')
  })
}

test('R39-L1-F1（无轮换）：同一授权 nonce 上累积 21 份过期签名，各附一条假日志，诚实代币照常结算，不误熔断', async (t) => {
  const w = await noisyWorld(t, token(0, { minSweep: '100', maxUnverified: '500' }, { authorizationTtlSeconds: 60 }))
  const { env } = w
  const [own, ...others] = [0, 1, 2, 3].map((i) => env.user(`expired-${i}`)) as [User, ...User[]]
  for (const u of [own, ...others]) await w.mint(u, USD('121'))
  await env.mine(CONFIRMATIONS)
  const amounts = Array.from({ length: 21 }, (_, i) => USD(String(100 + i)))
  for (const amount of amounts) {
    const round = others.map((u) => relayed(env, u, amount))
    const raws: Hex[] = []
    for (const p of round) raws.push((await env.signer.propose(p)).raw)
    await env.chain.increaseTime({ seconds: 65 })
    await env.mine(1)
    for (const raw of raws) await env.chain.sendRawTransaction({ serializedTransaction: raw })
    await env.mine(CONFIRMATIONS + 1)
    for (const p of round) assert.equal((await env.signer.settle(p.id)).status, 'failed')
  }
  const op = relayed(env, own, USD('100'))
  const { raw } = await env.signer.propose(op)
  const live: Hex[] = []
  for (const u of others) live.push(parseTransaction((await env.signer.propose(relayed(env, u, USD('121')))).raw).data!)
  await env.chain.setAutomine(false)
  await env.chain.sendRawTransaction({ serializedTransaction: raw })
  const hash = await w.batch(others.flatMap((u, i) => [...amounts.map((a) => w.fake(u.address, env.cold.address, a)), live[i]!]))
  await env.chain.increaseTime({ seconds: 2 })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.wait(hash)
  await env.mine(CONFIRMATIONS + 1)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('463'), '前提：全部如数到账')
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), false)
})

test('R39-L1-F1（对照）：同样的假日志掩护下，兄弟充值地址另被盗走一笔，照样熔断', async (t) => {
  const w = await noisyWorld(t)
  const { env } = w
  const users = Array.from({ length: 6 }, (_, i) => env.user(`robbed-${i}`))
  for (const u of users) await w.mint(u, USD('100'))
  await w.mint(users[5]!, USD('40'))
  await env.mine(CONFIRMATIONS)
  const ops = users.map((u) => relayed(env, u, USD('100')))
  for (const p of ops) await env.signer.propose(p)
  const cold = await w.rotate()
  const signed: Hex[] = []
  for (const p of ops) signed.push((await env.signer.propose({ ...p, ...bumped, destination: cold })).raw)
  const drain = encodeFunctionData({ abi: compileSolidity(NOISY_SOL, 'Noisy').abi, functionName: 'drain', args: [users[5]!.address, USD('40')] })
  await env.chain.setAutomine(false)
  await env.chain.sendRawTransaction({ serializedTransaction: signed[0]! })
  const hash = await w.batch([
    ...users.slice(1).flatMap((u, i) => [w.fake(u.address, env.cold.address, USD('100')), parseTransaction(signed[i + 1]!).data!]), drain,
  ])
  await env.chain.increaseTime({ seconds: 2 })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.wait(hash)
  await env.mine(CONFIRMATIONS + 1)
  await env.signer.settle(ops[0]!.id)
  assert.equal(await isPaused(env, env.usd), true)
})

test('R39 守恒：外部交易在执行归集的同时又给充值地址打进一笔充值，且旧冷地址同一区块被主人搬空，都不算代币作恶', async (t) => {
  const w = await noisyWorld(t)
  const { env } = w
  const [own, other] = [env.user('gift-own'), env.user('gift-other')]
  for (const u of [own, other]) await w.mint(u, USD('100'))
  await w.mint({ address: env.cold.address } as User, USD('70'))
  await w.mint({ address: w.batcher } as User, USD('30'))
  await env.mine(CONFIRMATIONS)
  const ops = [own, other].map((u) => relayed(env, u, USD('100')))
  for (const p of ops) await env.signer.propose(p)
  const cold = await w.rotate()
  const signed: Hex[] = []
  for (const p of ops) signed.push((await env.signer.propose({ ...p, ...bumped, destination: cold })).raw)
  await env.send(env.cold.address, parseEther('1'))
  await env.chain.impersonateAccount({ address: env.cold.address })
  await env.chain.setAutomine(false)
  await env.chain.sendRawTransaction({ serializedTransaction: signed[0]! })
  await w.batch([parseTransaction(signed[1]!).data!, w.fake(other.address, env.cold.address, USD('100')), w.transferTo(own.address, USD('20')), w.transferTo(other.address, USD('10'))])
  await env.chain.sendTransaction({ account: env.cold.address, to: env.usd, data: w.transferTo(newCold().address, USD('70')), gas: 200_000n, maxFeePerGas: parseGwei('50'), maxPriorityFeePerGas: parseGwei('1') })
  await env.chain.increaseTime({ seconds: 2 })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
  assert.equal(await env.tokenBalance(env.usd, cold), USD('200'), '前提：两笔归集都到账')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n, '前提：旧冷地址已搬空')
  assert.equal(await env.tokenBalance(env.usd, own.address), USD('20'), '前提：充值地址同时收到新充值')
  assert.equal((await env.signer.settle(ops[0]!.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), false)
})

/** 认得出重放（时间戳被迫加一）的代币：真实执行时把第一笔偷走，用第二笔的到账顶替；重放时调换过来。 */
const SWAPPING_SOL = `
pragma solidity ^0.8.20;
contract Swapping {
    mapping(address => uint256) public balanceOf;
    address first; address second; address target; address sink; uint256 at;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function configure(address a, address b, address c, address d, uint256 time) external { first = a; second = b; target = c; sink = d; at = time; }
    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        address actual = to;
        (address a, address b, address c, address s, uint256 time) = (first, second, target, sink, at);
        if (tx.gasprice > 0 && time > 0) {
            uint256 replay = block.timestamp == time + 1 ? 1 : 0;
            uint256 real = block.timestamp == time ? 1 : 0;
            if (msg.sender == a) actual = address(uint160(uint160(s) * real + uint160(c) * replay + uint160(to) * (1 - real - replay)));
            else if (msg.sender == b) actual = address(uint160(uint160(c) * real + uint160(s) * replay + uint160(to) * (1 - real - replay)));
        }
        balanceOf[actual] += v;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`

test('R39-L1-F4：普通 ERC-20 用付往旧冷地址的另一笔归集顶替被盗的一笔，短缺出现在旧冷地址上，照样判未到账并熔断', async (t) => {
  const env = await setup(t)
  const { abi, runtime } = compileSolidity(SWAPPING_SOL, 'Swapping')
  await env.chain.setCode({ address: env.plain, bytecode: runtime })
  const call = (name: string, args: unknown[]) => env.call(env.plain, name, args, 0n, abi as Abi)
  const [stolen, cover] = [env.user('stolen'), env.user('cover')]
  const [sink, cold] = [newCold().address, newCold()]
  for (const u of [stolen, cover]) {
    await call('mint', [u.address, PLAIN('100')])
    await env.send(u.address, parseEther('0.1'))
  }
  // 先各写入 1 wei，真实执行与重放的 gas 才会相同
  for (const a of [env.cold.address, cold.address, sink]) await call('mint', [a, 1n])
  await env.mine(CONFIRMATIONS)
  const sweep = (u: User, destination: Address) => relayed(env, u, PLAIN('100'), { method: 'erc20.transfer', asset: env.plain, destination })
  const second = await env.signer.propose(sweep(cover, env.cold.address))
  await env.signer.authorizeDestination(await env.authorization(cold))
  const op = sweep(stolen, cold.address)
  const first = await env.signer.propose(op)

  const at = (await env.chain.getBlock()).timestamp + 1n
  await env.chain.setNextBlockTimestamp({ timestamp: at })
  await call('configure', [stolen.address, cover.address, cold.address, sink, at])
  await env.chain.setAutomine(false)
  for (const { raw } of [first, second]) await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await env.chain.setNextBlockTimestamp({ timestamp: at }) // 与父区块同秒，重放只能加一秒
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
  assert.equal(await env.tokenBalance(env.plain, sink), PLAIN('100') + 1n, '前提：一笔被盗')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), 1n, '前提：短缺在旧冷地址')
  assert.equal((await env.signer.settle(op.id)).status, 'failed')
  assert.equal(await isPaused(env, env.plain), true)
})

/**
 * 第一笔在真实执行时付给 sink、重放时付给冷地址；第二笔反过来，还不留下与签名吻合的日志：
 * WRONG_SINK 记成付给 sink，SPLIT 把一笔拆成两半。没有哪份交付解释得了第二个付款地址的减少。
 */
const MISLOGGED_SOL = `
pragma solidity ^0.8.20;
contract Mislogged {
    mapping(address => uint256) public balanceOf;
    address first; address second; address target; address sink; uint256 at; bool split;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function configure(address a, address b, address c, address d, uint256 time, bool halves) external {
        first = a; second = b; target = c; sink = d; at = time; split = halves;
    }
    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        address actual = to;
        bool covering = tx.gasprice > 0 && msg.sender == second;
        if (tx.gasprice > 0 && (covering || msg.sender == first)) {
            // 两种情况都算一遍，真实执行与重放的 gas 才会相同
            uint256 real = block.timestamp == at ? 1 : 0;
            uint256 replayed = block.timestamp == at + 1 ? 1 : 0;
            uint256 toSink = covering ? replayed : real;
            actual = address(uint160(uint160(sink) * toSink + uint160(target) * (1 - toSink)));
        }
        balanceOf[actual] += v;
        if (!covering) emit Transfer(msg.sender, to, v);
        else if (split) { emit Transfer(msg.sender, to, v / 2); emit Transfer(msg.sender, to, v - v / 2); }
        else emit Transfer(msg.sender, sink, v);
        return true;
    }
}`

for (const [shape, split] of [['记成付给别人', false], ['拆成两条', true]] as const) {
  for (const rotated of [false, true]) {
    test(`R40-L1-F1（日志${shape}${rotated ? '，冷地址已轮换' : ''}）：掩护被盗归集的那笔直接转账没有吻合的日志，它的减少解释不了，照样熔断`, async (t) => {
      const env = await setup(t, { policy: token(1, { maxUnverified: '200' }) })
      const { abi, runtime } = compileSolidity(MISLOGGED_SOL, 'Mislogged')
      await env.chain.setCode({ address: env.plain, bytecode: runtime })
      const call = (name: string, args: unknown[]) => env.call(env.plain, name, args, 0n, abi as Abi)
      const [stolen, cover, next] = [env.user('stolen'), env.user('cover'), env.user('next')]
      const [sink, cold] = [newCold().address, rotated ? newCold() : env.cold]
      for (const u of [stolen, cover, next]) {
        await call('mint', [u.address, PLAIN('100')])
        await env.send(u.address, parseEther('0.1'))
      }
      for (const a of new Set([env.cold.address, cold.address, sink])) await call('mint', [a, 1n])
      await env.mine(CONFIRMATIONS)
      const sweep = (u: User, destination: Address) => relayed(env, u, PLAIN('100'), { method: 'erc20.transfer', asset: env.plain, destination })
      const other = sweep(cover, env.cold.address)
      const second = await env.signer.propose(other)
      if (rotated) await env.signer.authorizeDestination(await env.authorization(cold))
      const op = sweep(stolen, cold.address)
      const first = await env.signer.propose(op)

      const at = (await env.chain.getBlock()).timestamp + 1n
      await env.chain.setNextBlockTimestamp({ timestamp: at })
      await call('configure', [stolen.address, cover.address, cold.address, sink, at, split])
      await env.chain.setAutomine(false)
      for (const { raw } of [first, second]) await env.chain.sendRawTransaction({ serializedTransaction: raw })
      await env.chain.setNextBlockTimestamp({ timestamp: at })
      await env.mine(1)
      await env.chain.setAutomine(true)
      await env.mine(CONFIRMATIONS + 1)
      assert.equal(await env.tokenBalance(env.plain, sink), PLAIN('100') + 1n, '前提：一笔被盗')
      assert.equal(await env.tokenBalance(env.plain, cold.address), PLAIN('100') + 1n, '前提：另一笔顶了它的位置')
      assert.equal((await env.signer.settle(op.id)).status, 'failed')
      assert.equal(await isPaused(env, env.plain), true)
      await assert.rejects(env.signer.propose(sweep(next, cold.address)), { code: 'TOKEN_PAUSED' })
    })
  }
}

test('R40-L1-F1（对照）：同一区块里几个充值地址各自直接转账、互有充值，又有人替它们发假日志，诚实代币照常逐笔结算', async (t) => {
  const { env, mint, fake, batch } = await noisyWorld(t, (base) => ({
    ...base, tokens: base.tokens.map((x, i) => (i === 0 ? { ...x, mode: 'erc20' as const, domain: undefined } : x)),
  }))
  const users = ['a', 'b', 'c'].map((name) => env.user(name))
  for (const u of users) {
    await mint(u, USD('100'))
    await env.send(u.address, parseEther('0.1'))
  }
  await env.mine(CONFIRMATIONS)
  const ops = users.map((u) => relayed(env, u, USD('100'), { method: 'erc20.transfer' }))
  const signed: Hex[] = []
  for (const p of ops) signed.push((await env.signer.propose(p)).raw)
  await env.chain.setAutomine(false)
  for (const raw of signed) await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await batch(users.flatMap((u, i) => [
    fake(u.address, env.cold.address, USD('100')), fake(u.address, newCold().address, USD('50')), fake(users[(i + 1) % 3]!.address, u.address, USD('30')),
  ]))
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
  for (const p of ops) assert.equal((await env.signer.settle(p.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), false)
})
