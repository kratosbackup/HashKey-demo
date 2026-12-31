import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { decodeFunctionData, parseEther, parseGwei, parseTransaction, type Abi, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { AgentService } from '../../src/agent/service.ts'
import { eip3009Abi } from '../../src/shared/chain.ts'
import type { Method, Proposal } from '../../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import type { PolicyInput } from '../../src/signer/policy.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, heightOf, Mode, runNode, setup, type Env } from '../harness.ts'
import { bid, drive, DRIVERS, mineAt, propose, type Driver, type User } from './drivers.ts'
import { compileSolidity, signerBehindProxy } from './hardening-helpers.ts'
import { PLAIN, rejects, USD } from './support.ts'

// ---- 余额在关键时刻读不出来 ----

/**
 * 转账本身诚实，但持有人可以被另行盗走一笔，且余额会在指定的时刻读不出来：
 * arm 之后、转账之前读余额一律 revert（只对签名机的区块内重放装出对得上的样子），转账时顺手多扣一笔；
 * drain 直接盗走，并按 broken 让余额从此读不出来：1 为 revert，2 为耗尽 gas，3 为非法指令，4 只在读取它的那个区块里 revert。
 * divert 之后，预演照旧，真正上链的转账却全数付往别处，日志如实记载。
 */
const FAULTY_SOL = `
pragma solidity ^0.8.20;
contract Faulty {
    address constant PROBE = 0x9b1e7a3c5D2f48604B8eA17C93D05F6e2C4a81B7;
    string public constant name = "Mock USD";
    string public constant version = "1";
    mapping(address => uint256) held;
    mapping(address => uint256) extra;
    mapping(address => uint256) broken;
    mapping(address => uint256) brokenAt;
    bool diverted;
    uint256 authMode;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    function mint(address to, uint256 v) external { held[to] += v; emit Transfer(address(0), to, v); }
    function divert(bool on) external { diverted = on; }
    function setAuthMode(uint256 m) external { authMode = m; }
    function skim(address to, uint256 v) external { held[msg.sender] -= v; held[address(0xdead)] += v; emit Transfer(msg.sender, to, v); }
    function arm(address victim, uint256 v) external { extra[victim] = v; }
    function drain(address victim, address sink, uint256 v, uint256 mode) external { held[victim] -= v; held[sink] += v; broken[victim] = mode; brokenAt[victim] = block.number; }

    function balanceOf(address a) external view returns (uint256) {
        if (extra[a] > 0) { if (msg.sender == PROBE) return held[a] - extra[a]; revert("unreadable"); }
        if (broken[a] == 1 || (broken[a] == 4 && block.number == brokenAt[a])) revert("unreadable");
        if (broken[a] == 2) { uint256 i; while (true) i++; }
        if (broken[a] == 3) assembly { invalid() }
        return held[a];
    }
    function move(address from, address to, uint256 v) internal {
        held[from] -= v + extra[from];
        if (extra[from] > 0) { held[address(0xdead)] += extra[from]; extra[from] = 0; }
        if (diverted && tx.gasprice > 0) to = address(0xdead);
        held[to] += v;
        emit Transfer(from, to, v);
    }
    function transfer(address to, uint256 v) external returns (bool) { move(msg.sender, to, v); return true; }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256(
            "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
        ), from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        if (tx.gasprice > 0) {
            if (authMode == 1) return;
            if (authMode == 2) revert("auth reverted");
        }
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        move(from, to, value);
    }
}`

type Token = 'usd' | 'plain'
const paused = async (env: Env, token: Address) => (await env.signer.status()).tokens.find((x) => x.address === token)!.paused

async function faulty(t: TestContext, token: Token, [source, name] = [FAULTY_SOL, 'Faulty']) {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100, clock: 'chain' } }) })
  await env.send(env.relayer, parseEther('5'))
  const { abi, runtime } = compileSolidity(source, name)
  const asset = env[token]
  const units = token === 'usd' ? USD : PLAIN
  await env.chain.setCode({ address: asset, bytecode: runtime })
  const call = (fn: string, ...args: unknown[]) => env.call(asset, fn, args, 0n, abi as Abi)
  return {
    env, asset, units, call,
    async holder(name: string): Promise<User> {
      const user = env.user(name)
      await call('mint', user.address, units('1000'))
      await env.send(user.address, parseEther('0.05'))
      await env.mine(CONFIRMATIONS + 1)
      return user
    },
    sweep: (user: User): Proposal => propose(env, user, token === 'usd' ? 'erc3009.transferWithAuthorization' : 'erc20.transfer', { amount: units('500').toString() }),
    /** 归集与 extra 里的交易进同一个区块。 */
    async together(raw: Hex, extra: () => Promise<unknown>) {
      await env.chain.setAutomine(false)
      await env.chain.sendRawTransaction({ serializedTransaction: raw })
      await extra()
      await env.chain.increaseTime({ seconds: 2 })
      await env.mine(1)
      await env.chain.setAutomine(true)
    },
    drain: (user: User, mode: number) => env.chain.writeContract({
      address: asset, abi, functionName: 'drain', args: [user.address, privateKeyToAccount(generatePrivateKey()).address, units('500'), mode],
      gas: 200_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
    } as never),
  }
}

const READS = [[0, '照常可读'], [1, 'revert'], [2, '耗尽 gas'], [3, '非法指令'], [4, '只在那个区块 revert']] as const
for (const token of ['plain', 'usd'] as const) for (const when of ['同一区块', '下一个区块'] as const) for (const [mode, read] of READS) {
  test(`R41-C1（${token}）：签名之后${when}里被多盗走一笔、此后余额${read}，一律触发熔断`, async (t) => {
    const w = await faulty(t, token)
    const user = await w.holder('victim')
    const p = w.sweep(user)
    const { raw } = await w.env.signer.propose(p)
    if (when === '同一区块') await w.together(raw, () => w.drain(user, mode))
    else {
      await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: raw }))
      await w.env.wait(await w.drain(user, mode))
    }
    await w.env.mine(CONFIRMATIONS + 1)
    await w.env.signer.settle(p.id)
    assert.equal(await paused(w.env, w.asset), true)
  })
}

for (const token of ['plain', 'usd'] as const) {
  test(`R41-C1（${token}）：转账前一个区块起余额读不出来、转账时多扣一笔：第一笔就熔断，盗不到第二笔`, async (t) => {
    const w = await faulty(t, token)
    for (const owner of [w.env.cold.address, '0x000000000000000000000000000000000000dEaD']) await w.call('mint', owner, 1n)
    const [user, next] = [await w.holder('first'), await w.holder('second')]
    const p = w.sweep(user)
    const { raw } = await w.env.signer.propose(p)
    await w.call('arm', user.address, w.units('500'))
    await w.together(raw, () => w.env.chain.sendTransaction({ to: w.env.relayer, value: 1n, gas: 21_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') }))
    await w.env.mine(CONFIRMATIONS + 1)
    await w.env.signer.settle(p.id)
    assert.equal(await paused(w.env, w.asset), true)
    await rejects(w.env.signer.propose(w.sweep(next)), 'TOKEN_PAUSED')
  })
}

for (const stolen of [true, false]) {
  test(`R41-C1：归集前一个区块上的余额已被节点裁剪时，改按签名以来的总账核对：${stolen ? '多扣了就熔断' : '诚实代币绝不误熔断'}`, async (t) => {
    const w = await faulty(t, 'plain')
    const user = await w.holder('user')
    let oldest: bigint | null = null
    await signerBehindProxy(t, w.env, async (method, params) => {
      if (oldest === null || method !== 'eth_call' || !JSON.stringify(params[0]).toLowerCase().includes(`70a08231${user.address.slice(2).toLowerCase().padStart(64, '0')}`)) return
      const height = await heightOf(w.env.chain, params[1])
      if (height !== null && height < oldest) return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    })
    const p = w.sweep(user)
    const { raw } = await w.env.signer.propose(p)
    await w.together(raw, () => (stolen
      ? w.drain(user, 0)
      : w.env.chain.sendTransaction({ to: w.env.relayer, value: 1n, gas: 21_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })))
    oldest = await w.env.chain.getBlockNumber()
    await w.env.mine(CONFIRMATIONS + 1)
    await w.env.signer.settle(p.id)
    assert.equal(await paused(w.env, w.asset), stolen)
  })
}

// ---- 出价 ----

const limits = (over: Partial<PolicyInput['limits']> = {}) => ({ maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', ...over })
const drop = (env: Env) => env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
const rotate = async (env: Env) => {
  const cold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold))
  return cold.address
}
/** 驱动已把 p 签出并存下，交易却从未进内存池。 */
async function dropped(env: Env, d: Awaited<ReturnType<typeof drive>>, driver: Driver, p: Proposal) {
  const signed = await env.signer.propose(p)
  if (driver === 'Sweeper') {
    env.store.open(p.method as Method, p)
    env.store.saveSignature(p.id, 0, signed.hash, signed.raw)
  } else d.signed(p, signed)
  return signed
}

for (const driver of DRIVERS) {
  test(`R41-C2（${driver}）：在途补气降级为只够自取消之后，带余量的出价超出预算时退到更低的出价，不会把补气本身作废、锁死地址`, async (t) => {
    const env = await setup(t, {
      policy: (base) => referencePolicy(base, {
        limits: limits({ relayerDailyBudget: '0.00140' }), guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain', breakerFailures: 10 },
      }),
    })
    await env.send(env.relayer, parseEther('1'))
    const user = env.user('victim')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.001'))
    await mineAt(env, '5')
    await env.chain.setAutomine(false)
    const d = await drive(t, env, driver, { stuckAfterMs: 0 })
    await dropped(env, d, driver, propose(env, user, 'erc20.transfer', bid('10')))
    await env.chain.setBalance({ address: user.address, value: 0n })
    const topUp = propose(env, user, 'gas.topUp', { amount: PLAIN('200').toString(), ...bid('10') })
    await dropped(env, d, driver, topUp)
    await drop(env)
    await env.chain.setAutomine(true)
    await env.call(env.plain, 'setMode', [Mode.TransferReverts])
    await env.chain.setAutomine(false)
    await mineAt(env, '30', 1)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('30') })
    await d.step()
    const latest = d.attempts(topUp.id).at(-1)!
    assert.ok(latest.attempt >= 1 && latest.raw)
    assert.equal(await isSelfCancelRaw(latest.raw), false, '补气没有被作废')
    assert.ok(parseTransaction(latest.raw).value! >= 21_000n * parseGwei('31'), '补足了自取消要用的手续费')
    await env.chain.setAutomine(true)
    for (let i = 0; i < 8 && (await env.chain.getTransactionCount({ address: user.address })) === 0; i++) {
      await mineAt(env, '30')
      await d.step()
    }
    assert.equal(await env.chain.getTransactionCount({ address: user.address }), 1, '卡住的归集随后自取消，地址解锁')
  })

  test(`R41-C3（${driver}）：base fee 恰等于费率上限、冷地址刚轮换，余额只够市场价时按市场价改付新冷地址，不会作废健康的归集`, async (t) => {
    const env = await setup(t, { limits: limits({ maxCostPerTx: '0.006' }) })
    const user = env.user('edge')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.1'))
    await mineAt(env, '20')
    await env.chain.setAutomine(false)
    const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
    const p = propose(env, user, 'erc20.transfer', bid('25', '1.8'))
    const gas = parseTransaction((await dropped(env, d, driver, p)).raw).gas!
    await drop(env)
    const cold = await rotate(env)
    await env.chain.setBalance({ address: user.address, value: gas * parseGwei('51.5') })
    await mineAt(env, '50', 1)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
    await d.step()
    const latest = d.attempts(p.id).at(-1)!
    assert.equal(latest.proposal.destination, cold)
    assert.equal(await isSelfCancelRaw(latest.raw), false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
    await env.mine(1)
    assert.equal(await env.tokenBalance(env.plain, cold), PLAIN('200'))
  })

  test(`R41-C4（${driver}）：策略只允许 1 倍 base fee、不设余量时，出价退到 0% 余量照常归集，不会永久停摆`, async (t) => {
    const env = await setup(t, {
      policy: (base) => {
        const p = referencePolicy(base, { limits: limits({ maxFeeBaseMultiplier: 1 }), guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain' } })
        delete p.limits.maxFeeBaseBufferGwei
        return p
      },
    })
    await env.send(env.relayer, parseEther('1'))
    const user = env.user('tight')
    await env.call(env.usd, 'mint', [user.address, USD('200')])
    await mineAt(env, '10')
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('10') })
    if (driver === 'Sweeper') await (await env.online()).tick()
    else {
      const journal = new Journal(join(env.paths.dir, 'agent.db'))
      t.after(() => journal.close())
      const agent = await AgentService.create(env.config, { engine: offline('naive') }, env.store, journal)
      assert.equal((await agent.tick())!.accepted, 1)
    }
    await mineAt(env, '10', 1)
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'))
  })

  test(`R41-A4（${driver}）：崩溃前签给了旧冷地址，恰逢 base fee 短暂超限；一回落就立即换签给新冷地址，不进入退避`, async (t) => {
    const env = await setup(t, { limits: limits() })
    const user = env.user('spike')
    await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
    await env.send(user.address, parseEther('0.1'))
    await mineAt(env, '10')
    const d = await drive(t, env, driver, { stuckAfterMs: 3_600_000 })
    const p = propose(env, user, 'erc20.transfer', bid('30'))
    if (driver === 'Sweeper') env.store.open('erc20.transfer', p)
    else d.unsigned(p)
    await env.signer.propose(p)
    const cold = await rotate(env)
    for (const [gwei, attempts] of [['55', 1], ['20', 2]] as const) {
      await mineAt(env, gwei, 1)
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
      await d.step()
      assert.equal(d.attempts(p.id).length, attempts, `${gwei} gwei`)
    }
    assert.equal(d.attempts(p.id)[1]!.proposal.destination, cold)
  })
}

test('R41-C3：市场价以下的合法出价也算数：失陷的 Agent 抬高出价，只会被拒绝，不能让签名机亲手作废健康的归集', async (t) => {
  const probe = await setup(t, { limits: limits({ maxCostPerTx: '0.006', minValueToCost: 1 }) })
  const sized = async (env: Env, name: string) => {
    const user = env.user(name)
    await env.call(env.plain, 'mint', [user.address, PLAIN('100')])
    await env.send(user.address, parseEther('0.1'))
    await mineAt(env, '25')
    const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString(), ...bid('30') })
    return { p, gas: parseTransaction((await env.signer.propose(p)).raw).gas! }
  }
  const { gas } = await sized(probe, 'probe')
  const env = await setup(t, { limits: limits({ maxCostPerTx: `${Number(gas * parseGwei('45.5')) / 1e18}`, minValueToCost: 1 }) })
  const { p } = await sized(env, 'rogue')
  await mineAt(env, '45', 1)
  await rejects(env.signer.propose({ ...p, attempt: 1, ...bid('50', '1.1') }), 'COST_TOO_HIGH')
  const ok = await env.signer.propose({ ...p, attempt: 1, ...bid('45', '1.1') })
  assert.equal(await isSelfCancelRaw(ok.raw), false)
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: ok.raw }))
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('100'))
})

// ---- 熔断的人工恢复 ----

/** 一笔已签名、未上链的授权因余额暂时读不出来触发了熔断，代币随后恢复正常。 */
async function flagged(t: TestContext) {
  const w = await faulty(t, 'usd')
  const [victim, next] = [await w.holder('victim'), await w.holder('next')]
  const p = w.sweep(victim)
  const { raw } = await w.env.signer.propose(p)
  const readable = async (on: boolean) => {
    await w.call('drain', victim.address, victim.address, 0n, on ? 0n : 1n)
    await w.env.mine(CONFIRMATIONS + 1)
  }
  await readable(false)
  assert.equal((await w.env.signer.settle(p.id)).status, 'pending')
  assert.equal(await paused(w.env, w.asset), true)
  await readable(true)
  return {
    ...w, p, next, raw,
    /** 停下签名机做一件事，再重新启动。 */
    async offline<T>(work: () => T | Promise<T>): Promise<T> {
      await w.env.processes.signer.kill9()
      const result = await work()
      await w.env.restartSigner()
      return result
    },
    reset: () => runNode(t, ['src/signer/main.ts', 'reset-breaker', '--db', w.env.paths.signerDb, '--token', w.asset]),
    async land() {
      await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: raw }))
      await w.env.mine(CONFIRMATIONS + 1)
      return (await w.env.signer.settle(p.id)).status
    },
  }
}

test('R43-01：未结案的操作在熔断恢复之后才被盗，仍要再次熔断，敞口不能换来第二批', async (t) => {
  const w = await flagged(t)
  // 旧版本的 reset-breaker 不看有没有未结案的操作，留下的数据库就是这样
  await w.offline(() => {
    const db = new DatabaseSync(w.env.paths.signerDb)
    db.exec('UPDATE guard_faults SET cleared = 1; DELETE FROM guard_paused')
    db.close()
  })
  assert.equal(await paused(w.env, w.asset), false)
  await w.call('divert', true)
  assert.equal(await w.land(), 'suspended')
  assert.equal(await paused(w.env, w.asset), true, '同一操作以前记过故障，不能让这次真实的失窃悄悄过去')
  await rejects(w.env.signer.propose(w.sweep(w.next)), 'TOKEN_PAUSED')
  await w.env.chain.increaseTime({ seconds: 3700 })
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(w.p.id)).status, 'failed')
})

test('R43-01：还有未结案的操作时拒绝恢复；全部结案后可以恢复，已了结的失窃不会反复熔断', async (t) => {
  const w = await flagged(t)
  const refused = await w.offline(w.reset)
  assert.equal(refused.code, 1)
  assert.match(refused.output, /1 笔操作尚未结案/)
  assert.equal(await paused(w.env, w.asset), true)

  await w.call('divert', true)
  assert.equal(await w.land(), 'suspended')
  // validBefore 过期前仍维持 suspended，reset-breaker 继续拒绝
  assert.equal((await w.offline(w.reset)).code, 1)
  await w.env.chain.increaseTime({ seconds: 3700 })
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(w.p.id)).status, 'failed')
  await w.call('divert', false)
  const done = await w.offline(w.reset)
  assert.equal(done.code, 0)
  assert.match(done.output, /已恢复/)
  assert.equal((await w.env.signer.settle(w.p.id)).status, 'failed')
  assert.equal(await paused(w.env, w.asset), false, '那笔损失已经由人工认定，谁都不能靠重查旧操作再次停掉代币')
  assert.ok((await w.env.signer.propose(w.sweep(w.next))).raw)
})

// ---- R45-01：EIP-3009 授权有效期内绝不提前结案为 failed ----

test('R45-01a：relayer 交易成功但代币 no-op 未搬币未消费授权，触发熔断并维持 suspended 锁住敞口，直到 validBefore 终结过期才 failed', async (t) => {
  const w = await faulty(t, 'usd')
  const [victim, next] = [await w.holder('victim'), await w.holder('next')]
  const p = w.sweep(victim)
  const { raw } = await w.env.signer.propose(p)
  const reset = () => runNode(t, ['src/signer/main.ts', 'reset-breaker', '--db', w.env.paths.signerDb, '--token', w.asset])
  const offline = async <T>(work: () => T | Promise<T>): Promise<T> => {
    await w.env.processes.signer.kill9()
    const out = await work()
    await w.env.restartSigner()
    return out
  }

  // 上链改为 no-op：relayer tx success，既不搬币也不置 authorizationState
  await w.call('setAuthMode', 1n)
  const receipt = await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: raw }))
  assert.equal(receipt.status, 'success')
  await w.env.mine(CONFIRMATIONS + 1)

  assert.equal((await w.env.signer.settle(p.id)).status, 'suspended', '未到账且授权未过期，必须维持 suspended')
  assert.equal(await paused(w.env, w.asset), true, '同时必须立即熔断代币')
  assert.equal((await w.env.signer.status()).tokens.find((x) => x.address === w.asset)!.unverified, w.units('500').toString())

  // 未过 validBefore 前，reset-breaker 必须拒绝，防止重放旧授权 + 签发新敞口突破 L
  const refused = await offline(reset)
  assert.equal(refused.code, 1)
  assert.match(refused.output, /1 笔操作尚未结案/)
  await rejects(w.env.signer.propose(w.sweep(next)), 'TOKEN_PAUSED')

  // 推进时间超过默认 validBefore（1h）并在最终块确认后，才允许结案为 failed 并释放敞口
  await w.env.chain.increaseTime({ seconds: 3700 })
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(p.id)).status, 'failed')
  assert.equal((await w.env.signer.status()).tokens.find((x) => x.address === w.asset)!.unverified, '0')
  const done = await offline(reset)
  assert.equal(done.code, 0, done.output)
  assert.equal(await paused(w.env, w.asset), false)
})

test('R45-01b：relayer 交易 revert 且外部 EOA 发 Transfer(E, u_i, 1) 命中守恒短缺，触发熔断并维持 suspended，直到 validBefore 终结过期才 failed', async (t) => {
  const w = await faulty(t, 'usd')
  const [victim, outsider, next] = [await w.holder('victim'), await w.holder('outsider'), await w.holder('next')]
  const p = w.sweep(victim)
  const { raw } = await w.env.signer.propose(p)
  const reset = () => runNode(t, ['src/signer/main.ts', 'reset-breaker', '--db', w.env.paths.signerDb, '--token', w.asset])
  const offline = async <T>(work: () => T | Promise<T>): Promise<T> => {
    await w.env.processes.signer.kill9()
    const out = await work()
    await w.env.restartSigner()
    return out
  }

  // relayer 交易 revert，授权未消费；外部 EOA 发出 1 wei 扣减自身余额却不计入 victim 的 Transfer，命中 #undelivered 守恒短缺
  await w.call('setAuthMode', 2n)
  const receipt = await w.env.chain.waitForTransactionReceipt({ hash: await w.env.chain.sendRawTransaction({ serializedTransaction: raw }) })
  assert.equal(receipt.status, 'reverted')
  await w.env.chain.impersonateAccount({ address: outsider.address })
  await w.env.wait(await w.env.chain.writeContract({
    account: outsider.address, address: w.asset, abi: compileSolidity(FAULTY_SOL, 'Faulty').abi,
    functionName: 'skim', args: [victim.address, 1n],
    gas: 100_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
  } as never))
  await w.env.mine(CONFIRMATIONS + 1)

  assert.equal((await w.env.signer.settle(p.id)).status, 'suspended', '命中守恒短缺但授权仍有效，必须维持 suspended')
  assert.equal(await paused(w.env, w.asset), true, '同时必须立即熔断代币')
  const refused = await offline(reset)
  assert.equal(refused.code, 1)
  assert.match(refused.output, /1 笔操作尚未结案/)
  await rejects(w.env.signer.propose(w.sweep(next)), 'TOKEN_PAUSED')

  // validBefore 在最终块过期后转为 failed，方可 reset-breaker
  await w.env.chain.increaseTime({ seconds: 3700 })
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(p.id)).status, 'failed')
  const done = await offline(reset)
  assert.equal(done.code, 0, done.output)
  assert.equal(await paused(w.env, w.asset), false)
})

test('R45-01c：深重组撤销已 settled 操作的 settled_hash 后，先 reopen 回到 LIVE 再结算，先前清零的短缺故障仍重新触发熔断', async (t) => {
  const w = await flagged(t)
  const snap = await w.env.chain.snapshot()
  // 先正常结算，使操作离开 LIVE，然后人工 reset-breaker 清除旧 shortfall 故障记录
  assert.equal(await w.land(), 'settled')
  const done = await w.offline(w.reset)
  assert.equal(done.code, 0, done.output)
  assert.equal(await paused(w.env, w.asset), false)

  // 深重组回到结算前：原 settled_hash 已不在新主链上，relayer 交易在新分叉回滚且代币扣减余额制造守恒短缺
  await w.env.chain.revert({ id: snap })
  await w.call('setAuthMode', 2n)
  await w.call('drain', w.env.user('victim').address, w.env.cold.address, w.units('100'), 0n)
  const reverted = await w.env.chain.waitForTransactionReceipt({ hash: await w.env.chain.sendRawTransaction({ serializedTransaction: w.raw }) })
  assert.equal(reverted.status, 'reverted')
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(w.p.id)).status, 'suspended')
  assert.equal(await paused(w.env, w.asset), true, '深重组使 settled_hash 离开主链后，reopen 回 LIVE 必须重新触发熔断')
})

// ---- R47-01：授权 nonce 只信本地账本，不信代币自报的 authorizationState ----

/**
 * 签名、有效期与单次使用都如实校验（A6），authorizationState 却由测试随意指定，与是否真的用过无关。
 * mode 1 让链上执行一律回滚；steal 让任何人提交一份仍有效的授权，把钱转给自己，不发 AuthorizationUsed。
 */
const LIAR_SOL = `
pragma solidity ^0.8.20;
contract Liar {
    string public constant name = "Mock USD";
    string public constant version = "1";
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) used;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    uint256 mode;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function setMode(uint256 m) external { mode = m; }
    function report(address a, bytes32 n, bool u) external { authorizationState[a][n] = u; }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function check(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) internal {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !used[from][nonce], "invalid");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256(
            "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
        ), from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        used[from][nonce] = true;
        authorizationState[from][nonce] = true;
    }
    function move(address from, address to, uint256 v) internal { balanceOf[from] -= v; balanceOf[to] += v; emit Transfer(from, to, v); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(tx.gasprice == 0 || mode != 1, "reverted");
        check(from, to, value, validAfter, validBefore, nonce, v, r, s);
        emit AuthorizationUsed(from, nonce);
        move(from, to, value);
    }
    function steal(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        check(from, to, value, validAfter, validBefore, nonce, v, r, s);
        move(from, msg.sender, value);
    }
}`

/** 交易里那份授权的全部参数，原样交给 steal。 */
const authOf = (raw: Hex) => decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(raw).data! }).args
const relayed = (env: Env, user: User, amount: string, over: Partial<Proposal> = {}) =>
  propose(env, user, 'erc3009.transferWithAuthorization', { amount: USD(amount).toString(), ...over })
const unverified = async (env: Env) => (await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified
const reverted = async (env: Env, raw: Hex) => {
  const receipt = await env.chain.waitForTransactionReceipt({ hash: await env.chain.sendRawTransaction({ serializedTransaction: raw }) })
  assert.equal(receipt.status, 'reverted')
  await env.mine(CONFIRMATIONS + 1)
}

test('R47-01（R46-L2-CRIT-2）：未结案的授权还挂着，代币谎称它已用掉，也只复用同一个 nonce：同一地址至多一份能执行', async (t) => {
  const w = await faulty(t, 'usd', [LIAR_SOL, 'Liar'])
  const user = await w.holder('victim')
  const first = relayed(w.env, user, '250')
  const a = await w.env.signer.propose(first)
  await w.call('setMode', 1n)
  await reverted(w.env, a.raw)
  assert.equal((await w.env.signer.settle(first.id)).status, 'suspended')
  await w.call('report', user.address, authOf(a.raw)[5], true)

  const b = await w.env.signer.propose(relayed(w.env, user, '250'))
  assert.equal(authOf(b.raw)[5], authOf(a.raw)[5], '没有核实到交付，代币自报已用掉不算数，不另签第二份')
  assert.equal(await unverified(w.env), USD('250').toString(), '共用一个 nonce，链上至多执行一份，敞口只算一份')
  await w.call('steal', ...authOf(a.raw))
  await assert.rejects(w.call('steal', ...authOf(b.raw)), '同一个 nonce 只能执行一次')
  assert.equal(await w.env.tokenBalance(w.asset, user.address), USD('750'), '单币损失不超过敞口')
})

test('R47-01（R46-L2-CRIT-1）：已结算的授权 nonce 永远当作已用掉，代币改口说没用过也不复用；新授权回滚后锁住敞口直到过期，被盗即熔断', async (t) => {
  const w = await faulty(t, 'usd', [LIAR_SOL, 'Liar'])
  const [user, next] = [await w.holder('victim'), await w.holder('next')]
  const first = relayed(w.env, user, '100')
  const b = await w.env.signer.propose(first)
  await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: b.raw }))
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(first.id)).status, 'settled')
  await w.call('report', user.address, authOf(b.raw)[5], false)

  const second = relayed(w.env, user, '500')
  const c = await w.env.signer.propose(second)
  assert.notEqual(authOf(c.raw)[5], authOf(b.raw)[5], '结算交易仍在主链上，nonce 已经用掉')
  await w.call('setMode', 1n)
  await w.call('report', user.address, authOf(b.raw)[5], true)
  await reverted(w.env, c.raw)
  assert.equal((await w.env.signer.settle(second.id)).status, 'suspended', '授权仍有效，不能拿旧的结算当作已交付而提前结案')
  assert.equal(await unverified(w.env), USD('500').toString())

  await w.call('steal', ...authOf(c.raw))
  await w.env.mine(CONFIRMATIONS + 1)
  await w.env.signer.settle(second.id)
  assert.equal(await paused(w.env, w.asset), true)
  await rejects(w.env.signer.propose(relayed(w.env, next, '500')), 'TOKEN_PAUSED')
  const lost = USD('1000') - (await w.env.tokenBalance(w.asset, user.address)) - (await w.env.tokenBalance(w.asset, w.env.cold.address))
  assert.equal(lost, USD('500'), '单币损失恰为敞口上限')
})

test('R47-01：授权在本操作签发之前就已由一笔已结案的旧操作用掉（签发所依据的分叉被重组），不能当作兄弟操作已交付而提前结案，锁住敞口直到过期', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100, clock: 'chain' } }) })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('u0')
  await env.call(env.usd, 'mint', [user.address, USD('500')])
  await env.mine(CONFIRMATIONS + 1)
  const fork = await env.chain.snapshot()
  const first = relayed(env, user, '250', bid('3'))
  const b = await env.signer.propose(first)
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: b.raw }))
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(first.id)).status, 'settled')

  // 签名机还不知道：那笔结算连同之后的区块都被重组掉，新分叉更长
  await env.chain.revert({ id: fork })
  const again = await env.chain.snapshot()
  await env.mine(CONFIRMATIONS + 5)
  const second = relayed(env, user, '250', bid('4'))
  const c = await env.signer.propose(second)
  assert.equal(authOf(c.raw)[5], authOf(b.raw)[5], '结算交易已不在主链上，等同未结案：复用它的 nonce')
  // 又一次重组：旧交易在比 second 签发时更低的高度重新上链
  await env.chain.revert({ id: again })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: b.raw }))
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(second.id)).status, 'suspended')
  assert.equal(await unverified(env), USD('250').toString())
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(second.id)).status, 'failed')
})

test('R47-01：深重组把同一笔结算交易打包进另一个区块、代币在那里改付他处，先重开再核对，已清零的短缺照样复活熔断', async (t) => {
  const w = await flagged(t)
  const snap = await w.env.chain.snapshot()
  assert.equal(await w.land(), 'settled')
  assert.equal((await w.offline(w.reset)).code, 0)
  assert.equal(await paused(w.env, w.asset), false)

  await w.env.chain.revert({ id: snap })
  await w.call('divert', true)
  const receipt = await w.env.wait(await w.env.chain.sendRawTransaction({ serializedTransaction: w.raw }))
  assert.equal(receipt.status, 'success', '前提：同一笔交易在新分叉上照样执行成功')
  await w.env.mine(CONFIRMATIONS + 1)
  assert.equal((await w.env.signer.settle(w.p.id)).status, 'suspended')
  assert.equal(await paused(w.env, w.asset), true, '结算交易换了区块，必须重新核对，不能沿用旧结论')
})
