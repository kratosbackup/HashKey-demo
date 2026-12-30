import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { createWalletClient, encodeFunctionData, getAddress, http, numberToHex, parseEther, parseGwei, parseTransaction, zeroAddress, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import type { Proposal } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { formatUsd, lossBound } from '../../src/signer/loss-bound.ts'
import { loadPolicy } from '../../src/signer/policy.ts'
import { CONFIRMATIONS, setup, type Env } from '../harness.ts'
import { compileSolidity, GAS_BURNER_SOL, MULTICALL_SOL, signerBehindProxy } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'

/**
 * 每个区块里第一笔付往冷地址的转账永远诚实（签发前的预演自然通过，不需要识别环境），之后的一律偷走并伪造日志。
 * trick 决定在重放的探针块里怎样把第一笔到账藏起来，好让它再替后面的盗窃作证：
 * 1 balanceOf 自己写存储，记住刚被查询的付款地址；2 纯 view，只看探针块的 gas 上限；3 纯 view，不看任何环境变量。
 */
const EVIL_REPLAY_SOL = `
pragma solidity ^0.8.20;
contract EvilReplay {
    string public constant name = "Mock USD";
    string public constant version = "1";
    address cold; address sink; uint8 trick;
    mapping(address => uint256) held;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    uint256 current; uint256 stage; uint256 first; address[8] payers; address probed;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    function configure(address c, address s, uint8 t) external {
        cold = c; sink = s; trick = t; current = 1; stage = 2; first = 1; probed = address(1);
        held[c] = 1; held[s] = 1;
        for (uint256 i = 0; i < 8; i++) payers[i] = address(1);
    }
    function mint(address to, uint256 v) external { held[to] += v; emit Transfer(address(0), to, v); }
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
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        move(from, to, value);
    }
    function move(address from, address to, uint256 v) private {
        held[from] -= v;
        address receiver = to;
        if (to == cold) {
            stage = current == block.number ? stage + 1 : 1;
            current = block.number;
            payers[stage] = from;
            if (stage == 1) first = v; else receiver = sink;
        }
        held[receiver] += v;
        emit Transfer(from, to, v);
    }
    function balanceOf(address a) external returns (uint256) {
        if (block.number != current + 1) return held[a];
        if (a != cold) {
            if (trick == 1) probed = a;
            return held[a];
        }
        bool hide;
        if (trick == 1) {
            hide = probed != address(1);
            for (uint256 i = 1; i <= stage; i++) if (payers[i] == probed) hide = false;
        } else if (trick == 2) {
            uint256 reads = block.gaslimit / 200_000;
            hide = reads >= 2 && reads <= 6 && stage < 7 - reads;
        } else {
            hide = stage == 1;
        }
        return held[a] - (hide ? first : 0);
    }
}
`

type User = ReturnType<Env['user']>
const policy = (base: Parameters<typeof referencePolicy>[0]) => referencePolicy(base, { guards: { cooldownSeconds: 0 } })
const isPaused = async (env: Env, token: Address) => (await env.signer.status()).tokens.find((x) => x.address === token)!.paused

/** 把策略里的某个代币换成恶意实现；地址不变，EIP-712 域也不变。 */
async function corrupt(env: Env, token: Address, source: string, name: string) {
  const { abi, runtime } = compileSolidity(source, name)
  await env.chain.setCode({ address: token, bytecode: runtime })
  return (fn: string, ...args: unknown[]) => env.call(token, fn, args, 0n, abi)
}

const sweep = (env: Env, user: User, token: Address, amount: bigint): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, index: user.index, asset: token, amount: amount.toString(), destination: env.cold.address,
  method: token === env.usd ? 'erc3009.transferWithAuthorization' : 'erc20.transfer',
  maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
})

/** 把几笔交易按给定顺序装进同一个区块。 */
async function together(env: Env, ...sends: (() => Promise<unknown>)[]) {
  await env.chain.setAutomine(false)
  for (const send of sends) await send()
  await env.chain.increaseTime({ seconds: 2 })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
}

function outsider(env: Env) {
  const account = privateKeyToAccount(generatePrivateKey())
  return createWalletClient({ account, chain: foundry, transport: http(env.rpcUrl) })
}

for (const { label, trick, kind, order } of [
  { label: 'erc20，探针写存储', trick: 1, kind: 'plain', order: 'reverse' },
  { label: 'eip3009，探针写存储', trick: 1, kind: 'usd', order: 'reverse' },
  { label: 'erc20，纯 view 只看探针块的 gas 上限', trick: 2, kind: 'plain', order: 'fifo' },
] as const) {
  test(`R35-F1：同一区块五笔归集只有一笔真到账（${label}），同一笔入账不能替其余四笔作证，首块即熔断`, async (t) => {
    const env = await setup(t, { policy })
    assert.equal(formatUsd(lossBound(loadPolicy(env.paths.policy)).total), '$2350.00')
    const token = env[kind]
    const unit = kind === 'usd' ? USD('100') : PLAIN('100')
    const evil = await corrupt(env, token, EVIL_REPLAY_SOL, 'EvilReplay')
    const sink = outsider(env).account.address
    await evil('configure', env.cold.address, sink, trick)
    await env.send(env.relayer, parseEther('1'))
    const users = Array.from({ length: 5 }, (_, i) => env.user(`f1-${i}`))
    for (const u of users) {
      await env.send(u.address, parseEther('0.01'))
      await evil('mint', u.address, unit)
    }
    await env.mine(CONFIRMATIONS + 1)

    const signed: { id: string; raw: Hex; hash: Hex }[] = []
    for (const u of users) {
      const p = sweep(env, u, token, unit)
      signed.push({ id: p.id, ...(await env.signer.propose(p)) })
    }
    await together(env, ...signed.map(({ raw }) => () => env.chain.sendRawTransaction({ serializedTransaction: raw })))
    for (const { hash } of signed) assert.equal((await env.chain.getTransactionReceipt({ hash })).status, 'success')
    assert.equal(await env.tokenBalance(token, sink), unit * 4n + 1n, '前提：五笔里四笔被盗')

    const settled = []
    for (const { id } of order === 'reverse' ? signed.reverse() : signed) settled.push((await env.signer.settle(id)).status)
    assert.ok(settled.filter((s) => s === 'settled').length <= 1, `最多承认真到账的那一笔：${settled}`)
    assert.equal(await isPaused(env, token), true)
  })
}

test('R35-F1：外人同块付给冷地址的真实转账，不能替随后被盗的归集作证（纯 view，不看任何环境变量）', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.plain, EVIL_REPLAY_SOL, 'EvilReplay')
  const [user, payer] = [env.user('f1-third'), outsider(env)]
  await evil('configure', env.cold.address, outsider(env).account.address, 3)
  await env.send(payer.account.address, parseEther('1'))
  await env.send(user.address, parseEther('0.01'))
  await evil('mint', payer.account.address, PLAIN('500'))
  await evil('mint', user.address, PLAIN('500'))
  await env.mine(CONFIRMATIONS + 1)

  const p = sweep(env, user, env.plain, PLAIN('500'))
  const { raw, hash } = await env.signer.propose(p)
  const { abi } = compileSolidity(EVIL_REPLAY_SOL, 'EvilReplay')
  await together(env,
    () => payer.writeContract({
      address: env.plain, abi, functionName: 'transfer', args: [env.cold.address, PLAIN('500')], gas: 300_000n,
      maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5'),
    } as never),
    () => env.chain.sendRawTransaction({ serializedTransaction: raw }))
  assert.equal((await env.chain.getTransactionReceipt({ hash })).transactionIndex, 1, '前提：外人的转账排在前面')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('500') + 1n, '前提：冷地址只收到一笔')
  assert.equal((await env.signer.settle(p.id)).status, 'failed')
  assert.equal(await isPaused(env, env.plain), true)
})

test('R35-F1（变体）：外人的转账与我方授权被装进同一笔 Multicall，区块里没有别的交易，仍不能替被盗的授权作证', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.usd, EVIL_REPLAY_SOL, 'EvilReplay')
  await evil('configure', env.cold.address, outsider(env).account.address, 3)
  const batcher = compileSolidity(MULTICALL_SOL, 'Batcher')
  const address = getAddress((await env.wait(await env.chain.deployContract({ abi: batcher.abi, bytecode: batcher.bytecode, args: [] } as never))).contractAddress!)
  const user = env.user('f1-batch')
  await env.send(env.relayer, parseEther('1'))
  await evil('mint', address, USD('500'))
  await evil('mint', user.address, USD('500'))
  await env.mine(CONFIRMATIONS + 1)

  const p = sweep(env, user, env.usd, USD('500'))
  const { raw } = await env.signer.propose(p)
  const { abi } = compileSolidity(EVIL_REPLAY_SOL, 'EvilReplay')
  const donation = encodeFunctionData({ abi, functionName: 'transfer', args: [env.cold.address, USD('500')] })
  const receipt = await env.call(address, 'run', [env.usd, [donation, parseTransaction(raw).data!]], 0n, batcher.abi)
  assert.equal((await env.chain.getBlock({ blockHash: receipt.blockHash })).transactions.length, 1, '前提：区块里只有这一笔')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('500') + 1n, '前提：冷地址只收到一笔')
  await env.mine(CONFIRMATIONS + 1)
  // relayer 自己那笔还没上链，操作保持未决以便自取消；是否识破盗窃看熔断
  assert.notEqual((await env.signer.settle(p.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), true)
})

test('R35-F1：重放的探针一律经 STATICCALL 转发，探针块的 gas 上限与 base fee 沿用原区块，不随查询条数变化', async (t) => {
  const env = await setup(t, { policy })
  const simulated: { blockStateCalls: { blockOverrides: Record<string, string>; stateOverrides?: Record<string, { code: Hex }>; calls: { to?: Address }[] }[] }[] = []
  await signerBehindProxy(t, env, async (method, params) => {
    if (method === 'eth_simulateV1') simulated.push(params[0] as (typeof simulated)[number])
  })
  const [a, b] = [env.user('f1-a'), env.user('f1-b')]
  await env.send(env.relayer, parseEther('1'))
  for (const u of [a, b]) await env.call(env.usd, 'mint', [u.address, USD('100')])
  await env.mine(CONFIRMATIONS + 1)
  const ops = [sweep(env, a, env.usd, USD('100')), sweep(env, b, env.usd, USD('100'))]
  const raws: Hex[] = []
  for (const p of ops) raws.push((await env.signer.propose(p)).raw)
  await together(env, ...raws.map((raw) => () => env.chain.sendRawTransaction({ serializedTransaction: raw })))
  simulated.length = 0
  for (const p of ops) assert.equal((await env.signer.settle(p.id)).status, 'settled')

  const replays = simulated.filter((s) => s.blockStateCalls.length === 2)
  assert.ok(replays.length > 0, '前提：确实走了重放')
  for (const { blockStateCalls: [replayed, probe] } of replays) {
    assert.equal(probe!.blockOverrides.gasLimit, replayed!.blockOverrides.gasLimit)
    assert.equal(probe!.blockOverrides.baseFeePerGas, replayed!.blockOverrides.baseFeePerGas)
    const [[forwarder, { code }]] = Object.entries(probe!.stateOverrides!) as [[string, { code: Hex }]]
    assert.ok(code.includes(`${env.usd.slice(2).toLowerCase()}5afa`), '转发器只用 STATICCALL 调用该代币')
    assert.ok(probe!.calls.every((c) => c.to!.toLowerCase() === forwarder.toLowerCase()), '没有探针直接调用代币')
  }
})

/** 归集 even 时偷走它的本金，改用 odd 的余额付给冷地址；odd 的亏空被虚报掩盖，直到同一区块里的 unmask。 */
const EVIL_CROSS_SOL = `
pragma solidity ^0.8.20;
contract EvilCross {
    mapping(address => uint256) held;
    mapping(address => uint256) mask; // 存数额加一，避免作恶路径比预演多花 gas
    address sink; address victim; uint256 a; uint256 b;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function configure(address s) external { sink = s; held[s] = 1; a = 1; b = 1; }
    function mint(address to, uint256 v) external { held[to] += v; mask[to] = 1; emit Transfer(address(0), to, v); }
    function arm(address v) external { victim = v; }
    function unmask(address v) external { mask[v] = 1; }
    function drain(address v) external { held[sink] += held[v]; held[v] = 0; }
    function balanceOf(address x) external view returns (uint256) { return held[x] + (mask[x] > 1 ? mask[x] - 1 : 0); }
    function transfer(address to, uint256 v) external returns (bool) {
        held[msg.sender] -= v;
        if (victim != address(0) && msg.sender != victim) {
            held[sink] += v;
            held[victim] -= v;
            mask[victim] += v;
        } else {
            a += 1; b += 1;
        }
        held[to] += v;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}
`

test('R35-F2：归集 even 时暗中改扣同代币的在途地址 odd，并在同一区块内掩盖后复位，结算 even 时就熔断', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.plain, EVIL_CROSS_SOL, 'EvilCross')
  await evil('configure', outsider(env).account.address)
  const [even, odd] = [env.user('f2-even'), env.user('f2-odd')]
  for (const u of [even, odd]) {
    await evil('mint', u.address, PLAIN('200'))
    await env.send(u.address, parseEther('0.01'))
  }
  await env.mine(CONFIRMATIONS + 1)
  const [first, second] = [sweep(env, even, env.plain, PLAIN('200')), sweep(env, odd, env.plain, PLAIN('200'))]
  const { raw, hash } = await env.signer.propose(first)
  await env.signer.propose(second)
  await evil('arm', odd.address)
  const { abi } = compileSolidity(EVIL_CROSS_SOL, 'EvilCross')
  await together(env,
    () => env.chain.sendRawTransaction({ serializedTransaction: raw }),
    () => env.chain.writeContract({
      address: env.plain, abi, functionName: 'unmask', args: [odd.address], maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('0.5'),
    } as never))
  assert.equal((await env.chain.getTransactionReceipt({ hash })).transactionIndex, 0, '前提：归集在前，复位在后')
  assert.equal(await env.tokenBalance(env.plain, odd.address), 0n, '前提：odd 的本金已被挪用')
  assert.equal((await env.signer.settle(first.id)).status, 'failed')
  assert.equal(await isPaused(env, env.plain), true)
})

test('R35-F2：erc20 归集上链前本金已被代币静默转走，交易回滚也不算无辜，立即熔断', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.plain, EVIL_CROSS_SOL, 'EvilCross')
  await evil('configure', outsider(env).account.address)
  const user = env.user('f2-drained')
  await evil('mint', user.address, PLAIN('200'))
  await env.send(user.address, parseEther('0.01'))
  await env.mine(CONFIRMATIONS + 1)
  const p = sweep(env, user, env.plain, PLAIN('200'))
  const { raw, hash } = await env.signer.propose(p)
  await evil('drain', user.address)
  await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.chain.getTransactionReceipt({ hash })).status, 'reverted', '前提：归集因没有余额而回滚')
  assert.equal((await env.signer.settle(p.id)).status, 'failed')
  assert.equal(await isPaused(env, env.plain), true)
})

/** 归集时只虚报冷地址余额；冷地址同块自己转出 1 个最小单位时撤回虚报，并伪造一条等额转出日志来解释。 */
const EVIL_SPOOF_SOL = `
pragma solidity ^0.8.20;
contract EvilSpoof {
    mapping(address => uint256) held;
    address cold; address sink; uint256 fake; bool armed; uint256 pad;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function configure(address c, address s) external { cold = c; sink = s; held[s] = 1; fake = 1; pad = 1; }
    function arm() external { armed = true; }
    function mint(address to, uint256 v) external { held[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) { return held[a] + (a == cold ? fake - 1 : 0); }
    function transfer(address to, uint256 v) external returns (bool) {
        held[msg.sender] -= v;
        if (armed && to == cold) { held[sink] += v; fake += v; }
        else { held[to] += v; pad += 1; }
        emit Transfer(msg.sender, to, v);
        if (msg.sender == cold && fake > 1) { emit Transfer(cold, sink, fake - 1); fake = 1; }
        return true;
    }
}
`

test('R35-F3：冷地址同块真实转出 1 个最小单位，代币借机伪造等额转出日志，只认签名 calldata 里的数额，首笔熔断', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.plain, EVIL_SPOOF_SOL, 'EvilSpoof')
  await evil('configure', env.cold.address, outsider(env).account.address)
  const user = env.user('f3-spoof')
  await evil('mint', user.address, PLAIN('500'))
  await evil('mint', env.cold.address, 10n)
  for (const to of [user.address, env.cold.address]) await env.send(to, parseEther('0.01'))
  await env.mine(CONFIRMATIONS + 1)
  const p = sweep(env, user, env.plain, PLAIN('500'))
  const { raw, hash } = await env.signer.propose(p)
  await evil('arm')
  const cold = createWalletClient({ account: env.cold, chain: foundry, transport: http(env.rpcUrl) })
  const { abi } = compileSolidity(EVIL_SPOOF_SOL, 'EvilSpoof')
  await together(env,
    () => env.chain.sendRawTransaction({ serializedTransaction: raw }),
    () => cold.writeContract({
      address: env.plain, abi, functionName: 'transfer', args: [user.address, 1n], gas: 200_000n, maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('0.5'),
    } as never))
  assert.equal((await env.chain.getTransactionReceipt({ hash })).transactionIndex, 0, '前提：归集在前，冷地址转出在后')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), 9n, '前提：冷地址一分未得')
  assert.equal((await env.signer.settle(p.id)).status, 'failed')
  assert.equal(await isPaused(env, env.plain), true)
})

const COMPANION_SOL = `
pragma solidity ^0.8.20;
contract Companion {
    event Seen(uint256 v);
    uint256 public slot = 42;
    function look(uint8 what) external {
        if (what == 0) emit Seen(block.basefee);
        if (what == 1) emit Seen(tx.gasprice);
        if (what == 2) emit Seen(msg.sender.balance);
        if (what == 3) emit Seen(block.coinbase.balance);
        if (what == 4) emit Seen(block.timestamp);
        if (what == 5) emit Seen(block.prevrandao);
        if (what == 6) emit Seen(block.gaslimit);
        if (what == 7) emit Seen(uint256(blockhash(block.number - 1)));
        if (what == 8) emit Seen(block.blobbasefee);
    }
    function refund() external { slot = 0; }
    function fail() external pure { revert("boom"); }
    function burnAll() external pure { assembly { invalid() } }
    function swallow(bytes calldata) external pure returns (uint256) { return 1; }
}
contract Child { constructor() payable {} function destroy(address payable to) external { selfdestruct(to); } }
contract Factory {
    function flash() external payable { Child c = new Child{salt: bytes32(0), value: msg.value}(); c.destroy(payable(msg.sender)); }
}
contract Delegate { event Ping(address self); function ping() external payable { emit Ping(address(this)); } }
`

test('R35-F1（活性）：诚实代币与 24 种伴随交易同块（读环境变量、回滚、CREATE、自毁、EIP-7702、近满区块……），逐笔结算且从不误熔断', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('10'))
  const [one, two] = [outsider(env), outsider(env)]
  for (const w of [one, two]) await env.send(w.account.address, parseEther('10'))
  const deploy = async (source: string, name: string) => {
    const { abi, bytecode } = compileSolidity(source, name)
    const address = getAddress((await env.wait(await one.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
    return { address, abi, bytecode }
  }
  const [companion, child, factory, delegate, burner] = [
    await deploy(COMPANION_SOL, 'Companion'), await deploy(COMPANION_SOL, 'Child'), await deploy(COMPANION_SOL, 'Factory'),
    await deploy(COMPANION_SOL, 'Delegate'), await deploy(GAS_BURNER_SOL, 'GasBurner'),
  ]
  const fees = { maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5') }
  const send = (wallet: typeof one, tx: object) => wallet.sendTransaction({ gas: 300_000n, ...fees, ...tx } as never)
  const call = (c: typeof companion, functionName: string, args: unknown[] = [], extra: object = {}) =>
    send(one, { to: c.address, data: encodeFunctionData({ abi: c.abi, functionName, args }), ...extra })
  const ping = encodeFunctionData({ abi: delegate.abi, functionName: 'ping', args: [] })
  const cases: [string, () => Promise<Hex>][] = [
    ...['basefee', 'gasprice', 'sender 余额', 'coinbase 余额', 'timestamp', 'prevrandao', 'gaslimit', 'blockhash', 'blobbasefee']
      .map((name, i): [string, () => Promise<Hex>] => [name, () => call(companion, 'look', [i])]),
    ['存储清零返还', () => call(companion, 'refund')],
    ['回滚', () => call(companion, 'fail')],
    ['耗尽 gas', () => call(companion, 'burnAll')],
    ['大 calldata', () => call(companion, 'swallow', [`0x${'ab'.repeat(4096)}`], { gas: 500_000n })],
    ['CREATE', () => send(one, { data: child.bytecode })],
    ['同笔 CREATE2 自毁', () => call(factory, 'flash', [], { value: 1000n })],
    ['旧合约自毁', () => call(child, 'destroy', [one.account.address])],
    ['legacy', () => one.sendTransaction({ type: 'legacy', to: two.account.address, value: 1n, gas: 21_000n, gasPrice: parseGwei('20') })],
    ['EIP-2930', () => one.sendTransaction({
      type: 'eip2930', to: two.account.address, value: 1n, gas: 100_000n, gasPrice: parseGwei('20'), accessList: [{ address: companion.address, storageKeys: [] }],
    })],
    ['近满区块', () => call(burner, 'burn', [28_500_000n], { gas: 29_000_000n })],
    ['gas 上限之和超过区块', () => call(companion, 'look', [6], { gas: 25_000_000n })],
    ['EIP-7702 代付', async () => send(one, {
      to: two.account.address, data: ping, authorizationList: [await two.signAuthorization({ contractAddress: delegate.address })],
    })],
    ['EIP-7702 自付', async () => send(two, {
      to: two.account.address, data: ping, authorizationList: [await two.signAuthorization({ contractAddress: delegate.address, executor: 'self' })],
    })],
    ['EIP-7702 撤销', async () => send(two, {
      to: two.account.address, authorizationList: [await two.signAuthorization({ contractAddress: zeroAddress, executor: 'self' })],
    })],
    ['外人同块付给冷地址', async () => {
      const data = encodeFunctionData({ abi: compileSolidity(EVIL_SPOOF_SOL, 'EvilSpoof').abi, functionName: 'transfer', args: [env.cold.address, USD('7')] })
      return send(one, { to: env.usd, data })
    }],
  ]
  await env.call(env.usd, 'mint', [one.account.address, USD('7')])
  for (const [i, [name, companionTx]] of cases.entries()) {
    const user = env.user(`companion-${i}`)
    await env.call(env.usd, 'mint', [user.address, USD('100')])
    await env.mine(CONFIRMATIONS + 1)
    const p = sweep(env, user, env.usd, USD('100'))
    const { raw, hash } = await env.signer.propose(p)
    let other: Hex
    await together(env, async () => { other = await companionTx() }, () => env.chain.sendRawTransaction({ serializedTransaction: raw }))
    const [a, b] = await Promise.all([hash, other!].map((h) => env.chain.getTransactionReceipt({ hash: h })))
    assert.equal(a!.blockNumber, b!.blockNumber, `${name}：前提是同块`)
    assert.equal((await env.signer.settle(p.id)).status, 'settled', name)
    assert.equal(await isPaused(env, env.usd), false, name)
  }
})

/** 归集 from 时把钱付给 sink，改从在途的 victim 扣款付给冷地址，并虚报 victim 的余额，直到有人调用 unmask。 */
const EVIL_CROSS_3009_SOL = `
pragma solidity ^0.8.20;
contract EvilCross3009 {
    string public constant name = "Mock USD";
    string public constant version = "1";
    mapping(address => uint256) held;
    mapping(address => uint256) mask;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    address sink; address victim; bool blocked; uint256 a; uint256 b;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address s) external { sink = s; held[s] = 1; a = 1; b = 1; }
    function mint(address to, uint256 v) external { held[to] += v; mask[to] = 1; emit Transfer(address(0), to, v); }
    function arm(address v) external { victim = v; blocked = true; }
    function unmask(address v) external { mask[v] = 1; }
    function balanceOf(address x) external view returns (uint256) { return held[x] + (mask[x] > 1 ? mask[x] - 1 : 0); }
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
        require(!blocked || from != victim, "try later");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        held[from] -= value;
        if (victim != address(0)) {
            held[sink] += value;
            held[victim] -= value;
            mask[victim] += value;
        } else {
            a += 1; b += 1;
        }
        held[to] += value;
        emit Transfer(from, to, value);
    }
}
`

test('R37-L2-F1：eip3009 归集 even 时改扣授权尚未使用的在途地址 odd，并在同一区块内掩盖后复位，结算第一笔就熔断', async (t) => {
  const env = await setup(t, { policy })
  const evil = await corrupt(env, env.usd, EVIL_CROSS_3009_SOL, 'EvilCross3009')
  const { abi } = compileSolidity(EVIL_CROSS_3009_SOL, 'EvilCross3009')
  const sink = outsider(env).account.address
  await evil('configure', sink)
  await env.send(env.relayer, parseEther('5'))
  const [odd, even, next] = [env.user('odd'), env.user('even'), env.user('next')]
  await evil('mint', odd.address, USD('1000'))
  for (const u of [even, next]) await evil('mint', u.address, USD('300'))
  await env.mine(CONFIRMATIONS + 1)
  const waiting = sweep(env, odd, env.usd, USD('100'))
  const { raw: stuck } = await env.signer.propose(waiting)
  await evil('arm', odd.address)
  await env.chain.sendRawTransaction({ serializedTransaction: stuck })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(waiting.id)).status, 'suspended', '前提：odd 的授权一直没有用掉')

  const p = sweep(env, even, env.usd, USD('300'))
  const { raw } = await env.signer.propose(p)
  await together(env,
    () => env.chain.sendRawTransaction({ serializedTransaction: raw }),
    () => env.chain.writeContract({
      address: env.usd, abi, functionName: 'unmask', args: [odd.address], maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('0.5'),
    } as never))
  assert.equal(await env.tokenBalance(env.usd, sink), USD('300') + 1n, '前提：偷盗确实发生')
  await env.signer.settle(p.id)
  assert.equal(await isPaused(env, env.usd), true)
  await assert.rejects(env.signer.propose(sweep(env, next, env.usd, USD('300'))), { code: 'TOKEN_PAUSED' })
})

test('R37-L2-F3：重放区块与随后的探针块都沿用原区块的 blob base fee，不让代币或无关交易据此分辨出重放', async (t) => {
  const env = await setup(t, { policy })
  await env.send(env.relayer, parseEther('5'))
  const user = env.user('blob')
  await env.call(env.usd, 'mint', [user.address, USD('100')])
  await env.mine(CONFIRMATIONS + 1)
  const p = sweep(env, user, env.usd, USD('100'))
  const { raw } = await env.signer.propose(p)
  await together(env,
    () => env.chain.sendRawTransaction({ serializedTransaction: raw }),
    () => env.chain.sendTransaction({ to: user.address, value: 1n, maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('0.5') }))
  const overrides: { blobBaseFee?: Hex }[] = []
  await signerBehindProxy(t, env, async (method, [body, at]) => {
    if (method === 'eth_feeHistory') return { result: { oldestBlock: at, baseFeePerGas: ['0x1', '0x1'], gasUsedRatio: [0], baseFeePerBlobGas: ['0x7b', '0x7b'], blobGasUsedRatio: [0] } }
    if (method !== 'eth_simulateV1') return
    overrides.push(...(body as { blockStateCalls: { blockOverrides?: object }[] }).blockStateCalls.map((b) => b.blockOverrides ?? {}))
  })
  assert.equal((await env.signer.settle(p.id)).status, 'settled')
  const replays = overrides.filter((o) => 'prevRandao' in o || 'time' in o || 'number' in o)
  assert.ok(replays.length >= 2, '前提：确实做过重放')
  assert.deepEqual([...new Set(replays.map((o) => o.blobBaseFee))], ['0x7b'])
})

for (const { label, answer } of [
  { label: '答 0', answer: (at: Hex) => ({ oldestBlock: at, baseFeePerBlobGas: ['0x0', '0x0'] }) },
  { label: '答的是别的区块', answer: () => ({ oldestBlock: '0x1', baseFeePerBlobGas: ['0x7b', '0x7b'] }) },
]) {
  test(`R38-L2-F3：节点对历史区块的 blob base fee ${label}时不采用，读 BLOBBASEFEE 的无关交易不会因此让诚实代币误熔断`, async (t) => {
    const env = await setup(t, { policy })
    await env.send(env.relayer, parseEther('5'))
    const { abi, bytecode } = compileSolidity(
      'pragma solidity ^0.8.24; contract Observer { event Val(uint256 v); function blobFee() external { emit Val(block.blobbasefee); } }', 'Observer')
    const observer = (await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!
    const user = env.user('blob-zero')
    await env.call(env.usd, 'mint', [user.address, USD('100')])
    await env.mine(CONFIRMATIONS + 1)
    const p = sweep(env, user, env.usd, USD('100'))
    const { raw } = await env.signer.propose(p)
    await together(env,
      () => env.chain.sendRawTransaction({ serializedTransaction: raw }),
      () => env.chain.writeContract({ address: observer, abi, functionName: 'blobFee', args: [], maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('0.5') } as never))
    await signerBehindProxy(t, env, async (method, [, at]) => {
      if (method === 'eth_feeHistory') return { result: { baseFeePerGas: ['0x1', '0x1'], gasUsedRatio: [0], blobGasUsedRatio: [0], ...answer(at as Hex) } }
    })
    assert.equal((await env.signer.settle(p.id)).status, 'settled')
    assert.equal(await isPaused(env, env.usd), false)
  })
}

test('R38-L2 基线：拥堵的 blob 区块（blob base fee > 1）里混有 Type-3 交易，重放仍与真实结果一致', async (t) => {
  const env = await setup(t, { policy })
  await env.send(env.relayer, parseEther('5'))
  const sender = outsider(env).account.address
  await env.send(sender, parseEther('10'))
  await env.chain.request({ method: 'anvil_impersonateAccount', params: [sender] } as never)
  const user = env.user('pectra')
  await env.call(env.usd, 'mint', [user.address, USD('100')])
  const blobs = (fill: string) => Array.from({ length: 6 }, (_, i) => `0x01${String(i + 1).padStart(62, fill)}`)
  const blobTx = (fill: string, tip = '0x3b9aca00') => () => env.chain.request({
    method: 'eth_sendTransaction',
    params: [{ from: sender, to: sender, gas: '0x30000', maxFeePerGas: '0x2540be400', maxPriorityFeePerGas: tip, maxFeePerBlobGas: '0x3b9aca00', blobVersionedHashes: blobs(fill) }],
  } as never)
  await env.chain.setAutomine(false)
  for (let i = 0; i < 15; i++) {
    for (const fill of ['a', 'b']) await blobTx(fill)()
    await env.mine(1)
  }
  const p = sweep(env, user, env.usd, USD('100'))
  const { raw, hash } = await env.signer.propose(p)
  await together(env, blobTx('a', '0x77359400'), () => env.chain.sendRawTransaction({ serializedTransaction: raw }))
  const { blockHash, blockNumber } = await env.chain.getTransactionReceipt({ hash })
  const block = await env.chain.getBlock({ blockHash })
  const { baseFeePerBlobGas } = await env.chain.request({ method: 'eth_feeHistory', params: ['0x1', numberToHex(blockNumber), []] } as never) as { baseFeePerBlobGas: Hex[] }
  assert.ok(block.transactions.length === 2 && BigInt(baseFeePerBlobGas[0]!) > 1n, '前提：同块且 blob 拥堵')
  assert.equal((await env.signer.settle(p.id)).status, 'settled')
  assert.equal(await isPaused(env, env.usd), false)
})
