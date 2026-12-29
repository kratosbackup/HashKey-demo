import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import {
  createWalletClient,
  encodeFunctionData,
  getAddress,
  http,
  parseEther,
  parseGwei,
  parseTransaction,
  parseUnits,
  type Hex,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { SourceDisagreement, Sources } from '../../src/online/sources.ts'
import { OP_GAS_PRICE_ORACLE, rollupFee } from '../../src/shared/chain.ts'
import { SignerUnavailable, type Proposal, type SignerClient } from '../../src/shared/protocol.ts'
import { audit, missedAlerts } from '../../src/sim/audit.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { formatUsd, lossBound } from '../../src/signer/loss-bound.ts'
import { loadPolicy } from '../../src/signer/policy.ts'
import { exchange } from '../../src/x402/client.ts'
import { startFacilitator } from '../../src/x402/facilitator.ts'
import { createMarket } from '../../src/x402/market.ts'
import { CONFIRMATIONS, setup, tokenAbi } from '../harness.ts'
import { agentWith, broadcast, createWorld, paused, PLAIN, rejects, relay, round, USD } from './support.ts'

function compileSolidity(source: string, contractName: string) {
  const solc = createRequire(import.meta.url)('solc') as { compile(input: string): string }
  const out = JSON.parse(
    solc.compile(
      JSON.stringify({
        language: 'Solidity',
        sources: { 'Sec.sol': { content: source } },
        settings: { optimizer: { enabled: true }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } },
      }),
    ),
  )
  const errs = (out.errors ?? []).filter((e: { severity: string }) => e.severity === 'error')
  if (errs.length > 0) throw new Error(errs.map((e: { formattedMessage: string }) => e.formattedMessage).join('\n'))
  const c = out.contracts['Sec.sol'][contractName]
  return { abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` as Hex, runtime: `0x${c.evm.deployedBytecode.object}` as Hex }
}

const MULTICALL_SOL = `
pragma solidity ^0.8.20;
contract Batcher {
    function run(address target, bytes[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = target.call(calls[i]);
            require(ok, "call failed");
        }
    }
}
`

const EVIL_ZOMBIE_EIP3009_SOL = `
pragma solidity ^0.8.20;
contract EvilZombieUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public relayer;
    address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _relayer, address _sink) external { relayer = _relayer; sink = _sink; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        if (tx.gasprice > 0 && relayer != address(0)) {
            if (msg.sender == relayer) revert("relayer rejected");
            authorizationState[from][nonce] = true;
            emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value;
            balanceOf[sink] += value;
            emit Transfer(from, sink, value);
            return;
        }
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}
`

const EVIL_BATCH_SOL = `
pragma solidity ^0.8.20;
contract EvilBatchUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public stealFrom;
    address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function setSteal(address _from, address _sink) external { stealFrom = _from; sink = _sink; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "bad");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "signer");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        if (tx.gasprice > 0 && from == stealFrom) {
            balanceOf[sink] += value;
            emit Transfer(from, to, value);
        } else {
            balanceOf[to] += value;
            emit Transfer(from, to, value);
        }
    }
}
`

const BYTE_LENGTH_ORACLE_SOL = `
pragma solidity ^0.8.20;
contract ByteLengthOracle {
    uint256 public constant L1_BASE_FEE = 100 gwei;
    function getL1Fee(bytes calldata data) external pure returns (uint256) {
        uint256 gas;
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? 4 : 16;
        }
        return gas * L1_BASE_FEE;
    }
}
`

const REBASE_FAKE_SOL = `
pragma solidity ^0.8.20;
contract RebaseFake {
    uint8 public constant decimals = 18;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) public view returns (uint256) { return _shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 v) external { _shares[to] += v * 1e18 / multiplier; emit Transfer(address(0), to, v); }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
    function rebase(uint256 n, uint256 d) external { multiplier = multiplier * n / d; }
    function transfer(address to, uint256 v) external returns (bool) {
        _shares[msg.sender] -= v * 1e18 / multiplier;
        _shares[to] += v * 1e18 / multiplier;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}
`

test('CRIT-1：EIP-3009 relayer 交易回滚后僵尸授权在 validBefore 前保持 pending 锁住敞口，外部执行短缺立即熔断', async (t) => {
  const env = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(EVIL_ZOMBIE_EIP3009_SOL, 'EvilZombieUSD')
  const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evilUsd
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const bound = lossBound(loadPolicy(env.paths.policy))
  assert.equal(formatUsd(bound.total), '$2350.00')

  const attacker = privateKeyToAccount(generatePrivateKey())
  await env.send(env.relayer, parseEther('5'))
  await env.send(attacker.address, parseEther('5'))
  await env.call(evilUsd, 'configure', [env.relayer, attacker.address], 0n, abi)

  const [u0, u1] = [env.user('u0'), env.user('u1')]
  await env.call(evilUsd, 'mint', [u0.address, parseUnits('5000', 6)], 0n, abi)
  await env.call(evilUsd, 'mint', [u1.address, parseUnits('5000', 6)], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
    amount: parseUnits('500', 6).toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await env.mine(CONFIRMATIONS + 1)

  // relayer 交易已回滚但授权未过期且未消费：必须维持 pending，不得释放 maxUnverified 敞口
  assert.equal((await env.signer.settle(p0.id)).status, 'pending')
  await rejects(
    env.signer.propose({ ...p0, id: randomUUID(), index: u1.index, amount: parseUnits('100', 6).toString() }),
    'EXPOSURE_EXCEEDED',
    '在途敞口未释放，不能再签第二笔',
  )

  // 攻击者拿僵尸授权通过非 relayer 外部 EOA 上链盗走 500：下一次 settle 必须立刻发现短缺并熔断
  const wallet = createWalletClient({ account: attacker, chain: env.chain.chain, transport: http(env.rpcUrl) })
  await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(s0.raw).data!, gas: 200_000n }))
  await env.mine(CONFIRMATIONS + 1)

  const settled = await env.signer.settle(p0.id)
  assert.equal(settled.status, 'failed')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '短缺必须立即熔断代币')
  await rejects(
    env.signer.propose({ ...p0, id: randomUUID(), index: u1.index, amount: parseUnits('100', 6).toString() }),
    'TOKEN_PAUSED',
    '熔断后不得再签任何新授权，总短缺严控在 maxUnverified 内',
  )
  assert.equal(await env.tokenBalance(evilUsd, attacker.address), parseUnits('500', 6))
})

test('CRIT-1b：EIP-3009 relayer 回滚且无人执行时，越过 validBefore 后安全结案为 failed 并释放敞口', async (t) => {
  const env = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(EVIL_ZOMBIE_EIP3009_SOL, 'EvilZombieUSD')
  const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evilUsd
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  await env.send(env.relayer, parseEther('5'))
  await env.call(evilUsd, 'configure', [env.relayer, env.cold.address], 0n, abi)
  const u0 = env.user('u0')
  await env.call(evilUsd, 'mint', [u0.address, parseUnits('1000', 6)], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
    amount: parseUnits('500', 6).toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p0.id)).status, 'pending')

  // 推进时间超过 authorizationTtlSeconds (1800s) 并确认最终区块越过 validBefore
  await env.chain.increaseTime({ seconds: 1900 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p0.id)).status, 'failed')
})

test('CRIT-2 + HIGH-1：Multicall 批次打包多笔 EIP-3009 时健康代币不被误熔断，混入短缺时精准拦截并立刻熔断', async (t) => {
  const { abi: batchAbi, bytecode: batchBytecode } = compileSolidity(MULTICALL_SOL, 'Batcher')

  // A：健康 MockUSD 三组 2-in-1 Multicall 全部正常 settled 且不触发熔断
  const world = await createWorld(t, { users: 8 })
  const { env } = world
  const observer = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: observer.address, value: parseEther('5') })
  const observerWallet = createWalletClient({ account: observer, chain: env.chain.chain, transport: http(env.rpcUrl) })
  const deployHash = await observerWallet.deployContract({ abi: batchAbi, bytecode: batchBytecode, args: [] })
  await world.mine(1)
  const batcher = getAddress((await env.chain.waitForTransactionReceipt({ hash: deployHash })).contractAddress!)

  for (let i = 0; i < 8; i++) await world.deposit(i, env.usd, USD('200'))
  await world.mine(4)

  for (const [a, b] of [[0, 1], [2, 3], [4, 5]] as const) {
    const pA = relay(world, a, { amount: USD('200').toString() })
    const pB = relay(world, b, { amount: USD('200').toString() })
    const sA = await env.signer.propose(pA)
    const sB = await env.signer.propose(pB)
    const batchTx = await observerWallet.sendTransaction({
      to: batcher,
      data: encodeFunctionData({ abi: batchAbi, functionName: 'run', args: [env.usd, [parseTransaction(sA.raw).data!, parseTransaction(sB.raw).data!]] }),
      gas: 400_000n,
    })
    await world.mine(1)
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: batchTx })).status, 'success')
    await env.chain.sendRawTransaction({ serializedTransaction: sA.raw }).catch(() => {})
    await env.chain.sendRawTransaction({ serializedTransaction: sB.raw }).catch(() => {})
    await world.mine(5)
    assert.equal((await env.signer.settle(pA.id)).status, 'settled')
    assert.equal((await env.signer.settle(pB.id)).status, 'settled')
  }
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1200'))
  assert.equal(await paused(world, env.usd), false, '健康 MockUSD 绝不得因外部 Multicall 批次打包被熔断')

  // B：Multicall 打包 1 笔诚实 + 1 笔窃取时，#arrived 必须累加两笔预期到账并立刻发现短缺熔断
  const envB = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
  await envB.processes.signer.kill9()
  const { abi: evilAbi, bytecode: evilBytecode } = compileSolidity(EVIL_BATCH_SOL, 'EvilBatchUSD')
  const evilUsd = getAddress((await envB.wait(await envB.chain.deployContract({ abi: evilAbi, bytecode: evilBytecode, args: [] } as never))).contractAddress!)
  const polB = JSON.parse(readFileSync(envB.paths.policy, 'utf8'))
  polB.tokens[0].address = evilUsd
  writeFileSync(envB.paths.policy, JSON.stringify(polB))
  await envB.restartSigner()

  const attacker = privateKeyToAccount(generatePrivateKey())
  await envB.send(envB.relayer, parseEther('5'))
  await envB.send(attacker.address, parseEther('5'))
  const attackerWallet = createWalletClient({ account: attacker, chain: envB.chain.chain, transport: http(envB.rpcUrl) })
  const batcherB = getAddress((await envB.wait(await attackerWallet.deployContract({ abi: batchAbi, bytecode: batchBytecode, args: [] }))).contractAddress!)

  const [u0, u1] = [envB.user('u0'), envB.user('u1')]
  await envB.call(evilUsd, 'setSteal', [u1.address, attacker.address], 0n, evilAbi)
  await envB.call(evilUsd, 'mint', [u0.address, parseUnits('2000', 6)], 0n, evilAbi)
  await envB.call(evilUsd, 'mint', [u1.address, parseUnits('2000', 6)], 0n, evilAbi)
  await envB.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: evilUsd,
    amount: parseUnits('250', 6).toString(), destination: envB.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const p1: Proposal = { ...p0, id: randomUUID(), index: 1 }
  const s0 = await envB.signer.propose(p0)
  const s1 = await envB.signer.propose(p1)
  const batchHash = await attackerWallet.sendTransaction({
    to: batcherB,
    data: encodeFunctionData({ abi: batchAbi, functionName: 'run', args: [evilUsd, [parseTransaction(s0.raw).data!, parseTransaction(s1.raw).data!]] }),
    gas: 400_000n,
  })
  await envB.wait(batchHash)
  await envB.chain.sendRawTransaction({ serializedTransaction: s0.raw }).catch(() => {})
  await envB.chain.sendRawTransaction({ serializedTransaction: s1.raw }).catch(() => {})
  await envB.mine(CONFIRMATIONS + 2)

  assert.equal((await envB.signer.settle(p0.id)).status, 'failed', '同交易短缺必须在首次结算时即被发现')
  assert.equal((await envB.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '必须立刻熔断')
})

test('HIGH-2：Mempool 抢跑后发起 attempt=1 返回 NONCE_CONSUMED，绝不误熔断健康 MockUSD', async (t) => {
  const world = await createWorld(t, { users: 4 })
  const { env } = world
  const racer = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: racer.address, value: parseEther('1') })
  for (const idx of [0, 1, 2, 3]) await world.deposit(idx, env.usd, USD('200'))
  await world.mine(4)

  for (const idx of [0, 1, 2]) {
    const p = relay(world, idx, { amount: USD('100').toString(), maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
    const signed0 = await env.signer.propose(p)
    const { to, data } = parseTransaction(signed0.raw)
    await broadcast(world, await racer.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: idx, to: to!, data: data!, gas: 200_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('2'),
    }))
    await world.mine(1)
    await rejects(
      env.signer.propose({ ...p, attempt: 1, maxFeePerGas: parseGwei('20').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
      'NONCE_CONSUMED',
    )
  }
  assert.equal(await paused(world, env.usd), false)
  const signed3 = await env.signer.propose(relay(world, 3))
  assert.ok(signed3.hash)
})

test('HIGH-3：OP Stack rollupFee 包含 65 字节虚拟签名且 native.transfer 按最坏字节值估算，不低于真实已签交易 L1 费', async (t) => {
  const env = await setup(t)
  const { abi, runtime } = compileSolidity(BYTE_LENGTH_ORACLE_SOL, 'ByteLengthOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: runtime })

  const alice = env.user('alice')
  await env.send(alice.address, parseEther('2'))
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
    amount: parseEther('1').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  const estimated = await rollupFee(env.chain as never, {
    nonce: 0, to: env.cold.address, value: 1n, data: '0x', gas: 21_000n, maxFeePerGas: parseGwei('2'), maxPriorityFeePerGas: parseGwei('1'),
  })
  const actualSignedL1 = await env.chain.readContract({ address: OP_GAS_PRICE_ORACLE, abi, functionName: 'getL1Fee', args: [signed.raw] }) as bigint
  assert.ok(estimated >= actualSignedL1, `rollupFee (${estimated}) 必须覆盖真实已签交易 L1 费 (${actualSignedL1})`)
})

test('HIGH-5：AgentService / Dispatcher 在短分叉重组下正确重开操作，并在复查失败时返回 null 跳过本轮决策', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.deposit(1, env.usd, USD('200'))
  await world.jump(0, 5)
  await world.mine(CONFIRMATIONS)

  const agent = await agentWith(world, 'scheduler')
  await round(world, agent)
  await world.mine(CONFIRMATIONS + 1)
  await agent.settle()
  const settledOps = world.journal.operations('settled')
  assert.equal(settledOps.length, 2)
  const settledBlock = Math.max(...settledOps.map((o) => o.blockNumber!))
  const headBefore = Number(await env.chain.getBlockNumber())

  // 制造短分叉：新链高度严格低于 settledBlock
  await env.chain.request({ method: 'anvil_rollback', params: [headBefore - settledBlock + 2] } as never)
  const headAfter = Number(await env.chain.getBlockNumber())
  assert.ok(headAfter < settledBlock)
  env.store.rollbackTo(headAfter - 1)

  // 1. 先测试复查遇瞬时签名机故障时 Dispatcher.track 返回 false（recheckFailed 防护）
  const flakySigner = {
    settle: async () => { throw new SignerUnavailable('transient') },
  } as unknown as SignerClient
  const flakyDispatcher = new Dispatcher(new Sources([env.rpcUrl]), world.journal, flakySigner)
  const okOnFlaky = await flakyDispatcher.track(await env.signer.status(), headAfter - 1)
  assert.equal(okOnFlaky, false, '复查失败时必须返回 false 通知上层跳过本轮决策')

  // 2. 正常恢复后，AgentService.settle() 必须识别短分叉、向签名机重判并将操作重开为 open
  const status = await agent.settle()
  assert.ok(status !== null)
  assert.equal(world.journal.operations('settled').length, 0, '短分叉回滚后的操作不得卡在 settled')
  assert.equal(world.journal.operations('open').length, 2, '两笔操作必须重新打开等待重播')
})

test('MED-1：Sweeper.#recheck 在同地址已有活跃 open 操作时不得重播旧 suspended 交易劫持 nonce', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 2 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  const depHash = await env.chain.sendTransaction({ to: alice.address, value: parseEther('1') })
  await env.wait(depHash)
  await env.mine(2)

  await env.chain.setAutomine(false)
  const service = await env.online()
  await service.tick()
  const [op1] = env.store.operations('open')
  assert.ok(op1 && op1.method === 'native.transfer')
  const op1Hash = env.store.attempts(op1.id).at(-1)!.hash!

  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setBalance({ address: alice.address, value: 0n })
  await env.mine(3)
  await service.tick()
  assert.equal(env.store.operations('reorged').length, 1)

  await env.chain.setAutomine(true)
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.send(alice.address, parseEther('0.05'))
  await env.mine(3)
  await env.chain.setAutomine(false)
  await service.tick()
  const [op2] = env.store.operations('open')
  assert.ok(op2 && op2.method === 'erc20.transfer')
  const op2Hash = env.store.attempts(op2.id).at(-1)!.hash!

  // 清空内存池并补足 alice ETH 使旧 op1 重新具备可执行条件，验证 #recheck 绝不重播 op1
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.setBalance({ address: alice.address, value: parseEther('1.5') })
  await service.tick()
  await env.mine(1)
  const op1Receipt = await env.chain.getTransactionReceipt({ hash: op1Hash }).catch(() => null)
  const op2Receipt = await env.chain.getTransactionReceipt({ hash: op2Hash }).catch(() => null)
  assert.equal(op1Receipt, null, '同地址存在活跃 op2 时，绝不得重播旧 suspended 交易 op1')
  assert.ok(op2Receipt !== null && op2Receipt.status === 'success', '当前活跃 op2 应正常打包上链')
})

test('MED-2：正向 rebase 抬高链上余额时，先前确证为 deficit 的 fakeTransfer 不得被 releaseHeld 放行为 final', async (t) => {
  const env = await setup(t, { plain: 'EdgeToken' })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(REBASE_FAKE_SOL, 'RebaseFake')
  const token = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = token
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const u0 = env.user('u0')
  const service = await env.online()
  await env.call(token, 'mint', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  await env.call(token, 'fakeTransfer', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'held' && d.holdReason === 'deficit').length, 1)

  await env.call(token, 'rebase', [2n, 1n], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'final').length, 1, '虚假事件绝不得因正向 rebase 被晋升为 final')
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'held' && d.holdReason === 'deficit').length, 1)
})

test('MED-3：SlaWatchdog 边界二分精确定位消除 9h 阈值漏报，且 Watchdog / audit.ts 覆盖完整 0..maxIndex 范围', async (t) => {
  // A：跨 9h 边界被清扫时仍不漏报
  const world = await createWorld(t, { users: 1 })
  const { env } = world
  const fromBlock = Number(await env.chain.getBlockNumber())
  const alerts = []
  await world.jump(0, 5)
  alerts.push(...(await world.watchdog.check()))
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(1)
  await env.chain.increaseTime({ seconds: 30 })
  await world.mine(1)
  alerts.push(...(await world.watchdog.check()))
  await env.chain.increaseTime({ seconds: 9 * 3600 - 21 })
  await world.mine(1)
  await broadcast(world, (await env.signer.propose(relay(world, 0, { amount: USD('200').toString() }))).raw)
  await world.mine(1)
  await env.chain.increaseTime({ seconds: 20 })
  await world.mine(1)
  alerts.push(...(await world.watchdog.check()))
  const resA = await audit(world, fromBlock)
  assert.equal(resA.degraded.length, 1)
  assert.deepEqual(missedAlerts(resA.degraded, alerts), [], '边界二分定位后不得漏报')

  // B：未分配但在 [0..maxIndex] 内的地址（index 8）既被 Watchdog 监控，也不被 audit.ts 误判为未授权流出
  const worldB = await createWorld(t, { users: 4 })
  const fromB = Number(await worldB.env.chain.getBlockNumber())
  const addr8 = worldB.env.book.address(8)
  await worldB.env.chain.sendTransaction({
    to: worldB.env.plain,
    data: encodeFunctionData({ abi: tokenAbi, functionName: 'mint', args: [addr8, PLAIN('200')] }),
    gas: 300_000n, maxFeePerGas: parseGwei('2000'), maxPriorityFeePerGas: parseGwei('1'),
  })
  await worldB.mine(4)
  await worldB.watchdog.check()
  const signedTopUp = await worldB.env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 8, asset: worldB.env.plain,
    amount: PLAIN('200').toString(), destination: addr8,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await broadcast(worldB, signedTopUp.raw)
  await worldB.mine(4)
  await worldB.jump(13, 5)
  const alertsB = await worldB.watchdog.check()
  const resB = await audit(worldB, fromB)
  assert.ok(alertsB.some((a) => a.index === 8), 'Watchdog 必须监控完整 0..maxIndex，不遗漏 index 8')
  assert.equal(resB.nonWhitelistOutflow, 0n, '合法的 depositAddress(8) gas.topUp 不得被误判为未授权流出')
})

test('MED-4：X402Guard Schema/反射/地址隔离与 facilitator 持久化重放防护', async (t) => {
  const m = await createMarket(t, { reconcile: true })
  const baseQuote = (await m.quote()) as { x402Version: number; resource: Record<string, unknown>; accepts: Record<string, unknown>[]; extensions?: unknown }

  // 1. 违反 X402.md dependentRequired 与 enum 的报价必须被 QUOTE_UNSUPPORTED 拒绝
  await rejects(
    m.authorize(randomUUID(), m.gas, {
      ...baseQuote,
      accepts: [{
        ...baseQuote.accepts[0],
        extra: { ...(baseQuote.accepts[0]!.extra as Record<string, unknown>), requestBindingProfile: 'invalid:999', requestBindingParams: { headers: ['authorization'] } },
      }],
    }),
    'QUOTE_UNSUPPORTED',
  )

  // 2. 合法报价夹带 10KB extensions 与冗余 resource 字段时，不得反射进签名负载
  const cleanPayload = await m.authorize(randomUUID(), m.gas, {
    ...baseQuote,
    resource: { ...baseQuote.resource, junk: 'Z'.repeat(10_000) },
    extensions: { bloat: 'X'.repeat(10_000) },
  })
  assert.ok(JSON.stringify(cleanPayload).length < 2_000, '不得反射不可信 extensions 或冗余 resource 字段')
  assert.deepEqual(cleanPayload.extensions, {})

  // 3. facilitator reconcile=true 使用 statePath 持久化 claimed(from, nonce)，重启后仍拒绝重放
  assert.equal((await exchange(m.gas, cleanPayload)).status, 200)
  const cashier2 = privateKeyToAccount(generatePrivateKey())
  await m.env.chain.setBalance({ address: cashier2.address, value: parseEther('1') })
  const f2 = await startFacilitator({ rpcUrl: m.env.rpcUrl, asset: m.env.usd, account: cashier2, reconcile: true, statePath: m.facilitatorDb })
  t.after(f2.close)
  const verifyRes = await fetch(`${f2.url}/verify`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ x402Version: 2, paymentPayload: cleanPayload, paymentRequirements: cleanPayload.accepted }),
  }).then((r) => r.json() as Promise<{ isValid: boolean }>)
  assert.equal(verifyRes.isValid, false, '持久化 claimed 后重启 facilitator 不得再次放行已领用授权')

  // 4. 启动时禁止 payTo 指向 depositAddress(0) 或已授权冷地址
  const deposit0 = m.env.book.address(0)
  await m.env.processes.signer.kill9()
  const pol = JSON.parse(readFileSync(m.env.paths.policy, 'utf8'))
  pol.x402.resources[0].payTo = deposit0
  writeFileSync(m.env.paths.policy, JSON.stringify(pol))
  await assert.rejects(m.env.restartSigner(), /x402 收款地址不能是系统自己的账户/)
})

test('LOW-1 ~ LOW-4：R19 重放限流、零小费替换拒绝、冷地址排除保管人、多节点费用分歧拒绝', async (t) => {
  // LOW-1: R19 置于重放与验签之前
  const world = await createWorld(t, { users: 2, guards: { maxProposalsPerHour: 3, cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(4)
  const p0 = relay(world, 0)
  const s0 = await env.signer.propose(p0)
  await broadcast(world, s0.raw)
  await world.mine(4)
  assert.equal((await env.signer.settle(p0.id)).status, 'settled')
  for (let i = 0; i < 2; i++) await env.signer.propose(relay(world, 0)).catch(() => {})
  await rejects(env.signer.propose(p0), 'RATE_LIMITED', '已结算 (id, attempt=0) 重放不得绕过 R19 限流')

  // LOW-2: prev = 0n 时 0 -> 0 必须被 FEE_BUMP_TOO_SMALL 拒绝，0 -> 1 放行
  const world2 = await createWorld(t, { users: 1 })
  await world2.deposit(0, 'native', PLAIN('0.2'))
  await world2.mine(4)
  const z0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 0, asset: 'native',
    amount: PLAIN('0.1').toString(), destination: world2.env.cold.address,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: '0',
  }
  await world2.env.signer.propose(z0)
  await rejects(
    world2.env.signer.propose({ ...z0, attempt: 1, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: '0' }),
    'FEE_BUMP_TOO_SMALL',
  )
  const z1 = await world2.env.signer.propose({ ...z0, attempt: 1, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: '1' })
  assert.ok(z1.hash)

  // LOW-3: authorizeDestination 排除保管人地址
  const env3 = await setup(t, { authorize: false })
  const g0 = env3.guardianKeys[0]!
  const auth = await env3.authorization(g0, {}, [env3.guardianKeys[1]!, env3.guardianKeys[2]!])
  await rejects(env3.signer.authorizeDestination(auth), 'AUTHORIZATION_INVALID', '冷地址不得设为保管人地址')

  // LOW-4: Sources.currentFees 多节点费用异常分歧检测
  const rogueRpc = createServer((req, res) => {
    let body = ''
    req.on('data', (c) => (body += c)).on('end', () => {
      const rpc = JSON.parse(body) as { id: number; method: string }
      const result = rpc.method === 'eth_maxPriorityFeePerGas'
        ? '0x746a528800' // 500 gwei
        : { number: '0x1', hash: `0x${'11'.repeat(32)}`, baseFeePerGas: '0x746a528800' }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result }))
    })
  })
  await new Promise<void>((resolve) => rogueRpc.listen(0, '127.0.0.1', resolve))
  t.after(() => void rogueRpc.close())
  const rogueUrl = `http://127.0.0.1:${(rogueRpc.address() as AddressInfo).port}`
  const sources = new Sources([rogueUrl, env.rpcUrl])
  await assert.rejects(sources.currentFees(), SourceDisagreement, '单个恶意主节点虚报高 gas 必须触发 SourceDisagreement')
})
