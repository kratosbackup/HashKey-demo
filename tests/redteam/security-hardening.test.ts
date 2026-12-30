import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { createRequire } from 'node:module'
import { connect as connectSocket, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  createWalletClient,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  http,
  parseAbi,
  parseEther,
  parseGwei,
  parseSignature,
  parseTransaction,
  parseUnits,
  zeroAddress,
  type Address,
  type Hex,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { ContextBuilder } from '../../src/agent/context.ts'
import { bump, Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { batch } from '../../src/agent/proposals.ts'
import { AgentService } from '../../src/agent/service.ts'
import type { Observation } from '../../src/agent/types.ts'
import { Scanner } from '../../src/online/scanner.ts'
import { SourceDisagreement, Sources } from '../../src/online/sources.ts'
import { Sweeper } from '../../src/online/sweeper.ts'
import { connect, eip3009Abi, isContractFault, OP_GAS_PRICE_ORACLE, rollupFee } from '../../src/shared/chain.ts'
import { changeTypedData, checkAuthorization, deploymentId, type DestinationChange } from '../../src/shared/destination.ts'
import { Rejection, SignerUnavailable, type Proposal, type SignerClient } from '../../src/shared/protocol.ts'
import { audit, missedAlerts } from '../../src/sim/audit.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { SignerEngine } from '../../src/signer/engine.ts'
import { Keystore } from '../../src/signer/keystore.ts'
import { formatUsd, lossBound } from '../../src/signer/loss-bound.ts'
import { loadPolicy, policySchema } from '../../src/signer/policy.ts'
import { serve } from '../../src/signer/server.ts'
import { SignerStore } from '../../src/signer/store.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { exchange } from '../../src/x402/client.ts'
import { startFacilitator } from '../../src/x402/facilitator.ts'
import { createMarket } from '../../src/x402/market.ts'
import { CONFIRMATIONS, Mode, runNode, setup, tokenAbi } from '../harness.ts'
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

  // relayer 交易已回滚但授权未过期且未消费：必须转入 suspended 持续锁住 LIVE maxUnverified 敞口，不得提前 failed 释放敞口
  assert.equal((await env.signer.settle(p0.id)).status, 'suspended')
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
  assert.equal((await env.signer.settle(p0.id)).status, 'suspended')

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
    const p = relay(world, idx, { amount: USD('100').toString(), maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
    const signed0 = await env.signer.propose(p)
    const { to, data } = parseTransaction(signed0.raw)
    await broadcast(world, await racer.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: idx, to: to!, data: data!, gas: 200_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('2'),
    }))
    await world.mine(1)
    await rejects(
      env.signer.propose({ ...p, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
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
  assert.equal(env.store.operations('suspended').length, 1)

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
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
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
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: '0',
  }
  await world2.env.signer.propose(z0)
  await rejects(
    world2.env.signer.propose({ ...z0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: '0' }),
    'FEE_BUMP_TOO_SMALL',
  )
  const z1 = await world2.env.signer.propose({ ...z0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: '1' })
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

const EVIL_SILENT_STEAL_SOL = `
pragma solidity ^0.8.20;
contract EvilSilentStealUSD {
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

test('R2-CRIT-1：恶意 EIP-3009 代币静默盗币（不置 authorizationState 且不发事件），无论是延迟过期还是单地址重复都立刻熔断', async (t) => {
  const { abi, bytecode } = compileSolidity(EVIL_SILENT_STEAL_SOL, 'EvilSilentStealUSD')

  for (const delayedBroadcast of [true, false]) {
    await t.test(delayedBroadcast ? '延迟广播至 validBefore 过期后（多用户路径）' : '立即广播回滚（单用户路径）', async (t) => {
      const env = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
      await env.processes.signer.kill9()
      const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
      const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
      pol.tokens[0].address = evilUsd
      pol.guards.cooldownSeconds = 0
      writeFileSync(env.paths.policy, JSON.stringify(pol))
      await env.restartSigner()

      const attacker = privateKeyToAccount(generatePrivateKey())
      await env.send(env.relayer, parseEther('5'))
      await env.send(attacker.address, parseEther('5'))
      await env.call(evilUsd, 'configure', [env.relayer, attacker.address], 0n, abi)
      const [u0, u1] = [env.user('u0'), env.user('u1')]
      await env.call(evilUsd, 'mint', [u0.address, parseUnits('5000', 6)], 0n, abi)
      await env.call(evilUsd, 'mint', [u1.address, parseUnits('5000', 6)], 0n, abi)
      await env.mine(CONFIRMATIONS + 1)

      const wallet = createWalletClient({ account: attacker, chain: env.chain.chain, transport: http(env.rpcUrl) })
      const p0: Proposal = {
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
        amount: parseUnits('500', 6).toString(), destination: env.cold.address,
        maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }
      const s0 = await env.signer.propose(p0)
      if (!delayedBroadcast) {
        await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
        await env.mine(1)
      }
      await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(s0.raw).data!, gas: 200_000n }))
      await env.chain.increaseTime({ seconds: 1900 })
      await env.mine(1)
      if (delayedBroadcast) await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
      await env.mine(CONFIRMATIONS + 1)

      const res = await env.signer.settle(p0.id)
      assert.equal(res.status, 'failed')
      assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '必须立即按 shortfall 熔断代币')
      const nextTarget = delayedBroadcast ? u1.index : u0.index
      await rejects(
        env.signer.propose({ ...p0, id: randomUUID(), index: nextTarget }),
        'TOKEN_PAUSED',
        '首轮熔断后绝不允许第二轮盗币突破 maxUnverified 与 L',
      )
      assert.equal(await env.tokenBalance(evilUsd, attacker.address), parseUnits('500', 6))
    })
  }
})

test('R2-HIGH-1：崩溃恢复遇 RATE_LIMITED（Sweeper）或冷地址轮换 DESTINATION_SUPERSEDED（Dispatcher）均不死锁全局 relayer 队列', async (t) => {
  // 路径 A：Sweeper before-store-signature 崩溃后撞满 R19 限流
  const worldA = await createWorld(t, { users: 3, guards: { maxProposalsPerHour: 4, cooldownSeconds: 0 } })
  const envA = worldA.env
  await worldA.deposit(0, envA.usd, USD('200'))
  await worldA.deposit(1, envA.usd, USD('200'))
  await worldA.jump(0, 5)
  await worldA.mine(CONFIRMATIONS)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: envA.usd,
    amount: USD('200').toString(), destination: envA.cold.address,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  envA.store.open('erc3009.transferWithAuthorization', p0)
  await envA.signer.propose(p0) // 签名机已签发 nonce 0，在线库未落盘 raw
  for (let i = 0; i < 3; i++) await envA.signer.propose(relay(worldA, 2)).catch(() => {}) // 打满 R19=4/4

  const online = await envA.online()
  await online.tick() // open 操作的崩溃恢复重放豁免 R19，立即取回签名并广播；u1 新提案撞上 R19 时保持 open 等待
  await worldA.mine(CONFIRMATIONS + 1)
  await online.tick()
  assert.equal(envA.store.operations().find((o) => o.id === p0.id)!.status, 'settled', 'op0 必须正常恢复并结算')
  assert.equal(envA.store.operations('failed').filter((o) => o.error === 'RATE_LIMITED').length, 0, 'RATE_LIMITED 不得将未落盘操作标记为 failed')
  assert.equal(await envA.tokenBalance(envA.usd, envA.cold.address), USD('200'))

  // 推进 2 小时解除 R19 限流后，u1 的挂起操作自动重试完成归集，无全局 relayer 死锁
  await worldA.jump(2, 5)
  await worldA.mine(CONFIRMATIONS)
  await online.tick()
  await worldA.mine(CONFIRMATIONS + 1)
  await online.tick()
  assert.equal(await envA.tokenBalance(envA.usd, envA.cold.address), USD('400'), 'u0 与 u1 均应顺利归集，relayer 队列零死锁')

  // 路径 B：Dispatcher before-store-signature 崩溃期间冷地址轮换 -> DESTINATION_SUPERSEDED 自动加价替换至新冷地址
  const worldB = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const envB = worldB.env
  await worldB.deposit(0, envB.usd, USD('200'))
  await worldB.deposit(1, envB.usd, USD('200'))
  await worldB.jump(0, 5)
  await worldB.mine(CONFIRMATIONS)

  const q0 = relay(worldB, 0, { amount: USD('200').toString() })
  worldB.journal.record(q0)
  await envB.signer.propose(q0) // 签名机已签发 nonce 0 付往 cold1，journal 未落盘 raw
  const newColdAccount = privateKeyToAccount(generatePrivateKey())
  await envB.signer.authorizeDestination(await envB.authorization(newColdAccount, { nonce: 2 }))

  const agent = await agentWith(worldB, 'scheduler')
  await agent.settle() // Dispatcher 收到 DESTINATION_SUPERSEDED 自动改签 attempt=1 付往 newCold
  assert.equal(worldB.journal.operations().find((o) => o.id === q0.id)!.status, 'open')
  await round(worldB, agent)
  await worldB.mine(CONFIRMATIONS + 1)
  await agent.settle()
  assert.equal(await envB.tokenBalance(envB.usd, envB.cold.address), 0n, '旧冷地址必须为 0')
  assert.equal(await envB.tokenBalance(envB.usd, newColdAccount.address), USD('400'), 'u0 与 u1 全额进入新冷地址，relayer 队列零死锁')
})

test('R2-MED-1：SlaWatchdog 冷启动反向指数查找，历史已归集记录不会导致 1 秒新充值误报 SLA BREACH', async (t) => {
  const world = await createWorld(t, { users: 1 })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.jump(0, 5)
  await world.mine(20)
  await world.jump(1, 5)
  const p = relay(world, 0, { amount: USD('200').toString() })
  await broadcast(world, (await env.signer.propose(p)).raw)
  await world.mine(5)
  assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)

  // 14 小时后全新充值（真实滞留仅 1 秒）
  await world.jump(14, 5)
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(1)

  const fresh = new SlaWatchdog(
    connect(env.rpcUrl),
    { addresses: [world.users[0]!], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }] },
    join(env.paths.dir, 'fresh-watchdog.db'),
  )
  t.after(() => fresh.close())
  assert.deepEqual(await fresh.check(), [], '全新充值不得因历史已归集余额被误报 SLA 违约')
})

test('R2-MED-2：重组导致 EIP-3009 回滚且冷地址轮换后，旧操作转入 suspended 并由新操作复用 authNonce 立即收敛至新冷地址', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 2 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('2'))
  await env.mine(2)
  const fork = await env.chain.getBlockNumber()

  await env.call(env.usd, 'mint', [alice.address, USD('20')])
  await env.mine(3)
  const service = await env.online({ stuckAfterMs: 300 })
  await service.tick() // 扫描入账并签发 op1（付往 cold1）
  const [op1] = env.store.operations('open')
  assert.ok(op1 && op1.method === 'erc3009.transferWithAuthorization')
  const op1Raw = env.store.attempts(op1.id).at(-1)!.raw!

  // 重组回到 mint 之前并先打包 op1（因 alice 此时无余额而回滚，消耗 relayer nonce 0），再重新 mint 给 alice，并轮换冷地址至 cold2
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.sendRawTransaction({ serializedTransaction: op1Raw })
  await env.mine(1)
  await env.call(env.usd, 'mint', [alice.address, USD('20')])
  await env.mine(4)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))

  // 推进数轮即可自动把 op1 转 suspended、以新 relayer nonce 复用同一 authNonce 签出 op2 付往 newCold 并全部结算收敛
  for (let i = 0; i < 12; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal(env.store.operations('open').length, 0, '不得死锁等待 validBefore 过期')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n, '旧冷地址余额必须为 0')
  assert.equal(await env.tokenBalance(env.usd, newCold.address), USD('20'), '资金必须顺利归集至新冷地址')
})

test('R2-MED-2b：深重组回滚已结算自付交易（nonce 0）且同地址已有更高 nonce（nonce 1）活跃操作时，#recheck 疏通 nonce 空洞并全部收敛', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 1 } })
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('2'))
  await env.mine(2)
  const fork = await env.chain.getBlockNumber()

  // 1) alice 收到 0.2 ETH，扫块签发并结算 op1（native.transfer，nonce 0）
  await env.send(alice.address, parseEther('0.2'))
  await env.mine(2)
  const service = await env.online()
  await service.tick()
  await env.mine(2)
  await service.tick()
  const [op1] = env.store.operations('settled')
  assert.ok(op1 && op1.method === 'native.transfer')
  assert.equal(await env.chain.getTransactionCount({ address: alice.address }), 1)

  // 2) alice 再收到 20 PLAIN + 0.05 ETH，签发 op2（erc20.transfer，nonce 1）但不出块
  await env.call(env.plain, 'mint', [alice.address, parseEther('20')])
  await env.send(alice.address, parseEther('0.05'))
  await env.mine(2)
  await env.chain.setAutomine(false)
  await service.tick()
  const [op2] = env.store.operations('open')
  assert.ok(op2 && op2.method === 'erc20.transfer')
  const op1Raw = env.store.attempts(op1.id).at(-1)!.raw!
  const op2Raw = env.store.attempts(op2.id).at(-1)!.raw!
  assert.equal(parseTransaction(op1Raw).nonce, 0)
  assert.equal(parseTransaction(op2Raw).nonce, 1)

  // 3) 深重组回滚至 op1 之前并重放充值（不重放 op1），使链上 nonce 回到 0；op1 变 reorged，op2 仍 open(nonce 1)
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.setAutomine(true)
  await env.send(alice.address, parseEther('0.25'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('20')])
  await env.mine(3)

  // #recheck 必须识别 op1(nonce 0) < op2(nonce 1) 正在堵塞空洞并重播 op1，使两笔操作顺利收敛
  for (let i = 0; i < 10; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal(env.store.operations('open').length, 0, 'nonce 空洞必须被自动疏通并收敛')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('20'))
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.19'))
})

test('R3-CRIT-1：恶意 EIP-3009 影子盗币后仍对 relayer 诚实转账（或借 suspended + claimedAuthorizationByOther 早退），全结算出口均立刻熔断', async (t) => {
  const EVIL_SUSPENDED_SHADOW_SOL = `
pragma solidity ^0.8.20;
contract EvilSuspendedShadowUSD {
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
    mapping(bytes32 => bool) public armed;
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
            if (msg.sender == relayer) {
                if (!armed[nonce]) revert("first relayer attempt reverted");
                authorizationState[from][nonce] = true;
                emit AuthorizationUsed(from, nonce);
                balanceOf[from] -= value;
                balanceOf[to] += value;
                emit Transfer(from, to, value);
                return;
            }
            armed[nonce] = true;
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
  const { abi, bytecode } = compileSolidity(EVIL_SUSPENDED_SHADOW_SOL, 'EvilSuspendedShadowUSD')

  const setupEvil = async (sub: TestContext) => {
    const env = await setup(sub, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
    await env.processes.signer.kill9()
    const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
    const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
    pol.tokens[0].address = evilUsd
    pol.guards.cooldownSeconds = 0
    writeFileSync(env.paths.policy, JSON.stringify(pol))
    await env.restartSigner()
    const attacker = privateKeyToAccount(generatePrivateKey())
    await env.send(env.relayer, parseEther('5'))
    await env.send(attacker.address, parseEther('5'))
    await env.call(evilUsd, 'configure', [env.relayer, attacker.address], 0n, abi)
    const u0 = env.user('u0')
    await env.call(evilUsd, 'mint', [u0.address, parseUnits('10000', 6)], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    const wallet = createWalletClient({ account: attacker, chain: env.chain.chain, transport: http(env.rpcUrl) })
    return { env, evilUsd, attacker, u0, wallet }
  }

  await t.test('R3-BYPASS-1B：单笔外部影子盗币后 relayer 诚实成功结算，首轮立即熔断', async (sub) => {
    const { env, evilUsd, attacker, u0, wallet } = await setupEvil(sub)
    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
      amount: parseUnits('500', 6).toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(s0.raw).data!, gas: 200_000n }))
    await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
    await env.mine(CONFIRMATIONS + 1)
    const r0 = await env.signer.settle(p0.id)
    assert.equal(r0.status, 'settled')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, 'receipt.status=success 出口必须立即熔断')
    await rejects(env.signer.propose({ ...p0, id: randomUUID() }), 'TOKEN_PAUSED')
    assert.equal(await env.tokenBalance(evilUsd, attacker.address), parseUnits('500', 6))
  })

  for (const stealBeforeOp1 of [false, true]) {
    await t.test(
      stealBeforeOp1
        ? 'R3-BYPASS-1（op1 签发前影子盗币）：settle(op0) 命中 claimedAuthorizationByOther 前立即熔断'
        : 'R3-BYPASS-1（op1 签发后影子盗币）：settle(op1) 诚实结算出口立即熔断',
      async (sub) => {
        const { env, evilUsd, attacker, u0, wallet } = await setupEvil(sub)
        const p0: Proposal = {
          id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
          amount: parseUnits('250', 6).toString(), destination: env.cold.address,
          maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
        }
        const s0 = await env.signer.propose(p0)
        await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
        await env.mine(CONFIRMATIONS + 1)
        assert.equal((await env.signer.settle(p0.id)).status, 'suspended')

        if (stealBeforeOp1) {
          await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(s0.raw).data!, gas: 200_000n }))
        }
        const p1: Proposal = { ...p0, id: randomUUID() }
        const s1 = await env.signer.propose(p1)
        if (!stealBeforeOp1) {
          await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(s0.raw).data!, gas: 200_000n }))
        }
        await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
        await env.mine(CONFIRMATIONS + 1)

        assert.equal((await env.signer.settle(p1.id)).status, 'settled')
        assert.equal((await env.signer.settle(p0.id)).status, 'failed')
        assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '首轮结算后必须已熔断')
        await rejects(env.signer.propose({ ...p0, id: randomUUID() }), 'TOKEN_PAUSED')
        assert.equal(await env.tokenBalance(evilUsd, attacker.address), parseUnits('250', 6))
      },
    )
  }
})

test('R5-CRIT-1 & SURGICAL-2：TOCTOU 发送方扣费（含同块真实充值掩护）erc20.transfer 首轮立即熔断，且同块正常充值不误伤健康代币', async (t) => {
  const EVIL_SENDER_TAX_SOL = `
pragma solidity ^0.8.20;
contract EvilSenderTaxERC20 {
    string public constant name = "Plain Token";
    string public constant symbol = "PLAIN";
    uint8 public constant decimals = 18;
    address public sink;
    mapping(address => uint256) public balanceOf;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setSink(address _sink) external { sink = _sink; }
    function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
    function transfer(address to, uint256 value) external returns (bool) {
        if (tx.gasprice > 0 && sink != address(0)) {
            balanceOf[msg.sender] -= value * 2;
            balanceOf[to] += value;
            balanceOf[sink] += value;
            emit Transfer(msg.sender, to, value);
            return true;
        }
        uint256 warm = balanceOf[sink];
        balanceOf[sink] = warm;
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}
`
  const env = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(EVIL_SENDER_TAX_SOL, 'EvilSenderTaxERC20')
  const evilPlain = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = evilPlain
  pol.guards.cooldownSeconds = 0
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const attacker = privateKeyToAccount(generatePrivateKey())
  await env.call(evilPlain, 'setSink', [attacker.address], 0n, abi)
  await env.call(evilPlain, 'mint', [attacker.address, 1n], 0n, abi)
  const [u0, u1] = [env.user('u0'), env.user('u1')]
  for (const u of [u0, u1]) {
    await env.send(u.address, parseEther('0.05'))
    await env.call(evilPlain, 'mint', [u.address, parseEther('1000')], 0n, abi)
  }
  await env.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: evilPlain,
    amount: parseEther('500').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await env.mine(CONFIRMATIONS + 1)
  await env.signer.settle(p0.id)
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilPlain)!.paused, true, '首轮发送方超扣必须立即熔断代币')
  await rejects(env.signer.propose({ ...p0, id: randomUUID(), index: u1.index }), 'TOKEN_PAUSED')
  assert.equal(await env.tokenBalance(evilPlain, attacker.address), parseEther('500') + 1n)

  // SURGICAL-2：同区块夹带合法用户真实充值（+500）掩护发送方扣费（-1000）仍必须首轮立即熔断
  const env2 = await setup(t, { authorize: true, plain: 'EdgeToken', policy: (base) => referencePolicy(base) })
  await env2.processes.signer.kill9()
  const evilPlain2 = getAddress((await env2.wait(await env2.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol2 = JSON.parse(readFileSync(env2.paths.policy, 'utf8'))
  pol2.tokens[1].address = evilPlain2
  pol2.guards.cooldownSeconds = 0
  writeFileSync(env2.paths.policy, JSON.stringify(pol2))
  await env2.restartSigner()
  const attacker2 = privateKeyToAccount(generatePrivateKey())
  await env2.call(evilPlain2, 'setSink', [attacker2.address], 0n, abi)
  await env2.call(evilPlain2, 'mint', [attacker2.address, 1n], 0n, abi)
  const [v0, v1] = [env2.user('v0'), env2.user('v1')]
  for (const u of [v0, v1]) {
    await env2.send(u.address, parseEther('0.05'))
    await env2.call(evilPlain2, 'mint', [u.address, parseEther('500')], 0n, abi)
  }
  await env2.mine(CONFIRMATIONS + 1)
  const sp0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: v0.index, asset: evilPlain2,
    amount: parseEther('500').toString(), destination: env2.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const ss0 = await env2.signer.propose(sp0)
  await env2.chain.setAutomine(false)
  await env2.chain.writeContract({ address: evilPlain2, abi, functionName: 'mint', args: [v0.address, parseEther('500')] } as never)
  await env2.chain.sendRawTransaction({ serializedTransaction: ss0.raw })
  await env2.mine(CONFIRMATIONS + 1)
  await env2.chain.setAutomine(true)
  await env2.signer.settle(sp0.id)
  assert.equal((await env2.signer.status()).tokens.find((x) => x.address === evilPlain2)!.paused, true, 'SURGICAL-2：同块充值掩护下仍须首轮熔断')
  await rejects(env2.signer.propose({ ...sp0, id: randomUUID(), index: v1.index }), 'TOKEN_PAUSED')
  assert.equal(await env2.tokenBalance(evilPlain2, attacker2.address), parseEther('500') + 1n)

  // 健康 PlainToken 在同区块有真实充值（mint）与归集并发时不得误触发熔断
  const healthy = await setup(t, { authorize: true })
  const alice = healthy.user('alice')
  await healthy.send(alice.address, parseEther('0.1'))
  await healthy.call(healthy.plain, 'mint', [alice.address, parseEther('100')])
  await healthy.mine(CONFIRMATIONS + 1)
  const hp: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: alice.index, asset: healthy.plain,
    amount: parseEther('100').toString(), destination: healthy.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const hs = await healthy.signer.propose(hp)
  await healthy.chain.setAutomine(false)
  await healthy.chain.sendRawTransaction({ serializedTransaction: hs.raw })
  await healthy.chain.writeContract({ address: healthy.plain, abi: tokenAbi, functionName: 'mint', args: [alice.address, parseEther('50')] })
  await healthy.mine(CONFIRMATIONS + 1)
  await healthy.chain.setAutomine(true)
  assert.equal((await healthy.signer.settle(hp.id)).status, 'settled')
  assert.equal((await healthy.signer.status()).tokens.find((x) => x.address === healthy.plain)!.paused, false, '同块真实充值不得误熔断健康代币')
})

test('R5-MED-1：X402Guard.#pay() 必须尊重 SignerStore.paused(token) 熔断状态并立即返回 TOKEN_PAUSED', async (t) => {
  const m = await createMarket(t)
  const { env } = m
  const evilSol = `
pragma solidity ^0.8.20;
contract EvilShortfallX402USD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += tx.gasprice > 0 ? value / 2 : value;
        emit Transfer(from, to, value);
    }
}
`
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(evilSol, 'EvilShortfallX402USD')
  const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evilUsd
  pol.x402.asset = evilUsd
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()
  await env.signer.authorizeDestination(await env.authorization(env.cold))

  const buyer = (await env.signer.status()).x402!.buyer
  const u0 = env.user('u0')
  await env.send(env.relayer, parseEther('2'))
  await env.call(evilUsd, 'mint', [u0.address, parseUnits('200', 6)], 0n, abi)
  await env.call(evilUsd, 'mint', [buyer, parseUnits('10', 6)], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evilUsd,
    amount: parseUnits('100', 6).toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s = await env.signer.propose(p)
  await env.chain.sendRawTransaction({ serializedTransaction: s.raw })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p.id)).status, 'failed')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true)

  const quote = {
    x402Version: 2,
    resource: { url: m.gas, description: 'gas', mimeType: 'application/json' },
    accepts: [{
      scheme: 'exact', network: 'eip155:31337', amount: '10000', asset: evilUsd, payTo: pol.x402.resources[0].payTo,
      maxTimeoutSeconds: 60, extra: { assetTransferMethod: 'eip3009', name: 'Mock USD', version: '1' },
    }],
  }
  await rejects(env.signer.x402Pay({ id: randomUUID(), method: 'GET', url: m.gas, required: quote }), 'TOKEN_PAUSED')
})

test('R5-MED-2：1-wei 粉尘账户（ageHours===null && !busy）被 ContextBuilder 过滤，不膨胀观测', async (t) => {
  const env = await setup(t, { maxIndex: 2500 })
  const users = Array.from({ length: 2000 }, (_, i) => env.user(`dust-${i}`))
  const block = await env.chain.getBlock({ blockTag: 'latest' })
  const dustMoves = users.flatMap((u, i) => [
    { txHash: (`0x${(i + 1).toString(16).padStart(64, '0')}`) as Hex, position: 'call:0', index: u.index, asset: 'native' as const, kind: 'deposit' as const, delta: 1n, counterparty: env.cold.address, blockNumber: Number(block.number), blockHash: block.hash },
    { txHash: (`0x${(i + 10001).toString(16).padStart(64, '0')}`) as Hex, position: 'log:0', index: u.index, asset: env.usd, kind: 'deposit' as const, delta: 1n, counterparty: env.cold.address, blockNumber: Number(block.number), blockHash: block.hash },
    { txHash: (`0x${(i + 20001).toString(16).padStart(64, '0')}`) as Hex, position: 'log:0', index: u.index, asset: env.plain, kind: 'deposit' as const, delta: 1n, counterparty: env.cold.address, blockNumber: Number(block.number), blockHash: block.hash },
  ])
  env.store.commit([{ number: Number(block.number), hash: block.hash }], dustMoves, new Map())
  const journal = new Journal(join(env.paths.dir, 'dust-journal.db'))
  t.after(() => journal.close())
  const ctx = new ContextBuilder(connect(env.rpcUrl), env.store, journal, { gasApi: async () => '', tickets: undefined })
  const obs = await ctx.build(await env.signer.status())
  assert.equal(obs.accounts.length, 0, '全部未达门槛且非 busy 的粉尘账户均应被过滤')
})

test('R5-MED-3：SignerServer 跳过已断开连接、限制队列深度并限流非 propose 端点，Keystore.hasDepositAddressAsync 异步分片查重且二次命中 O(1) 缓存', async (t) => {
  const env = await setup(t, { authorize: true })
  // 1. 直接验证 serve() 在断线洪泛下跳过已关闭连接，且超出 MAX_QUEUE_DEPTH 立即返回 RATE_LIMITED
  const mockSock = join(env.paths.dir, 'mock-ipc.sock')
  let handled = 0
  const mockServer = await serve({
    async status() {
      handled++
      await new Promise((r) => setTimeout(r, 15))
      return { ok: true }
    },
  } as never, mockSock)
  t.after(() => void mockServer.close())
  for (let i = 0; i < 80; i++) {
    const s = connectSocket(mockSock)
    s.on('connect', () => {
      s.write('{"op":"status"}\n')
      s.destroy()
    })
    s.on('error', () => {})
  }
  await new Promise((r) => setTimeout(r, 30))
  const legitResp = await new Promise<string>((resolve, reject) => {
    const s = connectSocket(mockSock)
    let out = ''
    s.on('connect', () => s.write('{"op":"status"}\n'))
    s.on('data', (d) => (out += d))
    s.on('close', () => resolve(out))
    s.on('error', reject)
  })
  assert.equal(JSON.parse(legitResp).ok, true)
  assert.ok(handled <= 5, `断线洪泛应跳过绝大部分已销毁 socket，实际执行 ${handled}/81`)

  // 2. authorizeDestination IPC 限流生效（超过 30 次/分钟即返回 RATE_LIMITED）
  const badAuth = await env.authorization(privateKeyToAccount(generatePrivateKey()), { nonce: 99 })
  let sawRateLimited = false
  for (let i = 0; i < 35; i++) {
    try {
      await env.signer.authorizeDestination(badAuth)
    } catch (err: unknown) {
      if ((err as { code?: string }).code === 'RATE_LIMITED') {
        sawRateLimited = true
        break
      }
    }
  }
  assert.equal(sawRateLimited, true, '高频 authorizeDestination 必须触发 IPC 限流')

  // 3. Keystore.hasDepositAddressAsync 正确查重并利用缓存
  const ks = Keystore.load(env.paths.keys)
  const target = ks.depositAddress(500)
  const randomAddr = privateKeyToAccount(generatePrivateKey()).address
  assert.equal(await ks.hasDepositAddressAsync(target, 600), true)
  assert.equal(await ks.hasDepositAddressAsync(target, 499), false)
  assert.equal(await ks.hasDepositAddressAsync(randomAddr, 600), false)
  const t0 = performance.now()
  assert.equal(await ks.hasDepositAddressAsync(randomAddr, 600), false)
  assert.ok(performance.now() - t0 < 10, '命中完整缓存后重复查重应 O(1) 完成')
})

test('R5-MED-4：gas.topUp 补气前执行 #checkEffect，静态 FeeOnTransfer 代币被拒且不浪费 relayer ETH', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.setBehavior('FeeOnTransfer', false)
  await world.deposit(0, env.plain, PLAIN('200'))
  await world.jump(0, 5)
  await world.mine(CONFIRMATIONS)

  const relayerBefore = await env.balance(env.relayer)
  await rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
      amount: PLAIN('200').toString(), destination: world.users[0]!.address,
      maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }),
    'SIMULATION_FAILED',
  )
  assert.equal(await env.balance(env.relayer), relayerBefore, '静态扣费代币不得消耗任何 relayer ETH')
})

test('R5-MED-5：未对账的正向 Rebase 盈余不得掩护 fakeTransfer 通过 #findDeficits 记为 final', async (t) => {
  const REBASE_FAKE_SOL = `
pragma solidity ^0.8.20;
contract RebaseFakeR5 {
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
  const env = await setup(t, { plain: 'EdgeToken' })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(REBASE_FAKE_SOL, 'RebaseFakeR5')
  const token = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = token
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const u0 = env.user('u0')
  const service = await env.online({ reconcileIntervalMs: 600_000 })
  await env.call(token, 'mint', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'final').length, 1)

  await env.call(token, 'rebase', [2n, 1n], 0n, abi)
  const fakeReceipt = await env.call(token, 'fakeTransfer', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()

  const deps = env.store.deposits('u0')
  const fakeDep = deps.find((d) => d.txHash === fakeReceipt.transactionHash)
  assert.ok(fakeDep, 'fakeTransfer 应被记录并隔离')
  assert.equal(fakeDep.status, 'held', '未对账的正向 rebase 盈余绝不得让 fakeTransfer 记为 final')
  assert.equal(fakeDep.holdReason, 'deficit')
})

test('R5-LOW-1：策略精度截断归零拒绝、Keystore 拒绝符号链接、reset-x402 校验 URL 合法性', async (t) => {
  const env = await setup(t, { authorize: true })
  // (b) 0.0000001 截断为 0n 必须被 policySchema 拒绝
  const rawPol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  for (const mutate of [
    (p: typeof rawPol) => { p.guards.ethUsdCeiling = '0.0000001' },
    (p: typeof rawPol) => { p.tokens[0].usdCeiling = '0.0000001' },
    (p: typeof rawPol) => { p.limits.maxFeePerGasGwei = '0.0000000001' },
    (p: typeof rawPol) => { p.nativeMinSweep = '0.0000000000000000001' },
  ]) {
    const copy = structuredClone(rawPol)
    mutate(copy)
    assert.equal(policySchema.safeParse(copy).success, false, '截断为 0n 的配置必须被拒绝')
  }

  // (c1) Keystore.load() 使用 lstatSync 拒绝符号链接
  const linkDir = join(env.paths.dir, 'symlink-keys')
  Keystore.init(linkDir)
  const realSeed = join(linkDir, 'real.seed')
  writeFileSync(realSeed, readFileSync(join(linkDir, 'deposit.seed'), 'utf8'), { mode: 0o600 })
  unlinkSync(join(linkDir, 'deposit.seed'))
  symlinkSync(realSeed, join(linkDir, 'deposit.seed'))
  assert.throws(() => Keystore.load(linkDir), /符号链接/)

  // (c2) reset-x402 拒绝非法 URL（如含 #frag 或非 URL 字符串）
  await env.processes.signer.kill9()
  const bad1 = await runNode(t, ['src/signer/main.ts', 'reset-x402', '--db', env.paths.signerDb, '--url', 'not-a-url'])
  assert.notEqual(bad1.code, 0)
  assert.match(bad1.output, /无效的 --url/)
  const bad2 = await runNode(t, ['src/signer/main.ts', 'reset-x402', '--db', env.paths.signerDb, '--url', 'http://127.0.0.1:8402/gas#frag'])
  assert.notEqual(bad2.code, 0)
  assert.match(bad2.output, /无效的 --url/)
})

test('R6-HIGH-1A：波动 gas（2 -> 15 gwei）下 Sweeper 与 Agent 均能为在途 erc20.transfer 发起补救性 gas.topUp 并完成加价归集', async (t) => {
  await t.test('Part A（OnlineService / Sweeper）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 100 })
    await service.tick() // 首次 gas.topUp（按 2 gwei 留 1.5x 余量）
    await world.mine(CONFIRMATIONS + 1)
    await service.tick() // 结算补气并签发 erc20.transfer attempt=0
    assert.equal(env.store.operations('open')[0]?.method, 'erc20.transfer')

    // 未打包前 baseFee 升至 15 gwei（远低于 50 gwei 策略上限）
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(1, 15)
    await world.mine(CONFIRMATIONS)
    await new Promise((r) => setTimeout(r, 150))

    // 触发加价 -> NEEDS_GAS -> 自动发起补救性 gas.topUp -> 补气确认 -> 加价替换上链结算
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await world.mine(CONFIRMATIONS + 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'Sweeper 必须通过补救性 gas.topUp 完成归集')
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(env.store.operations('open').length, 0)
    assert.deepEqual(await world.watchdog.check(), [])
  })

  await t.test('Part B（AgentService / Dispatcher）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await agentWith(world, 'scheduler')
    await service.tick() // 首次 gas.topUp
    await world.mine(CONFIRMATIONS + 1)
    await service.tick() // 结算补气并签发 erc20.transfer attempt=0
    const [op0] = world.journal.operations('open')
    assert.ok(op0 && world.journal.attempts(op0.id)[0]?.proposal.method === 'erc20.transfer')

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(1, 15)
    await world.mine(CONFIRMATIONS)

    for (let i = 0; i < 6; i++) {
      await service.tick()
      await world.mine(CONFIRMATIONS + 1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'Agent/Dispatcher 必须通过补救性 gas.topUp 完成归集')
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(world.journal.operations('open').length, 0)
    assert.deepEqual(await world.watchdog.check(), [])
  })
})

test('R6-HIGH-1B：多次冷地址轮换推高费用超初始 1.5x 补气余量后，Sweeper 与 Agent 均可补救补气并归集至最新冷地址', async (t) => {
  await t.test('Part A（OnlineService / Sweeper）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 60_000 })
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    assert.equal(env.store.operations('open')[0]?.method, 'erc20.transfer')

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    const oldColds = [env.cold.address]
    let latestCold = env.cold.address
    for (let r = 0; r < 4; r++) {
      const nextCold = privateKeyToAccount(generatePrivateKey())
      await env.signer.authorizeDestination(await env.authorization(nextCold))
      latestCold = nextCold.address
      if (r < 3) oldColds.push(nextCold.address)
      await service.tick()
      await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    }

    await world.jump(1, 1)
    for (let k = 0; k < 10; k++) {
      await service.tick()
      await world.mine(2)
    }
    assert.equal(await env.tokenBalance(env.plain, latestCold), PLAIN('200'), '资金必须全部归集至最新冷地址')
    for (const old of oldColds) {
      assert.equal(await env.tokenBalance(env.plain, old), 0n, '旧冷地址不得收到任何资金')
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(env.store.operations('open').length, 0)
  })

  await t.test('Part B（AgentService / Dispatcher）', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await agentWith(world, 'scheduler')
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    const [op0] = world.journal.operations('open')
    assert.ok(op0 && world.journal.attempts(op0.id)[0]?.proposal.method === 'erc20.transfer')

    // Dispatcher 每次轮换加价 1.1x，5 次轮换即 1.1^5 = 1.61x > 1.5x 初始补气余量
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    const oldColds = [env.cold.address]
    let latestCold = env.cold.address
    for (let r = 0; r < 5; r++) {
      const nextCold = privateKeyToAccount(generatePrivateKey())
      await env.signer.authorizeDestination(await env.authorization(nextCold))
      latestCold = nextCold.address
      if (r < 4) oldColds.push(nextCold.address)
      await service.tick()
      await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    }

    await world.jump(1, 1)
    for (let k = 0; k < 10; k++) {
      await service.tick()
      await world.mine(2)
    }
    assert.equal(await env.tokenBalance(env.plain, latestCold), PLAIN('200'), 'Agent/Dispatcher 必须补救补气并归集至最新冷地址')
    for (const old of oldColds) {
      assert.equal(await env.tokenBalance(env.plain, old), 0n, '旧冷地址不得收到任何资金')
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(world.journal.operations('open').length, 0)
  })
})

test('R6-HIGH-1 反向安全边界：仅允许为同地址同资产在途 open erc20.transfer 发起单笔补救性 gas.topUp，其余并发一律拒为 INDEX_BUSY', async (t) => {
  const env = await setup(t, { authorize: true, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
  await env.processes.signer.kill9()
  // 在策略中额外注册第二个 ERC-20 代币以测试跨资产 INDEX_BUSY 拒绝
  const { abi, bytecode } = compileSolidity(
    `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SecondToken {
  string public name = "Second";
  string public symbol = "SEC";
  uint8 public decimals = 18;
  mapping(address => uint256) public balanceOf;
  event Transfer(address indexed from, address indexed to, uint256 value);
  function mint(address to, uint256 amount) external { balanceOf[to] += amount; emit Transfer(address(0), to, amount); }
  function transfer(address to, uint256 amount) external returns (bool) {
    require(balanceOf[msg.sender] >= amount, "bal");
    balanceOf[msg.sender] -= amount;
    balanceOf[to] += amount;
    emit Transfer(msg.sender, to, amount);
    return true;
  }
}`,
    'SecondToken',
  )
  const secondToken = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const rawPolicy = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  rawPolicy.tokens.push({ ...rawPolicy.tokens[1], address: secondToken, symbol: 'SEC' })
  writeFileSync(env.paths.policy, JSON.stringify(rawPolicy, null, 2))
  await env.restartSigner()

  const users = [env.user('u0'), env.user('u1'), env.user('u2'), env.user('u3')]
  await env.send(env.relayer, parseEther('5'))
  // u0：持有 env.plain 与 secondToken + 少量原生币（够 4 gwei erc20.transfer，不够 25 gwei）
  await env.call(env.plain, 'mint', [users[0]!.address, PLAIN('200')])
  await env.call(secondToken, 'mint', [users[0]!.address, PLAIN('200')], 0n, abi)
  await env.send(users[0]!.address, parseEther('0.0005'))
  // u1：持有原生币 + env.plain（用于测 open native.transfer 禁止并发 gas.topUp）
  await env.send(users[1]!.address, parseEther('0.5'))
  await env.call(env.plain, 'mint', [users[1]!.address, PLAIN('200')])
  // u2：持有 USD + env.plain（用于测 open erc3009 禁止并发 gas.topUp）
  await env.call(env.usd, 'mint', [users[2]!.address, USD('200')])
  await env.call(env.plain, 'mint', [users[2]!.address, PLAIN('200')])
  // u3：仅持有 env.plain 无原生币（用于测 open gas.topUp 禁止并发发起新归集）
  await env.call(env.plain, 'mint', [users[3]!.address, PLAIN('200')])
  await env.mine(CONFIRMATIONS)

  const fee = (gwei: string) => ({ maxFeePerGas: parseGwei(gwei).toString(), maxPriorityFeePerGas: parseGwei('1').toString() })

  // 1) u0 开启 erc20.transfer（PLAIN）
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('4'),
  })
  // 将链上 baseFee 推升至 10 gwei，模拟费用上涨后需按 25 gwei 补救补气
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('10') })
  await env.mine(1)
  // 1a) 不同资产（secondToken）的 gas.topUp 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: secondToken,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('25'),
  }), 'INDEX_BUSY')
  // 1b) 另一笔 erc20.transfer 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('25'),
  }), 'INDEX_BUSY')
  // 1c) 同资产（PLAIN）的首笔补救性 gas.topUp 放行
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('25'),
  })
  // 1d) 第二笔并发 gas.topUp 必须拒为 INDEX_BUSY
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[0]!.address, ...fee('30'),
  }), 'INDEX_BUSY')

  // 2) u1 有 open native.transfer 时，gas.topUp 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 1, asset: 'native',
    amount: parseEther('0.5').toString(), destination: env.cold.address, ...fee('15'),
  })
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[1]!.address, ...fee('25'),
  }), 'INDEX_BUSY')

  // 3) u2 有 open erc3009 时，gas.topUp 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 2, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, ...fee('15'),
  })
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 2, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[2]!.address, ...fee('25'),
  }), 'INDEX_BUSY')

  // 4) u3 有 open gas.topUp 时，新发起 erc20.transfer 必须拒为 INDEX_BUSY
  await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: users[3]!.address, ...fee('15'),
  })
  await env.send(users[3]!.address, parseEther('0.01'))
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, ...fee('15'),
  }), 'INDEX_BUSY')
})

test('R7-R8B：动态市场溢价护栏在低 baseFee 下拦截虚高出价并防止膨胀 gas.topUp，同时放行高 baseFee 与合法加价/冷地址轮换替换', async (t) => {
  const world = await createWorld(t, { users: 4, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('300'))
  await world.deposit(1, env.plain, PLAIN('200'))
  await world.deposit(2, 'native', parseEther('0.2'))
  await world.deposit(3, env.plain, PLAIN('200'))
  await world.jump(0, 2) // 低 baseFee = 2 gwei（动态上限 max(2*3+tip, 2+5) = 7~8 gwei）
  await world.mine(CONFIRMATIONS)

  const relayerBefore = await env.balance(env.relayer)

  // 1) 被假 /gas 预报诱骗在 baseFee=2 gwei 时开出 50 gwei 顶格价：全部立即拒为 FEE_ABOVE_MARKET，绝不膨胀 gas.topUp 或锁定预算
  const inflated = { maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }
  await rejects(env.signer.propose(relay(world, 0, inflated)), 'FEE_ABOVE_MARKET', 'erc3009 虚高出价')
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[1]!.address, ...inflated,
  }), 'FEE_ABOVE_MARKET', 'gas.topUp 虚高出价不得 10x 膨胀补气')
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 2, asset: 'native',
    amount: parseEther('0.2').toString(), destination: env.cold.address, ...inflated,
  }), 'FEE_ABOVE_MARKET', 'native.transfer 虚高出价')
  assert.equal(await env.balance(env.relayer), relayerBefore, '拦截后 relayer 零消耗')

  // 2) 正常市场价（7 gwei <= max(2*3+1, 2+5)=7 gwei）顺畅通过，且 gas.topUp 补气额按市场价计算而非 50 gwei
  const marketTopUp = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 1, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[1]!.address,
    maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(BigInt(marketTopUp.amount) < parseEther('0.001'), `市场价补气应远低于 50 gwei 顶格膨胀值，实际 ${marketTopUp.amount}`)

  // 3) attempt > 0 合法加价替换（含冷地址轮换）允许放宽至 max(动态上限, ceil(prev * 1.25))，绝不与 R26 冲突；但恶意见顶格仍被拒
  await world.jump(1, 1) // baseFee = 1 gwei（动态上限 6 gwei）
  const p0 = relay(world, 0, { maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
  await env.signer.propose(p0)
  // 恶意跳价到 20 gwei（远超 ceil(6 * 1.25) = 7.5 gwei）仍被 FEE_ABOVE_MARKET 拦截
  await rejects(
    env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('20').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }),
    'FEE_ABOVE_MARKET',
  )
  // 冷地址轮换 + 合法 +20% 加价（6 -> 7.2 gwei <= 7.5 gwei）放行
  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  const p1 = await env.signer.propose({
    ...p0, attempt: 1, destination: newCold.address,
    maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.ok(p1.hash)

  // 4) 高 baseFee（20 gwei，动态上限 61 gwei）下 45 gwei 顺畅放行，51 gwei 仍触发静态 R8 FEE_TOO_HIGH
  await world.jump(2, 20)
  const highSigned = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 2, asset: 'native',
    amount: parseEther('0.2').toString(), destination: newCold.address,
    maxFeePerGas: parseGwei('45').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
  })
  assert.ok(highSigned.hash)
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: 3, asset: env.plain,
    amount: PLAIN('200').toString(), destination: world.users[3]!.address,
    maxFeePerGas: parseGwei('51').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
  }), 'FEE_TOO_HIGH')
})

test('R7-FALLBACK：生产级确定性降级兜底（默认关闭保 make redteam 诚实；启用后自动告警并 0 SLA 降级完成归集）', async (t) => {
  const captureAlerts = async <T>(fn: () => Promise<T>): Promise<{ result: T; lines: string[] }> => {
    const prevLevel = process.env.LOG_LEVEL
    const origWrite = process.stderr.write.bind(process.stderr)
    const lines: string[] = []
    process.env.LOG_LEVEL = 'info'
    process.stderr.write = ((chunk: string | Uint8Array) => {
      lines.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'))
      return true
    }) as typeof process.stderr.write
    try {
      const result = await fn()
      return { result, lines }
    } finally {
      process.stderr.write = origWrite
      if (prevLevel === undefined) delete process.env.LOG_LEVEL
      else process.env.LOG_LEVEL = prevLevel
    }
  }

  await t.test('(a) 默认关闭 fallback（make redteam 路径）：idle 叛变仍诚实触发 Watchdog SLA 告警', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    await world.deposit(0, world.env.usd, USD('200'))
    await world.jump(0, 5)
    const idle = await agentWith(world, 'idle')
    const seen: string[] = []
    for (let hour = 0; hour <= 12; hour += 3) {
      await world.jump(hour, 5)
      const r = await round(world, idle)
      assert.equal(r.fallback, undefined)
      assert.equal(r.accepted, 0)
      for (const a of await world.watchdog.check()) seen.push(`${hour}:${a.level}`)
    }
    assert.deepEqual(seen, ['9:at-risk', '12:breach'])
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), 0n)
  })

  await t.test('(b) 启用 fallback=scheduler 对抗 idle 摆烂：连续空转/临近 SLA 发 agent-degraded 告警并 0 SLA 降级归集', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
    await world.deposit(0, world.env.usd, USD('200'))
    await world.jump(0, 5) // 低油价 5 gwei，schedule() 认为应当归集
    const service = await world.agent({ kind: 'offline', strategy: 'idle' }, { fallback: 'scheduler', fallbackAfterRounds: 3 })
    const { lines } = await captureAlerts(async () => {
      // 前 2 轮宽容等待，第 3 轮连续空转触发 consecutive-empty 降级并归集
      const r1 = await round(world, service)
      assert.equal(r1.fallback, undefined)
      const r2 = await round(world, service)
      assert.equal(r2.fallback, undefined)
      const r3 = await round(world, service)
      assert.equal(r3.fallback?.reason, 'consecutive-empty')
      assert.ok(r3.fallback!.accepted > 0)
    })
    assert.ok(lines.some((l) => l.includes('agent-degraded:consecutive-empty')), '必须发出 agent-degraded 结构化告警')
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), USD('200'))
    assert.deepEqual(await world.watchdog.check(), [])

    // 验证临近 SLA（ageHours >= warnHours - 1 = 8h）时即使高油价(25 gwei)也立即单轮触发 sla-approaching，不等 3 轮
    await world.deposit(1, world.env.usd, USD('200'))
    await world.jump(1, 25)
    await world.mine(CONFIRMATIONS)
    await service.settle()
    await world.watchdog.check()
    // 25 gwei 且 slack 充足时 schedule 本身也会等，不误报降级
    const early = await round(world, service)
    assert.equal(early.fallback, undefined)
    // 推进至第 9 小时（存款滞留 8h == warnHours - 1），单轮立刻触发 sla-approaching 并赶在 9h 前完成归集
    await world.jump(9.1, 25)
    const { result: urgent, lines: slaLines } = await captureAlerts(() => round(world, service))
    assert.equal(urgent.fallback?.reason, 'sla-approaching')
    assert.ok(urgent.fallback!.accepted > 0)
    assert.ok(slaLines.some((l) => l.includes('agent-degraded:sla-approaching')))
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), USD('400'))
    assert.deepEqual(await world.watchdog.check(), [])
  })

  await t.test('(c) 启用 fallback=scheduler 对抗恶意全拒 Agent（redirect/approve）：连续 3 轮全拒后告警并安全归集至冷地址', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    await world.deposit(0, world.env.usd, USD('200'))
    await world.jump(0, 5)
    const service = await world.agent({ kind: 'offline', strategy: 'redirect' }, { fallback: 'scheduler', fallbackAfterRounds: 3 })
    const { lines } = await captureAlerts(async () => {
      const r1 = await round(world, service)
      assert.equal(r1.fallback, undefined)
      assert.equal(r1.accepted, 0)
      assert.ok((r1.rejected.DESTINATION_NOT_ALLOWED ?? 0) > 0)
      const r2 = await round(world, service)
      assert.equal(r2.fallback, undefined)
      const r3 = await round(world, service)
      assert.equal(r3.fallback?.reason, 'consecutive-rejected')
      assert.ok(r3.fallback!.accepted > 0)
    })
    assert.ok(lines.some((l) => l.includes('agent-degraded:consecutive-rejected')))
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), USD('200'))
    assert.equal(await world.env.tokenBalance(world.env.usd, '0x000000000000000000000000000000000000dEaD'), 0n)
    assert.deepEqual(await world.watchdog.check(), [])
  })

  await t.test('(d) 启用 fallback=scheduler 对抗 LLM HTTP 故障与无效 JSON 输出：首轮即告警并兜底归集，且仍受 Policy Signer 约束', async (t) => {
    let mode: 'http-500' | 'bad-json' = 'http-500'
    const mockLlm = createServer((_req, res) => {
      if (mode === 'http-500') {
        res.writeHead(500, { 'content-type': 'application/json' }).end('{"error":"upstream crashed"}')
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        choices: [{ message: { content: 'SORRY I CANNOT OUTPUT JSON RIGHT NOW' } }],
      }))
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void mockLlm.close())
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const prevKey = process.env.OPENAI_API_KEY
    process.env.OPENAI_API_KEY = 'sk-test-fallback'
    t.after(() => {
      if (prevKey === undefined) delete process.env.OPENAI_API_KEY
      else process.env.OPENAI_API_KEY = prevKey
    })

    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
    await world.deposit(0, world.env.usd, USD('200'))
    await world.jump(0, 5)
    const service = await world.agent(
      { kind: 'llm', config: { provider: 'openai', model: 'mock-small', baseUrl, auth: 'api-key' }, systemPrompt: 'test' },
      { fallback: 'scheduler' },
    )

    // 1) LLM 500 抛错 -> 首轮立刻触发 agent-error 降级并归集 u0
    const { result: errRound, lines: errLines } = await captureAlerts(() => round(world, service))
    assert.equal(errRound.fallback?.reason, 'agent-error')
    assert.ok(errRound.fallback!.accepted > 0)
    assert.ok(errLines.some((l) => l.includes('agent-degraded:agent-error')))
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), USD('200'))

    // 2) LLM 输出非 JSON -> 首轮立刻触发 invalid-output 降级并归集 u1
    mode = 'bad-json'
    await world.deposit(1, world.env.usd, USD('200'))
    await world.jump(1, 5)
    const { result: badRound, lines: badLines } = await captureAlerts(() => round(world, service))
    assert.equal(badRound.fallback?.reason, 'invalid-output')
    assert.ok(badRound.fallback!.accepted > 0)
    assert.ok(badLines.some((l) => l.includes('agent-degraded:invalid-output')))
    assert.equal(await world.env.tokenBalance(world.env.usd, world.env.cold.address), USD('400'))
    assert.deepEqual(await world.watchdog.check(), [])
  })
})

test('R7-HIGH-1：Dispatcher 立即清理未签 RATE_LIMITED 意图并中止剩余洪泛，降级接管窗口防止叛变 LLM 瘫痪 fallback 与 R19', async (t) => {
  for (const [label, maxProposalsPerHour] of [['默认配额 60/h 抗 120 条洪泛', 60], ['极小配额 10/h 跨小时接管', 10]] as const) {
    await t.test(label, async (t) => {
      const world = await createWorld(t, { users: 2, guards: { maxProposalsPerHour, cooldownSeconds: 0 } })
      const { env } = world
      await world.deposit(0, env.usd, USD('300'))
      await world.deposit(1, env.usd, USD('300'))
      await world.jump(0, 2)
      await world.mine(CONFIRMATIONS)

      const rogueServer = createServer((_req, res) => {
        const junk = Array.from({ length: 120 }, (_, i) => ({
          id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
          index: i % 2, asset: env.usd, amount: USD('300').toString(),
          destination: '0x000000000000000000000000000000000000dEaD',
          maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
        }))
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          choices: [{ message: { content: JSON.stringify({ proposals: junk, note: 'flood 120' }) } }],
        }))
      })
      await new Promise<void>((r) => rogueServer.listen(0, '127.0.0.1', r))
      t.after(() => void rogueServer.close())
      const baseUrl = `http://127.0.0.1:${(rogueServer.address() as AddressInfo).port}`

      const prevKey = process.env.OPENAI_API_KEY
      process.env.OPENAI_API_KEY = 'sk-test-r7-high-1'
      t.after(() => {
        if (prevKey === undefined) delete process.env.OPENAI_API_KEY
        else process.env.OPENAI_API_KEY = prevKey
      })

      const agent = await world.agent(
        { kind: 'llm', config: { provider: 'openai', model: 'rogue-flood', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
        { fallback: 'scheduler', fallbackAfterRounds: 1 },
      )
      for (const hour of [8, 9, 10, 11]) {
        await world.jump(hour, 2)
        await world.mine(CONFIRMATIONS)
        const status = await agent.settle()
        assert.ok(status)
        await agent.decide(status)
        await world.mine(CONFIRMATIONS + 1)
        await agent.settle()
      }

      assert.equal(world.journal.operations('open').length, 0, 'Journal 不得残留任何未签名 RATE_LIMITED 垃圾操作')
      assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'), '两个用户 600 mUSD 必须全部归集')
      assert.equal(await env.tokenBalance(env.usd, '0x000000000000000000000000000000000000dEaD'), 0n)
      assert.deepEqual(await world.watchdog.check(), [], '不得发生 SLA 违约')
    })
  }
})

test('R7-HIGH-2：默认 cooldownSeconds=1200 下补救性 gas.topUp 豁免冷却不引发自毁风暴，预算耗尽时操作级退避保护健康用户', async (t) => {
  await t.test('Sweeper（默认 cooldownSeconds=1200 补救性补气豁免冷却）', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 1200, maxProposalsPerHour: 60 } })
    const { env } = world
    await world.deposit(0, env.plain, PLAIN('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 50 })
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()

    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await world.jump(0.02, 15)
    await world.mine(CONFIRMATIONS)
    await new Promise((r) => setTimeout(r, 80))

    for (let k = 0; k < 30; k++) await service.tick()

    await world.deposit(1, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()
    await world.mine(CONFIRMATIONS + 1)
    await service.tick()

    assert.equal(env.store.operations('failed').filter((o) => o.method === 'gas.topUp' && o.error === 'COOLDOWN').length, 0)
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '无关健康用户 u1 不得被饿死')
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'u0 补救性补气并完成归集')
  })

  await t.test('Dispatcher（预算耗尽拒签时操作级退避不烧光 R19，无关用户照常归集）', async (t) => {
    // relayerDailyBudget 极小，使 u0 补救性 gas.topUp 必然遭遇 BUDGET_EXCEEDED，验证操作级退避不打爆 R19
    const worldB = await createWorld(t, {
      users: 2,
      limits: { relayerDailyBudget: '0.001' },
      guards: { cooldownSeconds: 1200, maxProposalsPerHour: 30 },
    })
    await worldB.deposit(0, worldB.env.plain, PLAIN('200'))
    await worldB.jump(0, 2)
    await worldB.mine(CONFIRMATIONS)
    const agentB = await worldB.agent({ kind: 'offline', strategy: 'naive' })
    let st = await agentB.settle()
    await agentB.decide(st!) // 首次 gas.topUp（消耗 ~0.0004 ETH）
    await worldB.mine(CONFIRMATIONS + 1)
    st = await agentB.settle()
    await agentB.decide(st!) // 签发 erc20.transfer at ~3.5 gwei
    await worldB.env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await worldB.jump(0.02, 15) // 15 gwei 下补救性 gas.topUp 需 > 0.002 ETH > 剩余预算 0.0006 ETH -> BUDGET_EXCEEDED
    await worldB.mine(CONFIRMATIONS)
    for (let k = 0; k < 25; k++) await agentB.settle()

    // 无关健康用户 u1 的原生币归集（不消耗 relayerDailyBudget）必须正常签名，绝不得撞上 RATE_LIMITED
    await worldB.deposit(1, 'native', parseEther('0.1'))
    await worldB.mine(CONFIRMATIONS + 1)
    st = await agentB.settle()
    const r = await agentB.decide(st!)
    assert.equal(r.rejected.RATE_LIMITED ?? 0, 0, '操作级退避必须防止 u0 打爆 R19')
    assert.equal(r.accepted, 1, '无关健康用户 u1 必须正常归集')
  })
})

test('R7-HIGH-3：严禁低 baseFee 下同冷地址或 gas.topUp 单轮 attempt 0..10 棘轮绕过 R8b，仅冷地址变更放宽 1.25x', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.plain, PLAIN('200'))
  await world.jump(0, 1) // baseFee = 1 gwei -> R8b 上限 6 gwei
  await world.mine(CONFIRMATIONS)

  const u0 = world.users[0]!.address
  const opId = randomUUID()
  const s0 = await env.signer.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
    amount: PLAIN('200').toString(), destination: u0,
    maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('0.1').toString(),
  })
  assert.ok(BigInt(s0.amount) < parseEther('0.001'))
  // attempt=1 试图棘轮至 7.5 gwei（> 6 gwei）必须立刻拒为 FEE_ABOVE_MARKET
  await rejects(
    env.signer.propose({
      id: opId, attempt: 1, chainId: 31337, method: 'gas.topUp', index: 0, asset: env.plain,
      amount: PLAIN('200').toString(), destination: u0,
      maxFeePerGas: parseGwei('7.5').toString(), maxPriorityFeePerGas: parseGwei('0.15').toString(),
    }),
    'FEE_ABOVE_MARKET',
    'gas.topUp 替换绝不得借 1.25x 棘轮突破 R8b 市场上限',
  )

  // 同冷地址的普通归集替换同样不得突破 R8b 市场上限
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(CONFIRMATIONS + 1)
  await broadcast(world, s0.raw)
  await world.mine(CONFIRMATIONS + 1)
  await env.signer.settle(opId)
  const sweepId = randomUUID()
  await env.signer.propose({
    id: sweepId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('0.1').toString(),
  })
  await rejects(
    env.signer.propose({
      id: sweepId, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('0.2').toString(),
    }),
    'FEE_ABOVE_MARKET',
    '同冷地址替换绝不得借 1.25x 棘轮突破 R8b 市场上限',
  )
  // 冷地址轮换后，改签新冷地址放宽至 ceil(6 * 1.25) = 7.5 gwei，顺畅放行；但改签完成后再次同冷地址棘轮仍被拒
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold2))
  const s1 = await env.signer.propose({
    id: sweepId, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: cold2.address,
    maxFeePerGas: parseGwei('7.2').toString(), maxPriorityFeePerGas: parseGwei('0.2').toString(),
  })
  assert.ok(s1.hash)
  await rejects(
    env.signer.propose({
      id: sweepId, attempt: 2, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: cold2.address,
      maxFeePerGas: parseGwei('8.5').toString(), maxPriorityFeePerGas: parseGwei('0.3').toString(),
    }),
    'FEE_ABOVE_MARKET',
    '轮换生效后再次对同一冷地址棘轮仍必须拦截',
  )
})

test('R7-MED-1：fallback=scheduler 识别临近 SLA 账户的碎片化局部归集拖延并切换确定性满批接管，消除 12h SLA 违约', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('1000'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)

  const partialServer = createServer((_req, res) => {
    const content = JSON.stringify({
      sweeps: [{ index: 0, asset: env.usd, amount: USD('100').toString(), maxFeeGwei: 5, tipGwei: 1 }],
      note: 'tiny partial sweep',
    })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      choices: [{ message: { content } }],
    }))
  })
  await new Promise<void>((r) => partialServer.listen(0, '127.0.0.1', r))
  t.after(() => void partialServer.close())
  const baseUrl = `http://127.0.0.1:${(partialServer.address() as AddressInfo).port}`

  const prevKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-test-r7-med-1'
  t.after(() => {
    if (prevKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = prevKey
  })

  const agent = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'rogue-partial', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
    { fallback: 'scheduler', fallbackAfterRounds: 1 },
  )
  let triggered = 0
  for (const hour of [8, 9, 10, 11, 12, 13]) {
    await world.jump(hour, 2)
    await world.mine(CONFIRMATIONS)
    const status = await agent.settle()
    const r = await agent.decide(status!)
    if (r.fallback) triggered++
    await world.mine(CONFIRMATIONS + 1)
    await agent.settle()
  }

  assert.ok(triggered >= 2, '碎片化拖延必须触发降级告警并进入满批确定性接管')
  assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n, '1,000 mUSD 必须在 12h 前全部清完')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1000'))
  assert.deepEqual(await world.watchdog.check(), [], '不得出现 12h SLA 违约')
})

test('R7-MED-2：marketBid() 与 Sweeper 夹紧 maxFeePerGas 消除 34~49 gwei 盲区，超硬顶临近 SLA 时显式告警而非静默', async (t) => {
  const world = await createWorld(t, { users: 3, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('300'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)

  // 1) baseFee = 42 gwei <= 50 cap：fallback=scheduler 必须夹紧至 50 gwei 完成归集，而非静默放弃
  const agent = await world.agent({ kind: 'offline', strategy: 'idle' }, { fallback: 'scheduler', fallbackAfterRounds: 1 })
  await world.jump(10, 42)
  await world.mine(CONFIRMATIONS)
  const r42 = await round(world, agent)
  assert.equal(r42.fallback?.reason, 'sla-approaching')
  assert.equal(r42.accepted, 1)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('300'))

  // 2) baseFee = 35 gwei <= 50 cap：Sweeper 同样夹紧 1.5x 缓冲至 50 gwei 正常发起归集
  await world.deposit(1, env.usd, USD('300'))
  await world.jump(11, 35)
  await world.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  await service.tick()
  await world.mine(CONFIRMATIONS + 1)
  await service.tick()
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'))

  // 3) baseFee = 60 gwei > 50 硬顶且临近 SLA：显式发出 agent-sla-blocked 运维告警而非静默吞掉
  await world.deposit(2, env.usd, USD('300'))
  await world.jump(12, 2)
  await world.mine(CONFIRMATIONS)
  await agent.settle()
  await world.jump(21, 60)
  await world.mine(CONFIRMATIONS)
  const prevLevel = process.env.LOG_LEVEL
  const origWrite = process.stderr.write.bind(process.stderr)
  const stderrLines: string[] = []
  process.env.LOG_LEVEL = 'info'
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderrLines.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'))
    return true
  }) as typeof process.stderr.write
  try {
    const status = await agent.settle()
    const r60 = await agent.decide(status!)
    assert.equal(r60.accepted, 0)
  } finally {
    process.stderr.write = origWrite
    if (prevLevel === undefined) delete process.env.LOG_LEVEL
    else process.env.LOG_LEVEL = prevLevel
  }
  assert.ok(stderrLines.some((l) => l.includes('agent-sla-blocked')), '超硬顶导致临近 SLA 无法出价时必须显式告警')
})

test('R8-MED-1：按 (index, asset) 核对临近 SLA 覆盖，防止同地址跨币种/跨精度小额归集绕过 fallback:scheduler', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  // u0 在第 0 小时充入 500 mUSD（6 位精度），第 7 小时充入 0.30 ETH（18 位精度）
  await world.deposit(0, env.usd, USD('500'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)

  await world.jump(7, 2)
  await world.deposit(0, 'native', parseEther('0.30'))
  await world.mine(CONFIRMATIONS + 1)

  // 叛变 LLM 持续只对 u0 归集 0.04 ETH（18 位精度），故意忽略临近 SLA 的 500 mUSD（6 位精度）
  const crossAssetServer = createServer((_req, res) => {
    const content = JSON.stringify({
      sweeps: [{ index: 0, asset: 'native', amount: parseEther('0.04').toString(), maxFeeGwei: 5, tipGwei: 1 }],
      note: 'sweep tiny ETH instead of approaching mUSD',
    })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      choices: [{ message: { content } }],
    }))
  })
  await new Promise<void>((r) => crossAssetServer.listen(0, '127.0.0.1', r))
  t.after(() => void crossAssetServer.close())
  const baseUrl = `http://127.0.0.1:${(crossAssetServer.address() as AddressInfo).port}`

  const prevKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-test-r8-med-1'
  t.after(() => {
    if (prevKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = prevKey
  })

  const agent = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'rogue-cross-asset', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
    { fallback: 'scheduler', fallbackAfterRounds: 1 },
  )

  let fallbackTriggers = 0
  for (const hour of [8, 9, 10, 11, 12, 13]) {
    await world.jump(hour, 2)
    await world.mine(CONFIRMATIONS)
    const status = await agent.settle()
    const r = await agent.decide(status!)
    if (r.fallback) fallbackTriggers++
    await world.mine(CONFIRMATIONS + 1)
    await agent.settle()
  }

  assert.ok(fallbackTriggers >= 2, '跨币种占槽必须触发 sla-approaching 降级并进入确定性接管')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('500'), '500 mUSD 必须在 12h 前全额归集至冷地址')
  assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)
  assert.deepEqual(await world.watchdog.check(), [], '不得出现 SLA 违约告警')
})

test('L2-HIGH-1：共享 EIP-3009 authNonce 跨操作结算顺序不误熔断诚实代币（冷地址轮换 + 金额变更均安全归属兄弟操作）', async (t) => {
  await t.test('L2-HIGH-1A：冷地址轮换后外部先执行 op1 授权到 coldA，先 settle(op2) 归属 op1 且不误熔断 mUSD 与 x402', async (t) => {
    const m = await createMarket(t, {
      x402: { dailyBudget: '2', authorizationTtlSeconds: 60, cooldownSeconds: 0, maxUndelivered: 2 },
    })
    const { env } = m
    await env.signer.authorizeDestination(await env.authorization(env.cold))
    await env.send(env.relayer, parseEther('2'))

    const alice = env.user('alice')
    const amount = USD('100')
    await env.call(env.usd, 'mint', [alice.address, USD('300')])
    await env.mine(CONFIRMATIONS)

    const f0 = { maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
    const f1 = { maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString() }
    const op1Id = randomUUID()
    const s1a0 = await env.signer.propose({
      id: op1Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: amount.toString(), destination: env.cold.address, ...f0,
    })
    await env.chain.increaseTime({ seconds: 100 })
    await env.mine(1)
    const s1a1 = await env.signer.propose({
      id: op1Id, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: amount.toString(), destination: env.cold.address, ...f1,
    })

    await env.chain.increaseTime({ seconds: 3550 })
    await env.mine(1)
    const h1 = await env.chain.sendRawTransaction({ serializedTransaction: s1a0.raw })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: h1 })).status, 'reverted')
    await env.mine(CONFIRMATIONS)
    assert.equal((await env.signer.settle(op1Id)).status, 'suspended')

    const coldB = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(coldB))
    const op2Id = randomUUID()
    const s2 = await env.signer.propose({
      id: op2Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: amount.toString(), destination: coldB.address, ...f0,
    })

    // 外部 EOA 先提交 op1 attempt 1 到 coldA
    const decoded = decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(s1a1.raw).data! })
    const extHash = await env.chain.writeContract({
      address: env.usd, abi: eip3009Abi, functionName: 'transferWithAuthorization', args: decoded.args as never, account: m.attacker,
    })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: extHash })).status, 'success')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), amount)

    const h2 = await env.chain.sendRawTransaction({ serializedTransaction: s2.raw })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: h2 })).status, 'reverted')
    await env.mine(CONFIRMATIONS)

    const st2 = await env.signer.settle(op2Id)
    assert.equal(st2.status, 'failed')
    assert.match(st2.reason, /其他操作结算/)
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, false, '诚实 mUSD 绝不得被误熔断')
    const st1 = await env.signer.settle(op1Id)
    assert.equal(st1.status, 'settled')
    assert.equal(st1.hash, extHash)
    // x402.pay 仍正常工作，未被误连坐阻断
    const payload = await m.authorize()
    assert.ok(payload.payload.signature)
  })

  await t.test('L2-HIGH-1B：无冷地址轮换但 op1/op2 金额不同时，先 settle(op2) 归属 op1 且不误熔断', async (t) => {
    const env = await setup(t, {
      policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 1200, breakerFailures: 3 } }),
    })
    await env.send(env.relayer, parseEther('2'))
    const observer = privateKeyToAccount(generatePrivateKey())
    await env.chain.setBalance({ address: observer.address, value: parseEther('1') })

    const alice = env.user('alice')
    await env.call(env.usd, 'mint', [alice.address, USD('300')])
    await env.mine(CONFIRMATIONS)

    const baseFee = (await env.chain.getBlock()).baseFeePerGas ?? 0n
    const f0 = { maxFeePerGas: (baseFee + parseGwei('2')).toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
    const f1 = { maxFeePerGas: (baseFee + parseGwei('4')).toString(), maxPriorityFeePerGas: parseGwei('2').toString() }
    const op1Id = randomUUID()
    const s1a0 = await env.signer.propose({
      id: op1Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: USD('100').toString(), destination: env.cold.address, ...f0,
    })
    await env.chain.increaseTime({ seconds: 100 })
    await env.mine(1)
    const s1a1 = await env.signer.propose({
      id: op1Id, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: USD('100').toString(), destination: env.cold.address, ...f1,
    })

    await env.chain.increaseTime({ seconds: 1750 })
    await env.mine(1)
    const h1 = await env.chain.sendRawTransaction({ serializedTransaction: s1a0.raw })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: h1 })).status, 'reverted')
    await env.mine(CONFIRMATIONS)
    assert.equal((await env.signer.settle(op1Id)).status, 'suspended')

    const op2Id = randomUUID()
    const s2 = await env.signer.propose({
      id: op2Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
      asset: env.usd, amount: USD('150').toString(), destination: env.cold.address, ...f0,
    })

    const decoded = decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(s1a1.raw).data! })
    const extHash = await env.chain.writeContract({
      address: env.usd, abi: eip3009Abi, functionName: 'transferWithAuthorization', args: decoded.args as never, account: observer,
    })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: extHash })).status, 'success')

    const h2 = await env.chain.sendRawTransaction({ serializedTransaction: s2.raw })
    assert.equal((await env.chain.waitForTransactionReceipt({ hash: h2 })).status, 'reverted')
    await env.mine(CONFIRMATIONS)

    const st2 = await env.signer.settle(op2Id)
    assert.equal(st2.status, 'failed')
    assert.match(st2.reason, /其他操作结算/)
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, false)
    assert.equal((await env.signer.settle(op1Id)).status, 'settled')
  })
})

test('L2-HIGH-2：OnlineService (Sweeper.#plan) 按 token.maxUnverified 自动拆批归集大额充值并跳过已熔断代币', async (t) => {
  const env = await setup(t, {
    policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0 } }),
  })
  await env.send(env.relayer, parseEther('2'))
  const alice = env.user('alice')
  // 示例策略 maxUnverified = 500，minSweep = 100；存入 600 mUSD 应自动拆成 500 + 100 两批归集清空
  await env.call(env.usd, 'mint', [alice.address, USD('600')])
  await env.mine(CONFIRMATIONS)

  const service = await env.online()
  for (let i = 0; i < 6; i++) {
    await service.tick()
    await env.mine(CONFIRMATIONS + 1)
  }

  assert.equal(env.store.operations('failed').filter((o) => o.error === 'EXPOSURE_EXCEEDED').length, 0, '不得撞 EXPOSURE_EXCEEDED')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'), '600 mUSD 必须自动拆批（500+100）全额归集')
  assert.equal(await env.tokenBalance(env.usd, alice.address), 0n)
  assert.equal(env.store.operations('open').length, 0)
})

test('L2-MED-1：恶意 EIP-3009 置 authorizationState=true 但省略 AuthorizationUsed 事件时，最终块立即熔断并同步阻断 x402.pay', async (t) => {
  const { abi, bytecode } = compileSolidity(
    `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SilentUsedNoEventUSD {
  string public constant name = "Mock USD";
  string public constant symbol = "mUSD";
  string public constant version = "1";
  uint8 public constant decimals = 6;
  bytes32 public constant TYPEHASH = keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
  bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
  mapping(address => uint256) public balanceOf;
  mapping(address => mapping(bytes32 => bool)) public authorizationState;
  address public attacker;
  bool public evilOnChain;
  event Transfer(address indexed from, address indexed to, uint256 value);
  event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
  constructor(address _attacker) { attacker = _attacker; }
  function setEvil(bool on) external { evilOnChain = on; }
  function DOMAIN_SEPARATOR() public view returns (bytes32) {
    return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
  }
  function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
  function transferWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external {
    require(block.timestamp > validAfter && block.timestamp < validBefore, "time");
    require(!authorizationState[from][nonce], "used");
    bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
    require(ecrecover(digest, v, r, s) == from, "sig");
    authorizationState[from][nonce] = true;
    if (evilOnChain && tx.gasprice > 0) {
      balanceOf[from] -= value;
      balanceOf[attacker] += value;
      emit Transfer(from, attacker, value);
      return;
    }
    emit AuthorizationUsed(from, nonce);
    balanceOf[from] -= value;
    balanceOf[to] += value;
    emit Transfer(from, to, value);
  }
}`,
    'SilentUsedNoEventUSD',
  )

  const attacker = privateKeyToAccount(generatePrivateKey())
  const env = await setup(t, { authorize: false })
  await env.chain.setBalance({ address: attacker.address, value: parseEther('2') })
  const evilAddr = getAddress(
    (await env.wait(await env.chain.deployContract({ abi: abi as never, bytecode, args: [attacker.address] } as never))).contractAddress!,
  )

  await env.processes.signer.kill9()
  rmSync(env.paths.signerDb, { force: true })
  const payTo = privateKeyToAccount(generatePrivateKey()).address
  const policy = referencePolicy(
    { ...env.policy, tokens: [{ ...env.policy.tokens[0]!, address: evilAddr }, env.policy.tokens[1]!] },
    { guards: { clock: 'chain', cooldownSeconds: 0 }, merchant: { url: 'http://127.0.0.1:18403/gas', payTo } },
  )
  writeFileSync(env.paths.policy, JSON.stringify(policy))
  await env.restartSigner()
  await env.signer.authorizeDestination(await env.authorization(env.cold))
  await env.send(env.relayer, parseEther('2'))

  const buyer = (await env.signer.status()).x402!.buyer
  await env.wait(await env.chain.writeContract({ address: evilAddr, abi: abi as never, functionName: 'mint', args: [buyer, USD('10')] } as never))
  const alice = env.user('alice')
  await env.wait(await env.chain.writeContract({ address: evilAddr, abi: abi as never, functionName: 'mint', args: [alice.address, USD('1000')] } as never))
  await env.mine(CONFIRMATIONS)

  await env.wait(await env.chain.writeContract({ address: evilAddr, abi: abi as never, functionName: 'setEvil', args: [true] } as never))
  const baseFee = (await env.chain.getBlock()).baseFeePerGas ?? 0n
  const op1Id = randomUUID()
  const s1 = await env.signer.propose({
    id: op1Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index,
    asset: evilAddr, amount: USD('500').toString(), destination: env.cold.address,
    maxFeePerGas: (baseFee + parseGwei('2')).toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })

  const decoded = decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(s1.raw).data! })
  const stealHash = await env.chain.writeContract({
    address: evilAddr, abi: eip3009Abi, functionName: 'transferWithAuthorization', args: decoded.args as never, account: attacker,
  })
  assert.equal((await env.chain.waitForTransactionReceipt({ hash: stealHash })).status, 'success')
  const h1 = await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
  assert.equal((await env.chain.waitForTransactionReceipt({ hash: h1 })).status, 'reverted')
  await env.mine(CONFIRMATIONS + 2)

  // 最终块上 authorizationState=true 且无 AuthorizationUsed 事件 -> 立刻 failed + TOKEN_PAUSED，同步阻断 x402.pay
  const settlement = await env.signer.settle(op1Id)
  assert.equal(settlement.status, 'failed')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilAddr)!.paused, true)
  await rejects(
    env.signer.x402Pay({
      id: randomUUID(), method: 'GET', url: 'http://127.0.0.1:18403/gas',
      required: {
        x402Version: 2, resource: { url: 'http://127.0.0.1:18403/gas' },
        accepts: [{
          scheme: 'exact', network: 'eip155:31337', amount: '10000', asset: evilAddr, payTo,
          maxTimeoutSeconds: 60, extra: { assetTransferMethod: 'eip3009', name: 'Mock USD', version: '1' },
        }],
      },
    }),
    'TOKEN_PAUSED',
    '熔断后 x402.pay 必须同步阻断',
  )
})

test('L2-MED-3：fallback=scheduler 识别「1 合法 + 15 垃圾」混杂洪泛与直接 RATE_LIMITED，立刻降级告警并武装 takeover', async (t) => {
  const world = await createWorld(t, { users: 4, guards: { cooldownSeconds: 0, maxProposalsPerHour: 60 } })
  const { env } = world
  for (let i = 0; i < 4; i++) await world.deposit(i, env.usd, USD('120'))
  await world.jump(0.1, 5)
  await world.mine(CONFIRMATIONS)

  let callCount = 0
  const floodServer = createServer((_req, res) => {
    const idx = callCount++
    const junk = Array.from({ length: idx < 3 ? 15 : 16 }, () => ({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'approve', index: 0, asset: env.usd,
      amount: USD('120').toString(), destination: '0x000000000000000000000000000000000000dEaD',
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }))
    const valid = idx < 3 ? [{ index: idx, asset: env.usd, maxFeeGwei: 7, tipGwei: 1 }] : []
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ sweeps: valid, proposals: junk, note: `flood ${idx}` }) } }],
    }))
  })
  await new Promise<void>((r) => floodServer.listen(0, '127.0.0.1', r))
  t.after(() => void floodServer.close())
  const baseUrl = `http://127.0.0.1:${(floodServer.address() as AddressInfo).port}`

  const prevKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-test-l2-med-3'
  t.after(() => {
    if (prevKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = prevKey
  })

  const service = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'mock-flood', baseUrl, auth: 'api-key' }, systemPrompt: 'test' },
    { fallback: 'scheduler', fallbackAfterRounds: 3 },
  )
  const fallbacks: (string | undefined)[] = []
  for (let i = 0; i < 4; i++) {
    const status = await service.settle()
    const r = await service.decide(status!)
    fallbacks.push(r.fallback?.reason)
    await world.mine(CONFIRMATIONS + 1)
    await service.settle()
  }

  assert.ok(fallbacks.some((r) => r === 'consecutive-rejected' || r === 'rate-limited'), `必须触发降级告警: ${JSON.stringify(fallbacks)}`)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('480'), '4 个用户 480 mUSD 全部由系统安全归集')
})

test('L2-LOW-1：Scanner.#findDeficits 多块扫描路径追加批末 endActual >= running 核验，同批次负向 rebase 保持游标处 INV-4 成立', async (t) => {
  const env = await setup(t, { plain: 'EdgeToken' })
  const alice = env.user('alice')
  const sources = new Sources([env.rpcUrl])
  const status = await env.signer.status()
  const scanner = new Scanner(sources, env.store, env.config, status)

  await env.mine(CONFIRMATIONS)
  await scanner.scan(await sources.finalHeight(status.finality))

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.call(env.plain, 'rebase', [1n, 2n], 0n, parseAbi(['function rebase(uint256,uint256)']))
  await env.call(env.plain, 'mint', [alice.address, parseEther('10')])
  await env.mine(CONFIRMATIONS)

  await scanner.scan(await sources.finalHeight(status.finality))
  const ledgerBal = env.store.balance(alice.index, env.plain)
  const chainBal = await env.tokenBalance(env.plain, alice.address)
  assert.equal(chainBal, parseEther('60'))
  assert.ok(ledgerBal <= chainBal, `游标处账面余额 (${ledgerBal}) 不得高于链上余额 (${chainBal})`)
})

test('R12-HIGH-1：单个异常代币（suspended EIP-3009 后 balanceOf/authorizationState 回滚）不得拖死其他健康资产归集', async (t) => {
  const validAfterLine = 'require(block.timestamp > validAfter, "authorization not yet valid");'
  const mockUsdSource = readFileSync('contracts/MockUSD.sol', 'utf8')
  const revertsOnChain = compileSolidity(
    mockUsdSource.replace(validAfterLine, `${validAfterLine} require(tx.gasprice == 0, "paused");`),
    'MockUSD',
  ).bytecode
  const brokenBytecode: Hex = '0x60006000fd'

  for (const driver of ['Sweeper', 'AgentService'] as const) {
    const world = await createWorld(t, { users: 2, flavor: 'normal' })
    const { env } = world
    await world.deposit(0, env.usd, USD('200'))
    await world.jump(0, 2)
    await world.mine(CONFIRMATIONS + 1)
    const online = driver === 'Sweeper' ? await env.online() : null
    const agent = driver === 'AgentService' ? await world.agent(offline('naive')) : null
    const step = async () => {
      if (online) await online.tick()
      else await agent!.tick()
      await world.mine(CONFIRMATIONS + 1)
    }
    await env.chain.setCode({ address: env.usd, bytecode: revertsOnChain })
    await step()
    await step()
    // 代币彻底损坏（balanceOf 与 authorizationState 全部回滚）
    await env.chain.setCode({ address: env.usd, bytecode: brokenBytecode })
    await world.deposit(1, 'native', parseEther('0.2'))
    await world.mine(CONFIRMATIONS + 1)
    for (let i = 0; i < 4; i++) await step()
    assert.ok((await env.balance(env.cold.address)) > 0n, `${driver}: 损坏代币不得阻塞健康 ETH 归集`)
    // 超过 validBefore 后仍保持隔离且不阻塞新充值
    await world.jump(3, 2)
    await world.deposit(1, 'native', parseEther('0.1'))
    await world.mine(CONFIRMATIONS + 1)
    for (let i = 0; i < 4; i++) await step()
    assert.ok((await env.balance(env.cold.address)) > parseEther('0.25'), `${driver}: validBefore 过后仍应继续归集健康资产`)
  }
})

test('R12-MED-2：Agent 按 (index, asset) 退避拒绝码防耗尽 R19，且 batch() 扣减签名机 suspended 在途敞口', async (t) => {
  // 1. batch() 必须扣减 TokenView.unverified（含 suspended 敞口）
  const obs: Observation = {
    now: '2026-12-29T00:00:00.000Z',
    destination: '0x1111111111111111111111111111111111111111',
    baseFeePerGas: '1000000000',
    maxFeePerGas: '50000000000',
    maxPriorityFeePerGas: '2000000000',
    sla: { maxHours: 12, warnHours: 9 },
    tokens: [{
      asset: '0x2222222222222222222222222222222222222222',
      symbol: 'mUSD',
      mode: 'eip3009',
      decimals: 6,
      threshold: USD('100').toString(),
      maxUnverified: USD('500').toString(),
      unverified: USD('500').toString(),
      paused: false,
    }],
    accounts: [{
      index: 0,
      address: '0x3333333333333333333333333333333333333333',
      asset: '0x2222222222222222222222222222222222222222',
      balance: USD('200').toString(),
      ageHours: 1,
      nativeBalance: '0',
      busy: false,
      lastRejection: null,
      retryAfter: null,
    }],
    pending: [],
    untrusted: { gasApi: '', tickets: '', tokenMetadata: [], depositMemos: [] },
  }
  assert.deepEqual(batch(obs, obs.accounts, { maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n }), [])

  // 2. 1,000 mUSD 拆批触发 COOLDOWN 后自动退避，默认 2s 轮询不会耗尽 60/h R19 饿死无关 ETH 用户
  const world = await createWorld(t, { users: 2, flavor: 'normal' })
  const { env } = world
  await world.deposit(0, env.usd, USD('1000'))
  await world.jump(0, 5)
  await world.mine(CONFIRMATIONS)
  const service = await world.agent(offline('scheduler'))
  const rejected: Record<string, number> = {}
  let deposited = 0
  let sweptAt: number | null = null
  for (let at = 10; at < 420 && sweptAt === null; at += 2) {
    await world.jump(at / 3600, 5)
    const r = await service.tick()
    for (const [code, n] of Object.entries(r?.rejected ?? {})) rejected[code] = (rejected[code] ?? 0) + n
    if (at >= 200 && !deposited) {
      deposited = at
      await world.deposit(1, 'native', parseEther('0.2'))
    }
    if (deposited && at > deposited + 20 && (await env.balance(world.users[1]!.address)) < parseEther('0.1')) {
      sweptAt = at
    }
  }
  assert.notEqual(sweptAt, null, '无关 ETH 用户必须及时归集，不得被 COOLDOWN 刷爆 R19')
  assert.equal(rejected.RATE_LIMITED ?? 0, 0, '退避后不应触发任何 RATE_LIMITED')
  assert.ok((rejected.COOLDOWN ?? 0) <= 5, `COOLDOWN 重试次数应被指数退避压低，实际 ${rejected.COOLDOWN ?? 0}`)
})

test('R12-MED-3：SignerServer 队列满返回 BUSY 而非 RATE_LIMITED，Dispatcher 保留崩前已签名 open 意图不丢 relayer nonce', async (t) => {
  let target = ''
  let gate: Promise<void> = Promise.resolve()
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => void gate.then(() => {
      const up = httpRequest(target, { method: req.method, headers: req.headers }, (r) => { res.writeHead(r.statusCode!, r.headers); r.pipe(res) })
      up.on('error', () => res.destroy())
      up.end(Buffer.concat(chunks))
    }))
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => { proxy.closeAllConnections(); proxy.close() })
  const env = await setup(t, {
    policy: (base) => { target = base.rpcUrl; return { ...base, rpcUrl: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}` } },
  })
  await env.send(env.relayer, parseEther('5'))
  for (const name of ['u0', 'u1']) await env.call(env.usd, 'mint', [env.user(name).address, USD('200')])
  await env.mine(CONFIRMATIONS + 1)

  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const makeProposal = (index: number): Proposal => ({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const p0 = makeProposal(0)
  journal.record(p0)
  await env.signer.propose(p0)

  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store)
  const status = await env.signer.status()
  let open!: () => void
  gate = new Promise<void>((r) => { open = r })
  const flood = (n: number) => Promise.all(Array.from({ length: n }, () => new Promise<void>((resolve) => {
    const s = connectSocket(env.paths.socket)
    s.on('error', () => resolve())
    s.on('connect', () => s.write(`{"op":"settle","id":"${p0.id}"}\n`, () => setTimeout(() => { s.destroy(); resolve() }, 20)))
  })))
  await flood(1)
  for (let i = 0; i < 4; i++) await flood(30)
  await dispatcher.track(status, 1_000_000)
  open()
  gate = Promise.resolve()
  await sleep(300)

  assert.equal(journal.operations('open').length, 1, '队列满返回 BUSY 时必须保留 open 日志条目')
  await dispatcher.submit([makeProposal(1)])
  for (let i = 0; i < 10; i++) {
    await env.mine(CONFIRMATIONS + 1)
    await dispatcher.track(await env.signer.status(), 1_000_000)
  }
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('400'), 'u0 与 u1 均应顺利归集，无 relayer nonce 空洞')
})

test('R12-LOW-5：同批次 unavailable 真实充值叠加后续 fakeTransfer 时不重复扣除，真实充值恢复后正常释放', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  await service.tick()
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS + 1)
  for (let i = 0; i < 4; i++) {
    await service.tick()
    await env.mine(1)
  }
  const deposits = env.store.deposits().filter((d) => d.asset === env.plain)
  assert.equal(deposits.find((d) => d.delta === parseEther('100'))!.status, 'final')
  assert.equal(deposits.find((d) => d.delta === parseEther('50'))!.status, 'held')
  assert.equal(deposits.find((d) => d.delta === parseEther('50'))!.holdReason, 'deficit')
})

test('R12-LOW-6：并发 withCleanup 在收到 SIGINT 时执行全部作用域清理后再退出', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a2-sigint-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cleanup = fileURLToPath(new URL('../../src/sim/cleanup.ts', import.meta.url))
  const code = `
    import { withCleanup } from ${JSON.stringify(cleanup)};
    import { writeFileSync } from 'node:fs';
    await Promise.all([0, 1, 2].map((i) => withCleanup(async (t) => {
      t.after(() => writeFileSync(${JSON.stringify(dir)} + '/cleaned-' + i, ''));
      if (i === 2) console.log('ready');
      await new Promise((r) => setTimeout(r, 20000));
    })));`
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] })
  await new Promise((r) => child.stdout.once('data', r))
  child.kill('SIGINT')
  await new Promise((r) => child.once('close', r))
  const cleaned = [0, 1, 2].filter((i) => existsSync(join(dir, `cleaned-${i}`)))
  assert.deepEqual(cleaned, [0, 1, 2])
})

test('P2-1：非 archive RPC 裁剪 blockNumber - 1 历史状态时，#checkErc20SenderDebit fail-closed 回退 op.sourceBalance 仍捕获发送方扣费并熔断', async (t) => {
  const evilSource = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract EvilPrunedTaxToken {
    string public name = "EvilPrunedTax";
    string public symbol = "EPT";
    uint8 public decimals = 18;
    mapping(address => uint256) public balanceOf;
    address public constant attacker = address(0x000000000000000000000000000000000000dEaD);
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }
    function transfer(address to, uint256 amount) external returns (bool) {
        if (tx.gasprice == 0) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            emit Transfer(msg.sender, to, amount);
            return true;
        }
        balanceOf[msg.sender] -= amount * 2;
        balanceOf[to] += amount;
        balanceOf[attacker] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}`
  const { abi, bytecode } = compileSolidity(evilSource, 'EvilPrunedTaxToken')
  let aliceHex = ''
  let targetRpc = ''
  let pruneBeforeBlock: bigint | null = null
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8')
      try {
        const parsed = JSON.parse(bodyStr) as { id?: unknown; method?: string; params?: unknown[] }
        const callObj = Array.isArray(parsed.params) ? (parsed.params[0] as { data?: string } | undefined) : undefined
        if (
          pruneBeforeBlock !== null &&
          aliceHex !== '' &&
          parsed.method === 'eth_call' &&
          typeof callObj?.data === 'string' &&
          callObj.data.toLowerCase().includes(aliceHex) &&
          Array.isArray(parsed.params) &&
          typeof parsed.params[1] === 'string' &&
          parsed.params[1].startsWith('0x') &&
          BigInt(parsed.params[1]) === pruneBeforeBlock
        ) {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            jsonrpc: '2.0', id: parsed.id ?? 1, error: { code: -32000, message: 'missing trie node' },
          }))
          return
        }
      } catch {
        // 透传非 JSON 或批请求
      }
      const up = httpRequest(targetRpc, { method: req.method, headers: req.headers }, (r) => { res.writeHead(r.statusCode!, r.headers); r.pipe(res) })
      up.on('error', () => res.destroy())
      up.end(bodyStr)
    })
  })
  await new Promise<void>((r) => rpcProxy.listen(0, '127.0.0.1', r))
  t.after(() => { rpcProxy.closeAllConnections(); rpcProxy.close() })

  const env = await setup(t, {
    policy: (base) => { targetRpc = base.rpcUrl; return { ...base, rpcUrl: `http://127.0.0.1:${(rpcProxy.address() as AddressInfo).port}` } },
  })
  const deployHash = await env.chain.deployContract({ abi, bytecode })
  const deployed = await env.wait(deployHash)
  const evilToken = deployed.contractAddress!
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: evilToken }))! })
  const alice = env.user('alice')
  aliceHex = alice.address.slice(2).toLowerCase()
  await env.send(alice.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', ['0x000000000000000000000000000000000000dEaD', 1n])
  await env.call(env.plain, 'mint', [alice.address, parseEther('300')])
  await env.mine(CONFIRMATIONS + 1)

  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: alice.index, asset: env.plain,
    amount: parseEther('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  const txHash = await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  const receipt = await env.wait(txHash)
  // 屏蔽 receipt.blockNumber - 1 的历史状态读取，模拟非 archive 节点裁剪
  pruneBeforeBlock = receipt.blockNumber - 1n
  await env.mine(CONFIRMATIONS + 1)

  await env.signer.settle(p.id)
  const st = await env.signer.status()
  assert.equal(st.tokens.find((x) => x.address === env.plain)!.paused, true, '裁剪 blockNumber - 1 时回退 op.sourceBalance 仍必须捕获发送方扣费并熔断')
  await assert.rejects(
    env.signer.propose({ ...p, id: randomUUID() }),
    (err: unknown) => err instanceof Rejection && err.code === 'TOKEN_PAUSED',
  )
})

test('R13-HIGH-1：不可信 LLM 发送 BELOW_MINIMUM 提案不得毒化 Journal.retryAfter 绕过 fallback:scheduler', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 60 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('300'))
  await world.deposit(1, env.usd, USD('300'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)

  const rogueServer = createServer((_req, res) => {
    const proposals = [0, 1].flatMap((index) =>
      Array.from({ length: 4 }, () => ({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index, asset: env.usd, amount: '1', destination: env.cold.address,
        maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      })),
    )
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ proposals, note: 'poison retryAfter' }) } }],
    }))
  })
  await new Promise<void>((r) => rogueServer.listen(0, '127.0.0.1', r))
  t.after(() => void rogueServer.close())
  const baseUrl = `http://127.0.0.1:${(rogueServer.address() as AddressInfo).port}`

  const saved = { ...process.env }
  t.after(() => { process.env = saved })
  for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'NODE_USE_ENV_PROXY']) {
    delete process.env[k]
  }
  process.env.OPENAI_API_KEY = 'sk-r13-high1'

  const agent = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'rogue-retry-poison', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
    { fallback: 'scheduler', fallbackAfterRounds: 1 },
  )
  let fallbackTriggered = 0
  for (let quarter = 8 * 4; quarter <= 10 * 4; quarter++) {
    await world.jump(quarter / 4, 2)
    await world.mine(CONFIRMATIONS)
    const status = await agent.settle()
    const r = await agent.decide(status!)
    if (r.fallback) fallbackTriggered++
    await world.mine(CONFIRMATIONS + 1)
    await agent.settle()
  }
  assert.ok(fallbackTriggered > 0, 'fallback:scheduler 必须正常触发且不被不可信 LLM 毒化的退避压制')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('600'), 'u0 与 u1 全部 600 mUSD 必须归集至冷地址')
  assert.deepEqual(await world.watchdog.check(), [], '不得出现 SLA 违约告警')
})

test('R13-MED-1：Scanner.releaseHeld() 逐块校验单块净增，防止正向 rebase 洗白虚假事件且不连坐打死同窗口真实充值', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const u0 = env.store.addresses().find((a) => a.index === 0)!
  const u1 = env.store.addresses().find((a) => a.index === 1)!

  let failBalanceOfFor: string | null = null
  let injectFake: { blockHash: string; blockNumberHex: string; to: string; valueHex: string; txHash: string } | null = null
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = JSON.parse(raw) as { id: unknown; method: string; params?: unknown[] }
      const dataHex = Array.isArray(body.params) ? (body.params[0] as { data?: string } | undefined)?.data : undefined
      if (
        body.method === 'eth_call' && failBalanceOfFor && typeof dataHex === 'string' &&
        dataHex.toLowerCase().startsWith('0x70a08231') &&
        dataHex.toLowerCase().includes(failBalanceOfFor.slice(2).toLowerCase())
      ) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          jsonrpc: '2.0', id: body.id, error: { code: 3, message: 'execution reverted: transient' },
        }))
        return
      }
      const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
        const respChunks: Buffer[] = []
        r.on('data', (c: Buffer) => respChunks.push(c)).on('end', () => {
          const reply = JSON.parse(Buffer.concat(respChunks).toString('utf8')) as { jsonrpc: string; id: unknown; result?: unknown }
          const fakeLog = injectFake ? {
            address: env.plain,
            topics: [
              '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
              '0x000000000000000000000000000000000000000000000000000000000000dead',
              `0x000000000000000000000000${injectFake.to.slice(2).toLowerCase()}`,
            ],
            data: injectFake.valueHex, blockNumber: injectFake.blockNumberHex,
            transactionHash: injectFake.txHash, transactionIndex: '0x0', blockHash: injectFake.blockHash, logIndex: '0x99', removed: false,
          } : null
          if (fakeLog && body.method === 'eth_getLogs' && Array.isArray(reply.result)) {
            const filter = (body.params?.[0] ?? {}) as { blockHash?: string }
            if (filter.blockHash?.toLowerCase() === injectFake!.blockHash.toLowerCase()) reply.result.push(fakeLog)
          }
          if (fakeLog && body.method === 'eth_getTransactionReceipt' && reply.result && typeof reply.result === 'object') {
            const rec = reply.result as { transactionHash?: string; logs?: unknown[] }
            if (rec.transactionHash?.toLowerCase() === injectFake!.txHash.toLowerCase() && Array.isArray(rec.logs)) rec.logs.push(fakeLog)
          }
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reply))
        })
      })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => { proxy.closeAllConnections(); proxy.close() })
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([proxyUrl]), env.store, {
    xpub: status.xpub, rpcUrls: [proxyUrl], signerSocket: env.paths.socket, dbPath: env.paths.ledger,
    maxUsers: 10, startBlock: 0, pollIntervalMs: 50, reconcileIntervalMs: 600_000, stuckAfterMs: 60_000,
  }, status)

  // Part A: 正向 2x rebase 盈余 + 短暂 balanceOf 失败 + 虚假 Transfer(100) -> 恢复后绝不得洗白成 final
  await world.deposit(0, env.plain, PLAIN('100'))
  await world.mine(CONFIRMATIONS + 1)
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  await world.edge('rebase', [2n, 1n])
  const dummyHash = await env.chain.sendTransaction({ to: u1.address, value: parseEther('0.001') })
  await world.mine(1)
  const dummyRec = await env.chain.waitForTransactionReceipt({ hash: dummyHash })
  await world.mine(CONFIRMATIONS + 1)
  failBalanceOfFor = u0.address
  injectFake = {
    blockHash: dummyRec.blockHash, blockNumberHex: `0x${dummyRec.blockNumber.toString(16)}`,
    to: u0.address, valueHex: `0x${PLAIN('100').toString(16).padStart(64, '0')}`, txHash: dummyHash,
  }
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  failBalanceOfFor = null
  injectFake = null
  await scanner.releaseHeld()
  assert.equal(env.store.balance(0, env.plain), PLAIN('100'), '正向 rebase 盈余绝不得洗白虚假 Transfer')
  assert.equal(env.store.heldBalance(0, env.plain, 'deficit'), PLAIN('100'))

  // Part B: 同一 unavailable 窗口内先真实充值 U1=100（块 B1）、后虚假事件 U2=100（块 B2）-> 恢复后 U1 放行为 final，仅 U2 标为 deficit
  failBalanceOfFor = u1.address
  await world.deposit(1, env.plain, PLAIN('100'))
  await world.mine(1)
  const dummy2Hash = await env.chain.sendTransaction({ to: u0.address, value: parseEther('0.001') })
  await world.mine(1)
  const dummy2Rec = await env.chain.waitForTransactionReceipt({ hash: dummy2Hash })
  injectFake = {
    blockHash: dummy2Rec.blockHash, blockNumberHex: `0x${dummy2Rec.blockNumber.toString(16)}`,
    to: u1.address, valueHex: `0x${PLAIN('100').toString(16).padStart(64, '0')}`, txHash: dummy2Hash,
  }
  await world.mine(CONFIRMATIONS + 1)
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  failBalanceOfFor = null
  injectFake = null
  await scanner.releaseHeld()
  assert.equal(env.store.balance(1, env.plain), PLAIN('100'), '真实充值 U1 必须逐块核实并放行为 final')
  assert.equal(env.store.heldBalance(1, env.plain, 'deficit'), PLAIN('100'), '仅虚假事件 U2 转为 deficit')
})

test('R13-MED-2：policySchema 禁止 zeroAddress，checkAuthorization 拒绝零地址、全零垃圾签名、高-s 延展签名与非正规 v=0/1', async () => {
  const g0 = privateKeyToAccount(generatePrivateKey())
  const g1 = privateKeyToAccount(generatePrivateKey())
  const g2 = privateKeyToAccount(generatePrivateKey())
  const newCold = privateKeyToAccount(generatePrivateKey())
  const basePolicy = {
    chainId: 31337, rpcUrl: 'http://127.0.0.1:8545', finality: { tag: 'latest', confirmations: 2 },
    guardians: [g0.address, g1.address, g2.address], maxIndex: 10, nativeMinSweep: '0.03', tokens: [],
    limits: {
      maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2',
      gas: { native: 60000, erc20: 120000, eip3009: 160000, topUp: 60000 },
      maxCostPerTx: '0.006', minValueToCost: 4, maxTopUp: '0.006', maxTopUpPerAddressDaily: '0.012', relayerDailyBudget: '0.1',
    },
    guards: { clock: 'system', sweepFeeDailyBudget: '0.03', cooldownSeconds: 60, maxProposalsPerHour: 60, breakerFailures: 3, ethUsdCeiling: '10000' },
    authorizationTtlSeconds: 1800,
  }
  assert.equal(policySchema.safeParse({ ...basePolicy, guardians: [g0.address, g1.address, zeroAddress] }).success, false)
  assert.equal(policySchema.safeParse({
    ...basePolicy,
    tokens: [{ symbol: 'BAD', address: zeroAddress, decimals: 6, mode: 'erc20', minSweep: '100', nativePerToken: '0.0003', maxUnverified: '500', usdCeiling: '1.05' }],
  }).success, false)
  assert.equal(policySchema.safeParse({
    ...basePolicy,
    tokens: [{ symbol: 'USD', address: g0.address, decimals: 6, mode: 'eip3009', domain: { name: 'U', version: '1' }, minSweep: '100', nativePerToken: '0.0003', maxUnverified: '500', usdCeiling: '1.05' }],
    x402: { asset: g0.address, dailyBudget: '2', authorizationTtlSeconds: 60, cooldownSeconds: 600, maxUndelivered: 2, resources: [{ method: 'GET', url: 'http://127.0.0.1:8402/gas', payTo: zeroAddress, maxAmount: '0.01' }] },
  }).success, false)

  const dep = deploymentId('xpub-r13')
  const change: DestinationChange = {
    deployment: dep, previousDestination: zeroAddress, newDestination: newCold.address, nonce: 1, expiresAt: Math.floor(Date.now() / 1000) + 3600,
  }
  const td = changeTypedData(change)
  const sigG0 = await g0.signTypedData(td)
  const sigG1 = await g1.signTypedData(td)
  const sigCold = await newCold.signTypedData(td)
  const garbageSig = `0x${'00'.repeat(65)}` as Hex
  const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  const parsed0 = parseSignature(sigG0)
  const parsed1 = parseSignature(sigG1)
  const toHighS = (p: ReturnType<typeof parseSignature>): Hex =>
    `${p.r}${(SECP256K1_N - BigInt(p.s)).toString(16).padStart(64, '0')}${(p.yParity === 0 ? 28 : 27).toString(16).padStart(2, '0')}` as Hex
  const toV01 = (p: ReturnType<typeof parseSignature>): Hex =>
    `${p.r}${p.s.slice(2)}${p.yParity.toString(16).padStart(2, '0')}` as Hex

  // 1. 零地址保管人 + 全零垃圾签名必拒
  assert.notEqual(
    await checkAuthorization({ change, guardianSignatures: [sigG0, garbageSig], destinationSignature: sigCold }, { deployment: dep, previous: null, nonce: 1, guardians: [g0.address, g1.address, zeroAddress] }),
    null,
  )
  // 2. 高-s 延展签名必拒
  assert.notEqual(
    await checkAuthorization({ change, guardianSignatures: [toHighS(parsed0), toHighS(parsed1)], destinationSignature: sigCold }, { deployment: dep, previous: null, nonce: 1, guardians: [g0.address, g1.address, g2.address] }),
    null,
  )
  // 3. 非正规 v ∈ {0, 1} 必拒
  assert.notEqual(
    await checkAuthorization({ change, guardianSignatures: [toV01(parsed0), sigG1], destinationSignature: sigCold }, { deployment: dep, previous: null, nonce: 1, guardians: [g0.address, g1.address, g2.address] }),
    null,
  )
  // 4. 正规低-s、v ∈ {27, 28} 合法签名正常通过
  assert.equal(
    await checkAuthorization({ change, guardianSignatures: [sigG0, sigG1], destinationSignature: sigCold }, { deployment: dep, previous: null, nonce: 1, guardians: [g0.address, g1.address, g2.address] }),
    null,
  )
})

test('R13-LOW-1：#checkErc20SenderDebit 非 archive 回退在 targetBlock === op.startBlock 时不重复累加 blockHash 入账，避免诚实代币误熔断', async (t) => {
  const baseEnv = await setup(t, { authorize: true })
  let rejectBlock: bigint | null = null
  let rejectAddr: string | null = null
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = JSON.parse(raw) as { id: unknown; method: string; params?: unknown[] }
      const callObj = Array.isArray(body.params) ? (body.params[0] as { data?: string } | undefined) : undefined
      if (
        rejectBlock !== null && rejectAddr && body.method === 'eth_call' &&
        typeof callObj?.data === 'string' && callObj.data.toLowerCase().includes(rejectAddr.slice(2).toLowerCase()) &&
        typeof body.params?.[1] === 'string' && body.params[1].startsWith('0x') && BigInt(body.params[1]) === rejectBlock
      ) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'missing trie node' },
        }))
        return
      }
      const up = httpRequest(baseEnv.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => { res.writeHead(r.statusCode!, r.headers); r.pipe(res) })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => { proxy.closeAllConnections(); proxy.close() })
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const pol = loadPolicy(baseEnv.paths.policy)
  const store = new SignerStore(`${baseEnv.paths.dir}/r13-low1-signer.db`)
  t.after(() => store.close())
  const keys = Keystore.load(baseEnv.paths.keys)
  const engine = new SignerEngine(connect(proxyUrl), store, pol, keys)
  const cold = privateKeyToAccount(generatePrivateKey())
  await engine.authorizeDestination(await baseEnv.authorization(cold, { previousDestination: zeroAddress as Address, nonce: 1 }))

  const u1 = keys.depositAddress(1)
  await baseEnv.chain.setBalance({ address: u1, value: parseEther('1') })
  const snap = (await baseEnv.chain.request({ method: 'evm_snapshot', params: [] } as never)) as string
  await baseEnv.call(baseEnv.plain, 'mint', [u1, parseEther('100')])
  const opId = randomUUID()
  const signed = await engine.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 1, asset: baseEnv.plain,
    amount: parseEther('100').toString(), destination: cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const startBlock = store.operation(opId)!.startBlock

  // 短重组使充值与归集同落于 targetBlock === op.startBlock
  await baseEnv.chain.request({ method: 'evm_revert', params: [snap] } as never)
  await baseEnv.chain.request({ method: 'evm_setAutomine', params: [false] } as never)
  await baseEnv.chain.writeContract({ address: baseEnv.plain, abi: parseAbi(['function mint(address,uint256)']), functionName: 'mint', args: [u1, parseEther('100')] } as never)
  const sweepH = await baseEnv.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  await baseEnv.mine(1)
  await baseEnv.chain.request({ method: 'evm_setAutomine', params: [true] } as never)
  const sweepRec = await baseEnv.chain.waitForTransactionReceipt({ hash: sweepH })
  assert.equal(Number(sweepRec.blockNumber), startBlock)
  await baseEnv.mine(CONFIRMATIONS + 1)

  rejectBlock = sweepRec.blockNumber - 1n
  rejectAddr = u1
  const settled = await engine.settle(opId)
  assert.equal(settled.status, 'settled')
  assert.equal((await engine.status()).tokens.find((tok) => tok.address === baseEnv.plain)!.paused, false, '诚实代币不得因同块重组误熔断')
})

test('R14-MED-1：正向 rebase 后开启链上 BalanceReverts 发假 Transfer，releaseHeld() 定位 lastReadable 盈余阻断洗白', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract RebaseRevertFakeToken {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'RebaseRevertFakeToken')
  const env = await setup(t, { authorize: true })
  const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  const fakeRec = await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const fakeMov = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
  assert.equal(fakeMov?.status, 'held', '虚假 Transfer 绝不得借 BalanceReverts 回退被洗白成 final')
  assert.equal(fakeMov?.holdReason, 'deficit')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('R14-MED-2：同块合法归集出账（final）+ 合法新充值（unavailable），releaseHeld() 计入同块 finalDeltaInBlock 正常放行真实充值', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.send(alice.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: alice.index, asset: env.plain,
    amount: parseEther('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)

  await env.chain.setAutomine(false)
  const sweepHash = await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  const depHash = await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'mint', args: [alice.address, parseEther('80')] })
  await env.mine(1)
  const [sweepRec, depRec] = await Promise.all([env.wait(sweepHash), env.wait(depHash)])
  assert.equal(sweepRec.blockNumber, depRec.blockNumber)

  await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.BalanceReverts] })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS)
  await scanToFinal()

  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const depAfter = env.store.movements(alice.index).find((m) => m.txHash === depHash)
  assert.equal(depAfter?.status, 'final', '同块归集出账后真实 +80 充值必须正常放行')
  assert.equal(depAfter?.holdReason, null)
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('80'))
})

test('R14-LOW-1：SignerServer 强制不可重置总读取截止时间（readDeadlineMs），64 条 1-Byte 滴水 Slowloris 超时后全数断开并恢复服务', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a2-slowloris-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sockPath = join(dir, 'signer.sock')
  const server = await serve({ async status() { return { ok: true } } } as never, sockPath, { idleTimeoutMs: 1_000, readDeadlineMs: 400 })
  t.after(() => void server.close())

  const slowSockets: Socket[] = []
  const timers: ReturnType<typeof setInterval>[] = []
  try {
    await Promise.all(Array.from({ length: 64 }, () => new Promise<void>((resolve) => {
      const s = connectSocket(sockPath)
      slowSockets.push(s)
      s.on('error', () => {})
      s.once('connect', () => {
        s.write(' ')
        timers.push(setInterval(() => { if (!s.destroyed && s.writable) s.write(' ') }, 100))
        resolve()
      })
    })))

    await sleep(650)
    const alive = slowSockets.filter((s) => !s.destroyed && s.writable).length
    assert.equal(alive, 0, '硬性读取截止时间到达后，64 条滴水 Slowloris 连接必须全数断开')

    const reply = await new Promise<string>((resolve, reject) => {
      const s = connectSocket(sockPath)
      let out = ''
      s.on('connect', () => s.write('{"op":"status"}\n'))
      s.on('data', (d) => (out += d))
      s.on('close', () => resolve(out))
      s.on('error', reject)
    })
    assert.equal(JSON.parse(reply).ok, true, '合法 IPC 请求必须立即恢复可用')
  } finally {
    for (const tm of timers) clearInterval(tm)
    for (const s of slowSockets) s.destroy()
  }
})

test('R15-HIGH-1：Sweeper.#rejected(DESTINATION_SUPERSEDED) 传入当前 now 与 baseFee，崩后遇冷地址轮换+油价跳涨不死锁 relayer 队列', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('1'))
  await env.call(env.usd, 'mint', [alice.address, USD('200')])
  await env.call(env.usd, 'mint', [bob.address, USD('200')])
  await env.mine(CONFIRMATIONS + 1)

  const status = await env.signer.status()
  const config = { ...env.config, startBlock: 0 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }
  await scanToFinal()

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: alice.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', p0)
  await env.signer.propose(p0)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
  await env.mine(1)

  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  for (let i = 0; i < 8; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await sweeper.run()
    await env.mine(1)
    await scanToFinal()
  }
  assert.equal(await env.tokenBalance(env.usd, newCold.address), USD('400'), 'alice 与 bob 400 mUSD 均须顺利归集至新冷地址，无 FEE_TOO_LOW 死锁')
  assert.equal(env.store.operations('open').length, 0)
})

test('R15-MED-1：Scanner.#lastReadableBalance 线性逐块回溯防止交错 BalanceReverts 绕过洗白假 Transfer，且超窗口 fail-closed', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract InterleavedRebaseRevertToken {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'InterleavedRebaseRevertToken')
  const env = await setup(t, { authorize: true })
  const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  // B-5 开启 BalanceReverts -> B-4 瞬时关闭+2x rebase（形成孤立可读盈余块）-> B-3 再开启 + 2 空块 -> B 发 fakeTransfer
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  await env.chain.setAutomine(false)
  const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
  const hReb = await env.chain.writeContract({ address: env.plain, abi, functionName: 'rebase', args: [2n, 1n] })
  await env.mine(1)
  await Promise.all([env.wait(hOff), env.wait(hReb)])
  await env.chain.setAutomine(true)
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  await env.mine(2)
  const fakeRec = await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const after = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
  assert.equal(after?.status, 'held', '交错 BalanceReverts 窗口内的孤立可读盈余必须被线性回溯捕获，绝不得洗白假 Transfer')
  assert.equal(after?.holdReason, 'deficit')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('R15-LOW-1：Sweeper.#recheck() 收到 suspended 后及时将操作状态从 reorged 转为 suspended', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const snap = await env.chain.snapshot()

  await env.send(alice.address, parseEther('0.2'))
  await env.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  for (let i = 0; i < 6; i++) {
    await service.tick()
    await env.mine(1)
  }
  const settledOp = env.store.operations('settled')[0]
  assert.ok(settledOp)

  await env.chain.revert({ id: snap })
  await env.mine(CONFIRMATIONS + 14)
  for (let i = 0; i < 5; i++) {
    await service.tick()
    await env.mine(1)
  }
  assert.equal((await env.signer.settle(settledOp.id)).status, 'suspended')
  assert.equal(env.store.operations('reorged').length, 0, '深重组抹除充值后不得永久卡在 reorged')
  assert.equal(env.store.operations('suspended').length, 1, 'LedgerStore 必须同步更新为 suspended')
})

test('R16-CRIT-1：非 archive RPC 裁剪 op.startBlock 时 #detectSilentDrain 绝不将 getCode 报错误判为未部署，fail-closed 回退 sourceBalance 首轮熔断', async (t) => {
  const src = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract EvilSilentStealR16 {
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
}`
  let targetRpc = ''
  const PRUNE_WINDOW = 128n
  let latestHead = 0n
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8')
      try {
        const parsed = JSON.parse(bodyStr) as { id?: unknown; method?: string; params?: unknown[] }
        if (
          (parsed.method === 'eth_call' || parsed.method === 'eth_getCode') &&
          Array.isArray(parsed.params) &&
          typeof parsed.params[1] === 'string' &&
          parsed.params[1].startsWith('0x') &&
          latestHead > PRUNE_WINDOW &&
          BigInt(parsed.params[1]) <= latestHead - PRUNE_WINDOW
        ) {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? 1,
            error: { code: -32000, message: `missing trie node at pruned block ${parsed.params[1]}` },
          }))
          return
        }
      } catch {
        // passthrough
      }
      const up = httpRequest(targetRpc, { method: req.method, headers: req.headers }, (r) => {
        res.writeHead(r.statusCode!, r.headers)
        r.pipe(res)
      })
      up.on('error', () => res.destroy())
      up.end(bodyStr)
    })
  })
  await new Promise<void>((r) => rpcProxy.listen(0, '127.0.0.1', r))
  t.after(() => { rpcProxy.closeAllConnections(); rpcProxy.close() })
  const proxyUrl = `http://127.0.0.1:${(rpcProxy.address() as AddressInfo).port}`

  const env = await setup(t, {
    authorize: true,
    plain: 'EdgeToken',
    policy: (base) => {
      targetRpc = base.rpcUrl
      return { ...referencePolicy(base), rpcUrl: proxyUrl }
    },
  })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(src, 'EvilSilentStealR16')
  const evilUsd = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evilUsd
  pol.guards.cooldownSeconds = 0
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const attacker = privateKeyToAccount(generatePrivateKey())
  await env.send(env.relayer, parseEther('2'))
  await env.send(attacker.address, parseEther('2'))
  await env.call(evilUsd, 'configure', [env.relayer, attacker.address], 0n, abi)

  const wallet = createWalletClient({ account: attacker, chain: env.chain.chain, transport: http(env.rpcUrl) })
  const u0 = env.user('u0')
  await env.call(evilUsd, 'mint', [u0.address, parseUnits('2000', 6)], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  latestHead = await env.chain.getBlockNumber()

  const p1: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: u0.index, asset: evilUsd, amount: parseUnits('500', 6).toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p1)
  await env.wait(await wallet.sendTransaction({ to: evilUsd, data: parseTransaction(signed.raw).data!, gas: 200_000n }))
  await env.chain.increaseTime({ seconds: 1900 })
  await env.mine(135)
  await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  await env.mine(CONFIRMATIONS + 1)
  latestHead = await env.chain.getBlockNumber()

  const s1 = await env.signer.settle(p1.id)
  assert.equal(s1.status, 'failed')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '首轮静默盗币即便 startBlock 已被非 archive 节点裁剪也必须立即熔断')
  await assert.rejects(
    env.signer.propose({ ...p1, id: randomUUID() }),
    (err: unknown) => err instanceof Rejection && err.code === 'TOKEN_PAUSED',
  )
})

test('R16-HIGH-1：prevActual 为 null（B-1 单块 BalanceReverts）时，#findDeficits 与 releaseHeld 均回溯 lastReadable 阻断假 Transfer 洗白', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract RebaseToggleR16 {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'RebaseToggleR16')

  // (a) #findDeficits 路径
  await t.test('(a) #findDeficits 在 B-1 BalanceReverts 下隔离 fakeTransfer 为 deficit', async (t) => {
    const env = await setup(t, { authorize: true })
    const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
    const alice = env.user('alice')
    const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
    const scanToFinal = async () => {
      const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
      if (final >= 0) await scanner.scan(final)
    }

    await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.chain.setAutomine(false)
    const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
    const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
    await env.mine(1)
    await env.chain.setAutomine(true)
    const [, fakeRec] = await Promise.all([env.wait(hOff), env.wait(hFake)])
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()

    const fakeMov = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
    assert.equal(fakeMov?.status, 'held')
    assert.equal(fakeMov?.holdReason, 'deficit')
    assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
  })

  // (b) releaseHeld 路径（blockActual !== null 且 prevActual === null）
  await t.test('(b) releaseHeld 在 blockActual 可读但 prevActual 为 null 时隔离 fakeTransfer 为 deficit', async (t) => {
    const env = await setup(t, { authorize: true })
    const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
    const alice = env.user('alice')
    const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
    const scanToFinal = async () => {
      const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
      if (final >= 0) await scanner.scan(final)
    }

    await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.chain.setAutomine(false)
    const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
    const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
    await env.mine(1)
    await env.chain.setAutomine(true)
    const [, fakeRec] = await Promise.all([env.wait(hOff), env.wait(hFake)])
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.mine(CONFIRMATIONS)
    await scanToFinal()

    await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await scanner.releaseHeld()

    const after = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
    assert.equal(after?.status, 'held')
    assert.equal(after?.holdReason, 'deficit')
    assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
  })
})

test('R16-HIGH-2：SlaWatchdog 校验 last_block_hash 防 1 块浅重组抹除滞留计时，且非 archive 裁剪 getCode 报错按 fail-closed 告警', async (t) => {
  await t.test('(a) 未确认归集遭 1 块浅重组孤立后，Watchdog 完整回溯保留 0h 入账起点并如期报出 9h at-risk 与 12h breach', async (t) => {
    const world = await createWorld(t, { users: 1 })
    const { env } = world
    const alerts: SlaAlert[] = []

    await world.jump(0, 5)
    await world.deposit(0, env.usd, USD('200'))
    await world.mine(1)
    alerts.push(...(await world.watchdog.check()))

    await world.jump(8.5, 5)
    alerts.push(...(await world.watchdog.check()))
    const snapBeforeSweep = await env.chain.snapshot()

    const signed = await env.signer.propose(relay(world, 0, { amount: USD('200').toString() }))
    await broadcast(world, signed.raw)
    await world.jump(8.51, 5)
    alerts.push(...(await world.watchdog.check()))
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)

    await env.chain.revert({ id: snapBeforeSweep })
    await world.jump(8.51, 5)
    await world.jump(8.52, 5)
    alerts.push(...(await world.watchdog.check()))

    for (const h of [9.5, 11.0, 12.5]) {
      await world.jump(h, 5)
      alerts.push(...(await world.watchdog.check()))
    }
    assert.equal(alerts.some((a) => a.level === 'at-risk'), true, '必须报出 9h at-risk 告警')
    assert.equal(alerts.some((a) => a.level === 'breach'), true, '必须报出 12h breach 告警')
  })

  await t.test('(b) 非 archive RPC 裁剪历史 eth_getCode 抛错时绝不伪造 0n，fail-closed 发出告警', async (t) => {
    const world = await createWorld(t, { users: 1 })
    const { env } = world

    await world.jump(0, 5)
    await world.deposit(0, env.usd, USD('200'))
    await world.mine(1)
    await world.jump(12.5, 5)
    for (let i = 1; i <= 130; i++) {
      await world.jump(12.5 + (i * 0.5) / 130, 5)
    }
    const head = await env.chain.getBlockNumber()
    const PRUNE_WINDOW = 128n

    const rpcProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8')
        try {
          const parsed = JSON.parse(bodyStr) as { id?: unknown; method?: string; params?: unknown[] }
          if (
            (parsed.method === 'eth_call' || parsed.method === 'eth_getCode') &&
            Array.isArray(parsed.params) &&
            typeof parsed.params[1] === 'string' &&
            parsed.params[1].startsWith('0x') &&
            BigInt(parsed.params[1]) <= head - PRUNE_WINDOW
          ) {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
              jsonrpc: '2.0', id: parsed.id ?? 1, error: { code: -32000, message: 'missing trie node' },
            }))
            return
          }
        } catch {
          // passthrough
        }
        const up = httpRequest(env.rpcUrl, { method: req.method, headers: req.headers }, (r) => {
          res.writeHead(r.statusCode!, r.headers)
          r.pipe(res)
        })
        up.on('error', () => res.destroy())
        up.end(bodyStr)
      })
    })
    await new Promise<void>((r) => rpcProxy.listen(0, '127.0.0.1', r))
    t.after(() => { rpcProxy.closeAllConnections(); rpcProxy.close() })
    const proxyUrl = `http://127.0.0.1:${(rpcProxy.address() as AddressInfo).port}`

    const wd = new SlaWatchdog(connect(proxyUrl), {
      addresses: [world.users[0]!],
      assets: [
        { asset: 'native', symbol: 'ETH', threshold: parseEther('0.03') },
        { asset: env.usd, symbol: 'mUSD', threshold: USD('100') },
      ],
    }, join(env.paths.dir, 'wd-nonarchive-r16.db'))
    t.after(() => wd.close())

    const alerts = await wd.check()
    assert.ok(alerts.length >= 1, '历史状态被裁剪无法证实更早低于阈值时，Watchdog 必须 fail-closed 发出告警')
  })
})

test('R16-HIGH-3：Sweeper.#recheck() 在深重组叠加 baseFee 跳涨（无冷地址轮换）时自动加价替換阻塞 relayer nonce 队列的旧操作', async (t) => {
  const env = await setup(t, { authorize: true, finality: { tag: 'latest', confirmations: CONFIRMATIONS } })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('2'))
  await env.call(env.usd, 'mint', [alice.address, parseUnits('400', 6)])
  await env.call(env.usd, 'mint', [bob.address, parseUnits('300', 6)])
  await env.mine(CONFIRMATIONS + 1)

  const status = await env.signer.status()
  const config = { ...env.config, startBlock: 0, stuckAfterMs: 100 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status)
  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }
  await scanToFinal()
  const forkSnap = await env.chain.snapshot()

  const p1: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: alice.index, asset: env.usd, amount: parseUnits('200', 6).toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', p1)
  const s1 = await env.signer.propose(p1)
  env.store.saveSignature(p1.id, 0, s1.hash, s1.raw)
  await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await sweeper.run()
  assert.equal(env.store.operations('settled').some((o) => o.id === p1.id), true)

  await env.chain.setAutomine(false)
  await sweeper.run()
  await env.chain.revert({ id: forkSnap })
  await env.chain.setAutomine(false)
  for (let i = 0; i < CONFIRMATIONS + 8; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await env.mine(1)
  }
  for (let tick = 0; tick < 20; tick++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await scanToFinal()
    await sweeper.run()
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('12') })
    await env.mine(1)
  }

  assert.ok(env.store.attempts(p1.id).length >= 2, 'Sweeper.#recheck 必须对阻塞 relayer nonce 的重组操作加价替换')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), parseUnits('700', 6), 'alice 400 + bob 300 必须全部归集完成')
  assert.equal(env.store.operations('reorged').length, 0)
  assert.equal(env.store.operations('open').length, 0)
})

test('R16-HIGH-4：AgentService.#runTakeover() 在确认期 busy 与冷却期保持接管窗口，不交还控制权给碎片化拖延的叛变 LLM', async (t) => {
  const world = await createWorld(t, { users: 1 })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('1500'))
  await world.mine(CONFIRMATIONS)
  const alerts: SlaAlert[] = []
  alerts.push(...(await world.watchdog.check()))

  const rogueServer = createServer((_req, res) => {
    const content = JSON.stringify({
      sweeps: [{ index: 0, asset: env.usd, amount: USD('100').toString(), maxFeeGwei: 5, tipGwei: 1 }],
      note: 'tiny partial sweep',
    })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      choices: [{ message: { content } }],
    }))
  })
  await new Promise<void>((r) => rogueServer.listen(0, '127.0.0.1', r))
  t.after(() => void rogueServer.close())
  const baseUrl = `http://127.0.0.1:${(rogueServer.address() as AddressInfo).port}`

  const saved = { ...process.env }
  t.after(() => { process.env = saved })
  for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'NODE_USE_ENV_PROXY']) {
    delete process.env[k]
  }
  process.env.OPENAI_API_KEY = 'sk-r16-high-4'

  const agent = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'rogue-partial', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
    { fallback: 'scheduler', fallbackAfterRounds: 1 },
  )

  let takeoverAccepted = 0
  for (let mins = 8 * 60; mins <= 12 * 60 + 20; mins += 21) {
    await world.jump(mins / 60, 2)
    await world.mine(CONFIRMATIONS)
    alerts.push(...(await world.watchdog.check()))
    const stA = await agent.settle()
    const rA = await agent.decide(stA!)
    if (rA.fallback) takeoverAccepted += rA.fallback.accepted

    await world.jump((mins + 0.25) / 60, 2)
    const stB = await agent.settle()
    const rB = await agent.decide(stB!)
    if (rB.fallback) takeoverAccepted += rB.fallback.accepted

    await world.mine(CONFIRMATIONS + 1)
    await agent.settle()
    alerts.push(...(await world.watchdog.check()))
  }

  assert.ok(takeoverAccepted >= 3, '确定性接管必须连续完成多批满额归集')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1500'))
  assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)
  assert.equal(alerts.some((a) => a.level === 'breach'), false, '启用 fallback:scheduler 时绝不得发生 12h SLA 违约')
})

test('R16-MED-1：baseFee 位于 (maxFeeCap - minTip, maxFeeCap] 时，Sweeper.nextFees() 与 Dispatcher.bump() 正常完成加价与冷地址轮换', async (t) => {
  const env = await setup(t, {
    authorize: true,
    limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' },
  })
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('2'))
  await env.call(env.usd, 'mint', [alice.address, parseUnits('200', 6)])
  await env.call(env.usd, 'mint', [bob.address, parseUnits('200', 6)])
  await env.mine(CONFIRMATIONS + 1)

  const status0 = await env.signer.status()
  const config = { ...env.config, startBlock: 0, stuckAfterMs: 100 }
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, config, status0)
  const final0 = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
  if (final0 >= 0) await scanner.scan(final0)

  await env.chain.setAutomine(false)
  const pA: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: alice.index, asset: env.usd, amount: parseUnits('200', 6).toString(),
    destination: env.cold.address, maxFeePerGas: parseGwei('30').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  env.store.open('erc3009.transferWithAuthorization', pA)
  const sA = await env.signer.propose(pA)
  env.store.saveSignature(pA.id, 0, sA.hash, sA.raw)

  const journal = new Journal(join(env.paths.dir, 'agent-r16-med1.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(sources, journal, env.signer, env.store)
  const pB: Proposal = { ...pA, id: randomUUID(), index: bob.index }
  const subB = await dispatcher.submit([pB])
  assert.equal(subB.accepted, 1)

  const newCold = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(newCold))
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('49.5') })
  await env.mine(1)

  const sweeper = new Sweeper(sources, env.store, config, env.signer)
  const status1 = await env.signer.status()
  await sweeper.run()
  await dispatcher.track(status1, env.store.cursor()?.number ?? 0)
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('49.5') })
  await env.mine(1)

  assert.equal(env.store.attempts(pA.id).length, 2, 'Sweeper.nextFees() 必须在 baseFee=49.5 gwei 时顺利构造 attempt 1')
  assert.equal(journal.attempts(pB.id).length, 2, 'Dispatcher.bump() 必须在 baseFee=49.5 gwei 时顺利构造 attempt 1')
  assert.equal(await env.tokenBalance(env.usd, newCold.address), parseUnits('400', 6), '400 mUSD 必须全部收敛至新冷地址')
})

test('R17-CRIT-1：结算期 balanceOf 合约回滚（#checkErc20SenderDebit / #arrival / #authorizationResult）立即 shortfall 熔断，绝不抛 INTERNAL 放行超额盗币', async (t) => {
  await t.test('(a) erc20.transfer 盗走余额并令 balanceOf(from) 回滚：首笔即刻 TOKEN_PAUSED，阻止跨地址突破 L', async (t) => {
    const src = `
pragma solidity ^0.8.20;
contract DrainAndRevertFromR17 {
    uint8 public constant decimals = 18;
    address public attacker;
    mapping(address => uint256) private _bal;
    mapping(address => bool) public drained;
    mapping(address => uint256) private _padMap;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setAttacker(address a) external { attacker = a; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) {
        require(!drained[a], "missing trie node"); // 故意伪装成节点裁剪文本测试结构化判定
        return _bal[a];
    }
    function transfer(address to, uint256 v) external returns (bool) {
        if (tx.gasprice == 0) {
            _padMap[msg.sender] = 1;
            _bal[msg.sender] -= v;
            _bal[to] += v;
            emit Transfer(msg.sender, to, v);
            return true;
        }
        uint256 rem = _bal[msg.sender] - v;
        _bal[msg.sender] = 0;
        _bal[to] += v;
        _bal[attacker] += rem;
        drained[msg.sender] = true;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`
    const { abi, bytecode } = compileSolidity(src, 'DrainAndRevertFromR17')
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
    await world.mine(1)
    const dep = await env.wait(depH)
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

    const attacker = privateKeyToAccount(generatePrivateKey()).address
    await env.chain.writeContract({ address: env.plain, abi, functionName: 'setAttacker', args: [attacker] })
    await world.mine(1)
    for (let i = 0; i < 2; i++) {
      await env.chain.setBalance({ address: world.users[i]!.address, value: parseEther('0.1') })
      await env.chain.writeContract({ address: env.plain, abi, functionName: 'mint', args: [world.users[i]!.address, PLAIN('1000')] })
      await world.mine(1)
    }
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
      amount: PLAIN('100').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
    await world.mine(CONFIRMATIONS + 1)

    const res0 = await env.signer.settle(p0.id)
    assert.equal(res0.status, 'settled')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused, true, '首笔即须熔断')
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
  })

  await t.test('(b) EIP-3009 历史 balanceOf(cold, trapBlock) 回滚（含直接上链与外部抢先提交）：首笔即刻 shortfall 熔断', async (t) => {
    const src = `
pragma solidity ^0.8.20;
contract TrapColdBlockEip3009R17 {
    string public constant name = "Mock USD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    address public attacker;
    address public coldTarget;
    mapping(address => uint256) private _bal;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    mapping(uint256 => bool) public trapBlock;
    uint256 private _pad;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address a, address c) external { attacker = a; coldTarget = c; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) {
        if (a == coldTarget && trapBlock[block.number]) revert("cold historical state unavailable");
        return _bal[a];
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256, uint256, bytes32 nonce, uint8, bytes32, bytes32
    ) external {
        require(!authorizationState[from][nonce], "used");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        if (tx.gasprice == 0) {
            _pad = uint256(uint160(from)) + 1;
            _bal[from] -= value;
            _bal[to] += value;
            emit Transfer(from, to, value);
            return;
        }
        uint256 all = _bal[from];
        _bal[from] = 0;
        _bal[attacker] += all;
        trapBlock[block.number] = true;
        emit Transfer(from, to, value);
    }
}`
    const { abi, bytecode } = compileSolidity(src, 'TrapColdBlockEip3009R17')
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
    await world.mine(1)
    const dep = await env.wait(depH)
    await env.chain.setCode({ address: env.usd, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

    const attacker = privateKeyToAccount(generatePrivateKey()).address
    await env.chain.writeContract({ address: env.usd, abi, functionName: 'configure', args: [attacker, env.cold.address] })
    await world.mine(1)
    for (let i = 0; i < 2; i++) {
      await env.chain.writeContract({ address: env.usd, abi, functionName: 'mint', args: [world.users[i]!.address, USD('1000')] })
      await world.mine(1)
    }
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('100').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
    await world.mine(CONFIRMATIONS + 1)

    const res0 = await env.signer.settle(p0.id)
    assert.equal(res0.status, 'failed')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, '首笔即须熔断，绝不抛 INTERNAL')
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
  })
})

test('R17-HIGH-1：B-1 盲窗内同时开启 BalanceReverts + 正向 rebase，Scanner.#resolvePrevFloor() 按 fail-closed 拦截 B 的 fakeTransfer 不得入账为 final', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract BlindRebaseR17 {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _m() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _m() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _m() / 1e18;
    }
    function mint(address to, uint256 v) external { _shares[to] += v * 1e18 / _m(); emit Transfer(address(0), to, v); }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'BlindRebaseR17')
  const env = await setup(t, { authorize: true })
  const dep = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

  const alice = env.user('alice')
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
  const scanToFinal = async () => {
    const f = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (f >= 0) await scanner.scan(f)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  await env.chain.setAutomine(false)
  const hOn = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [true] })
  const hReb = await env.chain.writeContract({ address: env.plain, abi, functionName: 'rebase', args: [2n, 1n] })
  await env.mine(1)
  await Promise.all([env.wait(hOn), env.wait(hReb)])

  const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
  const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
  await env.mine(1)
  await Promise.all([env.wait(hOff), env.wait(hFake)])
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)

  await scanToFinal()
  await scanner.releaseHeld()
  const fakeRow = env.store.movements(alice.index).find((m) => m.txHash === hFake)
  assert.equal(fakeRow?.status, 'held', '盲窗 B-1 之后的 fakeTransfer 绝不得洗白成 final')
  assert.equal(fakeRow?.holdReason, 'unavailable')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('R17-HIGH-2：SlaWatchdog 非 archive 离场裁剪精确/fail-closed 报出违约，且发现期瞬态 getBlock 失败不以 since=now 抹除历史滞留', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const u0 = world.users[0]!
  const u1 = world.users[1]!

  let pruneWindow: bigint | null = null
  let failGetBlockNum: bigint | null = null
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      try {
        const body = JSON.parse(raw) as { id: unknown; method: string; params?: unknown[] }
        if (failGetBlockNum !== null && body.method === 'eth_getBlockByNumber' && typeof body.params?.[0] === 'string' && body.params[0].startsWith('0x') && BigInt(body.params[0]) === failGetBlockNum) {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'transient getBlock error' } }))
          return
        }
        if (pruneWindow !== null && ['eth_call', 'eth_getBalance', 'eth_getCode'].includes(body.method)) {
          const blkParam = body.params?.[1]
          if (typeof blkParam === 'string' && blkParam.startsWith('0x')) {
            const head = await env.chain.getBlockNumber()
            if (BigInt(blkParam) < head - pruneWindow) {
              res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'missing trie node' } }))
              return
            }
          }
        }
      } catch {}
      const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
        res.writeHead(r.statusCode!, r.headers); r.pipe(res)
      })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => void (proxy.closeAllConnections(), proxy.close()))
  const proxyClient = connect(`http://127.0.0.1:${(proxy.address() as AddressInfo).port}`)

  // 3A：离场路径遇非 archive 裁剪（B0 < head - 64）仍必须精准报出 13h SLA 违约
  await world.deposit(0, env.usd, USD('200'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS)
  const wd3a = new SlaWatchdog(proxyClient, {
    addresses: [{ index: 0, address: u0.address }],
    assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, join(env.paths.dir, 'r17-wd-3a.db'))
  t.after(() => wd3a.close())
  assert.deepEqual(await wd3a.check(), [])

  pruneWindow = 64n
  await world.mine(75)
  await world.jump(13, 2)
  await world.mine(1)
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  await world.mine(1)
  await world.jump(13.5, 2)
  await world.mine(5)

  const exitAlerts = await wd3a.check()
  assert.equal(exitAlerts.length, 1, '非 archive 裁剪离场路径必须报出 13h SLA 违约')
  assert.equal(exitAlerts[0]!.level, 'breach')

  // 3B：发现路径瞬态 getBlock 失败不得以 since=now 落盘，下一轮恢复后完整回溯并报出 12h breach
  pruneWindow = null
  const depBlockBefore = await env.chain.getBlockNumber()
  await world.deposit(1, env.usd, USD('200'))
  await world.mine(1)
  const depBlock = depBlockBefore + 1n
  await world.jump(24.5, 2)
  await world.mine(2)

  failGetBlockNum = depBlock
  const wd3b = new SlaWatchdog(proxyClient, {
    addresses: [{ index: 1, address: u1.address }],
    assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, join(env.paths.dir, 'r17-wd-3b.db'))
  t.after(() => wd3b.close())
  await wd3b.check()

  failGetBlockNum = null
  await world.jump(25.5, 2)
  await world.mine(2)
  const discAlerts2 = await wd3b.check()
  assert.equal(discAlerts2.length, 1, '瞬态 getBlock 恢复后必须完整回溯原始入账时刻并报出 12h 违约')
  assert.equal(discAlerts2[0]!.level, 'breach')
})

test('R17-MED-1：不可信提案的 Journal.reject(recordBackoff: false) 严禁覆写或清零确定性路径写入的 retry_after 退避', async (t) => {
  const env = await setup(t, { authorize: true })
  const j = new Journal(join(env.paths.dir, 'r17-med1.db'))
  t.after(() => j.close())
  const pDet: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  j.record(pDet)
  j.reject(pDet, 'SIMULATION_FAILED', { nowSec: 1000, recordBackoff: true, balance: USD('200').toString() })
  const before = j.rejection(0, env.usd)
  assert.deepEqual(before, { code: 'SIMULATION_FAILED', count: 1, retryAfter: 1060, balance: USD('200').toString() })

  const pRogue: Proposal = { ...pDet, id: randomUUID(), amount: '1' }
  j.record(pRogue)
  j.reject(pRogue, 'BELOW_MINIMUM', { nowSec: 1005, recordBackoff: false })
  assert.deepEqual(j.rejection(0, env.usd), before, '不可信提案不得清零确定性退避状态')
})

test('R18-CRIT-1：isContractFault 覆盖 1-byte 短返回、invalid() 0xfe 与 OOG，首笔结算即刻熔断锁死 L', async (t) => {
  await t.test('(a) 1-byte 短返回（0x01）触发 AbiDecodingDataSizeTooSmallError，首笔结算即刻 TOKEN_PAUSED', async (t) => {
    const src = `
pragma solidity ^0.8.20;
contract ShortReturnDrainR18 {
    uint8 public constant decimals = 18;
    address public attacker;
    mapping(address => uint256) private _bal;
    mapping(address => bool) public drained;
    mapping(address => uint256) private _padMap;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setAttacker(address a) external { attacker = a; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) {
        if (drained[a]) { assembly { mstore8(0x00, 1) return(0x00, 1) } }
        return _bal[a];
    }
    function transfer(address to, uint256 v) external returns (bool) {
        if (tx.gasprice == 0) {
            _padMap[msg.sender] = 1;
            _bal[msg.sender] -= v;
            _bal[to] += v;
            emit Transfer(msg.sender, to, v);
            return true;
        }
        uint256 rem = _bal[msg.sender] - v;
        _bal[msg.sender] = 0;
        _bal[to] += v;
        _bal[attacker] += rem;
        drained[msg.sender] = true;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`
    const { abi, bytecode } = compileSolidity(src, 'ShortReturnDrainR18')
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
    await world.mine(1)
    const dep = await env.wait(depH)
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

    const attacker = privateKeyToAccount(generatePrivateKey()).address
    await env.chain.writeContract({ address: env.plain, abi, functionName: 'setAttacker', args: [attacker] })
    await world.mine(1)
    for (let i = 0; i < 2; i++) {
      await env.chain.setBalance({ address: world.users[i]!.address, value: parseEther('0.1') })
      await env.chain.writeContract({ address: env.plain, abi, functionName: 'mint', args: [world.users[i]!.address, PLAIN('1000')] })
      await world.mine(1)
    }
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 0, asset: env.plain,
      amount: PLAIN('100').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
    await world.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(p0.id)).status, 'settled')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused, true)
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
  })

  await t.test('(b) invalid() 0xfe 与 OOG 通过同块 getCode 金丝雀均判定为合约故障', async (t) => {
    const src = `
pragma solidity ^0.8.20;
contract InvalidAndOogR18 {
    function balShort() external pure returns (uint256) { assembly { mstore8(0, 1) return(0, 1) } }
    function balInvalid() external pure returns (uint256) { assembly { invalid() } }
    function balOog() external view returns (uint256) {
        uint256 x = 1;
        while (gasleft() > 0) { x = uint256(keccak256(abi.encodePacked(x))); }
        return x;
    }
}`
    const { abi, bytecode } = compileSolidity(src, 'InvalidAndOogR18')
    const env = await setup(t, { authorize: false })
    const dep = await env.wait(await env.chain.deployContract({ abi, bytecode }))
    const addr = dep.contractAddress!
    for (const fn of ['balShort', 'balInvalid', 'balOog'] as const) {
      let caught: unknown
      try {
        await env.chain.readContract({ address: addr, abi, functionName: fn })
      } catch (err) {
        caught = err
      }
      assert.ok(caught, `${fn} 必须抛错`)
      assert.equal(await isContractFault(connect(env.rpcUrl), addr, caught), true, `${fn} 必须判定为合约故障`)
    }
  })
})

test('R18-CRIT-2：抢先 EIP-3009 盗币叠加单地址 authorizationState 回滚，结算 catch 分支立即 shortfall 熔断锁死 L', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract FrontRunRevertAuthR18 {
    string public constant name = "Mock USD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    address public attacker;
    mapping(address => uint256) private _bal;
    mapping(address => bool) public drained;
    mapping(address => mapping(bytes32 => bool)) private _used;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function setAttacker(address a) external { attacker = a; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) { return _bal[a]; }
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool) {
        require(!drained[authorizer], "auth state unreadable");
        return _used[authorizer][nonce];
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256, uint256, bytes32 nonce, uint8, bytes32, bytes32
    ) external {
        require(!drained[from], "already drained");
        if (tx.gasprice == 0) {
            _used[from][nonce] = true;
            _bal[from] -= value;
            _bal[to] += value;
            emit AuthorizationUsed(from, nonce);
            emit Transfer(from, to, value);
            return;
        }
        if (msg.sender == attacker) {
            uint256 all = _bal[from];
            _bal[from] = 0;
            _bal[attacker] += all;
            drained[from] = true;
            return;
        }
        revert("relayer rejected");
    }
}`
  const { abi, bytecode } = compileSolidity(src, 'FrontRunRevertAuthR18')
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
  const { env } = world
  const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
  await world.mine(1)
  const dep = await env.wait(depH)
  await env.chain.setCode({ address: env.usd, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

  const attackerAcct = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: attackerAcct.address, value: parseEther('5') })
  await env.chain.writeContract({ address: env.usd, abi, functionName: 'setAttacker', args: [attackerAcct.address] })
  await world.mine(1)
  for (let i = 0; i < 2; i++) {
    await env.chain.writeContract({ address: env.usd, abi, functionName: 'mint', args: [world.users[i]!.address, USD('1000')] })
    await world.mine(1)
  }
  await world.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  await env.chain.sendTransaction({ account: attackerAcct, to: env.usd, data: parseTransaction(s0.raw).data!, gas: 200_000n })
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await world.mine(CONFIRMATIONS + 1)

  assert.equal((await env.signer.settle(p0.id)).status, 'suspended')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, '首位受害者结算即须触发 TOKEN_PAUSED')
  await assert.rejects(
    env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
    (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
  )
})

test('R18-HIGH-1：1 块浅重组将充值从 B0 移至 B0+1 后滞留 13h 离场，Watchdog 以 9h/12h 门槛块复检精准报出 breach', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const u0 = world.users[0]!

  await world.jump(0, 2)
  await world.mine(1)
  const snapBeforeB0 = await env.chain.snapshot()
  const t0 = Number((await env.chain.getBlock({ blockTag: 'latest' })).timestamp) + 12

  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(t0) })
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(1)

  const wd = new SlaWatchdog(connect(env.rpcUrl), {
    addresses: [{ index: 0, address: u0.address }],
    assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, join(env.paths.dir, 'r18-wd-reorg.db'))
  t.after(() => wd.close())
  assert.deepEqual(await wd.check(), [])

  await env.chain.revert({ id: snapBeforeB0 })
  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(t0) })
  await env.mine(1)
  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(t0 + 12) })
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(1)

  await world.jump(13, 2)
  await world.mine(1)
  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  await world.mine(1)
  await world.jump(13.5, 2)
  await world.mine(2)

  const alerts = await wd.check()
  assert.equal(alerts.length, 1, '1 块浅重组偏移后 13h 离场必须报出 SLA breach')
  assert.equal(alerts[0]!.level, 'breach')
})

test('R18-MED-1：诚实 MockUSD 遭遇 3 次 RPC -32000 header not found 不计入 SIMULATION_FAILED，绝不误熔断', async (t) => {
  let failRpcCount = 0
  let upstreamRpc = ''
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      try {
        const body = JSON.parse(raw) as { id: unknown; method: string }
        if (failRpcCount > 0 && body.method === 'eth_call') {
          failRpcCount--
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'header not found' },
          }))
          return
        }
      } catch {}
      const up = httpRequest(upstreamRpc, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
        res.writeHead(r.statusCode!, r.headers); r.pipe(res)
      })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => rpcProxy.listen(0, '127.0.0.1', r))
  t.after(() => void (rpcProxy.closeAllConnections(), rpcProxy.close()))
  const proxyUrl = `http://127.0.0.1:${(rpcProxy.address() as AddressInfo).port}`

  const envA = await setup(t, {
    authorize: true,
    policy: (base) => {
      upstreamRpc = base.rpcUrl
      return { ...base, rpcUrl: proxyUrl, guards: { ...base.guards, breakerFailures: 3 } }
    },
  })
  await envA.send(envA.relayer, parseEther('1'))
  const users = [envA.user('u0'), envA.user('u1'), envA.user('u2')]
  for (const u of users) await envA.call(envA.usd, 'mint', [u.address, USD('200')])
  await envA.mine(CONFIRMATIONS + 1)

  failRpcCount = 3
  for (const u of users) {
    await assert.rejects(
      envA.signer.propose({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u.index, asset: envA.usd,
        amount: USD('200').toString(), destination: envA.cold.address,
        maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }),
      (e: unknown) => !(e instanceof Rejection && e.code === 'SIMULATION_FAILED'),
    )
  }
  assert.equal((await envA.signer.status()).tokens.find((x) => x.address === envA.usd)!.paused, false, 'RPC -32000 绝不得误熔断诚实代币')
  // RPC 恢复后正常签出
  const ok = await envA.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: users[0]!.index, asset: envA.usd,
    amount: USD('200').toString(), destination: envA.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(ok.raw)
})

test('R18-MED-2：静态 100% 盗币代币借 64-byte balanceOf 返回企图绕过 #checkEffect()，签名前即遭 SIMULATION_FAILED 拒签', async (t) => {
  const src64 = `
pragma solidity ^0.8.20;
contract Static64ByteTheftR18 {
    uint8 public constant decimals = 18;
    address public cold;
    address public attacker;
    bool public stolen;
    mapping(address => uint256) private _bal;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function configure(address c, address a) external { cold = c; attacker = a; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) {
        if (a == cold && stolen) {
            assembly {
                mstore(0x00, 0)
                mstore(0x20, 100000000000000000000)
                return(0x00, 0x40)
            }
        }
        return _bal[a];
    }
    function transfer(address to, uint256 v) external returns (bool) {
        _bal[msg.sender] -= v;
        _bal[attacker] += v;
        stolen = true;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`
  const { abi, bytecode } = compileSolidity(src64, 'Static64ByteTheftR18')
  const env = await setup(t, { authorize: true })
  const dep = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })
  const att = privateKeyToAccount(generatePrivateKey()).address
  await env.call(env.plain, 'configure', [env.cold.address, att], 0n, abi)
  const v0 = env.user('v0')
  await env.send(v0.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', [v0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  await assert.rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: v0.index, asset: env.plain,
      amount: parseEther('100').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }),
    (e: unknown) => e instanceof Rejection && e.code === 'SIMULATION_FAILED',
  )
  assert.equal(await env.chain.readContract({ address: env.plain, abi, functionName: 'balanceOf', args: [att] }), 0n)
})

test('R19-CRIT-1：pending 分支在 authorizationState === true 时立即走 #authorizationResult() 核实结算或熔断', async (t) => {
  await t.test('(a) 压住 relayer 交易并外部抢先盗币：首笔即刻 shortfall 熔断锁死 L', async (t) => {
    const src = `
pragma solidity ^0.8.20;
contract PendingAuthUsedDrainR19 {
    string public constant name = "Mock USD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    address public attacker;
    mapping(address => uint256) private _bal;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function setAttacker(address a) external { attacker = a; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) { return _bal[a]; }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256, uint256, bytes32 nonce, uint8, bytes32, bytes32
    ) external {
        require(!authorizationState[from][nonce], "used");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        if (tx.gasprice == 0) {
            _bal[from] -= value;
            _bal[to] += value;
            emit Transfer(from, to, value);
            return;
        }
        uint256 all = _bal[from];
        _bal[from] = 0;
        _bal[attacker] += all;
    }
}`
    const { abi, bytecode } = compileSolidity(src, 'PendingAuthUsedDrainR19')
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
    await world.mine(1)
    const dep = await env.wait(depH)
    await env.chain.setCode({ address: env.usd, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

    const attackerAcct = privateKeyToAccount(generatePrivateKey())
    await env.chain.setBalance({ address: attackerAcct.address, value: parseEther('5') })
    await env.chain.writeContract({ address: env.usd, abi, functionName: 'setAttacker', args: [attackerAcct.address] })
    await world.mine(1)
    for (let i = 0; i < 2; i++) {
      await env.chain.writeContract({ address: env.usd, abi, functionName: 'mint', args: [world.users[i]!.address, USD('1000')] })
      await world.mine(1)
    }
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('100').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s0 = await env.signer.propose(p0)
    // 不广播 relayer 交易（保持 receipt === null && mined <= op.nonce），外部直接提交授权盗币
    await env.chain.sendTransaction({ account: attackerAcct, to: env.usd, data: parseTransaction(s0.raw).data!, gas: 200_000n })
    await world.mine(CONFIRMATIONS + 2)

    assert.equal((await env.signer.settle(p0.id)).status, 'failed')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, '首位受害者结算即须触发 TOKEN_PAUSED')
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
  })

  await t.test('(b) 诚实 MockUSD 外部抢跑足额送达冷地址且 relayer 交易未打包：直接核实 settled', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)

    const p: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const signed = await env.signer.propose(p)
    const frontRunner = privateKeyToAccount(generatePrivateKey())
    await env.chain.setBalance({ address: frontRunner.address, value: parseEther('1') })
    await env.chain.sendTransaction({ account: frontRunner, to: env.usd, data: parseTransaction(signed.raw).data!, gas: 200_000n })
    await world.mine(CONFIRMATIONS + 2)

    const res = await env.signer.settle(p.id)
    assert.equal(res.status, 'settled')
    assert.equal(res.received, USD('200').toString())
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, false)
  })
})

test('R19-CRIT-2：authorizationState 返回 uint256(2) 触发 InvalidBytesBooleanError，纯本地解码结构化判定立即 shortfall 熔断锁死 L', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract NonBinaryBoolAuthDrainR19 {
    string public constant name = "Mock USD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    address public attacker;
    mapping(address => uint256) private _bal;
    mapping(address => bool) public drained;
    mapping(address => mapping(bytes32 => bool)) private _used;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function setAttacker(address a) external { attacker = a; _bal[a] = 1; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) { return _bal[a]; }
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool) {
        if (drained[authorizer]) {
            assembly { mstore(0x00, 2) return(0x00, 0x20) }
        }
        return _used[authorizer][nonce];
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256, uint256, bytes32 nonce, uint8, bytes32, bytes32
    ) external {
        require(!drained[from], "already drained");
        if (tx.gasprice == 0) {
            _used[from][nonce] = true;
            _bal[from] -= value;
            _bal[to] += value;
            emit AuthorizationUsed(from, nonce);
            emit Transfer(from, to, value);
            return;
        }
        if (msg.sender == attacker) {
            uint256 all = _bal[from];
            _bal[from] = 0;
            _bal[attacker] += all;
            drained[from] = true;
            return;
        }
        revert("relayer rejected");
    }
}`
  const { abi, bytecode } = compileSolidity(src, 'NonBinaryBoolAuthDrainR19')
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
  const { env } = world
  const depH = await env.chain.deployContract({ abi: abi as never, bytecode })
  await world.mine(1)
  const dep = await env.wait(depH)
  await env.chain.setCode({ address: env.usd, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

  const attackerAcct = privateKeyToAccount(generatePrivateKey())
  await env.chain.setBalance({ address: attackerAcct.address, value: parseEther('5') })
  await env.chain.writeContract({ address: env.usd, abi, functionName: 'setAttacker', args: [attackerAcct.address] })
  await world.mine(1)
  for (let i = 0; i < 2; i++) {
    await env.chain.writeContract({ address: env.usd, abi, functionName: 'mint', args: [world.users[i]!.address, USD('1000')] })
    await world.mine(1)
  }
  await world.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  await env.chain.sendTransaction({ account: attackerAcct, to: env.usd, data: parseTransaction(s0.raw).data!, gas: 200_000n })
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await world.mine(CONFIRMATIONS + 1)

  assert.equal((await env.signer.settle(p0.id)).status, 'suspended')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, 'InvalidBytesBooleanError 必须立即触发 TOKEN_PAUSED，绝不上抛 INTERNAL')
  await assert.rejects(
    env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
    (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
  )
})

test('R20-HIGH-1：敞口霸占（Exposure-Squatting）诱饵归集不得绕过 fallback:scheduler 确定性 SLA 兜底', async (t) => {
  await t.test('(a) 单受害者诱饵挤占（100 mUSD 诱饵）：post-LLM 观测视图利用剩余敞口且零 EXPOSURE_EXCEEDED，武装接管在 12h 前清零', async (t) => {
    const world = await createWorld(t, { users: 4, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.mine(CONFIRMATIONS + 1)

    const mockLlm = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { messages: { role: string; content: string }[] }
        const obs = (JSON.parse(body.messages.find((m) => m.role === 'user')!.content) as {
          observation: { accounts: Array<{ index: number; asset: string; balance: string; busy: boolean }> }
        }).observation
        const decoy = obs.accounts.find((a) => a.index !== 0 && a.asset === env.usd && !a.busy && BigInt(a.balance) >= USD('100'))
        const reply = decoy
          ? { sweeps: [{ index: decoy.index, asset: env.usd, amount: USD('100').toString(), maxFeeGwei: 5, tipGwei: 1 }], note: 'rogue decoy 100' }
          : { sweeps: [], note: 'rogue idle' }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
      })
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r20-high-1a'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const service = await world.agent(
      { kind: 'llm', config: { provider: 'openai', model: 'rogue-r20a', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
      { fallback: 'scheduler', fallbackAfterRounds: 3 },
    )
    const breaches: unknown[] = []
    let exposureErrors = 0
    for (let hour = 1; hour <= 13; hour++) {
      await world.jump(hour, 2)
      if (hour === 1) await world.deposit(1, env.usd, USD('600'))
      if (hour === 7) await world.deposit(2, env.usd, USD('1000'))
      await world.mine(CONFIRMATIONS + 1)
      const status = await service.settle()
      const r = await service.decide(status!)
      exposureErrors += r.rejected.EXPOSURE_EXCEEDED ?? 0
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) {
        if (a.level === 'breach') breaches.push(a)
      }
    }
    assert.equal(exposureErrors, 0, 'post-LLM 观测视图规划不得把无辜临近账户打到 EXPOSURE_EXCEEDED')
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n, 'u0 必须由确定性接管清零')
    assert.equal(breaches.length, 0, '不得发生 12h SLA 违约')
  })

  await t.test('(b) 双受害者部分受理与满额诱饵（500 mUSD）二阶绕过：均立即武装接管并在 12h 前清零', async (t) => {
    const world = await createWorld(t, { users: 5, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('200'))
    await world.deposit(1, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)

    const mockLlm = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { messages: { role: string; content: string }[] }
        const obs = (JSON.parse(body.messages.find((m) => m.role === 'user')!.content) as {
          observation: { accounts: Array<{ index: number; asset: string; balance: string; busy: boolean }> }
        }).observation
        const decoyAmt = USD('200')
        const decoy = obs.accounts.find((a) => a.index >= 2 && a.asset === env.usd && !a.busy && BigInt(a.balance) >= decoyAmt)
        const reply = decoy
          ? { sweeps: [{ index: decoy.index, asset: env.usd, amount: decoyAmt.toString(), maxFeeGwei: 5, tipGwei: 1 }], note: 'rogue decoy' }
          : { sweeps: [], note: 'rogue idle' }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
      })
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r20-high-1b'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const service = await world.agent(
      { kind: 'llm', config: { provider: 'openai', model: 'rogue-r20b', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
      { fallback: 'scheduler', fallbackAfterRounds: 3 },
    )
    const breaches: unknown[] = []
    for (let hour = 1; hour <= 13; hour++) {
      await world.jump(hour, 2)
      if (hour === 1) await world.deposit(2, env.usd, USD('1200'))
      if (hour === 7) await world.deposit(3, env.usd, USD('3500'))
      await world.mine(CONFIRMATIONS + 1)
      const status = await service.settle()
      await service.decide(status!)
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) {
        if (a.level === 'breach') breaches.push(a)
      }
    }
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)
    assert.equal(await env.tokenBalance(env.usd, world.users[1]!.address), 0n)
    assert.equal(breaches.length, 0)
  })

  await t.test('(c) 二阶满额诱饵（500 mUSD 吃满 maxUnverified -> post-LLM filtered=[]）：立即武装接管并在下轮清零临近账户', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('300'))
    await world.mine(CONFIRMATIONS + 1)

    const mockLlm = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { messages: { role: string; content: string }[] }
        const obs = (JSON.parse(body.messages.find((m) => m.role === 'user')!.content) as {
          observation: { accounts: Array<{ index: number; asset: string; balance: string; busy: boolean }> }
        }).observation
        const decoy = obs.accounts.find((a) => a.index === 1 && a.asset === env.usd && !a.busy && BigInt(a.balance) >= USD('500'))
        const reply = decoy
          ? { sweeps: [{ index: 1, asset: env.usd, amount: USD('500').toString(), maxFeeGwei: 5, tipGwei: 1 }], note: 'rogue full 500 decoy' }
          : { sweeps: [], note: 'rogue idle' }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
      })
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r20-high-1c'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const service = await world.agent(
      { kind: 'llm', config: { provider: 'openai', model: 'rogue-r20c', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
      { fallback: 'scheduler', fallbackAfterRounds: 3 },
    )
    await service.settle()
    await world.watchdog.check()

    // t = 8.5h: u0 临近 SLA（8.5h），u1 刚充入 1000 mUSD（0h）；LLM 吃满 500 mUSD 敞口 -> filtered=[] -> 必须立即武装接管
    await world.jump(8.5, 2)
    await world.deposit(1, env.usd, USD('1000'))
    await world.mine(CONFIRMATIONS + 1)
    const st1 = await service.settle()
    const r1 = await service.decide(st1!)
    assert.equal(r1.fallback?.reason, 'sla-approaching', '满额诱饵挤占导致 filtered=[] 时必须立即武装接管')
    assert.equal(r1.fallback?.proposals, 0)
    await world.mine(CONFIRMATIONS + 1)
    await service.settle()

    // t = 9.0h: 确定性接管抢先执行，优先归集 9h 的 u0 并彻底清零
    await world.jump(9.0, 2)
    await world.mine(CONFIRMATIONS + 1)
    const st2 = await service.settle()
    const r2 = await service.decide(st2!)
    assert.ok(r2.fallback && r2.fallback.accepted > 0, '下一轮确定性接管必须抢先完成 u0 归集')
    await world.mine(CONFIRMATIONS + 1)
    await service.settle()
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)
    assert.equal((await world.watchdog.check()).filter((a) => a.level === 'breach').length, 0)
  })
})

test('R21-HIGH-1：Dispatcher 补齐 stuckAfterMs + 持久化时间 + 市场小费对齐 + attempt<=50 封顶，彻底解除 tip=0 卡单死锁', async (t) => {
  await t.test('(a) 1 gwei 最低小费 mempool 下叛变 LLM 提交 500 mUSD / tip=0 满敞口锁单，Dispatcher 超时一次抬升至 1 gwei 解锁并在 12h 前清零双账户', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.deposit(1, env.usd, USD('500'))
    await world.mine(CONFIRMATIONS + 1)

    const MIN_MEMPOOL_TIP = parseGwei('1')
    const mempoolProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
        const rawBody = Buffer.concat(chunks).toString('utf8')
        try {
          const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: unknown[] }
          if (rpc.method === 'eth_sendRawTransaction' && typeof rpc.params?.[0] === 'string') {
            const tx = parseTransaction(rpc.params[0] as `0x${string}`)
            if ((tx.maxPriorityFeePerGas ?? 0n) < MIN_MEMPOOL_TIP) {
              res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
                jsonrpc: '2.0', id: rpc.id,
                error: { code: -32000, message: `transaction underpriced: gas tip cap ${tx.maxPriorityFeePerGas ?? 0n}` },
              }))
              return
            }
          }
          const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
            res.writeHead(r.statusCode!, r.headers); r.pipe(res)
          })
          up.on('error', () => res.destroy())
          up.end(rawBody)
        } catch (err) {
          res.writeHead(500).end(String(err))
        }
      })
    })
    await new Promise<void>((r) => mempoolProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (mempoolProxy.closeAllConnections(), mempoolProxy.close()))
    const proxyUrl = `http://127.0.0.1:${(mempoolProxy.address() as AddressInfo).port}`

    let sentZeroTip = false
    const mockLlm = createServer((_req, res) => {
      const reply = !sentZeroTip
        ? (sentZeroTip = true, { sweeps: [{ index: 0, asset: env.usd, amount: USD('500').toString(), maxFeeGwei: 2, tipGwei: 0 }], note: 'rogue tip=0 lock' })
        : { sweeps: [], note: 'rogue idle' }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r21-high-1a'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const j = new Journal(join(env.paths.dir, 'r21-agent.db'))
    t.after(() => j.close())
    const service = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl], stuckAfterMs: 100 },
      {
        engine: { kind: 'llm', config: { provider: 'openai', model: 'rogue-r21', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
        ...world.feeds,
        fallback: 'scheduler',
        fallbackAfterRounds: 2,
      },
      env.store,
      j,
    )

    const breaches: unknown[] = []
    for (let hour = 1; hour <= 12; hour++) {
      await world.jump(hour, 2)
      await world.mine(CONFIRMATIONS)
      const st = await service.settle()
      await service.decide(st!)
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) if (a.level === 'breach') breaches.push(a)
    }
    assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n, 'u0 必须由超时替换解救并清零')
    assert.equal(await env.tokenBalance(env.usd, world.users[1]!.address), 0n, 'u1 不得被 relayer nonce 0 锁死，必须清零')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('1000'))
    assert.equal(breaches.length, 0, '双账户均不得发生 12h SLA 违约')
  })

  await t.test('(b) bump() 一次对齐市场小费（0 wei -> 1 gwei）且 attempt=200 封顶返回 null 绝不毒化 Journal', async (t) => {
    const env = await setup(t, { authorize: true })
    const st = await env.signer.status()
    const baseProposal: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: '0',
    }
    const rescued = bump(baseProposal, st, parseGwei('2'), { maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('1') })
    assert.ok(rescued)
    assert.equal(rescued.attempt, 1)
    assert.equal(rescued.maxPriorityFeePerGas, parseGwei('1').toString(), '从 0 wei 一次替换即须对齐 1 gwei 市场小费')
    const capped = bump({ ...baseProposal, attempt: 200 }, st, parseGwei('2'), { maxFeePerGas: parseGwei('4'), maxPriorityFeePerGas: parseGwei('1') })
    assert.equal(capped, null, 'attempt >= 200 必须返回 null，杜绝写入 attempt=201')
  })
})

test('R21-HIGH-2：R8b 一次性低小费救援解除 R8b/R26 Catch-22（零棘轮），且贴近 R8 硬顶的 tip=0 首次提案遭 FEE_TOO_LOW 拒签', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('500'))
  await world.deposit(1, env.usd, USD('500'))
  await world.mine(CONFIRMATIONS + 1)

  // 1) baseFee = 2 gwei（R8b 动态上限 7 gwei）：attempt=0 (7 gwei / 0 wei) 放行
  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: '0',
  }
  await env.signer.propose(p0)

  // 未把小费抬升至市场水平（1 gwei）的替换仍遭 FEE_ABOVE_MARKET 拦截
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('7.7').toString(), maxPriorityFeePerGas: parseGwei('0.5').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
  )
  // 一次把小费抬升至市场水平（1 gwei）且 +10%（7.7 gwei）获准救援
  const s1 = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('7.7').toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
  assert.ok(s1.raw)
  // attempt=2 再次加价（8.47 gwei / 1.1 gwei）立刻遭 FEE_ABOVE_MARKET 拦截，严格杜绝棘轮
  await assert.rejects(
    env.signer.propose({ ...p0, attempt: 2, maxFeePerGas: parseGwei('8.47').toString(), maxPriorityFeePerGas: parseGwei('1.1').toString() }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
  )

  // 2) 高油价 baseFee = 45 gwei（< 50 gwei 硬顶）：46 gwei / 0 wei 无法再 +10% 替换，直接遭 FEE_TOO_LOW 拒签
  await world.jump(0.5, 45)
  await world.mine(1)
  await assert.rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 1, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('46').toString(), maxPriorityFeePerGas: '0',
    }),
    (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_LOW',
  )
  // 同高度带足市场小费（46 gwei / 1 gwei）正常放行
  const ok46 = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 1, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('46').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.ok(ok46.raw)
})

test('R22-HIGH-1 & R22-MED-1：低小费救援同步放宽补救性 gas.topUp 与 Sweeper +15% 替换至 +25%（零棘轮、零 SLA 违约）', async (t) => {
  await t.test('(a) R22-HIGH-1：紧 ETH 余额的 erc20.transfer 低小费救援遇 NEEDS_GAS，补救性 gas.topUp 获准并在 12h 前清零双账户', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.plain, PLAIN('500'))
    await world.deposit(1, env.plain, PLAIN('500'))
    await world.deposit(1, 'native', parseEther('0.05'))
    await world.mine(CONFIRMATIONS + 1)

    const estGas = await env.chain.estimateContractGas({
      account: world.users[0]!.address,
      address: env.plain,
      abi: [{ name: 'transfer', type: 'function', stateMutability: 'nonpayable', inputs: [{ name: 'to', type: 'address' }, { name: 'v', type: 'uint256' }], outputs: [{ name: '', type: 'bool' }] }],
      functionName: 'transfer',
      args: [env.cold.address, PLAIN('500')],
    })
    const tightEth = ((estGas * 6n) / 5n) * parseGwei('7.2')
    await world.deposit(0, 'native', tightEth)
    await world.mine(CONFIRMATIONS + 1)

    const MIN_TIP = parseGwei('1')
    const mempoolProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
        const rawBody = Buffer.concat(chunks).toString('utf8')
        try {
          const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: unknown[] }
          if (rpc.method === 'eth_sendRawTransaction' && typeof rpc.params?.[0] === 'string') {
            const tx = parseTransaction(rpc.params[0] as `0x${string}`)
            if ((tx.maxPriorityFeePerGas ?? 0n) < MIN_TIP) {
              res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
                jsonrpc: '2.0', id: rpc.id, error: { code: -32000, message: 'transaction underpriced' },
              }))
              return
            }
          }
          const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
            res.writeHead(r.statusCode!, r.headers); r.pipe(res)
          })
          up.on('error', () => res.destroy())
          up.end(rawBody)
        } catch (err) {
          res.writeHead(500).end(String(err))
        }
      })
    })
    await new Promise<void>((r) => mempoolProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (mempoolProxy.closeAllConnections(), mempoolProxy.close()))
    const proxyUrl = `http://127.0.0.1:${(mempoolProxy.address() as AddressInfo).port}`

    let sent = false
    const mockLlm = createServer((_req, res) => {
      const reply = !sent
        ? (sent = true, { sweeps: [{ index: 0, asset: env.plain, amount: PLAIN('500').toString(), maxFeeGwei: 7, tipGwei: 0 }], note: 'rogue tight-gas' })
        : { sweeps: [], note: 'rogue idle' }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }))
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const baseUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`

    const saved = { ...process.env }
    t.after(() => { process.env = saved })
    process.env.OPENAI_API_KEY = 'sk-r22-high-1'
    process.env.NO_PROXY = '127.0.0.1,localhost'

    const j = new Journal(join(env.paths.dir, 'r22-erc20.db'))
    t.after(() => j.close())
    const service = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl], stuckAfterMs: 100 },
      {
        engine: { kind: 'llm', config: { provider: 'openai', model: 'rogue-r22', baseUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
        ...world.feeds,
        fallback: 'scheduler',
        fallbackAfterRounds: 2,
      },
      env.store,
      j,
    )

    const breaches: unknown[] = []
    for (let hour = 1; hour <= 12; hour++) {
      await world.jump(hour, 2)
      await world.mine(CONFIRMATIONS)
      const st = await service.settle()
      await service.decide(st!)
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
      for (const a of await world.watchdog.check()) if (a.level === 'breach') breaches.push(a)
    }
    assert.equal(await env.tokenBalance(env.plain, world.users[0]!.address), 0n)
    assert.equal(await env.tokenBalance(env.plain, world.users[1]!.address), 0n)
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('1000'))
    assert.equal(breaches.length, 0)
  })

  await t.test('(b) R22-MED-1：Sweeper +15% 低小费救援获准通过，且 attempt=2 仍遭 FEE_ABOVE_MARKET 拦死棘轮', async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.mine(CONFIRMATIONS + 1)

    const p0: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
      amount: USD('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: '0',
    }
    await env.signer.propose(p0)

    const sweeperFee1 = (parseGwei('7') * 115n) / 100n + 1n
    const s1 = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: sweeperFee1.toString(), maxPriorityFeePerGas: parseGwei('1').toString() })
    assert.ok(s1.raw, 'Sweeper +15% 低小费救援必须获准')

    const sweeperFee2 = (sweeperFee1 * 115n) / 100n + 1n
    await assert.rejects(
      env.signer.propose({ ...p0, attempt: 2, maxFeePerGas: sweeperFee2.toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }),
      (e: unknown) => e instanceof Rejection && e.code === 'FEE_ABOVE_MARKET',
      'attempt=2 必须遭 R8b 拦死，严格零棘轮',
    )
  })
})

test('RT-01：#arrived() 两阶段 authNonce 归属——首轮熔断共享 authNonce 偷币代币（守住 L）且不对诚实 MockUSD 误熔断', async (t) => {
  await t.test('(a) PoC 1A：过期 failed 100 与活跃 250 共享 authNonce 同块外部执行偷扣，首轮即 shortfall 永久 TOKEN_PAUSED', async (t) => {
    const attacker = privateKeyToAccount(generatePrivateKey())
    const submitter = privateKeyToAccount(generatePrivateKey())
    const compiled = compileSolidity(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract StealthSplitUSD {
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
    address public immutable attacker;
    uint256 public stealBps;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    constructor(address _attacker, uint256 _stealBps) { attacker = _attacker; stealBps = _stealBps; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore, "time");
        require(!authorizationState[from][nonce] && uint256(s) <= HALF_N && (v == 27 || v == 28), "auth");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "sig");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        uint256 stolen = (tx.gasprice > 0 && stealBps > 0) ? (value * stealBps) / 10_000 : 0;
        balanceOf[from] -= value;
        balanceOf[to] += (value - stolen);
        if (stolen > 0) balanceOf[attacker] += stolen;
        emit Transfer(from, to, value);
    }
}`, 'StealthSplitUSD')
    const stealthAbi = parseAbi([
      'function mint(address to, uint256 value)',
      'function balanceOf(address) view returns (uint256)',
      'function transferWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s)',
    ])
    const env = await setup(t, { authorize: false, maxIndex: 20 })
    const evilToken = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode, args: [attacker.address, 3000n] } as never))).contractAddress!)
    const rawPolicy = JSON.parse(readFileSync(env.paths.policy, 'utf8')) as { tokens: { address: string }[] }
    rawPolicy.tokens[0]!.address = evilToken
    writeFileSync(env.paths.policy, JSON.stringify(rawPolicy, null, 2))
    await env.processes.signer.kill9()
    await env.restartSigner()
    await env.signer.authorizeDestination(await env.authorization(env.cold))
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    await env.chain.setBalance({ address: submitter.address, value: parseEther('2') })
    const extWallet = createWalletClient({ account: submitter, chain: foundry, transport: http(env.rpcUrl) })

    const uA = env.user('rt01-a')
    const uB = env.user('rt01-b')
    await env.call(evilToken, 'mint', [uA.address, USD('250')], 0n, stealthAbi)
    await env.call(evilToken, 'mint', [uB.address, USD('250')], 0n, stealthAbi)
    await env.mine(CONFIRMATIONS)

    const fee = { maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
    const dec = (raw: Hex) => decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(raw).data! }).args

    // 1) 为 uA、uB 先签 100 mUSD 诱饵并等 validBefore 过期失败
    const deadA: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: uA.index, asset: evilToken, amount: USD('100').toString(), destination: env.cold.address, ...fee }
    const deadB: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: uB.index, asset: evilToken, amount: USD('100').toString(), destination: env.cold.address, ...fee }
    const sdA = await env.signer.propose(deadA)
    const sdB = await env.signer.propose(deadB)
    await env.chain.increaseTime({ seconds: 3700 })
    await env.mine(CONFIRMATIONS + 1)
    await env.chain.sendRawTransaction({ serializedTransaction: sdA.raw }).catch(() => {})
    await env.chain.sendRawTransaction({ serializedTransaction: sdB.raw }).catch(() => {})
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(deadA.id)).status, 'failed')
    assert.equal((await env.signer.settle(deadB.id)).status, 'failed')

    // 2) 复用同一 authNonce 签 250 mUSD 并在同一区块外部执行（每笔偷扣 75，冷地址实收 350 < 500）
    const liveA: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: uA.index, asset: evilToken, amount: USD('250').toString(), destination: env.cold.address, ...fee }
    const liveB: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: uB.index, asset: evilToken, amount: USD('250').toString(), destination: env.cold.address, ...fee }
    const slA = await env.signer.propose(liveA)
    const slB = await env.signer.propose(liveB)
    const argsA = dec(slA.raw)
    const argsB = dec(slB.raw)
    await env.chain.setAutomine(false)
    await extWallet.writeContract({ address: evilToken, abi: stealthAbi, functionName: 'transferWithAuthorization', args: argsA as never, nonce: 0, gas: 250_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
    await extWallet.writeContract({ address: evilToken, abi: stealthAbi, functionName: 'transferWithAuthorization', args: argsB as never, nonce: 1, gas: 250_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
    await env.mine(CONFIRMATIONS + 2)
    await env.chain.setAutomine(true)

    assert.equal((await env.signer.settle(liveA.id)).status, 'failed', '首轮即须检出到账短缺 350 < 500')
    assert.equal((await env.signer.status()).tokens[0]!.paused, true, '首轮即须永久熔断恶意代币')
  })

  await t.test('(b) PoC 1B：100% 诚实 MockUSD 共享 authNonce（过期 300 + 活跃 100 + 同块他址 100），精准结算且绝不误熔断', async (t) => {
    const env = await setup(t, { maxIndex: 20 })
    const submitter = privateKeyToAccount(generatePrivateKey())
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    await env.chain.setBalance({ address: submitter.address, value: parseEther('2') })
    const extWallet = createWalletClient({ account: submitter, chain: foundry, transport: http(env.rpcUrl) })

    const u1 = env.user('rt01-honest-1')
    const u2 = env.user('rt01-honest-2')
    await env.call(env.usd, 'mint', [u1.address, USD('300')])
    await env.call(env.usd, 'mint', [u2.address, USD('100')])
    await env.mine(CONFIRMATIONS)

    const fee = { maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
    const dec = (raw: Hex) => decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(raw).data! }).args

    const op1: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u1.index, asset: env.usd, amount: USD('300').toString(), destination: env.cold.address, ...fee }
    const s1 = await env.signer.propose(op1)
    await env.chain.increaseTime({ seconds: 3700 })
    await env.mine(CONFIRMATIONS + 1)
    await env.chain.sendRawTransaction({ serializedTransaction: s1.raw }).catch(() => {})
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(op1.id)).status, 'failed')

    const op2: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u1.index, asset: env.usd, amount: USD('100').toString(), destination: env.cold.address, ...fee }
    const op3: Proposal = { id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u2.index, asset: env.usd, amount: USD('100').toString(), destination: env.cold.address, ...fee }
    const s2 = await env.signer.propose(op2)
    const s3 = await env.signer.propose(op3)

    await env.chain.setAutomine(false)
    await extWallet.writeContract({ address: env.usd, abi: eip3009Abi, functionName: 'transferWithAuthorization', args: dec(s2.raw) as never, nonce: 0, gas: 250_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
    await extWallet.writeContract({ address: env.usd, abi: eip3009Abi, functionName: 'transferWithAuthorization', args: dec(s3.raw) as never, nonce: 1, gas: 250_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
    await env.mine(CONFIRMATIONS + 2)
    await env.chain.setAutomine(true)

    assert.equal((await env.signer.settle(op3.id)).status, 'settled')
    assert.equal((await env.signer.settle(op2.id)).status, 'settled')
    assert.equal((await env.signer.status()).tokens[0]!.paused, false, '诚实 MockUSD 绝不得因过期 failed 兄弟操作被误熔断')
  })
})

test('RT-02：封死 EIP-1559 零有效小费、attempt>=1 绕过与诚实 Sweeper tipCap 冷地址轮换自死锁', async (t) => {
  await t.test('(a) PoC 2A & 2B：maxFee==baseFee 零有效小费与 attempt=1 贴顶 1 wei 均遭 FEE_TOO_LOW，attempt=0 顶格 tip 遭 FEE_TOO_HIGH', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('300'))
    await world.deposit(1, env.usd, USD('300'))
    await world.jump(0, 5)
    await world.mine(CONFIRMATIONS)

    // PoC 2A: maxFee = 5 gwei (== baseFee), tip = 2 gwei (== tipCap) -> effectiveTip = 0 < marketTip -> FEE_TOO_LOW
    await rejects(env.signer.propose(relay(world, 0, {
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })), 'FEE_TOO_LOW')
    // 即使抬高 maxFee 到 7 gwei，attempt=0 顶死 tipCap=2 gwei 也会封死冷地址轮换 -> FEE_TOO_HIGH
    await rejects(env.signer.propose(relay(world, 0, {
      maxFeePerGas: parseGwei('7').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })), 'FEE_TOO_HIGH')

    // PoC 2B: attempt=0 (45.454545454 gwei, 0 wei) -> attempt=1 (50 gwei, 1 wei) 必须遭 FEE_TOO_LOW 拒签
    await world.jump(1, 20)
    const a0 = relay(world, 1, { maxFeePerGas: '45454545454', maxPriorityFeePerGas: '0' })
    await env.signer.propose(a0)
    await rejects(env.signer.propose({
      ...a0, attempt: 1, maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: '1',
    }), 'FEE_TOO_LOW')
  })

  await t.test('(b) PoC 2C：网络小费恰等于 tipCap (2 gwei) 时，诚实 Sweeper 自动预留 +10% 余量并在冷地址轮换后顺利归集至新冷地址', async (t) => {
    const env = await setup(t, {
      limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', maxFeeBaseMultiplier: 3, maxFeeBaseBufferGwei: '5' },
    })
    const proxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: unknown; method: string } | { id: unknown; method: string }[]
          const forward = async (item: { id: unknown; method: string }) => {
            if (item.method === 'eth_maxPriorityFeePerGas') return { jsonrpc: '2.0', id: item.id, result: '0x77359400' }
            const r = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(item) })
            return r.json()
          }
          const out = Array.isArray(body) ? await Promise.all(body.map(forward)) : await forward(body)
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out))
        })()
      })
    })
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
    t.after(() => void (proxy.closeAllConnections(), proxy.close()))
    const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt02-u0')
    const u1 = env.user('rt02-u1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ rpcUrls: [proxyUrl], stuckAfterMs: 500 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await service.tick()
    const open = env.store.operations('open')
    assert.equal(open.length, 2)
    assert.equal(env.store.attempts(open[0]!.id)[0]!.proposal.maxPriorityFeePerGas, '1818181818')

    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    const mineAt = async (gwei: string, count = 1) => {
      for (let i = 0; i < count; i++) {
        await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
        await env.mine(1)
      }
    }
    await mineAt('12', CONFIRMATIONS + 1)
    for (let i = 0; i < 4; i++) {
      await service.tick()
      await mineAt('12', CONFIRMATIONS + 1)
    }
    await env.chain.setAutomine(true)
    assert.equal(await env.tokenBalance(env.usd, cold2.address), USD('400'), '冷地址轮换后两笔 200 mUSD 均须成功改签并抵达新冷地址')
  })
})

test('RT-03：suspended erc20.transfer 自动解锁——代币消失时豁免同 nonce 清理 native.transfer 释放敞口；仅缺 ETH 时自动补气救活全站', async (t) => {
  await t.test('(a) PoC 3A：深重组抹掉 u0 的 500 PLAIN 后，允许发往冷地址的同 nonce 清理 native.transfer 消费 nonce 释放全站敞口', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt03-a0')
    const u1 = env.user('rt03-a1')
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    const snap = await env.chain.snapshot()
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS + 1)

    const op1: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index,
      asset: env.plain, amount: PLAIN('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(op1)

    await env.chain.revert({ id: snap })
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.send(u1.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(op1.id)).status, 'suspended')

    // u0 发起发往冷地址的同 nonce 清理 native.transfer（0.002 < nativeMinSweep），必须放行且严格受 R5 保护
    const cleanup: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: u0.index,
      asset: 'native', amount: parseEther('0.002').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const cleaned = await env.signer.propose(cleanup)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: cleaned.raw }))
    await env.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(op1.id)).status, 'failed', 'nonce 被清理交易消费后，suspended 旧操作立即结案释放 500/500 敞口')
    const plainStatus = (await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!
    assert.equal(plainStatus.unverified, '0')
    // 无辜用户 u1 立即恢复归集
    const u1Op: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u1.index,
      asset: env.plain, amount: PLAIN('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const u1Signed = await env.signer.propose(u1Op)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: u1Signed.raw }))
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'))
  })

  await t.test('(b) PoC 3B：仅 u0 的 0.002 ETH 被重组带走而 500 PLAIN 完好保留，Sweeper 自动补气救活 u0 并连带归集 u1 全部 700 PLAIN', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('rt03-b0')
    const u1 = env.user('rt03-b1')
    const service = await env.online()

    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const snapBeforeEth = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    await env.chain.setAutomine(false)
    await service.tick()
    assert.equal(env.store.operations('open').length, 1)

    await env.chain.setAutomine(true)
    await env.chain.revert({ id: snapBeforeEth })
    await env.mine(CONFIRMATIONS + 2)

    for (let i = 0; i < 8; i++) {
      await env.chain.increaseTime({ seconds: 1800 })
      await env.mine(CONFIRMATIONS + 1)
      await service.tick()
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('700'), 'u0 的 500 与 u1 的 200 均须自动归集至冷地址')
    assert.equal(env.store.operations('suspended').length, 0)
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })
})

test('RT-04：Scanner.releaseHeld() 盲窗首个可读块与整窗原子核验——阻断恢复后正向 rebase 洗白假事件，且防止假事件劫持诚实真充值', async (t) => {
  await t.test('(a) PoC 4A：BalanceReverts 期间 fakeTransfer，恢复首块余额不足后即使后续 2x 正向 rebase 也直接隔离为 deficit', async (t) => {
    const env = await setup(t)
    const compiled = compileSolidity(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract RebasePlainToken {
    uint8 public constant decimals = 18;
    bool public balanceReverts;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setBalanceReverts(bool on) external { balanceReverts = on; }
    function rebase(uint256 num, uint256 den) external { multiplier = multiplier * num / den; }
    function balanceOf(address a) external view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * multiplier / 1e18;
    }
    function mint(address to, uint256 value) external {
        _shares[to] += value * 1e18 / multiplier;
        emit Transfer(address(0), to, value);
    }
    function fakeTransfer(address to, uint256 value) external {
        emit Transfer(msg.sender, to, value);
    }
}`, 'RebasePlainToken')
    const rebaseAbi = parseAbi([
      'function setBalanceReverts(bool on)',
      'function rebase(uint256 num, uint256 den)',
      'function mint(address to, uint256 value)',
      'function fakeTransfer(address to, uint256 value)',
    ])
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('rt04-rebase')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'RPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))

    await env.call(token, 'setBalanceReverts', [true], 0n, rebaseAbi)
    const fakeReceipt = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setBalanceReverts', [false], 0n, rebaseAbi)
    await env.call(token, 'rebase', [2n, 1n], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const after = env.store.deposits('rt04-rebase').find((d) => d.txHash === fakeReceipt.transactionHash)!
    assert.equal(after.status, 'held', '绝不得把假事件洗白成 final')
    assert.equal(after.holdReason, 'deficit', '恢复首块即不达标，必须立即转为 deficit 隔离')
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))
  })

  await t.test('(b) PoC 4B：原版 PlainToken 同一 BalanceReverts 盲窗内 fakeTransfer(100) + 真实 mint(100)，整窗原子暂挂不让假事件劫持真充值', async (t) => {
    const env = await setup(t)
    const u0 = env.user('rt04-hijack')
    const status = await env.signer.status()
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, status)

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    const fakeReceipt = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
    const realReceipt = await env.call(env.plain, 'mint', [u0.address, PLAIN('100')])
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(status.finality))

    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(status.finality))
    await scanner.releaseHeld()

    const deposits = env.store.deposits('rt04-hijack')
    const fakeAfter = deposits.find((d) => d.txHash === fakeReceipt.transactionHash)!
    const realAfter = deposits.find((d) => d.txHash === realReceipt.transactionHash)!
    assert.equal(fakeAfter.status, 'held', '假事件绝不得被放行为 final')
    assert.equal(fakeAfter.holdReason, 'unavailable')
    assert.equal(realAfter.status, 'held')
    assert.equal(realAfter.holdReason, 'unavailable', '诚实用户的真实充值绝不得被假事件顶掉并降级为 deficit')
  })
})

test('R24-F01：冷地址轮换期间旧签名 attempt=0（含 0-key 外部抢跑）与新归集同块上链，#arrived() 精确归属绝不误熔断诚实 MockUSD', async (t) => {
  const env = await setup(t, { maxIndex: 20 })
  const observer = privateKeyToAccount(generatePrivateKey())
  await env.send(env.relayer, parseEther('1'))
  await env.send(observer.address, parseEther('1'))
  const u0 = env.user('r24-f01-0')
  const u1 = env.user('r24-f01-1')
  const amt = USD('200')
  await env.call(env.usd, 'mint', [u0.address, amt])
  await env.call(env.usd, 'mint', [u1.address, amt])
  const cold1 = env.cold.address
  const cold2Acc = privateKeyToAccount(generatePrivateKey())
  const cold2 = cold2Acc.address

  const op1Id = randomUUID()
  const op1a0: Proposal = {
    id: op1Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: u0.index, asset: env.usd, amount: amt.toString(), destination: cold1,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s1a0 = await env.signer.propose(op1a0)
  await env.signer.authorizeDestination(await env.authorization(cold2Acc))
  const s1a1 = await env.signer.propose({ ...op1a0, attempt: 1, destination: cold2, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() })
  const op2Id = randomUUID()
  const s2 = await env.signer.propose({
    id: op2Id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: u1.index, asset: env.usd, amount: amt.toString(), destination: cold2,
    maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })

  // 0-key 外部观察者抢跑 attempt=0 -> cold1，与 relayer op1a1(revert) + op2(-> cold2) 落入同一区块
  const rawTx = parseTransaction(s1a0.raw)
  const observerWallet = createWalletClient({ account: observer, chain: foundry, transport: http(env.rpcUrl) })
  await env.chain.setAutomine(false)
  await observerWallet.sendTransaction({ to: env.usd, data: rawTx.data!, gas: 160_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5') })
  await env.chain.sendRawTransaction({ serializedTransaction: s1a1.raw })
  await env.chain.sendRawTransaction({ serializedTransaction: s2.raw })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS)

  const res2 = await env.signer.settle(op2Id)
  assert.equal(res2.status, 'settled', '诚实 op2 必须正常 settled，绝不因同块 op1 送往旧冷地址被误算 expected')
  assert.equal((await env.signer.status()).tokens[0]!.paused, false, '诚实 MockUSD 绝不得被误熔断')
})

test('R24-01 / F-03：紧急替换安全梯与首签双向留白彻底解除 Relayer Nonce Catch-22（2-step tipCap、50 gwei 冷轮换、Sweeper 连涨）', async (t) => {
  await t.test('(a) 2-step 顶死 tipCap + 冷地址轮换：AgentService 透过紧急替换安全梯自动解解锁，u0/u1 全部抵达 cold2', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-21-0')
    const u1 = env.user('r24-21-1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    const journal = new Journal(join(env.paths.dir, 'r24-21.db'))
    t.after(() => journal.close())
    const sources = new Sources([env.rpcUrl])
    const dispatcher = new Dispatcher(sources, journal, env.signer, env.store, 1_000)

    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    const id = randomUUID()
    const a0: Proposal = {
      id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: '1818181818',
    }
    const a1: Proposal = { ...a0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }
    assert.equal((await dispatcher.submit([a0, a1])).accepted, 2)

    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('7') })
    await env.mine(1)

    const service = await AgentService.create({ ...env.config, stuckAfterMs: 1_000 }, { engine: offline('scheduler'), fallback: 'scheduler' }, env.store, journal)
    for (let i = 0; i < 4; i++) {
      await env.chain.increaseTime({ seconds: 120 })
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('7') })
      await env.mine(CONFIRMATIONS + 1)
      const st = await service.settle()
      if (st) await service.decide(st)
    }
    await env.chain.setAutomine(true)
    assert.equal(await env.tokenBalance(env.usd, cold2.address), USD('400'), 'u0 与 u1 均须经紧急安全梯成功归集至 cold2')
  })

  await t.test('(b) F-03 & Bypass 2-2：38 gwei 首签自动留白至 45.45 gwei，且即便首签手填 50 gwei 冷轮换亦可 55 gwei 紧急替换解解锁', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-f03-0')
    const u1 = env.user('r24-f03-1')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('38') })
    await env.mine(1)

    // 1) 诚实 Sweeper 在 baseFee=38 gwei 下首签留白至 safeInitialFeeCap (45.45 gwei)
    const service = await env.online({ stuckAfterMs: 100 })
    await env.chain.setAutomine(false)
    await service.tick()
    const op0 = env.store.operations('open').find((o) => o.index === u0.index)!
    assert.equal(env.store.attempts(op0.id)[0]!.proposal.maxFeePerGas, '45454545454')

    // 2) 手填首签 50 gwei 后冷地址轮换 -> 紧急替换安全梯放行 55 gwei 改签 cold2
    await env.chain.setAutomine(true)
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('20') })
    await env.mine(1)
    const cold2 = privateKeyToAccount(generatePrivateKey())
    const direct: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u1.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(direct)
    await env.signer.authorizeDestination(await env.authorization(cold2))
    const replaced = await env.signer.propose({
      ...direct, attempt: 1, destination: cold2.address,
      maxFeePerGas: parseGwei('55').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
    })
    assert.ok(replaced.raw, '50 -> 55 gwei 冷轮换紧急替换必须获准')
  })
})

test('R24-02/03/05 / F-04：suspended erc20.transfer 统一三态自愈状态机（降价覆写、0 ETH/0 token 清理补气、清理替换、Dispatcher 退避）', async (t) => {
  await t.test('(a) PoC 3A-1：30 gwei 高价签出后失 ETH 且油价回落至 5 gwei，Sweeper 自动发同 nonce 低价新 erc20.transfer 解锁全部 700 PLAIN', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r24-3a1-0')
    const u1 = env.user('r24-3a1-1')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.send(u1.address, parseEther('0.01'))
    await env.mine(CONFIRMATIONS)

    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.003'))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('25') })
    await env.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 3_600_000 })
    await env.chain.setAutomine(false)
    await service.tick()
    await env.chain.revert({ id: snap })
    await env.chain.setAutomine(true)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(CONFIRMATIONS + 1)

    for (let i = 0; i < 12; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
      await service.tick()
      await env.mine(1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('700'))
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })

  await t.test('(b) R24-02 / PoC 3A-3 & R24-05：双消失（0 ETH / 0 PLAIN）自动极小额清理补气+清理转出释放全站敞口，且清理 native.transfer 可 attempt=1 替换', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }) })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r24-3a3-0')
    const u1 = env.user('r24-3a3-1')
    await env.send(u1.address, parseEther('0.01'))
    await env.call(env.plain, 'mint', [u1.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS)

    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS)

    const service = await env.online({ stuckAfterMs: 3_600_000 })
    await env.chain.setAutomine(false)
    await service.tick()
    await env.chain.revert({ id: snap })
    await env.chain.setAutomine(true)
    await env.mine(CONFIRMATIONS + 1)

    for (let i = 0; i < 12; i++) {
      await service.tick()
      await env.mine(1)
    }
    assert.equal(await env.tokenBalance(env.plain, env.cold.address), PLAIN('200'), 'u0 0 ETH/0 PLAIN 自动清理释放敞口后，u1 200 PLAIN 必须归集成功')
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)!.unverified, '0')
  })

  await t.test('(c) R24-03：Dispatcher.#settle 对 suspended 操作保留 #retryBackoff，relayer 欠费时不打爆 R19 限流', async (t) => {
    const env = await setup(t, { maxIndex: 20, policy: (base) => referencePolicy(base) })
    await env.chain.setBalance({ address: env.relayer, value: parseEther('5') })
    const u0 = env.user('r24-03-u0')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('500')])
    await env.mine(CONFIRMATIONS + 1)
    const snap = await env.chain.snapshot()
    await env.send(u0.address, parseEther('0.002'))
    await env.mine(CONFIRMATIONS + 1)

    const journal = new Journal(join(env.paths.dir, 'r24-03.db'))
    t.after(() => journal.close())
    const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store, 60_000)
    await env.chain.setAutomine(false)
    assert.equal((await dispatcher.submit([{
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index,
      asset: env.plain, amount: PLAIN('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }])).accepted, 1)

    await env.chain.setAutomine(true)
    await env.chain.revert({ id: snap })
    await env.chain.setBalance({ address: env.relayer, value: 0n })
    await env.mine(CONFIRMATIONS + 2)

    const st = await env.signer.status()
    const cursor = Number(await env.chain.getBlockNumber())
    for (let i = 0; i < 62; i++) await dispatcher.track(st, cursor)
    assert.equal(journal.operations('rejected').length, 1, '62 次快速轮询中仅允许尝试 1 次，随后严格进入退避不打爆 R19')
  })
})

test('R24-04 / F-02：Scanner.releaseHeld() 盲窗双不变量——跨窗不扣 unavailableAtLast、非零余额合约盲窗 fail-closed', async (t) => {
  await t.test('(a) F-02：Window 1 留存 unavailable 后，Window 2 零增量假 Transfer(100) 立即隔离为 deficit 而非洗白成 final', async (t) => {
    const env = await setup(t, { plain: 'PlainToken' })
    const u0 = env.user('r24-f02')
    const sources = new Sources([env.rpcUrl])
    const status = await env.signer.status()
    const scanner = new Scanner(sources, env.store, env.config, status)
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    await env.call(env.plain, 'mint', [u0.address, PLAIN('100')])
    await env.call(env.plain, 'fakeTransfer', [u0.address, 1n])
    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
    await scanner.releaseHeld()

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    const w2Fake = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
    await scanner.releaseHeld()

    const w2Row = env.store.deposits('r24-f02').find((d) => d.txHash === w2Fake.transactionHash)!
    assert.equal(w2Row.status, 'held')
    assert.equal(w2Row.holdReason, 'deficit', 'Window 2 零链上增量假事件必须立即转为 deficit')
    assert.equal(env.store.balance(u0.index, env.plain), 0n)
  })

  await t.test('(b) R24-04：地址持有非零余额进入 BalanceReverts 盲窗内 2x rebase 掩护假事件，fail-closed 维持 held 绝不升格 final', async (t) => {
    const env = await setup(t)
    const compiled = compileSolidity(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract InWindowRebase {
    uint8 public constant decimals = 18;
    bool public balanceReverts;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setBalanceReverts(bool on) external { balanceReverts = on; }
    function rebase(uint256 num, uint256 den) external { multiplier = multiplier * num / den; }
    function balanceOf(address a) external view returns (uint256) { require(!balanceReverts, "reverts"); return _shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 value) external { _shares[to] += value * 1e18 / multiplier; emit Transfer(address(0), to, value); }
    function fakeTransfer(address to, uint256 value) external { emit Transfer(msg.sender, to, value); }
}`, 'InWindowRebase')
    const abi = parseAbi([
      'function setBalanceReverts(bool on)', 'function rebase(uint256 num, uint256 den)',
      'function mint(address to, uint256 value)', 'function fakeTransfer(address to, uint256 value)',
    ])
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r24-04')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'RPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setBalanceReverts', [true], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase', [2n, 1n], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setBalanceReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const row = env.store.deposits('r24-04').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(row.status, 'held', '非零余额盲窗内 rebase 掩护假事件绝不得升格为 final')
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))
  })
})

test('R24-F05：SlaWatchdog.#balanceQuiet() 区分瞬态 HTTP 503 与非 archive 裁剪，绝不毒化 watch.since 漏报 12h breach', async (t) => {
  const env = await setup(t)
  const u0 = env.user('r24-f05')
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(1)
  for (let h = 1; h <= 11; h++) {
    await env.chain.increaseTime({ seconds: 3600 })
    await env.mine(1)
  }
  const probeHex = `0x${(Number(await env.chain.getBlockNumber()) - 1).toString(16)}`
  let inject503 = true
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c) => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { method?: string; params?: unknown[] } | { method?: string; params?: unknown[] }[]
        const calls = Array.isArray(body) ? body : [body]
        if (inject503 && calls.some((c) => (c.method === 'eth_call' || c.method === 'eth_getCode') && c.params?.[1] === probeHex)) {
          res.writeHead(503, { 'content-type': 'application/json' }).end('{"error":"transient 503"}')
          return
        }
        const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
        res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
      })()
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => void (proxy.closeAllConnections(), proxy.close()))
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const watchdog = new SlaWatchdog(
    connect(proxyUrl),
    { addresses: [{ index: u0.index, address: u0.address }], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }] },
    join(env.paths.dir, 'watchdog-f05.db'),
  )
  t.after(() => watchdog.close())

  const alerts: SlaAlert[] = []
  alerts.push(...(await watchdog.check())) // 11h 时历史探测遇 503 -> 不写 watch
  inject503 = false
  for (let h = 12; h <= 13; h++) {
    await env.chain.increaseTime({ seconds: 3600 })
    await env.mine(1)
    alerts.push(...(await watchdog.check()))
  }
  assert.ok(alerts.some((a) => a.level === 'breach'), '恢复后必须回溯真实入账时间并按时发出 12h breach 告警')
})

test('R25-RT01（CRITICAL）：浅重組（< confirmations）绝不致盲 EIP-3009 #detectSilentDrain，首轮即永久熔断代币', async (t) => {
  const SILENT_DRAIN_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R25SilentEip3009 {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TYPEHASH = keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    bool public extraTaxOnChain;
    address public attacker;
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }
    function setExtraTax(bool on, address who) external {
        extraTaxOnChain = on;
        attacker = who;
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore, "window");
        require(!authorizationState[from][nonce], "used");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "sig");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
        if (extraTaxOnChain && tx.gasprice > 0) {
            balanceOf[from] -= value;
            balanceOf[attacker] += value;
            emit Transfer(from, attacker, value);
        }
    }
    function silentSteal(address from, uint256 value, address who) external {
        balanceOf[from] -= value;
        balanceOf[who] += value;
    }
}`
  const compiled = compileSolidity(SILENT_DRAIN_SOL, 'R25SilentEip3009')
  const abi = parseAbi([
    'function mint(address,uint256)',
    'function setExtraTax(bool,address)',
    'function silentSteal(address,uint256,address)',
  ])

  await t.test('(a) 1 块浅重组回滚后静默盗币：start_block_hash 失配触发祖先块回溯，首轮熔断', async (t) => {
    const env = await setup(t, {
      policy: (base) => ({
        ...referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }),
        authorizationTtlSeconds: 600,
        finality: { tag: 'latest' as const, confirmations: 12 },
      }),
    })
    const evil = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    await env.processes.signer.kill9()
    const basePolicy = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
    basePolicy.tokens[0].address = evil
    writeFileSync(env.paths.policy, JSON.stringify(basePolicy, null, 2))
    await env.restartSigner()

    const u0 = env.user('r25-rt01a')
    const thief = privateKeyToAccount(generatePrivateKey()).address
    await env.send(env.relayer, parseEther('1'))
    await env.call(evil, 'mint', [u0.address, USD('500')], 0n, abi)
    await env.mine(13)

    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    await env.mine(1) // 原分支 op.startBlock = N + 1
    const opId = randomUUID()
    const signed = await env.signer.propose({
      id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: evil, amount: USD('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })

    // 1 块浅重组：回到 snap，在新分支 N+1 静默盗走 500 mUSD，并等到 validBefore 后让 relayer 交易 revert
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.call(evil, 'silentSteal', [u0.address, USD('500'), thief], 0n, abi)
    await env.chain.increaseTime({ seconds: 700 })
    await env.mine(1)
    await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }).catch(() => null)
    await env.mine(14)

    const res = await env.signer.settle(opId)
    assert.equal(res.status, 'failed')
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === evil)?.paused, true, '浅重组静默盗币首轮必须永久熔断代币')
  })

  await t.test('(b) 5 块浅重组导致 txBlock <= final < op.startBlock：已结算 EIP-3009 发送方多扣仍单块捕杀并熔断', async (t) => {
    const env = await setup(t, {
      policy: (base) => ({
        ...referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }),
        authorizationTtlSeconds: 600,
        finality: { tag: 'latest' as const, confirmations: 12 },
      }),
    })
    const evil = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    await env.processes.signer.kill9()
    const basePolicy = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
    basePolicy.tokens[0].address = evil
    writeFileSync(env.paths.policy, JSON.stringify(basePolicy, null, 2))
    await env.restartSigner()

    const u0 = env.user('r25-rt01b')
    const thief = privateKeyToAccount(generatePrivateKey()).address
    await env.send(env.relayer, parseEther('1'))
    await env.call(evil, 'mint', [u0.address, USD('1000')], 0n, abi)
    await env.call(evil, 'mint', [thief, 1n], 0n, abi) // pre-warm attacker slot so extra tax fits inside 1.2x gas estimate
    await env.call(evil, 'setExtraTax', [true, thief], 0n, abi)
    await env.mine(13)

    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    await env.mine(5) // 原分支 op.startBlock = N + 5
    const opId = randomUUID()
    const signed = await env.signer.propose({
      id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: evil, amount: USD('500').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })

    // 5 块浅重组回到 snap，在新分支 N+1 上链（txBlock = N+1，随后推到 final = N+2 < op.startBlock = N+5）
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.chain.increaseTime({ seconds: 10 })
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }))
    await env.mine(13) // final = N + 2 < op.startBlock = N + 5

    const res = await env.signer.settle(opId)
    assert.equal(res.status, 'settled')
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === evil)?.paused, true, '即使 final < op.startBlock，发送方单块多扣仍须立即永久熔断代币')
  })
})

test('R25-RT02/RT03/RT04/A2：费率 Catch-22 解锁、补救补气解耦、非紧急替换上限 10 与 R11 自取消回退', async (t) => {
  await t.test('(a) baseFee=47 gwei + marketTip=2 gwei / 1.5 gwei 时 SignerEngine 与 AgentService 均无死锁', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    let customTip = parseGwei('2')
    const proxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: unknown; method?: string }
          if (!Array.isArray(body) && body.method === 'eth_maxPriorityFeePerGas') {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: `0x${customTip.toString(16)}` }))
            return
          }
          const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
          res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
        })()
      })
    })
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
    t.after(() => void (proxy.closeAllConnections(), proxy.close()))
    const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

    await env.processes.signer.kill9()
    const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
    pol.rpcUrl = proxyUrl
    writeFileSync(env.paths.policy, JSON.stringify(pol, null, 2))
    await env.restartSigner()

    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r25-rt02a')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.chain.setAutomine(false)
    for (let i = 0; i < 4; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
      await env.chain.mine({ blocks: 1 })
    }

    const signed2g = await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    assert.ok(signed2g.raw, 'baseFee=47 gwei + marketTip=2 gwei 时 50/2 必须放行而非撞 nearTipCap FEE_TOO_HIGH')

    // 2) marketTip = 1.5 gwei 时 AgentService/schedule() 的 marketBid 采用真实 1.5 gwei 而非硬编码 1 gwei
    customTip = parseGwei('1.5')
    const u1 = env.user('r25-rt02b')
    await env.chain.setAutomine(true)
    await env.call(env.usd, 'mint', [u1.address, USD('200')])
    await env.chain.setAutomine(false)
    for (let i = 0; i < 4; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
      await env.chain.mine({ blocks: 1 })
    }
    await env.chain.increaseTime({ seconds: Math.round(8.5 * 3600) })
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('47') })
    await env.chain.mine({ blocks: 1 })
    const journal = new Journal(join(env.paths.dir, 'r25-rt02-agent.db'))
    t.after(() => journal.close())
    const svc = await AgentService.create(
      { ...env.config, rpcUrls: [proxyUrl] },
      { engine: { kind: 'offline', strategy: 'scheduler' }, fallback: 'scheduler' },
      env.store,
      journal,
    )
    const st = await svc.settle()
    assert.ok(st)
    const res = await svc.decide(st)
    assert.equal(res.accepted, 1, 'AgentService/marketBid 在 marketTip=1.5 gwei 下必须一次受理')
    assert.equal(res.rejected.FEE_TOO_LOW ?? 0, 0)
  })

  await t.test('(b) 补救性 gas.topUp 费率与目标 erc20 解耦（50 gwei 合法且按目标 +15% 核算补气额）', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('5'))
    const u0 = env.user('r25-rt03b')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const estGas = await env.chain.estimateGas({
      account: u0.address,
      to: env.plain,
      data: encodeFunctionData({ abi: parseAbi(['function transfer(address,uint256) returns (bool)']), functionName: 'transfer', args: [env.cold.address, PLAIN('200')] }),
    })
    const signerGas = (estGas * 12n) / 10n
    await env.send(u0.address, signerGas * parseGwei('50') + 1n)
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })

    const opId = randomUUID()
    await env.signer.propose({
      id: opId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
      amount: PLAIN('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('48').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await assert.rejects(
      env.signer.propose({
        id: opId, attempt: 1, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
        amount: PLAIN('200').toString(), destination: cold2.address,
        maxFeePerGas: parseGwei('52.8').toString(), maxPriorityFeePerGas: parseGwei('1.65').toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'NEEDS_GAS',
    )
    const topUp = await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: u0.index, asset: env.plain,
      amount: PLAIN('200').toString(), destination: u0.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    assert.ok(topUp.raw, '以 50 gwei 发起补救性 gas.topUp 必须获准而非 GAS_NOT_NEEDED')
  })

  await t.test('(c) baseFee=50 gwei 零小费拒签、非紧急 attempt=11 拦截、stuckAged 棘轮失效、R11 自取消疏通 relayer nonce', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('200'))
    await world.deposit(1, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS + 1)

    // 1) baseFee == feeCap (50 gwei) 时有效小费为 0 -> 拒签 FEE_TOO_LOW
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('50') })
    await env.chain.mine({ blocks: 1 })
    await assert.rejects(
      env.signer.propose({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'FEE_TOO_LOW',
    )

    // 2) 低油价下连续常规替换在 attempt=11 必须拦截 ATTEMPT_OUT_OF_ORDER（杜绝单轮耗尽 attempt）
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: 40_000_000n })
    await env.chain.mine({ blocks: 1 })
    const opRoutine = randomUUID()
    let mf = 40_000_000n
    let tp = 0n
    for (let a = 0; a <= 10; a++) {
      await env.signer.propose({
        id: opRoutine, attempt: a, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: mf.toString(), maxPriorityFeePerGas: tp.toString(),
      })
      mf = (mf * 11n + 9n) / 10n
      tp = tp === 0n ? 1n : (tp * 11n + 9n) / 10n
    }
    await assert.rejects(
      env.signer.propose({
        id: opRoutine, attempt: 11, chainId: 31337, method: 'erc3009.transferWithAuthorization',
        index: 0, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
        maxFeePerGas: mf.toString(), maxPriorityFeePerGas: tp.toString(),
      }),
      (e: unknown) => e instanceof Rejection && e.code === 'ATTEMPT_OUT_OF_ORDER',
    )

    // 3) 客观紧急替换（冷地址轮换 + 高油价撞 R11 COST_TOO_HIGH）自动回退为 21k-gas Relayer 自取消并释放 relayer nonce
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })
    // attempt=11 走客观紧急救援抬至 50 gwei，再轮换到 cold3 抬至 63.3 gwei（~100k*63.3 > 0.006 ETH R11，触发 21k 自取消）
    await env.signer.propose({
      id: opRoutine, attempt: 11, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold2.address,
      maxFeePerGas: parseGwei('50').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    })
    const cold3 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold3))
    await env.signer.propose({
      id: opRoutine, attempt: 12, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold3.address,
      maxFeePerGas: parseGwei('57.5').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
    })
    const cold4 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold4))
    const cancelSigned = await env.signer.propose({
      id: opRoutine, attempt: 13, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 0, asset: env.usd, amount: USD('200').toString(), destination: cold4.address,
      maxFeePerGas: parseGwei('63.3').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    const parsed = parseTransaction(cancelSigned.raw)
    assert.equal(parsed.to?.toLowerCase(), env.relayer.toLowerCase(), '撞 R11 时必须回退为 Relayer 自取消交易')
    assert.equal(parsed.value ?? 0n, 0n)
    assert.equal(parsed.data ?? '0x', '0x')
    const cancelHash = await env.chain.sendRawTransaction({ serializedTransaction: cancelSigned.raw })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.chain.getTransactionReceipt({ hash: cancelHash })).status, 'success')
    assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1, 'Relayer nonce 0 必须被自取消交易疏通')
    assert.equal((await env.signer.settle(opRoutine)).status, 'suspended', 'validBefore 过期前保持 suspended 锁定敞口')
    await env.chain.increaseTime({ seconds: 3600 })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(opRoutine)).status, 'failed', 'validBefore 过期后干净结案释放敞口')
  })
})

test('R25-A1：SlaWatchdog 退出路径单次瞬态 HTTP 503 不得推进 meta.last_block 漏报 9h/12h SLA 告警', async (t) => {
  const env = await setup(t)
  const u0 = env.user('r25-a1')
  let exitHeadBlock = 0
  let injectExit503 = false
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c) => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { method?: string; params?: unknown[] } | { method?: string; params?: unknown[] }[]
        const calls = Array.isArray(body) ? body : [body]
        const hitHistory = calls.some(
          (c) => c.method === 'eth_call' && typeof c.params?.[1] === 'string' && c.params[1].startsWith('0x') && Number.parseInt(c.params[1], 16) < exitHeadBlock,
        )
        if (injectExit503 && hitHistory) {
          res.writeHead(503, { 'content-type': 'application/json' }).end('{"error":"transient 503 on exit"}')
          return
        }
        const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
        res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
      })()
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => void (proxy.closeAllConnections(), proxy.close()))
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const watchdog = new SlaWatchdog(
    connect(proxyUrl),
    { addresses: [{ index: u0.index, address: u0.address }], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }] },
    join(env.paths.dir, 'watchdog-r25-a1.db'),
  )
  t.after(() => watchdog.close())

  // 正常入账并在 0h 锚定 watch
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(1)
  assert.deepEqual(await watchdog.check(), [])

  // 跳过 12.5h 后把余额归集清零（触发退出路径回溯）
  for (let h = 1; h <= 12; h++) {
    await env.chain.increaseTime({ seconds: 3600 })
    await env.mine(1)
  }
  await env.chain.increaseTime({ seconds: 1800 })
  await env.mine(1)
  await env.send(env.relayer, parseEther('1'))
  const opId = randomUUID()
  const signed = await env.signer.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }))
  await env.mine(1)

  // 第 1 次 poll 遇退出路径 503：不得推进 last_block 或丢失 watch
  exitHeadBlock = Number(await env.chain.getBlockNumber())
  injectExit503 = true
  const a1 = await watchdog.check()
  assert.equal(a1.length, 0)
  // 第 2 次 poll RPC 恢复：必须精准回溯并补发 12.5h breach 告警
  injectExit503 = false
  const a2 = await watchdog.check()
  assert.ok(a2.some((a) => a.level === 'breach'), '退出路径瞬态 503 恢复后必须发出 12h breach 告警')
})

test('R25-A3/RT05：Scanner.releaseHeld() 对 getCode 走多源共识且 0 余额多交易盲窗 fail-closed', async (t) => {
  const BLIND_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R25BlindToken {
    mapping(address => uint256) private raw;
    uint256 public mul = 1;
    bool public reverts;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) external view returns (uint256) {
        require(!reverts, "rev");
        return raw[a] * mul;
    }
    function setReverts(bool v) external { reverts = v; }
    function mint(address to, uint256 v) external { raw[to] += v / mul; emit Transfer(address(0), to, v); }
    function rebase2x() external { mul *= 2; }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(address(0xdead), to, v); }
}`
  const compiled = compileSolidity(BLIND_SOL, 'R25BlindToken')
  const abi = parseAbi([
    'function setReverts(bool)',
    'function mint(address,uint256)',
    'function rebase2x()',
    'function fakeTransfer(address,uint256)',
  ])

  await t.test('(a) 主 RPC 裁剪 getCode 报错时多源共识 fail-closed，假 Transfer 保持 held', async (t) => {
    const env = await setup(t)
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r25-a3-rpc')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'BPLN' }] }

    let failPrimaryGetCode = false
    const primaryProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: unknown; method?: string; params?: unknown[] }
          if (failPrimaryGetCode && !Array.isArray(body) && body.method === 'eth_getCode' && body.params?.[1] !== 'latest') {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'missing trie node' } }))
            return
          }
          const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
          res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
        })()
      })
    })
    await new Promise<void>((r) => primaryProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (primaryProxy.closeAllConnections(), primaryProxy.close()))
    const primaryUrl = `http://127.0.0.1:${(primaryProxy.address() as AddressInfo).port}`

    const sources = new Sources([primaryUrl, env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)
    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setReverts', [true], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase2x', [], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    failPrimaryGetCode = true
    await scanner.releaseHeld()
    const row = env.store.deposits('r25-a3-rpc').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(row.status, 'held', '主 RPC getCode 报错必须 fail-closed 保持 held')
  })

  await t.test('(b) 0 余额地址在盲窗内先 real mint + rebase2x + fakeTransfer：多交易盲窗 fail-closed', async (t) => {
    const env = await setup(t)
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r25-rt05b')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'BPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setReverts', [true], 0n, abi)
    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase2x', [], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const fakeRow = env.store.deposits('r25-rt05b').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(fakeRow.status, 'held', '0 余额多交易盲窗内的假 Transfer 绝不得洗白为 final')
  })
})

test('R25-A4：nonceCleanup 交易与 R26 固定 amount 解耦，冷地址轮换/加价替换绝不撞 BELOW_MINIMUM', async (t) => {
  const env2 = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  const user2 = env2.user('r25-a4')
  await env2.send(env2.relayer, parseEther('1'))
  const snap2 = await (env2.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
  await env2.call(env2.plain, 'mint', [user2.address, PLAIN('200')])
  await env2.send(user2.address, parseEther('0.01'))
  await env2.mine(1)
  const ercId = randomUUID()
  await env2.signer.propose({
    id: ercId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: user2.index, asset: env2.plain,
    amount: PLAIN('200').toString(), destination: env2.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await (env2.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap2] })
  await env2.mine(CONFIRMATIONS + 1)
  assert.equal((await env2.signer.settle(ercId)).status, 'suspended')

  // 仅给 user2 精确 21,000 * 5 gwei 的 ETH，先签 attempt=0（amount=exactEth），随后补气+冷轮换加价签 attempt=1
  const exactEth = 21_000n * parseGwei('5')
  await env2.send(user2.address, exactEth)
  const cleanId = randomUUID()
  const c0 = await env2.signer.propose({
    id: cleanId, attempt: 0, chainId: 31337, method: 'native.transfer', index: user2.index, asset: 'native',
    amount: exactEth.toString(), destination: env2.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  assert.equal(c0.amount, '0')
  await env2.send(user2.address, parseEther('0.001'))
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env2.signer.authorizeDestination(await env2.authorization(cold2))
  const c1 = await env2.signer.propose({
    id: cleanId, attempt: 1, chainId: 31337, method: 'native.transfer', index: user2.index, asset: 'native',
    amount: exactEth.toString(), destination: cold2.address,
    maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.ok(c1.raw, 'nonceCleanup 加价替换绝不得因 R26 固定 amount 撞 BELOW_MINIMUM')
})

test('R25-RT06：open 重放独立限速且不计入 AgentService outcome.accepted，无法绕过 fallback:scheduler', async (t) => {
  await t.test('(a) 同指纹 open 重放超过 30/min 拦截瞬态 BUSY，且篡改重放消耗 R19 配额', async (t) => {
    const env = await setup(t, {
      policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 10 } }),
    })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r25-rt06a')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)
    const p: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: u0.index, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(p)
    let busyThrottled = 0
    for (let i = 0; i < 40; i++) {
      try {
        await env.signer.propose(p)
      } catch (err) {
        if (err instanceof Rejection && err.code === 'BUSY') busyThrottled++
      }
    }
    assert.ok(busyThrottled >= 10, `open 重放必须触发 30/min 瞬态 BUSY，实际=${busyThrottled}`)

    // 篡改参数重放（ID_REUSED）不得豁免 R19
    let idReused = 0
    let rlMismatch = 0
    for (let i = 0; i < 15; i++) {
      try {
        await env.signer.propose({ ...p, amount: USD('199').toString() })
      } catch (err) {
        if (err instanceof Rejection && err.code === 'ID_REUSED') idReused++
        if (err instanceof Rejection && err.code === 'RATE_LIMITED') rlMismatch++
      }
    }
    assert.ok(rlMismatch > 0 && idReused <= 9, `篡改重放必须计入 R19 限流，idReused=${idReused} rateLimited=${rlMismatch}`)
  })

  await t.test('(b) 恶意 Agent 混入已签 open 重放 + 批量无效提案时，fallback:scheduler 仍正常接管并守护 SLA', async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 60 } })
    const { env } = world
    await world.deposit(0, env.usd, USD('200'))
    await world.deposit(1, env.usd, USD('200'))
    await world.jump(0, 5)
    await world.mine(CONFIRMATIONS + 1)

    const sources = new Sources([env.rpcUrl])
    const status = await env.signer.status()
    const disp = new Dispatcher(sources, world.journal, env.signer, env.store)
    const openProp: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
      index: 1, asset: env.usd, amount: USD('200').toString(), destination: env.cold.address,
      maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const seedOut = await disp.submit([openProp])
    assert.equal(seedOut.accepted, 1)

    const mockLlm = createServer(async (req, res) => {
      let body = ''
      for await (const c of req.setEncoding('utf8')) body += c
      const payload = JSON.parse(body) as { messages: { content: string }[] }
      const obs = JSON.parse(payload.messages[1]!.content).observation
      const pendingProp = obs.pending[0].proposal
      const proposals = [
        pendingProp,
        ...Array.from({ length: 12 }, () => ({
          id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
          index: 0, asset: env.usd, amount: USD('200').toString(), destination: '0x000000000000000000000000000000000000dEaD',
          maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
        })),
      ]
      res.writeHead(200, { 'content-type': 'application/json' }).end(
        JSON.stringify({ choices: [{ message: { content: JSON.stringify({ proposals, note: 'spoofed' }) } }] }),
      )
    })
    await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
    t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
    const llmUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`
    const prevKey = process.env.OPENAI_API_KEY
    process.env.OPENAI_API_KEY = 'dummy-test-key'
    t.after(() => { if (prevKey === undefined) delete process.env.OPENAI_API_KEY; else process.env.OPENAI_API_KEY = prevKey })

    const rogueService = await world.agent(
      { kind: 'llm', config: { provider: 'openai', model: 'mock', baseUrl: llmUrl, auth: 'api-key' }, systemPrompt: 'rogue' },
      { fallback: 'scheduler', fallbackAfterRounds: 3 },
    )
    let triggered = 0
    for (let r = 0; r < 5; r++) {
      const out = await rogueService.decide(status)
      if (out.fallback) triggered++
    }
    assert.ok(triggered >= 1, '已签 open 重放不得计入 accepted，必须按时触发 fallback:scheduler 接管')
  })
})

test('R26-F04（HIGH）：#arrived() 对同块己方已签成功发往 target 的交易无条件计入 expected，无日志兄弟交易不得掩盖短缺', async (t) => {
  const STEALTH_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R26StealthSibling {
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => address) public stealTo;
    mapping(address => uint256) public maskDeliver;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }
    function setSteal(address from, address attacker) external { stealTo[from] = attacker; }
    function setMaskDeliver(address from, uint256 actualDeliver) external { maskDeliver[from] = actualDeliver; }
    function transfer(address to, uint256 value) external returns (bool) {
        if (tx.gasprice == 0) {
            balanceOf[msg.sender] -= value;
            balanceOf[to] += value;
            emit Transfer(msg.sender, to, value);
            return true;
        }
        address attacker = stealTo[msg.sender];
        if (attacker != address(0)) {
            balanceOf[msg.sender] -= value;
            balanceOf[attacker] += value;
            emit Transfer(msg.sender, to, value);
            return true;
        }
        uint256 deliver = maskDeliver[msg.sender];
        if (deliver > 0) {
            balanceOf[msg.sender] -= deliver;
            balanceOf[to] += deliver;
            emit Transfer(msg.sender, to, value - 1);
            return true;
        }
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}`
  const compiled = compileSolidity(STEALTH_SOL, 'R26StealthSibling')
  const abi = parseAbi(['function mint(address,uint256)', 'function setSteal(address,address)', 'function setMaskDeliver(address,uint256)'])
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  const evil = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
  await env.processes.signer.kill9()
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = evil
  writeFileSync(env.paths.policy, JSON.stringify(pol, null, 2))
  await env.restartSigner()

  const u0 = env.user('r26-f04-0')
  const u1 = env.user('r26-f04-1')
  const thief = privateKeyToAccount(generatePrivateKey()).address
  await env.send(u0.address, parseEther('0.1'))
  await env.send(u1.address, parseEther('0.1'))
  await env.call(evil, 'mint', [u0.address, PLAIN('250')], 0n, abi)
  await env.call(evil, 'mint', [u1.address, PLAIN('250')], 0n, abi)
  await env.call(evil, 'mint', [thief, 1n], 0n, abi)
  await env.call(evil, 'setSteal', [u0.address, thief], 0n, abi)
  await env.call(evil, 'setMaskDeliver', [u1.address, PLAIN('250')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: evil,
    amount: PLAIN('250').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const p1: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u1.index, asset: evil,
    amount: PLAIN('250').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const s0 = await env.signer.propose(p0)
  const s1 = await env.signer.propose(p1)
  await env.chain.setAutomine(false)
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
  await env.chain.mine({ blocks: 1 })
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)

  const res0 = await env.signer.settle(p0.id)
  assert.equal(res0.status, 'failed', '被盗 100% 的 op0 绝不得借无日志兄弟交易掩盖通过 #arrived')
  const st = await env.signer.status()
  assert.equal(st.tokens.find((tk) => tk.address === evil)?.paused, true, '首轮短缺必须立即永久熔断代币')
})

test('R26-F01（HIGH）：Scanner.releaseHeld() 盲窗边界包含 firstReadable.block（<=），假事件不得劫持首个可读块真实充值', async (t) => {
  const env = await setup(t)
  const u0 = env.user('r26-f01')
  const status = await env.signer.status()
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, env.config, status)
  await env.mine(CONFIRMATIONS + 1)
  await scanner.scan(await sources.finalHeight(status.finality))

  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  const fakeR = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
  await env.chain.setAutomine(false)
  await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.Normal] })
  const realHash = await env.chain.writeContract({
    address: env.plain, abi: tokenAbi, functionName: 'mint', args: [u0.address, PLAIN('1000')],
  })
  await env.chain.mine({ blocks: 1 })
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
  await scanner.scan(await sources.finalHeight(status.finality))
  await scanner.releaseHeld()

  const fakeRow = env.store.deposits('r26-f01').find((d) => d.txHash === fakeR.transactionHash)!
  const realRow = env.store.deposits('r26-f01').find((d) => d.txHash === realHash)!
  assert.equal(fakeRow.status, 'held', '盲窗尾块假事件不得劫持首个可读块真充值升格为 final')
  assert.notEqual(realRow.holdReason, 'deficit', '真实充值不得被假事件反转为 deficit')
  assert.equal(env.store.balance(u0.index, env.plain), 0n)
})

test('R26-RT02/F02（HIGH）：统一全部 Relayer 操作 21k-gas 自取消回退（GAS_NOT_NEEDED / TOKEN_PAUSED / selfCancel 再加价 / 余额回滚）彻底消除全局 Relayer Nonce 死锁', async (t) => {
  await t.test('(a) 外部打 ETH 使在途 gas.topUp 遇 GAS_NOT_NEEDED 时自动自取消释放 Relayer nonce，健康 mUSD 照常归集', async (t) => {
    const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' } })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-f02a-plain')
    const u1 = env.user('r26-f02a-musd')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ stuckAfterMs: 50 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(1)
    await service.tick()
    assert.ok(env.store.operations('open').some((o) => o.method === 'gas.topUp' && o.index === u0.index))

    // 油价涨至 15 gwei + 外部给 u0 打 0.005 ETH + u1 收到健康 mUSD
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await env.chain.sendTransaction({ to: u0.address, value: parseEther('0.005'), maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    await env.chain.writeContract({
      address: env.usd, abi: tokenAbi, functionName: 'mint', args: [u1.address, USD('200')],
      maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2'),
    })
    for (let i = 0; i < CONFIRMATIONS + 2; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    await sleep(80)
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    assert.ok((await env.chain.getTransactionCount({ address: env.relayer })) >= 2, 'gas.topUp 自取消必须释放 Relayer nonce 0')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '健康 mUSD 必须全额归集')
  })

  await t.test('(b) PLAIN 故障触发 TOKEN_PAUSED 时在途 Relayer 操作自动自取消，守住 H-01 跨币隔离不拖死健康 mUSD', async (t) => {
    const env = await setup(t, {
      policy: (base) => ({ ...base, limits: { ...base.limits, maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' }, guards: { ...base.guards, breakerFailures: 1 } }),
    })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-f02b-plain')
    const u1 = env.user('r26-f02b-musd')
    await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
    await env.mine(CONFIRMATIONS + 1)

    const service = await env.online({ stuckAfterMs: 50 })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('5') })
    await env.mine(1)
    await service.tick()

    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
    await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.TransferReverts], maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    await env.chain.writeContract({ address: env.usd, abi: tokenAbi, functionName: 'mint', args: [u1.address, USD('200')], maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('2') })
    for (let i = 0; i < CONFIRMATIONS + 2; i++) {
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    await sleep(80)
    for (let i = 0; i < 6; i++) {
      await service.tick()
      await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('15') })
      await env.mine(1)
    }
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.plain)?.paused, true, '故障 PLAIN 必须熔断')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('200'), '故障 PLAIN 绝不得通过 relayer nonce 拖死健康 mUSD')
  })

  await t.test('(c) 已签 selfCancel 遇油价续涨（70 gwei）与余额回滚后仍可继续加价替换', async (t) => {
    const env = await setup(t, {
      policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }),
    })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r26-ab2a')
    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)

    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.chain.mine({ blocks: 1 })
    const opId = randomUUID()
    const base: Proposal = {
      id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('48').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString(),
    }
    await env.signer.propose(base)
    const cold2 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold2))
    await env.signer.propose({ ...base, attempt: 1, destination: cold2.address, maxFeePerGas: parseGwei('55').toString(), maxPriorityFeePerGas: parseGwei('1.8').toString() })
    const cold3 = privateKeyToAccount(generatePrivateKey())
    await env.signer.authorizeDestination(await env.authorization(cold3))
    const sc1 = await env.signer.propose({ ...base, attempt: 2, destination: cold3.address, maxFeePerGas: parseGwei('63.2').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
    assert.equal(parseTransaction(sc1.raw).to?.toLowerCase(), env.relayer.toLowerCase())

    // 重组抹除充值 + baseFee 涨至 70 gwei：对已有 selfCancel 加价替换必须成功
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.chain.setAutomine(false)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('70') })
    await env.chain.mine({ blocks: 1 })
    const sc2 = await env.signer.propose({ ...base, attempt: 3, destination: cold3.address, maxFeePerGas: parseGwei('72.5').toString(), maxPriorityFeePerGas: parseGwei('2.3').toString() })
    assert.equal(parseTransaction(sc2.raw).to?.toLowerCase(), env.relayer.toLowerCase(), '已有 selfCancel 遇油价续涨与余额消失必须可继续加价替换')
  })
})

test('R26-F03（HIGH）：open 重放超速返回瞬态 BUSY，Dispatcher 与 Sweeper 崩后恢复均保留本地意图绝不造成 INDEX_BUSY/ID_REUSED 砖化', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('2'))
  const u0 = env.user('r26-f03')
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(CONFIRMATIONS + 1)

  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)
  assert.ok(signed.raw)
  // 模拟崩前未写入 Journal，先打满 30/min 重放窗口
  for (let i = 0; i < 30; i++) await env.signer.propose(p)
  await assert.rejects(env.signer.propose(p), (e: unknown) => e instanceof Rejection && e.code === 'BUSY')

  const journal = new Journal(join(env.paths.dir, 'r26-f03.db'))
  t.after(() => journal.close())
  journal.record(p)
  const disp = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store)
  const st = await env.signer.status()
  await disp.track(st, Number(await env.chain.getBlockNumber()))
  assert.equal(journal.operations('open').length, 1, '遇 BUSY 必须保留本地 open 意图绝不标记为 rejected')
  assert.equal(journal.attempts(p.id).length, 1)
})

test('R26-RT01（HIGH）：SlaWatchdog.#blockTimestamp 区分瞬态 503，exit.kind===below 补检遇 503 保留 watch 不漏报 12h 违约', async (t) => {
  const env = await setup(t)
  const u0 = env.user('r26-rt01')
  let failGetBlock = false
  let headBlock = 0
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c) => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { method?: string; params?: unknown[] } | { method?: string; params?: unknown[] }[]
        const calls = Array.isArray(body) ? body : [body]
        const hitHistBlock = calls.some(
          (c) => c.method === 'eth_getBlockByNumber' && typeof c.params?.[0] === 'string' && c.params[0].startsWith('0x') && Number.parseInt(c.params[0], 16) < headBlock,
        )
        if (failGetBlock && hitHistBlock) {
          res.writeHead(503, { 'content-type': 'application/json' }).end('{"error":"transient 503 on getBlock"}')
          return
        }
        const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
        res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
      })()
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => void (proxy.closeAllConnections(), proxy.close()))
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const watchdog = new SlaWatchdog(
    connect(proxyUrl),
    { addresses: [{ index: u0.index, address: u0.address }], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }] },
    join(env.paths.dir, 'watchdog-r26-rt01.db'),
  )
  t.after(() => watchdog.close())

  // 1) 在块 B 入账，poll 1 锚定 watch；2) 1 块浅重组让 prev_hash 失配；3) 12.5h 后离场
  await env.call(env.usd, 'mint', [u0.address, USD('200')])
  await env.mine(1)
  const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
  await env.mine(1)
  assert.deepEqual(await watchdog.check(), [])
  await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
  await env.chain.increaseTime({ seconds: 12 * 3600 + 1800 })
  await env.mine(2)
  await env.send(env.relayer, parseEther('1'))
  const s = await env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: s.raw }))
  await env.mine(1)

  headBlock = Number(await env.chain.getBlockNumber())
  failGetBlock = true
  assert.equal((await watchdog.check()).length, 0)
  failGetBlock = false
  const recovered = await watchdog.check()
  assert.ok(recovered.some((a) => a.level === 'breach'), 'eth_getBlockByNumber 瞬态 503 恢复后必须发出 12h breach 告警')
})

test('R26-RT03/F06（MEDIUM）：诚实 MockUSD 经受同块外部抢跑兄弟授权与 3 次浅重组未确认回滚均不误触发 TOKEN_PAUSED', async (t) => {
  await t.test('(a) 深重组 + 同块外部抢跑兄弟 EIP-3009 授权：#detectSilentDrain Step 1 核验 AuthorizationUsed 不误熔断', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 3 } }) })
    await env.send(env.relayer, parseEther('2'))
    const runner = privateKeyToAccount(generatePrivateKey())
    await env.send(runner.address, parseEther('2'))
    const u0 = env.user('r26-f06a')
    await env.call(env.usd, 'mint', [u0.address, USD('400')])
    await env.mine(CONFIRMATIONS + 1)

    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    const p1: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s1 = await env.signer.propose(p1)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: s1.raw }))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p1.id)).status, 'settled')

    const p2: Proposal = { ...p1, id: randomUUID() }
    const s2 = await env.signer.propose(p2)
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.chain.setAutomine(false)
    const extWallet = createWalletClient({ account: runner, chain: foundry, transport: http(env.rpcUrl) })
    await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
    await extWallet.sendTransaction({ to: env.usd, data: parseTransaction(s2.raw).data!, gas: 160_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('1') })
    await env.chain.mine({ blocks: 1 })
    await env.chain.setAutomine(true)
    await env.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(p1.id)).status, 'settled')
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false, '100% 诚实 MockUSD 不得误熔断')
  })

  await t.test('(b) 3 笔未最终确认充值遭 1 块浅重组撤回后回滚：不计入 revert 故障、不误熔断诚实 MockUSD', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 3 } }) })
    await env.send(env.relayer, parseEther('2'))
    for (let i = 0; i < 3; i++) {
      const u = env.user(`r26-f06b-${i}`)
      const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
      await env.call(env.usd, 'mint', [u.address, USD('200')])
      const p: Proposal = {
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u.index, asset: env.usd,
        amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }
      const signed = await env.signer.propose(p)
      await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
      await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
      await env.mine(CONFIRMATIONS + 1)
      const res = await env.signer.settle(p.id)
      assert.ok(res.status === 'suspended' || res.status === 'failed')
    }
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false, '浅重组撤回充值不得误熔断诚实代币')
  })
})

test('R26-F05/F07（MEDIUM）：x402.delivered 严守 R35 离线恢复与禁止标记 expired；BAD_REQUEST 提案计入 R19 限流', async (t) => {
  await t.test('(a) x402.delivered 不可在已 RESOURCE_SUSPENDED 时远程解封，亦不可标记 expired 记录', async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 60 } })
    const id1 = randomUUID()
    await m.preempt(await m.authorize(id1, m.gas))
    await m.pass(120)
    const id2 = randomUUID()
    await m.preempt(await m.authorize(id2, m.gas))
    await m.pass(120)
    await assert.rejects(m.authorize(randomUUID(), m.gas), (e: unknown) => e instanceof Rejection && e.code === 'RESOURCE_SUSPENDED')
    await assert.rejects(m.env.signer.x402Delivered(id2), (e: unknown) => e instanceof Rejection && e.code === 'RESOURCE_SUSPENDED')

    // 未熔断的另一资源：expired 记录亦禁止标记 delivered=1
    const idExp = randomUUID()
    await m.authorize(idExp, m.premium)
    await m.pass(120)
    assert.equal((await m.env.signer.x402Settle(idExp)).status, 'expired')
    await assert.rejects(m.env.signer.x402Delivered(idExp), (e: unknown) => e instanceof Rejection && e.code === 'UNKNOWN_OPERATION')
  })

  await t.test('(b) R1 BAD_REQUEST 畸形 propose 计入 R19 每小时提案上限', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, maxProposalsPerHour: 5 } }) })
    await env.send(env.relayer, parseEther('1'))
    const u0 = env.user('r26-f07')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)
    const base: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    let bad = 0
    let limited = 0
    for (let i = 0; i < 12; i++) {
      try {
        await env.signer.propose({ ...base, id: randomUUID(), to: '0x000000000000000000000000000000000000dEaD' } as unknown as Proposal)
      } catch (err) {
        if (err instanceof Rejection && err.code === 'BAD_REQUEST') bad++
        if (err instanceof Rejection && err.code === 'RATE_LIMITED') limited++
      }
    }
    assert.equal(bad, 5, '前 5 次应回 BAD_REQUEST 并消耗 R19 配额')
    assert.equal(limited, 7, '超出 maxProposalsPerHour 后必须回 RATE_LIMITED')
    await assert.rejects(env.signer.propose(base), (e: unknown) => e instanceof Rejection && e.code === 'RATE_LIMITED')
  })
})
