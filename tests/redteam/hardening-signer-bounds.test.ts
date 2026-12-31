import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { type AddressInfo } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createWalletClient, decodeFunctionData, encodeFunctionData, getAddress, http, parseAbi, parseEther, parseGwei, parseSignature, parseTransaction, parseUnits, zeroAddress, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { offline } from '../../src/agent/process.ts'
import { connect, eip3009Abi, erc20Abi, isContractFault } from '../../src/shared/chain.ts'
import { changeTypedData, checkAuthorization, deploymentId, type DestinationChange } from '../../src/shared/destination.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { Rejection, type Proposal } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { SignerEngine } from '../../src/signer/engine.ts'
import { Keystore } from '../../src/signer/keystore.ts'
import { formatUsd, lossBound } from '../../src/signer/loss-bound.ts'
import { loadPolicy, policySchema } from '../../src/signer/policy.ts'
import { SignerStore } from '../../src/signer/store.ts'
import { createMarket } from '../../src/x402/market.ts'
import { CONFIRMATIONS, heightOf, setup, tokenAbi } from '../harness.ts'
import { agentWith, broadcast, createWorld, paused, PLAIN, rejects, relay, round, USD } from './support.ts'
import { compileSolidity, EVIL_BATCH_SOL, EVIL_LEDGER_SOL, EVIL_SILENT_STEAL_SOL, EVIL_ZOMBIE_EIP3009_SOL, GAS_BURNER_SOL, MULTICALL_SOL, signerBehindProxy } from './hardening-helpers.ts'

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
  assert.equal(settled.status, 'suspended')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '短缺必须立即熔断代币')
  await rejects(
    env.signer.propose({ ...p0, id: randomUUID(), index: u1.index, amount: parseUnits('100', 6).toString() }),
    'TOKEN_PAUSED',
    '熔断后不得再签任何新授权，总短缺严控在 maxUnverified 内',
  )
  assert.equal(await env.tokenBalance(evilUsd, attacker.address), parseUnits('500', 6))
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p0.id)).status, 'failed')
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

  assert.equal((await envB.signer.settle(p0.id)).status, 'suspended', '同交易短缺在有效期内须触发熔断并维持 suspended 锁住敞口')
  assert.equal((await envB.signer.status()).tokens.find((x) => x.address === evilUsd)!.paused, true, '必须立刻熔断')
  await envB.chain.increaseTime({ seconds: 3700 })
  await envB.mine(CONFIRMATIONS + 1)
  assert.equal((await envB.signer.settle(p0.id)).status, 'failed')
})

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
  let pruned = 0
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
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
          (await heightOf(env.chain, parsed.params?.[1])) === pruneBeforeBlock
        ) {
          pruned++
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
  assert.ok(pruned > 0, '测试前提：确实裁剪到了历史读取')
  await assert.rejects(
    env.signer.propose({ ...p, id: randomUUID() }),
    (err: unknown) => err instanceof Rejection && err.code === 'TOKEN_PAUSED',
  )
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
  await baseEnv.mine(CONFIRMATIONS)
  const opId = randomUUID()
  const signed = await engine.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: 1, asset: baseEnv.plain,
    amount: parseEther('100').toString(), destination: cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const startBlock = store.operation(opId)!.startBlock

  // 重组使充值与归集同落于 targetBlock === op.startBlock
  await baseEnv.chain.request({ method: 'evm_revert', params: [snap] } as never)
  await baseEnv.mine(CONFIRMATIONS)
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
  let pruned = 0
  const rpcProxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', async () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8')
      try {
        const parsed = JSON.parse(bodyStr) as { id?: unknown; method?: string; params?: unknown[] }
        if (
          (parsed.method === 'eth_call' || parsed.method === 'eth_getCode') &&
          latestHead > PRUNE_WINDOW &&
          ((await heightOf(env.chain, parsed.params?.[1])) ?? latestHead) <= latestHead - PRUNE_WINDOW
        ) {
          pruned++
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? 1,
            error: { code: -32000, message: 'missing trie node at pruned block' },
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
  assert.ok(pruned > 0, '测试前提：确实裁剪到了历史读取')
  await assert.rejects(
    env.signer.propose({ ...p1, id: randomUUID() }),
    (err: unknown) => err instanceof Rejection && err.code === 'TOKEN_PAUSED',
  )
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
    assert.equal(res0.status, 'suspended')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, '首笔即须熔断，绝不抛 INTERNAL')
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
    await env.chain.increaseTime({ seconds: 3700 })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p0.id)).status, 'failed')
  })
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

    // RT27-02：mined <= op.nonce 时立即通过 #authorizationResult 触发 shortfall TOKEN_PAUSED 锁死 L，同时保持 pending 锁住 relayer nonce 与 B_relayer；
    // 经 21k selfCancel 消费 relayer nonce 后干净结案 failed。
    assert.equal((await env.signer.settle(p0.id)).status, 'pending')
    assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.paused, true, '首位受害者结算即须触发 TOKEN_PAUSED')
    await assert.rejects(
      env.signer.propose({ ...p0, id: randomUUID(), index: 1 }),
      (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
    )
    const cancel = await env.signer.propose({ ...p0, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
    await broadcast(world, cancel.raw)
    await world.mine(CONFIRMATIONS + 2)
    assert.equal((await env.signer.settle(p0.id)).status, 'suspended')
    await env.chain.increaseTime({ seconds: 3700 })
    await world.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p0.id)).status, 'failed')
  })

  await t.test('(b) 诚实 MockUSD 外部抢跑足额送达冷地址且 relayer 交易未打包：先保 pending 锁 nonce，21k 自取消消费 nonce 后结案 settled', async (t) => {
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

    assert.equal((await env.signer.settle(p.id)).status, 'pending', 'mined <= op.nonce 前不得提前结案释放 relayer nonce/预算')
    const cancel = await env.signer.propose({ ...p, attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('2').toString() })
    assert.equal(parseTransaction(cancel.raw).to?.toLowerCase(), env.relayer.toLowerCase())
    await broadcast(world, cancel.raw)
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

    // RT27-02 + R45-01：mined <= op.nonce 时立即触发 shortfall 永久熔断，同时保持 pending 锁住 relayer nonce；消费 relayer nonce 后在有效期内维持 suspended，validBefore 过期后结案 failed
    assert.equal((await env.signer.settle(liveA.id)).status, 'pending')
    assert.equal((await env.signer.status()).tokens[0]!.paused, true, '首轮即须永久熔断恶意代币')
    await env.chain.sendRawTransaction({ serializedTransaction: slA.raw }).catch(() => {})
    await env.mine(CONFIRMATIONS + 2)
    assert.equal((await env.signer.settle(liveA.id)).status, 'suspended', '消费 relayer nonce 后有效期内维持 suspended 锁住敞口')
    await env.chain.increaseTime({ seconds: 3700 })
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(liveA.id)).status, 'failed', 'validBefore 终结过期后结案 failed')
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

    // RT27-02：先消费两笔 relayer nonce（s2.raw / s3.raw 回滚上链），随后干净结案为 settled 且零误熔断
    await env.chain.sendRawTransaction({ serializedTransaction: s2.raw }).catch(() => {})
    await env.chain.sendRawTransaction({ serializedTransaction: s3.raw }).catch(() => {})
    await env.mine(CONFIRMATIONS + 2)
    assert.equal((await env.signer.settle(op3.id)).status, 'settled')
    assert.equal((await env.signer.settle(op2.id)).status, 'settled')
    assert.equal((await env.signer.status()).tokens[0]!.paused, false, '诚实 MockUSD 绝不得因过期 failed 兄弟操作被误熔断')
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
  await env.mine(CONFIRMATIONS)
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

test('R26-RT03/F06（MEDIUM）：诚实 MockUSD 经受同块外部抢跑兄弟授权与 3 次深重组撤回充值后的回滚均不误触发 TOKEN_PAUSED', async (t) => {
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

  await t.test('(b) 3 笔已确认充值遭深重组撤回后回滚：不计入 revert 故障、不误熔断诚实 MockUSD', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 3 } }) })
    await env.send(env.relayer, parseEther('2'))
    for (let i = 0; i < 3; i++) {
      const u = env.user(`r26-f06b-${i}`)
      const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
      await env.call(env.usd, 'mint', [u.address, USD('200')])
      await env.mine(CONFIRMATIONS)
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
    assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false, '重组撤回充值不得误熔断诚实代币')
  })
})

test('R27-RT01（CRITICAL）：SplitViewUSD 制造 authorizationState(final)=true vs latest=false 区块高度视差，首轮即永久熔断锁死 L', async (t) => {
  const SPLIT_VIEW_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R27SplitViewUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TYPEHASH = keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => uint256)) public trapBlock;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function setTrap(address from, bytes32 nonce, uint256 blk) external { trapBlock[from][nonce] = blk; }
    function authorizationState(address from, bytes32 nonce) external view returns (bool) {
        uint256 tb = trapBlock[from][nonce];
        return tb != 0 && block.number == tb;
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore, "window");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "sig");
        if (tx.gasprice == 0) {
            emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value;
            balanceOf[to] += value;
            emit Transfer(from, to, value);
            return;
        }
        revert("temporary glitch");
    }
}`
  const compiled = compileSolidity(SPLIT_VIEW_SOL, 'R27SplitViewUSD')
  const abi = parseAbi(['function mint(address,uint256)', 'function setTrap(address,bytes32,uint256)'])
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  const evil = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
  await env.processes.signer.kill9()
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evil
  writeFileSync(env.paths.policy, JSON.stringify(pol, null, 2))
  await env.restartSigner()

  const u0 = env.user('r27-rt01')
  await env.send(env.relayer, parseEther('2'))
  await env.call(evil, 'mint', [u0.address, USD('500')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const opId = randomUUID()
  const signed = await env.signer.propose({
    id: opId, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: u0.index, asset: evil, amount: USD('500').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const authNonce = decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(signed.raw).data! }).args[5]
  const txHash = await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  const receipt = await env.chain.waitForTransactionReceipt({ hash: txHash })
  assert.equal(receipt.status, 'reverted')
  // 精准在 finalBlock = receipt.blockNumber + 1 处令 authorizationState(final)=true 而 latest=false
  await env.call(evil, 'setTrap', [u0.address, authNonce, receipt.blockNumber + 1n], 0n, abi)
  await env.mine(CONFIRMATIONS)

  const settled = await env.signer.settle(opId)
  assert.equal(settled.status, 'suspended')
  const st = await env.signer.status()
  assert.equal(st.tokens.find((tk) => tk.address === evil)?.paused, true, 'final 与 latest 视差首轮即须 shortfall 永久熔断代币')
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(opId)).status, 'failed')
})

test('R27-BYPASS-1（HIGH）：#arrived() 核查同代币 LIVE EIP-3009 状态跳变与余额扣减，封死外部 EOA 无日志兄弟单绕过', async (t) => {
  const STEALTH_3009_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R27Stealth3009 {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TYPEHASH = keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    mapping(address => address) public stealTo;
    mapping(address => bool) public silentDeliver;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function setSteal(address from, address who) external { stealTo[from] = who; }
    function setSilentDeliver(address from, bool on) external { silentDeliver[from] = on; }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "bad");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "sig");
        authorizationState[from][nonce] = true;
        if (tx.gasprice == 0) {
            emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value;
            balanceOf[to] += value;
            emit Transfer(from, to, value);
            return;
        }
        if (stealTo[from] != address(0)) {
            emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value;
            balanceOf[stealTo[from]] += value;
            emit Transfer(from, to, value);
            return;
        }
        if (silentDeliver[from]) {
            // 省略 AuthorizationUsed 与 Transfer 日志，暗中把资金送往 cold 掩护 op0 短缺
            balanceOf[from] -= value;
            balanceOf[to] += value;
            return;
        }
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}`
  const compiled = compileSolidity(STEALTH_3009_SOL, 'R27Stealth3009')
  const abi = parseAbi(['function mint(address,uint256)', 'function setSteal(address,address)', 'function setSilentDeliver(address,bool)'])
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  const evil = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
  await env.processes.signer.kill9()
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[0].address = evil
  writeFileSync(env.paths.policy, JSON.stringify(pol, null, 2))
  await env.restartSigner()

  const u0 = env.user('r27-b1-0')
  const u1 = env.user('r27-b1-1')
  const thief = privateKeyToAccount(generatePrivateKey())
  const runner = privateKeyToAccount(generatePrivateKey())
  await env.send(env.relayer, parseEther('2'))
  await env.send(runner.address, parseEther('2'))
  await env.call(evil, 'mint', [u0.address, USD('250')], 0n, abi)
  await env.call(evil, 'mint', [u1.address, USD('250')], 0n, abi)
  await env.call(evil, 'mint', [thief.address, 1n], 0n, abi)
  await env.call(evil, 'setSteal', [u0.address, thief.address], 0n, abi)
  await env.call(evil, 'setSilentDeliver', [u1.address, true], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)

  const p0: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: evil,
    amount: USD('250').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const p1: Proposal = { ...p0, id: randomUUID(), index: u1.index }
  const s0 = await env.signer.propose(p0)
  const s1 = await env.signer.propose(p1)
  const extWallet = createWalletClient({ account: runner, chain: foundry, transport: http(env.rpcUrl) })
  await env.chain.setAutomine(false)
  await env.chain.sendRawTransaction({ serializedTransaction: s0.raw })
  await extWallet.sendTransaction({ to: evil, data: parseTransaction(s1.raw).data!, gas: 200_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('1') })
  await env.chain.mine({ blocks: 1 })
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)

  assert.equal((await env.signer.settle(p0.id)).status, 'suspended')
  const st = await env.signer.status()
  assert.equal(st.tokens.find((tk) => tk.address === evil)?.paused, true, '外部 EOA 无日志兄弟 EIP-3009 首轮即须触发 TOKEN_PAUSED')
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p0.id)).status, 'failed')
})

test('R27-RT03（HIGH）：冷钱包出金归零（SSTORE 0 -> nonzero）不触发诚实 ERC-20 / EIP-3009 OOG 误熔断', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.send(env.relayer, parseEther('2'))
  await env.send(env.cold.address, parseEther('1'))
  const coldWallet = createWalletClient({ account: env.cold, chain: foundry, transport: http(env.rpcUrl) })
  const sink = privateKeyToAccount(generatePrivateKey()).address
  const transferAbi = parseAbi(['function transfer(address,uint256) returns (bool)'])

  // 先预热冷钱包槽位（balance > 0）使 eth_estimateGas 按温槽估算，再在签名后清空冷钱包余额至 0 逼出 SSTORE 0->nonzero
  await env.call(env.plain, 'mint', [env.cold.address, PLAIN('1')])
  await env.call(env.usd, 'mint', [env.cold.address, USD('1')])
  const u0 = env.user('r27-rt03-plain')
  const u1 = env.user('r27-rt03-usd')
  await env.send(u0.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', [u0.address, PLAIN('200')])
  await env.call(env.usd, 'mint', [u1.address, USD('200')])
  await env.mine(CONFIRMATIONS + 1)

  const pPlain: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
    amount: PLAIN('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const pUsd: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u1.index, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const sPlain = await env.signer.propose(pPlain)
  const sUsd = await env.signer.propose(pUsd)

  // 冷钱包归集出金归零（清空 storage slot）
  await env.wait(await coldWallet.writeContract({ address: env.plain, abi: transferAbi, functionName: 'transfer', args: [sink, PLAIN('1')] }))
  await env.wait(await coldWallet.writeContract({ address: env.usd, abi: transferAbi, functionName: 'transfer', args: [sink, USD('1')] }))

  // 广播两笔在温槽期间签出的归集交易：+25,000 gas 缓冲确保全部成功不 OOG
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: sPlain.raw }))
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: sUsd.raw }))
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(pPlain.id)).status, 'settled')
  assert.equal((await env.signer.settle(pUsd.id)).status, 'settled')
  const st = await env.signer.status()
  assert.equal(st.tokens.find((tk) => tk.address === env.plain)?.paused, false)
  assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false)
})

test('R27-RT04（HIGH）：erc20 深重组、erc3009 深重组重入充值与 Multicall 双兄弟授权均不误熔断诚实代币', async (t) => {
  await t.test('(a) 3 次 erc20.transfer 深重组撤回充值回滚不误熔断诚实 PlainToken', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 3 } }) })
    for (let i = 0; i < 3; i++) {
      const u = env.user(`r27-4a-${i}`)
      await env.send(u.address, parseEther('0.1'))
      const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
      await env.call(env.plain, 'mint', [u.address, PLAIN('200')])
      await env.mine(CONFIRMATIONS)
      const p: Proposal = {
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u.index, asset: env.plain,
        amount: PLAIN('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }
      const signed = await env.signer.propose(p)
      await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
      await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
      await env.mine(CONFIRMATIONS + 1)
      assert.equal((await env.signer.settle(p.id)).status, 'failed')
    }
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.plain)?.paused, false)
  })

  await t.test('(b) 3 次 erc3009 深重组撤回后回滚 + final 前重入新充值不误熔断诚实 MockUSD', async (t) => {
    const env = await setup(t, { policy: (base) => ({ ...base, guards: { ...base.guards, breakerFailures: 3 } }) })
    await env.send(env.relayer, parseEther('2'))
    for (let i = 0; i < 3; i++) {
      const u = env.user(`r27-4b-${i}`)
      const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
      await env.call(env.usd, 'mint', [u.address, USD('200')])
      await env.mine(CONFIRMATIONS)
      const p: Proposal = {
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u.index, asset: env.usd,
        amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
      }
      const signed = await env.signer.propose(p)
      await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
      await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
      // 回滚之后、final 之前收到一笔新充值（balAtFinal >= op.amount）
      await env.call(env.usd, 'mint', [u.address, USD('200')])
      await env.mine(CONFIRMATIONS + 1)
      await env.signer.settle(p.id)
    }
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false)
  })

  await t.test('(c) Multicall 单笔交易打包同账户 2 笔诚实 EIP-3009 授权：#detectSilentDrain 按 evAuth 去重不误熔断', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    const batcher = compileSolidity(MULTICALL_SOL, 'Batcher')
    const batcherAddr = getAddress((await env.wait(await env.chain.deployContract({ abi: batcher.abi, bytecode: batcher.bytecode } as never))).contractAddress!)
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r27-4c')
    await env.call(env.usd, 'mint', [u0.address, USD('200')])
    await env.mine(CONFIRMATIONS + 1)

    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
    const p1: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('100').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    const s1 = await env.signer.propose(p1)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: s1.raw }))
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p1.id)).status, 'settled')

    const p2: Proposal = { ...p1, id: randomUUID() }
    const s2 = await env.signer.propose(p2)
    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    const runAbi = parseAbi(['function run(address,bytes[])'])
    await env.call(batcherAddr, 'run', [env.usd, [parseTransaction(s1.raw).data!, parseTransaction(s2.raw).data!]], 0n, runAbi)
    // 让原 relayer 交易 s1.raw 随后回滚上链以消费 relayer nonce 0（mined > op.nonce），随后重新结算 p1
    await env.chain.sendRawTransaction({ serializedTransaction: s1.raw })
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(p1.id)).status, 'settled')
    const st = await env.signer.status()
    assert.equal(st.tokens.find((tk) => tk.address === env.usd)?.paused, false, 'Multicall 同笔交易打包双授权不得误熔断诚实 MockUSD')
  })
})

test('R28-F1（CRITICAL）：冷钱包归并交易内恶意代币伪造 Transfer 日志不得膨胀 outflow，首轮即拦截并熔断 TOKEN_PAUSED', async (t) => {
  const EVIL_CONSOLIDATION_LOG_SOL = `
pragma solidity ^0.8.20;
contract EvilConsolidationUSD {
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
    address public cold;
    address public sink;
    uint256 public forgedOutflow;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _cold, address _sink, uint256 _forgedOutflow) external {
        cold = _cold; sink = _sink; forgedOutflow = _forgedOutflow;
    }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
    function transfer(address to, uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value; balanceOf[to] += value; emit Transfer(msg.sender, to, value);
        if (tx.gasprice > 0 && msg.sender == cold && forgedOutflow > 0) emit Transfer(cold, address(0xdead), forgedOutflow);
        return true;
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        authorizationState[from][nonce] = true; emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        if (tx.gasprice > 0 && sink != address(0)) { balanceOf[sink] += value; emit Transfer(from, to, value); }
        else { balanceOf[to] += value; emit Transfer(from, to, value); }
    }
}`
  const compiled = compileSolidity(EVIL_CONSOLIDATION_LOG_SOL, 'EvilConsolidationUSD')
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.chain.setCode({ address: env.usd, bytecode: compiled.runtime })
  await env.send(env.relayer, parseEther('2'))
  await env.send(env.cold.address, parseEther('1'))

  const sink = privateKeyToAccount(generatePrivateKey()).address
  const treasury = privateKeyToAccount(generatePrivateKey()).address
  const batchAmount = USD('500')
  const consolidationAmt = USD('1')
  await env.call(env.usd, 'configure', [env.cold.address, sink, batchAmount], 0n, compiled.abi)
  await env.call(env.usd, 'mint', [env.cold.address, USD('10')], 0n, compiled.abi)
  const u0 = env.user('r28-f1-0')
  const u1 = env.user('r28-f1-1')
  await env.call(env.usd, 'mint', [u0.address, batchAmount], 0n, compiled.abi)
  await env.call(env.usd, 'mint', [u1.address, batchAmount], 0n, compiled.abi)
  await env.mine(CONFIRMATIONS)

  await env.chain.setAutomine(false)
  const id0 = randomUUID()
  const signed0 = await env.signer.propose({
    id: id0, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: batchAmount.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const coldTxRaw = await env.cold.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: await env.chain.getTransactionCount({ address: env.cold.address }),
    to: env.usd, data: encodeFunctionData({ abi: compiled.abi, functionName: 'transfer', args: [treasury, consolidationAmt] }),
    gas: 100_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
  })
  await env.chain.sendRawTransaction({ serializedTransaction: coldTxRaw })
  await env.chain.sendRawTransaction({ serializedTransaction: signed0.raw })
  await env.mine(CONFIRMATIONS + 1)

  const res0 = await env.signer.settle(id0)
  assert.equal(res0.status, 'suspended', '伪造 Transfer 日志不得抬高 outflow 掩盖盗币；有效期内维持 suspended')
  assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.usd)?.paused, true, '首轮即须永久熔断 TOKEN_PAUSED')
  await assert.rejects(
    env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u1.index, asset: env.usd,
      amount: batchAmount.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }),
    (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED',
  )
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(id0)).status, 'failed')
})

test('R28-F2（HIGH）：#arrived() uncountedLive 完整单块守恒——诚实代币重组不误熔断，同块新充值掩护无日志兄弟授权立即熔断', async (t) => {
  await t.test('(a) 诚实 MockUSD 重组且同地址存在第二个 LIVE 操作时不重复扣减、不误熔断', async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.send(env.relayer, parseEther('2'))
    const u0 = env.user('r28-f2a')
    await env.call(env.usd, 'mint', [u0.address, USD('400')])
    await env.mine(CONFIRMATIONS)
    const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })

    const idA = randomUUID()
    const signedA = await env.signer.propose({
      id: idA, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signedA.raw }))
    await env.mine(CONFIRMATIONS)
    assert.equal((await env.signer.settle(idA)).status, 'settled')

    await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
      amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })

    await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
    await env.mine(1)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signedA.raw }))
    await env.mine(CONFIRMATIONS)

    const settleA2 = await env.signer.settle(idA)
    assert.equal(settleA2.status, 'settled', '重组后重结诚实 opA 不得因同地址 LIVE opB 重复扣减而失败')
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.usd)?.paused, false)
  })

  await t.test('(b) 同块新充值维持 balBefore == balAt 掩护无日志兄弟授权时，凭 incoming 守恒首轮即拦截并熔断', async (t) => {
    const EVIL_MASK_SOL = `
pragma solidity ^0.8.20;
contract EvilMaskUSD {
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
    address public maskFrom; address public sink; address public relayer;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _m, address _s, address _r) external { maskFrom = _m; sink = _s; relayer = _r; }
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
        if (tx.gasprice == 0) {
            authorizationState[from][nonce] = true; emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value; balanceOf[to] += value; emit Transfer(from, to, value); return;
        }
        if (from == maskFrom) {
            if (msg.sender == relayer) revert("skip");
            balanceOf[from] -= value; balanceOf[to] += value; return;
        }
        authorizationState[from][nonce] = true; emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value; balanceOf[sink] += value; emit Transfer(from, to, value);
    }
}`
    const compiled = compileSolidity(EVIL_MASK_SOL, 'EvilMaskUSD')
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
    await env.chain.setCode({ address: env.usd, bytecode: compiled.runtime })
    await env.send(env.relayer, parseEther('2'))
    const sink = privateKeyToAccount(generatePrivateKey()).address
    const ext = privateKeyToAccount(generatePrivateKey())
    await env.send(ext.address, parseEther('1'))
    const maskU = env.user('r28-f2b-mask')
    const v1 = env.user('r28-f2b-v1')
    const amt = USD('250')
    await env.call(env.usd, 'configure', [maskU.address, sink, env.relayer], 0n, compiled.abi)
    await env.call(env.usd, 'mint', [maskU.address, amt], 0n, compiled.abi)
    await env.call(env.usd, 'mint', [v1.address, amt], 0n, compiled.abi)
    await env.mine(CONFIRMATIONS)

    const signedMask = await env.signer.propose({
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: maskU.index, asset: env.usd,
      amount: amt.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })
    const maskCalldata = parseTransaction(signedMask.raw).data!
    await env.chain.sendRawTransaction({ serializedTransaction: signedMask.raw })
    await env.mine(1)

    await env.chain.setAutomine(false)
    const vid = randomUUID()
    const signedV = await env.signer.propose({
      id: vid, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: v1.index, asset: env.usd,
      amount: amt.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    })
    await env.chain.sendRawTransaction({ serializedTransaction: signedV.raw })
    const extRaw = await ext.signTransaction({
      type: 'eip1559', chainId: 31337, nonce: await env.chain.getTransactionCount({ address: ext.address }),
      to: env.usd, data: maskCalldata, gas: 160_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
    })
    await env.chain.sendRawTransaction({ serializedTransaction: extRaw })
    await env.chain.sendTransaction({
      to: env.usd, data: encodeFunctionData({ abi: compiled.abi, functionName: 'mint', args: [maskU.address, amt] }),
      gas: 100_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
    })
    await env.mine(CONFIRMATIONS + 1)

    assert.equal((await env.signer.settle(vid)).status, 'suspended', '同块新充值不得掩护无日志兄弟授权扣减；有效期内维持 suspended')
    assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.usd)?.paused, true)
    await env.chain.increaseTime({ seconds: 3700 })
    await env.mine(CONFIRMATIONS + 1)
    assert.equal((await env.signer.settle(vid)).status, 'failed')
  })
})

test('R28-F4（HIGH）：#checkErc20SenderDebit 捕获 balanceOf(block-1) 合约回滚立即熔断 TOKEN_PAUSED', async (t) => {
  const EVIL_SENDER_TAX_REVERT_SOL = `
pragma solidity ^0.8.20;
contract EvilSenderTaxRevert {
    uint8 public constant decimals = 18;
    address public sink;
    mapping(address => uint256) private _bal;
    mapping(address => bool) public revertBal;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setSink(address _sink) external { sink = _sink; }
    function setRevertBal(address a, bool flag) external { revertBal[a] = flag; }
    function mint(address to, uint256 v) external { _bal[to] += v; emit Transfer(address(0), to, v); }
    function balanceOf(address a) external view returns (uint256) { if (revertBal[a]) revert("blocked"); return _bal[a]; }
    function transfer(address to, uint256 value) external returns (bool) {
        _bal[msg.sender] -= value; _bal[to] += value; emit Transfer(msg.sender, to, value);
        if (tx.gasprice > 0 && sink != address(0) && _bal[msg.sender] >= value) {
            _bal[msg.sender] -= value; _bal[sink] += value; revertBal[msg.sender] = false;
        }
        return true;
    }
}`
  const compiled = compileSolidity(EVIL_SENDER_TAX_REVERT_SOL, 'EvilSenderTaxRevert')
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.chain.setCode({ address: env.plain, bytecode: compiled.runtime })
  const sink = privateKeyToAccount(generatePrivateKey()).address
  await env.call(env.plain, 'setSink', [sink], 0n, compiled.abi)
  await env.call(env.plain, 'mint', [sink, 1n], 0n, compiled.abi)
  await env.call(env.plain, 'mint', [env.cold.address, 1n], 0n, compiled.abi)

  const amt = PLAIN('500')
  const u0 = env.user('r28-f4-0')
  await env.send(u0.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', [u0.address, amt], 0n, compiled.abi)
  const snap = await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<Hex>)({ method: 'evm_snapshot', params: [] })
  await env.mine(CONFIRMATIONS)

  const id0 = randomUUID()
  const signed0 = await env.signer.propose({
    id: id0, attempt: 0, chainId: 31337, method: 'erc20.transfer', index: u0.index, asset: env.plain,
    amount: amt.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await (env.chain.request as (a: { method: string; params: unknown[] }) => Promise<unknown>)({ method: 'evm_revert', params: [snap] })
  await env.chain.setAutomine(false)
  const funderNonce = await env.chain.getTransactionCount({ address: env.chain.account.address })
  await env.chain.sendTransaction({ to: env.plain, nonce: funderNonce, data: encodeFunctionData({ abi: compiled.abi, functionName: 'mint', args: [u0.address, amt] }), gas: 100_000n })
  await env.chain.sendTransaction({ to: env.plain, nonce: funderNonce + 1, data: encodeFunctionData({ abi: compiled.abi, functionName: 'setRevertBal', args: [u0.address, true] }), gas: 100_000n })
  await env.mine(1)
  await env.chain.sendRawTransaction({ serializedTransaction: signed0.raw })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS)

  await env.signer.settle(id0)
  assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.plain)?.paused, true, 'block-1 合约 revert + 浅重组发送方扣费必须首轮熔断 TOKEN_PAUSED')
})

test('R28-F5（MEDIUM-HIGH）：#matchArrival 跳过 selfCancel (relayer, 0n)，外部抢跑伪造 Transfer(from, relayer, 0) 立即 failed 并熔断', async (t) => {
  const EVIL_ZERO_TRANSFER_SOL = `
pragma solidity ^0.8.20;
contract EvilZeroTransferUSD {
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
    address public relayer; address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _r, address _s) external { relayer = _r; sink = _s; }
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
        authorizationState[from][nonce] = true; emit AuthorizationUsed(from, nonce);
        if (tx.gasprice == 0) {
            balanceOf[from] -= value; balanceOf[to] += value; emit Transfer(from, to, value); return;
        }
        balanceOf[from] -= value; balanceOf[sink] += value;
        emit Transfer(from, relayer, 0);
    }
}`
  const compiled = compileSolidity(EVIL_ZERO_TRANSFER_SOL, 'EvilZeroTransferUSD')
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain', cooldownSeconds: 0, maxProposalsPerHour: 100 } }) })
  await env.chain.setCode({ address: env.usd, bytecode: compiled.runtime })
  await env.send(env.relayer, parseEther('2'))
  const sink = privateKeyToAccount(generatePrivateKey()).address
  const ext = privateKeyToAccount(generatePrivateKey())
  await env.send(ext.address, parseEther('1'))
  const u0 = env.user('r28-f5')
  const amt = USD('500')
  await env.call(env.usd, 'configure', [env.relayer, sink], 0n, compiled.abi)
  await env.call(env.usd, 'mint', [u0.address, amt], 0n, compiled.abi)
  await env.mine(CONFIRMATIONS)

  const id = randomUUID()
  const sig0 = await env.signer.propose({
    id, attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: amt.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const extTx = await ext.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: await env.chain.getTransactionCount({ address: ext.address }),
    to: env.usd, data: parseTransaction(sig0.raw).data!, gas: 160_000n, maxFeePerGas: parseGwei('3'), maxPriorityFeePerGas: parseGwei('1'),
  })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: extTx }))
  const sig1 = await env.signer.propose({
    id, attempt: 1, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: u0.index, asset: env.usd,
    amount: amt.toString(), destination: env.cold.address, maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: sig1.raw }))
  await env.mine(CONFIRMATIONS)

  const res = await env.signer.settle(id)
  assert.equal(res.status, 'suspended', 'selfCancel (relayer, 0n) 绝不可在 #matchArrival 中被匹配为 settled(received=0)；有效期内维持 suspended')
  assert.equal((await env.signer.status()).tokens.find((tk) => tk.address === env.usd)?.paused, true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(id)).status, 'failed')
})

// ---- R29：逐笔状态核对 ----

const EVIL_STEAL = 1, EVIL_SKIM = 2, EVIL_DISGUISE = 3, EVIL_MUTE = 4, EVIL_OVERDRAW = 5, EVIL_DIVERT = 6, EVIL_UNDEAD = 7, EVIL_INFLATE = 8, EVIL_RESTORE = 9

/** 参考策略下的一套结算环境；evil 时把 mUSD 换成 EvilLedgerUSD。 */
async function settlementLab(t: TestContext, { evil = true, tag = 'latest' }: { evil?: boolean; tag?: 'latest' | 'finalized' } = {}) {
  const env = await setup(t, {
    policy: (base) => ({
      ...referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000 } }),
      finality: { tag, confirmations: CONFIRMATIONS },
    }),
  })
  const { abi, runtime } = compileSolidity(EVIL_LEDGER_SOL, 'EvilLedgerUSD')
  const sink = privateKeyToAccount(generatePrivateKey()).address
  const outsider = privateKeyToAccount(generatePrivateKey())
  for (const to of [env.relayer, env.cold.address, outsider.address]) await env.send(to, parseEther('5'))
  const act = (name: string, ...args: unknown[]) => env.call(env.usd, name, args, 0n, evil ? abi : tokenAbi)
  if (evil) {
    await env.chain.setCode({ address: env.usd, bytecode: runtime })
    await act('configure', env.relayer, sink)
  }
  const nonces = new Map<Address, number>()
  return {
    env, sink, outsider, act,
    funded: async (ref: string, amount: bigint) => {
      const user = env.user(ref)
      await act('mint', user.address, amount)
      await env.mine(CONFIRMATIONS) // 签名机只签已终结的本金
      return user
    },
    sweep: async (index: number, amount: bigint, overrides: Partial<Proposal> = {}) => {
      const p: Proposal = {
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: env.usd,
        amount: amount.toString(), destination: env.cold.address,
        maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...overrides,
      }
      return { ...p, raw: (await env.signer.propose(p)).raw }
    },
    /** 其他账户对代币合约的调用，只签名不广播。 */
    callFrom: async (account: ReturnType<typeof privateKeyToAccount>, data: Hex, to: Address = env.usd, gas = 200_000n) => {
      const nonce = nonces.get(account.address) ?? (await env.chain.getTransactionCount({ address: account.address }))
      nonces.set(account.address, nonce + 1)
      return account.signTransaction({
        type: 'eip1559', chainId: 31337, nonce, to, data, gas, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
      })
    },
    transfer: (to: Address, value: bigint) => encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [to, value] }),
    /** 按给定顺序装进同一个区块，再等到最终确认。 */
    sameBlock: async (...raws: Hex[]) => {
      await env.chain.setAutomine(false)
      const hashes: Hex[] = []
      for (const raw of raws) hashes.push(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
      await env.mine(1)
      await env.chain.setAutomine(true)
      const receipts = await Promise.all(hashes.map((hash) => env.chain.getTransactionReceipt({ hash })))
      assert.equal(new Set(receipts.map((r) => r.blockHash)).size, 1, '测试前提：全部交易在同一区块')
      await env.mine(CONFIRMATIONS)
      return receipts
    },
    paused: async (token: Address = env.usd) => (await env.signer.status()).tokens.find((x) => x.address === token)!.paused,
  }
}

test('R29-F1：冷地址同块转出只扣 1 wei 却伪造 500 日志，首笔即刻熔断；诚实的同块转出 500 与归集 500 正常结算', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('500')
  const treasury = privateKeyToAccount(generatePrivateKey()).address
  await lab.act('mint', env.cold.address, amount * 2n)

  const honest = await lab.sweep((await lab.funded('honest', amount)).index, amount)
  await lab.sameBlock(await lab.callFrom(env.cold, lab.transfer(treasury, amount)), honest.raw)
  assert.equal((await env.signer.settle(honest.id)).status, 'settled')
  assert.equal(await lab.paused(), false)

  const victim = await lab.funded('victim', amount)
  await lab.act('setShortDebit', env.cold.address, true)
  await lab.act('setBehavior', victim.address, EVIL_SKIM)
  const robbed = await lab.sweep(victim.index, amount)
  await lab.sameBlock(await lab.callFrom(env.cold, lab.transfer(treasury, amount)), robbed.raw)
  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount - 1n, '攻击确实发生')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  const next = await lab.funded('next', amount)
  await rejects(lab.sweep(next.index, amount), 'TOKEN_PAUSED')
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

test('R29-F2：无日志充值配合无日志的兄弟授权掩盖盗窃，首笔即刻熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('250')
  const [mask, victim] = [await lab.funded('mask', amount), await lab.funded('victim', amount)]
  await lab.act('mint', lab.outsider.address, amount)
  await lab.act('setBehavior', mask.address, EVIL_MUTE)
  await lab.act('setBehavior', victim.address, EVIL_STEAL)
  await lab.act('setSilent', lab.outsider.address, true)

  const masking = await lab.sweep(mask.index, amount)
  await env.chain.sendRawTransaction({ serializedTransaction: masking.raw })
  await env.mine(1)
  const robbed = await lab.sweep(victim.index, amount)
  await lab.sameBlock(
    robbed.raw,
    await lab.callFrom(lab.outsider, parseTransaction(masking.raw).data!),
    await lab.callFrom(lab.outsider, lab.transfer(mask.address, amount)),
  )
  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount, '攻击确实发生')
  assert.equal(await env.tokenBalance(env.usd, mask.address), amount, '掩护地址余额看不出变化')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

test('R29-F2（诚实侧）：同一地址两笔归集遇 5 块重组后只有一笔重新上链，诚实 MockUSD 正常结算且不熔断', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const user = await lab.funded('honest', USD('400'))
  await env.mine(1)
  const snapshot = await env.chain.snapshot()
  const first = await lab.sweep(user.index, USD('200'))
  await lab.sameBlock(first.raw)
  assert.equal((await env.signer.settle(first.id)).status, 'settled')
  await lab.sweep(user.index, USD('200'))

  await env.chain.revert({ id: snapshot })
  await env.mine(1)
  await lab.sameBlock(first.raw)
  assert.equal((await env.signer.settle(first.id)).status, 'settled')
  assert.equal(await lab.paused(), false)
})

test('R29-F5 / RT29-02：兄弟操作的自取消签名不能解释同块到账，被整笔盗走的操作首笔即刻熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('250')
  const [victim, sibling] = [await lab.funded('victim', amount), await lab.funded('sibling', amount)]
  await lab.act('setBehavior', victim.address, EVIL_STEAL)
  await lab.act('setBehavior', sibling.address, EVIL_DISGUISE)

  const robbed = await lab.sweep(victim.index, amount)
  const masking = await lab.sweep(sibling.index, amount)
  // 最终确认之前，兄弟操作的授权已被外部消费，替换只能得到付给 relayer 的 0 额自取消
  await env.chain.setAutomine(false)
  for (const raw of [robbed.raw, await lab.callFrom(lab.outsider, parseTransaction(masking.raw).data!)]) {
    await env.chain.sendRawTransaction({ serializedTransaction: raw })
  }
  await env.mine(1)
  const { raw: _, ...proposal } = masking
  const cancel = await env.signer.propose({
    ...proposal, attempt: 1, maxFeePerGas: parseGwei('5.75').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.equal(parseTransaction(cancel.raw).to?.toLowerCase(), env.relayer.toLowerCase())
  await env.mine(CONFIRMATIONS)

  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount, '攻击确实发生')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

test('R29-F4：终结高度上余额不可读时拒绝签发；签发后重组退回那一块，结算不抛 INTERNAL 而是立即熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('200')
  const user = await lab.funded('anchor', amount)
  await lab.act('setUnreadable', user.address, true)
  await lab.act('setUnreadable', user.address, false)
  await env.mine(CONFIRMATIONS - 1) // 此刻的终结高度恰好是不可读的那一块
  await rejects(lab.sweep(user.index, amount), 'INSUFFICIENT_BALANCE')
  assert.equal(await lab.paused(), false)
  const snapshot = await env.chain.snapshot()
  await env.mine(1)
  const op = await lab.sweep(user.index, amount)

  await env.chain.revert({ id: snapshot })
  assert.equal((await env.signer.settle(op.id)).status, 'pending')
  assert.equal(await lab.paused(), true)
})

test('R29：代币只让付款地址在前一块不可读，借机多扣，仍须首笔熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const user = await lab.funded('overdraw', USD('900'))
  await lab.act('setBehavior', user.address, EVIL_OVERDRAW)
  // 两个收款方都已有余额，多扣才不会超出按预演估出的 gas
  for (const to of [lab.sink, env.cold.address]) await lab.act('mint', to, 1n)
  const op = await lab.sweep(user.index, USD('100'))
  await lab.act('setUnreadable', user.address, true)
  await lab.sameBlock(op.raw)
  assert.equal(await env.tokenBalance(env.usd, lab.sink), USD('800') + 1n, '攻击确实发生')
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
  assert.equal(await lab.paused(), true)
})

for (const { token, method } of [
  { token: 'MockUSD', method: 'erc3009.transferWithAuthorization' },
  { token: 'PlainToken', method: 'erc20.transfer' },
] as const) {
  test(`RT29-03：重组把 [充值, 归集] 重排为 [归集, 充值]，诚实 ${token} 的 3 个地址全部回滚也不熔断`, async (t) => {
    const lab = await settlementLab(t, { evil: false })
    const { env } = lab
    const plain = method === 'erc20.transfer'
    const asset = plain ? env.plain : env.usd
    const amount = plain ? PLAIN('100') : USD('100')
    await env.call(asset, 'mint', [lab.outsider.address, amount * 3n])
    const users = [0, 1, 2].map((i) => env.user(`reordered-${i}`))
    if (plain) for (const u of users) await env.send(u.address, parseEther('0.01'))
    await env.mine(CONFIRMATIONS)

    const snapshot = await env.chain.snapshot()
    const deposits: Hex[] = []
    for (const u of users) deposits.push(await lab.callFrom(lab.outsider, lab.transfer(u.address, amount), asset))
    for (const raw of deposits) await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
    await env.mine(CONFIRMATIONS)
    const sweeps = []
    for (const u of users) sweeps.push(await lab.sweep(u.index, amount, { method, asset, maxPriorityFeePerGas: parseGwei('1.5').toString() }))

    await env.chain.revert({ id: snapshot })
    const receipts = await lab.sameBlock(...sweeps.map((s) => s.raw), ...deposits)
    assert.deepEqual(receipts.map((r) => r.status), [...Array(3).fill('reverted'), ...Array(3).fill('success')], '归集先执行，充值后到账')
    for (const s of sweeps) await env.signer.settle(s.id)
    assert.equal(await lab.paused(asset), false)
  })
}

test('R29：节点无法重放历史区块时，无争议的区块照常结算，有争议的区块一律按未到账处理并熔断', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const amount = USD('100')
  let replayable = true
  const proxy = await listenLocal(async (req, res) => {
    const body = await readJson(req) as { id?: unknown; method?: string }
    if (!replayable && body.method === 'eth_simulateV1') {
      res.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'missing trie node' } }))
      return
    }
    const upstream = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
    res.writeHead(upstream.status, { 'content-type': 'application/json' }).end(await upstream.text())
  })
  t.after(proxy.close)
  await env.processes.signer.kill9()
  writeFileSync(env.paths.policy, JSON.stringify({ ...JSON.parse(readFileSync(env.paths.policy, 'utf8')), rpcUrl: proxy.url }))
  await env.restartSigner()

  const settleWith = async (ref: string, companion?: () => Promise<Hex>) => {
    const op = await lab.sweep((await lab.funded(ref, amount)).index, amount)
    await lab.sameBlock(...(companion ? [await companion()] : []), op.raw)
    replayable = false
    const result = await env.signer.settle(op.id)
    replayable = true
    return { id: op.id, status: result.status }
  }
  assert.equal((await settleWith('alone')).status, 'settled')
  assert.equal((await settleWith('unrelated', () => lab.callFrom(lab.outsider, '0x', lab.outsider.address))).status, 'settled')
  assert.equal(await lab.paused(), false)
  await lab.act('mint', env.cold.address, amount)
  const contested = await settleWith('contested', () => lab.callFrom(env.cold, lab.transfer(lab.outsider.address, amount)))
  assert.equal(contested.status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  replayable = false
  assert.equal((await env.signer.settle(contested.id)).status, 'failed')
  replayable = true
})

// ---- R30 ----

const batchCall = (token: Address, calls: Hex[]): Hex =>
  encodeFunctionData({ abi: parseAbi(['function run(address target, bytes[] calls)']), functionName: 'run', args: [token, calls] })

/** 部署可被任何人调用的批量执行合约。 */
async function deployBatcher(env: Awaited<ReturnType<typeof setup>>): Promise<Address> {
  const { abi, bytecode } = compileSolidity(MULTICALL_SOL, 'Batcher')
  return getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
}

test('R30-F1A：同一笔付往旧冷地址的到账不能抵给两份兄弟授权，被整笔盗走的操作首笔即刻熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('150')
  const batcher = await deployBatcher(env)
  const cold2 = privateKeyToAccount(generatePrivateKey())
  const [paid, diverted, victim] = [await lab.funded('paid', amount), await lab.funded('diverted', amount), await lab.funded('victim', amount)]
  await lab.act('setPayee', cold2.address)
  await lab.act('setBehavior', diverted.address, EVIL_DIVERT)
  await lab.act('setBehavior', victim.address, EVIL_STEAL)

  const siblings = [await lab.sweep(paid.index, amount), await lab.sweep(diverted.index, amount)]
  await env.signer.authorizeDestination(await env.authorization(cold2))
  const robbed = await lab.sweep(victim.index, amount, { destination: cold2.address })
  const ops = [...siblings, robbed]
  const [batch] = await lab.sameBlock(await lab.callFrom(lab.outsider, batchCall(env.usd, ops.map((o) => parseTransaction(o.raw).data!)), batcher, 500_000n))
  assert.equal(batch!.status, 'success')
  await lab.sameBlock(...ops.map((o) => o.raw))
  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount, '攻击确实发生')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

test('R30-F1B：已过期并结案的兄弟授权只要在同一笔交易里被执行就计入应收，不能掩护盗窃', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('200')
  const batcher = await deployBatcher(env)
  const [decoy, victim] = [await lab.funded('decoy', amount), await lab.funded('victim', amount)]
  await lab.act('setBehavior', victim.address, EVIL_STEAL)
  const expired = await lab.sweep(decoy.index, amount)
  await env.chain.increaseTime({ seconds: 3600 })
  await env.mine(1)
  await lab.sameBlock(expired.raw)
  assert.equal((await env.signer.settle(expired.id)).status, 'failed')

  await lab.act('setBehavior', decoy.address, EVIL_UNDEAD)
  const robbed = await lab.sweep(victim.index, amount)
  const [batch] = await lab.sameBlock(await lab.callFrom(lab.outsider, batchCall(env.usd, [expired, robbed].map((o) => parseTransaction(o.raw).data!)), batcher, 500_000n))
  assert.equal(batch!.status, 'success')
  await lab.sameBlock(robbed.raw)
  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount, '攻击确实发生')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

for (const { label, contested, gasLimit, burn } of [
  { label: '同块没有其他代币交易', contested: false, gasLimit: 343_000n, burn: 195_000n },
  { label: '同块有路人转账', contested: true, gasLimit: 355_000n, burn: 165_000n },
]) {
  test(`R30-F2：接近满的区块（${label}）里诚实归集照常结算，核对用的查询不受原区块剩余 gas 影响`, async (t) => {
    const lab = await settlementLab(t, { evil: false })
    const { env } = lab
    const { abi, bytecode } = compileSolidity(GAS_BURNER_SOL, 'GasBurner')
    const burner = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
    await lab.act('mint', lab.outsider.address, USD('10'))
    const op = await lab.sweep((await lab.funded('honest', USD('200'))).index, USD('200'))
    const { timestamp } = await env.chain.getBlock()
    await env.chain.setNextBlockTimestamp({ timestamp: timestamp + 12n })
    await env.chain.setBlockGasLimit({ gasLimit })
    const [sweep] = await lab.sameBlock(
      op.raw,
      ...(contested ? [await lab.callFrom(lab.outsider, lab.transfer(lab.sink, 1n), env.usd, 60_000n)] : []),
      await lab.callFrom(lab.outsider, encodeFunctionData({ abi, functionName: 'burn', args: [burn] }), burner, burn + 30_000n),
    )
    const block = await env.chain.getBlock({ blockNumber: sweep!.blockNumber })
    assert.ok(block.gasLimit - block.gasUsed < 60_000n, `测试前提：区块接近满，剩余 ${block.gasLimit - block.gasUsed}`)
    assert.equal((await env.signer.settle(op.id)).status, 'settled')
    assert.equal(await lab.paused(), false)
  })
}

test('R30：代币在余额查询里烧光 gas，也不能让重放失效、退回整块对账来掩护盗窃', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('250')
  const router = await deployBatcher(env)
  const [mask, victim] = [await lab.funded('mask', amount), await lab.funded('victim', amount)]
  await lab.act('mint', router, amount)
  await lab.act('setSilent', router, true)
  await lab.act('setBehavior', mask.address, EVIL_MUTE)
  await lab.act('setBehavior', victim.address, EVIL_STEAL)
  const masking = await lab.sweep(mask.index, amount)
  await lab.sameBlock(masking.raw)
  const robbed = await lab.sweep(victim.index, amount)
  await lab.act('setGreedy', victim.address, true)
  // 掩护交易全部经路由合约且不留日志，整块对账看不出任何异常
  await lab.sameBlock(
    robbed.raw,
    await lab.callFrom(lab.outsider, batchCall(env.usd, [parseTransaction(masking.raw).data!]), router),
    await lab.callFrom(lab.outsider, batchCall(env.usd, [lab.transfer(mask.address, amount)]), router),
  )
  assert.equal(await env.tokenBalance(env.usd, lab.sink), amount, '攻击确实发生')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), amount, '冷地址只收到掩护的那一笔')
  assert.equal((await env.signer.settle(robbed.id)).status, 'suspended')
  assert.equal(await lab.paused(), true)
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(robbed.id)).status, 'failed')
})

test('R30-F3（敞口）：深重组让在途总量超限后，同额替换与同 nonce 覆写仍可签出，新增敞口照旧拒绝', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const [usd, plain] = [USD('300'), PLAIN('300')]
  const relayedUsers = [await lab.funded('r0', usd), await lab.funded('r1', usd), await lab.funded('r2', usd)]
  const plainUsers = ['p0', 'p1', 'p2'].map((ref) => env.user(ref))
  for (const u of plainUsers) {
    await env.call(env.plain, 'mint', [u.address, plain])
    await env.send(u.address, parseEther('0.05'))
  }
  const expensive = { maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
  const relayed = (i: number, overrides: Partial<Proposal> = {}) => lab.sweep(relayedUsers[i]!.index, usd, { ...expensive, ...overrides })
  const direct = (i: number, overrides: Partial<Proposal> = {}) =>
    lab.sweep(plainUsers[i]!.index, plain, { method: 'erc20.transfer', asset: env.plain, ...expensive, ...overrides })

  await env.mine(1)
  const snapshot = await env.chain.snapshot()
  const settled = [await relayed(0), await direct(0)]
  await lab.sameBlock(...settled.map((o) => o.raw))
  for (const o of settled) assert.equal((await env.signer.settle(o.id)).status, 'settled')
  const open = [await relayed(1), await direct(1)]

  await env.chain.revert({ id: snapshot })
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('8') })
  await env.mine(CONFIRMATIONS + 1)
  for (const u of plainUsers.slice(0, 2)) await env.chain.setBalance({ address: u.address, value: parseEther('0.0003') })
  assert.equal((await env.signer.settle(settled[0]!.id)).status, 'pending')
  for (const o of [settled[1]!, open[1]!]) assert.equal((await env.signer.settle(o.id)).status, 'suspended')
  const tokens = (await env.signer.status()).tokens
  for (const [asset, limit] of [[env.usd, USD('500')], [env.plain, PLAIN('500')]] as const) {
    assert.ok(BigInt(tokens.find((x) => x.address === asset)!.unverified!) > limit, '测试前提：在途总量已超限')
  }

  const bumped = { attempt: 1, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }
  for (const [i, { id }] of [settled[0]!, open[0]!].entries()) assert.ok((await relayed(i, { id, ...bumped })).raw)
  // 挂起归集的同 nonce 覆写是新操作，但与旧签互斥，敞口不增加
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('1') })
  await env.mine(1)
  const cheap = { maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString() }
  for (const i of [0, 1]) assert.ok((await direct(i, cheap)).raw)
  await rejects(relayed(2), 'EXPOSURE_EXCEEDED')
  await rejects(direct(2), 'EXPOSURE_EXCEEDED')
})

// ---- R31 ----

const TRANSFER_SELECTORS = { 'erc3009.transferWithAuthorization': '0xe3ee160e', 'erc20.transfer': '0xa9059cbb' } as const

for (const method of ['erc3009.transferWithAuthorization', 'erc20.transfer'] as const) {
  test(`R31-F1：替换提案预演途中上一版刚好上链（${method}），诚实代币三个地址连续如此也不熔断`, async (t) => {
    const lab = await settlementLab(t, { evil: false })
    const { env } = lab
    const [asset, amount] = method === 'erc20.transfer' ? [env.plain, PLAIN('100')] : [env.usd, USD('100')]
    const users = ['a', 'b', 'c'].map((ref) => env.user(ref))
    for (const u of users) {
      await env.call(asset, 'mint', [u.address, amount])
      await env.send(u.address, parseEther('0.05'))
    }
    let racing: Hex | null = null
    let raced = 0
    await signerBehindProxy(t, env, async (rpc, params) => {
      const data = (params[0] as { data?: string } | undefined)?.data
      if (!racing || rpc !== 'eth_call' || !data?.startsWith(TRANSFER_SELECTORS[method])) return
      const raw = racing
      racing = null
      await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: raw }))
      raced++
    })
    for (const u of users) {
      const op = await lab.sweep(u.index, amount, { method, asset, maxFeePerGas: parseGwei('3').toString() })
      racing = op.raw
      await lab.sweep(u.index, amount, {
        id: op.id, method, asset, attempt: 1, maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
      }).catch((err: unknown) => assert.ok(err instanceof Rejection && err.code !== 'SIMULATION_FAILED', String(err)))
      await env.mine(CONFIRMATIONS)
      assert.equal((await env.signer.settle(op.id)).status, 'settled')
    }
    assert.equal(raced, 3, '测试前提：每次都在预演途中出块')
    assert.equal(await lab.paused(asset), false)
  })
}

test('R31-F1：预演所依据的区块随后被重组掉，由此产生的回滚不计入代币故障；没有重组时照常计入', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const amount = USD('100')
  const users = [await lab.funded('a', amount), await lab.funded('b', amount), await lab.funded('c', amount)]
  let reorg = true
  let failing = 0
  await signerBehindProxy(t, env, async (rpc, params) => {
    const data = (params[0] as { data?: string } | undefined)?.data
    if (!failing || rpc !== 'eth_call' || !data?.startsWith(TRANSFER_SELECTORS['erc3009.transferWithAuthorization'])) return
    failing--
    // 有的节点仍会提供孤块状态：对签名机而言就是一次真实的合约回滚
    if (reorg) {
      await env.chain.request({ method: 'anvil_rollback', params: [1] } as never)
      await env.chain.increaseTime({ seconds: 7 })
      await env.mine(2)
    }
    return { error: { code: 3, message: 'execution reverted', data: '0x' } }
  })
  const attempt = async (code: 'BUSY' | 'SIMULATION_FAILED') => {
    for (const u of users) {
      await env.mine(1)
      failing = 1
      await rejects(lab.sweep(u.index, amount), code)
      assert.equal(failing, 0)
    }
  }
  await attempt('BUSY')
  assert.equal(await lab.paused(), false, '重组造成的回滚不是代币的错')
  reorg = false
  await attempt('SIMULATION_FAILED')
  assert.equal(await lab.paused(), true, '同样的回滚发生在稳定的区块上仍计为故障')
})

for (const { trigger, method, companion } of [
  { trigger: 'eth_call', method: 'erc3009.transferWithAuthorization', companion: false },
  { trigger: 'eth_simulateV1', method: 'erc3009.transferWithAuthorization', companion: true },
  { trigger: 'eth_getLogs', method: 'erc3009.transferWithAuthorization', companion: false },
  { trigger: 'eth_call', method: 'erc20.transfer', companion: false },
  { trigger: 'eth_getBalance', method: 'native.transfer', companion: false },
] as const) {
  test(`R31-F2：结算 ${method} 读到 ${trigger} 时发生重组，本轮作废而不熔断；重新上链后正常结算`, async (t) => {
    const lab = await settlementLab(t, { evil: false })
    const { env } = lab
    const user = env.user('u0')
    const native = method === 'native.transfer'
    const [asset, amount] = native ? ['native' as const, parseEther('0.5')] : method === 'erc20.transfer' ? [env.plain, PLAIN('200')] : [env.usd, USD('200')]
    if (!native) await env.call(asset as Address, 'mint', [user.address, amount])
    await env.send(user.address, parseEther('0.5'))
    await env.mine(CONFIRMATIONS)
    let reorg: (() => Promise<void>) | null = null
    let running: Promise<void> | null = null
    await signerBehindProxy(t, env, async (rpc) => {
      if (reorg && rpc === trigger) {
        running = reorg()
        reorg = null
      }
      await running // 并发的读取一律等分叉完成，保证它们落在新的主链上
    })
    const op = await lab.sweep(user.index, amount, { method, asset })
    const snapshot = await env.chain.snapshot()
    await lab.sameBlock(...(companion ? [await lab.callFrom(lab.outsider, '0x', lab.outsider.address)] : []), op.raw)

    reorg = async () => {
      await env.chain.revert({ id: snapshot })
      await env.chain.increaseTime({ seconds: 7 })
      await env.mine(CONFIRMATIONS + 3)
    }
    await assert.rejects(env.signer.settle(op.id), { code: 'BUSY' })
    assert.ok(running, '测试前提：重组确实发生在结算途中')
    if (!native) assert.equal(await lab.paused(asset as Address), false)

    await lab.sameBlock(op.raw)
    assert.equal((await env.signer.settle(op.id)).status, 'settled')
    if (!native) assert.equal(await lab.paused(asset as Address), false)
  })
}

test('R37-L2-F2：复查已结算的归集时锚点被重组，只作废本轮；结论、敞口与地址占用都不变', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const user = await lab.funded('u0', USD('100'))
  const op = await lab.sweep(user.index, USD('100'))
  await lab.sameBlock(op.raw)
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
  await env.mine(2)
  const snapshot = await env.chain.snapshot()
  await env.mine(CONFIRMATIONS + 2)
  let pendingReorg = true
  await signerBehindProxy(t, env, async (rpc) => {
    if (!pendingReorg || rpc !== 'eth_getTransactionReceipt') return
    pendingReorg = false
    await env.chain.revert({ id: snapshot })
    await env.chain.increaseTime({ seconds: 10 })
    await env.mine(CONFIRMATIONS + 3)
  })
  await assert.rejects(env.signer.settle(op.id), { code: 'BUSY' })
  assert.equal(pendingReorg, false, '前提：重组确实发生在结算途中')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified, '0')
  await lab.funded('u0', USD('100'))
  await lab.sweep(user.index, USD('100'))
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
})

for (const robbed of [false, true]) {
  test(`R31-F6：深重组后同一笔 Multicall 付往三个冷地址，${robbed ? '其中一笔被盗仍首笔熔断' : '全部足额到账时不因配对顺序误熔断'}`, async (t) => {
    const lab = await settlementLab(t)
    const { env } = lab
    const amount = USD('100')
    const batcher = await deployBatcher(env)
    const [cold1, cold2, cold3] = [env.cold, privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())]
    const [victim, twice] = [await lab.funded('victim', amount), await lab.funded('twice', amount * 2n)]
    if (robbed) await lab.act('setBehavior', victim.address, EVIL_STEAL)
    const rotate = async (to: typeof cold1) => env.signer.authorizeDestination(await env.authorization(to))
    const bumped = { attempt: 1, maxFeePerGas: parseGwei('6').toString(), maxPriorityFeePerGas: parseGwei('1.5').toString() }

    // 同一充值地址的两份授权：先签的一份可付 cold1 或 cold2，后签的一份只付 cold1
    const snapshot = await env.chain.snapshot()
    const first = await lab.sweep(twice.index, amount)
    await rotate(cold2)
    const moved = await lab.sweep(twice.index, amount, { ...bumped, id: first.id, destination: cold2.address })
    await lab.sameBlock(moved.raw)
    assert.equal((await env.signer.settle(first.id)).status, 'settled')
    await rotate(cold1)
    const second = await lab.sweep(twice.index, amount)
    await rotate(cold3)
    const last = await lab.sweep(victim.index, amount, { destination: cold3.address })

    await env.chain.revert({ id: snapshot })
    await env.mine(CONFIRMATIONS + 3)
    assert.equal((await env.signer.settle(first.id)).status, 'pending')
    const calls = [last, moved, second].map((o) => parseTransaction(o.raw).data!)
    const nonce = await env.chain.getTransactionCount({ address: lab.outsider.address })
    const batch = await lab.outsider.signTransaction({
      type: 'eip1559', chainId: 31337, nonce, to: batcher, data: batchCall(env.usd, calls), gas: 600_000n,
      maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1'),
    })
    const [receipt] = await lab.sameBlock(batch)
    assert.equal(receipt!.status, 'success')
    const received = await Promise.all([cold1, cold2, cold3].map((c) => env.tokenBalance(env.usd, c.address)))
    assert.deepEqual(received, [amount, amount, robbed ? 0n : amount])
    await env.signer.settle(last.id)
    assert.equal(await lab.paused(), robbed)
  })
}

// ---- R32 ----

for (const { robbed, pruned } of [{ robbed: true, pruned: false }, { robbed: true, pruned: true }, { robbed: false, pruned: true }]) {
  test(`R32-F1：签发区块被远深于 confirmations 的未终结重组替换后，${robbed ? '静默盗币仍首笔熔断' : '诚实归集照常结算'}${pruned ? '（节点已裁剪签发前的状态）' : ''}`, async (t) => {
    const lab = await settlementLab(t, { evil: robbed })
    const { env } = lab
    const amount = USD('300')
    const user = await lab.funded('u0', amount)
    if (robbed) await lab.act('setBehavior', user.address, EVIL_MUTE)
    // finalized 正常落后 latest 几十个区块，期间的重组完全合法
    let finalized = await env.chain.getBlockNumber()
    const signedAtFinal = finalized
    let hidden = 0
    let hiding = false
    writeFileSync(env.paths.policy, JSON.stringify({
      ...JSON.parse(readFileSync(env.paths.policy, 'utf8')), finality: { tag: 'finalized', confirmations: CONFIRMATIONS },
    }))
    await signerBehindProxy(t, env, async (method, params) => {
      if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
        return { result: await env.chain.request({ method, params: [`0x${finalized.toString(16)}`, false] } as never) }
      }
      if (hiding && (method === 'eth_call' || method === 'eth_getCode') && ((await heightOf(env.chain, params[1])) ?? finalized) <= signedAtFinal) {
        hidden++
        return { error: { code: -32000, message: 'missing trie node' } }
      }
    })
    await env.mine(10)
    const fork = await env.chain.snapshot()
    await env.mine(CONFIRMATIONS + 10)
    const op = await lab.sweep(user.index, amount)

    await env.chain.revert({ id: fork })
    await env.chain.increaseTime({ seconds: 7 }) // 否则重挖的空块与原分支哈希相同
    if (robbed) {
      // 盗币落在「签发高度 - confirmations」之前：只退 confirmations 块的话，期初余额已经是 0
      const [stolen] = await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(op.raw).data!))
      assert.equal(stolen!.status, 'success')
      assert.equal(await env.tokenBalance(env.usd, user.address), 0n, '攻击确实发生')
    }
    await env.mine(CONFIRMATIONS + 10)
    const [relayed] = await lab.sameBlock(op.raw)
    assert.equal(relayed!.status, robbed ? 'reverted' : 'success')
    await env.chain.increaseTime({ seconds: 3600 })
    await env.mine(CONFIRMATIONS + 1)
    finalized = await env.chain.getBlockNumber()
    hiding = pruned
    assert.equal((await env.signer.settle(op.id)).status, robbed ? 'failed' : 'settled')
    assert.equal(await lab.paused(), robbed)
    assert.equal(hidden > 0, pruned, '测试前提：是否读到了已裁剪的状态')
  })
}

test('R32-F1：旧库没有终结高度两列时自动补上，在途操作照常结算', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const op = await lab.sweep((await lab.funded('u0', USD('100'))).index, USD('100'))
  await env.processes.signer.kill9()
  const db = new DatabaseSync(env.paths.signerDb)
  for (const column of ['start_final_block', 'final_balance']) db.exec(`ALTER TABLE guard_operations DROP COLUMN ${column}`)
  db.close()
  await env.restartSigner()
  await lab.sameBlock(op.raw)
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
  assert.equal(await lab.paused(), false)
})

/** 首份授权因充值被重组撤回而回滚、挂起，随后充值重新到账：此后同一地址的新操作会复用它的授权 nonce。 */
async function suspendedRelay(lab: Awaited<ReturnType<typeof settlementLab>>, ref: string, amount: bigint) {
  const { env } = lab
  const snapshot = await env.chain.snapshot()
  const op = await lab.sweep((await lab.funded(ref, amount)).index, amount)
  await env.chain.revert({ id: snapshot })
  const [receipt] = await lab.sameBlock(op.raw)
  assert.equal(receipt!.status, 'reverted')
  await lab.funded(ref, amount)
  assert.equal((await env.signer.settle(op.id)).status, 'suspended')
  return op
}

test('R32-F4：结算归给兄弟授权时，守恒核对没做完就不释放它的敞口', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  let failing = false
  let failed = 0
  await signerBehindProxy(t, env, async (method, params) => {
    const topics = (params[0] as { topics?: unknown[] } | undefined)?.topics
    // 只有守恒核对会按收款人查询 Transfer
    if (!failing || method !== 'eth_getLogs' || topics?.length !== 3 || topics[1] !== null) return
    failed++
    return { error: { code: -32000, message: 'header not found' } }
  })
  const unverified = async () => (await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified
  const first = await suspendedRelay(lab, 'u0', USD('300'))
  const second = await lab.sweep(first.index, USD('200'))
  const receipts = await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(first.raw).data!), second.raw)
  assert.deepEqual(receipts.map((r) => r.status), ['success', 'reverted'])

  const before = await unverified()
  failing = true
  await assert.rejects(env.signer.settle(second.id))
  assert.ok(failed > 0, '测试前提：守恒核对确实中断')
  assert.equal(await unverified(), before)
  failing = false
  assert.equal((await env.signer.settle(second.id)).status, 'failed')
  assert.equal(await unverified(), '0')
  assert.equal(await lab.paused(), false)
})

test('R32-F6：共用授权 nonce 的操作链上至多执行一笔，敞口按最大值计；不同授权照旧累加', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const amount = USD('300')
  const first = await suspendedRelay(lab, 'u0', amount)
  const cold2 = privateKeyToAccount(generatePrivateKey())
  await env.signer.authorizeDestination(await env.authorization(cold2))
  const second = await lab.sweep(first.index, amount, { destination: cold2.address })
  const [a, b] = [first, second].map((o) => decodeFunctionData({ abi: eip3009Abi, data: parseTransaction(o.raw).data! }).args!)
  assert.equal(a![5], b![5], '测试前提：复用同一授权 nonce')
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified, amount.toString())

  const other = await lab.funded('u1', amount)
  await rejects(lab.sweep(other.index, USD('201'), { destination: cold2.address }), 'EXPOSURE_EXCEEDED')
  await lab.sweep(other.index, USD('200'), { destination: cold2.address })
  await lab.sameBlock(second.raw)
  assert.equal((await env.signer.settle(second.id)).status, 'settled')
  assert.equal((await env.signer.settle(first.id)).status, 'failed')
  assert.equal(await lab.paused(), false)
})

// ---- R33 ----

test('R33-F1：余额中没有 Transfer 日志、又未终结的部分不可签发；终结后签发，浅重组掩护的静默盗币首笔熔断', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('500')
  const [unlogged, mixed] = [env.user('u0'), await lab.funded('u1', amount)]
  await lab.act('mint', lab.outsider.address, amount * 2n)
  await lab.act('setSilent', lab.outsider.address, true)
  for (const user of [unlogged, mixed]) {
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: await lab.callFrom(lab.outsider, lab.transfer(user.address, amount)) }))
  }
  // 混有等额的有日志充值也不行：盗走一半后，剩下的一半会替它遮掩
  for (const user of [unlogged, mixed]) await rejects(lab.sweep(user.index, amount), 'INSUFFICIENT_BALANCE')
  assert.equal(await lab.paused(), false)

  await lab.act('setBehavior', unlogged.address, EVIL_MUTE)
  await env.mine(CONFIRMATIONS)
  const fork = await env.chain.snapshot()
  await env.mine(1)
  const op = await lab.sweep(unlogged.index, amount)
  await env.chain.revert({ id: fork })
  await env.chain.increaseTime({ seconds: 7 })
  const [stolen] = await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(op.raw).data!))
  assert.equal(stolen!.status, 'success')
  assert.equal(await env.tokenBalance(env.usd, unlogged.address), 0n, '攻击确实发生')
  assert.equal((await lab.sameBlock(op.raw))[0]!.status, 'reverted')
  await env.chain.increaseTime({ seconds: 3600 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(op.id)).status, 'failed')
  assert.equal(await lab.paused(), true)
})

test('R33-F1（变体）：未终结的充值即使有日志也不可签发，重组后改成无日志入账也无从掩护盗币', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('500')
  const user = env.user('u0')
  await lab.act('mint', lab.outsider.address, amount)
  await lab.act('setBehavior', user.address, EVIL_MUTE)
  const fork = await env.chain.snapshot()
  await lab.act('mint', user.address, amount)
  const signed = await lab.sweep(user.index, amount).catch((err: unknown) => err)
  if (!(signed instanceof Rejection)) {
    // 规则失守时把攻击走完：同一笔充值在新分叉上不留日志，随后被静默盗空，结算却查不出来
    await env.chain.revert({ id: fork })
    await env.chain.increaseTime({ seconds: 7 })
    await lab.act('setSilent', lab.outsider.address, true)
    const { raw } = signed as { raw: Hex }
    await lab.sameBlock(await lab.callFrom(lab.outsider, lab.transfer(user.address, amount)))
    await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(raw).data!))
    await lab.sameBlock(raw)
    await env.chain.increaseTime({ seconds: 3600 })
    await env.mine(CONFIRMATIONS + 1)
    await env.signer.settle((signed as { id: string }).id)
    assert.equal(await env.tokenBalance(env.usd, user.address), 0n)
    assert.fail(`500 被盗，熔断 ${await lab.paused()}`)
  }
  assert.equal(signed.code, 'INSUFFICIENT_BALANCE')
  assert.equal(await lab.paused(), false)
  await env.mine(CONFIRMATIONS)
  await lab.sweep(user.index, amount)
})

test('R33-F1（变体）：终结时的余额已被转走后，不能用同额的未终结充值顶替本金', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const amount = USD('250')
  const first = await suspendedRelay(lab, 'u0', amount)
  const { address } = env.user('u0')
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: await lab.callFrom(lab.outsider, parseTransaction(first.raw).data!) }))
  await lab.act('mint', address, amount)
  const final = (await env.chain.getBlockNumber()) - BigInt(CONFIRMATIONS)
  assert.equal(await env.chain.readContract({ address: env.usd, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber: final }), amount, '测试前提：终结高度上余额仍足额')
  await rejects(lab.sweep(first.index, amount), 'INSUFFICIENT_BALANCE')
  await env.mine(CONFIRMATIONS)
  await lab.sweep(first.index, amount)
})

test('R33-F1（活性）：新补气同样只认已终结本金；深重组后充值尚未重新终结时，在途操作的替换与补救补气照常放行', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const low = { maxFeePerGas: parseGwei('4').toString() }
  const bump = { attempt: 1, maxFeePerGas: parseGwei('4.5').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString() }
  const topUp = (user: { index: number; address: Address }) =>
    lab.sweep(user.index, PLAIN('200'), { method: 'gas.topUp', asset: env.plain, destination: user.address })
  const fresh = env.user('fresh')
  await env.call(env.plain, 'mint', [fresh.address, PLAIN('200')])
  await rejects(topUp(fresh), 'INSUFFICIENT_BALANCE')
  await env.mine(CONFIRMATIONS)
  await topUp(fresh)

  const [relayed, direct] = [env.user('relayed'), env.user('direct')]
  await env.chain.setBalance({ address: direct.address, value: parseEther('0.01') })
  const fund = async () => {
    await env.call(env.usd, 'mint', [relayed.address, USD('200')])
    await env.call(env.plain, 'mint', [direct.address, PLAIN('200')])
  }
  const fork = await env.chain.snapshot()
  await fund()
  await env.mine(CONFIRMATIONS)
  const sweeps = [
    await lab.sweep(relayed.index, USD('200'), low),
    await lab.sweep(direct.index, PLAIN('200'), { ...low, method: 'erc20.transfer', asset: env.plain }),
  ]
  await env.chain.revert({ id: fork })
  await fund()
  for (const { raw: _, ...p } of sweeps) await env.signer.propose({ ...p, ...bump })
  await env.chain.setBalance({ address: direct.address, value: 0n })
  await topUp(direct)
})

test('R33-F2：授权归给兄弟操作时，它的 relayer nonce 未被消费就保持未决，继续占住 nonce 与预算，并可自取消', async (t) => {
  const lab = await settlementLab(t, { evil: false })
  const { env } = lab
  const nonceOf = (op: { raw: Hex }) => parseTransaction(op.raw).nonce ?? 0
  const row = (id: string) => {
    const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
    const found = db.prepare('SELECT status, settled_hash, concluded_at FROM operations JOIN guard_operations ON operation_id = id WHERE id = ?').get(id)
    db.close()
    return { ...found }
  }
  const fork = await env.chain.snapshot()
  const first = await suspendedRelay(lab, 'u0', USD('300'))
  const second = await lab.sweep(first.index, USD('200'))
  assert.deepEqual([first, second].map(nonceOf), [0, 1])

  // 重组撤回 first 的回滚交易，它的授权随后由外部账户抢先提交
  await env.chain.revert({ id: fork })
  await env.chain.increaseTime({ seconds: 10 })
  await lab.funded('u0', USD('300'))
  const [taken] = await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(first.raw).data!))
  assert.equal(taken!.status, 'success')
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 0, '测试前提：relayer 的 nonce 0 仍空着')

  assert.equal((await env.signer.settle(second.id)).status, 'pending')
  assert.deepEqual(row(first.id), { status: 'reorged', settled_hash: null, concluded_at: null })
  const third = await lab.sweep((await lab.funded('u1', USD('100'))).index, USD('100'))
  assert.equal(nonceOf(third), 2)

  const { raw: _, ...proposal } = first
  const cancel = await env.signer.propose({
    ...proposal, attempt: 1, maxFeePerGas: parseGwei('5.75').toString(), maxPriorityFeePerGas: parseGwei('1.2').toString(),
  })
  assert.deepEqual([nonceOf(cancel), parseTransaction(cancel.raw).to?.toLowerCase()], [0, env.relayer.toLowerCase()])
  await lab.sameBlock(cancel.raw, second.raw, third.raw)
  // nonce 一旦消费，同一条归属路径照常结案
  assert.equal((await env.signer.settle(second.id)).status, 'failed')
  assert.deepEqual([row(first.id).status, row(first.id).settled_hash], ['settled', taken!.transactionHash])
  assert.equal((await env.signer.settle(third.id)).status, 'settled')
  assert.equal(await lab.paused(), false)
})

// ---- R34 ----

for (const tag of ['latest', 'finalized'] as const) {
  test(`R34-F1（${tag}）：未终结的本方转出与同额无日志入账相互抵消时不可签发，否则随后的静默盗币查不出来`, async (t) => {
    const lab = await settlementLab(t, { tag })
    const { env } = lab
    const amount = USD('250')
    // finalized 模式下由测试决定终结到哪一块，其余一律未终结
    let pinned: bigint | null = null
    if (tag === 'finalized') {
      await signerBehindProxy(t, env, async (method, params) => {
        if (method !== 'eth_getBlockByNumber' || params[0] !== 'finalized') return
        const number = pinned ?? (await env.chain.getBlockNumber())
        return { result: await env.chain.request({ method, params: [`0x${number.toString(16)}`, false] } as never) }
      })
    }
    await lab.act('mint', lab.outsider.address, amount)
    await lab.act('setSilent', lab.outsider.address, true)
    const first = await suspendedRelay(lab, 'u0', amount)
    const { address } = env.user('u0')
    pinned = await env.chain.getBlockNumber()

    // 同一个未终结区块里：旧授权被外部如实执行，充值地址又收到同额的无日志入账
    await env.chain.setAutomine(false)
    for (const data of [parseTransaction(first.raw).data!, lab.transfer(address, amount)]) {
      await env.chain.sendRawTransaction({ serializedTransaction: await lab.callFrom(lab.outsider, data) })
    }
    await env.mine(1)
    await env.chain.setAutomine(true)
    assert.equal(await env.tokenBalance(env.usd, address), amount)
    const fork = await env.chain.snapshot()
    await env.mine(1)

    const signed = await lab.sweep(first.index, amount).catch((err: unknown) => err)
    if (!(signed instanceof Rejection)) {
      const { id, raw } = signed as { id: string; raw: Hex }
      await env.chain.revert({ id: fork })
      await env.chain.increaseTime({ seconds: 7 })
      await lab.act('setBehavior', address, EVIL_MUTE)
      await lab.sameBlock(await lab.callFrom(lab.outsider, parseTransaction(raw).data!))
      await lab.sameBlock(raw)
      await env.chain.increaseTime({ seconds: 3600 })
      await env.mine(CONFIRMATIONS + 1)
      pinned = null
      for (const op of [first.id, id]) await env.signer.settle(op)
      assert.equal(await env.tokenBalance(env.usd, address), 0n)
      assert.fail(`250 被盗，熔断 ${await lab.paused()}`)
    }
    assert.equal(signed.code, 'INSUFFICIENT_BALANCE')
    assert.equal(await lab.paused(), false)
    // 入账终结后就是可核对的本金，照常签发
    await env.mine(CONFIRMATIONS)
    pinned = null
    await lab.sweep(first.index, amount)
  })
}

for (const { name, change } of [
  { name: '分批归集', change: null },
  { name: '同时有未终结充值', change: 'deposit' },
  { name: '转出后负向 rebase', change: 'rebase' },
] as const) {
  test(`R34-F1（活性）：${name}时，本方转出尚未终结也不耽误诚实代币的下一笔归集`, async (t) => {
    const lab = await settlementLab(t)
    const { env } = lab
    const first = await suspendedRelay(lab, 'u0', USD('250'))
    const { address } = await lab.funded('u0', USD('250'))
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: await lab.callFrom(lab.outsider, parseTransaction(first.raw).data!) }))
    if (change === 'deposit') await lab.act('mint', address, USD('250'))
    if (change === 'rebase') await lab.act('distort', address, 0n, USD('50'))
    await lab.sweep(first.index, change === 'rebase' ? USD('200') : USD('250'))
    assert.equal(await lab.paused(), false)
  })
}

for (const trigger of ['eth_getLogs', 'eth_estimateGas'] as const) {
  test(`R34-F2：签发途中读到 ${trigger} 时发生重组，返回 BUSY 而不签名、不误报余额不足、不计代币故障；重试即签发`, async (t) => {
    const lab = await settlementLab(t, { evil: false })
    const { env } = lab
    const amount = USD('500')
    const user = await lab.funded('u0', amount)
    const fork = await env.chain.snapshot()
    await env.mine(1)
    const orphan = (await env.chain.getBlock()).hash
    let reorged: boolean | null = null
    await signerBehindProxy(t, env, async (method, params) => {
      if (reorged === false && method === trigger) {
        reorged = true
        await env.chain.revert({ id: fork })
        await env.chain.increaseTime({ seconds: 7 })
        // 新分叉上多出一笔未终结充值：与旧分叉的余额混在一起，就会算出本金不足
        await lab.act('mint', user.address, USD('200'))
      }
      // 有的节点仍会提供孤块状态
      const at = params.findIndex((p) => (p as { blockHash?: string } | null)?.blockHash === orphan)
      if (reorged && at >= 0) return { result: await env.chain.request({ method, params: params.with(at, 'latest') } as never) }
    })
    reorged = false
    await rejects(lab.sweep(user.index, amount), 'BUSY')
    assert.equal(reorged, true)
    const { paused, unverified } = (await env.signer.status()).tokens.find((x) => x.address === env.usd)!
    assert.deepEqual([paused, unverified], [false, '0'])
    await lab.sweep(user.index, amount)
  })
}

test('R34-F2：余额取自旧分叉、日志取自新分叉时，不会据此签出未终结的本金', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('250')
  await lab.act('mint', lab.outsider.address, amount)
  await lab.act('setSilent', lab.outsider.address, true)
  const first = await suspendedRelay(lab, 'u0', amount)
  const { address } = env.user('u0')
  const take = await lab.callFrom(lab.outsider, parseTransaction(first.raw).data!)
  const credit = await lab.callFrom(lab.outsider, lab.transfer(address, amount))
  const fork = await env.chain.snapshot()
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: take }))
  await lab.act('mint', address, amount)
  await rejects(lab.sweep(first.index, amount), 'INSUFFICIENT_BALANCE')

  const orphan = (await env.chain.getBlock()).hash
  let reorged: boolean | null = null
  await signerBehindProxy(t, env, async (method, params) => {
    if (reorged === false && method === 'eth_getLogs') {
      reorged = true
      await env.chain.revert({ id: fork })
      await env.chain.increaseTime({ seconds: 7 })
      for (const raw of [credit, take]) await env.chain.sendRawTransaction({ serializedTransaction: raw }).catch(() => {})
      await env.mine(1)
    }
    const at = params.findIndex((p) => (p as { blockHash?: string } | null)?.blockHash === orphan)
    if (reorged && at >= 0) return { result: await env.chain.request({ method, params: params.with(at, 'latest') } as never) }
  })
  reorged = false
  await rejects(lab.sweep(first.index, amount), 'BUSY')
  assert.equal(reorged, true)
})

for (const { name, behavior, order, method } of [
  { name: '盗走后先虚报冷地址到账、同块内再撤回', behavior: EVIL_INFLATE, order: 'after', method: 'erc3009.transferWithAuthorization' },
  { name: '同块内先压低冷地址余额、盗走时再复位', behavior: EVIL_RESTORE, order: 'before', method: 'erc3009.transferWithAuthorization' },
  { name: '多扣充值地址后虚报其余额、同块内再撤回', behavior: EVIL_INFLATE, order: 'after', method: 'erc20.transfer' },
] as const) {
  test(`R34-F5：${name}，区块两端的余额全部诚实也首笔熔断`, async (t) => {
    const lab = await settlementLab(t)
    const { env, sink } = lab
    const amount = USD('200')
    const user = env.user('u0')
    const token = method === 'erc20.transfer' ? env.plain : env.usd
    const { abi, runtime } = compileSolidity(EVIL_LEDGER_SOL, 'EvilLedgerUSD')
    const units = token === env.plain ? PLAIN('200') : amount
    if (token === env.plain) {
      await env.chain.setCode({ address: env.plain, bytecode: runtime })
      await env.call(env.plain, 'configure', [env.relayer, sink], 0n, abi)
      await env.send(user.address, parseEther('0.05'))
    }
    const act = (name: string, ...args: unknown[]) => env.call(token, name, args, 0n, abi)
    for (const to of [env.cold.address, sink]) await act('mint', to, units)
    for (const a of [env.cold.address, user.address]) await act('distort', a, 0n, 0n)
    await act('mint', user.address, method === 'erc20.transfer' ? units * 2n : units)
    await act('setBehavior', user.address, behavior)
    await env.mine(CONFIRMATIONS)

    const op = await lab.sweep(user.index, units, { method, asset: token })
    const liar = method === 'erc20.transfer' ? user.address : env.cold.address
    const distort = await lab.callFrom(lab.outsider, encodeFunctionData({ abi, functionName: 'distort', args: [liar, 0n, order === 'before' ? units : 0n] }), token)
    const receipts = await lab.sameBlock(...(order === 'before' ? [distort, op.raw] : [op.raw, distort]))
    assert.deepEqual(receipts.map((r) => r.status), ['success', 'success'])
    assert.equal(await env.tokenBalance(token, sink), units * 2n, '攻击确实发生')
    await env.signer.settle(op.id)
    assert.equal(await lab.paused(token), true)
  })
}

test('R34-F5（活性）：冷地址在同一区块内归集到账前后都转出过，诚实代币照常结算', async (t) => {
  const lab = await settlementLab(t)
  const { env } = lab
  const amount = USD('500')
  await lab.act('mint', env.cold.address, amount)
  const op = await lab.sweep((await lab.funded('u0', amount)).index, amount)
  const treasury = privateKeyToAccount(generatePrivateKey()).address
  const spend = () => lab.callFrom(env.cold, lab.transfer(treasury, amount))
  await lab.sameBlock(await spend(), op.raw, await spend())
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n)
  assert.equal((await env.signer.settle(op.id)).status, 'settled')
  assert.equal(await lab.paused(), false)
})
