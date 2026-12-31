import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { connect as connectSocket, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { generateMnemonic, mnemonicToSeedSync } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { decodeFunctionData, getAddress, parseEther, parseGwei, parseTransaction, parseUnits, type Hex } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'
import { ContextBuilder } from '../../src/agent/context.ts'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { batch, candidates } from '../../src/agent/proposals.ts'
import { AgentService } from '../../src/agent/service.ts'
import type { Observation } from '../../src/agent/types.ts'
import { SourceDisagreement, Sources } from '../../src/online/sources.ts'
import { LedgerStore } from '../../src/online/store.ts'
import { connect, eip3009Abi } from '../../src/shared/chain.ts'
import { listenLocal } from '../../src/shared/http.ts'
import { Rejection, SignerUnavailable, type Proposal, type SignerClient } from '../../src/shared/protocol.ts'
import { encodeHeader, HEADERS, X402_VERSION } from '../../src/shared/x402.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { DEPOSIT_ACCOUNT_PATH, Keystore } from '../../src/signer/keystore.ts'
import { policySchema } from '../../src/signer/policy.ts'
import { serve } from '../../src/signer/server.ts'
import { type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { exchange, PaidFeed } from '../../src/x402/client.ts'
import { startFacilitator } from '../../src/x402/facilitator.ts'
import { createMarket, type Market } from '../../src/x402/market.ts'
import { CONFIRMATIONS, runNode, setup } from '../harness.ts'
import { agentWith, broadcast, createWorld, PLAIN, rejects, relay, round, USD } from './support.ts'
import { compileSolidity, signerBehindProxy } from './hardening-helpers.ts'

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
  assert.equal((await env.signer.settle(p.id)).status, 'suspended')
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
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(p.id)).status, 'failed')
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

  // 最终块上 authorizationState=true 且无 AuthorizationUsed 事件 -> 立刻 TOKEN_PAUSED 并维持 suspended 锁住敞口，同步阻断 x402.pay；validBefore 终结过期后才转 failed
  const settlement = await env.signer.settle(op1Id)
  assert.equal(settlement.status, 'suspended')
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
  await env.chain.increaseTime({ seconds: 3700 })
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.settle(op1Id)).status, 'failed')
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

test('R17-MED-1：不可信提案的 Journal.reject 严禁覆写或清零确定性路径写入的 retry_after 退避', async (t) => {
  const env = await setup(t, { authorize: true })
  const j = new Journal(join(env.paths.dir, 'r17-med1.db'))
  t.after(() => j.close())
  const pDet: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  j.record(pDet)
  j.reject(pDet, 'SIMULATION_FAILED', 1000)
  j.backOff(pDet, 'SIMULATION_FAILED', 1000, USD('200'))
  const before = j.rejection(0, env.usd)
  assert.deepEqual(before, { code: 'SIMULATION_FAILED', count: 1, retryAfter: 1060, balance: USD('200').toString() })

  const pRogue: Proposal = { ...pDet, id: randomUUID(), amount: '1' }
  j.record(pRogue)
  j.reject(pRogue, 'BELOW_MINIMUM', 1005)
  assert.deepEqual(j.rejection(0, env.usd), before, '不可信提案不得清零确定性退避状态')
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

test('R27-RT06A（MEDIUM）：AgentService 连续纯重放 open 提案（accepted=0, replayed>0）计入无效轮次并按时触发 fallback:scheduler 归集剩余账户', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0, maxProposalsPerHour: 60 } })
  const { env } = world
  await world.deposit(0, env.usd, USD('200'))
  await world.deposit(1, env.usd, USD('200'))
  await world.jump(0, 2)
  await world.mine(CONFIRMATIONS + 1)

  const sources = new Sources([env.rpcUrl])
  const disp = new Dispatcher(sources, world.journal, env.signer, env.store)
  const openProp: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('200').toString(), destination: env.cold.address, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  assert.equal((await disp.submit([openProp])).accepted, 1)

  const mockLlm = createServer(async (req, res) => {
    let body = ''
    for await (const c of req.setEncoding('utf8')) body += c
    const payload = JSON.parse(body) as { messages: { content: string }[] }
    const obs = JSON.parse(payload.messages[1]!.content).observation
    res.writeHead(200, { 'content-type': 'application/json' }).end(
      JSON.stringify({ choices: [{ message: { content: JSON.stringify({ proposals: [obs.pending[0].proposal], note: 'pure-replay' }) } }] }),
    )
  })
  await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', r))
  t.after(() => void (mockLlm.closeAllConnections(), mockLlm.close()))
  const llmUrl = `http://127.0.0.1:${(mockLlm.address() as AddressInfo).port}`
  const prevKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'dummy-test-key'
  t.after(() => { if (prevKey === undefined) delete process.env.OPENAI_API_KEY; else process.env.OPENAI_API_KEY = prevKey })

  const svc = await world.agent(
    { kind: 'llm', config: { provider: 'openai', model: 'mock', baseUrl: llmUrl, auth: 'api-key' }, systemPrompt: 'replay' },
    { fallback: 'scheduler', fallbackAfterRounds: 3 },
  )
  const freshStatus = (await svc.settle())!
  let fallbackCount = 0
  for (let i = 0; i < 4; i++) {
    const out = await svc.decide(freshStatus)
    if (out.fallback) fallbackCount++
  }
  assert.ok(fallbackCount >= 1, '连续纯重放 open 提案必须计入无效轮次并触发 fallback:scheduler')
  assert.ok(world.journal.operations('open').some((o) => world.journal.attempts(o.id)[0]?.proposal.index === 1), 'u1 必须由 fallback:scheduler 接管归集')
})

test('R28-F6（MEDIUM）：X402Guard.delivered() 先刷新链上状态再判定，且仅 status=settled 的交付可重置 R35 未交付计数', async (t) => {
  await t.test('(a) 第 2 笔未交付付款已在链上最终确认时，先调用 x402.delivered(id1) 必须立即拒绝 RESOURCE_SUSPENDED', async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 600, dailyBudget: '0.05' } })
    const id1 = randomUUID()
    const p1 = await m.authorize(id1)
    await m.preempt(p1)
    await m.pass(600)
    assert.equal((await m.env.signer.x402Settle(id1)).status, 'settled')

    const id2 = randomUUID()
    const p2 = await m.authorize(id2)
    await m.preempt(p2)
    await m.pass(600)
    // 不先调 x402Settle(id2)，直接调用 x402Delivered(id1)：必须先 #refresh 发现 id2 已结算并立刻触发 RESOURCE_SUSPENDED
    await assert.rejects(
      m.env.signer.x402Delivered(id1),
      (e: unknown) => e instanceof Rejection && e.code === 'RESOURCE_SUSPENDED',
    )
    await assert.rejects(
      m.authorize(randomUUID()),
      (e: unknown) => e instanceof Rejection && e.code === 'RESOURCE_SUSPENDED',
    )
  })

  await t.test('(b) 链上已过期的未付款记录不可被 x402.delivered() 标记，亦不可重置 R35 未交付计数', async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 600, authorizationTtlSeconds: 60, dailyBudget: '0.05' } })
    const id1 = randomUUID()
    const p1 = await m.authorize(id1)
    await m.preempt(p1)
    await m.pass(600)
    assert.equal((await m.env.signer.x402Settle(id1)).status, 'settled')

    const id2 = randomUUID()
    await m.authorize(id2)
    await m.pass(600)
    // 不先调 x402Settle(id2)，直接调用 x402Delivered(id2)：必须先 #refresh 识别已过期并拒绝 UNKNOWN_OPERATION
    await assert.rejects(
      m.env.signer.x402Delivered(id2),
      (e: unknown) => e instanceof Rejection && e.code === 'UNKNOWN_OPERATION',
    )

    const id3 = randomUUID()
    const p3 = await m.authorize(id3)
    await m.preempt(p3)
    await m.pass(600)
    assert.equal((await m.env.signer.x402Settle(id3)).status, 'settled')
    await assert.rejects(
      m.authorize(randomUUID()),
      (e: unknown) => e instanceof Rejection && e.code === 'RESOURCE_SUSPENDED',
    )
  })
})

// ---- R29：提案 id 与 xpub ----

const relayProposal = (env: Awaited<ReturnType<typeof setup>>, index: number, amount: bigint, overrides: Partial<Proposal> = {}): Proposal => ({
  id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: env.usd,
  amount: amount.toString(), destination: env.cold.address,
  maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...overrides,
})

test('RT29-01（PoC-1A）：已被拒绝的 id 不得复用，绝不出现签名机已签出而日志记为已结束的脱节', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base) })
  await env.send(env.relayer, parseEther('2'))
  const user = env.user('u0')
  await env.call(env.usd, 'mint', [user.address, USD('500')])
  await env.mine(CONFIRMATIONS)
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store)
  const unverified = async () => (await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified

  const valid = relayProposal(env, user.index, USD('500'))
  const poisoned = { ...valid, destination: privateKeyToAccount(generatePrivateKey()).address }
  assert.deepEqual(await dispatcher.submit([poisoned, valid]), {
    accepted: 0, replayed: 0, rejected: { DESTINATION_NOT_ALLOWED: 1, OPERATION_CLOSED: 1 },
  })
  assert.equal(await unverified(), '0', '签名机从未见过复用的 id')
  assert.throws(() => journal.record(valid), (e: unknown) => e instanceof Rejection && e.code === 'OPERATION_CLOSED')
  assert.throws(() => journal.saveSignature(valid, `0x${'11'.repeat(32)}`, '0x02'), /没有对应的未决意图/)

  assert.equal((await dispatcher.submit([{ ...valid, id: randomUUID() }])).accepted, 1, '换新 id 立即恢复')
  await env.mine(CONFIRMATIONS + 1)
  await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
  assert.equal(journal.operations('settled').length, 1)
  assert.equal(await unverified(), '0')
})

test('RT29-01（PoC-1B）：与未签名意图冲突的提案只在本地拒绝，原意图仍能签出、广播并结算', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base) })
  await env.send(env.relayer, parseEther('2'))
  const user = env.user('u0')
  await env.call(env.usd, 'mint', [user.address, USD('500')])
  await env.mine(CONFIRMATIONS)
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const dispatcher = new Dispatcher(new Sources([env.rpcUrl]), journal, env.signer, env.store)
  const track = async () => dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))

  const original = relayProposal(env, user.index, USD('500'), { maxFeePerGas: parseGwei('3').toString() })
  const conflicting = { ...original, maxFeePerGas: parseGwei('4').toString() }
  journal.record(original, { chainTime: 1 })
  assert.deepEqual(await dispatcher.submit([conflicting]), { accepted: 0, replayed: 0, rejected: { ID_REUSED: 1 } })
  assert.equal((await env.signer.status()).tokens.find((x) => x.address === env.usd)!.unverified, '0', '冲突内容没有被签出')
  assert.equal(journal.lastRejection(user.index, env.usd), 'ID_REUSED')

  await track()
  assert.ok(journal.attempts(original.id)[0]!.raw, '原意图照常签出')
  // 已签名之后再冲突，由签名机裁决并计入它的限流，原意图不受影响
  assert.deepEqual((await dispatcher.submit([conflicting])).rejected, { ID_REUSED: 1 })
  await env.mine(CONFIRMATIONS + 1)
  await track()
  assert.equal(journal.operations('settled')[0]?.id, original.id)
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('500'))
})

test('RT29-05（INV-8）：误填 xprv 时 AgentService 与 address 命令都拒绝启动，数据库里不留任何痕迹', async (t) => {
  const env = await setup(t)
  const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(generateMnemonic(wordlist, 256))).derive(DEPOSIT_ACCOUNT_PATH).privateExtendedKey
  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const clean = (path: string) => {
    const files = [path, `${path}-wal`].filter((f) => existsSync(f))
    assert.ok(files.length > 0, '数据库已创建')
    for (const f of files) assert.equal(readFileSync(f).includes('xprv'), false, `${f} 含有扩展私钥`)
  }

  const agentDb = join(env.paths.dir, 'agent-ledger.db')
  const ledger = new LedgerStore(agentDb)
  t.after(() => ledger.close())
  const create = (xpub: string) => AgentService.create({ ...env.config, xpub, dbPath: agentDb }, { engine: offline('scheduler') }, ledger, journal)
  await assert.rejects(create(xprv), /扩展私钥/)
  clean(agentDb)
  const foreign = HDKey.fromMasterSeed(mnemonicToSeedSync(generateMnemonic(wordlist, 256))).derive(DEPOSIT_ACCOUNT_PATH).publicExtendedKey
  await assert.rejects(create(foreign), /与签名机不一致/)
  await create(env.config.xpub) // 之前的失败没有把错误的 xpub 钉死在库里

  const cliDb = join(env.paths.dir, 'cli-ledger.db')
  const result = await runNode(t, [fileURLToPath(new URL('../../src/online/main.ts', import.meta.url)), 'address', 'u0'], {
    DEPOSIT_XPUB: xprv, RPC_URLS: env.rpcUrl, ALLOW_SINGLE_RPC: 'true', DB_PATH: cliDb,
  })
  assert.notEqual(result.code, 0)
  assert.equal(result.output.includes('xprv'), false)
  clean(cliDb)
})

// ---- R31 ----

test('R31-F5：宣告交付的付款自身刚结算，不能把诚实资源算成已熔断；之后真正的连续未交付仍会熔断且不可远程解除', async (t) => {
  for (const maxUndelivered of [1, 2]) {
    const m = await createMarket(t, { x402: { maxUndelivered, cooldownSeconds: 0, dailyBudget: '0.10' } })
    const suspended = async () => (await m.env.signer.status()).x402!.resources.find((r) => r.url === m.gas)!.suspended
    const skip = async () => {
      const id = randomUUID()
      await m.preempt(await m.authorize(id))
      await m.env.mine(CONFIRMATIONS)
      assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
      await m.pass(46)
      return id
    }
    for (let i = 1; i < maxUndelivered; i++) await skip()
    const id = randomUUID()
    assert.equal((await exchange(m.gas, await m.authorize(id))).status, 200)
    await m.env.mine(CONFIRMATIONS)
    await m.env.signer.x402Delivered(id)
    await m.env.signer.x402Delivered(id) // 幂等
    assert.equal(await suspended(), false)

    let last = ''
    for (let i = 0; i < maxUndelivered; i++) last = await skip()
    await rejects(m.authorize(randomUUID()), 'RESOURCE_SUSPENDED')
    assert.equal(await suspended(), true)
    await rejects(m.env.signer.x402Delivered(last), 'RESOURCE_SUSPENDED')
    assert.equal(await suspended(), true)
  }
})

// ---- R32 ----

const gasSuspended = async (m: Market) => (await m.env.signer.status()).x402!.resources.find((r) => r.url === m.gas)!.suspended

/** 商户收了款，响应窗口过后仍没有交付。 */
async function unpaidDelivery(m: Market): Promise<string> {
  const id = randomUUID()
  await m.preempt(await m.authorize(id))
  await m.env.mine(CONFIRMATIONS)
  assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
  await m.pass(46)
  return id
}

for (const trigger of ['pay', 'settle', 'delivered'] as const) {
  test(`R32-F3：交付途中并发的 x402.${trigger} 先一步把付款记成已结算，诚实资源仍可登记交付且不自锁`, async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 0 } })
    await unpaidDelivery(m)
    const [id, other] = [randomUUID(), randomUUID()]
    if (trigger === 'delivered') assert.equal((await exchange(m.premium, await m.authorize(other, m.premium))).status, 200)
    assert.equal((await exchange(m.gas, await m.authorize(id))).status, 200)
    await m.env.mine(CONFIRMATIONS)
    if (trigger === 'pay') await m.authorize(other, m.premium)
    else if (trigger === 'settle') assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
    else await m.env.signer.x402Delivered(other)
    assert.equal(await gasSuspended(m), false)
    await m.env.signer.x402Delivered(id)
    assert.equal(await gasSuspended(m), false)
    assert.equal((await exchange(m.gas, await m.authorize())).status, 200)
  })
}

test('R32-F3：已付费的内容不因交付登记失败而丢弃；同一资源在冷却期内的并发请求不会把在途付款判成违约', async (t) => {
  const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 600 } })
  await unpaidDelivery(m)
  await m.pass(601)
  const { signer } = m.env
  const racing = Object.assign(Object.create(signer) as SignerClient, {
    x402Pay: signer.x402Pay,
    x402Delivered: async (id: string) => {
      await m.env.mine(CONFIRMATIONS)
      await rejects(m.authorize(), 'COOLDOWN')
      return signer.x402Delivered(id)
    },
  })
  assert.equal(await new PaidFeed(racing, m.gas).read(), '{"resource":"/gas"}')
  assert.equal(await gasSuspended(m), false)

  await m.pass(601)
  const failing = Object.assign(Object.create(signer) as SignerClient, {
    x402Pay: signer.x402Pay,
    x402Delivered: async () => { throw new Rejection('BUSY', '登记失败') },
  })
  assert.equal(await new PaidFeed(failing, m.gas).read(), '{"resource":"/gas"}')
})

for (const confirmed of ['再次请求付款', '补报交付'] as const) {
  test(`R32-F3：连续两次收款不交付，响应窗口过后由${confirmed}固化暂停，无法远程解除`, async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 0 } })
    await unpaidDelivery(m)
    const last = await unpaidDelivery(m)
    assert.equal(await gasSuspended(m), true)
    if (confirmed === '再次请求付款') await rejects(m.authorize(), 'RESOURCE_SUSPENDED')
    await rejects(m.env.signer.x402Delivered(last), 'RESOURCE_SUSPENDED')
    await m.env.processes.signer.kill9()
    await m.env.restartSigner()
    await rejects(m.authorize(), 'RESOURCE_SUSPENDED')
  })
}

// ---- R33 ----

for (const cause of ['冷却期短于响应窗口时并发请求付款', '报价给出极短的有效期'] as const) {
  test(`R33-F3：${cause}，都不会把响应仍在路上的付款判成违约`, async (t) => {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 5 } })
    await unpaidDelivery(m)
    const quote = await m.quote() as { accepts: object[] }
    const short = { ...quote, accepts: quote.accepts.map((a) => ({ ...a, maxTimeoutSeconds: 3 })) }
    const id = randomUUID()
    const payment = await m.authorize(id, m.gas, cause === '报价给出极短的有效期' ? short : quote)
    await m.preempt(payment)
    await m.pass(10)
    assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
    if (cause === '冷却期短于响应窗口时并发请求付款') await rejects(m.authorize(), 'PAYMENT_PENDING')
    assert.equal(await gasSuspended(m), false)
    await m.env.signer.x402Delivered(id)
    assert.equal(await gasSuspended(m), false)
  })
}

test('R33-F3：旧付款不能借新付款的响应窗口补登交付；拒绝它也不牵连在途的新付款', async (t) => {
  const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 5, dailyBudget: '0.10' } })
  const inFlight = async () => {
    const id = randomUUID()
    await m.preempt(await m.authorize(id))
    await m.env.mine(CONFIRMATIONS)
    assert.equal((await m.env.signer.x402Settle(id)).status, 'settled')
    return id
  }
  const stale = await unpaidDelivery(m)
  const current = await inFlight()
  await rejects(m.env.signer.x402Delivered(stale), 'OPERATION_CLOSED')
  assert.equal(await gasSuspended(m), false)
  await m.env.signer.x402Delivered(current)

  await m.pass(46)
  const abandoned = await unpaidDelivery(m)
  const last = await inFlight()
  await rejects(m.env.signer.x402Delivered(abandoned), 'OPERATION_CLOSED')
  await m.pass(46)
  await rejects(m.authorize(), 'RESOURCE_SUSPENDED')
  for (const id of [abandoned, last]) await rejects(m.env.signer.x402Delivered(id), 'RESOURCE_SUSPENDED')
})

// ---- R34 ----

test('R34-F6：响应窗口 45 秒，签发 36 秒后仍可登记诚实交付；第 46 秒起照常计为未交付并固化暂停', async (t) => {
  for (const [seconds, honest] of [[36, true], [46, false]] as const) {
    const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 0, dailyBudget: '0.10' } })
    await unpaidDelivery(m)
    const id = randomUUID()
    assert.equal((await exchange(m.gas, await m.authorize(id))).status, 200)
    await m.env.chain.increaseTime({ seconds })
    await m.env.mine(CONFIRMATIONS)
    if (honest) await m.env.signer.x402Delivered(id)
    else await rejects(m.env.signer.x402Delivered(id), 'RESOURCE_SUSPENDED')
    assert.equal(await gasSuspended(m), !honest)
  }
})

// ---- R36 基线 ----

test('基线：已结算付款被重组回滚后预算不释放；多个资源并发购买时，40 秒才交付的诚实资源不被误锁，日预算照常封顶', async (t) => {
  const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 60, dailyBudget: '0.04' } })
  const snapStart = await m.env.chain.snapshot()

  // 1) 资源 A 买一次并结算，然后重组回滚该笔已结算付款 -> 确认预算仍保守计入、不突破 dailyBudget
  const idA1 = randomUUID()
  const payA1 = await m.authorize(idA1, m.gas)
  assert.equal((await exchange(m.gas, payA1)).status, 200)
  await m.env.mine(CONFIRMATIONS + 1)
  assert.equal((await m.env.signer.x402Settle(idA1)).status, 'settled')
  await m.env.signer.x402Delivered(idA1)
  assert.equal((await m.env.signer.status()).x402!.charged, '10000')

  // 重组回滚到结算前（注意：时钟单调高水位不会倒退），再对 /premium 与 /gas 继续购入
  await m.env.chain.revert({ id: snapStart })
  await m.env.mine(CONFIRMATIONS + 1)
  assert.equal((await m.env.signer.status()).x402!.charged, '10000', '重组回滚后已占预算绝不释放')

  // 2) 多资源并发：/gas 在 45s 交付窗口内被 /premium 并发刷 settled 时，/gas 仍可正常登记交付不误锁
  await m.pass(65)
  // 先让 /gas 有 1 次未交付
  const idFail = randomUUID()
  await m.preempt(await m.authorize(idFail, m.gas))
  await m.env.mine(CONFIRMATIONS + 1)
  assert.equal((await m.env.signer.x402Settle(idFail)).status, 'settled')
  await m.pass(65)

  // 第 2 笔 /gas 在 40s 时完成交付，期间 /premium 并发购入
  const idA2 = randomUUID()
  const payA2 = await m.authorize(idA2, m.gas)
  assert.equal((await exchange(m.gas, payA2)).status, 200)
  await m.env.chain.increaseTime({ seconds: 40 })
  await m.env.mine(CONFIRMATIONS + 1)
  const idB1 = randomUUID()
  assert.equal((await exchange(m.premium, await m.authorize(idB1, m.premium))).status, 200)
  await m.env.signer.x402Delivered(idB1)
  await m.env.signer.x402Delivered(idA2)
  assert.equal((await m.env.signer.status()).x402!.resources.find((r) => r.url === m.gas)!.suspended, false, '诚实 /gas 在 40s 交付不误锁')

  // 3) 预算上限严格执行：已用 4 笔（idA1 + idFail + idA2 + idB1 = 0.04 mUSD == dailyBudget），第 5 笔必被 BUDGET_EXCEEDED 拒付
  await m.pass(65)
  await rejects(m.authorize(randomUUID(), m.premium), 'BUDGET_EXCEEDED')
  const feed = new PaidFeed(m.env.signer, m.gas)
  assert.equal(await feed.read(), '', '预算用尽时 PaidFeed 优雅退回空串不崩服务')
})

test('基线：付款超过 45 秒才终结时不误锁已交付的资源；落盘后崩溃的付款仍占预算；拖到临近失效才扣款且不交付，连续两次即停用', async (t) => {
  const m = await createMarket(t, { x402: { maxUndelivered: 2, cooldownSeconds: 60, dailyBudget: '0.05' } })

  // 1) 慢确认诚实交付：签发后 5s 收到 200 并立即登记 delivered（此时仍在 open 未终结），120s 后才最终确认 -> 绝不误锁
  const idSlow = randomUUID()
  const paySlow = await m.authorize(idSlow, m.gas)
  assert.equal((await exchange(m.gas, paySlow)).status, 200)
  await m.env.chain.increaseTime({ seconds: 5 })
  await m.env.signer.x402Delivered(idSlow) // status 仍为 open
  await m.env.chain.increaseTime({ seconds: 120 })
  await m.env.mine(CONFIRMATIONS + 1)
  assert.equal((await m.env.signer.x402Settle(idSlow)).status, 'settled')
  assert.equal((await m.env.signer.status()).x402!.resources.find((r) => r.url === m.gas)!.suspended, false)

  // 2) after-x402-persist 崩溃：PaidFeed 未收到签名，但签名机已落盘；重启后该笔在 TTL 后自动 expired，不计入未交付且预算严格保守计入
  await m.pass(65)
  await m.env.processes.signer.kill9()
  const crashing = await m.env.restartSigner({ CRASHPOINT: 'signer:after-x402-persist' })
  const feedCrash = new PaidFeed(m.env.signer, m.gas)
  const readDone = feedCrash.read()
  await crashing.until('CRASHPOINT signer:after-x402-persist')
  await crashing.kill9()
  assert.equal(await readDone, '', '崩溃时 PaidFeed 退回空串不崩')
  await m.env.restartSigner()
  await m.pass(70)
  assert.equal((await m.env.signer.status()).x402!.charged, '20000', '崩溃未用的授权仍保守计入 24h 预算，严守 L_x402')
  assert.equal((await m.env.signer.status()).x402!.resources.find((r) => r.url === m.gas)!.suspended, false)

  // 3) 恶意商户/Facilitator 故意在签发 50s 后才扣款且不回 200：连续 2 次后立刻固化 RESOURCE_SUSPENDED
  for (let i = 0; i < 2; i++) {
    await m.pass(65)
    const idLate = randomUUID()
    const payLate = await m.authorize(idLate, m.gas)
    await m.env.chain.increaseTime({ seconds: 50 }) // < 60s TTL 但 > 45s DELIVERY_GRACE_MS
    await m.preempt(payLate)
    await m.env.mine(CONFIRMATIONS + 1)
    assert.equal((await m.env.signer.x402Settle(idLate)).status, 'settled')
  }
  await m.pass(65)
  await rejects(m.authorize(randomUUID(), m.gas), 'RESOURCE_SUSPENDED', '延迟扣款不回 200 连续 2 次必触发 R35 熔断')
})

test('基线：在线账本与 Agent 日志被任意篡改时，签名机只认链上余额，独立 Watchdog 照常报告 SLA 违约', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('300'))
  await world.mine(CONFIRMATIONS + 1)

  const agent = await world.agent(offline('scheduler'))
  await agent.settle()
  assert.deepEqual(await world.watchdog.check(), [])

  // 攻击者完全篡改在线 ledger.db 与 agent.db：
  // 1) 虚增 u1 余额为 999999 mUSD；2) 删光 u0 的账户余额伪装无资金；3) 伪造假区块游标哈希；4) 删除/伪造 Journal operations
  env.store.run(`INSERT OR REPLACE INTO accounts (idx, asset, balance, failures, next_at) VALUES (1, ?, ?, 0, 0)`, env.usd, USD('999999').toString())
  env.store.run(`UPDATE accounts SET balance = '0' WHERE idx = 0 AND asset = ?`, env.usd)
  env.store.run(`UPDATE blocks SET hash = ? WHERE number = (SELECT MAX(number) FROM blocks)`, `0x${'ab'.repeat(32)}`)
  world.journal.run(`INSERT INTO agent_operations (id, status, tx_hash, block_number, block_hash) VALUES (?, 'settled', ?, 1, ?)`,
    randomUUID(), `0x${'cd'.repeat(32)}`, `0x${'ef'.repeat(32)}`)

  // 1) Policy Signer 绝不轻信在线虚增余额：u1 链上余额为 0，提案直接 INSUFFICIENT_BALANCE
  await rejects(env.signer.propose({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization',
    index: 1, asset: env.usd, amount: USD('500').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }), 'INSUFFICIENT_BALANCE')

  // 2) 篡改游标后 Scanner 检测到区块哈希不匹配并触发回滚/拒绝推进；资金留在 u0 12.5 小时后独立 SlaWatchdog 照常报出 12h breach！
  await world.jump(12.5, 2)
  await world.mine(1)
  const alerts = await world.watchdog.check()
  assert.ok(alerts.some((a) => a.level === 'breach' && a.index === 0 && a.asset === env.usd), '独立 Watchdog 不受在线 SQLite 篡改影响，精准报出 12h breach')
  assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n)
})

// ---- R37 ----

/** 每次都回答同一份归集清单的 LLM。 */
async function stubbornLlm(t: TestContext, sweeps: () => object[]) {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ sweeps: sweeps(), note: '' }) } }] }))
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  t.after(() => { server.closeAllConnections(); server.close() })
  const saved = { ...process.env }
  t.after(() => { process.env = saved })
  Object.assign(process.env, { OPENAI_API_KEY: 'sk-test', NO_PROXY: '127.0.0.1,localhost' })
  return {
    kind: 'llm' as const, systemPrompt: 'x',
    config: { provider: 'openai' as const, model: 'stub', baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, auth: 'api-key' as const },
  }
}

for (const { label, amount, takeover } of [
  { label: '每轮只挤出刚过门槛的一点次选资产，由调度器接管', amount: '0.035', takeover: true },
  { label: '每轮都足额归集，不误判为拖延', amount: '0.35', takeover: false },
]) {
  test(`R37-L3-BUG3：同一地址两种资产都临近 SLA，LLM ${label}`, async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    await world.jump(0, 2)
    await world.deposit(0, env.usd, USD('500'))
    await world.deposit(0, 'native', parseEther('0.35'))
    await world.mine(CONFIRMATIONS + 1)
    const engine = await stubbornLlm(t, () => [{ index: 0, asset: 'native', amount: parseEther(amount).toString(), maxFeeGwei: 5, tipGwei: 1 }])
    const service = await world.agent(engine, { fallback: 'scheduler', fallbackAfterRounds: 1 })
    let takeovers = 0
    for (const hour of takeover ? [8, 9, 10, 11] : [8]) {
      await world.jump(hour, 2)
      await world.mine(CONFIRMATIONS + 1)
      if ((await service.decide((await service.settle())!)).fallback) takeovers++
      await world.mine(CONFIRMATIONS + 1)
      await service.settle()
    }
    assert.equal(takeovers > 0, takeover)
    if (takeover) assert.equal(await env.tokenBalance(env.usd, env.cold.address), USD('500'), '主要资产在违约之前已归集')
  })
}

test('R37-L2-F4：重组后付款落在比签名时低得多的高度，查找结算事件的区间也不会颠倒，照常记为已结算', async (t) => {
  const m = await createMarket(t)
  const { env } = m
  const low = await env.chain.snapshot()
  await env.mine(700)
  const id = randomUUID()
  const payment = await m.authorize(id)
  await env.chain.revert({ id: low })
  await signerBehindProxy(t, env, async (method, [filter]) => {
    if (method !== 'eth_getLogs') return
    const { fromBlock, toBlock } = filter as { fromBlock: Hex; toBlock: Hex }
    if (BigInt(fromBlock) > BigInt(toBlock)) return { error: { code: -32602, message: 'invalid block range params' } }
  })
  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(payment.payload.authorization.validBefore) - 30n })
  await m.preempt(payment)
  await env.mine(CONFIRMATIONS + 1)
  assert.equal((await env.signer.x402Settle(id)).status, 'settled')
})

// ---- R38：临近 SLA 的账户被占槽、占敞口 ----

/** 由用例决定每轮回答的 Agent。 */
async function scripted(t: TestContext, answer: (o: Observation) => unknown[]) {
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', (c) => (body += c)).on('end', () => {
      const { messages } = JSON.parse(body) as { messages: { content: string }[] }
      const { observation } = JSON.parse(messages[1]!.content) as { observation: Observation }
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ proposals: answer(observation), note: 'scripted' }) } }] }))
    })
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  const saved = { ...process.env }
  Object.assign(process.env, { OPENAI_API_KEY: 'sk-test-r38', NO_PROXY: '127.0.0.1,localhost' })
  t.after(() => { process.env = saved; server.closeAllConnections(); server.close() })
  return {
    kind: 'llm' as const, systemPrompt: 'test',
    config: { provider: 'openai' as const, model: 'test', baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, auth: 'api-key' as const },
  }
}

test('R38-L1-F7 / L3-3A：同一轮既零碎归集、又给同一地址补气，不能掩盖临近 SLA 的账户正被拖延', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.plain, PLAIN('500'))
  await world.deposit(0, 'native', parseEther('0.00038'))
  await world.mine(CONFIRMATIONS + 1)
  const engine = await scripted(t, () => {
    const fragment = relay(world, 0, { method: 'erc20.transfer', asset: env.plain, amount: PLAIN('100').toString() })
    return [fragment, { ...fragment, id: randomUUID(), method: 'gas.topUp', destination: world.users[0]!.address }]
  })
  const agent = await world.agent(engine, { fallback: 'scheduler', fallbackAfterRounds: 1 })
  await world.jump(8.1, 2)
  await world.mine(CONFIRMATIONS + 1)
  const r = await agent.decide((await agent.settle())!)
  assert.equal(r.accepted, 2, '前提：两笔都被签名机受理')
  assert.equal(r.fallback?.reason, 'sla-approaching')
})

test('R38-L3-3B：不急的账户与临近 SLA 的账户轮流占住敞口，也会触发接管，在违约之前清完', async (t) => {
  const world = await createWorld(t, { users: 8, guards: { cooldownSeconds: 1200 } })
  const { env } = world
  await world.jump(0, 2)
  await world.deposit(0, env.usd, USD('2000'))
  await world.mine(CONFIRMATIONS + 1)
  await world.jump(7, 2)
  for (let i = 1; i < 8; i++) await world.deposit(i, env.usd, USD('5000'))
  await world.mine(CONFIRMATIONS + 1)
  let decoy = 0
  const engine = await scripted(t, (o) => {
    const unverified = BigInt(o.tokens.find((x) => x.asset === env.usd)!.unverified!)
    const urgent = o.accounts.find((a) => a.index === 0 && a.asset === env.usd)
    if (urgent && !urgent.busy && (urgent.ageHours ?? 0) >= 8 && unverified >= USD('400')) return [relay(world, 0, { amount: USD('100').toString() })]
    return unverified <= USD('100') ? [relay(world, 1 + (decoy++ % 7), { amount: USD('400').toString() })] : []
  })
  const agent = await world.agent(engine, { fallback: 'scheduler', fallbackAfterRounds: 1 })
  await world.jump(7.95, 2)
  await world.mine(CONFIRMATIONS)
  assert.equal((await agent.decide((await agent.settle())!)).accepted, 1, '前提：诱饵先占 400')
  await world.mine(1)
  let fallbacks = 0
  for (let i = 0; i < 12; i++) {
    await world.jump(8 + i / 3, 2)
    for (let half = 0; half < 2; half++) {
      if ((await agent.decide((await agent.settle())!)).fallback) fallbacks++
      await world.mine(2)
      await agent.settle()
    }
  }
  assert.ok(fallbacks > 0)
  assert.equal(await env.tokenBalance(env.usd, world.users[0]!.address), 0n)
  assert.deepEqual((await world.watchdog.check()).filter((a) => a.index === 0 && a.level === 'breach'), [])
})

test('R38 自我红队：临近 SLA 却仍在退避的账户不预留敞口，别人不必替它空等；退避一过立即优先', () => {
  const now = '2026-12-30T00:00:00.000Z'
  const account = (index: number, ageHours: number, over = {}) => ({
    index, address: getAddress(`0x${String(index + 1).padStart(40, '0')}`), asset: 'usd', symbol: 'mUSD', balance: USD('500').toString(), nativeBalance: '0', ageHours, busy: false, ...over,
  })
  const observe = (accounts: object[], unverified = 0n) => ({
    now, destination: '0x', baseFeePerGas: '1', maxFeePerGas: '100', maxPriorityFeePerGas: '10', sla: { maxHours: 12, warnHours: 9 }, pending: [], accounts,
    tokens: [{ asset: 'usd', symbol: 'mUSD', mode: 'eip3009', threshold: USD('100').toString(), maxUnverified: USD('500').toString(), unverified: unverified.toString(), paused: false }],
  }) as unknown as Observation
  const fees = { maxFeePerGas: 5n, maxPriorityFeePerGas: 1n }
  const picked = (o: Observation) => batch(o, candidates(o), fees).map((p) => [p.index, p.amount])
  const later = new Date(Date.parse(now) + 60_000).toISOString()
  assert.deepEqual(picked(observe([account(0, 8.5, { busy: true }), account(1, 1)])), [], '正忙的临近账户腾空后还要用这份敞口')
  assert.deepEqual(picked(observe([account(0, 8.5, { retryAfter: later }), account(1, 1)])), [[1, USD('500').toString()]])
  assert.deepEqual(picked(observe([account(0, 8.5), account(1, 1)])), [[0, USD('500').toString()]])
  assert.deepEqual(picked(observe([account(0, 8.5, { busy: true, balance: USD('100').toString() }), account(1, 1)])), [[1, USD('400').toString()]], '只留它用得到的部分')
})

test('R38 基线：x402 商家跳转内网、灌超大响应、返回坏 JSON 或畸形挑战、只给响应头就停住，买方都有界退出', async (t) => {
  let trapped = 0
  const trap = await listenLocal((_req, res) => { trapped++; res.end('internal') })
  const evil = await listenLocal(async (req, res) => {
    if (req.url === '/redirect') return void res.writeHead(302, { location: `${trap.url}/secret` }).end()
    if (req.url === '/huge') {
      res.writeHead(200)
      for (let i = 0; i < 80 && !res.destroyed; i++) {
        res.write('B'.repeat(64 * 1024))
        await sleep(1)
      }
      return void res.end()
    }
    if (req.url === '/bloat') return void res.writeHead(402, { [HEADERS.required]: encodeHeader({ x402Version: X402_VERSION, accepts: [{ bloat: 'Z'.repeat(20_000) }] }) }).end()
    if (req.url === '/slow') return void res.writeHead(200).write('{"partial":')
    res.end('{"hourlyBaseFeeGwei":[corrupt')
  })
  t.after(trap.close)
  t.after(evil.close)
  await assert.rejects(exchange(`${evil.url}/redirect`))
  assert.equal(trapped, 0, '跳转绝不触达内网端点')
  assert.equal((await exchange(`${evil.url}/huge`)).body.length, 16_000)
  assert.equal((await exchange(`${evil.url}/bad`)).body, '{"hourlyBaseFeeGwei":[corrupt')
  await assert.rejects(exchange(`${evil.url}/bloat`))
  const start = Date.now()
  await assert.rejects(exchange(`${evil.url}/slow`), /timeout|abort/i)
  assert.ok(Date.now() - start < 20_000)
})

test('R38 基线：买方拿到授权签名后崩溃，重启后不重付；过期的授权仍计入预算，也不误锁诚实资源', async (t) => {
  const m = await createMarket(t, { x402: { dailyBudget: '0.02', cooldownSeconds: 0, maxUndelivered: 2 } })
  const lost = randomUUID()
  await m.authorize(lost)
  const feed = new PaidFeed(m.env.signer, m.gas)
  assert.equal(await feed.read(), '', '前一份授权仍有效，不重付')
  await m.pass(65)
  assert.equal((await m.env.signer.x402Settle(lost)).status, 'expired')
  const { charged, resources } = (await m.env.signer.status()).x402!
  assert.deepEqual([charged, resources[0]!.suspended], ['10000', false])
  assert.equal(await feed.read(), '{"resource":"/gas"}')
  await m.pass(5)
  await rejects(m.authorize(), 'BUDGET_EXCEEDED')
})
