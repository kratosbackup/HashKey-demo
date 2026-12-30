import assert from 'node:assert/strict'
import { chmodSync, lstatSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, parseAbi, parseEther, parseGwei, type Hex, type TransactionReceipt } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'
import { Scanner } from '../../src/online/scanner.ts'
import { SourceDisagreement, Sources } from '../../src/online/sources.ts'
import { connect, isCanonical, OP_GAS_PRICE_ORACLE, receiptRollupFee, rollupFee } from '../../src/shared/chain.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { Keystore } from '../../src/signer/keystore.ts'
import { serve } from '../../src/signer/server.ts'
import { SignerStore } from '../../src/signer/store.ts'
import { SlaWatchdog } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, runNode, setup, type Env } from '../harness.ts'
import { compileSolidity } from './hardening-helpers.ts'
import { USD } from './support.ts'

type Reply = { result?: unknown; error?: { code: number; message: string } }

/** 转发到真实节点、并可改写应答的 RPC 节点。 */
async function tamperedNode(t: TestContext, env: Env, tamper: (method: string, params: any[], reply: Reply) => Reply): Promise<string> {
  const node = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { method: string; params?: unknown[] }
    const upstream = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
    const { result, error, ...envelope } = await upstream.json() as Reply & object
    const reply = tamper(body.method, body.params ?? [], error ? { error } : { result })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ...envelope, ...reply }))
  })
  t.after(node.close)
  return node.url
}

test('R35-F10：getOperatorFee 只有合约自身回滚才当作 0；节点读不到状态时报错重试，不低估费用', async (t) => {
  const env = await setup(t)
  const tx = { nonce: 0, to: env.cold.address, value: 0n, data: '0x' as Hex, gas: 100_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') }
  const install = async (operator: string) => env.chain.setCode({
    address: OP_GAS_PRICE_ORACLE,
    bytecode: compileSolidity(`pragma solidity ^0.8.20;
contract Oracle { function getL1Fee(bytes calldata) external pure returns (uint256) { return 1000; } ${operator} }`, 'Oracle').runtime,
  })
  await install('')
  assert.equal(await rollupFee(connect(env.rpcUrl), tx), 1500n, 'Isthmus 之前没有该方法')
  await install('function getOperatorFee(uint256 gas) external pure returns (uint256) { return gas; }')
  assert.equal(await rollupFee(connect(env.rpcUrl), tx), 151_500n)
  const selector = encodeFunctionData({ abi: parseAbi(['function getOperatorFee(uint256)']), args: [0n] }).slice(0, 10)
  const url = await tamperedNode(t, env, (method, [call], reply) =>
    method === 'eth_call' && call.data?.startsWith(selector) ? { error: { code: -32000, message: 'missing trie node' } } : reply)
  await assert.rejects(rollupFee(connect(url), tx), /missing trie node/)
})

test('R35-F10：回执里的费用字段为 0x 时视作没有，不抛错；operator fee 改按系数计算', () => {
  const total = (fields: object) => receiptRollupFee({ gasUsed: 1_000_000n, type: 'eip1559', ...fields } as unknown as TransactionReceipt)
  assert.equal(total({ l1Fee: '0x64', operatorFee: '0x' }), 100n)
  assert.equal(total({ l1Fee: '0x', operatorFee: '0x', operatorFeeScalar: '0x7', operatorFeeConstant: '0x5' }), 12n)
  assert.equal(total({ l1Fee: '0x64', operatorFee: '0x1', operatorFeeScalar: '0x7' }), 101n)
  assert.equal(total({ type: 'deposit', l1Fee: '0x64' }), 0n)
})

test('R35-F10：主链被重组缩短、节点对超出链头的高度报参数错误时，判为已不在主链；高度仍在时照常报错', async (t) => {
  const env = await setup(t)
  await env.mine(3)
  const block = await env.chain.getBlock()
  let head: bigint | null = block.number - 1n
  const url = await tamperedNode(t, env, (method, [height], reply) => {
    if (method === 'eth_blockNumber' && head !== null) return { result: `0x${head.toString(16)}` }
    return method === 'eth_getBlockByNumber' && height === `0x${block.number.toString(16)}`
      ? { error: { code: -32602, message: 'BlockOutOfRangeError: block height is out of range' } } : reply
  })
  const ref = { number: block.number, hash: block.hash }
  assert.equal(await isCanonical(connect(env.rpcUrl), ref), true)
  assert.equal(await isCanonical(connect(url), ref), false)
  head = null
  await assert.rejects(isCanonical(connect(url), ref), /out of range/)
})

test('R35-F10：socket 路径上的普通文件或悬空符号链接都不是签名机留下的，拒绝启动且原样保留；残留 socket 照常接管', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'signer-socket-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const engine = {} as never
  const [file, link, socket] = ['file', 'link', 'live.sock'].map((n) => join(dir, n)) as [string, string, string]
  writeFileSync(file, 'important')
  symlinkSync(join(dir, 'elsewhere'), link)
  for (const path of [file, link]) {
    await assert.rejects(async () => { (await serve(engine, path)).close() }, /已被其他文件占用/)
  }
  assert.equal(readFileSync(file, 'utf8'), 'important')
  assert.equal(lstatSync(link).isSymbolicLink(), true)
  assert.equal(lstatSync(join(dir, 'elsewhere'), { throwIfNoEntry: false }), undefined, '没有顺着链接在别处建出 socket')

  const old = await runNode(t, ['-e', `require('node:net').createServer().listen(${JSON.stringify(socket)}, () => process.kill(process.pid, 'SIGKILL'))`])
  assert.notEqual(old.code, 0)
  assert.equal(lstatSync(socket).isSocket(), true, '前提：被强杀的进程留下了 socket')
  const server: Server = await serve(engine, socket)
  t.after(() => new Promise<void>((r) => server.close(() => r())))
  assert.equal(lstatSync(socket).mode & 0o777, 0o600)
})

test('R35-F10：离线签名工具只从普通文件读私钥，符号链接与过宽权限一律拒绝，且不回显内容', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'authorize-key-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const at = (name: string) => join(dir, name)
  const secret = generatePrivateKey()
  writeFileSync(at('key'), secret, { mode: 0o600 })
  symlinkSync(at('key'), at('link'))
  const cold = privateKeyToAccount(generatePrivateKey()).address
  const run = (...args: string[]) => runNode(t, ['src/offline/authorize.ts', ...args])
  const request = await run('request', '--deployment', `0x${'11'.repeat(32)}`, '--previous', 'none', '--new', cold, '--nonce', '1', '--hours', '1', '--out', at('request'))
  assert.equal(request.code, 0, request.output)
  const sign = (key: string) => run('sign', '--request', at('request'), '--key', key, '--out', at(`${key.length}.sig`))
  assert.equal((await sign(at('key'))).code, 0)
  const linked = await sign(at('link'))
  chmodSync(at('key'), 0o644)
  for (const { code, output } of [linked, await sign(at('key'))]) {
    assert.notEqual(code, 0)
    assert.match(output, /必须是普通文件，且权限为 0600/)
    assert.ok(!output.includes(secret.slice(2)))
  }
})

test('R35-F10：付给自己的空交易只有 EIP-1559 类型才算自取消；带 EIP-7702 授权列表、其他类型或残缺的交易都不算', async () => {
  const account = privateKeyToAccount(generatePrivateKey())
  const base = { chainId: 31337, nonce: 0, to: account.address, value: 0n, gas: 60_000n } as const
  const fees = { maxFeePerGas: parseGwei('1'), maxPriorityFeePerGas: parseGwei('1') }
  const plain = await account.signTransaction({ type: 'eip1559', ...base, ...fees })
  assert.equal(await isSelfCancelRaw(plain), true)
  const delegation = await account.signAuthorization({ contractAddress: privateKeyToAccount(generatePrivateKey()).address, chainId: 31337, nonce: 1 })
  for (const raw of [
    await account.signTransaction({ type: 'eip7702', ...base, ...fees, authorizationList: [delegation] }),
    await account.signTransaction({ type: 'eip2930', ...base, gasPrice: parseGwei('1') }),
    await account.signTransaction({ type: 'legacy', ...base, gasPrice: parseGwei('1') }),
    await account.signTransaction({ type: 'eip1559', ...base, ...fees, value: 1n }),
    await account.signTransaction({ type: 'eip1559', ...base, ...fees, data: '0x00' }),
    `${plain}00` as Hex, '0x02' as Hex, null,
  ]) assert.equal(await isSelfCancelRaw(raw), false, String(raw))
})

test('基线：两个数据源之一作恶（分叉、伪造日志连同回执、清空交易）时扫描停住，游标不动、不入账；恢复后照常', async (t) => {
  const env = await setup(t)
  const user = env.user('scanner')
  const status = await env.signer.status()
  const real = await env.send(user.address, parseEther('0.05'))
  await env.mine(CONFIRMATIONS + 1)
  const forged = {
    address: env.plain, topics: [
      '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
      `0x${'dead'.padStart(64, '0')}`, `0x${user.address.slice(2).toLowerCase().padStart(64, '0')}`,
    ],
    data: `0x${parseEther('500').toString(16).padStart(64, '0')}`, blockNumber: `0x${real.blockNumber.toString(16)}`,
    transactionHash: real.transactionHash, transactionIndex: '0x0', blockHash: real.blockHash, logIndex: '0x99', removed: false,
  }
  let mode: 'fork' | 'forge' | 'omit' | 'honest' = 'fork'
  const url = await tamperedNode(t, env, (method, [arg], reply) => {
    const result = reply.result as any
    if (method === 'eth_getBlockByNumber' && result) {
      if (mode === 'fork') return { result: { ...result, hash: `0x${'ab'.repeat(32)}` } }
      if (mode === 'omit') return { result: { ...result, transactions: [] } }
    }
    if (mode !== 'forge') return reply
    if (method === 'eth_getLogs' && arg.blockHash === real.blockHash) return { result: [...result, forged] }
    if (method === 'eth_getTransactionReceipt' && arg === real.transactionHash) return { result: { ...result, logs: [...result.logs, forged] } }
    return reply
  })
  const sources = new Sources([env.rpcUrl, url])
  const scanner = new Scanner(sources, env.store, env.config, status)
  for (mode of ['fork', 'forge', 'omit'] as const) {
    await assert.rejects(async () => scanner.scan(await sources.finalHeight(status.finality)), SourceDisagreement, mode)
    assert.ok((env.store.cursor()?.number ?? -1) < Number(real.blockNumber), `${mode}：绝不越过有分歧的区块`)
    assert.equal(env.store.deposits('scanner').length, 0, mode)
  }
  mode = 'honest'
  await scanner.scan(await sources.finalHeight(status.finality))
  assert.equal(env.store.balance(user.index, 'native'), parseEther('0.05'))
  assert.equal(env.store.balance(user.index, env.plain), 0n)
})

test('基线：签名机被强杀、在线服务与 Agent 都没有运行时，独立的 Watchdog 仍在 9 小时与 12 小时各报一次', async (t) => {
  const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock: 'chain' } }) })
  const user = env.user('watchdog')
  await env.call(env.usd, 'mint', [user.address, USD('200')])
  await env.processes.signer.kill9()
  const watchdog = new SlaWatchdog(connect(env.rpcUrl), {
    addresses: [user], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, join(env.paths.dir, 'watchdog.db'))
  t.after(() => watchdog.close())
  assert.deepEqual(await watchdog.check(), [])
  for (const [hours, level] of [[9, 'at-risk'], [3, 'breach']] as const) {
    await env.chain.increaseTime({ seconds: hours * 3600 + 60 })
    await env.mine(1)
    assert.deepEqual((await watchdog.check()).map((a) => [a.index, a.asset, a.level]), [[user.index, env.usd, level]])
  }
})

test('R36-L1-03：并发查重共用同一次派生，每个序号只算一遍；命中与超出范围的判断不变', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'r36-keys-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const keys = Keystore.init(dir)
  const inside = keys.depositAddress(700)
  const derive = t.mock.method(HDKey.prototype, 'deriveChild')
  const strangers = Array.from({ length: 8 }, () => privateKeyToAccount(generatePrivateKey()).address)
  const found = await Promise.all([...strangers, inside].map((a) => keys.hasDepositAddressAsync(a, 999)))
  assert.deepEqual(found, [...strangers.map(() => false), true])
  assert.equal(derive.mock.callCount(), 1000)
  assert.equal(await keys.hasDepositAddressAsync(inside, 699), false, '超出策略允许的序号')
  assert.equal(keys.hasDepositAddress(strangers[0]!, 1023), false)
  assert.equal(derive.mock.callCount(), 1024, '同步与异步共用一份索引')
})

for (const clock of ['system', 'chain'] as const) {
  test(`R36-L2-F3：冷地址授权的有效期按签名机的单调时钟判断（clock = ${clock}），过期授权不因系统时间回拨而复活`, async (t) => {
    const env = await setup(t, { policy: (base) => referencePolicy(base, { guards: { clock } }) })
    const cold = privateKeyToAccount(generatePrivateKey())
    const stale = await env.authorization(cold, { expiresAt: Math.floor(Date.now() / 1000) + 600 })
    if (clock === 'chain') {
      await env.chain.increaseTime({ seconds: 7200 })
      await env.mine(1)
    } else {
      await env.processes.signer.kill9()
      const store = new SignerStore(env.paths.signerDb)
      store.advanceClock(Date.now() + 7_200_000)
      store.close()
      await env.restartSigner()
    }
    await assert.rejects(env.signer.authorizeDestination(stale), { code: 'AUTHORIZATION_INVALID' })
    const fresh = await env.authorization(cold, { expiresAt: Math.floor(Date.now() / 1000) + 7200 + 600 })
    assert.equal((await env.signer.authorizeDestination(fresh)).address, cold.address)
  })
}
