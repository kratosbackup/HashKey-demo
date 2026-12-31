import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { connect as connectSocket, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { encodeFunctionData, parseAbi, parseEther, parseGwei, type Hex, type TransactionReceipt } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'
import { Journal } from '../../src/agent/journal.ts'
import { offline } from '../../src/agent/process.ts'
import { AgentService } from '../../src/agent/service.ts'
import { Scanner } from '../../src/online/scanner.ts'
import { OnlineService } from '../../src/online/service.ts'
import { SourceDisagreement, Sources } from '../../src/online/sources.ts'
import { LedgerStore } from '../../src/online/store.ts'
import { connect, erc20Abi, isCanonical, isContractFault, isTransportError, OP_GAS_PRICE_ORACLE, pinnedTo, receiptRollupFee, rollupFee } from '../../src/shared/chain.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { Rejection, type Proposal } from '../../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../../src/shared/self-cancel.ts'
import { acquireLock } from '../../src/shared/sqlite.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { Keystore } from '../../src/signer/keystore.ts'
import { serve } from '../../src/signer/server.ts'
import { SignerStore } from '../../src/signer/store.ts'
import { SlaWatchdog } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, Process, runNode, setup, type Env } from '../harness.ts'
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

/** 只应答 status 的签名机。 */
async function stubSigner(t: TestContext, dir: string, xpub: string): Promise<string> {
  const socket = join(dir, 'stub.sock')
  const server = await serve({
    status: async () => ({
      xpub, deployment: `0x${'11'.repeat(32)}`, relayer: '0x0000000000000000000000000000000000000001', destination: null, maxIndex: 10,
      finality: { tag: 'latest', confirmations: 1 }, maxFeePerGas: '50000000000', maxPriorityFeePerGas: '2000000000', nativeMinSweep: '10000000000000000', tokens: [], x402: null,
    }),
  } as never, socket)
  t.after(() => server.shutdown())
  return socket
}

const scratch = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'a2-r38-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('R38-L4-5a：填错的 xpub 在与签名机核对之前不落盘，改对之后全新账本照常启动', async (t) => {
  const env = await setup(t)
  const wrong = Keystore.init(join(env.paths.dir, 'other-keys')).xpub
  const store = new LedgerStore(join(env.paths.dir, 'fresh.db'))
  const journal = new Journal(join(env.paths.dir, 'fresh-agent.db'))
  t.after(() => { store.close(); journal.close() })
  const agent = { engine: offline('scheduler'), gasApiUrl: undefined, gasApiPaid: false, ticketsUrl: undefined }
  const start = [
    (xpub: string) => OnlineService.create({ ...env.config, xpub }, store),
    (xpub: string) => AgentService.create({ ...env.config, xpub }, agent, store, journal),
  ]
  for (const create of start) {
    await assert.rejects(create(wrong), /与签名机不一致/)
    assert.equal(store.get('SELECT value FROM meta WHERE key = ?', 'xpub'), undefined)
  }
  for (const create of start) await create(env.config.xpub)
  for (const create of start) await assert.rejects(create(wrong), /不一致/)
})

test('R38-L4-5b：数据库放在已有的 0755 目录里，主文件、附属文件与锁文件仍只有本用户可读写；旧版本留下的宽权限也会收紧', (t) => {
  const dir = scratch(t)
  chmodSync(dir, 0o755)
  const path = join(dir, 'signer.db')
  for (const file of [path, `${path}-wal`]) writeFileSync(file, '', { mode: 0o644 })
  const release = acquireLock(path)
  const store = new SignerStore(path)
  store.pin('probe', '1')
  const modes = Object.fromEntries(readdirSync(dir).map((name) => [name, lstatSync(join(dir, name)).mode & 0o777]))
  store.close()
  release()
  assert.ok(Object.keys(modes).includes('signer.db-wal') && Object.keys(modes).includes('signer.db.lock.db'), '前提')
  assert.deepEqual([...new Set(Object.values(modes))], [0o600], JSON.stringify(modes))
})

for (const service of ['online', 'agent'] as const) {
  test(`R38-L4-5c（${service}）：节点一直不应答时收到 SIGTERM，仍在限时内正常退出；再发一次则立即退出`, async (t) => {
    const dir = scratch(t)
    let asked = 0
    const hung = await listenLocal(() => { asked++ })
    t.after(hung.close)
    const { xpub } = Keystore.init(join(dir, 'keys'))
    const socket = await stubSigner(t, dir, xpub)
    for (const signals of [1, 2]) {
      asked = 0
      const p = new Process(t, process.execPath, [new URL(`../../src/${service}/main.ts`, import.meta.url).pathname, 'start'], {
        DEPOSIT_XPUB: xpub, RPC_URLS: hung.url, ALLOW_SINGLE_RPC: 'true', SIGNER_SOCKET: socket, MAX_USERS: '10', POLL_INTERVAL_MS: '100',
        DB_PATH: join(dir, `ledger-${signals}.db`), AGENT_JOURNAL: join(dir, `agent-${signals}.db`), AGENT_OFFLINE: '1',
      })
      for (let i = 0; i < 500 && asked === 0; i++) await sleep(20)
      assert.ok(asked > 0, `前提：正卡在节点上\n${p.output}`)
      const start = Date.now()
      for (let i = 0; i < signals; i++) {
        p.child.kill('SIGTERM')
        await sleep(200)
      }
      assert.deepEqual(await p.exit(), { code: 0, signal: null }, p.output)
      assert.ok(Date.now() - start < (signals === 1 ? 8_000 : 2_000), `${Date.now() - start} ms`)
    }
  })
}

test('R38-L4-5d：请求上限按 UTF-8 字节计，不按字符计；恰好 64 KiB 的照常受理，分块与截断的多字节字符不影响计数', async (t) => {
  const dir = scratch(t)
  const socket = join(dir, 's.sock')
  const server = await serve({ status: async () => ({ ok: true }) } as never, socket)
  t.after(() => server.shutdown())
  const ask = (bytes: Buffer, chunk = bytes.length) => new Promise<string>((resolve) => {
    let reply = ''
    const client = connectSocket(socket, async () => {
      for (let i = 0; i < bytes.length && client.writable; i += chunk) {
        client.write(bytes.subarray(i, i + chunk))
        if (chunk < bytes.length) await sleep(1)
      }
    })
    client.setEncoding('utf8').on('error', () => {}).on('data', (c) => { reply += c }).on('close', () => resolve(reply))
  })
  const LIMIT = 64 * 1024
  /** 总长恰为 size 字节的合法 JSON；用空白补足，所以格式校验也会通过。 */
  const sized = (size: number) => Buffer.from(`${'{"op":"status"}'.padEnd(size - 1)}\n`)
  assert.equal(JSON.parse(await ask(sized(LIMIT))).ok, true)
  assert.equal(await ask(sized(LIMIT + 1)), '')
  const wide = Buffer.from(`{"op":"status","x":"${'中'.repeat(30_000)}"}\n`)
  assert.ok(wide.toString().length < LIMIT && wide.length > LIMIT, '前提：字符数未超，字节数超了')
  assert.equal(await ask(wide), '')
  assert.equal(await ask(wide, 1_000), '')
  assert.equal(JSON.parse(await ask(Buffer.from(`{"op":"status","x":"${'中'.repeat(20_000)}"}\n`), 1_000)).code, 'BAD_REQUEST', '未超上限的照常解析')
})

test('R43-03：RPC 节点的重定向一律拒绝，请求不会被带到启动时没有核对过的主机', async (t) => {
  const env = await setup(t)
  let reached = 0
  const elsewhere = await listenLocal((_, res) => {
    reached++
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x1' }))
  })
  t.after(elsewhere.close)
  for (const status of [301, 302, 303, 307, 308]) {
    const node = await listenLocal((_, res) => { res.writeHead(status, { location: elsewhere.url }).end() })
    t.after(node.close)
    await assert.rejects(connect(node.url).getChainId(), `${status} 应当报错`)
  }
  assert.equal(reached, 0)
  assert.equal(await connect(env.rpcUrl).getChainId(), 31337)
})

const lookupRuntime = (url: string) => compileSolidity(`pragma solidity ^0.8.20;
contract Lookup {
    error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData);
    function balanceOf(address) external view returns (uint256) {
        string[] memory urls = new string[](2);
        (urls[0], urls[1]) = ("${url}/{sender}/{data}", "x");
        revert OffchainLookup(address(this), urls, "", this.balanceOf.selector, "");
    }
}`, 'Lookup').runtime

test('R45-02：代币以 EIP-3668 OffchainLookup 回滚时，不访问它指定的任何地址，也不当成节点故障，看门狗照常告警', async (t) => {
  const env = await setup(t)
  let reached = 0
  const trap = await listenLocal((_, res) => {
    reached++
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":"0x"}')
  })
  t.after(trap.close)
  const runtime = lookupRuntime(trap.url)
  const [seen, unseen] = [env.user('u0'), env.user('u1')]
  const client = connect(env.rpcUrl)
  const open = (user: typeof seen, file: string) => {
    const wd = new SlaWatchdog(client, { addresses: [user], assets: [{ asset: env.plain, symbol: 'PLAIN', threshold: 1n }] }, join(env.paths.dir, file))
    t.after(() => wd.close())
    return wd
  }
  await env.call(env.plain, 'mint', [seen.address, 100n])
  const [timed, fresh] = [open(seen, 'timed.db'), open(unseen, 'fresh.db')]
  assert.deepEqual(await timed.check(), [])
  await env.chain.setCode({ address: env.plain, bytecode: runtime })
  assert.deepEqual(await fresh.check(), [])

  const head = await env.chain.getBlock()
  for (const c of [client, pinnedTo(client, head.hash)]) {
    const err = await c.readContract({ address: env.plain, abi: erc20Abi, functionName: 'balanceOf', args: [seen.address] }).then(() => null, (e: unknown) => e)
    assert.ok(err)
    assert.equal(isTransportError(err), false)
    assert.equal(await isContractFault(c, env.plain, err), true)
  }
  await env.chain.increaseTime({ seconds: 9.5 * 3600 })
  await env.mine(1)
  for (const wd of [timed, fresh]) assert.deepEqual((await wd.check()).map((a) => a.level), ['at-risk'])
  assert.equal(reached, 0)
})

test('R45-02（子进程）：真实 src/watchdog/main.ts 面对 OffchainLookup 合约仍如期报出 at-risk，且陷阱 HTTP 服务 0 次触达', async (t) => {
  const env = await setup(t)
  let reached = 0
  const trap = await listenLocal((_, res) => {
    reached++
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":"0x"}')
  })
  t.after(trap.close)
  await env.chain.setCode({ address: env.plain, bytecode: lookupRuntime(trap.url) })
  const wd = new Process(t, process.execPath, [
    new URL('../../src/watchdog/main.ts', import.meta.url).pathname,
    '--policy', env.paths.policy, '--xpub', env.config.xpub, '--users', '2',
    '--state', join(env.paths.dir, 'wd-main-r45.db'), '--interval', '100',
  ])
  await wd.until('Watchdog 就绪')
  await wd.until(`watchdog-balance:${env.plain}`)
  await env.chain.increaseTime({ seconds: 9.5 * 3600 })
  await env.mine(1)
  await wd.until('sla:at-risk')
  assert.ok(wd.output.includes('"level":"at-risk"') && wd.output.includes(env.plain), wd.output)
  wd.child.kill('SIGTERM')
  assert.deepEqual(await wd.exit(), { code: 0, signal: null }, wd.output)
  assert.equal(reached, 0)
})

test('R45-02（签名机）：Signer 面对 OffchainLookup 合约视为代币不可读故障并计入 R22 熔断，不当成瞬态 RPC 故障，陷阱 HTTP 服务 0 次触达', async (t) => {
  const env = await setup(t, {
    policy: (base) => referencePolicy(base, { guards: { cooldownSeconds: 0, maxProposalsPerHour: 100, clock: 'chain', breakerFailures: 2 } }),
  })
  let reached = 0
  const trap = await listenLocal((_, res) => {
    reached++
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":"0x"}')
  })
  t.after(trap.close)
  const users = [0, 1, 2].map((i) => env.user(`lookup-${i}`))
  await env.chain.setCode({ address: env.plain, bytecode: lookupRuntime(trap.url) })
  const proposal = (index: number): Proposal => ({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index, asset: env.plain,
    amount: parseEther('200').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  const paused = async () => (await env.signer.status()).tokens.find((x) => x.address === env.plain)!.paused
  await assert.rejects(env.signer.propose(proposal(users[0]!.index)), (e: unknown) => e instanceof Rejection && e.code === 'SIMULATION_FAILED')
  assert.equal(await paused(), false)
  await assert.rejects(env.signer.propose(proposal(users[1]!.index)), (e: unknown) => e instanceof Rejection && e.code === 'SIMULATION_FAILED')
  assert.equal(await paused(), true, '第二个不同地址遇 OffchainLookup 故障必须触发 R22 熔断')
  await assert.rejects(env.signer.propose(proposal(users[2]!.index)), (e: unknown) => e instanceof Rejection && e.code === 'TOKEN_PAUSED')
  assert.equal(reached, 0)
})
