import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { connect as connectSocket, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { generatePrivateKey } from 'viem/accounts'
import { memoOf } from '../src/agent/context.ts'
import { loadConfig } from '../src/online/config.ts'
import { assertTraceSupport } from '../src/online/scanner.ts'
import { connect } from '../src/shared/chain.ts'
import { boundedText } from '../src/shared/http.ts'
import { SignerClient } from '../src/shared/protocol.ts'
import { acquireLock } from '../src/shared/sqlite.ts'
import { Keystore } from '../src/signer/keystore.ts'
import { serve } from '../src/signer/server.ts'
import { Process, runNode, setup, type Env } from './harness.ts'

/** 进程边界：连接、信号、锁、子进程与命令行输入。这里的失败不丢钱，但会让服务停摆、泄露内容或留下孤儿进程。 */

const root = (path: string) => fileURLToPath(new URL(`../${path}`, import.meta.url))

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'life-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const within = async <T>(ms: number, promise: Promise<T>, what: string): Promise<T> =>
  Promise.race([promise, sleep(ms, undefined, { ref: false }).then(() => assert.fail(`${what}：超过 ${ms} 毫秒`))])

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
const childrenOf = (pid: number): number[] =>
  spawnSync('pgrep', ['-P', String(pid)], { encoding: 'utf8' }).stdout.split('\n').filter(Boolean).map(Number)

async function eventually(check: () => boolean, what: string, timeoutMs = 5_000): Promise<void> {
  for (const deadline = Date.now() + timeoutMs; !check(); await sleep(20)) if (Date.now() > deadline) assert.fail(what)
}

/** 发一个请求，收到应答后也不关闭自己这一半。 */
function lingering(path: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connectSocket({ path, allowHalfOpen: true })
    socket.once('error', reject).once('connect', () => socket.write('{"op":"status"}\n')).once('data', () => resolve(socket))
  })
}

function agentEnv(env: Env, over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    DEPOSIT_XPUB: env.xpub, RPC_URLS: env.rpcUrl, ALLOW_SINGLE_RPC: 'true', SIGNER_SOCKET: env.paths.socket, MAX_USERS: String(env.config.maxUsers),
    START_BLOCK: '0', POLL_INTERVAL_MS: '100', DB_PATH: join(env.paths.dir, 'agent-ledger.db'), AGENT_JOURNAL: join(env.paths.dir, 'agent.db'),
    AGENT_OFFLINE: '1', ...over,
  }
}

// ---- 签名机 IPC ----

test('R37-L4-01：64 个客户端收完应答却不关连接，签名机主动断开，后来者照常得到服务', async (t) => {
  const path = join(tempDir(t), 's.sock')
  const server = await serve({ status: async () => ({ ok: true }) } as never, path, { idleTimeoutMs: 300, readDeadlineMs: 300 })
  t.after(() => void server.close())
  const held = await Promise.all(Array.from({ length: 64 }, () => lingering(path)))
  t.after(() => held.forEach((s) => s.destroy()))
  await sleep(1_300)
  assert.deepEqual(await within(1_500, new SignerClient(path).status(), '合法请求'), { ok: true })
})

test('R37-L4-01：读请求的限时不影响处理：耗时远超空闲超时的请求照样收到应答，多余的数据被丢弃', async (t) => {
  const path = join(tempDir(t), 's.sock')
  const server = await serve({ status: async () => sleep(900, { ok: true }) } as never, path, { idleTimeoutMs: 150, readDeadlineMs: 150 })
  t.after(() => void server.close())
  const reply = await new Promise<string>((resolve, reject) => {
    const socket = connectSocket(path)
    let out = ''
    socket.on('error', reject).on('data', (d) => (out += d)).on('close', () => resolve(out))
    socket.once('connect', () => socket.write('{"op":"status"}\n{"op":"status"}\n'))
  })
  assert.deepEqual(reply.trim().split('\n').map((l) => JSON.parse(l)), [{ ok: true, result: { ok: true } }])
})

test('R37-L4-02：停机时先答完已受理的请求，不等空闲连接，也不再接受新连接；可重复调用', async (t) => {
  const path = join(tempDir(t), 's.sock')
  const server = await serve({ status: async () => sleep(400, { ok: true }) } as never, path)
  const idle = connectSocket(path)
  t.after(() => idle.destroy())
  await new Promise<void>((r) => idle.once('connect', r))
  const answered = new SignerClient(path).status()
  await sleep(100)
  await within(3_000, Promise.all([server.shutdown(), server.shutdown()]), '停机')
  assert.deepEqual(await answered, { ok: true })
  await assert.rejects(new SignerClient(path).status())
})

test('R37-L4-02：有客户端占着连接时，签名机收到 SIGTERM 仍很快正常退出，随后可以在原库上重启', async (t) => {
  const env = await setup(t)
  const [answered, idle] = [await lingering(env.paths.socket), connectSocket({ path: env.paths.socket, allowHalfOpen: true })]
  t.after(() => [answered, idle].forEach((s) => s.destroy()))
  await new Promise<void>((r) => idle.once('connect', r))
  const { signer } = env.processes
  signer.child.kill('SIGTERM')
  assert.deepEqual(await within(4_000, signer.exit(), '签名机退出'), { code: 0, signal: null })
  await env.restartSigner()
  await env.signer.status()
})

// ---- 信号、锁与子进程 ----

test('R37-L4-03：LLM 调用途中收到 SIGTERM，Agent 立即退出，不算决策失败，也不留下仍在运行的沙箱进程', async (t) => {
  const env = await setup(t)
  let asked = false
  const slow = createServer(() => { asked = true })
  await new Promise<void>((r) => slow.listen(0, '127.0.0.1', r))
  t.after(() => { slow.closeAllConnections(); slow.close() })
  const agent = new Process(t, process.execPath, [root('src/agent/main.ts')], agentEnv(env, {
    AGENT_OFFLINE: '', LLM_PROVIDER: 'openai', LLM_MODEL: 'slow', OPENAI_API_KEY: 'sk-test',
    OPENAI_BASE_URL: `http://127.0.0.1:${(slow.address() as AddressInfo).port}`,
  }))
  await eventually(() => asked, `LLM 没有被调用: ${agent.output}`, 20_000)
  const workers = childrenOf(agent.child.pid!)
  assert.ok(workers.length > 0, '前提：沙箱进程正在运行')
  agent.child.kill('SIGTERM')
  assert.deepEqual(await within(3_000, agent.exit(), 'Agent 退出'), { code: 0, signal: null })
  assert.doesNotMatch(agent.output, /agent-failed|决策失败/)
  await eventually(() => !workers.some(alive), '沙箱进程成了孤儿')
})

test('R37-L4-03：官方 CLI 派生出的子进程随 Agent 一起终止，临时工作目录也一并删除', async (t) => {
  const env = await setup(t)
  const [bin, started] = [join(env.paths.dir, 'fake-claude'), join(env.paths.dir, 'started')]
  writeFileSync(bin, `#!/bin/sh\nsleep 60 &\necho "$$ $! $(pwd -P)" > '${started}'\nwait\n`)
  chmodSync(bin, 0o755)
  const agent = new Process(t, process.execPath, [root('src/agent/main.ts')], agentEnv(env, { AGENT_OFFLINE: '', LLM_PROVIDER: 'claude-cli', CLAUDE_BIN: bin }))
  await eventually(() => existsSync(started) && readFileSync(started, 'utf8').endsWith('\n'), `CLI 没有启动: ${agent.output}`, 20_000)
  const [shell, child, cwd] = readFileSync(started, 'utf8').trim().split(' ') as [string, string, string]
  agent.child.kill('SIGTERM')
  assert.equal((await within(3_000, agent.exit(), 'Agent 退出')).code, 0)
  await eventually(() => !alive(Number(shell)) && !alive(Number(child)), 'CLI 或它的子进程成了孤儿')
  assert.equal(existsSync(cwd), false, '临时目录已删除')
})

test('R37-L4-04：账本不同但日志相同的第二个 Agent、共用状态文件的第二个 Watchdog 都拒绝启动；Watchdog 收到信号正常退出', async (t) => {
  const env = await setup(t)
  const first = new Process(t, process.execPath, [root('src/agent/main.ts')], agentEnv(env))
  await first.until('Agent 服务就绪')
  const second = new Process(t, process.execPath, [root('src/agent/main.ts')], agentEnv(env, { DB_PATH: join(env.paths.dir, 'other.db') }))
  assert.notEqual((await within(5_000, second.exit(), '第二个 Agent')).code, 0)
  assert.match(second.output, /已有另一个进程/)

  const args = [root('src/watchdog/main.ts'), '--policy', env.paths.policy, '--xpub', env.xpub, '--users', '1', '--state', join(env.paths.dir, 'wd.db')]
  const watchdog = new Process(t, process.execPath, args)
  await watchdog.until('Watchdog 就绪')
  const rival = new Process(t, process.execPath, args)
  assert.notEqual((await within(5_000, rival.exit(), '第二个 Watchdog')).code, 0)
  assert.match(rival.output, /已有另一个进程/)
  watchdog.child.kill('SIGTERM')
  assert.deepEqual(await within(3_000, watchdog.exit(), 'Watchdog 退出'), { code: 0, signal: null })
})

test('R37-L4-04：拿不到锁的在线服务不碰数据库', async (t) => {
  const env = await setup(t)
  const path = join(env.paths.dir, 'locked.db')
  t.after(acquireLock(path))
  const online = env.startOnline({ DB_PATH: path })
  assert.notEqual((await within(5_000, online.exit(), '在线服务')).code, 0)
  assert.match(online.output, /已有另一个进程/)
  assert.equal(existsSync(path), false)
})

test('R37-L4-05：演示脚本中途被终止时，收掉它启动的 anvil 与服务进程', async (t) => {
  const demo = new Process(t, process.execPath, [root('scripts/demo.ts')], { TMPDIR: tmpdir() })
  await demo.until('冷地址')
  const children = childrenOf(demo.child.pid!)
  t.after(() => children.filter(alive).forEach((pid) => process.kill(pid, 'SIGKILL')))
  assert.ok(children.length >= 2, '前提：anvil 与签名机都在运行')
  demo.child.kill('SIGTERM')
  await within(5_000, demo.exit(), '演示脚本退出')
  await eventually(() => !children.some(alive), '演示脚本留下了孤儿进程')
})

// ---- 配置与输入 ----

test('R37-L4-06：轮询间隔超过一天一律拒绝，否则定时器溢出会变成空转；同一节点换个写法不算两个独立节点', async (t) => {
  const dir = tempDir(t)
  const { xpub } = Keystore.init(join(dir, 'keys'))
  const base = { DEPOSIT_XPUB: xpub, RPC_URLS: 'http://127.0.0.1:1,http://127.0.0.1:2' }
  for (const name of ['POLL_INTERVAL_MS', 'RECONCILE_INTERVAL_MS', 'STUCK_AFTER_MS']) {
    assert.throws(() => loadConfig({ ...base, [name]: '86400001' }), new RegExp(name))
    loadConfig({ ...base, [name]: '86400000' })
  }
  for (const urls of ['http://127.0.0.1:8545,http://localhost:8545', 'http://127.0.0.1:8545,http://127.0.0.1:8545/', 'http://127.0.0.1:8545,http://[::1]:8545']) {
    assert.throws(() => loadConfig({ ...base, RPC_URLS: urls }), /两个独立节点/, urls)
  }
  loadConfig({ ...base, RPC_URLS: 'http://127.0.0.1:8545/a,http://127.0.0.1:8545/b' })
  for (const interval of ['0', 'abc', '99999999999']) {
    const { code, output } = await runNode(t, [
      root('src/watchdog/main.ts'), '--policy', root('policy.example.json'), '--xpub', xpub, '--state', join(dir, 'wd.db'), '--interval', interval,
    ])
    assert.notEqual(code, 0)
    assert.match(output, /--interval/)
  }
})

test('R37-L4-06：把密钥文件错填成 JSON 参数时，报错只说是哪个参数，不带出任何内容或路径', async (t) => {
  const dir = tempDir(t)
  const secret = generatePrivateKey()
  const key = join(dir, 'relayer.key')
  writeFileSync(key, secret, { mode: 0o600 })
  const signer = root('src/signer/main.ts')
  const offline = root('src/offline/authorize.ts')
  for (const [option, args] of [
    ['--authorization', [signer, 'authorize', '--socket', join(dir, 's.sock'), '--authorization', key]],
    ['--policy', [root('src/watchdog/main.ts'), '--policy', key, '--xpub', 'xpub', '--state', join(dir, 'wd.db')]],
    ['--request', [offline, 'sign', '--request', key, '--key', key, '--out', join(dir, 'out')]],
    ['--signature', [offline, 'combine', '--request', key, '--signature', key, '--out', join(dir, 'out')]],
  ] as const) {
    const { code, output } = await runNode(t, [...args])
    assert.notEqual(code, 0)
    assert.match(output, new RegExp(`${option} 指定的文件不是合法 JSON`))
    assert.ok(!output.includes(secret.slice(2, 8)) && !output.includes(dir), output)
  }
})

test('R37-L4-06：悬空的密钥符号链接视为已存在：不能当成没有配置，也不会被覆盖或泄露路径', (t) => {
  for (const name of ['deposit.seed', 'relayer.key', 'x402-buyer.key']) {
    const dir = join(tempDir(t), 'keys')
    Keystore.init(dir)
    rmSync(join(dir, name))
    symlinkSync(join(dir, 'nowhere'), join(dir, name))
    assert.throws(() => Keystore.load(dir), name)
    for (const create of [Keystore.init, Keystore.initBuyer]) {
      if (create === Keystore.initBuyer && name !== 'x402-buyer.key') continue
      assert.throws(() => create(dir), (err: Error) => /已存在，拒绝覆盖/.test(err.message) && !err.message.includes(dir))
    }
  }
})

test('R37-L4-06：链上还没有区块时跳过 trace 检查；有了区块而节点不支持时仍拒绝启动', async (t) => {
  const anvil = new Process(t, 'anvil', ['--host', '127.0.0.1', '--port', '0'])
  await anvil.until('Listening on')
  await assertTraceSupport(connect(`http://${/Listening on (127\.0\.0\.1:\d+)/.exec(anvil.output)![1]}`))
  await assert.rejects(assertTraceSupport({
    getBlock: async () => ({ hash: `0x${'11'.repeat(32)}`, number: 1n }), request: async () => { throw new Error('method not found') },
  } as never), /不支持 debug_traceBlockByHash/)
})

test('R37-L4-06：截断外部文本时不留下半个字符，下游的 JSON 与 UTF-8 编码不会失真', async () => {
  const memo = memoOf(`0x${'00'.repeat(4 + 64)}${Buffer.from(`a${'𠮷'.repeat(400)}`).toString('hex')}`)
  assert.ok(memo.length > 400 && memo.isWellFormed())
  const text = await boundedText(new Response(`a${'😀'.repeat(20_000)}`))
  assert.ok(text.length > 10_000 && text.isWellFormed())
})

test('R37-L4-06：没有 .env 文件时，online 与 agent 命令报出缺哪项配置，而不是找不到文件', async (t) => {
  const { scripts } = JSON.parse(readFileSync(root('package.json'), 'utf8')) as { scripts: Record<string, string> }
  const cwd = tempDir(t)
  for (const name of ['online', 'agent']) {
    const args = scripts[name]!.split(' ').slice(1).map((a) => (a.endsWith('.ts') ? root(a) : a))
    const { status, stderr } = spawnSync(process.execPath, name === 'online' ? [...args, 'start'] : args, { cwd, env: { PATH: process.env.PATH }, encoding: 'utf8' })
    assert.notEqual(status, 0)
    assert.match(stderr, /DEPOSIT_XPUB/, name)
  }
})
