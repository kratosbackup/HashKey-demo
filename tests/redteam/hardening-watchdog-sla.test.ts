import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { type AddressInfo } from 'node:net'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, erc20Abi, numberToHex, parseAbi, parseEther, parseGwei, type Hex } from 'viem'
import { connect } from '../../src/shared/chain.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { type Proposal } from '../../src/shared/protocol.ts'
import { audit, missedAlerts } from '../../src/sim/audit.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, heightOf, Mode, setup, tokenAbi } from '../harness.ts'
import { compileSolidity, NOISY_SOL } from './hardening-helpers.ts'
import { broadcast, createWorld, nativeSweep, PLAIN, relay, USD } from './support.ts'

test('MED-3：SlaWatchdog 边界二分精确定位消除 9h 阈值漏报，且 Watchdog / audit.ts 覆盖完整 0..maxIndex 范围', async (t) => {
  // A：跨 9h 边界被清扫时仍不漏报
  const world = await createWorld(t, { users: 1 })
  const { env } = world
  const fromBlock = Number(await env.chain.getBlockNumber())
  const alerts = []
  await world.jump(0, 5)
  alerts.push(...(await world.watchdog.check()))
  await world.deposit(0, env.usd, USD('200'))
  await world.mine(CONFIRMATIONS)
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

test('R16-HIGH-2：SlaWatchdog 校验 last_block_hash 防 1 块浅重组抹除滞留计时，且非 archive 裁剪 getCode 报错按 fail-closed 告警', async (t) => {
  await t.test('(a) 未确认归集遭 1 块浅重组孤立后，Watchdog 完整回溯保留 0h 入账起点并如期报出 9h at-risk 与 12h breach', async (t) => {
    const world = await createWorld(t, { users: 1 })
    const { env } = world
    const alerts: SlaAlert[] = []

    await world.jump(0, 5)
    await world.deposit(0, env.usd, USD('200'))
    await world.mine(CONFIRMATIONS)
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
  await world.jump(26, 2)
  await world.mine(2)
  const discAlerts2 = await wd3b.check()
  assert.equal(discAlerts2.length, 1, '瞬态 getBlock 恢复后必须完整回溯原始入账时刻并报出 12h 违约')
  assert.equal(discAlerts2[0]!.level, 'breach')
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
  await world.mine(CONFIRMATIONS)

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

for (const { label, error, blind } of [
  { label: '节点 503', error: null, blind: true },
  { label: '合约自己回滚', error: { code: 3, message: 'execution reverted' }, blind: false },
]) {
  test(`R37-L3-BUG4：读余额遇到${label}时${blind ? '不对早已归集的资金误报违约，恢复后照常判断' : '沿用原计时，仍按时告警'}`, async (t) => {
    const env = await setup(t)
    const asset = blind ? 'native' as const : env.plain
    let failing = false
    const proxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const raw = Buffer.concat(chunks)
        const { id, method, params } = JSON.parse(raw.toString()) as { id: number; method: string; params: [{ data?: string }?] }
        if (failing && error === null && method === 'eth_getBalance') return void res.writeHead(503).end('unavailable')
        if (failing && error !== null && method === 'eth_call' && params[0]?.data?.startsWith('0x70a08231')) {
          return void res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, error }))
        }
        httpRequest(env.rpcUrl, { method: 'POST', headers: req.headers }, (r) => r.pipe(res.writeHead(r.statusCode!, r.headers)))
          .on('error', () => res.destroy()).end(raw)
      })
    })
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
    t.after(() => { proxy.closeAllConnections(); proxy.close() })
    const user = env.user('u0')
    const watchdog = new SlaWatchdog(
      connect(`http://127.0.0.1:${(proxy.address() as AddressInfo).port}`),
      { addresses: [user], assets: [{ asset, symbol: 'X', threshold: parseEther('0.03') }] }, join(env.paths.dir, 'wd.db'),
    )
    t.after(() => watchdog.close())
    if (asset === 'native') await env.send(user.address, parseEther('0.5'))
    else await env.call(asset, 'mint', [user.address, parseEther('0.5')])
    assert.deepEqual(await watchdog.check(), [])
    await env.chain.increaseTime({ seconds: 1800 })
    if (blind) await env.chain.setBalance({ address: user.address, value: 0n })
    await env.mine(1)
    await env.chain.increaseTime({ seconds: 12 * 3600 })
    await env.mine(1)
    failing = true
    const during = await watchdog.check()
    failing = false
    assert.equal(during.some((a) => a.level === 'breach'), !blind)
    if (!blind) return
    assert.equal((await watchdog.check()).some((a) => a.level === 'breach'), false, '恢复后查明资金早已离开')
  })
}

// ---- R38：每个账户各自推进进度，逐段切分滞留 ----

type World = Awaited<ReturnType<typeof createWorld>>
type Held = 'usd' | 'native'
const HELD: Held[] = ['usd', 'native']
const watching = (t: TestContext, { env, users }: World, held: Held, file = 'wd-r38.db', url = env.rpcUrl) => {
  const wd = new SlaWatchdog(connect(url), {
    addresses: users,
    assets: [held === 'usd' ? { asset: env.usd, symbol: 'mUSD', threshold: USD('100') } : { asset: 'native', symbol: 'ETH', threshold: parseEther('0.1') }],
  }, join(env.paths.dir, file))
  t.after(() => wd.close())
  return wd
}
const fund = (world: World, held: Held, index = 0) =>
  held === 'usd' ? world.deposit(index, world.env.usd, USD('200')) : world.deposit(index, 'native', parseEther('0.2'))
/** 归集该地址的全部余额，由下一次出块打包。 */
async function clear(world: World, held: Held, index = 0) {
  const p = held === 'usd' ? relay(world, index, { amount: USD('200').toString() }) : nativeSweep(world, index, { amount: parseEther('0.2').toString() })
  await broadcast(world, (await world.env.signer.propose(p)).raw)
}
const levels = (alerts: SlaAlert[]) => alerts.map((a) => [a.index, a.level])

for (const held of HELD) {
  test(`R38-L3-2（${held}）：两次轮询之间「归集清零后又充值」重新计时，不把前后两段滞留连成一段误报违约`, async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const wd = watching(t, world, held)
    await world.jump(0, 2)
    await fund(world, held)
    await world.mine(CONFIRMATIONS + 1)
    assert.deepEqual(await wd.check(), [])
    await world.jump(8.9, 2)
    await clear(world, held)
    await world.mine(1)
    await world.env.chain.increaseTime({ seconds: 5 })
    await fund(world, held)
    await world.mine(1)
    assert.deepEqual(await wd.check(), [])
    await world.jump(12.1, 2)
    assert.deepEqual(await wd.check(), [], '第二段只滞留了 3.2 小时')
    await world.jump(18, 2)
    assert.deepEqual(levels(await wd.check()), [[0, 'at-risk']])
    await world.jump(21, 2)
    assert.deepEqual(levels(await wd.check()), [[0, 'breach']])
  })

  test(`R38-L3-2（${held}）：Watchdog 停机或读不到节点期间，资金早已归集、又有新充值，恢复后不误报；停机期间真实违约过的则补报`, async (t) => {
    const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
    const wd = watching(t, world, held)
    await world.jump(0, 2)
    await fund(world, held, 0)
    await world.mine(CONFIRMATIONS + 1)
    assert.deepEqual(await wd.check(), [])
    // 停机：0 号一小时后就归集；1 号全程滞留 12.5 小时后才离开
    await fund(world, held, 1)
    await world.jump(1, 2)
    await clear(world, held, 0)
    await world.mine(40)
    await world.jump(13.6, 2)
    await clear(world, held, 1)
    await fund(world, held, 0)
    await world.mine(40)
    const alerts = await wd.check()
    assert.deepEqual(levels(alerts), [[1, 'breach']])
    assert.ok(alerts[0]!.hours > 12 && alerts[0]!.hours < 13)
    assert.deepEqual(await wd.check(), [], '同一段只报一次')
  })

  test(`R38 自我红队（${held}）：归集所在的区块被重组，归集在 9 小时线之后才重新上链，两次轮询之间余额已清零，仍要补报`, async (t) => {
    const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
    const { env } = world
    const wd = watching(t, world, held)
    await world.jump(0, 2)
    await fund(world, held)
    await world.mine(CONFIRMATIONS + 1)
    assert.deepEqual(await wd.check(), [])
    await world.jump(8.9, 2)
    const before = await env.chain.snapshot()
    await clear(world, held)
    await world.mine(1)
    assert.deepEqual(await wd.check(), [], '归集赶在告警线之前上链')
    await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
    await env.chain.revert({ id: before })
    await world.jump(9.1, 2)
    await env.chain.request({ method: 'anvil_impersonateAccount', params: [world.users[0]!.address] } as never)
    if (held === 'usd') {
      await env.chain.setBalance({ address: world.users[0]!.address, value: parseEther('0.01') })
      await env.chain.request({ method: 'eth_sendTransaction', params: [{
        from: world.users[0]!.address, to: env.usd, gas: '0x30000', maxFeePerGas: '0x2540be400', maxPriorityFeePerGas: '0x3b9aca00',
        data: encodeFunctionData({ abi: parseAbi(['function transfer(address,uint256) returns (bool)']), functionName: 'transfer', args: [env.cold.address, USD('200')] }),
      }] } as never)
    } else {
      await env.chain.request({ method: 'eth_sendTransaction', params: [{
        from: world.users[0]!.address, to: env.cold.address, value: numberToHex(parseEther('0.19')), gas: '0x5208', maxFeePerGas: '0x2540be400', maxPriorityFeePerGas: '0x3b9aca00',
      }] } as never)
    }
    await world.mine(3)
    assert.deepEqual(levels(await wd.check()), [[0, 'at-risk']])
  })
}

test('R38-L3-2：深重组孤立旧充值后，新分叉上刚到的充值不沿用旧计时', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const wd = watching(t, world, 'usd')
  await world.jump(0, 2)
  await world.mine(2)
  const empty = await env.chain.snapshot()
  await fund(world, 'usd')
  await world.mine(5)
  assert.deepEqual(await wd.check(), [])
  await env.chain.revert({ id: empty })
  await world.jump(12.5, 2)
  await fund(world, 'usd')
  await world.mine(1)
  assert.deepEqual(await wd.check(), [])
  await world.jump(22, 2)
  assert.deepEqual(levels(await wd.check()), [[0, 'at-risk']], '从新充值起算')
})

test('R38-L3-2：一个账户一直读不出来，不影响其他账户逐块推进，滞留 13 小时后离开的照样报违约', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  let down = false
  const dead = world.users[0]!.address.toLowerCase().slice(2)
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks)
      if (down && raw.toString().toLowerCase().includes(dead)) return void res.writeHead(503).end()
      httpRequest(env.rpcUrl, { method: 'POST', headers: req.headers }, (r) => r.pipe(res.writeHead(r.statusCode!, r.headers))).on('error', () => res.destroy()).end(raw)
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => { proxy.closeAllConnections(); proxy.close() })
  for (const held of HELD) {
    down = false
    const wd = watching(t, world, held, `wd-blind-${held}.db`, `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`)
    const from = held === 'usd' ? 0 : 20
    await world.jump(from, 2)
    await wd.check()
    down = true
    await fund(world, held, 1)
    await world.mine(CONFIRMATIONS + 1)
    assert.deepEqual(await wd.check(), [])
    const p = held === 'usd' ? relay(world, 1, { amount: USD('200').toString() }) : nativeSweep(world, 1, { amount: parseEther('0.2').toString() })
    // 授权只有一小时有效：先跳到离开之前再签。原生币没有这个限制，从充值到离开之间一个区块都没有
    if (held === 'usd') await world.jump(from + 12.9, 2)
    const { raw } = await env.signer.propose(p)
    await env.chain.setNextBlockTimestamp({ timestamp: BigInt(world.start + (from + 13) * 3600) })
    await broadcast(world, raw)
    await world.mine(1)
    const alerts = await wd.check()
    assert.deepEqual(levels(alerts), [[1, 'breach']], held)
    await world.mine(CONFIRMATIONS)
    await env.signer.settle(p.id)
  }
})

test('R38 自我红队：非 archive 节点读不到旧起点时，浅重组沿用原计时，不提前误报也不清零', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  let kept: bigint | null = null
  const url = await proxied(t, env, async (body) => {
    const at = kept !== null && ['eth_call', 'eth_getCode', 'eth_getBalance', 'eth_getTransactionCount'].includes(body.method)
      ? await heightOf(env.chain, body.params?.[1]) : null
    return at !== null && at < (await env.chain.getBlockNumber()) - kept! ? { error: { code: -32000, message: 'missing trie node' } } : undefined
  })
  const wd = watching(t, world, 'usd', 'wd-pruned.db', url)
  await world.jump(0, 2)
  await fund(world, 'usd')
  await world.mine(CONFIRMATIONS)
  assert.deepEqual(await wd.check(), [])
  await world.jump(5, 2)
  await world.mine(60)
  kept = 32n
  assert.deepEqual(await wd.check(), [])
  const tip = await env.chain.snapshot()
  await world.mine(1)
  assert.deepEqual(await wd.check(), [])
  await env.chain.revert({ id: tip })
  await world.jump(5.1, 2)
  await world.mine(1)
  assert.deepEqual(await wd.check(), [], '起点早已裁剪，一次浅重组不是告警的理由')
  await world.jump(9.1, 2)
  assert.deepEqual(levels(await wd.check()), [[0, 'at-risk']], '仍从最初的充值起算')
})

test('R38 自我红队：外人冒充充值地址发假的转出日志，不能把滞留计时清零；旧版状态库没有进度表也能接着计时', async (t) => {
  const world = await createWorld(t, { users: 1, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const { abi, runtime } = compileSolidity(NOISY_SOL, 'Noisy')
  await env.chain.setCode({ address: env.usd, bytecode: runtime })
  await world.jump(0, 2)
  await fund(world, 'usd')
  await world.mine(CONFIRMATIONS)
  const since = Number((await env.chain.getBlock({ blockNumber: (await env.chain.getBlockNumber()) - 2n })).timestamp)
  const legacy = new DatabaseSync(join(env.paths.dir, 'wd-r38.db'))
  legacy.exec('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT; CREATE TABLE watch (idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (idx, asset)) STRICT;')
  legacy.prepare('INSERT INTO watch (idx, asset, since) VALUES (?, ?, ?)').run(0, env.usd, since)
  legacy.close()
  const wd = watching(t, world, 'usd')
  for (const hour of [3, 6, 9.1]) {
    await env.chain.writeContract({
      address: env.usd, abi, functionName: 'fake', args: [world.users[0]!.address, env.cold.address, USD('200')], gas: 100_000n, maxFeePerGas: parseGwei('10'), maxPriorityFeePerGas: parseGwei('1'),
    } as never)
    await world.jump(hour, 2)
    assert.deepEqual(levels(await wd.check()), hour > 9 ? [[0, 'at-risk']] : [])
  }
})

/** 转发到真实节点的代理；answer 返回对象时直接以它作答。 */
async function proxied(t: TestContext, env: World['env'], answer: (body: { method: string; params?: unknown[] }) => Promise<object | undefined>): Promise<string> {
  const node = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { id: unknown; method: string; params?: unknown[] }
    const own = await answer(body)
    const reply = own ? JSON.stringify({ jsonrpc: '2.0', id: body.id, ...own })
      : await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).text()
    res.writeHead(200, { 'content-type': 'application/json' }).end(reply)
  })
  t.after(node.close)
  return node.url
}

// ---- R43：看到资金之前余额就读不出来 ----

for (const when of ['充值之前', '充值之后、下一次轮询之前'] as const) for (const primed of [true, false]) {
  test(`R43-02：代币在${when}就读不出余额（${primed ? '此前核对过' : '首次启动'}），9 小时仍要告警；恢复可读后按真实时长判断`, async (t) => {
    const env = await setup(t)
    const [funded, empty] = [env.user('u0'), env.user('u1')]
    const watchdog = new SlaWatchdog(connect(env.rpcUrl), {
      addresses: [funded, empty], assets: [{ asset: env.plain, symbol: 'PLAIN', threshold: PLAIN('100') }],
    }, join(env.paths.dir, 'wd-r43.db'))
    t.after(() => watchdog.close())
    if (primed) assert.deepEqual(await watchdog.check(), [])
    const mode = (m: number) => env.call(env.plain, 'setMode', [m])
    if (when === '充值之前') await mode(Mode.BalanceReverts)
    await env.call(env.plain, 'mint', [funded.address, PLAIN('200')])
    if (when !== '充值之前') await mode(Mode.BalanceReverts)
    const after = async (hours: number) => {
      await env.chain.increaseTime({ seconds: Math.round(hours * 3600) })
      await env.mine(1)
      return levels(await watchdog.check())
    }
    assert.deepEqual(await after(0.1), [])
    assert.deepEqual(await after(8.5), [], '不到告警线不提前报')
    // 余额无从得知，空地址也一并从严告警；证实不了的不报违约，也不重复报
    assert.deepEqual((await after(0.8)).sort(), [[0, 'at-risk'], [1, 'at-risk']])
    assert.deepEqual(await after(4), [])
    await mode(Mode.Normal)
    const back = await after(0.1)
    assert.ok(back.every(([index]) => index === 0), '恢复后查明从未有过资金，不再告警')
    const breaches = [...back, ...await after(12.1)].filter(([, level]) => level === 'breach')
    assert.deepEqual(breaches, [[0, 'breach']], '真实滞留超过 H，恰好报一次违约')
  })
}

test('R43-02：余额读不出来时起算的时刻只是猜测，恢复可读后违约从真正的起点算，不把期间换过的两批资金连成一段', async (t) => {
  const env = await setup(t)
  const user = env.user('u0')
  const watchdog = new SlaWatchdog(connect(env.rpcUrl), {
    addresses: [user], assets: [{ asset: env.plain, symbol: 'PLAIN', threshold: PLAIN('100') }],
  }, join(env.paths.dir, 'wd-r43.db'))
  t.after(() => watchdog.close())
  await env.send(user.address, parseEther('0.1'))
  await env.chain.impersonateAccount({ address: user.address })
  const later = (hours: number) => env.chain.increaseTime({ seconds: hours * 3600 })
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  assert.deepEqual(await watchdog.check(), [])
  await later(4)
  await env.wait(await env.chain.sendTransaction({
    account: user.address, to: env.plain, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, PLAIN('200')] }), gas: 100_000n,
  }))
  await later(1)
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  const since = Number((await env.chain.getBlock()).timestamp)
  await env.call(env.plain, 'setMode', [Mode.Normal])
  // 出块很快的链：猜测的起点已在回溯窗口之外
  await env.chain.mine({ blocks: 50_010, interval: 1 })
  const alerts = await watchdog.check()
  assert.deepEqual(levels(alerts), [[0, 'breach']])
  assert.ok(alerts[0]!.at - alerts[0]!.hours * 3600 >= since - 1, `违约起点早了 ${(since - alerts[0]!.at) / 3600 + alerts[0]!.hours} 小时`)
})

test('R45-03：确知的起点恰与上次不足 T 的时刻同一秒，也不能当成猜测：恢复可读后滞留满 12 小时照样报违约', async (t) => {
  const env = await setup(t)
  const user = env.user('u0')
  const watchdog = new SlaWatchdog(connect(env.rpcUrl), {
    addresses: [user], assets: [{ asset: env.plain, symbol: 'PLAIN', threshold: PLAIN('100') }],
  }, join(env.paths.dir, 'wd-r45.db'))
  t.after(() => watchdog.close())
  assert.deepEqual(await watchdog.check(), [])
  const { timestamp } = await env.chain.getBlock()
  const same = async (fn: string, args: unknown[]) => {
    await env.chain.setNextBlockTimestamp({ timestamp })
    await env.call(env.plain, fn, args)
  }
  await same('setMode', [Mode.BalanceReverts])
  await same('mint', [user.address, PLAIN('200')])
  assert.deepEqual(await watchdog.check(), [])
  await same('setMode', [Mode.Normal])
  assert.equal((await env.chain.getBlock()).timestamp, timestamp, '前提：全部在同一秒')
  const after = async (hours: number) => {
    await env.chain.increaseTime({ seconds: hours * 3600 })
    await env.mine(1)
    return levels(await watchdog.check())
  }
  assert.deepEqual(await after(1), [])
  assert.deepEqual(await after(9), [[0, 'at-risk']])
  assert.deepEqual(await after(3), [[0, 'breach']])
})

test('R45-03（反例 A）：原生 ETH + 非 archive 裁剪节点 + 首次轮询瞬态历史错，恢复后连续滞留过 12h 必报 breach，不卡在 level=1', async (t) => {
  const env = await setup(t, { authorize: false })
  const user = env.user('u0')
  let oldest: bigint | null = null
  let failHist = false
  const proxyUrl = await proxied(t, env, async (body) => {
    if (!['eth_getBalance', 'eth_getTransactionCount'].includes(body.method)) return
    const at = await heightOf(env.chain, body.params?.[1])
    if (at === null) return
    const head = await env.chain.getBlockNumber()
    if (failHist && at < head) return { error: { code: -32002, message: 'resource unavailable' } }
    if (oldest !== null && at < oldest) return { error: { code: -32000, message: 'missing trie node (pruned)' } }
  })
  const watchdog = new SlaWatchdog(connect(proxyUrl), {
    addresses: [user], assets: [{ asset: 'native', symbol: 'ETH', threshold: parseEther('0.03') }],
  }, join(env.paths.dir, 'wd-r45-03a.db'))
  t.after(() => watchdog.close())

  await env.send(user.address, parseEther('0.5'))
  await env.chain.mine({ blocks: 15, interval: 1 })
  oldest = (await env.chain.getBlockNumber()) - 5n
  failHist = true
  // 首次轮询遇瞬态历史错 -> 写入 guessed=1 的初始猜测计时，anchor 仍为空
  assert.deepEqual(await watchdog.check(), [])

  // 瞬态错恢复，仍为非 archive 裁剪节点：下一轮证实滞留并清除 guessed
  failHist = false
  await env.chain.increaseTime({ seconds: 600 })
  await env.mine(1)
  assert.deepEqual(await watchdog.check(), [])

  await env.chain.increaseTime({ seconds: 9.5 * 3600 })
  await env.mine(1)
  assert.deepEqual(levels(await watchdog.check()), [[0, 'at-risk']])

  await env.chain.increaseTime({ seconds: 3 * 3600 })
  await env.mine(1)
  assert.deepEqual(levels(await watchdog.check()), [[0, 'breach']], '连续滞留超过 12h 必须升级 breach，绝不永久卡在 level=1')
})

test('R45-03（反例 C）：滚动裁剪节点裁剪线前移后，已证实的 since 绝不向后抹除，13.5h 如期报 breach', async (t) => {
  const env = await setup(t, { authorize: false })
  const user = env.user('u0')
  let keep: bigint | null = null
  let failHist = false
  const proxyUrl = await proxied(t, env, async (body) => {
    if (!['eth_getBalance', 'eth_getTransactionCount'].includes(body.method)) return
    const at = await heightOf(env.chain, body.params?.[1])
    if (at === null) return
    const head = await env.chain.getBlockNumber()
    if (failHist && at < head) return { error: { code: -32002, message: 'resource unavailable' } }
    if (keep !== null && at < head - keep) return { error: { code: -32000, message: 'missing trie node (pruned)' } }
  })
  const dbPath = join(env.paths.dir, 'wd-r45-03c.db')
  const watchdog = new SlaWatchdog(connect(proxyUrl), {
    addresses: [user], assets: [{ asset: 'native', symbol: 'ETH', threshold: parseEther('0.03') }],
  }, dbPath)
  t.after(() => watchdog.close())
  const db = new DatabaseSync(dbPath)
  t.after(() => db.close())
  const readSince = () => Number(db.prepare('SELECT since FROM watch WHERE idx = 0').get()!.since)

  await env.send(user.address, parseEther('0.5'))
  await env.chain.mine({ blocks: 10, interval: 1 })
  keep = 5n
  failHist = true
  assert.deepEqual(await watchdog.check(), [])

  // 恢复后在裁剪窗口内证实滞留起点，guessed 归零
  failHist = false
  await env.chain.increaseTime({ seconds: 60 })
  await env.mine(1)
  assert.deepEqual(await watchdog.check(), [])
  const confirmedSince = readSince()
  assert.equal(Number(db.prepare('SELECT guessed FROM watch WHERE idx = 0').get()!.guessed), 0)

  // 滚动裁剪线连续前移越过上次 anchor：已证实的 since 绝不得被向后抹除
  const raised: [number, string][] = []
  for (const deltaHours of [4.5, 4.0, 5.0]) {
    await env.chain.increaseTime({ seconds: Math.round(deltaHours * 3600) })
    await env.chain.mine({ blocks: 10, interval: 1 })
    raised.push(...(levels(await watchdog.check()) as [number, string][]))
    assert.equal(readSince(), confirmedSince, '滚动裁剪后已证实的 since 不得向后漂移')
  }
  assert.ok(raised.some(([, level]) => level === 'breach'), `13.5h 后必须如期报出 breach，实际 ${JSON.stringify(raised)}`)
})

test('R45-04：限页 RPC（上限 20 笔日志）遇 20 个日志洪泛区块不永久卡死游标；停机滞留 13h 后转出必告警，第二批新资金滞留 25h 再次告警', async (t) => {
  const env = await setup(t, { authorize: false })
  const { abi, runtime } = compileSolidity(`pragma solidity ^0.8.20;
contract FloodToken {
    mapping(address => uint256) public balanceOf;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v; balanceOf[to] += v; emit Transfer(msg.sender, to, v); return true;
    }
    function spam(address who, uint256 n) external { for (uint256 i; i < n; i++) emit Transfer(who, who, 0); }
}`, 'FloodToken')
  await env.chain.setCode({ address: env.usd, bytecode: runtime })
  const user = env.user('u0')
  await env.send(user.address, parseEther('0.1'))
  await env.chain.impersonateAccount({ address: user.address })

  let logCalls = 0
  const proxyUrl = await proxied(t, env, async (body) => {
    if (body.method !== 'eth_getLogs') return
    logCalls++
    const logs = await env.chain.request({ method: 'eth_getLogs', params: body.params } as never) as unknown[]
    return logs.length > 20 ? { error: { code: -32005, message: 'query returned more than 20 results' } } : { result: logs }
  })
  const dbPath = join(env.paths.dir, 'wd-r45-04.db')
  const watchdog = new SlaWatchdog(connect(proxyUrl), {
    addresses: [user], assets: [{ asset: env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, dbPath)
  t.after(() => watchdog.close())

  // 场景 1：第一批入账 -> 停机期间累积 20 个超限日志洪泛区块，滞留 13h 后转出
  await env.call(env.usd, 'mint', [user.address, USD('200')], 0n, abi)
  assert.deepEqual(await watchdog.check(), [])
  for (let i = 0; i < 20; i++) {
    await env.chain.increaseTime({ seconds: 1800 })
    await env.call(env.usd, 'spam', [user.address, 25n], 0n, abi)
  }
  await env.chain.increaseTime({ seconds: 3 * 3600 })
  await env.wait(await env.chain.sendTransaction({
    account: user.address, to: env.usd, gas: 100_000n,
    data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, USD('200')] }),
  }))
  await env.mine(1)
  const headAfterExit = Number(await env.chain.getBlockNumber())

  logCalls = 0
  const alerts1 = await watchdog.check()
  assert.ok(alerts1.length >= 1, '场景 1：停机 13h 后转出叠加 20 块日志洪泛必须发出告警，绝不 0 告警')
  assert.ok(logCalls < 120, `日志查询次数应当有界（O(1)），实际 ${logCalls}`)
  const db = new DatabaseSync(dbPath)
  t.after(() => db.close())
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM watch').get()!.n, 0, '资金已转出，推进游标后必须清除旧 watch 与 level')
  assert.equal(Number(db.prepare('SELECT block FROM anchor WHERE idx = 0').get()!.block), headAfterExit, '游标必须推进到 head，不得永久卡死')

  // 场景 2：转出后第二批新资金再滞留 9.5h 与 25h -> 必再次发出 at-risk 与 breach 告警（不卡在旧 level=1）
  await env.call(env.usd, 'mint', [user.address, USD('200')], 0n, abi)
  await env.chain.increaseTime({ seconds: 9.5 * 3600 })
  await env.mine(1)
  assert.deepEqual(levels(await watchdog.check()), [[0, 'at-risk']], '场景 2：旧 watch 与 level 已清除，第二批滞留 9.5h 必重新发出 at-risk')
  await env.chain.increaseTime({ seconds: 15.5 * 3600 })
  await env.mine(1)
  assert.deepEqual(levels(await watchdog.check()), [[0, 'breach']], '场景 2：第二批新资金滞留 25h 必须升级发出 breach 告警')
})

// ---- R47：日志洪泛、无日志离场与读不出余额 ----

/** 谁都能替任何地址发起零额 transferFrom：一块 25 条付给它自己的日志，转入与转出两头的查询都超过限页节点 20 条的上限。 */
const SPAMMER_SOL = `pragma solidity ^0.8.20;
interface Token { function transferFrom(address from, address to, uint256 value) external returns (bool); }
contract Spammer {
    function flood(address token, address victim) external { for (uint256 i; i < 25; i++) Token(token).transferFrom(victim, victim, 0); }
}`

/** 负向 rebase 不留日志，其余是标准 ERC-20。 */
const REBASE_SOL = `pragma solidity ^0.8.20;
contract Rebase {
    uint256 multiplier = 1e18;
    mapping(address => uint256) shares;
    mapping(address => mapping(address => uint256)) public allowance;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) public view returns (uint256) { return shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 v) external { shares[to] += v * 1e18 / multiplier; emit Transfer(address(0), to, v); }
    function rebase(uint256 n, uint256 d) external { multiplier = multiplier * n / d; }
    function transfer(address to, uint256 v) external returns (bool) { return move(msg.sender, to, v); }
    function transferFrom(address from, address to, uint256 v) external returns (bool) { allowance[from][msg.sender] -= v; return move(from, to, v); }
    function move(address from, address to, uint256 v) internal returns (bool) {
        uint256 s = v * 1e18 / multiplier;
        shares[from] -= s;
        shares[to] += s;
        emit Transfer(from, to, v);
        return true;
    }
}`

/**
 * 一个账户、一种资产的 R47 场景：限页节点一次日志查询超过 20 条就拒绝（Alchemy 的报法，viem 不重试），
 * pruned 之前的状态已被裁剪。at(h) 让下一个区块落在 t0 之后 h 小时。
 */
async function r47(t: TestContext, { asset, threshold }: { asset?: 'rebase'; threshold: bigint }) {
  const env = await setup(t, { authorize: false })
  const deploy = async (source: string, name: string) => {
    const { abi, bytecode } = compileSolidity(source, name)
    return { abi, address: (await env.wait(await env.chain.deployContract({ abi, bytecode } as never))).contractAddress! }
  }
  const spammer = await deploy(SPAMMER_SOL, 'Spammer')
  const token = asset === 'rebase' ? await deploy(REBASE_SOL, 'Rebase') : { abi: tokenAbi, address: env.usd }
  const user = env.user('u0')
  await env.send(user.address, parseEther('0.2'))
  await env.chain.impersonateAccount({ address: user.address })
  const s = { pruned: null as (() => Promise<bigint | null>) | null }
  const url = await proxied(t, env, async (body) => {
    if (body.method === 'eth_getLogs') {
      const logs = await env.chain.request({ method: 'eth_getLogs', params: body.params } as never) as unknown[]
      return logs.length > 20 ? { error: { code: -32602, message: 'Log response size exceeded' } } : { result: logs }
    }
    const oldest = await s.pruned?.()
    if (oldest != null && ['eth_call', 'eth_getCode'].includes(body.method)) {
      const height = await heightOf(env.chain, body.params?.[1])
      if (height !== null && height < oldest) return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    }
  })
  const watchdog = new SlaWatchdog(connect(url), {
    addresses: [user], assets: [{ asset: token.address, symbol: 'TKN', threshold }],
  }, join(env.paths.dir, 'wd-r47.db'))
  t.after(() => watchdog.close())
  const t0 = Number((await env.chain.getBlock()).timestamp) + 60
  const at = (hours: number) => env.chain.setNextBlockTimestamp({ timestamp: BigInt(t0 + Math.round(hours * 3600)) })
  const call = (fn: string, ...args: unknown[]) => env.call(token.address, fn, args, 0n, token.abi)
  return {
    env, s, watchdog, at, call,
    /** h 小时起每 10 秒一块，共 n 块零额转出日志。 */
    async flood(hours: number, n = 17) {
      for (let i = 0; i < n; i++) {
        await env.chain.setNextBlockTimestamp({ timestamp: BigInt(t0 + Math.round(hours * 3600) + i * 10) })
        await env.call(spammer.address, 'flood', [token.address, user.address], 0n, spammer.abi)
      }
    },
    async mint(hours: number, amount: bigint) {
      await at(hours)
      await call('mint', user.address, amount)
    },
    async send(hours: number, amount: bigint) {
      await at(hours)
      await env.wait(await env.chain.sendTransaction({
        account: user.address, to: token.address, gas: 100_000n,
        data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, amount] }),
      }))
    },
    async poll(hours: number) {
      await at(hours)
      await env.mine(1)
      return levels(await watchdog.check())
    },
  }
}

for (const leaves of [14.5, 15.1]) {
  test(`R47-02（R46-L3-CE1${leaves < 15 ? 'a' : 'b'}）：已报过警的一段被浅重组改写，一轮里又先后有两段读不到，第二批资金滞留 13 小时${leaves < 15 ? '后离开' : '仍未离开'}，照样告警`, async (t) => {
    const w = await r47(t, { threshold: USD('100') })
    let oldest: bigint | null = null
    w.s.pruned = async () => oldest
    const fork = await w.env.chain.snapshot()
    await w.mint(0, USD('200'))
    await w.flood(0, 1)
    oldest = await w.env.chain.getBlockNumber()
    assert.deepEqual(levels(await w.watchdog.check()), [[0, 'at-risk']], '前提：起点读不到，建档即按无法证实告警，计时恰在上次核对的时刻')

    await w.env.chain.revert({ id: fork })
    await w.mint(0, USD('200'))
    await w.flood(1 / 3600, 1)
    await w.send(1, USD('200'))
    await w.mint(1.5, USD('200'))
    if (leaves < 15) await w.send(leaves, USD('200'))
    await w.at(14.6)
    await w.env.mine(1)
    oldest = await w.env.chain.getBlockNumber()
    await w.flood(14.7)
    const raised = await w.poll(15)
    if (leaves > 15) {
      await w.send(leaves, USD('200'))
      raised.push(...await w.poll(15.2))
    }
    assert.ok(raised.length > 0, '第二批资金滞留 13 小时，前一次读不到时另算的结论不能被后一次改回去')
  })
}

for (const after of ['离开', '一直不走，每 10 小时再灌一次'] as const) {
  test(`R47-03（R46-L3-CE2${after === '离开' ? 'a' : ''}）：archive 节点上前 12.6 小时已逐块核清，尾部 17 块零额日志洪泛造出的盲区抹不掉已证实的违约；资金随后${after}`, async (t) => {
    const w = await r47(t, { threshold: USD('100') })
    await w.mint(0, USD('200'))
    assert.deepEqual(levels(await w.watchdog.check()), [])
    assert.deepEqual(await w.poll(9.5), [[0, 'at-risk']])
    await w.flood(12.6)
    const raised = await w.poll(13)
    assert.deepEqual(raised.filter(([, level]) => level === 'breach'), [[0, 'breach']], '盲区之前已证实滞留 12.6 小时')
    if (after === '离开') {
      await w.send(13.1, USD('200'))
      raised.push(...await w.poll(13.2))
    } else {
      for (const hours of [23, 33, 36]) {
        await w.flood(hours - 0.4)
        raised.push(...await w.poll(hours))
      }
    }
    assert.equal(raised.filter(([, level]) => level === 'breach').length, 1, '违约恰好报一次')
  })
}

for (const cause of ['日志洪泛', '节点裁剪'] as const) {
  test(`R47-04（R46-L3-CE3${cause === '日志洪泛' ? 'a' : 'b'}）：${cause}让起点只剩最早的可能，13 小时后负向 rebase 不留日志就离开，照样告警`, async (t) => {
    const w = await r47(t, { asset: 'rebase', threshold: parseEther('100') })
    await w.mint(0, parseEther('200'))
    assert.deepEqual(levels(await w.watchdog.check()), [])
    if (cause === '日志洪泛') await w.flood(8)
    else {
      // 静默的小幅 rebase 让日志推算与上次读到的余额对不上，那一笔转出所在的状态又已被裁剪
      await w.at(7.5)
      await w.call('rebase', 99n, 100n)
      await w.send(7.6, 1n)
      await w.env.mine(10)
      w.s.pruned = async () => (await w.env.chain.getBlockNumber()) - 2n
    }
    assert.deepEqual(await w.poll(8.1), [], '前提：不到告警线')
    await w.at(13)
    await w.call('rebase', 1n, 4n)
    assert.notDeepEqual(await w.poll(13.1), [], '资金滞留了 13 小时，只是起点证实不了')
  })
}

test('R47-05（R46-L3-CE4）：首次核对时亲眼读到资金、只是日志一时查不了，此后余额永远读不出来，仍从看到的那一刻起算，12 小时升级违约（INV-12）', async (t) => {
  const env = await setup(t, { authorize: false })
  const user = env.user('u0')
  await env.call(env.plain, 'mint', [user.address, PLAIN('200')])
  let down = true
  const url = await proxied(t, env, async (body) => (down && body.method === 'eth_getLogs' ? { error: { code: -32002, message: 'resource unavailable' } } : undefined))
  const watchdog = new SlaWatchdog(connect(url), {
    addresses: [user], assets: [{ asset: env.plain, symbol: 'PLAIN', threshold: PLAIN('100') }],
  }, join(env.paths.dir, 'wd-r47-05.db'))
  t.after(() => watchdog.close())
  assert.deepEqual(await watchdog.check(), [])
  down = false
  await env.chain.increaseTime({ seconds: 1800 })
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  const after = async (hours: number) => {
    await env.chain.increaseTime({ seconds: hours * 3600 })
    await env.mine(1)
    return levels(await watchdog.check())
  }
  assert.deepEqual(await after(9), [[0, 'at-risk']])
  assert.deepEqual(await after(3.5), [[0, 'breach']])
})

test('R47-05：旧版状态库补上 guessed 列时，起点恰与 notBefore 相同的计时只可能是猜测，按猜测迁移，不会对空地址误报违约', async (t) => {
  const env = await setup(t, { authorize: false })
  const path = join(env.paths.dir, 'wd-r44.db')
  const old = new DatabaseSync(path)
  old.exec(`CREATE TABLE watch (
    idx INTEGER NOT NULL, asset TEXT NOT NULL, since INTEGER NOT NULL, level INTEGER NOT NULL DEFAULT 0, pruned INTEGER NOT NULL DEFAULT 0, not_before INTEGER, PRIMARY KEY (idx, asset)
  ) STRICT`)
  old.prepare('INSERT INTO watch VALUES (0, ?, 100, 1, 1, 100), (1, ?, 200, 1, 1, 150), (2, ?, 300, 1, 0, 300)').run(env.plain, env.plain, env.plain)
  old.close()
  new SlaWatchdog(connect(env.rpcUrl), { addresses: [], assets: [] }, path).close()
  const migrated = new DatabaseSync(path, { readOnly: true })
  t.after(() => migrated.close())
  assert.deepEqual(migrated.prepare('SELECT idx, guessed FROM watch ORDER BY idx').all().map((r) => [r.idx, r.guessed]), [[0, 1], [1, 0], [2, 0]])
})
