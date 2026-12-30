import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { type AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import { encodeFunctionData, parseEther, parseGwei, type Hex } from 'viem'
import { connect } from '../../src/shared/chain.ts'
import { type Proposal } from '../../src/shared/protocol.ts'
import { audit, missedAlerts } from '../../src/sim/audit.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { CONFIRMATIONS, setup, tokenAbi } from '../harness.ts'
import { broadcast, createWorld, PLAIN, relay, USD } from './support.ts'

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
