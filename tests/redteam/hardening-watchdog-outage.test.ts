import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, parseAbi, parseEther, parseGwei, type Address } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { connect } from '../../src/shared/chain.ts'
import { SlaWatchdog } from '../../src/watchdog/watchdog.ts'
import { setup, type Env } from '../harness.ts'
import { compileSolidity, NOISY_SOL, rpcProxy } from './hardening-helpers.ts'
import { PLAIN, USD } from './support.ts'
import { brief, inflatedLogs, watched } from './watched.ts'

// ---- T 改过，或状态库是撕裂的：以上次核对时的实际余额为准 ----

test('R41-W2：T 调低之后才核对，停机期间已归集的 13 小时滞留照样报出违约', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  await w.idle(8)
  const high = w.open({ threshold: USD('500') })
  assert.deepEqual(await high.check(), [])
  high.close()
  await w.sweep(13)
  assert.deepEqual(brief(await w.open({ threshold: USD('100') }).check(), w.env.usd), [['breach', 13]])
})

for (const cause of ['T 调低', '计时丢失、进度仍在'] as const) {
  test(`R41-W2（${cause}，状态已裁剪）：资金仍在滞留时，起点由日志推算到第一笔充值，不会从最早读得到的区块重新算起`, async (t) => {
    const w = await watched(t)
    await w.deposit(0)
    await w.idle(8)
    const before = w.open(cause === 'T 调低' ? { threshold: USD('500') } : {})
    assert.deepEqual(await before.check(), [])
    before.close()
    if (cause !== 'T 调低') w.db('DELETE FROM watch')
    await w.idle(8.5)
    await w.env.mine(25)
    await w.idle(13)
    w.state.keep = 20n
    assert.deepEqual(brief(await w.open().check(), w.env.usd), [['breach', 13]])
  })
}

test('R41-W2：T 调高之后，按旧 T 计的时不能算在新 T 头上；真正达到新 T 起才重新计时', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  const low = w.open()
  assert.deepEqual(await low.check(), [])
  low.close()
  await w.idle(12.5)
  await w.deposit(12.6)
  await w.deposit(12.7)
  const high = w.open({ threshold: USD('500') })
  assert.deepEqual(brief(await high.check(), w.env.usd), [])
  await w.idle(21.8)
  assert.deepEqual(brief(await high.check(), w.env.usd), [['at-risk', 9]])
  await w.idle(25)
  assert.deepEqual(brief(await high.check(), w.env.usd), [['breach', 12]])
})

test('R41-W2：旧版本状态库没有记下余额，计时又丢失、当时的余额也读不到时，不会当作余额不足 T 而略过', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])
  w.db('DELETE FROM watch')
  w.db('UPDATE anchor SET balance = NULL, threshold = NULL')
  await w.idle(13)
  await w.env.mine(5)
  await w.sweepNative(13.1)
  await w.env.mine(25)
  w.state.keep = 5n
  assert.ok(brief(await wd.check(), 'native').some(([level]) => level === 'at-risk'))
})

// ---- 停机超过回溯窗口 ----

test('R41-W4：停机跨过 50,000 个区块之后，读不全的起点仍保持「无法证实」，按最早的可能报出 at-risk', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  const wd = w.open()
  await w.idle(0.1)
  assert.deepEqual(await wd.check(), [])
  await w.sweepNative(0.2)
  await w.depositNative(0.3)
  await w.env.mine(20)
  await w.idle(5)
  w.state.keep = 0n
  assert.deepEqual(await wd.check(), [])
  const [before] = w.query(`SELECT * FROM watch WHERE asset = 'native'`)
  assert.equal(before!.pruned, 1)

  w.state.keep = null
  await w.env.chain.mine({ blocks: 50_010 })
  await w.idle(8.5)
  w.state.keep = 20n
  assert.deepEqual(brief(await wd.check(), 'native'), [])
  const [after] = w.query(`SELECT * FROM watch WHERE asset = 'native'`)
  assert.deepEqual([after!.pruned, after!.not_before], [1, before!.not_before])
  await w.idle(10)
  assert.deepEqual(brief(await wd.check(), 'native').map(([level]) => level), ['at-risk'])
})

test('R41-W4：T 调低又停机跨过 50,000 个区块，起点不会落到归集之后，13 小时的违约照样报出', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  const high = w.open({ threshold: USD('500') })
  assert.deepEqual(await high.check(), [])
  high.close()
  await w.sweep(13)
  await w.env.chain.mine({ blocks: 50_010 })
  await w.idle(13.5)
  assert.deepEqual(brief(await w.open().check(), w.env.usd), [['breach', 13]])
})

// Anvil 自己也只留最近约一千个区块的状态，停机 50,010 个区块之后离开的时刻就证实不了
for (const [blocks, expected] of [[10, [['breach', 13]]], [50_010, [['at-risk', 14]]]] as const) {
  test(`R41-W4：代币没留下日志就离开，停机 ${blocks} 个区块之后仍从上次核对的区块找起，${blocks > 1_000 ? '状态读不到就按无法证实告警' : '报出 13 小时的违约'}`, async (t) => {
    const w = await watched(t)
    const { abi, runtime } = compileSolidity(NOISY_SOL, 'Noisy')
    await w.env.chain.setCode({ address: w.env.usd, bytecode: runtime })
    await w.deposit(0)
    const wd = w.open()
    assert.deepEqual(await wd.check(), [])
    await w.at(13)
    await w.env.call(w.env.usd, 'drain', [w.address, USD('200')], 0n, abi)
    await w.env.chain.mine({ blocks })
    await w.idle(13.5)
    assert.deepEqual(brief(await wd.check(), w.env.usd), expected)
  })
}

// ---- 重组与裁剪叠加 ----

test('R41-W3：上次核对的区块被重组，归集又恰在最早读得到的区块、日志推算不了时，按无法证实报 at-risk，不会悄悄略过', async (t) => {
  const w = await watched(t)
  const fork = await w.env.chain.snapshot()
  await w.deposit(0)
  await w.sweep(0.5)
  await w.env.mine(15)
  await w.idle(13.5)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])

  await w.env.chain.revert({ id: fork })
  await w.deposit(0.5)
  await w.env.mine(3)
  await w.sweep(13.5)
  const exit = await w.env.chain.getBlockNumber()
  await w.env.mine(15)
  await w.idle(14)
  const lying = await rpcProxy(t, w.env, async (method, params) => {
    if (method === 'eth_getLogs') return inflatedLogs(w.env, method, params)
    if (['eth_call', 'eth_getCode'].includes(method) && typeof params[1] === 'string' && params[1].startsWith('0x') && BigInt(params[1]) < exit) {
      return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    }
  })
  wd.close()
  assert.deepEqual(brief(await w.open({ rpcUrl: lying }).check(), w.env.usd).map(([level]) => level), ['at-risk'])
})

test('R41-W5：旧版本状态库只有计时、没有进度，充值又被重组推迟：不会谎称刚到账的资金已违约，也不会崩溃', async (t) => {
  const w = await watched(t)
  const fork = await w.env.chain.snapshot()
  await w.depositNative(0)
  const wd = w.open()
  await wd.check()
  w.db('DELETE FROM anchor')
  await w.env.chain.revert({ id: fork })
  await w.idle(0)
  await w.env.mine(25)
  await w.depositNative(13)
  await w.env.mine(1)
  w.state.keep = 10n
  assert.deepEqual(brief(await wd.check(), 'native').filter(([level]) => level === 'breach'), [])
})

// ---- 日志查询 ----

/** 数一数各次日志查询的跨度；limit 决定节点怎样作答。 */
async function counting(t: TestContext, env: Env, limit: (span: number, params: unknown[]) => Promise<object | void> | object | void) {
  const spans: number[] = []
  const url = await rpcProxy(t, env, async (method, params) => {
    if (method !== 'eth_getLogs') return
    const { fromBlock, toBlock } = params[0] as { fromBlock: string; toBlock: string }
    spans.push(Number(BigInt(toBlock) - BigInt(fromBlock) + 1n))
    return limit(spans.at(-1)!, params)
  })
  return { url, spans }
}

const watch = (t: TestContext, env: Env, url: string, addresses: Address[], assets: { asset: Address; threshold: bigint }[]) => {
  const wd = new SlaWatchdog(connect(url), {
    addresses: addresses.map((address, index) => ({ index, address })), assets: assets.map((a) => ({ ...a, symbol: 'X' })),
  }, join(env.paths.dir, 'spans.db'))
  t.after(() => { try { wd.close() } catch { /* 用例里已经关闭 */ } })
  return wd
}

/** 同一区块里塞进许多零额 transferFrom：谁都能对任何地址这么做，不需要授权也不需要代币。 */
async function flood(env: Env, victim: Address, count: number) {
  const attacker = privateKeyToAccount(generatePrivateKey())
  await env.send(attacker.address, parseEther('2'))
  const data = encodeFunctionData({ abi: parseAbi(['function transferFrom(address from, address to, uint256 value) returns (bool)']), args: [victim, victim, 0n] })
  await env.chain.setAutomine(false)
  for (let nonce = 0; nonce < count; nonce++) {
    await env.chain.sendTransaction({ account: attacker, to: env.usd, data, nonce, gas: 80_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
  }
  await env.mine(1)
  await env.chain.setAutomine(true)
}

test('R41-W1：一个账户的查询偶尔出错，不会让其他账户逐块查询', async (t) => {
  const env = await setup(t, { authorize: false })
  const users = Array.from({ length: 17 }, (_, i) => env.user(`u${i}`).address)
  await env.call(env.usd, 'mint', [users[0]!, USD('200')])
  let armed = false
  const node = await counting(t, env, (span) => {
    if (!armed || span !== 2) return
    armed = false
    return { error: { code: -32000, message: 'temporary backend error' } }
  })
  const first = watch(t, env, node.url, users.slice(0, 16), [{ asset: env.usd, threshold: USD('100') }])
  await env.mine(600)
  await first.check()
  first.close()
  const wd = watch(t, env, node.url, users, [{ asset: env.usd, threshold: USD('100') }])
  await env.mine(1)
  await env.call(env.usd, 'mint', [users[16]!, USD('200')])
  node.spans.length = 0
  armed = true
  await wd.check()
  assert.equal(armed, false, '前提：确实出过一次错')
  assert.ok(node.spans.length <= 8, JSON.stringify(node.spans))
})

test('R41-W1：一个区块里的日志多到永远列不全，既不拖慢其他账户，也不让这个地址自己的违约漏报', async (t) => {
  const env = await setup(t, { authorize: false })
  const start = Number((await env.chain.getBlock()).timestamp)
  const [victim, healthy] = [env.user('victim').address, env.user('healthy').address]
  const node = await counting(t, env, async (_, params) => {
    const logs = await env.chain.request({ method: 'eth_getLogs', params } as never) as unknown[]
    return logs.length > 20 ? { error: { code: -32005, message: 'query returned more than 20 results' } } : { result: logs }
  })
  await env.chain.impersonateAccount({ address: victim })
  await env.send(victim, parseEther('0.1'))
  await env.call(env.usd, 'mint', [victim, USD('200')])
  await env.call(env.plain, 'mint', [healthy, PLAIN('20')])
  const wd = watch(t, env, node.url, [victim, healthy], [{ asset: env.usd, threshold: USD('100') }, { asset: env.plain, threshold: PLAIN('10') }])
  assert.deepEqual(await wd.check(), [])

  await flood(env, victim, 25)
  await env.mine(150)
  node.spans.length = 0
  assert.deepEqual(await wd.check(), [])
  assert.ok(node.spans.length <= 40, JSON.stringify(node.spans))
  node.spans.length = 0
  await env.mine(250)
  assert.deepEqual(await wd.check(), [])
  assert.ok(node.spans.length <= 6 && !node.spans.includes(1), '列不全的区块已经核对过，不再拖累后续各轮')

  // 滞留 13 小时后归集，与又一次灌水同在停机期间
  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(start + 13 * 3600) })
  await flood(env, victim, 25)
  await env.wait(await env.chain.sendTransaction({
    account: victim, to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: parseAbi(['function transfer(address,uint256)']), args: [env.cold.address, USD('200')] }),
  }))
  await env.mine(100)
  assert.deepEqual(brief(await wd.check(), env.usd), [['breach', 13]])
})

test('R41-W1：停机期间滞留 13 小时后归集，那段状态已被裁剪，同一区块的日志又多到列不全，至少报 at-risk；不到告警线则不报', async (t) => {
  for (const [hours, expected] of [[13, 1], [2, 0]] as const) {
    const w = await watched(t)
    const { env, address } = w
    let oldest = 0n
    const rpcUrl = await rpcProxy(t, env, async (method, params) => {
      if (method === 'eth_getLogs') {
        const logs = await env.chain.request({ method, params } as never) as unknown[]
        return logs.length > 20 ? { error: { code: -32005, message: 'query returned more than 20 results' } } : { result: logs }
      }
      const at = params[1]
      if (typeof at !== 'string' || !at.startsWith('0x') || BigInt(at) >= oldest) return
      return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    })
    await w.deposit(0)
    const wd = w.open({ rpcUrl })
    assert.deepEqual(await wd.check(), [])
    await w.at(hours)
    await flood(env, address, 25)
    await w.sweep(hours + 0.01)
    await env.mine(20)
    oldest = (await env.chain.getBlockNumber()) - 5n
    const found = await wd.check()
    assert.equal(found.filter((a) => a.asset === env.usd).length > 0 ? 1 : 0, expected, `滞留 ${hours} 小时：${JSON.stringify(found)}`)
  }
})

test('R41-W1：节点没有应答时立即中断，不做无谓的二分；恢复后几次查询就能补完', async (t) => {
  const env = await setup(t, { authorize: false })
  const user = env.user('u').address
  await env.call(env.usd, 'mint', [user, USD('200')])
  await env.mine(512)
  let down = true
  const node = await counting(t, env, () => (down ? { error: { code: -32002, message: 'resource unavailable' } } : undefined))
  const wd = watch(t, env, node.url, [user], [{ asset: env.usd, threshold: USD('100') }])
  for (let i = 0; i < 12; i++) await wd.check()
  assert.equal(node.spans.length, 12, '每轮只问一次')
  down = false
  node.spans.length = 0
  await wd.check()
  assert.ok(node.spans.length > 0 && Math.min(...node.spans.slice(0, -1), 8) >= 8 && node.spans.length < 140, JSON.stringify(node.spans))
  node.spans.length = 0
  await env.mine(100)
  await wd.check()
  assert.ok(node.spans.every((s) => s >= 100), '核对完一次就不再受限')
})

test('R41-W1：跨度大于 40 个区块一律超时的节点，逐轮减小之后总能核对完，照样报出违约', async (t) => {
  const env = await setup(t, { authorize: false })
  const user = env.user('u').address
  const start = Number((await env.chain.getBlock()).timestamp)
  let slow = false
  const node = await counting(t, env, (span) => (slow && span > 40 ? { error: { code: -32002, message: 'request timed out' } } : undefined))
  const wd = watch(t, env, node.url, [user], [{ asset: env.usd, threshold: USD('100') }])
  await wd.check()
  await env.call(env.usd, 'mint', [user, USD('200')])
  await env.mine(500)
  await env.chain.setNextBlockTimestamp({ timestamp: BigInt(start + 13 * 3600) })
  await env.chain.impersonateAccount({ address: user })
  await env.send(user, parseEther('0.1'))
  await env.wait(await env.chain.sendTransaction({
    account: user, to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: parseAbi(['function transfer(address,uint256)']), args: [env.cold.address, USD('200')] }),
  }))
  await env.mine(100)
  slow = true
  const alerts = []
  let rounds = 0
  for (; rounds < 8 && alerts.length === 0; rounds++) alerts.push(...await wd.check())
  assert.deepEqual(brief(alerts, env.usd), [['breach', 13]], `${rounds} 轮`)
})

test('R41-W1：日志一直查不了、连计时都没建起来，资金仍在的，从上次核对起算满 9 小时就告警一次，恢复后以真实起点为准', async (t) => {
  const w = await watched(t)
  let down = false
  const flaky = await rpcProxy(t, w.env, async (method) => (down && method === 'eth_getLogs' ? { error: { code: -32002, message: 'resource unavailable' } } : undefined))
  const wd = w.open({ rpcUrl: flaky })
  await w.idle(0)
  assert.deepEqual(await wd.check(), [])
  await w.deposit(1)
  down = true
  await w.idle(8)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [])
  await w.idle(9.5)
  // 8 小时那一轮亲眼读到了资金，确知的起点就是那一刻：at-risk 按最早的可能（上次核对）告警，滞留时长按确知的起点报
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['at-risk', 2]])
  await w.idle(12.5)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [], '证实不了的不谎称违约，也不重复告警')
  down = false
  await w.idle(13.2)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 12]])
})

test('R41-W1：一个账户上的意外错误不影响其余账户告警，最后仍如实抛出', async (t) => {
  const env = await setup(t, { authorize: false })
  const [a, b] = [env.user('a').address, env.user('b').address]
  for (const user of [a, b]) await env.call(env.usd, 'mint', [user, USD('200')])
  const wd = watch(t, env, env.rpcUrl, [a, b], [{ asset: env.usd, threshold: USD('100') }])
  await wd.check()
  const db = new DatabaseSync(join(env.paths.dir, 'spans.db'))
  t.after(() => db.close())
  db.exec(`CREATE TRIGGER torn BEFORE UPDATE ON anchor WHEN new.idx = 0 BEGIN SELECT RAISE(ABORT, 'crash'); END`)
  await env.chain.increaseTime({ seconds: 13 * 3600 })
  await env.mine(1)
  await assert.rejects(wd.check(), /crash/)
  assert.deepEqual(db.prepare('SELECT idx, level FROM watch ORDER BY idx').all().map((r) => ({ ...r })), [{ idx: 0, level: 2 }, { idx: 1, level: 2 }])
})
