import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, erc20Abi, parseEther, type Address, type Hex } from 'viem'
import { connect } from '../../src/shared/chain.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { setup, type Env } from '../harness.ts'
import { prunedNode, rpcProxy } from './hardening-helpers.ts'
import { USD } from './support.ts'

const HOUR = 3600
const LIMIT = parseEther('0.03')

/** 单个充值地址的世界：at 把下一个区块定在 hour 小时，keep 不为 null 时节点只留最近 keep 个区块的状态。 */
async function watched(t: TestContext) {
  const env = await setup(t)
  const { address } = env.user('u0')
  await env.send(address, parseEther('0.01'))
  await env.chain.impersonateAccount({ address })
  const start = Number((await env.chain.getBlock()).timestamp) + 60
  const state = { keep: null as bigint | null, oldest: null as bigint | null }
  const rpcUrl = await prunedNode(t, env, async () => state.oldest ?? (state.keep === null ? null : (await env.chain.getBlockNumber()) - state.keep))
  const path = join(env.paths.dir, 'watch.db')
  const at = (hour: number) => env.chain.setNextBlockTimestamp({ timestamp: BigInt(start + Math.round(hour * HOUR)) })
  const db = new DatabaseSync(path)
  t.after(() => db.close())
  return {
    env, state, address, at,
    db: (sql: string) => db.exec(sql),
    open(over: { rpcUrl?: string; threshold?: bigint } = {}) {
      const wd = new SlaWatchdog(connect(over.rpcUrl ?? rpcUrl), {
        addresses: [{ index: 0, address }],
        assets: [{ asset: env.usd, symbol: 'mUSD', threshold: over.threshold ?? USD('100') }, { asset: 'native', symbol: 'ETH', threshold: LIMIT }],
      }, path)
      t.after(() => { try { wd.close() } catch { /* 用例里已经关闭 */ } })
      return wd
    },
    async idle(hour: number) {
      await at(hour)
      await env.mine(1)
    },
    async deposit(hour: number) {
      await at(hour)
      await env.call(env.usd, 'mint', [address, USD('200')])
    },
    async sweep(hour: number, amount = USD('200')) {
      await at(hour)
      await env.wait(await env.chain.sendTransaction({
        account: address, to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, amount] }),
      }))
    },
    async depositNative(hour: number) {
      await at(hour)
      await env.send(address, parseEther('0.5'))
    },
    async sweepNative(hour: number) {
      await at(hour)
      await env.wait(await env.chain.sendTransaction({ account: address, to: env.cold.address, value: parseEther('0.5'), gas: 21_000n }))
    },
  }
}

/** 代币谎报入账日志的数额：倒推出的余额必为负，推算作废。 */
async function inflatedLogs(env: Env, method: string, params: unknown[]): Promise<object> {
  const logs = await env.chain.request({ method, params } as never) as { data: Hex; topics: Hex[] }[]
  return { result: logs.map((l) => (BigInt(l.topics[1]!) === 0n ? { ...l, data: `0x${'f'.repeat(64)}` } : l)) }
}

const brief = (alerts: SlaAlert[], asset: Address | 'native') => alerts.filter((a) => a.asset === asset).map((a) => [a.level, Math.round(a.hours)])

// ---- 停机期间状态被裁剪 ----

for (const after of ['已归集、余额为零', '归集后又有新充值'] as const) {
  test(`R39-L3-F1（代币，${after}）：看门狗停机期间滞留 13 小时，那段状态已被裁剪，仍靠日志报出违约`, async (t) => {
    const w = await watched(t)
    const wd = w.open()
    assert.deepEqual(await wd.check(), [])
    await w.deposit(0.1)
    await w.sweep(13.1)
    await w.env.mine(25)
    if (after === '归集后又有新充值') await w.deposit(13.5)
    w.state.keep = 20n
    assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
    assert.deepEqual(brief(await wd.check(), w.env.usd), [], '不重复告警')
  })
}

test('R39-L3-F1（代币，日志不可信）：假日志让推算对不上时，读不到的那段按上界报 at-risk，既不漏报也不谎称违约', async (t) => {
  const w = await watched(t)
  const lying = await rpcProxy(t, w.env, async (method, params) => {
    const latest = await w.env.chain.getBlockNumber()
    if (method === 'eth_getLogs') return inflatedLogs(w.env, method, params)
    if (method === 'eth_call' && BigInt(typeof params[1] === 'string' && params[1].startsWith('0x') ? params[1] : latest) < latest - 20n) {
      return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    }
  })
  const wd = w.open({ rpcUrl: lying })
  assert.deepEqual(await wd.check(), [])
  await w.deposit(0.1)
  await w.sweep(13.1)
  await w.env.mine(25)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['at-risk', 13]])
})

test('R39-L3-F1（代币，边界）：归集所在区块恰好是最早读得到的区块、日志又推算不了时，隐藏在它之前的滞留按上界报 at-risk', async (t) => {
  const w = await watched(t)
  const wd = w.open()
  await wd.check()
  await w.deposit(0.1)
  await w.sweep(13.1)
  const exit = await w.env.chain.getBlockNumber()
  await w.env.mine(3)
  const lying = await rpcProxy(t, w.env, async (method, params) => {
    if (method === 'eth_getLogs') return inflatedLogs(w.env, method, params)
    if (method === 'eth_call' && typeof params[1] === 'string' && params[1].startsWith('0x') && BigInt(params[1]) < exit) {
      return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    }
  })
  wd.close()
  assert.deepEqual(brief(await w.open({ rpcUrl: lying }).check(), w.env.usd), [['at-risk', 13]])
})

test('R39-L3-F1（原生币）：2 小时就归集、空置 11 小时后刚到新充值，旧起点已被裁剪、进度又丢失时，绝不报出虚假违约', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])
  await w.sweepNative(2)
  await w.env.mine(18)
  await w.idle(12.99)
  await w.depositNative(13)
  await w.env.mine(1)
  w.db('DELETE FROM anchor')
  w.state.keep = 15n
  assert.deepEqual((await wd.check()).filter((a) => a.level === 'breach'), [])
})

test('R39-L3-F1（原生币）：停机期间滞留 13 小时后归集，那段状态已被裁剪，至少报 at-risk；停机不到告警线则不误报', async (t) => {
  for (const [hours, expected] of [[13, [['at-risk', 13]]], [5, []]] as const) {
    const w = await watched(t)
    const wd = w.open()
    assert.deepEqual(await wd.check(), [])
    await w.depositNative(0.01)
    await w.sweepNative(hours)
    await w.env.mine(25)
    w.state.keep = 20n
    assert.deepEqual(brief(await wd.check(), 'native'), expected)
    w.state.keep = null
    await w.env.mine(1)
    assert.deepEqual(brief(await wd.check(), 'native'), [])
  }
})

test('R39-L3-F1（原生币）：停机期间没有转出时，中间状态被裁剪不影响计时，照常报出违约而不是「无法证实」', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])
  await w.idle(13)
  await w.env.mine(25)
  w.state.keep = 20n
  assert.deepEqual(brief(await wd.check(), 'native'), [['breach', 13]])
})

// ---- 崩溃 ----

test('R39-L3-F1：计时与进度在同一事务落盘，写入中途失败时两者都不变，恢复后完整补报', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])
  await w.sweep(5)
  w.db(`CREATE TRIGGER torn BEFORE UPDATE ON anchor BEGIN SELECT RAISE(ABORT, 'crash'); END`)
  await assert.rejects(wd.check())
  wd.close()
  w.db('DROP TRIGGER torn')
  await w.deposit(5.1)
  await w.sweep(18.1)
  assert.deepEqual(brief(await w.open().check(), w.env.usd), [['breach', 13]], '清零前后的两段各自计时，第二段违约')
})

test('R39-L3-F1：旧版本留下的撕裂状态（计时已删、进度仍指向有余额的区块）恢复后照样报出随后的违约', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  const wd = w.open()
  await wd.check()
  await w.sweep(5)
  w.db(`DELETE FROM watch`)
  await w.deposit(5.1)
  await w.sweep(18.1)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
})

// ---- 浅重组 ----

test('R39-L3-F2：2 块浅重组孤立了清零交易，新分叉上同一时间戳的区块仍有余额，起点须回溯到第一笔充值', async (t) => {
  const w = await watched(t)
  const wd = w.open()
  await w.deposit(0)
  assert.deepEqual(await wd.check(), [])
  const before = await w.env.chain.snapshot()
  await w.sweep(8)
  await w.deposit(8.01)
  assert.deepEqual(await wd.check(), [])
  await w.env.chain.revert({ id: before })
  await w.idle(8)
  await w.idle(8.01)
  await w.sweep(13)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
})

test('R39-L3-F2（对照）：重组后清零交易仍在主链上，起点保持不变，不把前一段算进来', async (t) => {
  const w = await watched(t)
  const wd = w.open()
  await w.deposit(0)
  await wd.check()
  await w.sweep(8)
  await w.deposit(8.01)
  const before = await w.env.chain.snapshot()
  await w.idle(8.02)
  assert.deepEqual(await wd.check(), [])
  await w.env.chain.revert({ id: before })
  await w.idle(8.03)
  await w.sweep(16)
  assert.deepEqual(await wd.check(), [])
})

test('R39-L3-F2：建档时历史读不全，恢复可读后先回溯真正的起点再切分，清零后又充值也照样报出前一段的违约', async (t) => {
  for (const refilled of [true, false]) {
    const w = await watched(t)
    await w.deposit(0)
    await w.idle(5)
    w.state.oldest = await w.env.chain.getBlockNumber()
    await w.env.mine(2)
    const wd = w.open()
    assert.deepEqual(brief(await wd.check(), w.env.usd), [['at-risk', 0]], '起点读不到，按 fail-closed 告警')
    w.state.oldest = null
    await w.sweep(13)
    if (refilled) await w.deposit(13.01)
    assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
  }
})

test('R39 看门狗：告警阈值调低后，早已滞留的余额从真正的到账时刻算起', async (t) => {
  const w = await watched(t)
  const high = w.open({ threshold: USD('500') })
  await w.deposit(0)
  assert.deepEqual(await high.check(), [])
  high.close()
  await w.idle(13)
  assert.deepEqual(brief(await w.open().check(), w.env.usd), [['breach', 13]])
})
