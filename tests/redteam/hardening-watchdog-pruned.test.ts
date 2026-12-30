import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { encodeFunctionData, erc20Abi, parseAbi, parseEther, parseGwei, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { connect } from '../../src/shared/chain.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { setup, type Env } from '../harness.ts'
import { compileSolidity, NOISY_SOL, prunedNode, rpcProxy } from './hardening-helpers.ts'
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
    await w.depositNative(0)
    await w.idle(5)
    w.state.oldest = await w.env.chain.getBlockNumber()
    await w.env.mine(2)
    const wd = w.open()
    assert.deepEqual(brief(await wd.check(), 'native'), [['at-risk', 0]], '起点读不到，按 fail-closed 告警')
    w.state.oldest = null
    await w.sweepNative(13)
    if (refilled) await w.depositNative(13.01)
    assert.deepEqual(brief(await wd.check(), 'native'), [['breach', 13]])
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

// ---- R40：无关的日志挤不掉真正的归集 ----

/** 外人不需要任何授权就能反复发起的零额 transferFrom，每笔各占一个区块。 */
async function spam(env: Env, from: Address, count: number) {
  const attacker = privateKeyToAccount(generatePrivateKey())
  await env.send(attacker.address, parseEther('2'))
  const data = encodeFunctionData({ abi: parseAbi(['function transferFrom(address from, address to, uint256 value) returns (bool)']), args: [from, attacker.address, 0n] })
  for (let i = 0; i < count; i++) {
    await env.chain.sendTransaction({ account: attacker, to: env.usd, data, gas: 80_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: parseGwei('1') })
  }
}

for (const real of [false, true]) {
  test(`R40-L3-2：归集之后外人连发 520 笔零额 transferFrom，${real ? '真实的 13 小时违约照样报出' : '健康的归集不会被挤掉而误报违约'}`, async (t) => {
    const w = await watched(t)
    const wd = w.open()
    // 违约的那一段整个落在两次轮询之间，只能靠转出记录发现
    if (real) await wd.check()
    await w.deposit(0)
    if (!real) await wd.check()
    await w.sweep(real ? 13 : 1)
    if (!real) await w.deposit(1.1)
    await spam(w.env, w.address, 520)
    if (!real) await w.idle(12.5)
    assert.deepEqual(brief(await wd.check(), w.env.usd), real ? [['breach', 13]] : [['at-risk', 11]])
  })
}

test('R40-L3-2：谁都能让它发假转出日志的代币，外人连发 520 笔非零的假日志，也挤不掉真正的归集', async (t) => {
  const w = await watched(t)
  const { abi, runtime } = compileSolidity(NOISY_SOL, 'Noisy')
  await w.env.chain.setCode({ address: w.env.usd, bytecode: runtime })
  const wd = w.open()
  await w.deposit(0)
  await wd.check()
  await w.sweep(1)
  await w.deposit(1.1)
  for (let i = 0; i < 520; i++) await w.env.chain.writeContract({ address: w.env.usd, abi, functionName: 'fake', args: [w.address, w.env.cold.address, 1n] } as never)
  await w.idle(12.5)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['at-risk', 11]])
  // 从未建档的看门狗往回找起点时，同样要越过全部假日志
  const fresh = new SlaWatchdog(connect(w.env.rpcUrl), {
    addresses: [{ index: 0, address: w.address }], assets: [{ asset: w.env.usd, symbol: 'mUSD', threshold: USD('100') }],
  }, join(w.env.paths.dir, 'fresh.db'))
  t.after(() => fresh.close())
  assert.deepEqual(brief(await fresh.check(), w.env.usd), [['at-risk', 11]])
})

// ---- R40：节点限制日志查询的跨度，或一时答不上来 ----

for (const code of [-32602, -32000, -32005]) {
  for (const refilled of [false, true]) {
    test(`R40-L3-3：节点以 ${code} 拒绝跨度超过 7 块的日志查询，${refilled ? '归集后又有新充值' : '资金已离开'}，停机期间的 13 小时违约照样报出`, async (t) => {
      const w = await watched(t)
      const limited = await rpcProxy(t, w.env, async (method, params) => {
        const { fromBlock, toBlock } = (params[0] ?? {}) as { fromBlock?: string; toBlock?: string }
        if (method === 'eth_getLogs' && BigInt(toBlock!) - BigInt(fromBlock!) >= 7n) return { error: { code, message: 'block range limit exceeded' } }
      })
      const wd = w.open({ rpcUrl: limited })
      assert.deepEqual(await wd.check(), [])
      await w.env.mine(10)
      await w.deposit(0.5)
      await w.env.mine(40)
      await w.sweep(13.5)
      await w.env.mine(20)
      if (refilled) await w.deposit(14)
      assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
      assert.deepEqual(brief(await wd.check(), w.env.usd), [])
    })
  }
}

test('R40-L3-3：日志一直查不出来时不下结论也不推进进度，恢复后照样报出停机期间的违约', async (t) => {
  const w = await watched(t)
  let down = false
  const flaky = await rpcProxy(t, w.env, async (method) => (down && method === 'eth_getLogs' ? { error: { code: -32002, message: 'resource unavailable' } } : undefined))
  const wd = w.open({ rpcUrl: flaky })
  await wd.check()
  await w.deposit(0.5)
  await w.sweep(13.5)
  down = true
  assert.deepEqual(await wd.check(), [])
  down = false
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
})

test('R40-L3-3：补查更早的起点时日志恰好查不出来，不会退而跳过短暂的低点，误把两段滞留连成一段', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  await w.env.mine(16)
  await w.sweep(1)
  await w.deposit(1.05)
  await w.env.mine(80)
  await w.idle(5)
  let [pruned, down] = [true, false]
  const oldest = (await w.env.chain.getBlockNumber()) - 5n
  const flaky = await rpcProxy(t, w.env, async (method, params) => {
    if (down && method === 'eth_getLogs' && (params[0] as { fromBlock: string }).fromBlock === '0x0') return { error: { code: -32002, message: 'resource unavailable' } }
    // 建档时状态已被裁剪，日志也读不全
    if (pruned && method === 'eth_getLogs') return inflatedLogs(w.env, method, params)
    if (pruned && ['eth_call', 'eth_getCode'].includes(method) && typeof params[1] === 'string' && params[1].startsWith('0x') && BigInt(params[1]) < oldest) {
      return { error: { code: -32000, message: 'missing trie node (pruned)' } }
    }
  })
  const wd = w.open({ rpcUrl: flaky })
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['at-risk', 4]], '前提：只能从最早读得到的区块算起')
  ;[pruned, down] = [false, true]
  await w.idle(12.5)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [])
  down = false
  assert.deepEqual(brief(await wd.check(), w.env.usd), [], '第二段只有 11.45 小时，at-risk 已经报过')
  await w.idle(13.2)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 12]])
})

// ---- R40：非 archive 节点上首次启动 ----

test('R40-L3-4：首次启动时起点所在的状态早已被裁剪，靠日志推算出真正的起点，首轮就报出 13 小时违约', async (t) => {
  const w = await watched(t)
  await w.deposit(0)
  for (let i = 1; i <= 26; i++) await w.idle(i / 2)
  w.state.keep = 20n
  const wd = w.open()
  assert.deepEqual(brief(await wd.check(), w.env.usd), [['breach', 13]])
  await w.idle(13.5)
  assert.deepEqual(brief(await wd.check(), w.env.usd), [])
})

test('R40-L3-7：推算出的余额与上次亲眼读到的差一分也作废，按无法证实告警，绝不报出虚假违约', async (t) => {
  const w = await watched(t)
  const { abi, runtime } = compileSolidity(NOISY_SOL, 'Noisy')
  await w.env.chain.setCode({ address: w.env.usd, bytecode: runtime })
  const wd = w.open()
  await w.deposit(0)
  await wd.check()
  await w.sweep(2)
  await w.deposit(12.5)
  // 假转出让 2 小时处的余额被推算成 150 而不是 0，掩盖了那次清零；再往前推到上次核对时是 350，只核对够不够 T 发现不了
  await w.env.wait(await w.env.chain.writeContract({ address: w.env.usd, abi, functionName: 'fake', args: [w.address, w.env.cold.address, USD('150')] } as never))
  await w.sweep(13)
  await w.env.mine(25)
  w.state.keep = 20n
  assert.deepEqual(brief(await wd.check(), w.env.usd).filter(([level]) => level === 'breach'), [])
})

// ---- R40：原生币没有日志可推算，说不清的一律告警 ----

test('R40-自查（原生币）：上次核对恰在已报过警的起点上，此后归集又滞留 13 小时，不能当成已经报过', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  w.state.oldest = await w.env.chain.getBlockNumber()
  const wd = w.open()
  assert.deepEqual(brief(await wd.check(), 'native'), [['at-risk', 0]])
  w.state.oldest = null
  await w.sweepNative(1)
  await w.depositNative(1.5)
  await w.sweepNative(14.5)
  await w.env.mine(25)
  w.state.keep = 20n
  assert.deepEqual(brief(await wd.check(), 'native'), [['at-risk', 15]])
  assert.deepEqual(brief(await wd.check(), 'native'), [])
})

for (const [readable, keep, expected] of [['归集所在的区块', 0n, 'at-risk'], ['充值与归集所在的区块', 1n, 'breach'], ['归集之后的区块', 20n, 'at-risk']] as const) {
  test(`R40-自查（原生币，上次核对的区块被重组）：新主链上滞留 13 小时后归集，只读得到${readable}，报 ${expected}`, async (t) => {
    const w = await watched(t)
    await w.depositNative(0)
    await w.sweepNative(1)
    const wd = w.open()
    const fork = await w.env.chain.snapshot()
    await w.idle(4.99)
    await w.idle(5)
    assert.deepEqual(await wd.check(), [])
    await w.env.chain.revert({ id: fork })
    await w.depositNative(5)
    await w.sweepNative(18)
    if (keep === 20n) await w.env.mine(25)
    w.state.keep = keep
    assert.deepEqual(brief(await wd.check(), 'native').map(([level]) => level), [expected])
    assert.deepEqual(brief(await wd.check(), 'native'), [])
  })
}

test('R40-自查（原生币）：归集与再充值都被重组孤立，资金其实从未离开，那段状态又被裁剪时，至少报 at-risk', async (t) => {
  const w = await watched(t)
  await w.depositNative(0)
  const wd = w.open()
  assert.deepEqual(await wd.check(), [])
  const fork = await w.env.chain.snapshot()
  await w.sweepNative(8)
  await w.depositNative(8.01)
  assert.deepEqual(await wd.check(), [])
  await w.env.chain.revert({ id: fork })
  await w.idle(8.02)
  await w.sweepNative(13)
  await w.env.mine(25)
  w.state.keep = 20n
  assert.deepEqual(brief(await wd.check(), 'native').map(([level]) => level), ['at-risk'])
})
