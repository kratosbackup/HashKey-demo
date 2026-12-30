import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { encodeFunctionData, erc20Abi, parseAbi, parseEther, parseGwei, parseUnits, type Address } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { connect } from '../src/shared/chain.ts'
import { SlaWatchdog, type SlaAlert } from '../src/watchdog/watchdog.ts'
import { Random, seeds } from './fuzz.ts'
import { setup } from './harness.ts'
import { rpcProxy } from './redteam/hardening-helpers.ts'

const HOUR = 3600
const STEPS = 60
/** 时间步长刻意避开 9 与 12 小时附近的组合。 */
const HOURS = [0.013, 0.21, 1.37, 3.61, 13.3]

const STATE_READS = ['eth_call', 'eth_getBalance', 'eth_getTransactionCount', 'eth_getCode']
const ZERO_TRANSFER = parseAbi(['function transferFrom(address from, address to, uint256 value) returns (bool)'])

const THRESHOLDS = [parseUnits('100', 6), parseUnits('300', 6)]
const LIMIT = parseEther('0.03')

/** 链上真实的一段滞留；仍在进行时 end 为 null。 */
interface Stay { start: number; end: number | null }
type Balances = { at: number; balance: bigint }[]

/** 按 T 从余额的历次变化切出每一段滞留。 */
function staysOf(history: Balances, threshold: bigint): Stay[] {
  const out: Stay[] = []
  for (const { at, balance } of history) {
    const open = out.at(-1)?.end === null
    if (balance >= threshold && !open) out.push({ start: at, end: null })
    else if (balance < threshold && open) out.at(-1)!.end = at
  }
  return out
}

for (const seed of seeds(3)) {
  test(`看门狗：随机充值、归集、停机、状态裁剪、浅重组、零额转账洪泛、日志跨度与条数受限、T 改动、状态库撕裂与冷启动之后，凡真实违约必有告警，凡报违约必有其事，种子 ${seed}`, async (t) => {
    const random = new Random(seed)
    const env = await setup(t)
    const { address } = env.user('u0')
    await env.send(address, parseEther('0.02'))
    await env.chain.impersonateAccount({ address })
    let now = Number((await env.chain.getBlock()).timestamp) + 100
    const origin = now
    const clock = () => `${((now - origin) / HOUR).toFixed(2)}h`
    const attacker = privateKeyToAccount(generatePrivateKey())
    await env.send(attacker.address, parseEther('10'))
    /** 节点只留最近 keep 个区块的状态；单次日志查询最多跨 span 个区块、返回 cap 条；接下来 faults 次日志查询一律失败。 */
    let keep: bigint | null = null
    let span: bigint | null = null
    let cap: number | null = null
    let faults = 0
    let failed = 0
    let rushed = false
    const code = random.pick([-32602, -32000, -32005])
    const rpcUrl = await rpcProxy(t, env, async (method, params) => {
      if (method === 'eth_getLogs') {
        if (faults > 0) {
          faults--
          failed++
          return { error: { code: -32002, message: 'resource unavailable' } }
        }
        const { fromBlock, toBlock } = params[0] as { fromBlock: string; toBlock: string }
        if (span !== null && BigInt(toBlock) - BigInt(fromBlock) >= span) return { error: { code, message: 'block range limit exceeded' } }
        if (cap === null) return
        const logs = await env.chain.request({ method, params } as never) as unknown[]
        return logs.length > cap ? { error: { code, message: `query returned more than ${cap} results` } } : { result: logs }
      }
      const at = params[1]
      if (keep === null || !STATE_READS.includes(method) || typeof at !== 'string' || !at.startsWith('0x')) return
      return BigInt(at) < (await env.chain.getBlockNumber()) - keep ? { error: { code: -32000, message: 'missing trie node (pruned)' } } : undefined
    })
    const assets: (Address | 'native')[] = [env.usd, 'native']
    let threshold = THRESHOLDS[0]!
    const thresholdOf = (asset: Address | 'native', t: bigint) => (asset === 'native' ? LIMIT : t)
    const open = () => new SlaWatchdog(connect(rpcUrl), {
      addresses: [{ index: 0, address }],
      assets: [{ asset: env.usd, symbol: 'mUSD', threshold }, { asset: 'native', symbol: 'ETH', threshold: LIMIT }],
    }, join(env.paths.dir, `watch-${lives}.db`))
    let lives = 0
    let watchdog = open()
    t.after(() => watchdog.close())

    let history = new Map<string, Balances>(assets.map((a) => [a, []]))
    const alerts: (SlaAlert & { polledAt: number; blind: boolean; threshold: bigint })[] = []
    /** 完成了核对的轮次；cold 是丢掉状态库后的首轮，它只看此刻仍在滞留的资金，不追究更早的。 */
    const polls: { at: number; cold: boolean; threshold: bigint }[] = []
    const trace: string[] = []
    let polledAt = now
    const poll = async (last = false) => {
      let cold = polls.length === 0
      if (random.chance(0.2)) {
        watchdog.close()
        cold ||= random.chance(0.3)
        if (cold) lives++
        else if (random.chance(0.3)) {
          // 旧版本非原子落盘留下的撕裂状态：计时丢了，进度还在
          const db = new DatabaseSync(join(env.paths.dir, `watch-${lives}.db`))
          db.exec('DELETE FROM watch')
          db.close()
          trace.push(`${clock()} torn`)
        }
        threshold = random.pick(THRESHOLDS)
        watchdog = open()
      }
      keep = random.chance(0.5) ? BigInt(random.int(3, 25)) : null
      span = random.chance(0.5) ? BigInt(random.int(1, 40) * (rushed ? 100 : 1)) : null
      // 列不全的区块靠余额核对；状态同时又被裁剪的，本来就证实不了，另有专门的用例。Anvil 自己也只留最近约一千个区块的状态，跨过五万个区块之后同样算裁剪
      cap = keep === null && !rushed && random.chance(0.5) ? random.int(2, 6) : null
      // 多到足以让一次查询从头失败到底的，这一轮就不算数：下一轮必须从原处补齐
      if (!cold && !last && random.chance(0.15)) faults = random.pick([1, 2, 10_000])
      failed = 0
      const found = await watchdog.check()
      const blind = failed > 0
      faults = 0
      polledAt = now
      trace.push(`${clock()} poll T=${threshold} keep=${keep} span=${span} cap=${cap}${cold ? ' cold' : ''}${blind ? ' blind' : ''} → ${JSON.stringify(found.map((a) => [a.symbol, a.level, a.hours.toFixed(2)]))}`)
      keep = span = cap = null
      if (!blind) polls.push({ at: now, cold, threshold })
      alerts.push(...found.map((a) => ({ ...a, polledAt: now, blind, threshold })))
    }
    await poll()

    /** shallow 表示这一步随后会被重组掉：一次最多两步，出块数要限制在看门狗按浅重组处理的 64 个区块以内。 */
    const act = async (hours: number, shallow = false) => {
      now += Math.round(hours * HOUR) + 1
      await env.chain.setNextBlockTimestamp({ timestamp: BigInt(now) })
      const asset = random.pick(assets)
      const read = () => (asset === 'native' ? env.balance(address) : env.tokenBalance(env.usd, address))
      const action = random.weighted({ deposit: 3, sweep: (history.get(asset)!.at(-1)?.balance ?? 0n) >= thresholdOf(asset, THRESHOLDS[0]!) ? 4 : 0, idle: 2 })
      if (action === 'deposit') {
        if (asset === 'native') await env.send(address, parseEther('0.5'))
        else await env.call(env.usd, 'mint', [address, parseUnits('200', 6)])
      } else if (action === 'sweep') {
        // 归集只留下零头，代币偶尔留下 150：它是否仍在滞留取决于 T；代币归集同样会动 nonce，但不影响原生币余额是否达标
        const tx = asset === 'native'
          ? { to: env.cold.address, value: (await env.balance(address)) - parseEther('0.02'), gas: 21_000n }
          : { to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, (await read()) - (random.chance(0.3) ? parseUnits('150', 6) : 0n)] }) }
        await env.wait(await env.chain.sendTransaction({ account: address, ...tx, maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 0n }))
      } else await env.mine(1)
      if (action !== 'idle') history.get(asset)!.push({ at: now, balance: await read() })
      trace.push(`${clock()} ${action} ${asset === 'native' ? 'ETH' : 'mUSD'}`)
      if (random.chance(0.15)) await env.mine(random.int(1, shallow ? 15 : 30))
      if (!shallow && !rushed && random.chance(0.01)) {
        // 出块很快的链：一次停机就跨过整个回溯窗口
        rushed = true
        await env.chain.mine({ blocks: 50_010 })
        trace.push(`${clock()} 50,010 blocks`)
      }
      if (random.chance(0.1)) {
        const data = encodeFunctionData({ abi: ZERO_TRANSFER, args: [address, attacker.address, 0n] })
        // 有时全挤在一个区块里，多到超过单次查询的条数上限
        const packed = random.chance(0.5)
        if (packed) await env.chain.setAutomine(false)
        let nonce = await env.chain.getTransactionCount({ address: attacker.address })
        for (let n = random.int(1, 12); n > 0; n--) {
          const hash = await env.chain.sendTransaction({ account: attacker, to: env.usd, data, nonce: nonce++, gas: 80_000n, maxFeePerGas: parseGwei('5'), maxPriorityFeePerGas: 0n })
          if (!packed) await env.wait(hash)
        }
        if (packed) {
          await env.mine(1)
          await env.chain.setAutomine(true)
        }
      }
      now = Number((await env.chain.getBlock()).timestamp)
    }

    for (let i = 0; i < STEPS; i++) {
      if (random.chance(0.12)) {
        // 浅重组：孤立接下来的一两步，时间不倒退
        const [id, saved] = [await env.chain.snapshot(), structuredClone(history)]
        const before = now
        for (let n = random.int(1, 2); n > 0; n--) await act(random.pick(HOURS.slice(0, 2)), true)
        if (random.chance(0.6)) await poll()
        await env.chain.revert({ id })
        history = saved
        now = random.chance(0.5) ? before : now
        trace.push(`${clock()} reorg`)
      }
      await act(random.pick(HOURS))
      if (random.chance(0.35)) await poll()
    }
    await poll(true)

    const hour = (time: number | null) => (time === null ? '仍在滞留' : `${((time - origin) / HOUR).toFixed(2)}h`)
    const context = (real: Stay[]) => [`真实滞留：${real.map((s) => `${hour(s.start)} → ${hour(s.end)}`).join('，')}`, ...trace].join('\n')
    for (const asset of assets) {
      const mine = alerts.filter((a) => a.asset === asset).map((a) => ({ ...a, from: a.at - a.hours * HOUR }))
      const all = new Map(THRESHOLDS.map((t) => [t, staysOf(history.get(asset)!, thresholdOf(asset, t))]))
      const real = all.get(threshold)!
      /** 起点被裁剪时只会报得更晚；浅重组可能让记录的起点早一两个小时。 */
      const within = (s: Stay, from: number) => from >= s.start - 2 * HOUR && from <= (s.end ?? polledAt)
      // 日志全断的那一轮，资金仍在就按原计时告警，宁可误报；其余各轮凡报必真
      for (const a of mine.filter((x) => x.level === 'breach' && !x.blind)) {
        assert.ok(all.get(a.threshold)!.some((s) => within(s, a.from) && (s.end ?? polledAt) - s.start >= 12 * HOUR), `虚假违约 ${a.symbol} ${hour(a.from)} → ${hour(a.at)}\n${context(real)}`)
      }
      // 代币的日志始终可查，任何告警都不该夸大：at-risk 也必须对应一段真有这么久的滞留
      for (const a of asset === 'native' ? [] : mine.filter((x) => x.level === 'at-risk' && !x.blind)) {
        assert.ok(all.get(a.threshold)!.some((s) => within(s, a.from) && (s.end ?? polledAt) - s.start >= 8 * HOUR), `虚假 at-risk ${a.symbol} ${hour(a.from)} → ${hour(a.at)}\n${context(real)}`)
      }
      // T 改过的，每段滞留按它结束后第一次核对时的 T 来算
      for (const [t, list] of all) for (const s of list) {
        const end = s.end ?? polledAt
        if (end - s.start < 12 * HOUR || (polls.find((p) => p.at >= end)?.threshold ?? threshold) !== t) continue
        // 状态被裁剪时原生币证实不了具体时长，但这段结束后的第一次核对之前必须报过警（at-risk，或证实得了的后半截已违约）；代币可由日志推算，必须是 breach
        const first = polls.find((p) => p.at >= end)
        if (first?.cold && s.end !== null) continue
        const deadline = first?.at ?? polledAt
        assert.ok(mine.some((a) => (a.level === 'breach' && within(s, a.from)) || (asset === 'native' && a.polledAt >= s.start && a.polledAt <= deadline)),
          `漏报 ${asset} T=${t} ${hour(s.start)} → ${hour(end)}\n${context(list)}`)
      }
    }
  })
}
