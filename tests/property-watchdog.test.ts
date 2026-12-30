import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { encodeFunctionData, erc20Abi, parseEther, parseUnits, type Address } from 'viem'
import { connect } from '../src/shared/chain.ts'
import { SlaWatchdog, type SlaAlert } from '../src/watchdog/watchdog.ts'
import { Random, seeds } from './fuzz.ts'
import { setup } from './harness.ts'
import { prunedNode } from './redteam/hardening-helpers.ts'

const HOUR = 3600
const STEPS = 60
/** 时间步长刻意避开 9 与 12 小时附近的组合。 */
const HOURS = [0.013, 0.21, 1.37, 3.61, 13.3]

/** 链上真实的一段滞留；仍在进行时 end 为 null。 */
interface Stay { start: number; end: number | null }

for (const seed of seeds(3)) {
  test(`看门狗：随机充值、归集、停机、状态裁剪与浅重组之后，凡真实违约必有告警，凡报违约必有其事，种子 ${seed}`, async (t) => {
    const random = new Random(seed)
    const env = await setup(t)
    const { address } = env.user('u0')
    await env.send(address, parseEther('0.02'))
    await env.chain.impersonateAccount({ address })
    let now = Number((await env.chain.getBlock()).timestamp) + 100
    const origin = now
    const clock = () => `${((now - origin) / HOUR).toFixed(2)}h`
    let keep: bigint | null = null
    const rpcUrl = await prunedNode(t, env, async () => (keep === null ? null : (await env.chain.getBlockNumber()) - keep))
    const assets: (Address | 'native')[] = [env.usd, 'native']
    const open = () => new SlaWatchdog(connect(rpcUrl), {
      addresses: [{ index: 0, address }],
      assets: [{ asset: env.usd, symbol: 'mUSD', threshold: parseUnits('100', 6) }, { asset: 'native', symbol: 'ETH', threshold: parseEther('0.03') }],
    }, join(env.paths.dir, 'watch.db'))
    let watchdog = open()
    t.after(() => watchdog.close())

    let stays = new Map<string, Stay[]>(assets.map((a) => [a, []]))
    const alerts: (SlaAlert & { polledAt: number })[] = []
    const polls: number[] = []
    const trace: string[] = []
    let polledAt = now
    const poll = async () => {
      if (random.chance(0.2)) {
        watchdog.close()
        watchdog = open()
      }
      keep = random.chance(0.5) ? BigInt(random.int(3, 25)) : null
      const found = await watchdog.check()
      polledAt = now
      trace.push(`${clock()} poll keep=${keep} → ${JSON.stringify(found.map((a) => [a.symbol, a.level, a.hours.toFixed(2)]))}`)
      keep = null
      polls.push(now)
      alerts.push(...found.map((a) => ({ ...a, polledAt: now })))
    }
    await poll()

    const act = async (hours: number) => {
      now += Math.round(hours * HOUR) + 1
      await env.chain.setNextBlockTimestamp({ timestamp: BigInt(now) })
      const asset = random.pick(assets)
      const list = stays.get(asset)!
      const current = list.at(-1)?.end === null ? list.at(-1)! : null
      const action = random.weighted({ deposit: 3, sweep: current ? 4 : 0, idle: 2 })
      if (action === 'deposit') {
        if (asset === 'native') await env.send(address, parseEther('0.5'))
        else await env.call(env.usd, 'mint', [address, parseUnits('200', 6)])
        if (!current) list.push({ start: now, end: null })
      } else if (action === 'sweep') {
        // 归集只留下零头；代币归集同样会动 nonce，但不影响原生币余额是否达标
        const tx = asset === 'native'
          ? { to: env.cold.address, value: (await env.balance(address)) - parseEther('0.02'), gas: 21_000n }
          : { to: env.usd, gas: 100_000n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [env.cold.address, await env.tokenBalance(env.usd, address)] }) }
        await env.wait(await env.chain.sendTransaction({ account: address, ...tx, maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 0n }))
        current!.end = now
      } else await env.mine(1)
      trace.push(`${clock()} ${action} ${asset === 'native' ? 'ETH' : 'mUSD'}`)
      if (random.chance(0.15)) await env.mine(random.int(1, 30))
      now = Number((await env.chain.getBlock()).timestamp)
    }

    for (let i = 0; i < STEPS; i++) {
      if (random.chance(0.12)) {
        // 浅重组：孤立接下来的一两步，时间不倒退
        const [id, saved] = [await env.chain.snapshot(), structuredClone(stays)]
        const before = now
        for (let n = random.int(1, 2); n > 0; n--) await act(random.pick(HOURS.slice(0, 2)))
        if (random.chance(0.6)) await poll()
        await env.chain.revert({ id })
        stays = saved
        now = random.chance(0.5) ? before : now
        trace.push(`${clock()} reorg`)
      }
      await act(random.pick(HOURS))
      if (random.chance(0.35)) await poll()
    }
    await poll()

    const hour = (time: number | null) => (time === null ? '仍在滞留' : `${((time - origin) / HOUR).toFixed(2)}h`)
    const context = (real: Stay[]) => [`真实滞留：${real.map((s) => `${hour(s.start)} → ${hour(s.end)}`).join('，')}`, ...trace].join('\n')
    for (const asset of assets) {
      const mine = alerts.filter((a) => a.asset === asset).map((a) => ({ ...a, from: a.at - a.hours * HOUR }))
      const real = stays.get(asset)!
      /** 起点被裁剪时只会报得更晚；浅重组可能让记录的起点早一两个小时。 */
      const within = (s: Stay, from: number) => from >= s.start - 2 * HOUR && from <= (s.end ?? polledAt)
      for (const a of mine.filter((x) => x.level === 'breach')) {
        assert.ok(real.some((s) => within(s, a.from) && (s.end ?? polledAt) - s.start >= 12 * HOUR), `虚假违约 ${a.symbol} ${hour(a.from)} → ${hour(a.at)}\n${context(real)}`)
      }
      for (const s of real) {
        const end = s.end ?? polledAt
        if (end - s.start < 12 * HOUR) continue
        // 状态被裁剪时原生币证实不了具体时长，但这段结束后的第一次核对之前必须报过警（at-risk，或证实得了的后半截已违约）；代币可由日志推算，必须是 breach
        const deadline = polls.find((p) => p >= end) ?? polledAt
        assert.ok(mine.some((a) => (a.level === 'breach' && within(s, a.from)) || (asset === 'native' && a.polledAt >= s.start && a.polledAt <= deadline)),
          `漏报 ${asset} ${hour(s.start)} → ${hour(end)}\n${context(real)}`)
      }
    }
  })
}
