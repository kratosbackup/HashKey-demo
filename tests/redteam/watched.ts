import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import { encodeFunctionData, erc20Abi, parseEther, type Address, type Hex } from 'viem'
import { connect } from '../../src/shared/chain.ts'
import { SlaWatchdog, type SlaAlert } from '../../src/watchdog/watchdog.ts'
import { setup, type Env } from '../harness.ts'
import { prunedNode } from './hardening-helpers.ts'
import { USD } from './support.ts'

export const HOUR = 3600
export const LIMIT = parseEther('0.03')

/** 单个充值地址的世界：at 把下一个区块定在 hour 小时，keep 不为 null 时节点只留最近 keep 个区块的状态。 */
export async function watched(t: TestContext) {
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
    query: (sql: string) => db.prepare(sql).all() as Record<string, unknown>[],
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
export async function inflatedLogs(env: Env, method: string, params: unknown[]): Promise<object> {
  const logs = await env.chain.request({ method, params } as never) as { data: Hex; topics: Hex[] }[]
  return { result: logs.map((l) => (BigInt(l.topics[1]!) === 0n ? { ...l, data: `0x${'f'.repeat(64)}` } : l)) }
}

export const brief = (alerts: SlaAlert[], asset: Address | 'native') => alerts.filter((a) => a.asset === asset).map((a) => [a.level, Math.round(a.hours)])
