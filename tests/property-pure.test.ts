import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getAddress, parseGwei, type Address } from 'viem'
import { batch, candidates, nearSla, sweepsInFlight, unsweptOf } from '../src/agent/proposals.ts'
import type { Observation } from '../src/agent/types.ts'
import { checkFees, computeInitialFees, computeReplacementFees, type FeePolicy } from '../src/shared/fees.ts'
import type { Fees } from '../src/shared/chain.ts'
import { withoutHeadroom } from '../src/shared/recovery.ts'
import { assignments, countLogs, transferKey, type Claim } from '../src/signer/allocation.ts'
import { Random, seeds } from './fuzz.ts'

const address = (n: number): Address => getAddress(`0x${n.toString(16).padStart(40, '0')}`)
const CASES = 400

for (const seed of seeds(3)) {
  test(`多重归因：列出的分配与逐一穷举完全一致，剪枝不漏解，种子 ${seed}`, () => {
    const random = new Random(seed)
    for (let i = 0; i < CASES; i++) {
      const claim = (): Claim => {
        const t = { from: address(random.int(1, 2)), to: address(random.int(3, 5)), value: BigInt(random.int(1, 3)) }
        return { ...t, log: random.chance(0.15) ? null : transferKey(t) }
      }
      const parties = Array.from({ length: random.int(0, 4) }, () => Array.from({ length: random.int(1, 3) }, claim))
      const pool = parties.flat().flatMap((c) => (c.log && random.chance(0.6) ? [c.log] : []))
      const logs = countLogs(pool)
      const limit = BigInt(random.int(1, 9))
      // 应收只增不减，所以按前缀剪枝与最后再筛应得到同一批解
      const viable = (chosen: Claim[]) => chosen.reduce((s, c) => s + c.value, 0n) <= limit
      const every = parties.reduce<Claim[][]>((all, options) => all.flatMap((prefix) => options.map((c) => [...prefix, c])), [[]])
      const legal = every.filter((chosen) => [...countLogs(chosen.flatMap((c) => (c.log ? [c.log] : [])))].every(([k, n]) => n <= (logs.get(k) ?? 0)))
      const text = (list: Claim[][]) => list.map((chosen) => chosen.map((c) => `${transferKey(c)}/${c.log === null}`).join(' ')).sort()
      assert.deepEqual(text([...assignments(parties, logs)]), text(legal))
      assert.deepEqual(text([...assignments(parties, logs, viable)]), text(legal.filter(viable)))
    }
  })

  test(`零余量重试：带余量的被拒后只再试一次更低的价，且这个价一定过得了费率准入，种子 ${seed}`, async () => {
    const random = new Random(seed)
    let retried = 0
    for (let i = 0; i < CASES; i++) {
      const policy: FeePolicy = { feeCap: parseGwei(String(random.int(5, 80))), tipCap: parseGwei(String(random.int(1, 50) / 10)), baseMultiplier: 3n, baseBuffer: parseGwei('20') }
      const market = { baseFee: BigInt(Math.floor(random.next() * Number(policy.feeCap))), marketTip: BigInt(Math.floor(random.next() * 1.5 * Number(policy.tipCap))) }
      const last = random.chance(0.5) ? computeInitialFees(policy, { ...market, baseFee: market.baseFee / 2n }, 25n) : null
      const bid = (pct: bigint) => (last ? computeReplacementFees(policy, market, last, pct) : computeInitialFees(policy, market, pct))
      const code = random.pick(['COST_TOO_HIGH', 'NEEDS_GAS', 'BUDGET_EXCEEDED', 'BUSY', 'SIMULATION_FAILED'])
      const tried: Fees[] = []
      const result = await withoutHeadroom(random.pick([25n, 50n]), bid, async (fees) => {
        tried.push(fees)
        return tried.length === 1 ? code : null
      })
      if (tried.length === 0) {
        assert.equal(result, undefined)
        continue
      }
      if (tried.length === 1) assert.equal(result, code)
      else {
        retried++
        assert.equal(result, null)
        assert.equal(tried.length, 2)
        assert.ok(!['BUSY', 'SIMULATION_FAILED'].includes(code), '与价格无关的拒绝不重试')
        assert.ok(tried[1]!.maxFeePerGas < tried[0]!.maxFeePerGas)
      }
      for (const fees of tried) {
        const previous = last ? { fees: last, selfCancel: false, coldMoved: true, expiredAuth: false } : undefined
        checkFees(policy, market, { attempt: last ? 1 : 0, fees, last: previous, cancelNeeded: false })
      }
    }
    assert.ok(retried > CASES / 20, `只有 ${retried} 次走到重试`)
  })

  test(`敞口分配：不超过单代币上限，不急的账户从不占用临近 SLA 账户还要用的部分，种子 ${seed}`, () => {
    const random = new Random(seed)
    let reservedCases = 0
    for (let i = 0; i < CASES; i++) {
      const now = Date.parse('2026-12-30T00:00:00Z')
      const maxUnverified = random.int(3, 12) * 100
      const accounts = Array.from({ length: random.int(1, 6) }, (_, index) => ({
        index, address: address(index + 1), asset: 'usd', symbol: 'mUSD', balance: String(random.int(1, 15) * 100), nativeBalance: '0',
        ageHours: random.pick([1, 4, 7.9, 8, 8.5, 11, null]), busy: random.chance(0.3),
        ...(random.chance(0.2) ? { retryAfter: new Date(now + random.pick([-60_000, 60_000])).toISOString() } : {}),
      }))
      const pending = accounts.filter((a) => a.busy).map((a, n) => ({
        id: String(n), attempt: 0, proposal: { index: a.index, asset: 'usd', amount: String(Math.min(Number(a.balance), 100)), method: random.pick(['erc3009.transferWithAuthorization', 'gas.topUp']) },
      }))
      const o = {
        now: new Date(now).toISOString(), destination: address(99), sla: { maxHours: 12, warnHours: 9 }, accounts, pending,
        tokens: [{ asset: 'usd', symbol: 'mUSD', mode: 'eip3009', threshold: '100', maxUnverified: String(maxUnverified), unverified: '0', paused: false }],
      } as unknown as Observation
      const out = batch(o, candidates(o), { maxFeePerGas: 2n, maxPriorityFeePerGas: 1n })
      const amount = (list: typeof out) => list.reduce((s, p) => s + BigInt(p.amount as string), 0n)
      const left = BigInt(maxUnverified) - sweepsInFlight(o).reduce((s, p) => s + p.amount, 0n)
      assert.ok(amount(out) <= (left > 0n ? left : 0n))
      assert.equal(new Set(out.map((p) => p.index)).size, out.length, '同一地址每轮只归集一笔')
      const view = (index: unknown) => o.accounts.find((a) => a.index === index)!
      assert.ok(out.every((p) => !view(p.index).busy))
      const calm = out.filter((p) => !nearSla(o, view(p.index)))
      const blocked = o.accounts.filter((a) => a.busy && nearSla(o, a) && !(a.retryAfter && Date.parse(a.retryAfter) > now))
      const needed = blocked.reduce((s, a) => s + unsweptOf(o, a), 0n)
      if (calm.length > 0) assert.ok(left - amount(out) >= needed)
      if (needed > 0n) reservedCases++
    }
    assert.ok(reservedCases > CASES / 20)
  })
}

test('多重归因：大量说不通的授权挤在一笔交易里时，搜索有上限，不会拖住签名机', () => {
  const from = address(1)
  const options = [2, 3, 4].map((n): Claim => ({ from, to: address(n), value: 1n, log: null }))
  const start = Date.now()
  let seen = 0
  for (const chosen of assignments(Array.from({ length: 40 }, () => options), new Map())) seen += chosen.length > 0 ? 1 : 0
  assert.ok(seen < 10_000)
  assert.ok(Date.now() - start < 1_000)
})
