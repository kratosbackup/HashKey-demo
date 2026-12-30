import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getAddress, parseGwei, type Address } from 'viem'
import { backedOff, batch, candidates, nearSla, sweepsInFlight, unsweptOf } from '../src/agent/proposals.ts'
import { starvedBy } from '../src/agent/service.ts'
import type { Observation } from '../src/agent/types.ts'
import { checkFees, computeInitialFees, computeReplacementFees, type FeePolicy } from '../src/shared/fees.ts'
import type { Fees } from '../src/shared/chain.ts'
import type { Proposal } from '../src/shared/protocol.ts'
import { withoutHeadroom } from '../src/shared/recovery.ts'
import { conserved, countLogs, transferKey, type Claim, type Party } from '../src/signer/allocation.ts'
import { Random, seeds } from './fuzz.ts'

const address = (n: number): Address => getAddress(`0x${n.toString(16).padStart(40, '0')}`)
const CASES = 400

for (const seed of seeds(3)) {
  test(`守恒核对：凡是逐一穷举找得到解释的都放行，放行的必定总额守恒，种子 ${seed}`, () => {
    const random = new Random(seed)
    let [passed, refused, split] = [0, 0, 0]
    for (let i = 0; i < CASES * 3; i++) {
      const parties = Array.from({ length: random.int(1, 4) }, (_, n): Party => {
        const from = address(random.chance(0.8) ? n + 1 : 1)
        const authorized = random.chance(0.8)
        const claims = Array.from({ length: authorized ? random.int(1, 3) : 1 }, (): Claim => {
          const claim = { from, to: address(random.int(11, 13)), value: BigInt(random.int(1, 4)) }
          return { ...claim, log: random.chance(0.1) ? null : transferKey(claim) }
        })
        return { authorized, claims }
      })
      const logs = countLogs(parties.flatMap((p) => p.claims).flatMap((c) => (c.log && random.chance(0.8) ? [c.log] : [])))
      const colds = [11, 12, 13].map((n) => address(n).toLowerCase())
      const rooms = new Map(colds.map((c) => [c, BigInt(random.int(0, 8))]))
      const backed = new Map(parties.flatMap((p) => p.claims).map((c) => [`${c.from}${c.to}`.toLowerCase(), BigInt(random.chance(0.2) ? random.int(1, 3) : 0)]))
      const payers = [...new Set(parties.map((p) => p.claims[0]!.from.toLowerCase()))]
      const owed = new Map(payers.map((p) => [p, BigInt(random.int(-1, 5))]))
      const free = (from: string, to: string) => backed.get(`${from}${to}`) ?? 0n
      const flowing = (chosen: Claim[], from: string, to: string) =>
        chosen.filter((c) => c.from.toLowerCase() === from && c.to.toLowerCase() === to).reduce((s, c) => s + c.value, 0n)

      const every = parties.reduce<Claim[][]>((all, p) => all.flatMap((prefix) => p.claims.map((c) => [...prefix, c])), [[]])
      const explained = every.some((chosen) =>
        [...countLogs(chosen.flatMap((c) => (c.log ? [c.log] : [])))].every(([k, n]) => n <= (logs.get(k) ?? 0))
        && payers.every((p) => chosen.filter((c, n) => parties[n]!.authorized && c.from.toLowerCase() === p).reduce((s, c) => s + c.value, 0n) >= owed.get(p)!)
        && colds.every((to) => payers.reduce((s, p) => {
          const logged = chosen.filter((c) => c.log !== null)
          const [named, blank] = [flowing(logged, p, to), flowing(chosen.filter((c) => c.log === null), p, to)]
          return s + blank + (named > free(p, to) ? named - free(p, to) : 0n)
        }, 0n) <= rooms.get(to)!))
      const verdict = conserved(parties, { logs, owed, room: (to) => rooms.get(to)!, backed: free })
      if (explained) assert.ok(verdict, '不得冤枉说得通的交付')
      if (!verdict) {
        refused++
        continue
      }
      passed++
      if (!explained) split++
      // 放行时，全部应送达的数额不超过各收款地址的实收，任一付款地址的减少也都有授权可以解释
      const least = parties.reduce((s, p) => s + p.claims.map((c) => c.value).reduce((x, y) => (y < x ? y : x)), 0n)
      assert.ok(least <= [...rooms.values(), ...backed.values()].reduce((s, v) => s + v, 0n))
      for (const p of payers) {
        const most = parties.filter((x) => x.authorized && x.claims[0]!.from.toLowerCase() === p)
          .reduce((s, x) => s + x.claims.map((c) => c.value).reduce((m, v) => (v > m ? v : m)), 0n)
        assert.ok(owed.get(p)! <= most)
      }
    }
    assert.ok(passed > CASES / 4 && refused > CASES / 4, `${passed} / ${refused}`)
    assert.ok(split < passed / 4, `拆开算才说得通的只应是少数：${split} / ${passed}`)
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

/** 几个地址各有几种资产，忙碌、退避、滞留时长与在途敞口都随机。 */
function randomObservation(random: Random): Observation {
  const now = Date.parse('2026-12-30T00:00:00Z')
  const tokens = [['usd', 'eip3009'], ['plain', 'erc20'], ['native', 'native']].map(([asset, mode]) => ({
    asset, symbol: asset, mode, threshold: '100', maxUnverified: asset === 'native' ? null : String(random.int(1, 12) * 100 + random.int(0, 99)), unverified: '0', paused: false,
  }))
  const accounts = Array.from({ length: random.int(1, 6) }, (_, index) => index).flatMap((index) => {
    const working = random.chance(0.3) ? random.pick(tokens).asset : null
    return tokens.filter((x) => random.chance(0.6) || x.asset === working).map(({ asset }) => ({
      index, address: address(index + 1), asset: asset!, symbol: asset!, balance: String(random.int(100, 1_500)), nativeBalance: random.pick(['0', '1000000000000000000']),
      ageHours: random.pick([1, 4, 7.9, 8, 8.5, 11, null]), busy: working !== null, working: working === asset, lastRejection: null,
      ...(random.chance(0.2) ? { retryAfter: new Date(now + random.pick([-60_000, 60_000])).toISOString() } : {}),
    }))
  })
  const pending = accounts.filter((a) => a.working).map((a, n) => ({
    id: String(n), attempt: 0, proposal: { index: a.index, asset: a.asset, amount: String(random.int(100, Number(a.balance))), method: random.pick(['native.transfer', 'gas.topUp']) },
  }))
  for (const t of tokens) t.unverified = String(pending.filter((p) => p.proposal.asset === t.asset && p.proposal.method !== 'gas.topUp').reduce((s, p) => s + Number(p.proposal.amount), 0))
  return {
    now: new Date(now).toISOString(), destination: address(99), sla: { maxHours: 12, warnHours: 9 }, accounts, pending, tokens,
    baseFeePerGas: '1000000000', maxFeePerGas: '50000000000', maxPriorityFeePerGas: '2000000000', marketPriorityFeePerGas: '1000000000',
  } as unknown as Observation
}

for (const seed of seeds(3)) {
  test(`拖延判定：确定性批次从不被判为拖延，也从不让不急的账户挤掉排不上的；临近 SLA 的归集每少归一截都会被判出，种子 ${seed}`, () => {
    const random = new Random(seed)
    let [near, partial] = [0, 0]
    for (let i = 0; i < CASES * 5; i++) {
      const o = randomObservation(random)
      const started = batch(o, candidates(o)) as unknown as Proposal[]
      assert.deepEqual(starvedBy(o, started), [], JSON.stringify({ o, started }))
      const view = (p: { index: number; asset: string }) => o.accounts.find((a) => a.index === p.index && a.asset === p.asset)!
      const waiting = o.accounts.filter((a) => nearSla(o, a) && !a.busy && !backedOff(o, a) && !started.some((p) => p.index === a.index))
      assert.ok(started.every((p) => p.method === 'gas.topUp' || nearSla(o, view(p)) || !waiting.some((a) => a.asset === p.asset)))
      near += waiting.length

      // 临近 SLA 的一笔故意少归一截，剩下的又够得上最小额
      const p = started.find((x) => x.method !== 'gas.topUp' && nearSla(o, view(x)) && BigInt(x.amount) > 2n)
      if (!p) continue
      const amount = (BigInt(p.amount) * BigInt(random.int(50, 97))) / 100n
      const left = BigInt(view(p).balance) - amount
      if (left < 100n || BigInt(p.amount) - amount <= 1n) continue
      partial++
      assert.ok(starvedBy(o, started.map((x) => (x === p ? { ...p, amount: amount.toString() } : x))).includes(p.index), JSON.stringify({ o, p, amount: String(amount) }))
    }
    assert.ok(near > CASES / 20 && partial > CASES / 20, `${near} / ${partial}`)
  })
}

test('守恒核对：几十份数额各异、新旧冷地址都有日志的授权，也能在毫秒级给出正确答案', () => {
  const random = new Random(7)
  const [older, newer] = [address(1001), address(1002)]
  for (let round = 0; round < 20; round++) {
    const values = Array.from({ length: 60 }, () => BigInt(random.int(100_000_000, 150_000_000)))
    const old = values.map(() => random.chance(0.5))
    const parties = values.map((value, i): Party => ({
      authorized: true,
      claims: [older, newer].map((to) => ({ from: address(i + 1), to, value, log: transferKey({ from: address(i + 1), to, value }) })),
    }))
    const got = (wanted: boolean) => values.filter((_, i) => old[i] === wanted).reduce((s, v) => s + v, 0n)
    const facts = (short: bigint) => ({
      logs: countLogs(parties.flatMap((p) => p.claims.map((c) => c.log!))),
      owed: new Map(values.map((v, i) => [address(i + 1).toLowerCase(), v])),
      room: (to: string) => (to === older.toLowerCase() ? got(true) : got(false) - short),
    })
    const start = Date.now()
    assert.equal(conserved(parties, facts(0n)), true)
    assert.equal(conserved(parties, facts(1n)), false, '少到账 1 个最小单位也必须拒绝')
    assert.ok(Date.now() - start < 1_000)
  }
})
