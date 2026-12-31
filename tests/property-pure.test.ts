import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getAddress, parseGwei, type Address } from 'viem'
import { awaiting, backedOff, batch, candidates, nearSla, PRICE_REJECTIONS, sweepsInFlight, unsweptOf } from '../src/agent/proposals.ts'
import { starvedBy, type Started } from '../src/agent/service.ts'
import type { Observation } from '../src/agent/types.ts'
import { checkFees, computeInitialFees, computeReplacementFees, lowestReplacementFees, maxStep, minBump, type FeePolicy, type Headroom, type Market, type Previous } from '../src/shared/fees.ts'
import type { Fees } from '../src/shared/chain.ts'
import type { Proposal } from '../src/shared/protocol.ts'
import { PRICE_CODES } from '../src/agent/price-codes.ts'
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

  test(`零余量重试：带余量的被拒后逐级退到更低的价，付足市场小费的价一定过得了费率准入，种子 ${seed}`, async () => {
    const random = new Random(seed)
    let retried = 0
    for (let i = 0; i < CASES; i++) {
      const policy: FeePolicy = { feeCap: parseGwei(String(random.int(5, 80))), tipCap: parseGwei(String(random.int(1, 50) / 10)), baseMultiplier: 3n, baseBuffer: parseGwei('20') }
      const market = { baseFee: BigInt(Math.floor(random.next() * Number(policy.feeCap))), marketTip: BigInt(Math.floor(random.next() * 1.5 * Number(policy.tipCap))) }
      const last = random.chance(0.5) ? computeInitialFees(policy, { ...market, baseFee: market.baseFee / 2n }, 25n) : null
      const bid = (headroom: Headroom) => (last ? computeReplacementFees(policy, market, last, headroom) : headroom === 'least' ? null : computeInitialFees(policy, market, headroom))
      const code = random.pick(['COST_TOO_HIGH', 'NEEDS_GAS', 'BUDGET_EXCEEDED', 'BUSY', 'SIMULATION_FAILED'])
      const tried: Fees[] = []
      // 最后一档不保证付足市场小费，签名机可能以费率不合规拒绝它
      const inadmissible = random.chance(0.3)
      const accepted = random.int(2, 4)
      const result = await withoutHeadroom(random.pick([25n, 50n]), bid, async (fees) => {
        tried.push(fees)
        if (inadmissible && last && fees.maxFeePerGas < computeReplacementFees(policy, market, last, 0n)!.maxFeePerGas) return 'FEE_TOO_LOW'
        return tried.length < accepted ? code : null
      })
      if (tried.length === 0) {
        assert.equal(result, undefined)
        continue
      }
      assert.ok(result === null || result === code, '费率不合规不能掩盖原来的拒绝原因')
      if (tried.length > 1) {
        retried++
        assert.ok(tried.length <= 3)
        assert.ok(!['BUSY', 'SIMULATION_FAILED'].includes(code), '与价格无关的拒绝不重试')
        assert.ok(tried.every((fees, n) => n === 0 || fees.maxFeePerGas < tried[n - 1]!.maxFeePerGas), '一次比一次低')
      }
      const market0 = last ? computeReplacementFees(policy, market, last, 0n)!.maxFeePerGas : 0n
      for (const fees of tried.filter((f) => f.maxFeePerGas >= market0)) {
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

const show = (value: unknown): string => JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? String(v) : v))

const cooling = (at: number) => ({ retryAfter: new Date(at).toISOString(), coolsAt: new Date(at).toISOString() })

/** 几个地址各有几种资产，忙碌、退避、冷却、滞留时长与在途敞口都随机。 */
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
      ...(working === null && random.chance(0.2) ? cooling(now + random.pick([60_000, 1_200_000])) : {}),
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
  test(`拖延判定：确定性批次从不被判为拖延，也从不让不急的账户挤掉排不上的；临近 SLA 的归集每少归一截都会被判出，拿早已在冷却的账户当借口也没用，种子 ${seed}`, () => {
    const random = new Random(seed)
    let [near, partial, cooled, excuses, decoys] = [0, 0, 0, 0, 0]
    for (let i = 0; i < CASES * 5; i++) {
      const o = randomObservation(random)
      const started = (batch(o, candidates(o)) as unknown as Proposal[]).map((p): Started => ({ ...p, sent: p.method === 'gas.topUp' ? 0n : BigInt(p.amount) }))
      assert.deepEqual(starvedBy(o, started), [], show({ o, started }))
      const view = (p: { index: number; asset: string }) => o.accounts.find((a) => a.index === p.index && a.asset === p.asset)!
      // 冷却快结束的临近账户：批次替它留够了敞口，不急的再占进来就要被追究
      for (const a of o.accounts.filter((x) => backedOff(o, x) && awaiting(o, x) && unsweptOf(o, x) > 0n)) {
        const token = o.tokens.find((x) => x.asset === a.asset)!
        const calm = o.accounts.find((x) => x.asset === a.asset && x.index !== a.index && !nearSla(o, x))
        if (token.maxUnverified === null || !calm) continue
        const free = BigInt(token.maxUnverified) - BigInt(token.unverified!)
        const decoy = { index: calm.index, asset: calm.asset, amount: String(free), sent: free, method: 'erc20.transfer' } as unknown as Started
        if (free <= 0n) continue
        decoys++
        assert.ok(starvedBy(o, [decoy]).includes(a.index), show({ o, decoy }))
      }
      const waiting = o.accounts.filter((a) => nearSla(o, a) && !a.busy && !backedOff(o, a) && !started.some((p) => p.index === a.index))
      assert.ok(started.every((p) => p.method === 'gas.topUp' || nearSla(o, view(p)) || !waiting.some((a) => a.asset === p.asset)))
      near += waiting.length

      // 批次里有几笔才被告知仍在冷却：让出去的敞口不能算在排在后面的人头上
      const cooling = started.filter((p) => p.method !== 'gas.topUp' && random.chance(0.3)).map((p) => ({ index: p.index, asset: p.asset, amount: BigInt(p.amount) }))
      const rest = started.filter((p) => !cooling.some((c) => c.index === p.index))
      if (cooling.length > 0) {
        cooled++
        assert.deepEqual(starvedBy(o, rest, cooling), [], show({ o, rest, cooling }))
      }

      // 临近 SLA 的一笔故意少归一截，剩下的又够得上最小额
      const p = started.find((x) => x.method !== 'gas.topUp' && nearSla(o, view(x)) && BigInt(x.amount) > 2n)
      if (!p) continue
      const amount = (BigInt(p.amount) * BigInt(random.int(50, 97))) / 100n
      const left = BigInt(view(p).balance) - amount
      if (left < 100n || BigInt(p.amount) - amount <= 1n) continue
      partial++
      const short = started.map((x) => (x === p ? { ...p, amount: amount.toString(), sent: amount } : x))
      assert.ok(starvedBy(o, short).includes(p.index), show({ o, p, amount: String(amount) }))
      const resting = o.accounts.filter((a) => a.asset === p.asset && a.index !== p.index && backedOff(o, a))
      if (resting.length > 0) excuses++
      assert.ok(starvedBy(o, short, resting.map((a) => ({ index: a.index, asset: a.asset, amount: BigInt(a.balance) }))).includes(p.index), '观测里早就写明在冷却的，不能当借口')
    }
    assert.ok(near > CASES / 20 && partial > CASES / 20 && cooled > CASES / 20 && excuses > CASES / 20 && decoys > CASES / 20, `${near} / ${partial} / ${cooled} / ${excuses} / ${decoys}`)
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

test('价格类拒绝码：沙箱里的调度器与两个驱动用同一张表，任何一方漏掉一种，提案就会轮流被拒、永远办不成', () => {
  assert.deepEqual([...PRICE_REJECTIONS].sort(), [...PRICE_CODES, 'GAS_NOT_NEEDED'].sort())
})

// 1588831605：倍数为 1 且没有固定缓冲，base fee 上涨后较低的价才变得合法
for (const seed of new Set([...seeds(3), ...(process.env.FUZZ_SEED ? [] : [1588831605])])) {
  test(`最低合法出价：费率准入放行的每一种替换，签名机都给得出一个不更贵的最低价，它随 base fee 单调，驱动也出得到，种子 ${seed}`, () => {
    const random = new Random(seed)
    const [seen, text] = [new Map<string, number>(), (o: object) => show(o)]
    for (let i = 0; i < CASES * 5; i++) {
      const gwei = (min: number, max: number) => parseGwei((min + random.next() * (max - min)).toFixed(9))
      const policy: FeePolicy = {
        feeCap: gwei(5, 80), tipCap: gwei(0.1, 5),
        baseMultiplier: random.chance(0.7) ? BigInt(random.int(1, 4)) : undefined, baseBuffer: random.chance(0.7) ? (random.chance(0.3) ? gwei(0, 5) : gwei(5, 25)) : undefined,
      }
      const cap = Number(policy.feeCap) / 1e9
      const last = { maxFeePerGas: gwei(0.2 * cap, 1.3 * cap), maxPriorityFeePerGas: random.chance(0.2) ? policy.tipCap : gwei(0, 0.2 * cap) }
      if (last.maxPriorityFeePerGas > last.maxFeePerGas) last.maxPriorityFeePerGas = last.maxFeePerGas
      const baseFee = random.weighted({ under: 4, at: 2, over: 3 })
      const market: Market = {
        baseFee: baseFee === 'at' ? policy.feeCap : baseFee === 'under' ? gwei(0.1 * cap, cap) : policy.feeCap + 1n + gwei(0, cap),
        marketTip: random.chance(0.1) ? 0n : gwei(0, 6),
      }
      const previous: Previous = { fees: last, selfCancel: random.chance(0.2), coldMoved: random.chance(0.3), expiredAuth: random.chance(0.1) }
      const request = { attempt: random.chance(0.1) ? 11 : 1, last: previous, cancelNeeded: random.chance(0.1) }
      const passes = (fees: Fees, at = market) => {
        if (fees.maxPriorityFeePerGas > fees.maxFeePerGas) return false
        try {
          checkFees(policy, at, { ...request, fees })
          return true
        } catch {
          return false
        }
      }
      const lowest = lowestReplacementFees(policy, market, request)
      const [floor, tipFloor] = [minBump(last.maxFeePerGas), minBump(last.maxPriorityFeePerGas)]
      assert.ok(lowest.maxFeePerGas >= floor && lowest.maxPriorityFeePerGas >= tipFloor, '满足 +10% 加价')
      const tipCap = policy.tipCap
      const capped = market.marketTip < tipCap ? market.marketTip : tipCap
      const grid = [floor, maxStep(last.maxFeePerGas), policy.feeCap, market.baseFee, market.baseFee + capped, market.baseFee + tipCap, market.baseFee + tipFloor, lowest.maxFeePerGas, lowest.maxFeePerGas - 1n]
        .flatMap((maxFeePerGas) => [tipFloor, maxStep(last.maxPriorityFeePerGas), tipCap, market.marketTip, lowest.maxPriorityFeePerGas]
          .map((maxPriorityFeePerGas) => ({ maxFeePerGas, maxPriorityFeePerGas })))
        .filter((f) => f.maxFeePerGas >= floor && f.maxPriorityFeePerGas >= tipFloor)
      for (const fees of grid.filter((f) => passes(f))) {
        seen.set(baseFee, (seen.get(baseFee) ?? 0) + 1)
        const context = text({ policy, market, request, fees, lowest })
        assert.ok(lowest.maxFeePerGas <= fees.maxFeePerGas, `存在更低的合法价 ${context}`)
        // 抬价被拒后换成最低价再试，前提是这个价本身过得了准入
        if (lowest.maxFeePerGas < fees.maxFeePerGas) {
          // 手续费只由 maxFeePerGas 决定；没有固定缓冲的策略里，R8b 的上限随小费抬高，这时配上同样的小费（不超过单价本身）
          assert.ok(passes(lowest) || passes({ ...lowest, maxPriorityFeePerGas: fees.maxPriorityFeePerGas < lowest.maxFeePerGas ? fees.maxPriorityFeePerGas : lowest.maxFeePerGas }), `最低价过不了准入 ${context}`)
        }
      }
      // 固定缓冲装得下整个小费上限（或没有 R8b）时，市价越高，最低合法价只能越高；跨过 feeCap 的那一 wei 也不例外。
      // 否则 R8b 的上限会随 base fee 抬高，较低的价可能涨价后才合法：那就必须证实它在原来的市价下确实不合法
      const dearer = { ...market, baseFee: market.baseFee + (random.chance(0.5) ? 1n : gwei(0, 1)) }
      const next = lowestReplacementFees(policy, dearer, request)
      if (passes(lowest) && passes(next, dearer) && next.maxFeePerGas < lowest.maxFeePerGas) {
        const context = text({ policy, market, dearer, request, lowest, next })
        const steady = policy.baseBuffer === undefined ? policy.baseMultiplier === undefined : policy.baseBuffer >= tipCap
        assert.ok(!steady, `base fee 上涨，最低价反而下降 ${context}`)
        const tips = [tipFloor, capped, tipCap, next.maxPriorityFeePerGas, next.maxFeePerGas - market.baseFee, (tipCap * 10n) / 11n]
        assert.ok(tips.every((tip) => tip < tipFloor || !passes({ maxFeePerGas: next.maxFeePerGas, maxPriorityFeePerGas: tip })), `原来的市价下就有更低的合法价 ${context}`)
      }
      // 签名机据此认定「还办得成」的价，驱动逐级退让时一定出得到，否则两边会一直僵持
      if (market.baseFee <= policy.feeCap) {
        const rungs = [0n, 'least'] as const
        assert.ok(rungs.some((headroom) => computeReplacementFees(policy, market, last, headroom)!.maxFeePerGas === lowest.maxFeePerGas), text({ policy, market, last, lowest }))
      }
    }
    assert.ok(['under', 'at', 'over'].every((k) => (seen.get(k) ?? 0) > CASES / 10), show([...seen]))
  })
}

for (const seed of seeds(3)) {
  test(`拖延判定（原生币）：没用完的手续费与 L1 预留退回后仍不低于 T 的都会被判出，全额归集从不误判，种子 ${seed}`, () => {
    const random = new Random(seed)
    const T = 30_000_000_000_000_000n
    let trapped = 0
    for (let i = 0; i < CASES; i++) {
      const balance = T * 2n + BigInt(random.int(0, 1_000_000_000)) * 1_000_000_000n
      const maxFeePerGas = parseGwei(String(random.int(1, 50)))
      const o = {
        now: new Date(0).toISOString(), sla: { maxHours: 12, warnHours: 9 }, pending: [],
        tokens: [{ asset: 'native', threshold: T.toString(), maxUnverified: null, paused: false }],
        accounts: [{ index: 0, asset: 'native', balance: balance.toString(), ageHours: 8.5, busy: false }],
      } as unknown as Observation
      // 签名机从归集额里预留 gas 上限的手续费，OP Stack 上另按 L1 费用的 1.5 倍预留
      const rollup = random.chance(0.5) ? BigInt(random.int(0, 3_000)) * 1_000_000_000_000n : 0n
      const reserve = 21_000n * maxFeePerGas + (rollup * 3n) / 2n
      const sweep = (amount: bigint) => [{ index: 0, asset: 'native', method: 'native.transfer', amount: amount.toString(), sent: amount - reserve } as unknown as Started]
      assert.deepEqual(starvedBy(o, sweep(balance)), [])
      const left = T - (reserve * BigInt(random.int(1, 100))) / 100n
      // 实际只花掉一部分手续费与 L1 费用，其余退回
      const refund = (reserve * BigInt(random.int(0, 100))) / 100n
      if (left + refund < T) continue
      trapped++
      assert.deepEqual(starvedBy(o, sweep(balance - left)), [0])
    }
    assert.ok(trapped > CASES / 10, `${trapped}`)
  })
}
