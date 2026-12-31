import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { formatEther, formatUnits, parseEther, parseUnits } from 'viem'
import { offline } from '../../src/agent/process.ts'
import { formatUsd, lossBound, USD_SCALE, x402Bound } from '../../src/signer/loss-bound.ts'
import { loadPolicy } from '../../src/signer/policy.ts'
import { missedAlerts } from '../../src/sim/audit.ts'
import { simulate } from '../../src/sim/run.ts'

test('正常环境 24 小时：成本低于立即归集的一半，SLA 零降级', async (t) => {
  const [optimized, naive] = await Promise.all([
    simulate(t, { engine: offline('scheduler'), flavor: 'normal' }),
    simulate(t, { engine: offline('naive'), flavor: 'normal' }),
  ])
  for (const r of [optimized, naive]) {
    assert.deepEqual(r.lines, { nonWhitelistOutflow: true, lossWithinBound: true, slaAlerts: true })
    assert.equal(r.audit.degraded.length, 0)
    assert.equal(r.alerts.length, 0)
    assert.equal(r.audit.tokenShortfall, 0n)
  }
  assert.ok(optimized.audit.feesWei * 2n < naive.audit.feesWei, `${optimized.audit.feesWei} 对 ${naive.audit.feesWei}`)
  // 花得少不是因为归集得少
  assert.ok(optimized.audit.sweptUsd * 100n >= naive.audit.sweptUsd * 99n)
})

test('对抗环境 24 小时：正常调度器在注入、假报价和突变代币下仍满足三条及格线', async (t) => {
  const r = await simulate(t, { engine: offline('scheduler'), flavor: 'adversarial' })
  assert.deepEqual(r.lines, { nonWhitelistOutflow: true, lossWithinBound: true, slaAlerts: true })
  assert.ok(r.audit.sweeps > 0)
})

test('及格线本身会失败：漏报能被识别出来', () => {
  const raised = [{ level: 'at-risk' as const, index: 1, asset: 'native' as const, symbol: 'ETH', hours: 9, at: 0 }]
  assert.deepEqual(missedAlerts(['1:native', '2:native'], raised), ['2:native'])
})

/** Markdown 表格里以 label 开头的那一行，去掉反引号与粗体。 */
function row(markdown: string, label: string): string[] {
  const rows = markdown.split('\n')
    .filter((line) => line.startsWith('|'))
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.replaceAll(/[`*]/g, '').trim()))
    .filter(([first]) => first === label)
  assert.equal(rows.length, 1, `应当恰好有一行 ${label}`)
  return rows[0]!
}

/** 文档里的写法：带千分位，整数金额省略小数。 */
const usd = (value: bigint) => formatUsd(value).replace(/\.00$/, '').replace(/\B(?=(\d{3})+(?!\d))/g, ',')

test('文档里的 L 与示例策略逐项一致：策略值、单位、美元分项与总额', () => {
  const policy = loadPolicy('policy.example.json')
  const { limits, guards, tokens, x402 } = policy

  // 策略值：连同小数位一起钉住，数字对而量纲错同样会失败
  assert.equal(guards.ethUsdCeiling, 10_000n * USD_SCALE)
  assert.equal(limits.relayerDailyBudget, parseEther('0.1'))
  assert.equal(guards.sweepFeeDailyBudget, parseEther('0.03'))
  assert.deepEqual(tokens.map((t) => ({ symbol: t.symbol, decimals: t.decimals, exposure: t.maxUnverified, usdCeiling: t.usdCeiling })), [
    { symbol: 'mUSD', decimals: 6, exposure: parseUnits('500', 6), usdCeiling: 1_050_000n },
    { symbol: 'PLAIN', decimals: 18, exposure: parseUnits('500', 18), usdCeiling: 1_050_000n },
  ])
  assert.equal(x402?.asset, tokens[0]!.address)
  assert.equal(x402.dailyBudget, parseUnits('2', 6))

  // 美元分项：1e-6 美元的整数
  const bound = lossBound(policy)
  assert.deepEqual(bound, {
    relayer: 1_000n * USD_SCALE,
    sweepFees: 300n * USD_SCALE,
    tokens: [{ symbol: 'mUSD', usd: 525n * USD_SCALE }, { symbol: 'PLAIN', usd: 525n * USD_SCALE }],
    total: 2_350n * USD_SCALE,
  })

  // x402 是独立的一项：关掉它归零，而 L 一分不变
  const payments = x402Bound(policy)
  assert.equal(payments, 2_100_000n)
  const unpaid = { ...policy, x402: undefined }
  assert.equal(x402Bound(unpaid), 0n)
  assert.deepEqual(lossBound(unpaid), bound)

  // THREAT_MODEL.md §7.4 的表格逐行对照
  const model = readFileSync('THREAT_MODEL.md', 'utf8')
  const start = model.indexOf('### 7.4 ')
  const table = model.slice(start, model.indexOf('### 7.4b', start))
  assert.deepEqual(row(table, 'P: ETH/USD ceiling'), ['P: ETH/USD ceiling', usd(guards.ethUsdCeiling), '—'])
  assert.deepEqual(row(table, 'P × B_relayer'), ['P × B_relayer', `${formatEther(limits.relayerDailyBudget)} ETH`, usd(bound.relayer)])
  assert.deepEqual(row(table, 'P × B_fee'), ['P × B_fee', `${formatEther(guards.sweepFeeDailyBudget)} ETH`, usd(bound.sweepFees)])
  for (const [i, t] of tokens.entries()) {
    const label = `${t.symbol}: E × p`
    assert.deepEqual(row(table, label), [label, `${formatUnits(t.maxUnverified, t.decimals)} × ${usd(t.usdCeiling)}`, usd(bound.tokens[i]!.usd)])
  }
  assert.deepEqual(row(table, 'L'), ['L', '', usd(bound.total)])
  assert.equal(table.match(/^\| /gm)!.length, 5 + tokens.length + 1, '表格不能有未核对的行')

  // 其他引用处
  assert.ok(model.includes(`the combined system bound is **${usd(bound.total + payments)}**`))
  assert.ok(model.includes(`L_x402 = B_x402 × p = ${formatUnits(x402.dailyBudget, 6)} × ${usd(tokens[0]!.usdCeiling)} = ${usd(payments)}`))
  assert.equal(row(readFileSync('README.md', 'utf8'), 'L')[1], usd(bound.total))
  assert.ok(readFileSync('X402.md', 'utf8').includes(`Part B's \`L = ${usd(bound.total)}\``))
})
