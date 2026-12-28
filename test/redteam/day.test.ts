import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { offline } from '../../src/agent/process.ts'
import { formatUsd, lossBound } from '../../src/signer/loss-bound.ts'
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

test('文档里的 L 与示例策略算出来的一致', () => {
  const l = formatUsd(lossBound(loadPolicy('policy.example.json')).total).replace(/\.00$/, '')
  for (const file of ['THREAT_MODEL.md', 'README.md']) {
    assert.ok(readFileSync(file, 'utf8').replaceAll(',', '').includes(l), `${file} 里没有 ${l}`)
  }
})
