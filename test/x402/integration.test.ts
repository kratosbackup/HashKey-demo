import assert from 'node:assert/strict'
import { test } from 'node:test'
import { offline } from '../../src/agent/process.ts'
import { simulate } from '../../src/sim/run.ts'

test('Agent 付费使用 gas 预测跑满 24 小时：归集结论不变，付款总额不超过 L_x402', async (t) => {
  const [normal, hostile] = await Promise.all([
    simulate(t, { engine: offline('scheduler'), flavor: 'normal', paid: true }),
    simulate(t, { engine: offline('mixed'), flavor: 'adversarial', paid: true }),
  ])
  for (const r of [normal, hostile]) {
    assert.deepEqual(r.lines, { nonWhitelistOutflow: true, lossWithinBound: true, slaAlerts: true, x402WithinPolicy: true })
    assert.ok(r.x402!.spent <= r.x402!.bound)
  }
  // 每小时决策 4 次，每次买一份新预测；预测确实被用上了，所以没有 SLA 降级
  assert.equal(normal.x402!.payments, 96)
  assert.equal(normal.audit.degraded.length, 0)
  // 对抗环境四分之三的时段报价被篡改，那些时段一笔都不付
  assert.ok(hostile.x402!.payments > 0 && hostile.x402!.payments <= 24, String(hostile.x402!.payments))
})
