import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createMarket, crossResource, preemption, PRICE } from '../../src/x402/market.ts'

test('C1-0 基线：没有攻击时，付一次款拿到一次内容', async (t) => {
  const m = await createMarket(t)
  const result = await m.naive.get(m.gas, 1)
  assert.equal(result.status, 200)
  assert.equal(result.body, '{"resource":"/gas"}')
  assert.equal(await m.settled(), 1)
})

test('C1-1 跨资源替换：买方付了钱被拒，攻击者没付钱却拿到同价的另一个资源', async (t) => {
  const m = await createMarket(t)
  const r = await crossResource(m, 'naive')
  assert.equal(r.attacker!.status, 200)
  assert.equal(r.attacker!.body, '{"resource":"/premium"}')
  assert.equal(r.buyer.status, 402)
  assert.deepEqual([r.charged, r.spent], [1, PRICE])
  assert.equal(await m.env.tokenBalance(m.env.usd, m.attacker.address), 0n, '攻击者自始至终没有稳定币')
})

test('C1-1 根因验证：只把 nonce 绑定到请求，其余不变，同一攻击失效', async (t) => {
  const m = await createMarket(t, { bindRequest: true })
  const r = await crossResource(m, 'guarded')
  assert.equal(r.attacker!.status, 402)
  assert.match(JSON.stringify(r.attacker!.required), /invalid_exact_evm_request_binding/)
  assert.equal(r.buyer.status, 200)
  assert.equal(r.charged, 1)
})

test('C1-2 抢先结算：买方付了五次钱，一次内容都没拿到', async (t) => {
  const m = await createMarket(t)
  const r = await preemption(m, 5)
  assert.equal(r.buyer.status, 402)
  assert.match(JSON.stringify(r.buyer.required), /invalid_transaction_state/)
  assert.deepEqual([r.charged, r.spent], [5, 5n * PRICE])
  assert.equal(await m.settled(), 5, '商户确实收到了全部五笔')
})

test('C1-2 根因验证：facilitator 按链上事实认账后，同一攻击只扣一次且正常交付', async (t) => {
  const m = await createMarket(t, { reconcile: true })
  const r = await preemption(m, 5)
  assert.equal(r.buyer.status, 200)
  assert.equal(r.charged, 1)
})
