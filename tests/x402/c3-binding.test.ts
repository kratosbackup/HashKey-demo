import assert from 'node:assert/strict'
import { test } from 'node:test'
import { requestHash } from '../../src/shared/x402.ts'
import { redirectTo } from '../../src/x402/attack.ts'
import { exchange } from '../../src/x402/client.ts'
import { createMarket } from '../../src/x402/market.ts'

test('C3 请求哈希与官方规范的测试向量一致', () => {
  // scheme_exact_evm.md「Test Vector」，只有域标签不同
  const hash = (url: string) => requestHash({ method: 'GET', url }, 'transaction-proof')
  assert.equal(hash('https://api.example.com/premium-data'), '0728d95cc572f28747725dbbb951cb49139051c4599e6e7dd3ddcd5d98488fa1')
  assert.equal(hash('https://api.example.com/other-data'), 'f2ddfb087d8bbc95f0a3e29af93e4f44628ac956a5d5819591619611a5b0ed9e')
  assert.notEqual(requestHash({ method: 'GET', url: 'https://api.example.com/premium-data' }), hash('https://api.example.com/premium-data'))
})

test('C3 兼容性：新客户端可用于旧服务端；旧客户端在新服务端被拒且不扣款', async (t) => {
  const [legacy, strict] = await Promise.all([createMarket(t), createMarket(t, { bindRequest: true })])
  assert.equal((await legacy.naive.get(legacy.gas, 1)).status, 200, '旧客户端 + 旧服务端')
  const upgraded = await legacy.authorize()
  assert.equal(upgraded.payload.salt, undefined, '旧服务端没有要求时，线上格式与今天完全相同')
  assert.equal((await exchange(legacy.gas, upgraded)).status, 200, '新客户端 + 旧服务端')
  assert.equal((await exchange(strict.gas, await strict.authorize())).status, 200, '新客户端 + 新服务端')

  const refused = await strict.naive.get(strict.gas, 1)
  assert.equal(refused.status, 402, '旧客户端 + 新服务端')
  assert.match(JSON.stringify(refused.required), /invalid_exact_evm_request_binding/)
  assert.equal(await strict.settled(), 1, '只有新客户端那一笔')
})

test('C3 降级：删掉盐或换掉请求哈希都不能绕过绑定', async (t) => {
  const m = await createMarket(t, { bindRequest: true })
  const payment = await m.authorize()
  const { salt, ...withoutSalt } = payment.payload
  assert.ok(salt)
  const other = { ...payment.accepted, extra: { ...payment.accepted.extra, requestHash: requestHash({ method: 'GET', url: m.premium }) } }
  for (const forged of [{ ...payment, payload: withoutSalt }, { ...payment, accepted: other }, payment]) {
    assert.equal((await exchange(`${m.origin}/premium`, redirectTo(forged, m.premium))).status, 402)
  }
  assert.equal(await m.settled(), 0)
  assert.equal((await exchange(m.gas, payment)).status, 200)
})
