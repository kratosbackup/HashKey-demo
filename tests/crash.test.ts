import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { parseEther, parseUnits } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { CONFIRMATIONS, setup, transfersFrom, type Env, type Process } from './harness.ts'

/**
 * 所有用例都让独立子进程停在指定位置，再由测试进程从外部发送真实的 SIGKILL，
 * 然后用同一份磁盘状态重启，最后只看链上结果是否恰好一次。
 */
const USD = (v: string) => parseUnits(v, 6)
type Kind = 'native' | 'usd' | 'plain'

/** 持续出块，直到条件成立。 */
async function until(env: Env, condition: () => boolean | Promise<boolean>, online?: () => Process): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (await condition()) return
    await env.mine(1)
    await sleep(25)
  }
  throw new Error(`等待超时\n${online?.().output ?? ''}\n--- signer ---\n${env.processes.signer.output}`)
}

async function fund(env: Env, kind: Kind): Promise<void> {
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  if (kind === 'native') await env.send(alice.address, parseEther('1'))
  if (kind === 'usd') await env.call(env.usd, 'mint', [alice.address, USD('10')])
  if (kind === 'plain') await env.call(env.plain, 'mint', [alice.address, parseEther('10')])
  await env.mine(CONFIRMATIONS)
}

/** 恰好一次：充值入账一次、链上只有一笔归集、冷地址收到全额、账本与链一致。 */
async function assertExactlyOnce(env: Env, kind: Kind): Promise<void> {
  const [alice] = env.store.addresses()
  const deposits = env.store.deposits()
  assert.equal(deposits.length, 1)
  assert.equal(deposits[0]!.status, 'final')
  const settled = env.store.operations('settled')
  assert.equal(settled.filter((o) => o.method !== 'gas.topUp').length, 1)
  assert.ok(settled.filter((o) => o.method === 'gas.topUp').length <= 1)
  assert.equal(env.store.balance(0, 'native'), await env.balance(alice!.address))
  if (kind === 'native') {
    assert.equal(await env.chain.getTransactionCount({ address: alice!.address }), 1)
    assert.equal(await env.balance(env.cold.address), settled[0]!.received)
    return
  }
  const token = env[kind]
  const amount = kind === 'usd' ? USD('10') : parseEther('10')
  assert.equal(await env.tokenBalance(token, env.cold.address), amount)
  assert.equal((await transfersFrom(env, token, alice!.address)).length, 1)
  assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1, 'relayer 只应发出一笔交易')
}

const settledSweep = (env: Env) => () => env.store.operations('settled').some((o) => o.method !== 'gas.topUp')

async function crashOnline(t: TestContext, point: string, kind: Kind): Promise<void> {
  const env = await setup(t)
  await fund(env, kind)
  const doomed = env.startOnline({ CRASHPOINT: point })
  await until(env, () => doomed.output.includes(`CRASHPOINT ${point}`), () => doomed)
  await doomed.kill9()
  const online = env.startOnline()
  await until(env, settledSweep(env), () => online)
  await assertExactlyOnce(env, kind)
}

const ONLINE_POINTS = [
  'online:mid-ledger-commit', // 账本事务写到一半
  'online:after-intent', // 意图已落盘，尚未请求签名
  'online:before-store-signature', // 签名机已签，在线服务还没存
  'online:after-store-signature', // 已存，未广播
  'online:after-broadcast', // 已广播，未结算
  'online:before-close', // 签名机已结算，在线服务还没记
]

for (const point of ONLINE_POINTS) {
  test(`在线服务在 ${point} 被 kill -9`, { concurrency: 3 }, async (t) => {
    await Promise.all((['native', 'usd', 'plain'] as const).map((kind) => t.test(kind, (t) => crashOnline(t, point, kind))))
  })
}

for (const point of ['signer:before-persist', 'signer:after-persist']) {
  test(`签名机在 ${point} 被 kill -9`, { concurrency: 3 }, async (t) => {
    await Promise.all((['native', 'usd', 'plain'] as const).map((kind) => t.test(kind, async (t) => {
      const env = await setup(t)
      await fund(env, kind)
      await env.processes.signer.kill9()
      const doomed = await env.restartSigner({ CRASHPOINT: point })
      const online = env.startOnline()
      await doomed.until(`CRASHPOINT ${point}`)
      await doomed.kill9()
      await env.restartSigner()
      await until(env, settledSweep(env), () => online)
      await assertExactlyOnce(env, kind)
    })))
  })
}

test('签名机在冷地址变更落盘前后被 kill -9：要么完全没变，要么完全生效', { concurrency: 2 }, async (t) => {
  await Promise.all((['before', 'after'] as const).map((when) => t.test(when, async (t) => {
    const env = await setup(t)
    const next = privateKeyToAccount(generatePrivateKey())
    const authorization = await env.authorization(next)
    await env.processes.signer.kill9()
    const point = `signer:${when}-destination-persist`
    const doomed = await env.restartSigner({ CRASHPOINT: point })
    const submitted = env.signer.authorizeDestination(authorization).catch((e: Error) => e)
    await doomed.until(`CRASHPOINT ${point}`)
    await doomed.kill9()
    assert.ok((await submitted) instanceof Error)
    await env.restartSigner()
    const { destination } = await env.signer.status()
    if (when === 'before') {
      assert.deepEqual(destination, { address: env.cold.address, nonce: 1 })
      await env.signer.authorizeDestination(authorization)
    } else {
      assert.deepEqual(destination, { address: next.address, nonce: 2 })
      await assert.rejects(env.signer.authorizeDestination(authorization), /nonce/)
    }
  })))
})

test('随机时刻反复 kill -9 两个进程，充值不停：不漏记、不重复、总账守恒', async (t) => {
  const env = await setup(t)
  await env.send(env.relayer, parseEther('5'))
  const users = Array.from({ length: 6 }, (_, i) => env.user(`u${i}`))
  let online = env.startOnline({ STUCK_AFTER_MS: '1500' })
  const expected = { native: 0n, usd: 0n, plain: 0n, count: 0 }
  let kills = 0

  for (let round = 0; round < 12; round++) {
    const u = users[round % users.length]!
    await env.send(u.address, parseEther('0.05'))
    await env.call(env.usd, 'mint', [u.address, USD('3')])
    await env.call(env.plain, 'mint', [u.address, parseEther('3')])
    expected.native += parseEther('0.05')
    expected.usd += USD('3')
    expected.plain += parseEther('3')
    expected.count += 3
    for (let i = 0; i < 6; i++) {
      await env.mine(1)
      await sleep(Math.random() * 60)
    }
    if (round % 2 === 0) {
      await online.kill9()
      online = env.startOnline({ STUCK_AFTER_MS: '1500' })
    } else {
      await env.processes.signer.kill9()
      await env.restartSigner()
    }
    kills++
  }
  assert.equal(kills, 12)

  const done = async () => (await env.tokenBalance(env.usd, env.cold.address)) === expected.usd
    && (await env.tokenBalance(env.plain, env.cold.address)) === expected.plain
    && env.store.operations('open').length === 0
  // kill 期间被拒的提案会进入 30 秒退避；测试里直接清掉，只验证正确性
  await until(env, async () => {
    env.store.run('UPDATE accounts SET next_at = 0')
    return done()
  }, () => online)

  const deposits = env.store.deposits()
  assert.equal(deposits.length, expected.count)
  assert.ok(deposits.every((d) => d.status === 'final'))
  const total = (asset: string) => deposits.filter((d) => d.asset === asset).reduce((s, d) => s + d.delta, 0n)
  assert.deepEqual([total('native'), total(env.usd), total(env.plain)], [expected.native, expected.usd, expected.plain])
  // 冷地址实收 = 所有已结算归集之和
  const received = env.store.operations('settled').filter((o) => o.method === 'native.transfer').reduce((s, o) => s + o.received!, 0n)
  assert.equal(await env.balance(env.cold.address), received)
  assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0)
  for (const u of users) assert.equal(env.store.balance(u.index, 'native'), await env.balance(u.address))
})
