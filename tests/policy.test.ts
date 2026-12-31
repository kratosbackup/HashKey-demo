import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { statSync } from 'node:fs'
import { connect } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { parseEther, parseGwei, parseTransaction, parseUnits } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Rejection, type Proposal, type RejectionCode } from '../src/shared/protocol.ts'
import { fileURLToPath } from 'node:url'
import { readFileSync } from 'node:fs'
import { loadPolicy, policySchema } from '../src/signer/policy.ts'
import { CONFIRMATIONS, setup, type Env, type Options } from './harness.ts'

const USD = (v: string) => parseUnits(v, 6)

const rejectsWith = (promise: Promise<unknown>, code: RejectionCode, label = '') =>
  assert.rejects(promise, (err) => err instanceof Rejection && err.code === code || assert.fail(`${label} 期望 ${code}，实际 ${(err as Rejection).code}: ${err}`))

/** 直接扮演被攻破的在线服务，向签名机提交任意提案。 */
async function attacker(t: Parameters<typeof setup>[0], options?: Options) {
  const env = await setup(t, options)
  const users = [0, 1, 2, 3].map((i) => env.user(`u${i}`))
  await env.send(env.relayer, parseEther('1'))
  for (const u of users) {
    await env.call(env.usd, 'mint', [u.address, USD('1000')])
    await env.call(env.plain, 'mint', [u.address, parseEther('1000')])
  }
  await env.send(users[0]!.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const relay = (overrides: Partial<Proposal> = {}): Proposal => ({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: 0, asset: env.usd,
    amount: USD('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...overrides,
  })
  return { env, users, relay }
}

const raw = (env: Env, line: string) =>
  new Promise<string>((resolve, reject) => {
    const socket = connect(env.paths.socket)
    let out = ''
    socket.on('connect', () => socket.write(`${line}\n`)).on('data', (c) => (out += c)).on('close', () => resolve(out)).on('error', reject)
  })

test('方法白名单：approve / permit / 任意调用一律拒绝，多余字段在协议层就被拒绝', async (t) => {
  const { env, relay } = await attacker(t)
  for (const method of ['approve', 'permit', 'increaseAllowance', 'transferFrom', 'erc20.approve', 'erc20.permit', 'raw', '', '__proto__']) {
    await rejectsWith(env.signer.propose(relay({ method })), 'METHOD_NOT_ALLOWED', method)
  }
  for (const extra of [{ data: '0x095ea7b3' }, { to: env.cold.address }, { nonce: 0 }, { gas: '1' }]) {
    await rejectsWith(env.signer.propose({ ...relay(), ...extra } as Proposal), 'BAD_REQUEST', JSON.stringify(extra))
  }
  for (const line of ['', 'not json', '{}', '{"op":"sign","hash":"0x00"}', '{"op":"exportKeys"}', '[]']) {
    assert.equal(JSON.parse(await raw(env, line)).code, 'BAD_REQUEST', line)
  }
  // 超长请求直接断开，签名机仍可用
  assert.equal(await raw(env, 'x'.repeat(200_000)).catch(() => ''), '')
  assert.ok((await env.signer.status()).destination)
})

test('收款地址、资产、序号、链：逐项拒绝', async (t) => {
  const { env, users, relay } = await attacker(t)
  const thief = privateKeyToAccount(generatePrivateKey()).address
  const cases: [string, Partial<Proposal>, RejectionCode][] = [
    ['攻击者地址', { destination: thief }, 'DESTINATION_NOT_ALLOWED'],
    ['另一个充值地址', { destination: users[1]!.address }, 'DESTINATION_NOT_ALLOWED'],
    ['补 gas 给攻击者', { method: 'gas.topUp', asset: env.plain, amount: parseEther('10').toString(), index: 1, destination: thief }, 'DESTINATION_NOT_ALLOWED'],
    ['补 gas 给冷地址', { method: 'gas.topUp', asset: env.plain, amount: parseEther('10').toString(), index: 1 }, 'DESTINATION_NOT_ALLOWED'],
    ['未列入白名单的代币', { asset: thief }, 'ASSET_NOT_ALLOWED'],
    ['方法与代币类型不符', { asset: env.plain }, 'ASSET_NOT_ALLOWED'],
    ['原生币走代币方法', { asset: 'native' }, 'ASSET_NOT_ALLOWED'],
    ['代币走原生币方法', { method: 'native.transfer' }, 'ASSET_NOT_ALLOWED'],
    ['序号越界', { index: 51 }, 'INDEX_OUT_OF_RANGE'],
    ['其他链', { chainId: 1 }, 'WRONG_CHAIN'],
    ['金额超过余额', { amount: USD('1001').toString() }, 'INSUFFICIENT_BALANCE'],
    ['首次 attempt 不为 0', { attempt: 1 }, 'ATTEMPT_OUT_OF_ORDER'],
  ]
  for (const [label, overrides, code] of cases) await rejectsWith(env.signer.propose(relay(overrides)), code, label)
})

test('费用与经济门槛', async (t) => {
  const { env, relay } = await attacker(t, { limits: { minValueToCost: 5 } })
  const fee = (max: string, tip: string) => ({ maxFeePerGas: parseGwei(max).toString(), maxPriorityFeePerGas: parseGwei(tip).toString() })
  await rejectsWith(env.signer.propose(relay(fee('51', '1'))), 'FEE_TOO_HIGH')
  await rejectsWith(env.signer.propose(relay(fee('50', '6'))), 'FEE_TOO_HIGH')
  await rejectsWith(env.signer.propose(relay(fee('1', '2'))), 'FEE_TOO_HIGH')
  await rejectsWith(env.signer.propose(relay({ amount: '999999' })), 'BELOW_MINIMUM')
  // 1 mUSD 按策略价值 0.0003 ETH，低于 5 倍手续费
  await rejectsWith(env.signer.propose(relay({ amount: USD('1').toString(), ...fee('10', '1') })), 'UNECONOMIC')
  await env.signer.propose(relay(fee('10', '1')))
})

test('gas 用量上限与单笔总手续费上限', async (t) => {
  const { env, relay } = await attacker(t, { limits: { gas: { native: 60_000, erc20: 120_000, eip3009: 30_000, topUp: 60_000 }, maxCostPerTx: '0.0001' } })
  await rejectsWith(env.signer.propose(relay()), 'GAS_LIMIT_EXCEEDED')
  const native = { method: 'native.transfer', asset: 'native', amount: parseEther('1').toString() } as const
  await rejectsWith(env.signer.propose(relay({ ...native, maxFeePerGas: parseGwei('10').toString() })), 'COST_TOO_HIGH')
})

test('gas 站：单次上限、单地址日上限', async (t) => {
  const topUp = (env: Env, users: { address: `0x${string}` }[], index: number, gwei = '3'): Proposal => ({
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index, asset: env.plain, amount: parseEther('100').toString(),
    destination: users[index]!.address, maxFeePerGas: parseGwei(gwei).toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  })
  await t.test('单次上限', async (t) => {
    const { env, users } = await attacker(t, { limits: { maxTopUp: '0.0001' } })
    await rejectsWith(env.signer.propose(topUp(env, users, 1)), 'TOPUP_TOO_LARGE')
  })
  await t.test('地址已有足够 gas', async (t) => {
    const { env, users } = await attacker(t)
    await rejectsWith(env.signer.propose(topUp(env, users, 0)), 'GAS_NOT_NEEDED')
  })
  await t.test('单地址日上限：反复把 gas 花掉再索要也不行', async (t) => {
    const { env, users } = await attacker(t, { limits: { maxTopUpPerAddressDaily: '0.0004' } })
    const proposal = topUp(env, users, 1)
    const signed = await env.signer.propose(proposal)
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }))
    await env.mine(5)
    assert.equal((await env.signer.settle(proposal.id)).status, 'settled')
    await env.chain.setBalance({ address: users[1]!.address, value: 0n })
    await rejectsWith(env.signer.propose(topUp(env, users, 1)), 'BUDGET_EXCEEDED')
    await env.signer.propose(topUp(env, users, 2))
  })
  await t.test('加价替换时持久化更新更大 top_up，不能绕过单地址日上限', async (t) => {
    const { env, users } = await attacker(t, { limits: { maxTopUp: '0.005', maxTopUpPerAddressDaily: '0.0012' } })
    const first = topUp(env, users, 1, '2')
    const s0 = await env.signer.propose(first)
    const s1 = await env.signer.propose({
      ...first, attempt: 1, maxFeePerGas: parseGwei('10').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    assert.ok(BigInt(s1.amount) > BigInt(s0.amount), '前提：高费率替换的补给额更大')
    const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
    const row = db.prepare('SELECT top_up FROM operations WHERE id = ?').get(first.id) as { top_up: string }
    db.close()
    assert.equal(BigInt(row.top_up), BigInt(s1.amount), 'operations.top_up 必须同步更新为更大值')
    await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: s1.raw }))
    await env.mine(5)
    assert.equal((await env.signer.settle(first.id)).status, 'settled')
    await env.chain.setBalance({ address: users[1]!.address, value: 0n })
    await rejectsWith(env.signer.propose(topUp(env, users, 1, '5')), 'BUDGET_EXCEEDED')
  })
  await t.test('加价替换期间收到少量原生币，不向下覆盖已占用的 budget 和 top_up', async (t) => {
    const { env, users } = await attacker(t, {
      limits: { maxTopUp: '0.005', maxTopUpPerAddressDaily: '0.005', relayerDailyBudget: '0.0015' },
    })
    const first = topUp(env, users, 1, '10')
    const s0 = await env.signer.propose(first)
    const readOp = () => {
      const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
      try {
        return db.prepare('SELECT top_up, budget FROM operations WHERE id = ?').get(first.id) as { top_up: string; budget: string }
      } finally {
        db.close()
      }
    }
    const before = readOp()
    // 注入接近但不超过 12 gwei 转账手续费的原生币，使 attempt=1 的新计算额低于 attempt=0
    await env.chain.setBalance({ address: users[1]!.address, value: (BigInt(s0.amount) * 3n) / 5n })
    const s1 = await env.signer.propose({
      ...first, attempt: 1, maxFeePerGas: parseGwei('12').toString(), maxPriorityFeePerGas: parseGwei('2').toString(),
    })
    assert.ok(BigInt(s1.amount) < BigInt(s0.amount), '前提：attempt=1 的补给额更小')
    const after = readOp()
    assert.equal(BigInt(after.top_up), BigInt(before.top_up), 'top_up 不得被向下覆盖')
    assert.ok(BigInt(after.budget) >= BigInt(before.budget), 'budget 不得被向下覆盖')
    // 若 budget 被向下覆盖，这笔对 users[2] 的补给会通过并突破 relayerDailyBudget
    await rejectsWith(env.signer.propose(topUp(env, users, 2, '6')), 'BUDGET_EXCEEDED')
  })
})

test('status 暴露 maxPriorityFeePerGas 上限，Sweeper 发起提案时遵守该上限', async (t) => {
  const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '0.000001' } })
  const status = await env.signer.status()
  assert.equal(status.maxPriorityFeePerGas, parseGwei('0.000001').toString())
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(5)
  const service = await env.online()
  await service.tick()
  const [op] = env.store.operations('open')
  const { maxPriorityFeePerGas } = parseTransaction(env.store.attempts(op!.id)[0]!.raw!)
  assert.ok(maxPriorityFeePerGas! > 0n && maxPriorityFeePerGas! <= parseGwei('0.000001'), '市场小费高于策略上限时按上限出价：不越权，也不因此停摆')
  for (let i = 0; i < 5; i++) {
    await env.mine(1)
    await service.tick()
  }
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.99'))
})

test('relayer 日预算是硬顶，kill -9 重启后依然有效', async (t) => {
  const { env, relay } = await attacker(t, { limits: { relayerDailyBudget: '0.0005' } })
  let signed = 0
  const spend = async (index: number) => {
    await env.signer.propose(relay({ index }))
    signed++
  }
  await assert.rejects(async () => { for (let i = 0; i < 4; i++) await spend(i) }, (e) => e instanceof Rejection && e.code === 'BUDGET_EXCEEDED')
  assert.ok(signed >= 1)
  await env.processes.signer.kill9()
  await env.restartSigner()
  await rejectsWith(env.signer.propose(relay({ index: 3 })), 'BUDGET_EXCEEDED')
})

test('幂等：重复提案得到同一份签名；同 id 改内容、并发占用、加价不足都拒绝', async (t) => {
  const { env, relay } = await attacker(t)
  const first = relay()
  const [a, b] = await Promise.all([env.signer.propose(first), env.signer.propose(first)])
  assert.deepEqual(a, b)
  await env.processes.signer.kill9()
  await env.restartSigner()
  assert.deepEqual(await env.signer.propose(first), a)

  await rejectsWith(env.signer.propose({ ...first, amount: USD('200').toString() }), 'ID_REUSED')
  await rejectsWith(env.signer.propose(relay()), 'INDEX_BUSY')
  const bump = (gwei: string, tip: string) => ({ ...first, attempt: 1, maxFeePerGas: parseGwei(gwei).toString(), maxPriorityFeePerGas: parseGwei(tip).toString() })
  await rejectsWith(env.signer.propose(bump('3.1', '1.1')), 'FEE_BUMP_TOO_SMALL')
  await rejectsWith(env.signer.propose({ ...bump('4', '2'), amount: USD('200').toString() }), 'ID_REUSED')
  const c = await env.signer.propose(bump('4', '2'))
  assert.equal(parseTransaction(c.raw).nonce, parseTransaction(a.raw).nonce)
})

test('签名机签出的交易内容与白名单一致', async (t) => {
  const { env, relay } = await attacker(t)
  const relayed = parseTransaction((await env.signer.propose(relay({ index: 1 }))).raw)
  assert.equal(relayed.to?.toLowerCase(), env.usd.toLowerCase())
  assert.equal(relayed.value ?? 0n, 0n)
  assert.equal(relayed.data!.slice(0, 10), '0xe3ee160e') // transferWithAuthorization
  const native = parseTransaction(
    (await env.signer.propose(relay({ method: 'native.transfer', asset: 'native', amount: parseEther('1').toString() }))).raw,
  )
  assert.equal(native.to?.toLowerCase(), env.cold.address.toLowerCase())
  assert.equal(native.data, undefined)
})

test('只监听权限为 0600 的 Unix socket，没有任何 TCP 端口', async (t) => {
  const env = await setup(t)
  assert.equal(statSync(env.paths.socket).mode & 0o777, 0o600)
  let listening = ''
  try {
    listening = execFileSync('lsof', ['-nP', '-a', '-p', String(env.processes.signer.child.pid), '-iTCP', '-sTCP:LISTEN'], { encoding: 'utf8' })
  } catch (err) {
    // lsof 没有匹配项时退出码为 1；命令不存在则必须失败
    assert.equal((err as { status?: number }).status, 1)
  }
  assert.equal(listening, '')
})

test('示例策略文件能通过校验；小费上限高于费率上限时拒绝加载', () => {
  const path = fileURLToPath(new URL('../policy.example.json', import.meta.url))
  const policy = loadPolicy(path)
  assert.deepEqual(policy.tokens.map((x) => x.mode), ['eip3009', 'erc20'])
  const raw = JSON.parse(readFileSync(path, 'utf8'))
  raw.limits.maxPriorityFeePerGasGwei = '60'
  assert.throws(() => policySchema.parse(raw), /小费上限不能高于费率上限/)
})
