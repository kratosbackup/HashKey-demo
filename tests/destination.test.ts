import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, copyFileSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { keccak256, parseEther, parseGwei, parseUnits, stringToHex, type Hex } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'
import { mnemonicToSeedSync } from '@scure/bip39'
import { Rejection, type Proposal } from '../src/shared/protocol.ts'
import { isSelfCancelRaw } from '../src/shared/self-cancel.ts'
import { Keystore } from '../src/signer/keystore.ts'
import { CONFIRMATIONS, drain, runNode, setup, transfersFrom, type Env } from './harness.ts'

const account = () => privateKeyToAccount(generatePrivateKey())
const refuses = (promise: Promise<unknown>, pattern: RegExp) =>
  assert.rejects(promise, (err) => err instanceof Rejection && err.code === 'AUTHORIZATION_INVALID' && pattern.test(err.message))

test('没有离线授权就没有冷地址，任何归集都拒绝', async (t) => {
  const env = await setup(t, { authorize: false })
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await service.tick()
  assert.equal(env.store.deposits().length, 1)
  assert.equal(env.store.operations().length, 0)
  const proposal: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: 0, asset: 'native', amount: parseEther('1').toString(),
    destination: account().address, maxFeePerGas: '3000000000', maxPriorityFeePerGas: '1000000000',
  }
  await assert.rejects(env.signer.propose(proposal), (e) => e instanceof Rejection && e.code === 'NO_DESTINATION')
})

test('2-of-3 门限、重放、跨部署、过期、持钥证明：逐项拒绝', async (t) => {
  const env = await setup(t)
  const [g1, g2, g3] = env.guardianKeys as [any, any, any]
  const next = account()
  const submit = async (...args: Parameters<Env['authorization']>) => env.signer.authorizeDestination(await env.authorization(...args))

  await refuses(submit(next, {}, [g1, g1]), /2 名不同/)
  await refuses(submit(next, {}, [g1, account()]), /非保管人/)
  await refuses(submit(next, { nonce: 1 }), /nonce/)
  await refuses(submit(next, { nonce: 3 }), /nonce/)
  await refuses(submit(next, { deployment: keccak256(stringToHex('other')) }), /部署/)
  await refuses(submit(next, { previousDestination: next.address }), /previousDestination/)
  await refuses(submit(next, { expiresAt: Math.floor(Date.now() / 1000) - 1 }), /过期/)
  await refuses(submit(env.cold), /无效/)
  // 只有一名保管人：协议层就不满足最小签名数
  const one = await env.authorization(next)
  await assert.rejects(env.signer.authorizeDestination({ ...one, guardianSignatures: one.guardianSignatures.slice(0, 1) }), Rejection)
  // 签完之后改内容
  await refuses(env.signer.authorizeDestination({ ...one, change: { ...one.change, newDestination: account().address } }), /非保管人/)
  // 新地址没有持钥证明（抄错地址）
  await refuses(env.signer.authorizeDestination({ ...one, destinationSignature: one.guardianSignatures[0]! }), /持钥证明/)
  assert.equal((await env.signer.status()).destination!.address, env.cold.address)

  // 合法变更生效；同一份授权不能再用，也不能借旧授权换回去
  await env.signer.authorizeDestination(await env.authorization(next, {}, [g3, g2]))
  assert.deepEqual((await env.signer.status()).destination, { address: next.address, nonce: 2 })
  await refuses(env.signer.authorizeDestination(one), /nonce/)
})

test('A1 L-01：冷地址不能是热种子派生的任何地址，包括尚未分配的', async (t) => {
  const env = await setup(t)
  const seed = readFileSync(join(env.paths.keys, 'deposit.seed'), 'utf8').trim()
  const hot = (index: number) =>
    privateKeyToAccount(`0x${Buffer.from(HDKey.fromMasterSeed(mnemonicToSeedSync(seed)).derive(`m/44'/60'/0'/0/${index}`).privateKey!).toString('hex')}` as Hex)
  assert.equal(env.store.addresses().length, 0)
  for (const index of [0, 37, 50]) await refuses(env.signer.authorizeDestination(await env.authorization(hot(index))), /热种子/)
  const relayer = privateKeyToAccount(readFileSync(join(env.paths.keys, 'relayer.key'), 'utf8').trim() as Hex)
  await refuses(env.signer.authorizeDestination(await env.authorization(relayer)), /relayer/)
})

test('在线服务器与环境变量被篡改也换不了冷地址', async (t) => {
  const env = await setup(t)
  const thief = account().address
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  // 攻击者给两个进程都塞上各种“冷地址”变量，并直接改在线数据库
  const poison = { COLD_ADDRESS: thief, DESTINATION: thief, COLD_DESTINATION: thief }
  await env.processes.signer.kill9()
  await env.restartSigner(poison)
  const online = env.startOnline(poison)
  await online.until('已取得签名')
  const [op] = env.store.operations()
  env.store.run('UPDATE attempts SET proposal = replace(proposal, ?, ?)', env.cold.address, thief)
  env.store.run('UPDATE attempts SET raw = NULL, hash = NULL WHERE operation_id = ?', op!.id)
  for (let i = 0; i < 15; i++) {
    await env.mine(1)
    await new Promise((r) => setTimeout(r, 60))
  }
  assert.equal(await env.balance(thief), 0n)
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.99'))
})

test('签名机数据库被改：触发器阻止修改；绕过触发器后验签失败，拒绝签名和启动', async (t) => {
  const env = await setup(t)
  const db = new DatabaseSync(env.paths.signerDb)
  assert.throws(() => db.exec(`UPDATE destinations SET authorization = '{}'`), /append-only/)
  assert.throws(() => db.exec('DELETE FROM destinations'), /append-only/)
  const row = db.prepare('SELECT authorization FROM destinations').get() as { authorization: string }
  db.exec('DROP TRIGGER destinations_no_update')
  db.prepare('UPDATE destinations SET authorization = ?').run(row.authorization.replaceAll(env.cold.address, account().address))
  db.close()
  await assert.rejects(env.signer.status(), (e) => e instanceof Rejection && /授权链校验失败/.test(e.message))
  await env.processes.signer.kill9()
  await assert.rejects(env.restartSigner(), /授权链校验失败/)
})

test('策略文件里的保管人被替换：拒绝启动', async (t) => {
  const env = await setup(t)
  await env.processes.signer.kill9()
  writeFileSync(env.paths.policy, JSON.stringify({ ...env.policy, guardians: [account(), account(), account()].map((a) => a.address) }))
  await assert.rejects(env.restartSigner(), /guardians/)
})

test('签名机数据库被回滚到旧冷地址：在线服务发现 nonce 倒退并停止归集', async (t) => {
  const env = await setup(t)
  await env.processes.signer.kill9()
  const backup = join(env.paths.dir, 'backup.db')
  const db = new DatabaseSync(env.paths.signerDb)
  db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  db.close()
  copyFileSync(env.paths.signerDb, backup)
  await env.restartSigner()
  await env.signer.authorizeDestination(await env.authorization(account()))
  const service = await env.online()
  await env.mine(CONFIRMATIONS)
  await service.tick()

  await env.processes.signer.kill9()
  const current = new DatabaseSync(env.paths.signerDb)
  current.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  current.close()
  copyFileSync(backup, env.paths.signerDb)
  await env.restartSigner()
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits().length, 1)
  assert.equal(env.store.operations().length, 0)
})

test('冷地址变更时在途归集改付新地址，旧签名不再交出', async (t) => {
  for (const kind of ['native', 'usd'] as const) {
    await t.test(kind, async (t) => {
      const env = await setup(t)
      const alice = env.user('alice')
      await env.send(env.relayer, parseEther('1'))
      if (kind === 'native') await env.send(alice.address, parseEther('1'))
      else await env.call(env.usd, 'mint', [alice.address, parseUnits('10', 6)])
      await env.mine(CONFIRMATIONS)
      await env.chain.setAutomine(false)
      const service = await env.online()
      await service.tick()
      const [op] = env.store.operations('open')
      const first = env.store.attempts(op!.id)[0]!
      const next = account()
      await env.signer.authorizeDestination(await env.authorization(next))
      await assert.rejects(env.signer.propose(first.proposal), (e) => e instanceof Rejection && e.code === 'DESTINATION_SUPERSEDED')
      await service.tick()
      await env.mine(1)
      await env.chain.setAutomine(true)
      await drain(service, env)
      if (kind === 'native') {
        assert.equal(await env.balance(env.cold.address), 0n)
        assert.ok((await env.balance(next.address)) > parseEther('0.99'))
      } else {
        assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n)
        assert.equal(await env.tokenBalance(env.usd, next.address), parseUnits('10', 6))
        assert.equal((await transfersFrom(env, env.usd, alice.address)).length, 1)
      }
    })
  }
})

test('离线 CLI 全流程：生成密钥 → 请求 → 分别签名 → 合并 → 提交', async (t) => {
  const env = await setup(t, { authorize: false })
  const cli = fileURLToPath(new URL('../src/offline/authorize.ts', import.meta.url))
  const at = (name: string) => join(env.paths.dir, name)
  const run = async (...args: string[]) => {
    const { code, output } = await runNode(t, [cli, ...args])
    assert.equal(code, 0, output)
    return output.trim()
  }
  // 换上由 CLI 生成的保管人
  const guardians = []
  for (const i of [1, 2, 3]) guardians.push(await run('keygen', '--out', at(`g${i}.key`)))
  const cold = await run('keygen', '--out', at('cold.key'))
  assert.equal(statSync(at('cold.key')).mode & 0o777, 0o600)
  await env.processes.signer.kill9()
  env.paths.signerDb = at('fresh-signer.db')
  writeFileSync(env.paths.policy, JSON.stringify({ ...env.policy, guardians }))
  await env.restartSigner()

  const { deployment } = await env.signer.status()
  await run('request', '--deployment', deployment, '--previous', 'none', '--new', cold, '--nonce', '1', '--hours', '1', '--out', at('req.json'))
  const signatures = ['g1', 'g3', 'cold'].map((name) => at(`${name}.sig`))
  for (const name of ['g1', 'g3', 'cold']) {
    const output = await run('sign', '--request', at('req.json'), '--key', at(`${name}.key`), '--out', at(`${name}.sig`))
    assert.ok(!output.includes(readFileSync(at(`${name}.key`), 'utf8').trim()), '不得打印私钥')
  }
  await run('combine', '--request', at('req.json'), ...signatures.flatMap((s) => ['--signature', s]), '--out', at('auth.json'))
  const signerCli = fileURLToPath(new URL('../src/signer/main.ts', import.meta.url))
  const submitted = await runNode(t, [signerCli, 'authorize', '--socket', env.paths.socket, '--authorization', at('auth.json')])
  assert.equal(submitted.code, 0, submitted.output)
  assert.deepEqual((await env.signer.status()).destination, { address: cold, nonce: 1 })
})

test('充值→签出→重组挂起→冷地址轮换→新充值：不重播旧签名，资金只进入新冷地址', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 1 } })
  const alice = env.user('alice')
  const service = await env.online()
  const fork = await env.chain.getBlockNumber()
  await env.send(alice.address, parseEther('1'))
  await env.mine(1)
  await env.chain.setAutomine(false)
  await service.tick()
  const [op] = env.store.operations('open')
  assert.ok(op, '前提：已签出指向旧冷地址的归集')
  const firstHash = env.store.attempts(op.id)[0]!.hash!
  await env.chain.dropTransaction({ hash: firstHash })
  await env.chain.request({ method: 'anvil_rollback', params: [Number((await env.chain.getBlockNumber()) - fork)] } as never)
  await env.chain.setAutomine(true)
  await env.mine(2)
  await service.tick()
  await service.tick()
  assert.equal(env.store.operations('suspended').length, 1, '前提：旧归集因充值消失而挂起')

  const next = account()
  await env.signer.authorizeDestination(await env.authorization(next))
  await env.send(alice.address, parseEther('1.2'))
  await env.mine(2)
  await drain(service, env)

  assert.equal(await env.balance(env.cold.address), 0n, '旧冷地址余额必须为 0')
  assert.ok((await env.balance(next.address)) > parseEther('0.99'), '资金必须进入新冷地址')
})

test('冷地址变更且替换受策略上限/预算阻断时，#track 不重播旧冷地址签名', async (t) => {
  await t.test('预算耗尽时替换降级为自取消', async (t) => {
    const budgetCap = '0.0005'
    const env = await setup(t, { limits: { relayerDailyBudget: budgetCap } })
    const alice = env.user('alice')
    await env.send(env.relayer, parseEther('1'))
    await env.call(env.usd, 'mint', [alice.address, parseUnits('10', 6)])
    await env.mine(CONFIRMATIONS)
    await env.chain.setAutomine(false)
    const service = await env.online()
    await service.tick()
    const [op] = env.store.operations('open')
    assert.ok(op)
    const first = env.store.attempts(op.id)[0]!
    await env.chain.dropTransaction({ hash: first.hash! })
    await env.chain.setAutomine(true)

    // 读取 attempt=0 的实际预算占用，精确耗尽剩余日预算，确保 alice 的原样替换必然触发 BUDGET_EXCEEDED
    const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
    const aliceBudget = BigInt((db.prepare('SELECT budget FROM operations WHERE id = ?').get(op.id) as { budget: string }).budget)
    db.close()
    const firstFee = BigInt(first.proposal.maxFeePerGas)
    const remaining = parseEther(budgetCap) - aliceBudget
    const extraFee = (firstFee * remaining) / aliceBudget - parseGwei('0.05')
    const bob = env.user('bob')
    await env.call(env.usd, 'mint', [bob.address, parseUnits('10', 6)])
    await env.mine(CONFIRMATIONS)
    const extra: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index: bob.index, asset: env.usd,
      amount: parseUnits('10', 6).toString(), destination: env.cold.address,
      maxFeePerGas: extraFee.toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    await env.signer.propose(extra)

    const next = account()
    await env.signer.authorizeDestination(await env.authorization(next))
    await service.tick()
    await env.mine(CONFIRMATIONS + 2)
    await service.tick()
    const replacement = env.store.attempts(op.id).at(-1)!
    assert.equal(replacement.attempt, 1)
    assert.ok(isSelfCancelRaw(replacement.raw!, env.relayer), '前提：原样替换超出预算，只签出不付款的自取消')
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), 0n, '绝不能重播指向旧冷地址的签名')
    assert.equal(await env.tokenBalance(env.usd, next.address), 0n)
  })
  await t.test('加价超过策略上限拒绝替换', async (t) => {
    const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2', maxCostPerTx: '0.00105' } })
    const alice = env.user('alice')
    await env.send(alice.address, parseEther('1'))
    await env.mine(CONFIRMATIONS)
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('46') })
    await env.mine(1)
    await env.chain.setAutomine(false)
    const service = await env.online()
    await service.tick()
    const [op] = env.store.operations('open')
    assert.ok(op)
    await env.chain.dropTransaction({ hash: env.store.attempts(op.id)[0]!.hash! })
    await env.chain.setAutomine(true)

    const next = account()
    await env.signer.authorizeDestination(await env.authorization(next))
    await service.tick()
    await env.mine(CONFIRMATIONS + 2)
    await service.tick()
    assert.equal(env.store.attempts(op.id).length, 1)
    assert.equal(await env.balance(env.cold.address), 0n, '超过策略上限无法替换时绝不能重播旧冷地址签名')
    assert.equal(await env.balance(next.address), 0n)
  })
})

test('签名机 #arrival 确认操作结算到旧冷地址时发出显式告警', async (t) => {
  const env = await setup(t, { finality: { tag: 'latest', confirmations: 1 } })
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(1)
  const proposal: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
    amount: parseEther('1').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(proposal)
  await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: signed.raw }))
  await env.mine(2)
  await env.signer.authorizeDestination(await env.authorization(account()))
  const settled = await env.signer.settle(proposal.id)
  assert.equal(settled.status, 'settled')
  assert.match(env.processes.signer.output, new RegExp(`settled-old-destination:${proposal.id}`))
})

test('attempt=0 未保存签名时收到 DESTINATION_SUPERSEDED：加价超上限不陷入死循环，可加价时受 maxPriorityFeePerGas 约束', async (t) => {
  const env = await setup(t, { limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '1.1' } })
  const alice = env.user('alice')
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  // 模拟 attempt=0 签名机已签但在线侧未落盘（raw === null），且当前 baseFee=55 gwei 超过 50 gwei 上限导致无法加价替换
  const proposal: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: alice.index, asset: 'native',
    amount: parseEther('1').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('46').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  await env.signer.propose(proposal)
  env.store.open('native.transfer', proposal)
  await env.signer.authorizeDestination(await env.authorization(account()))
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('55') })
  await env.mine(1)

  for (let i = 0; i < 3; i++) await service.tick()
  const attempts = env.store.attempts(proposal.id)
  assert.equal(attempts.length, 1, '加价会超策略上限时不得反复新增并删除 attempt=1')
  assert.equal(attempts[0]!.raw, null)
  assert.equal(env.store.operations('open').length, 1)

  // 可加价场景：恢复低 baseFee，tip=1 gwei，1.15 倍超过 1.1 gwei 但 1.1 倍恰好等于 1.1 gwei，约束在上限内成功改签新冷地址
  await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei('1') })
  await env.mine(1)
  const bob = env.user('bob')
  await env.send(bob.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const current = (await env.signer.status()).destination!.address
  const proposal2: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'native.transfer', index: bob.index, asset: 'native',
    amount: parseEther('1').toString(), destination: current,
    maxFeePerGas: parseGwei('3').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  await env.signer.propose(proposal2)
  env.store.open('native.transfer', proposal2)
  const next = account()
  await env.signer.authorizeDestination(await env.authorization(next))
  await service.tick()
  const a2 = env.store.attempts(proposal2.id)
  assert.equal(a2.length, 2)
  assert.equal(a2[1]!.proposal.destination, next.address)
  assert.ok(BigInt(a2[1]!.proposal.maxPriorityFeePerGas) <= parseGwei('1.1'))
  await service.tick()
  assert.ok(env.store.attempts(proposal2.id)[1]!.raw !== null, '约束后的加价替换应成功签名')
})

test('Keystore.hasDepositAddress 在高 maxIndex 下正确查重并利用索引缓存', () => {
  const keys = new Keystore([...Array<string>(11).fill('abandon'), 'about'].join(' '), generatePrivateKey())
  const idx0 = keys.depositAddress(0)
  const idxLast = keys.depositAddress(9_999)
  assert.equal(keys.hasDepositAddress(idx0, 9_999), true)
  assert.equal(keys.hasDepositAddress(idxLast, 9_999), true)
  assert.equal(keys.hasDepositAddress(idxLast, 9_998), false, '命中缓存时仍须按 maxIndex 判断')
  assert.equal(keys.hasDepositAddress(account().address, 9_999), false)
  const started = performance.now()
  assert.equal(keys.hasDepositAddress(account().address, 9_999), false)
  assert.ok(performance.now() - started < 50, '索引缓存构建后重复查重应接近 O(1)')
})

test('离线 CLI 安全校验：--key 强制 0600 权限不回显路径，--hours 拒绝非正或非有限值', async (t) => {
  const env = await setup(t, { authorize: false })
  const cli = fileURLToPath(new URL('../src/offline/authorize.ts', import.meta.url))
  const at = (name: string) => join(env.paths.dir, name)
  const run = (...args: string[]) => runNode(t, [cli, ...args])
  const { deployment } = await env.signer.status()

  const keyPath = at('g.key')
  assert.equal((await run('keygen', '--out', keyPath)).code, 0)
  const coldAddr = account().address
  for (const badHours of ['0', '-1', 'NaN', 'Infinity', 'abc', '0.00001']) {
    const res = await run('request', '--deployment', deployment, '--previous', 'none', '--new', coldAddr, '--nonce', '1', '--hours', badHours, '--out', at('bad.json'))
    assert.notEqual(res.code, 0, `--hours=${badHours} 应被拒绝`)
    assert.match(res.output, /--hours/)
  }

  assert.equal((await run('request', '--deployment', deployment, '--previous', 'none', '--new', coldAddr, '--nonce', '1', '--hours', '1', '--out', at('req.json'))).code, 0)
  chmodSync(keyPath, 0o644)
  const wide = await run('sign', '--request', at('req.json'), '--key', keyPath, '--out', at('sig.json'))
  assert.notEqual(wide.code, 0)
  assert.match(wide.output, /0600/)
  assert.ok(!wide.output.includes(keyPath), '报错不得回显 --key 路径')

  const fakeSecretPath = generatePrivateKey()
  const missing = await run('sign', '--request', at('req.json'), '--key', fakeSecretPath, '--out', at('sig.json'))
  assert.notEqual(missing.code, 0)
  assert.match(missing.output, /ENOENT/)
  assert.ok(!missing.output.includes(fakeSecretPath), '误传私钥作路径时不得回显')
})
