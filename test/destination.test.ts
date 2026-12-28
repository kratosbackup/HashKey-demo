import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { copyFileSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { keccak256, parseEther, parseUnits, stringToHex, type Hex } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'
import { mnemonicToSeedSync } from '@scure/bip39'
import { Rejection, type Proposal } from '../src/shared/protocol.ts'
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
