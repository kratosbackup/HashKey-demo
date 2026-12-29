import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { mnemonicToSeedSync } from '@scure/bip39'
import { parseEther, parseUnits } from 'viem'
import { HDKey } from 'viem/accounts'
import { CONFIRMATIONS, setup } from './harness.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

/** 从入口出发的全部本地模块。 */
function reachable(entry: string): string[] {
  const seen = new Set<string>()
  const visit = (file: string) => {
    if (seen.has(file)) return
    seen.add(file)
    for (const [, spec] of readFileSync(file, 'utf8').matchAll(/from '(\.[^']+)'/g)) visit(resolve(dirname(file), spec!))
  }
  visit(join(ROOT, entry))
  return [...seen].map((f) => f.slice(ROOT.length))
}

function filesUnder(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    return e.isDirectory() ? filesUnder(path) : e.isFile() ? [path] : []
  })
}

test('在线服务的代码里没有签名机模块，也没有任何签名或读取私钥的能力', () => {
  const modules = reachable('src/online/main.ts')
  assert.ok(modules.includes('src/online/sweeper.ts'))
  for (const file of modules) {
    assert.ok(!/^src\/(signer|offline)\//.test(file), `在线服务引用了 ${file}`)
    const code = readFileSync(join(ROOT, file), 'utf8')
    assert.doesNotMatch(code, /signTransaction|signTypedData|signMessage|privateKeyToAccount|mnemonicTo|hdKeyToAccount|fromMasterSeed/, file)
  }
})

test('签名机不依赖任何 LLM 或 HTTP 服务端，离线工具不访问网络', () => {
  for (const file of reachable('src/signer/main.ts')) {
    assert.doesNotMatch(readFileSync(join(ROOT, file), 'utf8'), /anthropic|openai|node:http|\.listen\(\d/i, file)
  }
  const offline = readFileSync(join(ROOT, 'src/offline/authorize.ts'), 'utf8')
  assert.doesNotMatch(offline, /node:(net|http|https|dgram|tls)|fetch\(|createPublicClient|connect\(/)
})

test('完整跑一遍后，日志、数据库、socket 目录里都找不到任何密钥材料', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  const bob = env.user('bob')
  await env.send(env.relayer, parseEther('1'))
  await env.send(alice.address, parseEther('1'))
  await env.call(env.usd, 'mint', [alice.address, parseUnits('10', 6)])
  await env.call(env.plain, 'mint', [bob.address, parseEther('10')])
  await env.mine(CONFIRMATIONS)
  const online = env.startOnline()
  for (let i = 0; i < 100 && env.store.operations('settled').length < 4; i++) {
    await env.mine(1)
    await new Promise((r) => setTimeout(r, 60))
  }
  assert.equal(env.store.operations('settled').length, 4)

  const mnemonic = readFileSync(join(env.paths.keys, 'deposit.seed'), 'utf8').trim()
  const relayerKey = readFileSync(join(env.paths.keys, 'relayer.key'), 'utf8').trim()
  const seed = mnemonicToSeedSync(mnemonic)
  const master = HDKey.fromMasterSeed(seed)
  const account = master.derive("m/44'/60'/0'")
  const keys = [master, account, account.deriveChild(0), ...[0, 1].map((i) => account.deriveChild(0).deriveChild(i))]
  const secrets: Record<string, Buffer | string> = {
    助记词: mnemonic,
    助记词片段: mnemonic.split(' ').slice(0, 3).join(' '),
    主扩展私钥: master.privateExtendedKey,
    账户扩展私钥: account.privateExtendedKey,
  }
  for (const [name, bytes] of [
    ['种子', Buffer.from(seed)],
    ['relayer 私钥', Buffer.from(relayerKey.slice(2), 'hex')],
    ...keys.map((k, i) => [`派生私钥 ${i}`, Buffer.from(k.privateKey!)] as const),
  ] as const) {
    secrets[`${name}（十六进制）`] = bytes.toString('hex')
    secrets[`${name}（base64）`] = bytes.toString('base64')
    secrets[`${name}（原始字节）`] = bytes
  }

  const files = filesUnder(env.paths.dir).filter((f) => !f.startsWith(env.paths.keys))
  assert.ok(files.some((f) => f.endsWith('ledger.db')) && files.some((f) => f.endsWith('signer.db')))
  const haystacks: [string, Buffer][] = [
    ...files.map((f) => [f, readFileSync(f)] as [string, Buffer]),
    ['签名机日志', Buffer.from(env.processes.signer.output)],
    ['在线服务日志', Buffer.from(online.output)],
  ]
  assert.ok(env.processes.signer.output.includes('已签名') && online.output.includes('归集完成'), '前提：确实产生了日志')
  for (const [where, content] of haystacks) {
    // 只报告名称，断言失败时也不会把秘密打印出来
    for (const [name, secret] of Object.entries(secrets)) assert.ok(!content.includes(secret), `${where} 含有 ${name}`)
  }
  for (const f of ['deposit.seed', 'relayer.key']) assert.equal(statSync(join(env.paths.keys, f)).mode & 0o777, 0o600)
})
