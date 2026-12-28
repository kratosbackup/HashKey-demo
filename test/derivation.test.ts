import assert from 'node:assert/strict'
import { createECDH, createHmac, pbkdf2Sync } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { Hex } from 'viem'
import { generatePrivateKey, HDKey, publicKeyToAddress } from 'viem/accounts'
import { AddressBook } from '../src/online/addresses.ts'
import { loadConfig } from '../src/online/config.ts'
import { LedgerStore } from '../src/online/store.ts'
import { DEPOSIT_ACCOUNT_PATH, Keystore } from '../src/signer/keystore.ts'

const USERS = 1_000
const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n

/** 只用 node:crypto（OpenSSL）按规范重写的 BIP-39/32，与生产代码使用的库完全独立。 */
function referenceAddresses(mnemonic: string, count: number): string[] {
  const seed = pbkdf2Sync(mnemonic.normalize('NFKD'), 'mnemonic', 2048, 64, 'sha512')
  const split = (i: Buffer) => ({ key: i.subarray(0, 32), chain: i.subarray(32) })
  const pub = (key: Buffer, format: 'compressed' | 'uncompressed') => {
    const ecdh = createECDH('secp256k1')
    ecdh.setPrivateKey(key)
    return ecdh.getPublicKey(null, format)
  }
  const child = (node: { key: Buffer; chain: Buffer }, index: number) => {
    const suffix = Buffer.alloc(4)
    suffix.writeUInt32BE(index)
    const data = index >= 0x80000000 ? Buffer.concat([Buffer.alloc(1), node.key, suffix]) : Buffer.concat([pub(node.key, 'compressed'), suffix])
    const { key, chain } = split(createHmac('sha512', node.chain).update(data).digest())
    const sum = (BigInt(`0x${key.toString('hex')}`) + BigInt(`0x${node.key.toString('hex')}`)) % ORDER
    return { key: Buffer.from(sum.toString(16).padStart(64, '0'), 'hex'), chain }
  }
  const hardened = 0x80000000
  let node = split(createHmac('sha512', 'Bitcoin seed').update(seed).digest())
  for (const index of [44 + hardened, 60 + hardened, hardened, 0]) node = child(node, index)
  return Array.from({ length: count }, (_, i) => publicKeyToAddress(`0x${pub(child(node, i).key, 'uncompressed').toString('hex')}` as Hex))
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'a2-keys-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('BIP-39/44 公开测试向量', () => {
  // BIP-39 规范附带的公开向量（全零熵），不是本系统使用的助记词
  const vector = [...Array<string>(11).fill('abandon'), 'about'].join(' ')
  const expected = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94'
  assert.equal(new Keystore(vector, generatePrivateKey()).depositAddress(0), expected)
  assert.equal(referenceAddresses(vector, 1)[0], expected)
})

test('1,000 个用户地址：签名机私钥派生、在线 xpub 派生、独立参考实现三方一致', (t) => {
  const dir = join(tempDir(t), 'keys')
  const keys = Keystore.init(dir)
  const book = new AddressBook(keys.xpub)
  const reference = referenceAddresses(readFileSync(join(dir, 'deposit.seed'), 'utf8').trim(), USERS)
  const reloaded = Keystore.load(dir)
  for (let i = 0; i < USERS; i++) {
    // 用 ok 而不是 equal，断言失败时也只涉及公开地址
    assert.ok(book.address(i) === reference[i], `xpub 派生不一致: ${i}`)
    assert.ok(reloaded.depositAddress(i) === reference[i], `私钥派生不一致: ${i}`)
  }
  assert.equal(new Set(reference).size, USERS)
  assert.ok(!reference.includes(keys.relayer.address))
})

test('1,000 个用户的分配是确定的：重建数据库后结果相同，重复请求幂等', (t) => {
  const dir = tempDir(t)
  const book = new AddressBook(Keystore.init(join(dir, 'keys')).xpub)
  const allocateAll = (name: string) => {
    const store = new LedgerStore(join(dir, name))
    const result = Array.from({ length: USERS }, (_, i) => store.allocate(`user-${i}`, book, USERS))
    assert.deepEqual(store.allocate('user-500', book, USERS), result[500])
    assert.throws(() => store.allocate('one-too-many', book, USERS), /MAX_USERS/)
    store.close()
    return result
  }
  const first = allocateAll('a.db')
  assert.deepEqual(first.map((a) => a.index), Array.from({ length: USERS }, (_, i) => i))
  assert.deepEqual(allocateAll('b.db'), first)
})

test('在线侧拒绝任何私钥材料，且报错不回显内容', () => {
  const master = HDKey.fromMasterSeed(crypto.getRandomValues(new Uint8Array(64)))
  const account = master.derive(DEPOSIT_ACCOUNT_PATH)
  const refuses = (fn: () => unknown, secret: string, pattern: RegExp) =>
    assert.throws(fn, (err: Error) => pattern.test(err.message) && !err.message.includes(secret))
  refuses(() => new AddressBook(account.privateExtendedKey), account.privateExtendedKey, /扩展私钥/)
  refuses(() => new AddressBook(master.publicExtendedKey), master.publicExtendedKey, /账户层/)
  const secret = generatePrivateKey()
  const env = { DEPOSIT_XPUB: account.publicExtendedKey, RPC_URLS: 'http://127.0.0.1:1', ALLOW_SINGLE_RPC: 'true' }
  refuses(() => loadConfig({ ...env, MNEMONIC: secret }), secret, /MNEMONIC/)
  refuses(() => loadConfig({ ...env, RELAYER_PRIVATE_KEY: secret }), secret, /RELAYER_PRIVATE_KEY/)
  refuses(() => loadConfig({ ...env, DEPOSIT_XPRV: secret }), secret, /DEPOSIT_XPRV/)
  refuses(() => loadConfig({ ...env, WALLET_PRIVKEY: secret }), secret, /WALLET_PRIVKEY/)
  refuses(() => loadConfig({ ...env, SIGNER_SECRET_KEY: secret }), secret, /SIGNER_SECRET_KEY/)
})

test('在线配置：只允许本机 RPC，默认要求两个独立节点', () => {
  const xpub = HDKey.fromMasterSeed(new Uint8Array(64).fill(7)).derive(DEPOSIT_ACCOUNT_PATH).publicExtendedKey
  assert.throws(() => loadConfig({ DEPOSIT_XPUB: xpub, RPC_URLS: 'http://rpc.example.com' }), /本机回环/)
  assert.throws(() => loadConfig({ DEPOSIT_XPUB: xpub, RPC_URLS: 'http://127.0.0.1:1' }), /两个独立节点/)
  assert.throws(() => loadConfig({ DEPOSIT_XPUB: xpub, RPC_URLS: 'http://127.0.0.1:1,http://127.0.0.1:1' }), /两个独立节点/)
  assert.equal(loadConfig({ DEPOSIT_XPUB: xpub, RPC_URLS: 'http://127.0.0.1:1,http://127.0.0.1:2' }).rpcUrls.length, 2)
})

test('签名机密钥文件：权限过宽、内容错误、路径错误都拒绝，且不回显', (t) => {
  const dir = join(tempDir(t), 'keys')
  Keystore.init(dir)
  assert.throws(() => Keystore.init(dir), /拒绝覆盖/)
  chmodSync(join(dir, 'deposit.seed'), 0o644)
  assert.throws(() => Keystore.load(dir), /0600/)
  chmodSync(join(dir, 'deposit.seed'), 0o600)
  const secret = 'not a valid mnemonic but still secret'
  writeFileSync(join(dir, 'deposit.seed'), secret)
  assert.throws(() => Keystore.load(dir), (err: Error) => !err.message.includes('secret'))
  // 误把秘密填成目录路径
  assert.throws(() => Keystore.load(secret), (err: Error) => /ENOENT/.test(err.message) && !err.message.includes('secret'))
})
