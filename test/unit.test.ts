import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Address, Hash } from 'viem'
import { loadConfig } from '../src/config.ts'
import { acquireLock, Store } from '../src/db.ts'
import { HdWallet } from '../src/hd.ts'
import { nativeTransfers } from '../src/scanner.ts'
import { COLD, MNEMONIC } from './helpers.ts'

const JUNK = 'test test test test test test test test test test test junk'

test('派生结果与标准 BIP-44 向量一致，gas 站路径独立', () => {
  const wallet = new HdWallet(JUNK)
  assert.equal(wallet.address(0), '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266')
  assert.equal(wallet.address(1), '0x70997970C51812dc3A010C7d01b50e0d17dc79C8')
  assert.notEqual(wallet.gasStation, wallet.address(0))
  assert.throws(() => wallet.address(-2))
  assert.throws(() => new HdWallet(JUNK.replace('junk', 'test')), /助记词无效/)
})

test('同一 ref 幂等分配，不同 ref 序号递增', () => {
  const store = new Store(':memory:')
  const wallet = new HdWallet(MNEMONIC)
  const alice = store.allocateAddress('alice', wallet)
  const bob = store.allocateAddress('bob', wallet)
  assert.deepEqual([alice.index, bob.index], [0, 1])
  assert.equal(bob.address, wallet.address(1))
  assert.deepEqual(store.allocateAddress('alice', wallet), alice)
  assert.throws(() => store.allocateAddress(' ', wallet))
  store.close()
})

test('数据库绑定链和助记词，换了就拒绝', () => {
  const store = new Store(':memory:')
  store.bind(1, new HdWallet(MNEMONIC))
  store.bind(1, new HdWallet(MNEMONIC))
  assert.throws(() => store.bind(2, new HdWallet(MNEMONIC)), /不匹配/)
  assert.throws(() => store.bind(1, new HdWallet(JUNK)), /不匹配/)
  store.close()
})

test('进程锁互斥且可释放', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'collector-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'x.db')
  const release = acquireLock(path)
  assert.throws(() => acquireLock(path), /已有另一个/)
  release()
  acquireLock(path)()
})

test('配置校验', () => {
  const base = { RPC_URL: 'http://localhost:8545', CHAIN_ID: '133', MNEMONIC, COLD_ADDRESS: COLD }
  const config = loadConfig({ ...base, START_BLOCK: '', NATIVE_MIN_SWEEP: '0.5' })
  assert.equal(config.startBlock, undefined)
  assert.equal(config.nativeMinSweep, 5n * 10n ** 17n)
  assert.deepEqual(config.tokens, [])

  assert.throws(() => loadConfig({ ...base, COLD_ADDRESS: COLD.toLowerCase() }), /EIP-55/)
  assert.throws(() => loadConfig({ ...base, COLD_ADDRESS: '0x0000000000000000000000000000000000000000' }), /零地址/)
  assert.throws(() => loadConfig({ ...base, TOKENS: '{oops' }), /JSON/)
  assert.throws(() => loadConfig({ ...base, TOKENS: `[{"symbol":"A","address":"${COLD}","minSweep":"0"}]` }), /大于 0/)
  assert.throws(() => loadConfig({ ...base, MNEMONIC_FILE: '/x' }), /只能设置一个/)
  assert.throws(() => loadConfig({ ...base, MNEMONIC: undefined }), /只能设置一个/)
})

test('trace 解析：忽略失败子树和 DELEGATECALL', () => {
  const a = '0x000000000000000000000000000000000000000a' as Address
  const b = '0x000000000000000000000000000000000000000b' as Address
  const transfers = nativeTransfers({
    type: 'CALL', from: a, to: b, value: '0x1',
    calls: [
      { type: 'DELEGATECALL', from: b, to: a, value: '0x1' },
      { type: 'CALL', from: b, to: a, value: '0x2', error: 'execution reverted', calls: [{ type: 'CALL', from: a, to: b, value: '0x3' }] },
      { type: 'CALL', from: b, to: a, value: '0x0', calls: [{ type: 'CALL', from: a, to: b, value: '0x4' }] },
    ],
  })
  assert.deepEqual(transfers.map((t) => [t.position, t.value]), [['native', 1n], ['native:2.0', 4n]])
  assert.deepEqual(nativeTransfers({ type: 'CALL', from: a, to: b, value: '0x1', error: 'out of gas' }), [])
})

test('退避中的队列项到期前不会被取出，新充值也不会重置退避', () => {
  const store = new Store(':memory:')
  store.allocateAddress('alice', new HdWallet(MNEMONIC))
  store.enqueue(0, 'native')
  store.backoff(0, 'native', 1_000)
  assert.equal(store.enqueue(0, 'native'), false)
  assert.equal(store.dueEntries(30_999).length, 0)
  assert.equal(store.dueEntries(31_000).length, 1)
  store.backoff(0, 'native', 31_000)
  assert.equal(store.dueEntries(90_999).length, 0)
  assert.equal(store.dueEntries(91_000)[0]!.attempts, 2)
  store.close()
})

test('回滚：其后的充值作废，重新入块后恢复且不重复', () => {
  const store = new Store(':memory:')
  store.allocateAddress('alice', new HdWallet(MNEMONIC))
  const hash = (n: number) => `0x${n.toString(16).padStart(64, '0')}` as Hash
  const deposit = { txHash: hash(99), position: 'native', asset: 'native', addressIndex: 0, from: COLD, amount: 5n } as const
  store.commitBlocks([{ number: 1, hash: hash(1) }], [])
  assert.equal(store.commitBlocks([{ number: 2, hash: hash(2) }], [{ ...deposit, blockNumber: 2, blockHash: hash(2) }]).length, 1)
  assert.equal(store.rollbackTo(1), 1)
  assert.equal(store.deposits()[0]!.status, 'orphaned')
  assert.equal(store.cursor()!.number, 1)
  assert.equal(store.commitBlocks([{ number: 2, hash: hash(22) }], [{ ...deposit, blockNumber: 2, blockHash: hash(22) }]).length, 1)
  const all = store.deposits('alice')
  assert.equal(all.length, 1)
  assert.deepEqual([all[0]!.status, all[0]!.blockHash], ['confirmed', hash(22)])
  store.close()
})
