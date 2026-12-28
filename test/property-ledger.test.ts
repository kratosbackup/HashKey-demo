import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { generatePrivateKey, HDKey } from 'viem/accounts'
import type { Hash } from 'viem'
import { AddressBook } from '../src/online/addresses.ts'
import { LedgerStore, type BlockRef, type Movement } from '../src/online/store.ts'
import { DEPOSIT_ACCOUNT_PATH } from '../src/signer/keystore.ts'
import { Random, seeds } from './fuzz.ts'

const STEPS = 250
const USERS = 3
const COUNTERPARTY = '0x0000000000000000000000000000000000000001'

/** 账本状态机：随机出块、重组（重放、丢弃或改变原交易）、重启，逐步与独立的参考模型对比。 */
for (const seed of seeds(4)) {
  test(`INV-4 / INV-5 账本状态机，种子 ${seed}`, (t) => {
    const random = new Random(seed)
    const dir = mkdtempSync(join(tmpdir(), 'a2-ledger-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const path = join(dir, 'ledger.db')
    let store = new LedgerStore(path)
    t.after(() => store.close())
    const book = new AddressBook(HDKey.fromMasterSeed(Buffer.from(generatePrivateKey().slice(2), 'hex')).derive(DEPOSIT_ACCOUNT_PATH).publicExtendedKey)
    for (let i = 0; i < USERS; i++) store.allocate(`u${i}`, book, USERS)

    let unique = 0
    const hash = () => `0x${(++unique).toString(16).padStart(64, '0')}` as Hash
    /** 参考模型：只是一条主链，每个区块带着自己的变动。 */
    const chain: { ref: BlockRef; movements: Movement[] }[] = []
    const mempool: Omit<Movement, 'blockNumber' | 'blockHash'>[] = []
    const balanceOf = (index: number) => chain.flatMap((b) => b.movements).filter((m) => m.index === index).reduce((s, m) => s + m.delta, 0n)

    const append = (blocks: number) => {
      const added: typeof chain = []
      for (let i = 0; i < blocks; i++) {
        const ref = { number: chain.length, hash: hash() }
        const candidates = mempool.splice(0, random.int(0, mempool.length))
        for (let n = random.int(0, 2); n > 0; n--) {
          candidates.push({ txHash: hash(), position: `log:${random.int(0, 3)}`, index: random.int(0, USERS - 1), asset: 'native', kind: 'deposit', delta: BigInt(random.int(1, 1000)), counterparty: COUNTERPARTY })
        }
        const block = { ref, movements: [] as Movement[] }
        chain.push(block)
        added.push(block)
        for (const c of candidates) block.movements.push({ ...c, blockNumber: ref.number, blockHash: ref.hash })
        const index = random.int(0, USERS - 1)
        const available = balanceOf(index)
        if (available > 0n && random.chance(0.3)) {
          block.movements.push({ txHash: hash(), position: 'log:0', index, asset: 'native', kind: 'out', delta: -(1n + (available - 1n) * BigInt(random.int(0, 4)) / 4n), counterparty: COUNTERPARTY, blockNumber: ref.number, blockHash: ref.hash })
        }
      }
      store.commit(added.map((b) => b.ref), added.flatMap((b) => b.movements), new Set())
    }
    append(1)

    let reorgs = 0
    for (let step = 0; step < STEPS; step++) {
      const action = random.weighted({ append: 6, reorg: 2, restart: 1 })
      if (action === 'append') append(random.int(1, 4))
      if (action === 'restart') {
        store.close()
        store = new LedgerStore(path)
      }
      if (action === 'reorg' && chain.length > 1) {
        const depth = random.int(1, Math.min(12, chain.length - 1))
        const removed = chain.splice(chain.length - depth)
        store.rollbackTo(chain.length - 1)
        reorgs++
        mempool.length = 0
        for (const m of removed.flatMap((b) => b.movements).filter((m) => m.kind === 'deposit')) {
          const { blockNumber: _n, blockHash: _h, ...tx } = m
          if (random.chance(0.6)) mempool.push(random.chance(0.15) ? { ...tx, delta: tx.delta + 1n } : tx)
        }
        append(random.int(1, 4))
      }

      const canonical = chain.flatMap((b) => b.movements)
      const deposits = canonical.filter((m) => m.kind === 'deposit')
      const recorded = store.deposits().filter((d) => d.status === 'final')
      const key = (m: Movement) => `${m.txHash}:${m.index}:${m.delta}:${m.blockHash}`
      assert.deepEqual(recorded.map(key).sort(), deposits.map(key).sort(), `INV-5：第 ${step} 步账本与主链不一致`)
      for (let i = 0; i < USERS; i++) {
        assert.equal(store.balance(i, 'native'), balanceOf(i), `INV-4：第 ${step} 步余额不符`)
        const out = -canonical.filter((m) => m.index === i && m.delta < 0n).reduce((s, m) => s + m.delta, 0n)
        assert.equal(recorded.filter((d) => d.index === i).reduce((s, d) => s + d.swept, 0n), out, 'INV-4：核销额不等于实际转出')
      }
    }
    assert.ok(reorgs > 10)
  })
}
