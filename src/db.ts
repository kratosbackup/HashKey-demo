import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { Address, Hash, Hex } from 'viem'
import type { HdWallet } from './hd.ts'

/** 资产标识：原生币为 'native'，ERC-20 为其校验和地址。 */
export type Asset = 'native' | Address

export interface DepositAddress {
  index: number
  address: Address
  ref: string
}

export interface NewDeposit {
  txHash: Hash
  /** 交易内的唯一位置：native | native:<trace 路径> | log:<logIndex> */
  position: string
  asset: Asset
  addressIndex: number
  from: Address
  amount: bigint
  blockNumber: number
  blockHash: Hash
}

export interface Deposit extends NewDeposit {
  id: number
  status: 'confirmed' | 'orphaned'
  sweepTxId: number | null
}

export type TxStatus = 'pending' | 'confirmed' | 'failed' | 'dropped'

export interface OutgoingTx {
  id: number
  kind: 'sweep' | 'topup'
  fromIndex: number
  to: Address
  asset: Asset
  amount: bigint
  nonce: number
  gas: bigint
  status: TxStatus
  hash: Hash | null
  blockNumber: number | null
}

/** 同一 nonce 的一次签名；加价重发会产生多个 attempt。 */
export interface Attempt {
  hash: Hash
  raw: Hex
  amount: bigint
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
  /** 计算金额时读取余额所在的区块。 */
  snapshotBlock: number
  createdAt: number
}

export interface QueueEntry {
  addressIndex: number
  asset: Asset
  attempts: number
}

export interface BlockRef {
  number: number
  hash: Hash
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS addresses (
  idx INTEGER PRIMARY KEY,
  address TEXT NOT NULL UNIQUE,
  ref TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS blocks (number INTEGER PRIMARY KEY, hash TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY,
  tx_hash TEXT NOT NULL,
  position TEXT NOT NULL,
  asset TEXT NOT NULL,
  address_idx INTEGER NOT NULL REFERENCES addresses(idx),
  sender TEXT NOT NULL,
  amount TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  block_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('confirmed', 'orphaned')),
  sweep_tx_id INTEGER REFERENCES txs(id),
  created_at INTEGER NOT NULL,
  UNIQUE (tx_hash, position)
) STRICT;
CREATE INDEX IF NOT EXISTS deposits_by_address ON deposits (address_idx, asset, block_number);
CREATE INDEX IF NOT EXISTS deposits_by_block ON deposits (block_number);
CREATE TABLE IF NOT EXISTS sweep_queue (
  address_idx INTEGER NOT NULL REFERENCES addresses(idx),
  asset TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (address_idx, asset)
) STRICT;
CREATE TABLE IF NOT EXISTS txs (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('sweep', 'topup')),
  from_idx INTEGER NOT NULL,
  to_address TEXT NOT NULL,
  asset TEXT NOT NULL,
  amount TEXT NOT NULL,
  nonce INTEGER NOT NULL,
  gas TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'failed', 'dropped')),
  hash TEXT,
  block_number INTEGER,
  created_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS txs_pending_nonce ON txs (from_idx, nonce) WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS attempts (
  hash TEXT PRIMARY KEY,
  tx_id INTEGER NOT NULL REFERENCES txs(id),
  raw TEXT NOT NULL,
  amount TEXT NOT NULL,
  max_fee TEXT NOT NULL,
  tip TEXT NOT NULL,
  snapshot_block INTEGER NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS attempts_by_tx ON attempts (tx_id);
`

/** 保留多少个区块哈希用于回滚；超过该深度的重组需要人工介入。 */
const BLOCK_HISTORY = 512

type Row = Record<string, string | number | null>

export class Store {
  readonly #db: DatabaseSync

  constructor(path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true })
    this.#db = new DatabaseSync(path)
    // FULL：签名落盘后才广播，断电也不能丢
    this.#db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000')
    this.#db.exec(SCHEMA)
  }

  close(): void {
    this.#db.close()
  }

  transaction<T>(fn: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      this.#db.exec('COMMIT')
      return result
    } catch (err) {
      this.#db.exec('ROLLBACK')
      throw err
    }
  }

  #all(sql: string, ...params: (string | number | null)[]): Row[] {
    return this.#db.prepare(sql).all(...params) as Row[]
  }

  #get(sql: string, ...params: (string | number | null)[]): Row | undefined {
    return this.#db.prepare(sql).get(...params) as Row | undefined
  }

  #run(sql: string, ...params: (string | number | null)[]): number {
    return Number(this.#db.prepare(sql).run(...params).changes)
  }

  /** 首次使用时把库绑定到链和助记词，之后不一致就拒绝启动。 */
  bind(chainId: number, wallet: HdWallet): void {
    this.transaction(() => {
      for (const [key, value] of [
        ['chain_id', String(chainId)],
        ['gas_station', wallet.gasStation],
      ] as const) {
        this.#run('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT DO NOTHING', key, value)
        const stored = this.#get('SELECT value FROM meta WHERE key = ?', key)!.value
        if (stored !== value) throw new Error(`数据库与当前配置不匹配: ${key} 库内为 ${stored}，配置为 ${value}`)
      }
    })
  }

  // ---- 地址 ----

  /** 为业务标识分配充值地址；同一 ref 重复调用返回同一地址。 */
  allocateAddress(ref: string, wallet: HdWallet): DepositAddress {
    if (ref.trim() === '') throw new Error('ref 不能为空')
    return this.transaction(() => {
      const existing = this.#get('SELECT * FROM addresses WHERE ref = ?', ref)
      if (existing) return toAddress(existing)
      const index = Number(this.#get('SELECT COALESCE(MAX(idx) + 1, 0) AS next FROM addresses')!.next)
      const address = wallet.address(index)
      this.#run('INSERT INTO addresses (idx, address, ref, created_at) VALUES (?, ?, ?, ?)', index, address, ref, Date.now())
      return { index, address, ref }
    })
  }

  addresses(): DepositAddress[] {
    return this.#all('SELECT * FROM addresses ORDER BY idx').map(toAddress)
  }

  // ---- 扫块 ----

  cursor(): BlockRef | undefined {
    return this.recentBlocks(1)[0]
  }

  recentBlocks(limit = BLOCK_HISTORY): BlockRef[] {
    return this.#all('SELECT number, hash FROM blocks ORDER BY number DESC LIMIT ?', limit).map((r) => ({
      number: Number(r.number),
      hash: r.hash as Hash,
    }))
  }

  /** 原子地推进游标并写入充值；返回新入账的充值。 */
  commitBlocks(blocks: BlockRef[], deposits: NewDeposit[]): NewDeposit[] {
    return this.transaction(() => {
      const fresh = deposits.filter((d) => {
        // 重组后同一笔交易可能进了新区块：更新位置并恢复为 confirmed
        const changes = this.#run(
          `INSERT INTO deposits (tx_hash, position, asset, address_idx, sender, amount, block_number, block_hash, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'confirmed', ?)
           ON CONFLICT (tx_hash, position) DO UPDATE SET
             asset = excluded.asset, address_idx = excluded.address_idx, sender = excluded.sender, amount = excluded.amount,
             block_number = excluded.block_number, block_hash = excluded.block_hash, status = 'confirmed'
           WHERE status = 'orphaned'`,
          d.txHash, d.position, d.asset, d.addressIndex, d.from, d.amount.toString(), d.blockNumber, d.blockHash, Date.now(),
        )
        this.enqueue(d.addressIndex, d.asset)
        return changes > 0
      })
      for (const b of blocks) this.#run('INSERT INTO blocks (number, hash) VALUES (?, ?)', b.number, b.hash)
      const last = blocks.at(-1)
      if (last) this.#run('DELETE FROM blocks WHERE number <= ?', last.number - BLOCK_HISTORY)
      return fresh
    })
  }

  /** 回滚到共同祖先：其后的充值作废，其后确认的交易重新跟踪。返回作废的充值数。 */
  rollbackTo(ancestor: number): number {
    return this.transaction(() => {
      this.#run('DELETE FROM blocks WHERE number > ?', ancestor)
      this.#run(
        `UPDATE txs SET status = 'pending', hash = NULL, block_number = NULL
         WHERE status IN ('confirmed', 'failed') AND block_number > ?`,
        ancestor,
      )
      this.#run(`UPDATE deposits SET sweep_tx_id = NULL WHERE sweep_tx_id IN (SELECT id FROM txs WHERE status = 'pending')`)
      return this.#run(`UPDATE deposits SET status = 'orphaned' WHERE status = 'confirmed' AND block_number > ?`, ancestor)
    })
  }

  deposits(ref?: string): Deposit[] {
    const rows = ref === undefined
      ? this.#all('SELECT * FROM deposits ORDER BY id')
      : this.#all('SELECT d.* FROM deposits d JOIN addresses a ON a.idx = d.address_idx WHERE a.ref = ? ORDER BY d.id', ref)
    return rows.map((r) => ({
      id: Number(r.id),
      txHash: r.tx_hash as Hash,
      position: String(r.position),
      asset: r.asset as Asset,
      addressIndex: Number(r.address_idx),
      from: r.sender as Address,
      amount: BigInt(r.amount!),
      blockNumber: Number(r.block_number),
      blockHash: r.block_hash as Hash,
      status: r.status as Deposit['status'],
      sweepTxId: r.sweep_tx_id === null ? null : Number(r.sweep_tx_id),
    }))
  }

  // ---- 归集队列 ----

  /** 已在队列中时保持原状（不重置退避）；返回是否新加入。 */
  enqueue(addressIndex: number, asset: Asset): boolean {
    return this.#run('INSERT INTO sweep_queue (address_idx, asset) VALUES (?, ?) ON CONFLICT DO NOTHING', addressIndex, asset) > 0
  }

  dequeue(addressIndex: number, asset: Asset): void {
    this.#run('DELETE FROM sweep_queue WHERE address_idx = ? AND asset = ?', addressIndex, asset)
  }

  dueEntries(now: number): QueueEntry[] {
    return this.#all('SELECT * FROM sweep_queue WHERE next_at <= ? ORDER BY address_idx, asset', now).map((r) => ({
      addressIndex: Number(r.address_idx),
      asset: r.asset as Asset,
      attempts: Number(r.attempts),
    }))
  }

  queueSize(): number {
    return Number(this.#get('SELECT COUNT(*) AS n FROM sweep_queue')!.n)
  }

  /** 指数退避：30s 起，封顶 1h。 */
  backoff(addressIndex: number, asset: Asset, now: number): void {
    this.enqueue(addressIndex, asset)
    this.#run(
      `UPDATE sweep_queue SET next_at = ? + MIN(3600000, 30000 * (1 << MIN(attempts, 10))), attempts = attempts + 1
       WHERE address_idx = ? AND asset = ?`,
      now, addressIndex, asset,
    )
  }

  // ---- 出账交易 ----

  /** 在广播之前调用：交易和已签名的原文必须先落盘。 */
  createTx(tx: Omit<OutgoingTx, 'id' | 'status' | 'hash' | 'blockNumber'>, attempt: Attempt): OutgoingTx {
    return this.transaction(() => {
      const { lastInsertRowid } = this.#db
        .prepare(
          `INSERT INTO txs (kind, from_idx, to_address, asset, amount, nonce, gas, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
        )
        .run(tx.kind, tx.fromIndex, tx.to, tx.asset, tx.amount.toString(), tx.nonce, tx.gas.toString(), attempt.createdAt)
      const id = Number(lastInsertRowid)
      this.addAttempt(id, attempt)
      return { ...tx, id, status: 'pending', hash: null, blockNumber: null }
    })
  }

  addAttempt(txId: number, a: Attempt): void {
    this.#run(
      'INSERT INTO attempts (hash, tx_id, raw, amount, max_fee, tip, snapshot_block, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      a.hash, txId, a.raw, a.amount.toString(), a.maxFeePerGas.toString(), a.maxPriorityFeePerGas.toString(), a.snapshotBlock, a.createdAt,
    )
  }

  /** 按时间从旧到新。 */
  attempts(txId: number): Attempt[] {
    return this.#all('SELECT * FROM attempts WHERE tx_id = ? ORDER BY rowid', txId).map((r) => ({
      hash: r.hash as Hash,
      raw: r.raw as Hex,
      amount: BigInt(r.amount!),
      maxFeePerGas: BigInt(r.max_fee!),
      maxPriorityFeePerGas: BigInt(r.tip!),
      snapshotBlock: Number(r.snapshot_block),
      createdAt: Number(r.created_at),
    }))
  }

  txs(status?: TxStatus): OutgoingTx[] {
    const rows = status === undefined
      ? this.#all('SELECT * FROM txs ORDER BY id')
      : this.#all('SELECT * FROM txs WHERE status = ? ORDER BY id', status)
    return rows.map((r) => ({
      id: Number(r.id),
      kind: r.kind as OutgoingTx['kind'],
      fromIndex: Number(r.from_idx),
      to: r.to_address as Address,
      asset: r.asset as Asset,
      amount: BigInt(r.amount!),
      nonce: Number(r.nonce),
      gas: BigInt(r.gas!),
      status: r.status as TxStatus,
      hash: r.hash as Hash | null,
      blockNumber: r.block_number === null ? null : Number(r.block_number),
    }))
  }

  /** 上链并达到确认数：以实际上链的那次签名为准，并把被它带走的充值关联上。 */
  settleTx(tx: OutgoingTx, winner: Attempt, status: 'confirmed' | 'failed', blockNumber: number): void {
    this.transaction(() => {
      this.#run(
        'UPDATE txs SET status = ?, hash = ?, amount = ?, block_number = ? WHERE id = ?',
        status, winner.hash, winner.amount.toString(), blockNumber, tx.id,
      )
      if (tx.kind === 'sweep' && status === 'confirmed') {
        this.#run(
          `UPDATE deposits SET sweep_tx_id = ?
           WHERE address_idx = ? AND asset = ? AND status = 'confirmed' AND sweep_tx_id IS NULL AND block_number <= ?`,
          tx.id, tx.fromIndex, tx.asset, winner.snapshotBlock,
        )
      }
    })
  }

  dropTx(txId: number): void {
    this.#run(`UPDATE txs SET status = 'dropped' WHERE id = ?`, txId)
  }
}

function toAddress(r: Row): DepositAddress {
  return { index: Number(r.idx), address: r.address as Address, ref: String(r.ref) }
}

/**
 * 进程级互斥：两个实例同时归集会争用 nonce。锁随进程退出自动释放，崩溃后不残留。
 */
export function acquireLock(dbPath: string): () => void {
  mkdirSync(dirname(dbPath), { recursive: true })
  const lock = new DatabaseSync(`${dbPath}.lock.db`)
  try {
    lock.exec('BEGIN EXCLUSIVE')
  } catch {
    lock.close()
    throw new Error(`已有另一个归集进程在使用 ${dbPath}`)
  }
  return () => lock.close()
}
