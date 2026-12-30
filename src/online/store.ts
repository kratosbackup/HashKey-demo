import type { Address, Hash, Hex } from 'viem'
import { crashpoint } from '../shared/crashpoint.ts'
import { alert } from '../shared/log.ts'
import type { Asset, Method, Proposal } from '../shared/protocol.ts'
import { Database, META_SCHEMA, type Row } from '../shared/sqlite.ts'
import type { AddressBook } from './addresses.ts'

const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS addresses (
  idx INTEGER PRIMARY KEY, address TEXT NOT NULL UNIQUE, ref TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS blocks (number INTEGER PRIMARY KEY, hash TEXT NOT NULL) STRICT;
-- 充值地址上每一笔真实的资金进出，全部来自链上；accounts.balance = 所有 status = 'final' 的 delta 之和
CREATE TABLE IF NOT EXISTS movements (
  id INTEGER PRIMARY KEY,
  tx_hash TEXT NOT NULL,
  position TEXT NOT NULL,
  idx INTEGER NOT NULL REFERENCES addresses(idx),
  asset TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('deposit', 'topup', 'unattributed', 'out', 'fee')),
  delta TEXT NOT NULL,
  counterparty TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  block_hash TEXT NOT NULL,
  -- held：账面与链上余额对不上或余额暂不可查，暂不入账；orphaned：所在区块被重组
  status TEXT NOT NULL CHECK (status IN ('final', 'held', 'orphaned')),
  hold_reason TEXT CHECK (hold_reason IN ('deficit', 'unavailable')),
  created_at INTEGER NOT NULL,
  UNIQUE (tx_hash, position, idx)
) STRICT;
CREATE INDEX IF NOT EXISTS movements_by_account ON movements (idx, asset);
CREATE INDEX IF NOT EXISTS movements_by_block ON movements (block_number);
CREATE TABLE IF NOT EXISTS accounts (
  idx INTEGER NOT NULL REFERENCES addresses(idx),
  asset TEXT NOT NULL,
  balance TEXT NOT NULL,
  failures INTEGER NOT NULL DEFAULT 0,
  next_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (idx, asset)
) STRICT;
CREATE TABLE IF NOT EXISTS operations (
  id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  idx INTEGER NOT NULL REFERENCES addresses(idx),
  asset TEXT NOT NULL,
  -- reorged：结论所依据的区块被重组带走，等待按新主链重新核实；suspended：充值消失或授权暂不可上链，已挂起等待恢复或过期
  status TEXT NOT NULL CHECK (status IN ('open', 'settled', 'failed', 'suspended', 'reorged')),
  tx_hash TEXT,
  block_number INTEGER,
  received TEXT,
  error TEXT,
  created_at INTEGER NOT NULL
) STRICT;
DROP INDEX IF EXISTS operations_open;
CREATE UNIQUE INDEX IF NOT EXISTS operations_open_slot ON operations (idx, (method = 'gas.topUp')) WHERE status = 'open';
CREATE TABLE IF NOT EXISTS attempts (
  operation_id TEXT NOT NULL REFERENCES operations(id),
  attempt INTEGER NOT NULL,
  proposal TEXT NOT NULL,
  hash TEXT,
  raw TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (operation_id, attempt)
) STRICT;
`

const BLOCK_HISTORY = 512

export interface DepositAddress {
  index: number
  address: Address
  ref: string
}

export interface BlockRef {
  number: number
  hash: Hash
}

export interface Movement {
  txHash: Hash
  /** 交易内稳定位置：log:<回执内序号> | call:<调用路径> | fee。重组换块后不变。 */
  position: string
  index: number
  asset: Asset
  kind: 'deposit' | 'topup' | 'unattributed' | 'out' | 'fee'
  delta: bigint
  counterparty: Address
  blockNumber: number
  blockHash: Hash
}

export type HoldReason = 'deficit' | 'unavailable'

export interface StoredMovement extends Movement {
  id: number
  status: 'final' | 'held' | 'orphaned'
  holdReason: HoldReason | null
}

export interface Deposit extends StoredMovement {
  /** 该笔中已离开充值地址的数量：以链上实际转出额按先进先出核销，原生币会留下未用完的手续费零头。 */
  swept: bigint
}

export interface Account {
  index: number
  asset: Asset
  balance: bigint
  failures: number
}

export interface Operation {
  id: string
  method: Method
  index: number
  asset: Asset
  status: 'open' | 'settled' | 'failed' | 'suspended' | 'reorged'
  hash: Hash | null
  blockNumber: number | null
  received: bigint | null
  error: string | null
}

export interface Attempt {
  attempt: number
  proposal: Proposal
  hash: Hash | null
  raw: Hex | null
  createdAt: number
}

export const accountKey = (index: number, asset: Asset): string => `${index}:${asset}`
export const movementKey = (m: Pick<Movement, 'txHash' | 'position' | 'index'>): string => `${m.txHash}:${m.position}:${m.index}`

export class LedgerStore extends Database {
  constructor(path: string) {
    super(path, SCHEMA)
  }

  // ---- 地址 ----

  allocate(ref: string, book: AddressBook, maxUsers: number): DepositAddress {
    if (ref.trim() === '') throw new Error('ref 不能为空')
    return this.transaction(() => {
      const existing = this.get('SELECT * FROM addresses WHERE ref = ?', ref)
      if (existing) return toAddress(existing)
      const index = Number(this.get('SELECT COALESCE(MAX(idx) + 1, 0) AS next FROM addresses')!.next)
      if (index >= maxUsers) throw new Error('地址数量已达 MAX_USERS 上限')
      const address = book.address(index)
      this.run('INSERT INTO addresses (idx, address, ref, created_at) VALUES (?, ?, ?, ?)', index, address, ref, Date.now())
      return { index, address, ref }
    })
  }

  addresses(): DepositAddress[] {
    return this.all('SELECT * FROM addresses ORDER BY idx').map(toAddress)
  }

  // ---- 账本 ----

  cursor(): BlockRef | undefined {
    return this.recentBlocks(1)[0]
  }

  recentBlocks(limit = BLOCK_HISTORY): BlockRef[] {
    return this.all('SELECT * FROM blocks ORDER BY number DESC LIMIT ?', limit).map((r) => ({ number: Number(r.number), hash: r.hash as Hash }))
  }

  balance(index: number, asset: Asset): bigint {
    return BigInt(this.get('SELECT balance FROM accounts WHERE idx = ? AND asset = ?', index, asset)?.balance ?? 0)
  }

  /** 该账户尚未通过余额核验、仍处于 held 状态的充值总额；可按挂起原因筛选。 */
  heldBalance(index: number, asset: Asset, reason?: HoldReason): bigint {
    const rows = reason === undefined
      ? this.all(`SELECT delta FROM movements WHERE idx = ? AND asset = ? AND status = 'held'`, index, asset)
      : this.all(`SELECT delta FROM movements WHERE idx = ? AND asset = ? AND status = 'held' AND hold_reason = ?`, index, asset, reason)
    return rows.reduce((sum, r) => sum + BigInt(r.delta!), 0n)
  }

  /** 该账户已确认缺口（hold_reason = 'deficit'）中最高的区块号；没有则返回 null。 */
  latestDeficitBlock(index: number, asset: Asset): number | null {
    const row = this.get(
      `SELECT MAX(block_number) AS block_number FROM movements WHERE idx = ? AND asset = ? AND status = 'held' AND hold_reason = 'deficit'`,
      index, asset,
    )
    return row?.block_number === null || row?.block_number === undefined ? null : Number(row.block_number)
  }

  /** 截至指定区块（含）的已确认（final）净变动之和。 */
  finalBalanceUpTo(index: number, asset: Asset, blockNumber: number): bigint {
    return this.all(
      `SELECT delta FROM movements WHERE idx = ? AND asset = ? AND status = 'final' AND block_number <= ?`,
      index, asset, blockNumber,
    ).reduce((sum, r) => sum + BigInt(r.delta!), 0n)
  }

  /** 指定区块内已确认（final）净变动之和（含同块归集转出、手续费与已确认充值）。 */
  finalDeltaInBlock(index: number, asset: Asset, blockNumber: number): bigint {
    return this.all(
      `SELECT delta FROM movements WHERE idx = ? AND asset = ? AND status = 'final' AND block_number = ?`,
      index, asset, blockNumber,
    ).reduce((sum, r) => sum + BigInt(r.delta!), 0n)
  }

  /** 截至指定区块（含）仍处于 held 且指定挂起原因的充值总额。 */
  heldBalanceUpTo(index: number, asset: Asset, blockNumber: number, reason: HoldReason): bigint {
    return this.all(
      `SELECT delta FROM movements WHERE idx = ? AND asset = ? AND status = 'held' AND hold_reason = ? AND block_number <= ?`,
      index, asset, reason, blockNumber,
    ).reduce((sum, r) => sum + BigInt(r.delta!), 0n)
  }

  /** 原子提交：区块游标、资金变动、账户余额要么全部生效，要么全部不生效。 */
  commit(blocks: BlockRef[], movements: Movement[], held: ReadonlyMap<string, HoldReason> | ReadonlySet<string>): void {
    const reasonOf = (m: Movement): HoldReason | null => {
      if (m.kind !== 'deposit') return null
      if (held instanceof Map) return held.get(movementKey(m)) ?? held.get(accountKey(m.index, m.asset)) ?? null
      return held.has(movementKey(m)) || held.has(accountKey(m.index, m.asset)) ? 'deficit' : null
    }
    this.transaction(() => {
      for (const m of movements) {
        const reason = reasonOf(m)
        this.#insert(m, reason ? 'held' : 'final', reason)
      }
      crashpoint('online:mid-ledger-commit')
      for (const b of blocks) this.run('INSERT INTO blocks (number, hash) VALUES (?, ?)', b.number, b.hash)
      const last = blocks.at(-1)
      if (last) this.run('DELETE FROM blocks WHERE number <= ?', last.number - BLOCK_HISTORY)
    })
  }

  #insert(m: Movement, status: 'final' | 'held', holdReason: HoldReason | null): void {
    // 同一位置的历史版本：position、position#2、position#3……
    const versions = this.all(
      `SELECT * FROM movements WHERE tx_hash = ? AND idx = ? AND (position = ? OR position GLOB ? || '#*') ORDER BY id`,
      m.txHash, m.index, m.position, m.position,
    )
    if (versions.some((v) => v.status !== 'orphaned')) throw new Error(`重复的资金变动 ${m.txHash} ${m.position}`)
    const same = versions.find(
      (v) => v.asset === m.asset && v.delta === m.delta.toString() && v.kind === m.kind && v.counterparty === m.counterparty,
    )
    if (same) {
      // 重组后同一笔变动进入新区块：幂等键不变，业务侧不会重复入账
      this.run(
        'UPDATE movements SET block_number = ?, block_hash = ?, status = ?, hold_reason = ? WHERE id = ?',
        m.blockNumber, m.blockHash, status, holdReason, same.id!,
      )
      if (status === 'final') this.#addBalance(m.index, m.asset, m.delta)
      return
    }
    let position = m.position
    if (versions.length > 0) {
      // 内容变了就是另一笔账：绝不原地改写，旧记录保持 orphaned
      position = `${m.position}#${versions.length + 1}`
      alert(`movement-changed:${m.txHash}`, '重组后同一位置的资金变动内容改变，已另立新记录', { tx: m.txHash, position })
    }
    this.run(
      `INSERT INTO movements (tx_hash, position, idx, asset, kind, delta, counterparty, block_number, block_hash, status, hold_reason, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      m.txHash, position, m.index, m.asset, m.kind, m.delta.toString(), m.counterparty, m.blockNumber, m.blockHash, status, holdReason, Date.now(),
    )
    if (status === 'final') this.#addBalance(m.index, m.asset, m.delta)
  }

  #addBalance(index: number, asset: Asset, delta: bigint): void {
    this.run(
      `INSERT INTO accounts (idx, asset, balance) VALUES (?, ?, ?) ON CONFLICT (idx, asset) DO UPDATE SET balance = excluded.balance`,
      index, asset, (this.balance(index, asset) + delta).toString(),
    )
  }

  /** 回滚到共同祖先：其后的变动作废并冲回余额，其后得出的归集结论重新核实。返回作废的充值数。 */
  rollbackTo(ancestor: number): number {
    return this.transaction(() => {
      const rows = this.all(`SELECT * FROM movements WHERE block_number > ? AND status <> 'orphaned'`, ancestor).map(toMovement)
      for (const m of rows) {
        if (m.status === 'final') this.#addBalance(m.index, m.asset, -m.delta)
      }
      this.run(`UPDATE movements SET status = 'orphaned', hold_reason = NULL WHERE block_number > ?`, ancestor)
      this.run('DELETE FROM blocks WHERE number > ?', ancestor)
      this.run('UPDATE accounts SET next_at = 0')
      this.run(`UPDATE operations SET status = 'reorged' WHERE status IN ('settled', 'failed') AND block_number > ?`, ancestor)
      return rows.filter((m) => m.kind === 'deposit').length
    })
  }

  /** 有待核实充值的账户。 */
  heldAccounts(): { index: number; asset: Asset }[] {
    return this.all(`SELECT DISTINCT idx, asset FROM movements WHERE status = 'held'`).map((r) => ({ index: Number(r.idx), asset: r.asset as Asset }))
  }

  /** 返回指定账户处于 held 且指定挂起原因的全部充值记录，按区块号升序排列。 */
  heldMovements(index: number, asset: Asset, reason: HoldReason): StoredMovement[] {
    return this.all(
      `SELECT * FROM movements WHERE status = 'held' AND hold_reason = ? AND idx = ? AND asset = ? ORDER BY block_number ASC, id ASC`,
      reason, index, asset,
    ).map(toMovement)
  }

  releaseBlock(index: number, asset: Asset, blockNumber: number, reason: HoldReason): void {
    this.transaction(() => {
      const rows = this.all(
        `SELECT delta FROM movements WHERE status = 'held' AND hold_reason = ? AND idx = ? AND asset = ? AND block_number = ?`,
        reason, index, asset, blockNumber,
      )
      if (rows.length === 0) return
      const total = rows.reduce((sum, r) => sum + BigInt(r.delta!), 0n)
      this.run(
        `UPDATE movements SET status = 'final', hold_reason = NULL WHERE status = 'held' AND hold_reason = ? AND idx = ? AND asset = ? AND block_number = ?`,
        reason, index, asset, blockNumber,
      )
      this.#addBalance(index, asset, total)
    })
  }

  markHeldDeficitBlock(index: number, asset: Asset, blockNumber: number): void {
    this.run(
      `UPDATE movements SET hold_reason = 'deficit' WHERE status = 'held' AND hold_reason = 'unavailable' AND idx = ? AND asset = ? AND block_number = ?`,
      index, asset, blockNumber,
    )
  }

  release(index: number, asset: Asset, reason?: HoldReason): void {
    this.transaction(() => {
      const rows = reason === undefined
        ? this.all(`SELECT delta FROM movements WHERE status = 'held' AND idx = ? AND asset = ?`, index, asset)
        : this.all(`SELECT delta FROM movements WHERE status = 'held' AND hold_reason = ? AND idx = ? AND asset = ?`, reason, index, asset)
      if (rows.length === 0) return
      const total = rows.reduce((sum, r) => sum + BigInt(r.delta!), 0n)
      if (reason === undefined) {
        this.run(`UPDATE movements SET status = 'final', hold_reason = NULL WHERE status = 'held' AND idx = ? AND asset = ?`, index, asset)
      } else {
        this.run(`UPDATE movements SET status = 'final', hold_reason = NULL WHERE status = 'held' AND hold_reason = ? AND idx = ? AND asset = ?`, reason, index, asset)
      }
      this.#addBalance(index, asset, total)
    })
  }

  /** balanceOf 恢复后仍无法覆盖因查询失败而挂起的金额时，转为已确认缺口，避免污染后续核验。 */
  markHeldDeficit(index: number, asset: Asset): void {
    this.run(
      `UPDATE movements SET hold_reason = 'deficit' WHERE status = 'held' AND hold_reason = 'unavailable' AND idx = ? AND asset = ?`,
      index, asset,
    )
  }

  movements(index?: number): StoredMovement[] {
    const rows = index === undefined ? this.all('SELECT * FROM movements ORDER BY id') : this.all('SELECT * FROM movements WHERE idx = ? ORDER BY id', index)
    return rows.map(toMovement)
  }

  /** 供业务侧入账：status = 'final' 才可入账，幂等键为 (txHash, position)。 */
  deposits(ref?: string): Deposit[] {
    const index = ref === undefined ? undefined : Number(this.get('SELECT idx FROM addresses WHERE ref = ?', ref)?.idx ?? -1)
    const movements = this.movements(index)
    const out = new Map<string, bigint>()
    for (const m of movements) {
      if (m.status === 'orphaned' || m.delta >= 0n || m.kind === 'unattributed') continue
      const key = accountKey(m.index, m.asset)
      out.set(key, (out.get(key) ?? 0n) - m.delta)
    }
    const deposits: Deposit[] = []
    for (const m of movements) {
      if (m.delta < 0n) continue
      let swept = 0n
      if (m.status === 'final') {
        const key = accountKey(m.index, m.asset)
        const available = out.get(key) ?? 0n
        swept = available < m.delta ? available : m.delta
        out.set(key, available - swept)
      }
      if (m.kind === 'deposit') deposits.push({ ...m, swept })
    }
    return deposits
  }

  // ---- 归集 ----

  /** 可以归集的账户：有已确认余额、不在退避期、地址上没有未结束的操作。 */
  sweepable(now: number): Account[] {
    return this.all(
      `SELECT * FROM accounts a WHERE next_at <= ? AND balance <> '0'
         AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.idx = a.idx AND o.status = 'open')
       ORDER BY idx, asset = 'native', asset`,
      now,
    )
      .map((r) => ({ index: Number(r.idx), asset: r.asset as Asset, balance: BigInt(r.balance!), failures: Number(r.failures) }))
      .filter((a) => a.balance > 0n)
  }

  /** 指数退避：30s 起，封顶 1h。 */
  backoff(index: number, asset: Asset): void {
    this.run(
      `UPDATE accounts SET next_at = ? + MIN(3600000, 30000 * (1 << MIN(failures, 10))), failures = failures + 1 WHERE idx = ? AND asset = ?`,
      Date.now(), index, asset,
    )
  }

  /** 对账发现余额变化并校准后解除退避，使归集立即按校准后的真实余额重试。 */
  clearBackoff(index: number, asset: Asset): void {
    this.run('UPDATE accounts SET next_at = 0 WHERE idx = ? AND asset = ?', index, asset)
  }

  /** 意图先落盘，再去请求签名：崩溃后用同一 id 重试。 */
  open(method: Method, proposal: Proposal): void {
    this.transaction(() => {
      this.run(
        `INSERT INTO operations (id, method, idx, asset, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)`,
        proposal.id, method, proposal.index, proposal.asset, Date.now(),
      )
      this.addAttempt(proposal)
    })
  }

  addAttempt(p: Proposal): void {
    this.run('INSERT INTO attempts (operation_id, attempt, proposal, created_at) VALUES (?, ?, ?, ?)', p.id, p.attempt, JSON.stringify(p), Date.now())
  }

  /** 只用于签名机明确拒绝过的 attempt。 */
  removeAttempt(id: string, attempt: number): void {
    this.run('DELETE FROM attempts WHERE operation_id = ? AND attempt = ? AND raw IS NULL', id, attempt)
  }

  saveSignature(id: string, attempt: number, hash: Hash, raw: Hex): void {
    this.run('UPDATE attempts SET hash = ?, raw = ? WHERE operation_id = ? AND attempt = ?', hash, raw, id, attempt)
  }

  attempts(id: string): Attempt[] {
    return this.all('SELECT * FROM attempts WHERE operation_id = ? ORDER BY attempt', id).map((r) => ({
      attempt: Number(r.attempt),
      proposal: JSON.parse(String(r.proposal)) as Proposal,
      hash: r.hash as Hash | null,
      raw: r.raw as Hex | null,
      createdAt: Number(r.created_at),
    }))
  }

  operations(status?: Operation['status']): Operation[] {
    const rows = status === undefined
      ? this.all('SELECT * FROM operations ORDER BY rowid')
      : this.all('SELECT * FROM operations WHERE status = ? ORDER BY rowid', status)
    return rows.map((r) => ({
      id: String(r.id),
      method: r.method as Method,
      index: Number(r.idx),
      asset: r.asset as Asset,
      status: r.status as Operation['status'],
      hash: r.tx_hash as Hash | null,
      blockNumber: r.block_number === null ? null : Number(r.block_number),
      received: r.received === null ? null : BigInt(r.received!),
      error: r.error as string | null,
    }))
  }

  settle(op: Operation, hash: Hash, blockNumber: number, received: bigint): void {
    this.transaction(() => {
      this.run(`UPDATE operations SET status = 'settled', tx_hash = ?, block_number = ?, received = ?, error = NULL WHERE id = ?`, hash, blockNumber, received.toString(), op.id)
      this.run('UPDATE accounts SET failures = 0, next_at = 0 WHERE idx = ? AND asset = ?', op.index, op.asset)
    })
  }

  /** blockNumber 是得出链上结论时的高度；被签名机直接拒绝的没有。 */
  fail(id: string, error: string, blockNumber: number | null = null): void {
    this.run(`UPDATE operations SET status = 'failed', error = ?, block_number = ? WHERE id = ?`, error, blockNumber, id)
  }

  suspend(id: string): void {
    this.run(`UPDATE operations SET status = 'suspended' WHERE id = ?`, id)
  }

  /** 该地址没有冲突的未结束操作时重新打开（允许同资产 erc20.transfer 与补救性 gas.topUp 并存）；返回是否成功重新打开。 */
  reopen(op: Operation): boolean {
    return this.transaction(() => {
      const sameIndexOpen = this.all(
        `SELECT method, asset FROM operations WHERE idx = ? AND status = 'open' AND id <> ?`,
        op.index, op.id,
      )
      const conflict = sameIndexOpen.some((other) => {
        const m = other.method as Method
        const a = other.asset as Asset
        const remedialPair = (op.method === 'gas.topUp' && m === 'erc20.transfer' && op.asset === a)
          || (op.method === 'erc20.transfer' && m === 'gas.topUp' && op.asset === a)
        return !remedialPair
      })
      if (conflict) return false
      return this.run(
        `UPDATE operations SET status = 'open', block_number = NULL, error = NULL WHERE id = ?`,
        op.id,
      ) > 0
    })
  }

  /** 见过的最大冷地址 nonce；签名机状态倒退时返回 false。 */
  observeDestinationNonce(nonce: number): boolean {
    const seen = Number(this.get(`SELECT value FROM meta WHERE key = 'destination_nonce'`)?.value ?? 0)
    if (nonce < seen) return false
    this.run(`INSERT INTO meta (key, value) VALUES ('destination_nonce', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, String(nonce))
    return true
  }
}

function toAddress(r: Row): DepositAddress {
  return { index: Number(r.idx), address: r.address as Address, ref: String(r.ref) }
}

function toMovement(r: Row): StoredMovement {
  return {
    id: Number(r.id),
    txHash: r.tx_hash as Hash,
    position: String(r.position),
    index: Number(r.idx),
    asset: r.asset as Asset,
    kind: r.kind as Movement['kind'],
    delta: BigInt(r.delta!),
    counterparty: r.counterparty as Address,
    blockNumber: Number(r.block_number),
    blockHash: r.block_hash as Hash,
    status: r.status as StoredMovement['status'],
    holdReason: (r.hold_reason as HoldReason | null) ?? null,
  }
}
