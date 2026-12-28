import type { Address, Hash, Hex } from 'viem'
import type { Asset, Method } from '../shared/protocol.ts'
import { authorizationSchema, type Authorization } from '../shared/destination.ts'
import { Database, META_SCHEMA, type Row } from '../shared/sqlite.ts'

/** 签名机自己的账本。只存公开数据：没有种子、私钥，也没有可推导它们的材料。 */
const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS destinations (nonce INTEGER PRIMARY KEY, authorization TEXT NOT NULL, accepted_at INTEGER NOT NULL) STRICT;
CREATE TRIGGER IF NOT EXISTS destinations_no_update BEFORE UPDATE ON destinations BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS destinations_no_delete BEFORE DELETE ON destinations BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TABLE IF NOT EXISTS operations (
  id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  idx INTEGER NOT NULL,
  asset TEXT NOT NULL,
  amount TEXT NOT NULL,
  sender TEXT NOT NULL,
  nonce INTEGER NOT NULL,
  auth_nonce TEXT,
  start_block INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'settled', 'failed', 'suspended', 'reorged')),
  top_up TEXT NOT NULL,
  budget TEXT NOT NULL,
  settled_hash TEXT,
  signed_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS operations_open_index ON operations (idx) WHERE status = 'open';
CREATE UNIQUE INDEX IF NOT EXISTS operations_open_nonce ON operations (sender, nonce) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS operations_recent ON operations (signed_at);
CREATE TABLE IF NOT EXISTS signatures (
  operation_id TEXT NOT NULL REFERENCES operations(id),
  attempt INTEGER NOT NULL,
  proposal TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  raw TEXT NOT NULL,
  destination TEXT NOT NULL,
  amount TEXT NOT NULL,
  max_fee TEXT NOT NULL,
  tip TEXT NOT NULL,
  PRIMARY KEY (operation_id, attempt)
) STRICT;
`

export interface Operation {
  id: string
  method: Method
  index: number
  asset: Asset
  /** 提案中的数量。 */
  amount: bigint
  sender: Address
  nonce: number
  /** EIP-3009 授权 nonce；其他方法为 null。 */
  authNonce: Hex | null
  startBlock: number
  status: 'open' | 'settled' | 'failed' | 'suspended' | 'reorged'
  /** 转给充值地址的 gas（仅 gas.topUp）。 */
  topUp: bigint
  /** 计入 relayer 日预算的最坏支出。结算后也不下调：交易可能被重组后重新上链。 */
  budget: bigint
  /** 最近一次签名的时间，日预算按它滚动。 */
  signedAt: number
}

export interface Signature {
  attempt: number
  proposal: string
  hash: Hash
  raw: Hex
  destination: Address
  /** 实际转出的数量。 */
  amount: bigint
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
}

export class SignerStore extends Database {
  constructor(path: string) {
    super(path, SCHEMA)
  }

  authorizations(): Authorization[] {
    return this.all('SELECT authorization FROM destinations ORDER BY nonce').map((r) =>
      authorizationSchema.parse(JSON.parse(String(r.authorization))),
    )
  }

  addAuthorization(auth: Authorization): void {
    this.run('INSERT INTO destinations (nonce, authorization, accepted_at) VALUES (?, ?, ?)', auth.change.nonce, JSON.stringify(auth), Date.now())
  }

  operation(id: string): Operation | undefined {
    const row = this.get('SELECT * FROM operations WHERE id = ?', id)
    return row && toOperation(row)
  }

  openOperations(): Operation[] {
    return this.all(`SELECT * FROM operations WHERE status = 'open'`).map(toOperation)
  }

  /** 仍在链上竞争的未决操作：包含 open，以及重组回到未决但暂被同地址其他 open 操作挡住的 reorged。 */
  pendingOperations(): Operation[] {
    return this.all(`SELECT * FROM operations WHERE status IN ('open', 'reorged')`).map(toOperation)
  }

  /** 该地址该代币最近一次 EIP-3009 操作。 */
  lastRelay(index: number, asset: Asset): Operation | undefined {
    const row = this.get(
      'SELECT * FROM operations WHERE idx = ? AND asset = ? AND auth_nonce IS NOT NULL ORDER BY rowid DESC LIMIT 1',
      index, asset,
    )
    return row && toOperation(row)
  }

  operationsSince(time: number): Operation[] {
    return this.all('SELECT * FROM operations WHERE signed_at >= ?', time).map(toOperation)
  }

  signatures(id: string): Signature[] {
    return this.all('SELECT * FROM signatures WHERE operation_id = ? ORDER BY attempt', id).map(toSignature)
  }

  signatureByHash(hash: Hash): Signature | undefined {
    const row = this.get('SELECT * FROM signatures WHERE hash = ?', hash)
    return row && toSignature(row)
  }

  operationByHash(hash: Hash): { operation: Operation; signature: Signature } | undefined {
    const sigRow = this.get('SELECT * FROM signatures WHERE hash = ?', hash)
    if (!sigRow) return undefined
    const opRow = this.get('SELECT * FROM operations WHERE id = ?', sigRow.operation_id!)
    if (!opRow) return undefined
    return { operation: toOperation(opRow), signature: toSignature(sigRow) }
  }

  operationsByAuthNonce(asset: Asset, authNonce: Hex): Operation[] {
    return this.all('SELECT * FROM operations WHERE asset = ? AND auth_nonce = ?', asset, authNonce).map(toOperation)
  }

  /** 操作、预算占用和签名在同一事务里落盘，之后签名才允许离开进程。 */
  recordSignature(op: Operation, sig: Signature): void {
    this.transaction(() => {
      const existing = this.operation(op.id)
      const topUp = existing && existing.topUp > op.topUp ? existing.topUp : op.topUp
      const budget = existing && existing.budget > op.budget ? existing.budget : op.budget
      this.run(
        `INSERT INTO operations (id, method, idx, asset, amount, sender, nonce, auth_nonce, start_block, status, top_up, budget, signed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
         ON CONFLICT (id) DO UPDATE SET top_up = excluded.top_up, budget = excluded.budget, signed_at = excluded.signed_at`,
        op.id, op.method, op.index, op.asset, op.amount.toString(), op.sender, op.nonce, op.authNonce, op.startBlock,
        topUp.toString(), budget.toString(), op.signedAt,
      )
      this.run(
        `INSERT INTO signatures (operation_id, attempt, proposal, hash, raw, destination, amount, max_fee, tip)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        op.id, sig.attempt, sig.proposal, sig.hash, sig.raw, sig.destination, sig.amount.toString(),
        sig.maxFeePerGas.toString(), sig.maxPriorityFeePerGas.toString(),
      )
    })
  }

  conclude(id: string, status: Exclude<Operation['status'], 'open' | 'reorged'>, settledHash: Hash | null = null): void {
    this.run('UPDATE operations SET status = ?, settled_hash = ? WHERE id = ?', status, settledHash, id)
  }

  /**
   * 重组后又回到未决状态：地址和 nonce 没被其他 open 操作占用时重新打开，以便继续加价替换；
   * 若正被其他 open 操作占用，清除陈旧的 settled 状态和 settled_hash 并标记为 reorged，继续保留其 nonce 与预算占用。
   */
  reopen(op: Operation): boolean {
    return this.transaction(() => {
      const conflict = this.get(
        `SELECT 1 FROM operations WHERE status = 'open' AND id <> ? AND (idx = ? OR (sender = ? AND nonce = ?))`,
        op.id, op.index, op.sender, op.nonce,
      )
      if (!conflict) {
        this.run(`UPDATE operations SET status = 'open', settled_hash = NULL WHERE id = ?`, op.id)
        return true
      }
      this.run(`UPDATE operations SET status = 'reorged', settled_hash = NULL WHERE id = ?`, op.id)
      return false
    })
  }

  /** 该交易是否由其他操作签出，或已被其他操作结算。 */
  claimedByOther(id: string, hash: Hash): boolean {
    return this.get(
      `SELECT 1 FROM signatures WHERE hash = ? AND operation_id <> ?
       UNION ALL SELECT 1 FROM operations WHERE settled_hash = ? AND id <> ?`,
      hash, id, hash, id,
    ) !== undefined
  }
}

function toOperation(r: Row): Operation {
  return {
    id: String(r.id),
    method: r.method as Method,
    index: Number(r.idx),
    asset: r.asset as Asset,
    amount: BigInt(r.amount!),
    sender: r.sender as Address,
    nonce: Number(r.nonce),
    authNonce: r.auth_nonce as Hex | null,
    startBlock: Number(r.start_block),
    status: r.status as Operation['status'],
    topUp: BigInt(r.top_up!),
    budget: BigInt(r.budget!),
    signedAt: Number(r.signed_at),
  }
}

function toSignature(r: Row): Signature {
  return {
    attempt: Number(r.attempt),
    proposal: String(r.proposal),
    hash: r.hash as Hash,
    raw: r.raw as Hex,
    destination: r.destination as Address,
    amount: BigInt(r.amount!),
    maxFeePerGas: BigInt(r.max_fee!),
    maxPriorityFeePerGas: BigInt(r.tip!),
  }
}
