import type { Hash, Hex } from 'viem'
import type { Proposal } from '../shared/protocol.ts'
import { Database, META_SCHEMA, type Row } from '../shared/sqlite.ts'

/** Dispatcher 的提案日志：意图先落盘再请求签名，签名先落盘再广播，任何时刻被 kill -9 都能续上。 */
const SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS agent_operations (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('open', 'settled', 'failed', 'suspended', 'rejected')),
  tx_hash TEXT,
  block_number INTEGER,
  block_hash TEXT,
  reason TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS agent_attempts (
  id TEXT NOT NULL REFERENCES agent_operations(id),
  attempt INTEGER NOT NULL,
  proposal TEXT NOT NULL,
  hash TEXT,
  raw TEXT,
  PRIMARY KEY (id, attempt)
) STRICT;
-- 每个账户最近一次被拒的原因，供下一轮决策参考
CREATE TABLE IF NOT EXISTS agent_rejections (idx INTEGER NOT NULL, asset TEXT NOT NULL, code TEXT NOT NULL, PRIMARY KEY (idx, asset)) STRICT;
`

export type Status = 'open' | 'settled' | 'failed' | 'suspended' | 'rejected'

export interface JournalOperation {
  id: string
  status: Status
  hash: Hash | null
  blockNumber: number | null
  blockHash: Hash | null
  reason: string | null
}

export interface JournalAttempt {
  attempt: number
  proposal: Proposal
  raw: Hex | null
}

export class Journal extends Database {
  constructor(path: string) {
    super(path, SCHEMA)
  }

  /** 登记意图。同一 (id, attempt) 已存在时不改动，返回是否为新登记。 */
  record(p: Proposal): boolean {
    return this.transaction(() => {
      this.run(`INSERT OR IGNORE INTO agent_operations (id, status) VALUES (?, 'open')`, p.id)
      return this.run('INSERT OR IGNORE INTO agent_attempts (id, attempt, proposal) VALUES (?, ?, ?)', p.id, p.attempt, JSON.stringify(p)) > 0
    })
  }

  saveSignature(p: Proposal, hash: Hash, raw: Hex): void {
    this.transaction(() => {
      this.run('UPDATE agent_attempts SET hash = ?, raw = ? WHERE id = ? AND attempt = ?', hash, raw, p.id, p.attempt)
      this.run('DELETE FROM agent_rejections WHERE idx = ? AND asset = ?', p.index, p.asset)
    })
  }

  /** 被明确拒绝的 attempt 从未产生签名，可以删除；操作若没有其他签名则整体关闭。 */
  reject(p: Proposal, code: string): void {
    this.transaction(() => {
      this.run('DELETE FROM agent_attempts WHERE id = ? AND attempt = ? AND raw IS NULL', p.id, p.attempt)
      this.run(
        `UPDATE agent_operations SET status = 'rejected', reason = ? WHERE id = ? AND NOT EXISTS (SELECT 1 FROM agent_attempts a WHERE a.id = agent_operations.id)`,
        code, p.id,
      )
      this.run(
        'INSERT INTO agent_rejections (idx, asset, code) VALUES (?, ?, ?) ON CONFLICT (idx, asset) DO UPDATE SET code = excluded.code',
        p.index, p.asset, code,
      )
    })
  }

  conclude(id: string, status: Status, result: { hash?: Hash; blockNumber?: number; blockHash?: Hash; reason?: string } = {}): void {
    this.run(
      'UPDATE agent_operations SET status = ?, tx_hash = ?, block_number = ?, block_hash = ?, reason = ? WHERE id = ?',
      status, result.hash ?? null, result.blockNumber ?? null, result.blockHash ?? null, result.reason ?? null, id,
    )
  }

  operations(...statuses: Status[]): JournalOperation[] {
    const rows = this.all('SELECT * FROM agent_operations ORDER BY rowid').map(toOperation)
    return statuses.length === 0 ? rows : rows.filter((r) => statuses.includes(r.status))
  }

  attempts(id: string): JournalAttempt[] {
    return this.all('SELECT * FROM agent_attempts WHERE id = ? ORDER BY attempt', id).map((r) => ({
      attempt: Number(r.attempt), proposal: JSON.parse(String(r.proposal)) as Proposal, raw: r.raw as Hex | null,
    }))
  }

  lastRejection(index: number, asset: string): string | null {
    return (this.get('SELECT code FROM agent_rejections WHERE idx = ? AND asset = ?', index, asset)?.code as string | undefined) ?? null
  }
}

function toOperation(r: Row): JournalOperation {
  return {
    id: String(r.id),
    status: r.status as Status,
    hash: r.tx_hash as Hash | null,
    blockNumber: r.block_number === null ? null : Number(r.block_number),
    blockHash: r.block_hash as Hash | null,
    reason: r.reason as string | null,
  }
}
