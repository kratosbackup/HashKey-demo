import type { Hash, Hex } from 'viem'
import { Rejection, type Proposal } from '../shared/protocol.ts'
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
  created_at INTEGER NOT NULL DEFAULT 0,
  chain_time INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (id, attempt)
) STRICT;
-- 每个账户最近一次被拒的原因与退避状态，供下一轮决策参考
CREATE TABLE IF NOT EXISTS agent_rejections (
  idx INTEGER NOT NULL,
  asset TEXT NOT NULL,
  code TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  retry_after INTEGER NOT NULL DEFAULT 0,
  balance TEXT,
  PRIMARY KEY (idx, asset)
) STRICT;
`

/** 仅对由账户/链上状态导致的拒绝码设账户级退避；提案自身参数错误（如 BELOW_MINIMUM / DESTINATION_NOT_ALLOWED / METHOD_NOT_ALLOWED）绝不设退避，且仅在确定性调度路径显式启用，防止不可信 LLM 毒化退避压制 fallback。 */
const BACKOFF_CODES = new Set([
  'COOLDOWN',
  'SIMULATION_FAILED',
  'EXPOSURE_EXCEEDED',
  'BUDGET_EXCEEDED',
  'TOPUP_TOO_LARGE',
  'RELAYER_UNDERFUNDED',
  'TOKEN_PAUSED',
  'GAS_LIMIT_EXCEEDED',
])

export interface AccountRejection {
  code: string
  count: number
  /** 链上时间戳（秒），早于此时间时调度器跳过该 (idx, asset) 以避免耗尽 R19 配额。 */
  retryAfter: number
  /** 被拒时该账户的余额快照（用于余额变动后立即解除 INSUFFICIENT_BALANCE / BELOW_MINIMUM 退避）。 */
  balance: string | null
}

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
  createdAt: number
  chainTime: number
}

export class Journal extends Database {
  constructor(path: string) {
    super(path, SCHEMA)
    const attemptCols = new Set(this.all('PRAGMA table_info(agent_attempts)').map((r) => String(r.name)))
    if (!attemptCols.has('created_at')) this.run('ALTER TABLE agent_attempts ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0')
    if (!attemptCols.has('chain_time')) this.run('ALTER TABLE agent_attempts ADD COLUMN chain_time INTEGER NOT NULL DEFAULT 0')
    const cols = new Set(this.all('PRAGMA table_info(agent_rejections)').map((r) => String(r.name)))
    if (!cols.has('count')) this.run('ALTER TABLE agent_rejections ADD COLUMN count INTEGER NOT NULL DEFAULT 1')
    if (!cols.has('retry_after')) this.run('ALTER TABLE agent_rejections ADD COLUMN retry_after INTEGER NOT NULL DEFAULT 0')
    if (!cols.has('balance')) this.run('ALTER TABLE agent_rejections ADD COLUMN balance TEXT')
  }

  /** 登记意图。同一 (id, attempt) 已存在时不改动，返回是否为新登记。 */
  record(p: Proposal, options?: { chainTime?: number }): boolean {
    return this.transaction(() => {
      this.assertReusable(p.id)
      this.run(`INSERT OR IGNORE INTO agent_operations (id, status) VALUES (?, 'open')`, p.id)
      return this.run(
        'INSERT OR IGNORE INTO agent_attempts (id, attempt, proposal, created_at, chain_time) VALUES (?, ?, ?, ?, ?)',
        p.id, p.attempt, JSON.stringify(p), Date.now(), options?.chainTime ?? 0,
      ) > 0
    })
  }

  saveSignature(p: Proposal, hash: Hash, raw: Hex): void {
    this.transaction(() => {
      const status = this.#status(p.id)
      const saved = status === 'open'
        && this.run('UPDATE agent_attempts SET hash = ?, raw = ? WHERE id = ? AND attempt = ?', hash, raw, p.id, p.attempt) > 0
      if (!saved) throw new Error(`签名没有对应的未决意图: ${p.id}#${p.attempt}（${status ?? '未登记'}）`)
      this.run('DELETE FROM agent_rejections WHERE idx = ? AND asset = ?', p.index, p.asset)
    })
  }

  /** 被明确拒绝的 attempt 从未产生签名，可以删除；操作若没有其他签名则整体关闭，仅在显式 recordBackoff=true（确定性调度路径）且命中账户状态拒绝码时记录退避。 */
  reject(p: Proposal, code: string, options?: { nowSec?: number; balance?: string; recordBackoff?: boolean }): void {
    this.transaction(() => {
      this.run('DELETE FROM agent_attempts WHERE id = ? AND attempt = ? AND raw IS NULL', p.id, p.attempt)
      this.run(
        `UPDATE agent_operations SET status = 'rejected', reason = ? WHERE id = ? AND NOT EXISTS (SELECT 1 FROM agent_attempts a WHERE a.id = agent_operations.id)`,
        code, p.id,
      )
      if (!options?.recordBackoff) return this.noteRejection(p, code)
      if (!BACKOFF_CODES.has(code)) return this.#setLastCode(p, code)
      const prev = this.rejection(p.index, p.asset)
      const count = prev && prev.code === code ? prev.count + 1 : 1
      const delaySec = Math.min(1_200, 60 * (1 << Math.min(count - 1, 5)))
      const retryAfter = options?.nowSec !== undefined ? options.nowSec + delaySec : 0
      const balance = options?.balance ?? p.amount
      this.run(
        `INSERT INTO agent_rejections (idx, asset, code, count, retry_after, balance) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (idx, asset) DO UPDATE SET code = excluded.code, count = excluded.count, retry_after = excluded.retry_after, balance = excluded.balance`,
        p.index, p.asset, code, count, retryAfter, balance,
      )
    })
  }

  /** 只更新供观测展示的最近拒绝码，不动任何意图；不可信提案绝不能覆写确定性路径已写入的退避。 */
  noteRejection(p: Proposal, code: string): void {
    if ((this.rejection(p.index, p.asset)?.retryAfter ?? 0) === 0) this.#setLastCode(p, code)
  }

  #setLastCode(p: Proposal, code: string): void {
    this.run(
      `INSERT INTO agent_rejections (idx, asset, code, count, retry_after, balance) VALUES (?, ?, ?, 0, 0, NULL)
       ON CONFLICT (idx, asset) DO UPDATE SET code = excluded.code, count = 0, retry_after = 0, balance = NULL`,
      p.index, p.asset, code,
    )
  }

  /** 已有结论的 id 永不复用：签名机若把它当新提案签出，这里却记着已结束，那份签名就再也没有人广播和结算。 */
  assertReusable(id: string): void {
    const status = this.#status(id)
    if (status !== null && status !== 'open') throw new Rejection('OPERATION_CLOSED', `该 id 已结束（${status}），请使用新的 id`)
  }

  #status(id: string): Status | null {
    return (this.get('SELECT status FROM agent_operations WHERE id = ?', id)?.status as Status | undefined) ?? null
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

  operation(id: string): JournalOperation | undefined {
    const row = this.get('SELECT * FROM agent_operations WHERE id = ?', id)
    return row && toOperation(row)
  }

  /** 上次全部结论都复查完毕时的扫块游标；从未复查过则为 -1，此时要查全部结论。 */
  recheckedAt(): number {
    return Number(this.get(`SELECT value FROM meta WHERE key = 'rechecked'`)?.value ?? -1)
  }

  markRechecked(cursor: number): void {
    if (cursor === this.recheckedAt()) return
    this.run(`INSERT INTO meta (key, value) VALUES ('rechecked', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, String(cursor))
  }

  attempts(id: string): JournalAttempt[] {
    return this.all('SELECT * FROM agent_attempts WHERE id = ? ORDER BY attempt', id).map((r) => ({
      attempt: Number(r.attempt),
      proposal: JSON.parse(String(r.proposal)) as Proposal,
      raw: r.raw as Hex | null,
      createdAt: Number(r.created_at ?? 0),
      chainTime: Number(r.chain_time ?? 0),
    }))
  }

  rejection(index: number, asset: string): AccountRejection | null {
    const r = this.get('SELECT code, count, retry_after, balance FROM agent_rejections WHERE idx = ? AND asset = ?', index, asset)
    if (!r) return null
    return {
      code: String(r.code),
      count: Number(r.count ?? 0),
      retryAfter: Number(r.retry_after ?? 0),
      balance: r.balance === null || r.balance === undefined ? null : String(r.balance),
    }
  }

  lastRejection(index: number, asset: string): string | null {
    return this.rejection(index, asset)?.code ?? null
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
