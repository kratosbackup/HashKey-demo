import type { Hash, Hex } from 'viem'
import type { AccountView } from './types.ts'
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

/**
 * 下一轮原样重试也不会变的拒绝：确定性路径提出的归集遇到它们就退避，否则每轮重提，很快耗尽 R19 的全小时配额。
 * 不在其列的，要么下一轮会换一种提案（NEEDS_GAS / GAS_NOT_NEEDED），要么是瞬态，要么是提案自身参数有错。
 */
const BACKOFF_CODES = new Set([
  'COOLDOWN',
  'BELOW_MINIMUM',
  'UNECONOMIC',
  'COST_TOO_HIGH',
  'INSUFFICIENT_BALANCE',
  'SIMULATION_FAILED',
  'EXPOSURE_EXCEEDED',
  'BUDGET_EXCEEDED',
  'TOPUP_TOO_LARGE',
  'RELAYER_UNDERFUNDED',
  'TOKEN_PAUSED',
  'GAS_LIMIT_EXCEEDED',
])

/** 与余额多少有关的拒绝：余额一变（新充值，或对账更正）就值得立即重试。 */
const BALANCE_CODES = new Set(['INSUFFICIENT_BALANCE', 'BELOW_MINIMUM', 'UNECONOMIC'])
/** 签名机确认该账户仍在冷却期时，隔这么久再问。 */
const HOLD_SEC = 60

export interface AccountRejection {
  code: string
  count: number
  /** 链上时间戳（秒），早于此时间时调度器跳过该 (idx, asset) 以避免耗尽 R19 配额。 */
  retryAfter: number
  /** 被拒时该账户的余额快照，见 BALANCE_CODES。 */
  balance: string | null
}

type Account = Pick<Proposal, 'index' | 'asset'>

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

  /** 被明确拒绝的 attempt 从未产生签名，可以删除；操作若没有其他签名则整体关闭。退避由 backOff 另行记录。 */
  reject(p: Proposal, code: string, nowSec = 0): void {
    this.transaction(() => {
      this.run('DELETE FROM agent_attempts WHERE id = ? AND attempt = ? AND raw IS NULL', p.id, p.attempt)
      this.run(
        `UPDATE agent_operations SET status = 'rejected', reason = ? WHERE id = ? AND NOT EXISTS (SELECT 1 FROM agent_attempts a WHERE a.id = agent_operations.id)`,
        code, p.id,
      )
      this.noteRejection(p, code, nowSec)
    })
  }

  /** 确定性路径的提案最终被拒：值得等的按次数加倍退避，其余清掉旧退避。不可信提案绝不能走到这里，否则它能用必然被拒的提案压制 fallback。 */
  backOff({ index, asset }: Account, code: string, nowSec: number, balance: bigint): void {
    if (!BACKOFF_CODES.has(code)) return this.#setLastCode({ index, asset }, code)
    const prev = this.rejection(index, asset)
    const count = prev && prev.code === code ? prev.count + 1 : 1
    this.#setBackoff({ index, asset }, code, count, nowSec + Math.min(1_200, 60 * (1 << Math.min(count - 1, 5))), balance)
  }

  /**
   * 不可信提案的归集被签名机以 COOLDOWN 拒绝。这是签名机对该账户的陈述，换谁来提都一样，所以可以采信；
   * 但时长固定、不随次数加倍，也不缩短确定性路径已有的退避。
   */
  hold({ index, asset }: Account, nowSec: number, balance: bigint): void {
    const prev = this.rejection(index, asset)
    if ((prev?.retryAfter ?? 0) < nowSec + HOLD_SEC) this.#setBackoff({ index, asset }, 'COOLDOWN', prev?.count ?? 0, nowSec + HOLD_SEC, balance)
  }

  /**
   * 该账户在观测里的最近拒绝，与最早可以再归集的时刻：仍然有效的退避，或签名机的冷却期（cooldownSec）尚未过去；后者另列在 coolsAt。
   * 冷却期不等被拒才知道：明知必被拒的账户若仍列进批次，会白占其他账户的敞口。
   */
  standing(index: number, asset: string, balance: bigint, nowSec: number, cooldownSec: number): Required<Pick<AccountView, 'lastRejection' | 'retryAfter' | 'coolsAt'>> {
    const r = this.rejection(index, asset)
    const moved = r !== null && BALANCE_CODES.has(r.code) && r.balance !== null && r.balance !== balance.toString()
    const cools = cooldownSec > 0 ? this.#lastSweptAt(index, asset) + cooldownSec : 0
    const later = (at: number) => (at > nowSec ? new Date(at * 1000).toISOString() : null)
    return { lastRejection: r?.code ?? null, retryAfter: later(Math.max(r && !moved ? r.retryAfter : 0, cools)), coolsAt: later(cools) }
  }

  /** 该账户最近一次归集首签时的链上时间（秒），没有则为 0；补气不算。 */
  #lastSweptAt(index: number, asset: string): number {
    return Number(this.get(
      `SELECT MAX(chain_time) AS at FROM agent_attempts WHERE attempt = 0 AND raw IS NOT NULL
       AND proposal ->> 'index' = ? AND proposal ->> 'asset' = ? AND proposal ->> 'method' <> 'gas.topUp'`, index, asset,
    )!.at ?? 0)
  }

  #setBackoff({ index, asset }: Account, code: string, count: number, retryAfter: number, balance: bigint): void {
    this.run(
      `INSERT INTO agent_rejections (idx, asset, code, count, retry_after, balance) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (idx, asset) DO UPDATE SET code = excluded.code, count = excluded.count, retry_after = excluded.retry_after, balance = excluded.balance`,
      index, asset, code, count, retryAfter, balance.toString(),
    )
  }

  /** 只更新供观测展示的最近拒绝码，不动任何意图；不可信提案绝不能覆写仍然有效的退避。 */
  noteRejection(p: Proposal, code: string, nowSec = 0): void {
    if ((this.rejection(p.index, p.asset)?.retryAfter ?? 0) <= nowSec) this.#setLastCode(p, code)
  }

  #setLastCode(p: Account, code: string): void {
    this.run(
      `INSERT INTO agent_rejections (idx, asset, code, count, retry_after, balance) VALUES (?, ?, ?, 0, 0, NULL)
       ON CONFLICT (idx, asset) DO UPDATE SET
         count = CASE WHEN code = excluded.code THEN count ELSE 0 END, code = excluded.code, retry_after = 0, balance = NULL`,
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
