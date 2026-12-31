import type { Address, Hash, Hex } from 'viem'
import { conflicts, type Asset, type Method } from '../shared/protocol.ts'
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
  signed_at INTEGER NOT NULL,
  settled_block_hash TEXT
) STRICT;
DROP INDEX IF EXISTS operations_open_index;
CREATE UNIQUE INDEX IF NOT EXISTS operations_open_slot ON operations (idx, (method = 'gas.topUp')) WHERE status = 'open';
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
-- Part B 护栏状态。与签名在同一事务里落盘，重启不清零。
CREATE TABLE IF NOT EXISTS guard_operations (
  operation_id TEXT PRIMARY KEY REFERENCES operations(id),
  opened_at INTEGER NOT NULL,
  fee TEXT NOT NULL,
  source_balance TEXT NOT NULL DEFAULT '0',
  start_block_hash TEXT,
  start_final_block INTEGER,
  final_balance TEXT,
  concluded_at INTEGER
) STRICT;
CREATE TABLE IF NOT EXISTS guard_proposals (at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS guard_proposals_at ON guard_proposals (at);
CREATE TABLE IF NOT EXISTS guard_faults (
  id INTEGER PRIMARY KEY,
  asset TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('simulation', 'revert', 'shortfall')),
  idx INTEGER NOT NULL,
  operation_id TEXT,
  at INTEGER NOT NULL,
  cleared INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS guard_faults_once ON guard_faults (operation_id, kind) WHERE operation_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS guard_paused (asset TEXT PRIMARY KEY, reason TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
-- Part C：x402 付款。每份授权先落盘再交出，重启后仍记得付过什么。
CREATE TABLE IF NOT EXISTS x402_payments (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  resource TEXT NOT NULL,
  terms TEXT NOT NULL,
  payload TEXT NOT NULL,
  amount TEXT NOT NULL,
  nonce TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  valid_before INTEGER NOT NULL,
  start_block INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'settled', 'expired')),
  signed_at INTEGER NOT NULL,
  concluded_at INTEGER,
  settled_hash TEXT,
  delivered INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS x402_one_open ON x402_payments (resource) WHERE status = 'open';
CREATE TABLE IF NOT EXISTS x402_suspended (resource TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT;
`

/** 仍可能上链的状态：无论多久以前签名，都一直占用预算与敞口。 */
const LIVE = `('open', 'reorged', 'suspended')`
export const isLive = ({ status }: Pick<Operation, 'status'>): boolean => status === 'open' || status === 'reorged' || status === 'suspended'

export type FaultKind = 'simulation' | 'revert' | 'shortfall'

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
  /** 签发时 latest 区块哈希，用于识别重组：不再匹配时改用 startFinalBlock 核对余额；旧库可能为 null。 */
  startBlockHash: Hash | null
  /** 签发时已终结的最高区块，以及充值地址在那里的余额（当时读不到则为 null）；旧库都为 null。 */
  startFinalBlock: number | null
  finalBalance: bigint | null
  status: 'open' | 'settled' | 'failed' | 'suspended' | 'reorged'
  settledHash: Hash | null
  /** 结算交易所在的区块：同一笔交易被重组到另一个区块时，那里的代币状态未必相同，必须重新核对；旧库为 null。 */
  settledBlockHash: Hash | null
  /** 转给充值地址的 gas（仅 gas.topUp）。 */
  topUp: bigint
  /** 计入 relayer 日预算的最坏支出。结算后也不下调：交易可能被重组后重新上链。 */
  budget: bigint
  /** 最近一次签名的时间，日预算按它滚动。 */
  signedAt: number
  /** 首次签名的时间，冷却期按它计算。 */
  openedAt: number
  /** 最近一次从未决变为有结论的时间，与 openedAt 同一个时钟；从未有过结论为 null。 */
  concludedAt: number | null
  /** 充值地址自付手续费的最坏值，取全部 attempt 的最大值；relayer 付费的操作为 0。 */
  fee: bigint
  /** 签名时充值地址的链上资产基准余额（用于核查 EIP-3009 未置 authorizationState 的静默盗币）。 */
  sourceBalance: bigint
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

export interface X402Payment {
  id: string
  resource: string
  /** 资源与付款条款的指纹，用于识别同一 id 被挪作他用。 */
  terms: string
  payload: string
  amount: bigint
  nonce: Hex
  salt: Hex
  /** 授权失效时间，链上秒。 */
  validBefore: number
  startBlock: number
  status: 'open' | 'settled' | 'expired'
  signedAt: number
  settledHash: Hash | null
  delivered?: number
}

export class SignerStore extends Database {
  constructor(path: string) {
    super(path, SCHEMA)
    const cols = this.all('PRAGMA table_info(guard_operations)').map((r) => String(r.name))
    for (const [name, type] of [['start_block_hash', 'TEXT'], ['start_final_block', 'INTEGER'], ['final_balance', 'TEXT']] as const) {
      if (!cols.includes(name)) this.run(`ALTER TABLE guard_operations ADD COLUMN ${name} ${type}`)
    }
    if (!this.all('PRAGMA table_info(operations)').some((r) => r.name === 'settled_block_hash')) this.run('ALTER TABLE operations ADD COLUMN settled_block_hash TEXT')
  }

  authorizations(): Authorization[] {
    return this.all('SELECT authorization FROM destinations ORDER BY nonce').map((r) =>
      authorizationSchema.parse(JSON.parse(String(r.authorization))),
    )
  }

  addAuthorization(auth: Authorization, now: number): void {
    this.run('INSERT INTO destinations (nonce, authorization, accepted_at) VALUES (?, ?, ?)', auth.change.nonce, JSON.stringify(auth), now)
  }

  operation(id: string): Operation | undefined {
    const row = this.get(`${SELECT} WHERE o.id = ?`, id)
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

  /**
   * 占用滑动窗口预算的操作：窗口内签过名、窗口内才得出结论，或至今仍可能上链。
   * 只按签名时间滚动不够：攻击者可以压住昨天的签名不广播，等预算释放后与今天的一起上链。
   */
  chargedOperations(since: number): Operation[] {
    return this.all(
      `${SELECT} WHERE o.status IN ${LIVE} OR o.signed_at >= ? OR g.concluded_at >= ?`, since, since,
    ).map(toOperation)
  }

  liveOperations(): Operation[] {
    return this.all(`${SELECT} WHERE o.status IN ${LIVE}`).map(toOperation)
  }

  lastOpenedAt(index: number, asset: Asset, method: Method): number | null {
    const row = this.get(`SELECT MAX(g.opened_at) AS at FROM operations o JOIN guard_operations g ON g.operation_id = o.id
      WHERE o.idx = ? AND o.asset = ? AND o.method = ?`, index, asset, method)
    return row?.at == null ? null : Number(row.at)
  }

  // ---- 护栏 ----

  /** 返回不早于历史最大值的时间，并持久化。 */
  advanceClock(reading: number): number {
    this.run(
      `INSERT INTO meta (key, value) VALUES ('clock', ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE CAST(excluded.value AS INTEGER) > CAST(value AS INTEGER)`,
      String(reading),
    )
    return Number(this.get(`SELECT value FROM meta WHERE key = 'clock'`)!.value)
  }

  /** 登记一次提案；窗口内已满时返回 false 且不写入，洪泛不会撑大数据库。 */
  admitProposal(now: number, windowMs: number, max: number): boolean {
    return this.transaction(() => {
      this.run('DELETE FROM guard_proposals WHERE at <= ?', now - windowMs)
      if (Number(this.get('SELECT COUNT(*) AS n FROM guard_proposals')!.n) >= max) return false
      this.run('INSERT INTO guard_proposals (at) VALUES (?)', now)
      return true
    })
  }

  /**
   * 记录代币自身造成的失败；达到阈值时熔断并返回原因。同一操作只计一次，反复查询结算不会重复累计。
   * 未结案的操作出现短缺则一律熔断，不论以前记过没有：它的本金还押着，恢复之后仍可能真的被盗。
   * 已结案的损失由人工恢复时认定，不再重复触发，否则谁都能靠重查旧操作反复停掉代币。
   */
  recordFault(
    fault: { asset: Asset; kind: FaultKind; index: number; operationId: string | null; at: number },
    window: { since: number; threshold: number },
  ): string | null {
    return this.transaction(() => {
      const added = this.run(
        'INSERT OR IGNORE INTO guard_faults (asset, kind, idx, operation_id, at) VALUES (?, ?, ?, ?, ?)',
        fault.asset, fault.kind, fault.index, fault.operationId, fault.at,
      )
      if (this.paused(fault.asset)) return null
      if (added === 0) {
        const revived = fault.kind === 'shortfall' && this.run(
          `UPDATE guard_faults SET cleared = 0, at = ? WHERE operation_id = ? AND kind = ?
           AND EXISTS (SELECT 1 FROM operations WHERE id = operation_id AND status IN ${LIVE})`, fault.at, fault.operationId, fault.kind,
        ) > 0
        if (!revived) return null
      }
      // 按不同地址计数：单个被代币拉黑的地址不应连累整个代币
      const addresses = Number(this.get(
        'SELECT COUNT(DISTINCT idx) AS n FROM guard_faults WHERE asset = ? AND cleared = 0 AND at >= ?', fault.asset, window.since,
      )!.n)
      const reason = fault.kind === 'shortfall' ? '到账不符' : addresses >= window.threshold ? `${addresses} 个地址归集失败` : null
      if (reason) this.run('INSERT INTO guard_paused (asset, reason, at) VALUES (?, ?, ?)', fault.asset, reason, fault.at)
      return reason
    })
  }

  paused(asset: Asset): boolean {
    return this.get('SELECT 1 FROM guard_paused WHERE asset = ?', asset) !== undefined
  }

  /**
   * 人工排查后恢复；只能在签名机主机上离线执行，协议里没有这个动作。
   * 还押着本金的操作要先结案：熔断期间照样可以结算与自取消，结案之后才知道损失到底有多少。
   */
  resetBreaker(asset: Asset): boolean {
    return this.transaction(() => {
      if (!this.paused(asset)) return false
      const live = this.liveOperations().filter((o) => o.asset === asset && o.method !== 'gas.topUp').length
      if (live > 0) throw new Error(`该代币还有 ${live} 笔操作尚未结案，不能恢复；请重新启动签名机，等它们结算或自取消之后再试`)
      this.run('UPDATE guard_faults SET cleared = 1 WHERE asset = ?', asset)
      return this.run('DELETE FROM guard_paused WHERE asset = ?', asset) > 0
    })
  }

  // ---- x402 ----

  x402Payment(id: string): X402Payment | undefined {
    const row = this.get('SELECT * FROM x402_payments WHERE id = ?', id)
    return row && toX402(row)
  }

  x402Open(): X402Payment[] {
    return this.all(`SELECT * FROM x402_payments WHERE status = 'open'`).map(toX402)
  }

  x402Latest(resource: string): X402Payment | undefined {
    const row = this.get('SELECT * FROM x402_payments WHERE resource = ? ORDER BY seq DESC LIMIT 1', resource)
    return row && toX402(row)
  }

  /** 与 chargedOperations 同一规则：未决的一直占用，有结论的再占用一个窗口。过期未用的不提前释放。 */
  x402Charged(since: number): X402Payment[] {
    return this.all(`SELECT * FROM x402_payments WHERE status = 'open' OR signed_at >= ? OR concluded_at >= ?`, since, since).map(toX402)
  }

  /** 最近一次已结算交付之后，已收款却没有交付的次数（未付款的 expired 记录不得重置计数）。 */
  x402Undelivered(resource: string): number {
    return Number(this.get(
      `SELECT COUNT(*) AS n FROM x402_payments WHERE resource = ? AND status = 'settled' AND delivered = 0
       AND seq > COALESCE((SELECT MAX(seq) FROM x402_payments WHERE resource = ? AND status = 'settled' AND delivered = 1), 0)`, resource, resource,
    )!.n)
  }

  addX402Payment(p: X402Payment): void {
    this.run(
      `INSERT INTO x402_payments (id, resource, terms, payload, amount, nonce, salt, valid_before, start_block, status, signed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)`,
      p.id, p.resource, p.terms, p.payload, p.amount.toString(), p.nonce, p.salt, p.validBefore, p.startBlock, p.signedAt,
    )
  }

  concludeX402(id: string, status: 'settled' | 'expired', hash: Hash | null, at: number): void {
    this.run(`UPDATE x402_payments SET status = ?, settled_hash = ?, concluded_at = ? WHERE id = ? AND status = 'open'`, status, hash, at, id)
  }

  x402Delivered(id: string): boolean {
    // F-05：仅允许将尚未交付的 open/settled 付款标记为已交付，严禁通过 expired（未付款）记录重置未交付计数
    return this.run(`UPDATE x402_payments SET delivered = 1 WHERE id = ? AND status IN ('open', 'settled') AND delivered = 0`, id) > 0
  }

  x402Suspended(resource: string): boolean {
    return this.get('SELECT 1 FROM x402_suspended WHERE resource = ?', resource) !== undefined
  }

  /** 返回是否为首次暂停。 */
  suspendX402(resource: string, at: number): boolean {
    return this.run('INSERT OR IGNORE INTO x402_suspended (resource, at) VALUES (?, ?)', resource, at) > 0
  }

  /** 人工排查后恢复；只能在签名机主机上离线执行。2 表示由人工清除，不冒充已交付。 */
  resetX402(resource: string): boolean {
    return this.transaction(() => {
      const lifted = this.run('DELETE FROM x402_suspended WHERE resource = ?', resource)
      return this.run(`UPDATE x402_payments SET delivered = 2 WHERE resource = ? AND status = 'settled' AND delivered = 0`, resource) + lifted > 0
    })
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
    return this.all(`${SELECT} WHERE o.asset = ? AND o.auth_nonce = ? ORDER BY o.rowid`, asset, authNonce).map(toOperation)
  }

  /** 指定充值地址与资产的全部历史操作（不限状态，用于核对静默盗币时按当前主链核实本系统自身的合法归集流出）。 */
  operationsForAccount(index: number, asset: Asset, excludeId: string): Operation[] {
    return this.all(
      `${SELECT} WHERE o.idx = ? AND o.asset = ? AND o.id <> ?`,
      index, asset, excludeId,
    ).map(toOperation)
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
      const fee = existing && existing.fee > op.fee ? existing.fee : op.fee
      this.run(
        `INSERT INTO guard_operations (operation_id, opened_at, fee, source_balance, start_block_hash, start_final_block, final_balance)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (operation_id) DO UPDATE SET fee = excluded.fee`,
        op.id, op.openedAt, fee.toString(), op.sourceBalance.toString(), op.startBlockHash, op.startFinalBlock, op.finalBalance?.toString() ?? null,
      )
      this.run(
        `INSERT INTO signatures (operation_id, attempt, proposal, hash, raw, destination, amount, max_fee, tip)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        op.id, sig.attempt, sig.proposal, sig.hash, sig.raw, sig.destination, sig.amount.toString(),
        sig.maxFeePerGas.toString(), sig.maxPriorityFeePerGas.toString(),
      )
    })
  }

  /** at 只在从未决变为有结论时记录：反复查询不会延长预算占用。settled 是结算所依据的交易及其区块。 */
  conclude(id: string, status: Exclude<Operation['status'], 'open' | 'reorged'>, settled: { hash: Hash; blockHash: Hash } | null, at: number): void {
    this.transaction(() => {
      if (status !== 'suspended') {
        this.run(
          `UPDATE guard_operations SET concluded_at = ? WHERE operation_id = ?
           AND EXISTS (SELECT 1 FROM operations WHERE id = ? AND status IN ${LIVE})`,
          at, id, id,
        )
      }
      this.run('UPDATE operations SET status = ?, settled_hash = ?, settled_block_hash = ? WHERE id = ?', status, settled?.hash ?? null, settled?.blockHash ?? null, id)
    })
  }

  /**
   * 重组后又回到未决状态：地址和 nonce 没被其他 open 操作占用时重新打开，以便继续加价替换；
   * 若正被其他 open 操作占用，清除陈旧的 settled 状态和 settled_hash 并标记为 reorged，继续保留其 nonce 与预算占用。
   */
  reopen(op: Operation): boolean {
    return this.transaction(() => {
      const nonceConflict = this.get(
        `SELECT 1 FROM operations WHERE status = 'open' AND id <> ? AND sender = ? AND nonce = ?`,
        op.id, op.sender, op.nonce,
      )
      const indexConflict = this.all(`SELECT method FROM operations WHERE status = 'open' AND id <> ? AND idx = ?`, op.id, op.index)
        .some((other) => conflicts(op.method, other.method as Method))
      if (!nonceConflict && !indexConflict) {
        this.run(`UPDATE operations SET status = 'open', settled_hash = NULL, settled_block_hash = NULL WHERE id = ?`, op.id)
        return true
      }
      this.run(`UPDATE operations SET status = 'reorged', settled_hash = NULL, settled_block_hash = NULL WHERE id = ?`, op.id)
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

const SELECT = `SELECT o.*, g.fee, g.opened_at, g.concluded_at, g.source_balance, g.start_block_hash, g.start_final_block, g.final_balance
  FROM operations o LEFT JOIN guard_operations g ON g.operation_id = o.id`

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
    startBlockHash: (r.start_block_hash as Hash | null | undefined) ?? null,
    startFinalBlock: r.start_final_block == null ? null : Number(r.start_final_block),
    finalBalance: r.final_balance == null ? null : BigInt(r.final_balance),
    status: r.status as Operation['status'],
    settledHash: (r.settled_hash as Hash | null) ?? null,
    settledBlockHash: (r.settled_block_hash as Hash | null | undefined) ?? null,
    topUp: BigInt(r.top_up!),
    budget: BigInt(r.budget!),
    signedAt: Number(r.signed_at),
    openedAt: Number(r.opened_at ?? r.signed_at),
    concludedAt: r.concluded_at == null ? null : Number(r.concluded_at),
    fee: BigInt(r.fee ?? 0),
    sourceBalance: BigInt(r.source_balance ?? 0),
  }
}

function toX402(r: Row): X402Payment {
  return {
    id: String(r.id),
    resource: String(r.resource),
    terms: String(r.terms),
    payload: String(r.payload),
    amount: BigInt(r.amount!),
    nonce: r.nonce as Hex,
    salt: r.salt as Hex,
    validBefore: Number(r.valid_before),
    startBlock: Number(r.start_block),
    status: r.status as X402Payment['status'],
    signedAt: Number(r.signed_at),
    settledHash: r.settled_hash as Hash | null,
    delivered: Number(r.delivered ?? 0),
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
