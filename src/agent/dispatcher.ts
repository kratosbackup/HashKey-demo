import { randomUUID } from 'node:crypto'
import { parseTransaction, recoverTransactionAddress, type Address, type Hex, type TransactionSerialized } from 'viem'
import { LOCAL_CHAIN_ID, type Fees } from '../shared/chain.ts'
import type { Sources } from '../online/sources.ts'
import type { LedgerStore } from '../online/store.ts'
import { broadcast } from '../shared/broadcast.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { buildReplacement, computeInitialFees, feePolicyOf, type Market } from '../shared/fees.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { conflicts, isRelayed, proposalSchema, Rejection, type Asset, type Method, type Proposal, type SignerClient, type SignerStatus } from '../shared/protocol.ts'
import { KEPT, nonceSpent, openingBid, recoverSuspended, remedyFor, unaffordable, withoutHeadroom, type Signed } from '../shared/recovery.ts'
import { STALE, staleReason } from '../shared/self-cancel.ts'
import type { Journal, JournalOperation } from './journal.ts'

/** 结论所在区块比上次全部复查完毕时的游标早这么多块以上，才不再复查是否被重组。 */
const RECHECK_DEPTH = 512
/** 出价时为 base fee 上涨预留的百分比。 */
const HEADROOM_PCT = 25n

export interface Outcome {
  accepted: number
  /** 精确命中本地已签名 open 意图的幂等重放笔数（不计入 accepted 有效进度，防止伪造进度瘫痪 fallback，RT25-06）。 */
  replayed?: number
  /** 按拒绝码计数。 */
  rejected: Record<string, number>
  /** 不可信提案里格式合法、却因账户仍在冷却或敞口已满而被拒的归集：不一定是提案方的错，由调用方判断。 */
  held?: { index: number; asset: Asset; amount: bigint; code: string }[]
}

/**
 * 确定性执行层：把 Agent 的提案原样交给签名机，广播签名机返回的交易，推动结算。
 * 它不替 Agent 过滤或修正提案，因此安全结论在 Agent 绕过它、直接连上签名机时同样成立。
 */
export class Dispatcher {
  readonly #sources: Sources
  readonly #journal: Journal
  readonly #signer: SignerClient
  readonly #ledger?: LedgerStore
  readonly #stuckAfterMs: number
  readonly #retryBackoff = new Map<string, { failures: number; nextAt: number }>()

  constructor(sources: Sources, journal: Journal, signer: SignerClient, ledger?: LedgerStore, stuckAfterMs = 120_000) {
    this.#sources = sources
    this.#journal = journal
    this.#signer = signer
    if (ledger) this.#ledger = ledger
    this.#stuckAfterMs = stuckAfterMs
  }

  /**
   * trusted 表示提案出自确定性调度器：与 Sweeper 一样，价格被拒就在同一轮换一种出价或先补气，最终仍被拒才退避。
   * 不可信的提案原样提交、绝不代为修正，也不能写入退避（COOLDOWN 除外，见 Journal.hold）。
   */
  async submit(proposals: unknown[], options?: { maxProposals?: number; nowSec?: number; trusted?: boolean }): Promise<Outcome> {
    const outcome: Outcome = { accepted: 0, replayed: 0, rejected: {} }
    const list = options?.maxProposals !== undefined ? proposals.slice(0, options.maxProposals) : proposals
    for (const raw of list) {
      const res = options?.trusted ? await this.#submitTrusted(raw as Proposal, options.nowSec) : await this.#submitOne(raw, options?.nowSec)
      if (res === 'accepted') outcome.accepted++
      else if (res === 'replayed') outcome.replayed = (outcome.replayed ?? 0) + 1
      else {
        outcome.rejected[res] = (outcome.rejected[res] ?? 0) + 1
        await this.#held(raw, res, outcome, options)
        // 一旦触及签名机 R19 限流或队列满（BUSY）立即中止本轮剩余提交，避免垃圾提案继续空耗配额或塞满日志
        if (res === 'RATE_LIMITED' || res === 'BUSY') break
      }
    }
    return outcome
  }

  /** 提交确定性调度器的一份提案；价格被拒就按不留余量的价再试，缺气就改为补气，已有足够的气就直接归集。 */
  async #submitTrusted(p: Proposal, nowSec?: number): Promise<string> {
    const submit = async (first: Proposal): Promise<string> => {
      let result = 'accepted'
      await withoutHeadroom<Proposal>(HEADROOM_PCT, async (pct) => {
        if (pct === 'least') return null // 首签总要付市场小费
        if (pct > 0n) return first
        const [status, market] = await Promise.all([this.#signer.status(), this.#market()])
        const fees = computeInitialFees(feePolicyOf(status), market, 0n)
        return fees && { ...first, id: randomUUID(), maxFeePerGas: fees.maxFeePerGas.toString(), maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString() }
      }, async (next) => (result = await this.#submitOne(next, nowSec)))
      return result
    }
    let code = await submit(p)
    if ((code === 'NEEDS_GAS' && p.method === 'erc20.transfer') || (code === 'GAS_NOT_NEEDED' && p.method === 'gas.topUp')) {
      const topUp = code === 'NEEDS_GAS'
      const destination = topUp ? await this.#depositAddress(p.index) : (await this.#signer.status()).destination?.address
      if (destination) code = await submit({ ...p, id: randomUUID(), method: topUp ? 'gas.topUp' : 'erc20.transfer', destination })
    }
    if (!['accepted', 'replayed', 'BUSY', 'RATE_LIMITED', 'UNAVAILABLE'].includes(code)) {
      this.#journal.backOff(p, code, nowSec ?? (await this.#latestTimestamp()), this.#balanceOf(p))
    }
    return code
  }

  /** 记下被冷却或敞口挡住的归集；确定性提案的敞口本就是算好的，只记冷却。补气的冷却与归集无关，不能用来压制归集。 */
  async #held(raw: unknown, code: string, outcome: Outcome, { nowSec, trusted }: { nowSec?: number; trusted?: boolean } = {}): Promise<void> {
    if (code !== 'COOLDOWN' && (trusted || code !== 'EXPOSURE_EXCEEDED')) return
    const p = proposalSchema.safeParse(raw).data
    if (!p || p.method === 'gas.topUp') return
    ;(outcome.held ??= []).push({ index: p.index, asset: p.asset, amount: BigInt(p.amount), code })
    if (code === 'COOLDOWN' && !trusted) this.#journal.hold(p, nowSec ?? (await this.#latestTimestamp()), this.#balanceOf(p))
  }

  #balanceOf({ index, asset, amount }: Proposal): bigint {
    return this.#ledger?.balance(index, asset) ?? BigInt(amount)
  }

  async #submitOne(raw: unknown, nowSec?: number): Promise<'accepted' | 'replayed' | string> {
    const parsed = proposalSchema.safeParse(raw)
    try {
      // 格式非法的照样交给签名机裁决，计入它的提案限流
      if (!parsed.success) {
        await this.#signer.propose(raw as Proposal)
        return 'accepted'
      }
      const p = parsed.data
      // 已有结论的 id 在这里抛出 OPERATION_CLOSED，绝不到达签名机
      this.#journal.assertReusable(p.id)
      const known = this.#journal.attempts(p.id).find((a) => a.attempt === p.attempt)
      if (known && JSON.stringify(known.proposal) !== JSON.stringify(p)) {
        // 本地没有签名时，签名机可能从未见过这个 id，会把冲突内容当新提案签出，而日志里记的是另一份：只能在本地拒绝
        if (known.raw === null) {
          this.#journal.noteRejection(p, 'ID_REUSED', nowSec)
          return 'ID_REUSED'
        }
        await this.#signer.propose(p)
        return 'accepted'
      }
      const chainTime = nowSec ?? (await this.#latestTimestamp())
      this.#journal.record(p, { chainTime })
      crashpoint('agent:after-intent')
      const code = await this.#sign(p, 0, chainTime)
      // 对已签名意图的幂等重放不算有效进度，防止伪造进度绕过 fallback:scheduler
      return code ?? (known?.raw ? 'replayed' : 'accepted')
    } catch (err) {
      if (err instanceof Rejection) return err.code
      alert('agent-submit', '提交提案失败，稍后重试', { error: errorMessage(err) })
      return 'UNAVAILABLE'
    }
  }

  /** 请求签名、落盘、广播；对同一 attempt 可以安全地重复执行。返回拒绝码，成功为 null。 */
  async #sign(p: Proposal, depth = 0, nowSec?: number, recovery = false): Promise<string | null> {
    try {
      const signed = await this.#signer.propose(p)
      crashpoint('agent:before-store-signature')
      this.#journal.saveSignature(p, signed.hash, signed.raw)
      crashpoint('agent:after-store-signature')
      await this.#broadcast({ proposal: p, raw: signed.raw })
      crashpoint('agent:after-broadcast')
      return null
    } catch (err) {
      if (!(err instanceof Rejection) || err.code === 'INTERNAL') throw err
      if (err.code === 'BUSY') {
        // IPC 请求队列满、open 重放瞬态限流（F-03）或签发途中遇到重组：绝不得丢弃 open 日志条目标记为 rejected
        log.warn('签名机暂时无法处理，保留未决操作稍后重试', { id: p.id, attempt: p.attempt, reason: err.message })
        return err.code
      }
      if (err.code === 'RATE_LIMITED') {
        // F-03：track() 崩溃恢复重放或 attempt > 0 替换路径严禁删除本地意图，避免签名机已签发却被本地标记 rejected 导致永久 INDEX_BUSY；
        // 仅对全新 attempt === 0 提交清理未签名意图（R7-HIGH-1），防止不可信 Agent 垃圾提案毒化 Journal。
        if (!recovery && p.attempt === 0) {
          this.#journal.reject(p, err.code)
        }
        alert(`rate-limited:${p.id}`, '签名机触发频率限制，稍后重试', { id: p.id, attempt: p.attempt })
        return err.code
      }
      if (err.code === 'DESTINATION_SUPERSEDED') {
        const latest = await this.#signer.status()
        if (!latest.destination) {
          alert(`moved:${p.id}`, '冷地址已变更且当前无有效冷地址，等待处理', { id: p.id })
          return err.code
        }
        if (depth >= 2) return err.code // 冷地址接连变更，下一轮再换签
        const [market, chainTime] = [await this.#market(), nowSec ?? (await this.#latestTimestamp())]
        const refused = await withoutHeadroom(HEADROOM_PCT, (pct) => buildReplacement(p, latest, market, pct), (next) => {
          this.#journal.record(next, { chainTime })
          return this.#sign(next, depth + 1, chainTime)
        })
        if (refused === undefined) alert(`moved:${p.id}`, '冷地址已变更但加价会超过策略上限，等待处理', { id: p.id })
        return refused === undefined ? err.code : refused
      }
      this.#journal.reject(p, err.code, nowSec ?? (await this.#latestTimestamp()))
      return err.code
    }
  }

  async #latestTimestamp(): Promise<number> {
    try {
      const block = await this.#sources.primary.getBlock({ blockTag: 'latest' })
      return Number(block.timestamp)
    } catch {
      return Math.floor(Date.now() / 1000)
    }
  }

  /** 推进所有未结算的操作，并复查近期结论是否被重组推翻。返回所有重组/历史复查是否全部成功。 */
  async track(status: SignerStatus, cursor: number): Promise<boolean> {
    let recheckFailed = false
    let deferred = false
    // 从上次全部复查完毕的高度往前算，而不是从当前游标：停机、报错或一次追很多块时，窗口不能越过还没复查的结论
    const oldest = Math.min(cursor, this.#journal.recheckedAt()) - RECHECK_DEPTH
    for (const op of this.#journal.operations('settled', 'failed', 'suspended')) {
      if (op.status !== 'suspended' && (op.blockNumber === null || op.blockNumber < oldest)) continue
      const ok = await this.#isolated(op, async () => {
        const reorged = op.status !== 'suspended' && (await this.#blockHash(op.blockNumber!)) !== op.blockHash
        if (reorged || op.status === 'suspended') await this.#settle(op, status, cursor)
        // 新结论所在的区块账本还没扫到，日志里仍是旧结论，下一轮必须再查
        if (reorged && this.#journal.operation(op.id)?.blockHash === op.blockHash) deferred = true
      })
      // 仅对已结算/已失败的真实重组复查失败触发全局暂停；suspended 操作不持有未决 relayer nonce，单币异常不得拖死其他健康资产
      if (!ok && op.status !== 'suspended') recheckFailed = true
    }
    if (!recheckFailed && !deferred) this.#journal.markRechecked(cursor)
    // 先推进补气操作再推进归集操作：补气在当前轮结算后，同地址在途 erc20.transfer 可在同一轮立即加价替换
    const open = this.#journal.operations('open').sort((a, b) => {
      const am = this.#journal.attempts(a.id)[0]?.proposal.method === 'gas.topUp'
      const bm = this.#journal.attempts(b.id)[0]?.proposal.method === 'gas.topUp'
      return Number(bm) - Number(am)
    })
    for (const op of open) await this.#isolated(op, () => this.#settle(op, status, cursor))
    if (recheckFailed) {
      alert('recheck-failed', '重组操作核实未全部完成，暂停本轮 Agent 决策以避免 nonce 冲突')
    }
    return !recheckFailed
  }

  async #isolated(op: JournalOperation, fn: () => Promise<void>): Promise<boolean> {
    try {
      await fn()
      return true
    } catch (err) {
      log.warn('操作处理失败，稍后重试', { id: op.id, error: errorMessage(err) })
      return false
    }
  }

  async #settle(op: JournalOperation, status: SignerStatus, cursor: number): Promise<void> {
    // 只要有一版签过名，它就可能早已上链：先问结论，再谈续签最新的一版
    const last = this.#signed(op.id)
    if (!last) return this.#resume(this.#journal.attempts(op.id).at(-1)!.proposal, status)

    const result = await this.#signer.settle(op.id)
    switch (result.status) {
      case 'settled':
      case 'failed': {
        // 等账本也扫到该区块再关闭，否则 Agent 会看到过期余额；重组后换了区块的旧结论先重新打开，让地址显示为占用，否则会重复发单
        if (result.blockNumber > cursor) {
          if (op.status !== 'open') this.#journal.conclude(op.id, 'open')
          return
        }
        const blockHash = await this.#blockHash(result.blockNumber)
        if (!blockHash) throw new Error(`区块 ${result.blockNumber} 已在短分叉中回滚，稍后重试`)
        if (result.status === 'settled') this.#journal.conclude(op.id, 'settled', { ...result, blockHash })
        else {
          this.#journal.conclude(op.id, 'failed', { ...result, blockHash })
          alert(`failed:${op.id}`, '归集失败', { id: op.id, reason: result.reason })
        }
        this.#retryBackoff.delete(op.id)
        return
      }
      case 'suspended':
        // R24-03：仅在首次转入 suspended 时清理旧退避，避免每轮清空退避导致无限重试打爆 R19 限流
        if (op.status !== 'suspended') {
          this.#retryBackoff.delete(op.id)
          this.#journal.conclude(op.id, 'suspended')
        }
        return this.#recoverSuspended(last, status)
      case 'pending': {
        const sameIndexOpen = this.#journal.operations('open').filter(
          (o) => o.id !== op.id && this.#journal.attempts(o.id)[0]?.proposal.index === last.proposal.index,
        )
        const active = sameIndexOpen.find((o) => {
          const p = this.#journal.attempts(o.id)[0]?.proposal
          return p !== undefined && conflicts(last.proposal.method as Method, p.method as Method)
        })
        const indexBusy = active !== undefined
        const relayed = isRelayed(last.proposal.method)
        const activeLast = active ? this.#journal.attempts(active.id).findLast((a) => a.raw !== null) : undefined
        const blocksActiveNonce = Boolean(
          indexBusy && !relayed && activeLast?.raw &&
          (activeLast.proposal.method === 'native.transfer' || activeLast.proposal.method === 'erc20.transfer') &&
          parseTransaction(last.raw).nonce! < parseTransaction(activeLast.raw).nonce!,
        )
        if (op.status !== 'open') {
          if (indexBusy && !relayed && !blocksActiveNonce) {
            // 签名机仍把它算作未决：转为每轮必查的 suspended，否则没人推进，地址会一直被占用
            if (op.status !== 'suspended') this.#journal.conclude(op.id, 'suspended')
            log.warn('同地址已有活跃操作，跳过重播已挂起的旧签名', { id: op.id, method: last.proposal.method, index: last.proposal.index })
            return
          }
          // 接下来会重播或加价替换它，它就重新成为未决操作
          this.#journal.conclude(op.id, 'open')
        }
        return this.#push(op.id, status)
      }
    }
  }

  /** 仍未上链：必要时用同一 nonce 加价替换（价格过低、超时卡单、冷地址已变更或代币已熔断），否则重播。 */
  async #push(id: string, status: SignerStatus): Promise<void> {
    const attempts = this.#journal.attempts(id)
    const last = attempts.findLast((a) => a.raw !== null)!
    const { proposal, raw } = last
    const signed: Signed = { proposal, raw: raw! }
    if (await nonceSpent(this.#sources.primary, raw!)) return
    const chainNowSec = await this.#latestTimestamp()
    const stale = await staleReason(proposal, raw, status, chainNowSec)
    const latest = attempts.at(-1)!
    if (latest.raw === null) {
      await this.#resume(latest.proposal, status)
      if (!stale) await this.#broadcast(signed)
      return
    }
    if (this.#awaitingTopUp(proposal) || this.#isBackedOff(proposal.id)) {
      if (!stale) await this.#broadcast(signed)
      return
    }
    // 已不能广播的旧签名付不付得起无关紧要，直接替换
    const sender = stale || isRelayed(proposal.method) ? undefined : await this.#depositAddress(proposal.index, raw!)
    const code = sender && (await unaffordable(this.#sources.primary, signed, sender))
    if (code && (await this.#refused(proposal, code, status)) === null) return this.#broadcast(signed)
    const market = await this.#market()
    const stuck = (last.createdAt > 0 && Date.now() - last.createdAt >= this.#stuckAfterMs)
      || (last.chainTime > 0 && (chainNowSec - last.chainTime) * 1000 >= this.#stuckAfterMs)
    if (stale || market.baseFee > BigInt(proposal.maxFeePerGas) || stuck) {
      const refused = await withoutHeadroom(HEADROOM_PCT, (pct) => buildReplacement(proposal, status, market, pct), async (next) => {
        this.#journal.record(next, { chainTime: chainNowSec })
        return this.#sign(next, 0, chainNowSec)
      })
      // 各种出价都被拒之后才善后：先记了退避，紧接着的补气就会被它挡下
      if (refused === null || (refused !== undefined && (await this.#refused(proposal, refused, status)) === null)) {
        this.#retryBackoff.delete(proposal.id)
        // 换签成功的已经广播过；补气刚发出的，等它到账期间旧签名仍可上链
        if (this.#awaitingTopUp(proposal) && !stale) await this.#broadcast(signed)
        return
      }
      // 付往旧冷地址、会调用已熔断代币或授权已过期的签名不再重播
      if (stale) return void alert(`${stale}:${proposal.id}`, `${STALE[stale]}且未能替换，停止广播旧签名`, { id: proposal.id })
    }
    await this.#broadcast(signed)
  }

  /** 重提一版尚未拿到签名的提案（崩溃恢复，或冷地址已变更后的换签）。 */
  async #resume(proposal: Proposal, status: SignerStatus): Promise<void> {
    if (this.#awaitingTopUp(proposal) || this.#isBackedOff(proposal.id)) return
    const code = await this.#sign(proposal, 0, undefined, true)
    // 签名机不认得的首签提案已就地关闭；仍未决的说明它签过，换签被拒同样要善后
    if (code !== null && this.#journal.operation(proposal.id)?.status === 'open') await this.#refused(proposal, code, status)
  }

  #isBackedOff(opId: string): boolean {
    const state = this.#retryBackoff.get(opId)
    return state !== undefined && Date.now() < state.nextAt
  }

  #backoffUnlessTransient(opId: string, code: string | null): void {
    if (code !== null && !KEPT.has(code)) this.#recordRetryBackoff(opId)
  }

  #recordRetryBackoff(opId: string): void {
    const prev = this.#retryBackoff.get(opId)
    const failures = (prev?.failures ?? 0) + 1
    const delayMs = Math.min(3_600_000, 30_000 * (1 << Math.min(failures - 1, 10)))
    this.#retryBackoff.set(opId, { failures, nextAt: Date.now() + delayMs })
  }

  /** 最近一版签名；从未签出则为 null。 */
  #signed(id: string): Signed | null {
    const last = this.#journal.attempts(id).findLast((a) => a.raw !== null)
    return last ? { proposal: last.proposal, raw: last.raw! } : null
  }

  /** 该地址现有的未决操作。 */
  #open(index: number, test: (p: Proposal) => boolean = () => true): boolean {
    return this.#journal.operations('open').some((o) => {
      const p = this.#journal.attempts(o.id)[0]?.proposal
      return p?.index === index && test(p)
    })
  }

  /** 同地址的补气正在路上：等它到账再换签，避免重复因缺气被拒、浪费提案配额。 */
  #awaitingTopUp({ index, method }: Proposal): boolean {
    return !isRelayed(method) && this.#open(index, (p) => p.method === 'gas.topUp')
  }

  /** 换签被拒后的善后：充值地址付不起手续费就补气，其余一律退避。返回 null 表示补气已在路上。 */
  async #refused(next: Proposal, code: string, status: SignerStatus): Promise<string | null> {
    if (this.#isBackedOff(next.id)) return code // 本轮已经善后过
    const outcome = await this.#topUpFor(next, code, status)
    if (outcome === null) this.#retryBackoff.delete(next.id)
    else if (outcome !== 'NONCE_CONSUMED') this.#backoffUnlessTransient(next.id, outcome)
    return outcome
  }

  /** 按拒绝原因决定是否补气；已在路上返回 null，否则返回仍然存在的拒绝码。 */
  async #topUpFor(proposal: Proposal, code: string, status: SignerStatus): Promise<string | null> {
    const raw = this.#signed(proposal.id)?.raw
    const suspended = this.#journal.operations('suspended').flatMap((o) => this.#signed(o.id) ?? [])
    const remedy = await remedyFor(proposal, raw, code, suspended)
    return remedy ? this.#topUp(proposal.index, remedy, raw) : code
  }

  /** 挂起的自付归集仍占着敞口与预算；同地址空闲时按 recoverSuspended 的判断让它有个了结。 */
  async #recoverSuspended(stuck: Signed, status: SignerStatus): Promise<void> {
    const { proposal, raw } = stuck
    if (isRelayed(proposal.method) || !status.destination || this.#isBackedOff(proposal.id) || this.#open(proposal.index)) return
    const sender = (await this.#depositAddress(proposal.index, raw))!
    const lowest = computeInitialFees(feePolicyOf(status), await this.#market(), 0n)
    if (!lowest) return
    this.#backoffUnlessTransient(proposal.id, await recoverSuspended(this.#sources.primary, stuck, sender, lowest, status, (method, sweep, to) =>
      this.#start(method, proposal.index, sweep, to, sender)))
  }

  /** 为该地址补一笔 gas；已有一笔在路上时不重复。补气交易本身用当前市场费率，与目标替换的费率解耦（RT25-03）。 */
  async #topUp(index: number, sweep: { asset: Asset; amount: bigint }, raw?: Hex): Promise<string | null> {
    if (this.#open(index, (p) => p.method === 'gas.topUp')) return null
    const address = await this.#depositAddress(index, raw)
    return address ? this.#start('gas.topUp', index, sweep, address, address) : 'NEEDS_GAS'
  }

  /** 发起一笔新操作，按 withoutHeadroom 出价；owner 是该序号的充值地址。返回仍然存在的拒绝码，成功为 null。 */
  async #start(method: Method, index: number, { asset, amount }: { asset: Asset; amount: bigint }, destination: Address, owner: Address): Promise<string | null> {
    const [status, market, chainTime] = await Promise.all([this.#signer.status(), this.#market(), this.#latestTimestamp()])
    const code = await withoutHeadroom(HEADROOM_PCT, openingBid(this.#sources.primary, status, market, method, owner), (fees) => {
      const proposal: Proposal = {
        id: randomUUID(), attempt: 0, chainId: LOCAL_CHAIN_ID, method, index, asset, amount: amount.toString(), destination,
        maxFeePerGas: fees.maxFeePerGas.toString(), maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
      }
      this.#journal.record(proposal, { chainTime })
      return this.#sign(proposal, 0, chainTime)
    })
    return code === undefined ? 'INTERNAL' : code
  }

  /** 账本里登记的充值地址；没有账本时从它自己签过的交易恢复。 */
  async #depositAddress(index: number, raw?: Hex): Promise<Address | undefined> {
    return this.#ledger?.addresses().find((a) => a.index === index)?.address
      ?? (raw ? await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerialized }) : undefined)
  }

  #broadcast(signed: Signed): Promise<void> {
    return broadcast(this.#sources.all, this.#signer, signed)
  }

  async #market(): Promise<Market> {
    const [baseFee, { maxPriorityFeePerGas }] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
    return { baseFee, marketTip: maxPriorityFeePerGas }
  }

  #blockHash(number: number) {
    return this.#sources.blockHash(number)
  }
}

/** 以 Dispatcher 的预留比例计算下一版替换提案。 */
export function bump(p: Proposal, status: SignerStatus, baseFee: bigint, now?: Fees): Proposal | null {
  return buildReplacement(p, status, { baseFee, marketTip: now?.maxPriorityFeePerGas ?? 0n }, HEADROOM_PCT)
}
