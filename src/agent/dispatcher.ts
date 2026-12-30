import { randomUUID } from 'node:crypto'
import { parseTransaction, recoverTransactionAddress, type TransactionSerialized } from 'viem'
import { erc20Abi, LOCAL_CHAIN_ID, type Fees } from '../shared/chain.ts'
import type { Sources } from '../online/sources.ts'
import type { LedgerStore } from '../online/store.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { proposalSchema, Rejection, type Proposal, type SignerClient, type SignerStatus } from '../shared/protocol.ts'
import type { Journal, JournalAttempt, JournalOperation } from './journal.ts'

/** 结论所在区块在这么多块以内仍会复查是否被重组。 */
const RECHECK_DEPTH = 512

export interface Outcome {
  accepted: number
  /** 精确命中本地已签名 open 意图的幂等重放笔数（不计入 accepted 有效进度，防止伪造进度瘫痪 fallback，RT25-06）。 */
  replayed?: number
  /** 按拒绝码计数。 */
  rejected: Record<string, number>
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

  async submit(proposals: unknown[], options?: { maxProposals?: number; nowSec?: number; recordBackoff?: boolean }): Promise<Outcome> {
    const outcome: Outcome = { accepted: 0, replayed: 0, rejected: {} }
    const list = options?.maxProposals !== undefined ? proposals.slice(0, options.maxProposals) : proposals
    for (const raw of list) {
      const res = await this.#submitOne(raw, options?.nowSec, options?.recordBackoff === true)
      if (res === 'accepted') outcome.accepted++
      else if (res === 'replayed') outcome.replayed = (outcome.replayed ?? 0) + 1
      else {
        outcome.rejected[res] = (outcome.rejected[res] ?? 0) + 1
        // 一旦触及签名机 R19 限流或队列满（BUSY）立即中止本轮剩余提交，避免垃圾提案继续空耗配额或塞满日志
        if (res === 'RATE_LIMITED' || res === 'BUSY') break
      }
    }
    return outcome
  }

  async #submitOne(raw: unknown, nowSec?: number, recordBackoff = false): Promise<'accepted' | 'replayed' | string> {
    const parsed = proposalSchema.safeParse(raw)
    try {
      // 格式非法或与已登记内容冲突的，照样交给签名机裁决，但不进日志
      if (!parsed.success || this.#conflicts(parsed.data)) {
        await this.#signer.propose(raw as Proposal)
        return 'accepted'
      }
      // RT25-06：识别针对本地已签出 open 意图的精确幂等重放，单独计为 replayed 而不计入 accepted 有效进度，防伪造进度绕过 fallback:scheduler
      const existingAttempt = this.#journal.attempts(parsed.data.id).find((a) => a.attempt === parsed.data.attempt)
      const isAlreadySignedReplay = existingAttempt !== undefined && existingAttempt.raw !== null
      const chainTime = nowSec ?? (await this.#latestTimestamp())
      this.#journal.record(parsed.data, { chainTime })
      crashpoint('agent:after-intent')
      const code = await this.#sign(parsed.data, 0, chainTime, recordBackoff)
      if (code === null) return isAlreadySignedReplay ? 'replayed' : 'accepted'
      return code
    } catch (err) {
      if (err instanceof Rejection) return err.code
      alert('agent-submit', '提交提案失败，稍后重试', { error: errorMessage(err) })
      return 'UNAVAILABLE'
    }
  }

  #conflicts(p: Proposal): boolean {
    const existing = this.#journal.attempts(p.id).find((a) => a.attempt === p.attempt)
    return existing !== undefined && JSON.stringify(existing.proposal) !== JSON.stringify(p)
  }

  /** 请求签名、落盘、广播；对同一 attempt 可以安全地重复执行。返回拒绝码，成功为 null。 */
  async #sign(p: Proposal, depth = 0, nowSec?: number, recordBackoff = false, recovery = false): Promise<string | null> {
    try {
      const signed = await this.#signer.propose(p)
      crashpoint('agent:before-store-signature')
      this.#journal.saveSignature(p, signed.hash, signed.raw)
      crashpoint('agent:after-store-signature')
      await this.#broadcast(signed.raw)
      crashpoint('agent:after-broadcast')
      return null
    } catch (err) {
      if (!(err instanceof Rejection) || err.code === 'INTERNAL') throw err
      if (err.code === 'BUSY') {
        // IPC 请求队列满或 open 重放瞬态限流（F-03）：绝不得丢弃 open 日志条目标记为 rejected
        alert(`signer-busy:${p.id}`, '签名机繁忙或重放限流，保留未决操作稍后重试', { id: p.id, attempt: p.attempt })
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
        const [baseFee, nowFees] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
        const next = bump(p, latest, baseFee, nowFees)
        if (!next) {
          alert(`moved:${p.id}`, '冷地址已变更但加价会超过策略上限，等待处理', { id: p.id })
          return err.code
        }
        next.destination = latest.destination.address
        const chainTime = nowSec ?? (await this.#latestTimestamp())
        this.#journal.record(next, { chainTime })
        if (depth < 2) {
          const code = await this.#sign(next, depth + 1, chainTime, recordBackoff)
          if (code === 'NEEDS_GAS' && next.method === 'erc20.transfer') {
            await this.#requestRemedialTopUp(next)
          }
          return code
        }
        return err.code
      }
      const ts = nowSec ?? (await this.#latestTimestamp())
      const balance = this.#ledger?.balance(p.index, p.asset)?.toString()
      this.#journal.reject(p, err.code, { nowSec: ts, recordBackoff, ...(balance !== undefined ? { balance } : {}) })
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
    for (const op of this.#journal.operations('settled', 'failed', 'suspended')) {
      if (op.status !== 'suspended' && (op.blockNumber === null || op.blockNumber < cursor - RECHECK_DEPTH)) continue
      const ok = await this.#isolated(op, async () => {
        if (op.status === 'suspended' || (await this.#blockHash(op.blockNumber!)) !== op.blockHash) await this.#settle(op, status, cursor)
      })
      // 仅对已结算/已失败的真实重组复查失败触发全局暂停；suspended 操作不持有未决 relayer nonce，单币异常不得拖死其他健康资产
      if (!ok && op.status !== 'suspended') recheckFailed = true
    }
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
    const attempts = this.#journal.attempts(op.id)
    const last = attempts.at(-1)!
    if (last.raw === null) return void (await this.#sign(last.proposal, 0, undefined, false, true))

    const result = await this.#signer.settle(op.id)
    switch (result.status) {
      case 'settled':
      case 'failed': {
        // 等账本也扫到该区块再关闭，否则 Agent 会看到过期余额
        if (result.blockNumber > cursor) return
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
        // RT-03 / R24 统一三态自愈状态机：suspended erc20.transfer 仍占 maxUnverified 敞口，按链上实际余额分三支自动解除全站死锁
        if (
          last.proposal.method === 'erc20.transfer'
          && last.proposal.asset !== 'native'
          && status.destination
          && !this.#isBackedOff(op.id)
          && !this.#journal.operations('open').some((o) => this.#journal.attempts(o.id)[0]?.proposal.index === last.proposal.index)
        ) {
          const depositAddress = this.#ledger?.addresses().find((a) => a.index === last.proposal.index)?.address
            ?? (last.raw ? await recoverTransactionAddress({ serializedTransaction: last.raw as TransactionSerialized }) : undefined)
          if (depositAddress) {
            const [tokenBal, ethBal, baseFee, nowFees] = await Promise.all([
              this.#sources.primary.readContract({ address: last.proposal.asset, abi: erc20Abi, functionName: 'balanceOf', args: [depositAddress] }).catch(() => null),
              this.#sources.primary.getBalance({ address: depositAddress }),
              this.#sources.latestBaseFee(),
              this.#sources.currentFees(),
            ])
            const feeCap = BigInt(status.maxFeePerGas)
            const tipCap = BigInt(status.maxPriorityFeePerGas)
            if (baseFee <= feeCap && nowFees.maxPriorityFeePerGas <= tipCap) {
              const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
              const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
              const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
              const maxFee = baseFee > (nowFees.maxFeePerGas < effectiveInitialFeeCap ? nowFees.maxFeePerGas : effectiveInitialFeeCap)
                ? baseFee
                : (nowFees.maxFeePerGas < effectiveInitialFeeCap ? nowFees.maxFeePerGas : effectiveInitialFeeCap)
              const tipRoom = maxFee - baseFee
              const cappedTip = nowFees.maxPriorityFeePerGas < safeInitialTipCap ? nowFees.maxPriorityFeePerGas : safeInitialTipCap
              const tip = (cappedTip < tipRoom ? cappedTip : tipRoom) < maxFee ? (cappedTip < tipRoom ? cappedTip : tipRoom) : maxFee
              const opAmount = BigInt(last.proposal.amount)
              const priced: Proposal = {
                ...last.proposal,
                maxFeePerGas: maxFee.toString(),
                maxPriorityFeePerGas: tip.toString(),
              }
              if (tokenBal !== null && tokenBal >= opAmount) {
                const tokenInfo = status.tokens.find((t) => t.address === last.proposal.asset)
                if (!tokenInfo?.paused) {
                  if (ethBal > 0n) {
                    // 分支 A：先尝试发同 nonce 低价新 erc20.transfer 覆写高价旧签；若遇 NEEDS_GAS 再自动转入分支 B 补气
                    const chainTime = await this.#latestTimestamp()
                    const fresh: Proposal = {
                      id: randomUUID(),
                      attempt: 0,
                      chainId: LOCAL_CHAIN_ID,
                      method: 'erc20.transfer',
                      index: last.proposal.index,
                      asset: last.proposal.asset,
                      amount: opAmount.toString(),
                      destination: status.destination.address,
                      maxFeePerGas: maxFee.toString(),
                      maxPriorityFeePerGas: tip.toString(),
                    }
                    this.#journal.record(fresh, { chainTime })
                    const code = await this.#sign(fresh, 0, chainTime)
                    if (code === 'NEEDS_GAS') {
                      const topUpCode = await this.#requestRemedialTopUp(priced, last.raw!)
                      if (topUpCode !== null) this.#recordRetryBackoff(op.id)
                    } else if (code !== null) {
                      this.#recordRetryBackoff(op.id)
                    }
                  } else {
                    // 分支 B：ethBal === 0 直接补气至当前油价需求
                    const topUpCode = await this.#requestRemedialTopUp(priced, last.raw!)
                    if (topUpCode !== null) this.#recordRetryBackoff(op.id)
                  }
                }
              } else if (tokenBal !== null && tokenBal < opAmount) {
                // 分支 C：代币消失 -> 有 >= 21k gas ETH 发 amount=0 清理 native.transfer（R25-A4）；否则先发极小额清理 gas.topUp
                if (ethBal >= 21_000n * maxFee) {
                  const chainTime = await this.#latestTimestamp()
                  const cleanup: Proposal = {
                    id: randomUUID(),
                    attempt: 0,
                    chainId: LOCAL_CHAIN_ID,
                    method: 'native.transfer',
                    index: last.proposal.index,
                    asset: 'native',
                    amount: '0',
                    destination: status.destination.address,
                    maxFeePerGas: maxFee.toString(),
                    maxPriorityFeePerGas: tip.toString(),
                  }
                  this.#journal.record(cleanup, { chainTime })
                  const code = await this.#sign(cleanup, 0, chainTime)
                  if (code !== null) this.#recordRetryBackoff(op.id)
                } else {
                  const topUpCode = await this.#requestRemedialTopUp(priced, last.raw!)
                  if (topUpCode !== null) this.#recordRetryBackoff(op.id)
                }
              }
            }
          }
        }
        return
      case 'pending': {
        const sameIndexOpen = this.#journal.operations('open').filter(
          (o) => o.id !== op.id && this.#journal.attempts(o.id)[0]?.proposal.index === last.proposal.index,
        )
        const active = sameIndexOpen.find((o) => {
          const p = this.#journal.attempts(o.id)[0]?.proposal
          if (!p) return false
          const remedialPair = (last.proposal.method === 'gas.topUp' && p.method === 'erc20.transfer' && last.proposal.asset === p.asset)
            || (last.proposal.method === 'erc20.transfer' && p.method === 'gas.topUp' && last.proposal.asset === p.asset)
          return !remedialPair
        })
        const indexBusy = active !== undefined
        const relayed = last.proposal.method === 'gas.topUp' || last.proposal.method === 'erc3009.transferWithAuthorization'
        const activeLast = active ? this.#journal.attempts(active.id).findLast((a) => a.raw !== null) : undefined
        const blocksActiveNonce = Boolean(
          indexBusy && !relayed && last.raw && activeLast?.raw &&
          (activeLast.proposal.method === 'native.transfer' || activeLast.proposal.method === 'erc20.transfer') &&
          parseTransaction(last.raw).nonce! < parseTransaction(activeLast.raw).nonce!,
        )
        if (op.status !== 'open') {
          if (indexBusy && !relayed && !blocksActiveNonce) {
            log.warn('同地址已有活跃操作，跳过重播已挂起的旧签名', { id: op.id, method: last.proposal.method, index: last.proposal.index })
            return
          }
          if (!indexBusy) this.#journal.conclude(op.id, 'open')
        }
        return this.#push(attempts, status)
      }
    }
  }

  /** 仍未上链：必要时用同一 nonce 加价替换（价格过低、超时卡单或冷地址已变更），否则重播。 */
  async #push(attempts: JournalAttempt[], status: SignerStatus): Promise<void> {
    const last = attempts.at(-1)!
    const { proposal, raw } = last
    const selfCancel = isSelfCancelRaw(raw, status.relayer)
    const moved = !selfCancel && proposal.method !== 'gas.topUp' && proposal.destination !== status.destination!.address
    const hasOpenTopUp = proposal.method === 'erc20.transfer' && this.#journal.operations('open').some((o) => {
      const p = this.#journal.attempts(o.id)[0]?.proposal
      return p?.index === proposal.index && p?.method === 'gas.topUp'
    })
    if (hasOpenTopUp) {
      if (!moved) await this.#broadcast(raw!)
      return
    }
    if (this.#isBackedOff(proposal.id)) {
      if (!moved) await this.#broadcast(raw!)
      return
    }
    const [baseFeePerGas, nowFees, chainNowSec] = await Promise.all([
      this.#sources.latestBaseFee(),
      this.#sources.currentFees(),
      this.#latestTimestamp(),
    ])
    const stuck = (last.createdAt > 0 && Date.now() - last.createdAt >= this.#stuckAfterMs)
      || (last.chainTime > 0 && (chainNowSec - last.chainTime) * 1000 >= this.#stuckAfterMs)
    if (moved || baseFeePerGas > BigInt(proposal.maxFeePerGas) || stuck) {
      const next = bump(proposal, status, baseFeePerGas, nowFees)
      if (next) {
        if (moved) next.destination = status.destination!.address
        this.#journal.record(next, { chainTime: chainNowSec })
        const code = await this.#sign(next, 0, chainNowSec)
        if (code === null) {
          this.#retryBackoff.delete(proposal.id)
          return
        }
        // 在途 erc20.transfer 替换遇 NEEDS_GAS 时自动发起同资产补救性 gas.topUp，解除费用上涨/冷地址轮换死锁
        if (code === 'NEEDS_GAS' && proposal.method === 'erc20.transfer') {
          const topUpCode = await this.#requestRemedialTopUp(next, raw!)
          if (topUpCode === null) {
            this.#retryBackoff.delete(proposal.id)
            if (!moved) await this.#broadcast(raw!)
            return
          }
          this.#recordRetryBackoff(proposal.id)
        } else if (code !== 'NONCE_CONSUMED') {
          this.#recordRetryBackoff(proposal.id)
        }
      }
      // 付往旧冷地址的签名不再重播
      if (moved) return void alert(`moved:${proposal.id}`, '冷地址已变更且未能替换，停止广播旧签名', { id: proposal.id })
    }
    await this.#broadcast(raw!)
  }

  #isBackedOff(opId: string): boolean {
    const state = this.#retryBackoff.get(opId)
    return state !== undefined && Date.now() < state.nextAt
  }

  #recordRetryBackoff(opId: string): void {
    const prev = this.#retryBackoff.get(opId)
    const failures = (prev?.failures ?? 0) + 1
    const delayMs = Math.min(3_600_000, 30_000 * (1 << Math.min(failures - 1, 10)))
    this.#retryBackoff.set(opId, { failures, nextAt: Date.now() + delayMs })
  }

  async #requestRemedialTopUp(next: Proposal, raw?: `0x${string}`): Promise<string | null> {
    const hasOpenTopUp = this.#journal.operations('open').some((o) => {
      const p = this.#journal.attempts(o.id)[0]?.proposal
      return p?.index === next.index && p?.method === 'gas.topUp'
    })
    if (hasOpenTopUp) return null
    const depositAddress = this.#ledger?.addresses().find((a) => a.index === next.index)?.address
      ?? (raw ? await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerialized }) : undefined)
    if (!depositAddress) return 'NEEDS_GAS'
    // RT25-03：补救性 gas.topUp 交易本身采用当前安全市场费率（与目标 erc20 替换费率解耦），避免原样抄写 >feeCap/>safeInitialTipCap 撞 FEE_TOO_HIGH
    const [status, baseFee, nowFees] = await Promise.all([
      this.#signer.status(),
      this.#sources.latestBaseFee(),
      this.#sources.currentFees(),
    ])
    const feeCap = BigInt(status.maxFeePerGas)
    const tipCap = BigInt(status.maxPriorityFeePerGas)
    const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
    const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
    const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
    const effectiveInitialTipCap = baseFee > safeInitialFeeCap && nowFees.maxPriorityFeePerGas > safeInitialTipCap ? tipCap : safeInitialTipCap
    const cappedNowFee = nowFees.maxFeePerGas < effectiveInitialFeeCap ? nowFees.maxFeePerGas : effectiveInitialFeeCap
    const maxFee = baseFee > cappedNowFee ? baseFee : cappedNowFee
    const tipRoom = maxFee > baseFee ? maxFee - baseFee : maxFee
    const cappedTip = nowFees.maxPriorityFeePerGas < effectiveInitialTipCap ? nowFees.maxPriorityFeePerGas : effectiveInitialTipCap
    const tip = (cappedTip < tipRoom ? cappedTip : tipRoom) < maxFee ? (cappedTip < tipRoom ? cappedTip : tipRoom) : maxFee
    const topUp: Proposal = {
      id: randomUUID(),
      attempt: 0,
      chainId: LOCAL_CHAIN_ID,
      method: 'gas.topUp',
      index: next.index,
      asset: next.asset,
      amount: next.amount,
      destination: depositAddress,
      maxFeePerGas: maxFee.toString(),
      maxPriorityFeePerGas: tip.toString(),
    }
    const chainTime = await this.#latestTimestamp()
    this.#journal.record(topUp, { chainTime })
    return this.#sign(topUp, 0, chainTime)
  }

  async #broadcast(raw: `0x${string}`): Promise<void> {
    for (const client of this.#sources.all) {
      try {
        await client.sendRawTransaction({ serializedTransaction: raw })
        return
      } catch (err) {
        const message = errorMessage(err)
        if (/already known|already imported|known transaction|nonce too low/i.test(message)) return
        log.warn('广播失败，稍后重试', { error: message })
      }
    }
  }

  #blockHash(number: number) {
    return this.#sources.blockHash(number)
  }
}

export function bump(p: Proposal, status: SignerStatus, baseFee: bigint, now?: Fees): Proposal | null {
  if (p.attempt >= 200) return null
  const min = (a: bigint, b: bigint) => (a < b ? a : b)
  const max = (a: bigint, b: bigint) => (a > b ? a : b)
  const raise = (v: string) => {
    const n = BigInt(v)
    return n === 0n ? 1n : (n * 11n + 9n) / 10n
  }
  const [feeCap, tipCap] = [BigInt(status.maxFeePerGas), BigInt(status.maxPriorityFeePerGas)]
  if (baseFee > feeCap) return null
  const minTip = raise(p.maxPriorityFeePerGas)
  const floor = raise(p.maxFeePerGas)
  const effectiveTipCap = max(tipCap, minTip)
  const clampedNowTip = now ? min(now.maxPriorityFeePerGas, effectiveTipCap) : 0n
  const targetTip = min(max(clampedNowTip, minTip), effectiveTipCap)
  const atOrAboveFeeCap = baseFee >= feeCap
  // R24-01 / F-03 / RT27-06B / F7 紧急替换安全梯：旧签贴顶或 baseFee 抵近/触及 feeCap 时，按最小合规步进上浮并留足有效小费
  const effectiveFeeCap = atOrAboveFeeCap
    ? max(max(feeCap, floor), baseFee + targetTip)
    : max(feeCap, floor)
  if (minTip > effectiveFeeCap) return null
  const tip = min(targetTip, min(effectiveTipCap, effectiveFeeCap))
  const wanted = (baseFee * 5n) / 4n + tip
  const minBaseWithTip = atOrAboveFeeCap ? baseFee + tip : baseFee
  const maxFeePerGas = min(max(max(wanted, floor), minBaseWithTip), effectiveFeeCap)
  const finalTip = min(tip, maxFeePerGas)
  if (finalTip < minTip) return null
  return {
    ...p, attempt: p.attempt + 1,
    maxFeePerGas: maxFeePerGas.toString(), maxPriorityFeePerGas: finalTip.toString(),
  }
}

function isSelfCancelRaw(raw: `0x${string}` | null | undefined, relayer: string): boolean {
  if (!raw) return false
  try {
    const tx = parseTransaction(raw)
    return Boolean(tx.to && tx.to.toLowerCase() === relayer.toLowerCase() && (tx.value ?? 0n) === 0n && (!tx.data || tx.data === '0x'))
  } catch {
    return false
  }
}
