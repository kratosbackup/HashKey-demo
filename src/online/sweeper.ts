import { randomUUID } from 'node:crypto'
import { parseTransaction, type Address } from 'viem'
import { LOCAL_CHAIN_ID, type Fees } from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { buildReplacement, computeInitialFees, feePolicyOf, type Market } from '../shared/fees.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { isRelayed, Rejection, type Asset, type Method, type Proposal, type SignerClient, type SignerStatus } from '../shared/protocol.ts'
import { nonceSpent, recoverSuspended, remedyFor, unaffordable, withoutHeadroom, type Signed } from '../shared/recovery.ts'
import { STALE, staleReason } from '../shared/self-cancel.ts'
import type { Config } from './config.ts'
import type { Attempt, DepositAddress, LedgerStore, Operation } from './store.ts'
import type { Sources } from './sources.ts'

/** 出价时为 base fee 上涨预留的百分比。 */
const HEADROOM_PCT = 50n

/**
 * 归集编排。只提交结构化提案、广播签名机返回的交易、推动结算；没有任何签名能力。
 * 每一步都先落盘再做下一步，任何时刻被 kill -9 都能从数据库继续。
 */
export class Sweeper {
  readonly #sources: Sources
  readonly #store: LedgerStore
  readonly #config: Config
  readonly #signer: SignerClient
  readonly #onBalanceMismatch?: () => void
  readonly #retryBackoff = new Map<string, { failures: number; nextAt: number }>()

  constructor(sources: Sources, store: LedgerStore, config: Config, signer: SignerClient, onBalanceMismatch?: () => void) {
    this.#sources = sources
    this.#store = store
    this.#config = config
    this.#signer = signer
    if (onBalanceMismatch) this.#onBalanceMismatch = onBalanceMismatch
  }

  /** plan 为 false 时只推进已有操作，不发起新的归集：扫块失败后，账本余额可能属于已被重组掉的分叉。 */
  async run(plan = true): Promise<void> {
    const status = await this.#signer.status()
    if (!status.destination) {
      alert('no-destination', '签名机尚未设置冷地址，归集暂停')
      return
    }
    if (!this.#store.observeDestinationNonce(status.destination.nonce)) {
      alert('destination-rollback', '签名机的冷地址授权 nonce 倒退，疑似数据库被回滚，归集暂停', { nonce: status.destination.nonce })
      return
    }
    // 先推进补气操作再推进归集操作：补气在当前轮结算后，同地址在途 erc20.transfer 可在同一轮立即加价替换
    const open = this.#store.operations('open').sort((a, b) => Number(b.method === 'gas.topUp') - Number(a.method === 'gas.topUp'))
    for (const op of open) {
      await this.#isolated(op, () => this.#track(op, status))
    }
    let blockedRelayer = false
    const blockedIndices = new Set<number>()
    for (const op of this.#store.operations('reorged')) {
      if (!(await this.#isolated(op, () => this.#recheck(op, status)))) {
        blockedIndices.add(op.index)
        if (op.method === 'erc3009.transferWithAuthorization' || op.method === 'gas.topUp') {
          blockedRelayer = true
        }
      }
    }
    for (const op of this.#store.operations('suspended')) {
      if (!(await this.#isolated(op, () => this.#recheck(op, status)))) {
        blockedIndices.add(op.index)
      }
    }
    if (blockedRelayer || blockedIndices.size > 0) {
      alert('recheck-failed', '部分重组操作核实未完成，已隔离受影响地址/通道以防 nonce 冲突', {
        blockedRelayer, blockedIndices: [...blockedIndices],
      })
    }
    if (plan) await this.#plan(status, { blockedRelayer, blockedIndices })
  }

  /** 单个操作出错不影响其他操作；返回本操作是否执行成功。 */
  async #isolated(op: Pick<Operation, 'id'>, fn: () => Promise<void>): Promise<boolean> {
    try {
      await fn()
      return true
    } catch (err) {
      log.warn('操作处理失败，稍后重试', { id: op.id, error: errorMessage(err) })
      return false
    }
  }

  // ---- 发起 ----

  async #plan(status: SignerStatus, blocked: { blockedRelayer: boolean; blockedIndices: Set<number> } = { blockedRelayer: false, blockedIndices: new Set() }): Promise<void> {
    const accounts = this.#store.sweepable(Date.now())
    if (accounts.length === 0) return
    const market = await this.#market()
    const fees = this.#initialFees(status, market)
    if (!fees) {
      alert('network-fee', '网络费用高于策略上限，暂停归集', { ...market })
      return
    }
    const tokens = new Map(status.tokens.map((t) => [t.address as Asset, t]))
    const localInFlight = new Map<Asset, bigint>()
    for (const op of this.#store.operations('open')) {
      if (op.asset === 'native' || op.method === 'gas.topUp') continue
      const amt = this.#store.attempts(op.id).at(-1)?.proposal.amount
      if (amt) localInFlight.set(op.asset, (localInFlight.get(op.asset) ?? 0n) + BigInt(amt))
    }
    const room = new Map<Asset, bigint>(
      status.tokens.map((t) => {
        const used = max(BigInt(t.unverified ?? '0'), localInFlight.get(t.address) ?? 0n)
        const left = BigInt(t.maxUnverified) - used
        return [t.address as Asset, left > 0n ? left : 0n]
      }),
    )
    const busy = new Set<number>()
    // sweepable 已把代币排在原生币之前：先用地址上现有的原生币支付代币归集；按 token.maxUnverified 剩余可用敞口自动拆批并跳过已熔断代币
    for (const { index, asset, balance } of accounts) {
      const token = tokens.get(asset)
      if (busy.has(index) || blocked.blockedIndices.has(index) || (asset !== 'native' && !token)) continue
      if (token?.paused) continue
      const minSweep = BigInt(token?.minSweep ?? status.nativeMinSweep)
      const amount = token ? min(balance, room.get(asset) ?? 0n) : balance
      if (amount < minSweep) continue
      const method: Method = !token ? 'native.transfer' : token.mode === 'eip3009' ? 'erc3009.transferWithAuthorization' : 'erc20.transfer'
      if (blocked.blockedRelayer && method === 'erc3009.transferWithAuthorization') continue
      let { occupied, rejected } = await this.#start(method, index, asset, amount, status.destination!.address, fees, status)
      if (rejected === 'NEEDS_GAS' && !blocked.blockedRelayer) {
        await this.#topUp(index, asset, amount, status, market)
        occupied = this.#occupied(index)
      }
      if (occupied) {
        busy.add(index)
        if (token && this.#store.operations('open').some((o) => o.index === index && o.asset === asset && o.method !== 'gas.topUp')) {
          const left = (room.get(asset) ?? 0n) - amount
          room.set(asset, left > 0n ? left : 0n)
        }
      }
    }
  }

  /** 返回该地址是否因此被占用，以及签名机拒绝它的原因。 */
  async #start(
    method: Method, index: number, asset: Asset, amount: bigint, destination: Address, fees: Fees, status: SignerStatus,
  ): Promise<{ occupied: boolean; rejected: string | null }> {
    const proposal: Proposal = {
      id: randomUUID(),
      attempt: 0,
      chainId: LOCAL_CHAIN_ID,
      method,
      index,
      asset,
      amount: amount.toString(),
      destination,
      maxFeePerGas: fees.maxFeePerGas.toString(),
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
    }
    this.#store.open(method, proposal)
    crashpoint('online:after-intent')
    const op = this.#store.operations('open').find((o) => o.id === proposal.id)!
    let rejected: string | null = null
    await this.#isolated(op, async () => { rejected = await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status) })
    return { occupied: this.#occupied(index), rejected }
  }

  /** 为该地址补一笔 gas；返回仍然存在的拒绝码，已在路上为 null，策略不允许出价为 undefined。补气交易用当前市场费率，与目标替换的费率解耦（RT25-03）。 */
  async #topUp(index: number, asset: Asset, amount: bigint, status: SignerStatus, market?: Market): Promise<string | null | undefined> {
    const now = market ?? (await this.#market())
    const code = await withoutHeadroom(HEADROOM_PCT, (pct) => this.#initialFees(status, now, pct), async (fees) =>
      (await this.#start('gas.topUp', index, asset, amount, this.#address(index).address, fees, status)).rejected)
    // 带余量的那次被拒已记了退避，补气既已发出就不必再等
    if (code === null) this.#store.clearBackoff(index, asset)
    return code
  }

  #occupied(index: number): boolean {
    return this.#store.operations('open').some((o) => o.index === index)
  }

  /** 请求签名并广播，返回拒绝码；同一 attempt 可以安全地重复执行。 */
  async #sign(op: Operation, attempt: Attempt, status: SignerStatus): Promise<string | null> {
    const { proposal } = attempt
    try {
      const signed = await this.#signer.propose(proposal)
      crashpoint('online:before-store-signature')
      this.#store.saveSignature(op.id, attempt.attempt, signed.hash, signed.raw)
      crashpoint('online:after-store-signature')
      log.info('已取得签名', { id: op.id, attempt: attempt.attempt, method: op.method, index: op.index, asset: op.asset, amount: signed.amount, tx: signed.hash })
      await this.#broadcast(op, status)
      crashpoint('online:after-broadcast')
      return null
    } catch (err) {
      if (!(err instanceof Rejection) || err.code === 'INTERNAL') throw err
      await this.#rejected(op, attempt, err, status)
      return err.code
    }
  }

  async #rejected(op: Operation, attempt: Attempt, err: Rejection, status: SignerStatus): Promise<void> {
    const { proposal } = attempt
    if (err.code === 'DESTINATION_SUPERSEDED') {
      const latest = await this.#signer.status()
      if (!latest.destination) {
        alert(`moved:${op.id}`, '冷地址已变更且当前无有效冷地址，等待处理', { id: op.id })
        return
      }
      const next = buildReplacement(proposal, latest, await this.#market(), HEADROOM_PCT)
      if (next) this.#store.addAttempt(next)
      else alert(`moved:${op.id}`, '冷地址已变更但加价会超过策略上限，等待处理', { id: op.id })
      return
    }
    if (err.code === 'BUSY') {
      log.warn('签名机暂时无法处理，保留未决操作与当前 attempt 稍后重试', { id: op.id, attempt: attempt.attempt, reason: err.message })
      return
    }
    if (err.code === 'RATE_LIMITED') {
      // F-03：禁止删除本地未保存签名的 attempt（崩前可能已被签名机持久化），一律保留待下轮幂等重放
      alert(`rate-limited:${op.id}`, '签名机触发频率限制，保留未决操作与当前 attempt 稍后重试', { id: op.id, attempt: attempt.attempt })
      return
    }
    if (attempt.attempt > 0) {
      // 替换被拒，之前的签名仍然有效，继续等它上链
      this.#store.removeAttempt(op.id, attempt.attempt)
      if (err.code === 'NONCE_CONSUMED') return // 刚好上链了，等结算即可
      // 充值地址付不起替换的手续费（费用上涨、冷地址轮换，或只能自取消）时，发起补救性 gas.topUp 解除死锁；
      // RT25-03：补气交易本身用当前市场费率，与目标替换的费率解耦，补多少由签名机按目标下一次替换的出价核算。
      if (await this.#remedied(op, proposal, err.code, status)) return
      this.#recordRetryBackoff(op.id)
      alert(`replace:${op.id}:${err.code}`, '替换交易被签名机拒绝，继续等待原交易', { id: op.id, code: err.code, reason: err.message })
      return
    }
    this.#store.fail(op.id, err.code)
    // 缺手续费由发起方决定怎样补；补气时发现已经不缺，下一轮直接归集
    if (err.code === 'NEEDS_GAS' || err.code === 'GAS_NOT_NEEDED') return
    if (err.code === 'INSUFFICIENT_BALANCE') this.#onBalanceMismatch?.()
    this.#store.backoff(op.index, op.asset)
    // 金额太小是正常情况，不需要人工处理
    if (err.code === 'BELOW_MINIMUM' || err.code === 'UNECONOMIC') return
    alert(`rejected:${err.code}:${op.asset}`, '签名机拒绝提案，退避后重试', { id: op.id, index: op.index, asset: op.asset, code: err.code, reason: err.message })
  }

  /** 最近一版签名；从未签出则为 null。 */
  #signed(op: Pick<Operation, 'id'>): Signed | null {
    const last = this.#store.attempts(op.id).findLast((a) => a.raw !== null)
    return last ? { proposal: last.proposal, raw: last.raw! } : null
  }

  /** 充值地址付不起在途操作的手续费时发起补气，发不出去则退避；返回这次拒绝是否由补气负责。 */
  async #remedied(op: Operation, proposal: Proposal, code: string, status: SignerStatus): Promise<boolean> {
    const suspended = this.#store.operations('suspended').flatMap((o) => this.#signed(o) ?? [])
    const remedy = await remedyFor(proposal, this.#signed(op)?.raw, code, suspended)
    if (!remedy) return false
    if (this.#awaitingTopUp(op) || this.#isBackedOff(op.id)) return true // 后者是本轮已经试过
    await this.#topUp(op.index, remedy.asset, remedy.amount, status)
    if (this.#awaitingTopUp(op)) this.#retryBackoff.delete(op.id)
    else this.#recordRetryBackoff(op.id)
    return true
  }

  /** 同地址的补气正在路上：等它到账再换签，避免重复因缺气被拒、浪费提案配额。 */
  #awaitingTopUp(op: Operation): boolean {
    return !isRelayed(op.method) && this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')
  }

  /** 重提一版尚未拿到签名的提案（崩溃恢复，或冷地址已变更后的换签）。 */
  async #resume(op: Operation, attempt: Attempt, status: SignerStatus): Promise<void> {
    if (!this.#awaitingTopUp(op) && !this.#isBackedOff(op.id)) await this.#sign(op, attempt, status)
  }

  // ---- 跟踪 ----

  async #track(op: Operation, status: SignerStatus): Promise<void> {
    const attempts = this.#store.attempts(op.id)
    const last = attempts.at(-1)!
    // 只要有一版签过名，它就可能早已上链：先问结论，再谈续签最新的一版
    if (attempts.every((a) => a.raw === null)) return this.#resume(op, last, status)

    const result = await this.#signer.settle(op.id)
    if (result.status === 'settled') {
      // 等账本也扫到该区块再关闭，否则会用过期余额重复发起
      if (result.blockNumber > (this.#store.cursor()?.number ?? -1)) return
      crashpoint('online:before-close')
      this.#store.settle(op, result.hash, result.blockNumber, BigInt(result.received))
      this.#retryBackoff.delete(op.id)
      log.info(op.method === 'gas.topUp' ? '补 gas 完成' : '归集完成', { id: op.id, index: op.index, asset: op.asset, received: result.received, tx: result.hash })
      return
    }
    if (result.status === 'failed') {
      this.#store.fail(op.id, result.reason, result.blockNumber)
      this.#store.backoff(op.index, op.asset)
      this.#retryBackoff.delete(op.id)
      alert(`failed:${op.id}`, '归集失败，退避后重试', { id: op.id, index: op.index, asset: op.asset, reason: result.reason })
      return
    }

    if (result.status === 'suspended') {
      this.#store.suspend(op.id)
      this.#retryBackoff.delete(op.id)
      log.warn('充值被重组带走，归集无法上链，已挂起', { id: op.id, index: op.index, asset: op.asset })
      return
    }

    await this.#push(op, status)
  }

  /** 仍未上链：旧签名不能再广播、出价低于 base fee 或超时卡单时用同一 nonce 加价替换，否则重播。 */
  async #push(op: Operation, status: SignerStatus): Promise<void> {
    const attempts = this.#store.attempts(op.id)
    const last = attempts.findLast((a) => a.raw !== null)!
    if (await nonceSpent(this.#sources.primary, last.raw!)) return
    const latest = attempts.at(-1)!
    if (latest.raw === null) {
      await this.#resume(op, latest, status)
      return this.#broadcast(op, status)
    }
    const stale = await staleReason(last.proposal, last.raw, status, await this.#chainTime())
    const ready = !this.#awaitingTopUp(op) && !this.#isBackedOff(op.id)
    // 已不能广播的旧签名付不付得起无关紧要，直接替换
    if (ready && !stale && !isRelayed(op.method)) {
      const code = await unaffordable(this.#sources.primary, { proposal: last.proposal, raw: last.raw! }, this.#address(op.index).address)
      if (code) await this.#remedied(op, last.proposal, code, status)
    }
    // 补气发不出去不妨碍照常判断是否该替换
    if (ready && !this.#awaitingTopUp(op)) {
      const market = await this.#market()
      if (stale || market.baseFee > BigInt(last.proposal.maxFeePerGas) || Date.now() - last.createdAt >= this.#config.stuckAfterMs) {
        const refused = await withoutHeadroom(HEADROOM_PCT, (pct) => buildReplacement(last.proposal, status, market, pct), async (next) => {
          this.#store.addAttempt(next)
          const code = await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status)
          return this.#awaitingTopUp(op) ? null : code
        })
        if (this.#store.attempts(op.id).length > attempts.length) {
          this.#retryBackoff.delete(op.id)
          return
        }
        if ((stale || refused === undefined) && !this.#awaitingTopUp(op)) {
          alert(`${stale ?? 'stuck'}:${op.id}`, `${stale ? `${STALE[stale]}，停止广播旧签名` : '交易卡住，继续等待'}：${refused === undefined ? '加价会超过策略上限' : '替换交易未成功'}`, { id: op.id })
        }
      }
    }
    if (!stale) await this.#broadcast(op, status)
  }

  /** 结论被重组推翻的操作：按新主链重新核实；又变回未决时重新打开，走正常的重播与加价流程。 */
  async #recheck(op: Operation, status: SignerStatus): Promise<void> {
    const result = await this.#signer.settle(op.id)
    if (result.status === 'pending') {
      const reopened = this.#store.reopen(op)
      const attempts = this.#store.attempts(op.id)
      const last = attempts.findLast((a) => a.raw !== null)
      const relayed = isRelayed(op.method)
      const active = reopened
        ? undefined
        : this.#store.operations('open').find((o) => o.index === op.index && (o.method === 'native.transfer' || o.method === 'erc20.transfer'))
      const activeSigned = active && this.#signed(active)
      // relayer 发出的操作，或 nonce 早于同地址活跃操作的自付交易，不推进就会留下 nonce 空洞卡死后续操作；
      // 其余自付操作与活跃操作共用同一 nonce 或排在它后面，不得重播以免劫持它
      const blocking = relayed || (last && activeSigned && parseTransaction(last.raw!).nonce! < parseTransaction(activeSigned.raw).nonce!)
      if (reopened || blocking) await this.#push(op, status)
      else log.warn('同地址已有活跃操作，跳过重播已挂起的旧签名', { id: op.id, method: op.method, index: op.index })
    } else if (result.status === 'settled' && result.blockNumber <= (this.#store.cursor()?.number ?? -1)) {
      this.#store.settle(op, result.hash, result.blockNumber, BigInt(result.received))
    } else if (result.status === 'failed') {
      this.#store.fail(op.id, `重组后：${result.reason}`, result.blockNumber)
    } else if (result.status === 'suspended') {
      if (op.status !== 'suspended') {
        this.#store.suspend(op.id)
        log.warn('重组后充值消失，归集无法上链，已挂起', { id: op.id, index: op.index, asset: op.asset })
      }
      await this.#recoverSuspended(op, status)
    }
  }

  /** 挂起的自付归集仍占着敞口与预算；同地址空闲时按 recoverSuspended 的判断让它有个了结。 */
  async #recoverSuspended(op: Operation, status: SignerStatus): Promise<void> {
    const stuck = this.#signed(op)
    if (!stuck || isRelayed(op.method) || this.#isBackedOff(op.id) || this.#occupied(op.index)) return
    const { address } = this.#address(op.index)
    const market = await this.#market()
    const fees = this.#initialFees(status, market)
    if (!fees) return
    const code = await recoverSuspended(this.#sources.primary, stuck, address, fees, status, async (method, { asset, amount }, to) => {
      if (method === 'gas.topUp') {
        const refused = await this.#topUp(op.index, asset, amount, status, market)
        return this.#occupied(op.index) ? null : refused ?? 'INTERNAL'
      }
      const { occupied, rejected } = await this.#start(method, op.index, asset, amount, to, fees, status)
      return occupied ? null : rejected ?? 'INTERNAL'
    })
    if (code !== null) this.#recordRetryBackoff(op.id)
  }

  /** 广播最新一份签名。付往旧冷地址、会调用已熔断代币或授权已过期的签名一律不广播；失败不影响状态，下一轮会重播。 */
  async #broadcast(op: Operation, status: SignerStatus): Promise<void> {
    const signed = this.#store.attempts(op.id).findLast((a) => a.raw !== null)
    if (!signed) return
    const stale = await staleReason(signed.proposal, signed.raw, status, await this.#chainTime())
    if (stale) {
      alert(`stale-signature:${op.id}`, `${STALE[stale]}，禁止广播旧签名`, { id: op.id, asset: op.asset, destination: signed.proposal.destination })
      return
    }
    const raw = signed.raw!
    for (const client of this.#sources.all) {
      try {
        await client.sendRawTransaction({ serializedTransaction: raw })
        return
      } catch (err) {
        const message = errorMessage(err)
        if (/already known|already imported|known transaction|nonce too low/i.test(message)) return
        log.warn('广播失败，稍后重试', { id: op.id, error: message })
      }
    }
  }

  async #market(): Promise<Market> {
    const [baseFee, { maxPriorityFeePerGas }] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
    return { baseFee, marketTip: maxPriorityFeePerGas }
  }

  /** 首签出价；网络费用已超出策略上限时为 null。 */
  #initialFees(status: SignerStatus, market: Market, headroomPct = HEADROOM_PCT): Fees | null {
    return computeInitialFees(feePolicyOf(status), market, headroomPct)
  }

  async #chainTime(): Promise<number> {
    return Number((await this.#sources.primary.getBlock({ blockTag: 'latest' })).timestamp)
  }

  #address(index: number): DepositAddress {
    return this.#store.addresses().find((a) => a.index === index)!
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
}

function max(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}

function min(a: bigint, b: bigint): bigint {
  return a < b ? a : b
}
