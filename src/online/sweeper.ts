import { randomUUID } from 'node:crypto'
import { parseTransaction, type Address } from 'viem'
import { erc20Abi, LOCAL_CHAIN_ID, type Fees } from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { Rejection, type Asset, type Method, type Proposal, type SignerClient, type SignerStatus } from '../shared/protocol.ts'
import type { Config } from './config.ts'
import type { Attempt, DepositAddress, LedgerStore, Operation } from './store.ts'
import type { Sources } from './sources.ts'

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

  async run(): Promise<void> {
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
    await this.#plan(status, { blockedRelayer, blockedIndices })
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
    const [baseFee, rawFees] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
    const feeCap = BigInt(status.maxFeePerGas)
    const tipCap = BigInt(status.maxPriorityFeePerGas)
    if (baseFee > feeCap || rawFees.maxPriorityFeePerGas > tipCap) {
      alert('network-fee', '网络费用高于策略上限，暂停归集', {
        baseFee,
        maxFeePerGas: rawFees.maxFeePerGas,
        maxPriorityFeePerGas: rawFees.maxPriorityFeePerGas,
      })
      return
    }
    // 只要实际 baseFee <= feeCap 即把 1.5x 缓冲夹紧至策略上限，消除 34~49 gwei 静默盲区；
    // 初始提案在 baseFee <= safeInitialFeeCap 时双向预留至少一轮 +10% 替换余量；
    // 当 baseFee > safeInitialFeeCap 且网络小费本身超过 safeInitialTipCap（RT25-02）时允许直接用完整 tipCap 避免 FEE_TOO_LOW/FEE_TOO_HIGH 死锁。
    const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
    const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
    const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
    const effectiveInitialTipCap = baseFee > safeInitialFeeCap && rawFees.maxPriorityFeePerGas > safeInitialTipCap ? tipCap : safeInitialTipCap
    const maxFeePerGas = max(baseFee, min(rawFees.maxFeePerGas, effectiveInitialFeeCap))
    const maxPriorityFeePerGas = min(rawFees.maxPriorityFeePerGas, min(effectiveInitialTipCap, maxFeePerGas - baseFee))
    const fees: Fees = { maxFeePerGas, maxPriorityFeePerGas: min(maxPriorityFeePerGas, maxFeePerGas) }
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
      if (await this.#start(method, index, asset, amount, status.destination!.address, fees, status)) {
        busy.add(index)
        if (token && this.#store.operations('open').some((o) => o.index === index && o.asset === asset && o.method !== 'gas.topUp')) {
          const left = (room.get(asset) ?? 0n) - amount
          room.set(asset, left > 0n ? left : 0n)
        }
      }
    }
  }

  /** 返回该地址是否因此被占用。 */
  async #start(method: Method, index: number, asset: Asset, amount: bigint, destination: Address, fees: Fees, status: SignerStatus): Promise<boolean> {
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
    await this.#isolated(op, () => this.#sign(op, this.#store.attempts(op.id).at(-1)!, status))
    return this.#store.operations('open').some((o) => o.index === index)
  }

  /** 请求签名并广播；同一 attempt 可以安全地重复执行。 */
  async #sign(op: Operation, attempt: Attempt, status: SignerStatus): Promise<void> {
    const { proposal } = attempt
    try {
      const signed = await this.#signer.propose(proposal)
      crashpoint('online:before-store-signature')
      this.#store.saveSignature(op.id, attempt.attempt, signed.hash, signed.raw)
      crashpoint('online:after-store-signature')
      log.info('已取得签名', { id: op.id, attempt: attempt.attempt, method: op.method, index: op.index, asset: op.asset, amount: signed.amount, tx: signed.hash })
      await this.#broadcast(op, status.destination!.address, status.relayer)
      crashpoint('online:after-broadcast')
    } catch (err) {
      if (!(err instanceof Rejection) || err.code === 'INTERNAL') throw err
      await this.#rejected(op, attempt, err, status)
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
      const [baseFee, now] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
      const fees = nextFees(proposal, latest, now, baseFee)
      if (!fees) {
        alert(`moved:${op.id}`, '冷地址已变更但加价会超过策略上限，等待处理', { id: op.id })
        return
      }
      this.#store.addAttempt({
        ...proposal,
        attempt: attempt.attempt + 1,
        destination: latest.destination.address,
        maxFeePerGas: fees.maxFeePerGas.toString(),
        maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
      })
      return
    }
    if (err.code === 'BUSY') {
      alert(`signer-busy:${op.id}`, '签名机请求队列已满，保留未决操作与当前 attempt 稍后重试', { id: op.id, attempt: attempt.attempt })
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
      // 在途 erc20.transfer 因费用上涨或冷地址轮换加价替换而余额不足时，发起同资产补救性 gas.topUp 解除死锁；
      // RT25-03：补救性 gas.topUp 交易本身使用当前安全市场费率（与目标 erc20 替换费率解耦），签名机 #topUpAmount 自动按目标 +10% 替换费率核算补气额。
      if (err.code === 'NEEDS_GAS' && op.method === 'erc20.transfer') {
        const hasOpenTopUp = this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')
        if (!hasOpenTopUp) {
          const { address } = this.#address(op.index)
          const [baseFee, rawFees] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
          const feeCap = BigInt(status.maxFeePerGas)
          const tipCap = BigInt(status.maxPriorityFeePerGas)
          const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
          const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
          const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
          const effectiveInitialTipCap = baseFee > safeInitialFeeCap && rawFees.maxPriorityFeePerGas > safeInitialTipCap ? tipCap : safeInitialTipCap
          const topUpMaxFee = baseFee <= feeCap ? max(baseFee, min(rawFees.maxFeePerGas, effectiveInitialFeeCap)) : min(BigInt(proposal.maxFeePerGas), feeCap)
          const topUpTip = min(rawFees.maxPriorityFeePerGas, min(effectiveInitialTipCap, topUpMaxFee > baseFee ? topUpMaxFee - baseFee : topUpMaxFee))
          await this.#start('gas.topUp', op.index, op.asset, BigInt(proposal.amount), address, {
            maxFeePerGas: topUpMaxFee,
            maxPriorityFeePerGas: min(topUpTip, topUpMaxFee),
          }, status)
          const openedTopUp = this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')
          if (openedTopUp) this.#retryBackoff.delete(op.id)
          else this.#recordRetryBackoff(op.id)
        }
        return
      }
      this.#recordRetryBackoff(op.id)
      alert(`replace:${op.id}:${err.code}`, '替换交易被签名机拒绝，继续等待原交易', { id: op.id, code: err.code, reason: err.message })
      return
    }
    this.#store.fail(op.id, err.code)
    if (err.code === 'NEEDS_GAS') {
      const { address } = this.#address(op.index)
      await this.#start('gas.topUp', op.index, op.asset, BigInt(proposal.amount), address, {
        maxFeePerGas: BigInt(proposal.maxFeePerGas),
        maxPriorityFeePerGas: BigInt(proposal.maxPriorityFeePerGas),
      }, status)
      return
    }
    if (err.code === 'GAS_NOT_NEEDED') return
    if (err.code === 'INSUFFICIENT_BALANCE') this.#onBalanceMismatch?.()
    this.#store.backoff(op.index, op.asset)
    // 金额太小是正常情况，不需要人工处理
    if (err.code === 'BELOW_MINIMUM' || err.code === 'UNECONOMIC') return
    alert(`rejected:${err.code}:${op.asset}`, '签名机拒绝提案，退避后重试', { id: op.id, index: op.index, asset: op.asset, code: err.code, reason: err.message })
  }

  // ---- 跟踪 ----

  async #track(op: Operation, status: SignerStatus): Promise<void> {
    const attempts = this.#store.attempts(op.id)
    const last = attempts.at(-1)!
    if (last.raw === null) return this.#sign(op, last, status)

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

    const currentDestination = status.destination!.address
    const selfCancel = isSelfCancelRaw(last.raw, status.relayer)
    const moved = !selfCancel && op.method !== 'gas.topUp' && last.proposal.destination.toLowerCase() !== currentDestination.toLowerCase()
    // 同地址已有补救性 gas.topUp 在途时先等待其确认，避免重复撞 NEEDS_GAS 浪费提案配额
    if (op.method === 'erc20.transfer' && this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')) {
      if (!moved) await this.#broadcast(op, currentDestination, status.relayer)
      return
    }
    if (this.#isBackedOff(op.id)) {
      if (!moved) await this.#broadcast(op, currentDestination, status.relayer)
      return
    }
    if (moved || Date.now() - last.createdAt >= this.#config.stuckAfterMs) {
      const [baseFee, now] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
      const fees = nextFees(last.proposal, status, now, baseFee)
      if (fees) {
        this.#store.addAttempt({
          ...last.proposal,
          attempt: last.attempt + 1,
          destination: op.method === 'gas.topUp' ? last.proposal.destination : currentDestination,
          maxFeePerGas: fees.maxFeePerGas.toString(),
          maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
        })
        await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status)
        if (this.#store.attempts(op.id).length > attempts.length) {
          this.#retryBackoff.delete(op.id)
          return
        }
        if (op.method === 'erc20.transfer' && this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')) {
          if (!moved) await this.#broadcast(op, currentDestination, status.relayer)
          return
        }
        if (moved) {
          alert(`moved:${op.id}`, '冷地址已变更且替换交易未成功，停止广播旧签名', { id: op.id })
          return
        }
      } else {
        alert(moved ? `moved:${op.id}` : `stuck:${op.id}`, moved ? '冷地址已变更但加价会超过策略上限，停止广播旧签名' : '交易卡住且加价会超过策略上限，继续等待', { id: op.id })
        if (moved) return
      }
    }
    await this.#broadcast(op, currentDestination, status.relayer)
  }

  /** 结论被重组推翻的操作：按新主链重新核实；又变回未决时重新打开，走正常的重播与加价流程。 */
  async #recheck(op: Operation, status: SignerStatus): Promise<void> {
    const result = await this.#signer.settle(op.id)
    if (result.status === 'pending') {
      const reopened = this.#store.reopen(op)
      const currentDestination = status.destination!.address
      const attempts = this.#store.attempts(op.id)
      const latestAttempt = attempts.at(-1)
      if (!reopened && latestAttempt && latestAttempt.raw === null) {
        await this.#sign(op, latestAttempt, status)
        return
      }
      const last = attempts.findLast((a) => a.raw !== null)
      const relayed = op.method === 'gas.topUp' || op.method === 'erc3009.transferWithAuthorization'
      const active = reopened
        ? undefined
        : this.#store.operations('open').find((o) => o.index === op.index && (o.method === 'native.transfer' || o.method === 'erc20.transfer'))
      const activeSigned = active ? this.#store.attempts(active.id).findLast((a) => a.raw !== null) : undefined
      const blocksActiveNonce = Boolean(
        !reopened && !relayed && last?.raw && active && activeSigned?.raw &&
        (active.method === 'native.transfer' || active.method === 'erc20.transfer') &&
        parseTransaction(last.raw).nonce! < parseTransaction(activeSigned.raw).nonce!,
      )
      const selfCancel = isSelfCancelRaw(last?.raw, status.relayer)
      const moved = Boolean(!selfCancel && op.method !== 'gas.topUp' && last && last.proposal.destination.toLowerCase() !== currentDestination.toLowerCase())
      if (moved && reopened) {
        // 目标冷地址已变更且已 reopen：交给下一轮 #track 改签新冷地址，绝不重播旧签名
        return
      }
      if (!reopened && !relayed && !blocksActiveNonce) {
        // 充值地址自付手续费的旧操作与同地址当前 open 操作共用同一地址 nonce，禁止重播劫持新操作
        if (moved) return
        log.warn('同地址已有活跃操作，跳过重播已挂起的旧签名', { id: op.id, method: op.method, index: op.index })
        return
      }
      // 对于未能 reopen 但阻塞 relayer 队列或同地址更早 nonce 的重组操作：
      // 只要冷地址变更、当前 baseFee 高于已签 maxFeePerGas 或已超时卡住（且未处于退避期），立即加价/改签疏通 nonce 空洞
      if (!reopened && last && (relayed || blocksActiveNonce)) {
        if (!this.#isBackedOff(op.id)) {
          const [baseFee, now] = await Promise.all([this.#sources.latestBaseFee(), this.#sources.currentFees()])
          const needBump = moved || baseFee > BigInt(last.proposal.maxFeePerGas) || Date.now() - last.createdAt >= this.#config.stuckAfterMs
          if (needBump) {
            const fees = nextFees(last.proposal, status, now, baseFee)
            if (fees) {
              this.#store.addAttempt({
                ...last.proposal,
                attempt: last.attempt + 1,
                destination: op.method === 'gas.topUp' ? last.proposal.destination : currentDestination,
                maxFeePerGas: fees.maxFeePerGas.toString(),
                maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
              })
              await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status)
              if (this.#store.attempts(op.id).length > attempts.length) {
                this.#retryBackoff.delete(op.id)
                return
              }
              if (moved) {
                alert(`moved:${op.id}`, '冷地址已变更且重组操作替换未成功，停止广播旧签名', { id: op.id })
                return
              }
            } else {
              alert(
                moved ? `moved:${op.id}` : `stuck:${op.id}`,
                moved ? '冷地址已变更但重组操作加价会超过策略上限，停止广播旧签名' : '重组操作卡住且加价会超过策略上限，继续等待',
                { id: op.id },
              )
              if (moved) return
            }
          }
        } else if (moved) {
          return
        }
      }
      // relayer 发出的操作，或深重组回滚后 nonce 严格早于同地址活跃操作的旧自付交易，仍要重播以避免 nonce 空洞卡死后续操作
      await this.#broadcast(op, currentDestination, status.relayer)
    } else if (result.status === 'settled' && result.blockNumber <= (this.#store.cursor()?.number ?? -1)) {
      this.#store.settle(op, result.hash, result.blockNumber, BigInt(result.received))
    } else if (result.status === 'failed') {
      this.#store.fail(op.id, `重组后：${result.reason}`, result.blockNumber)
    } else if (result.status === 'suspended') {
      if (op.status !== 'suspended') {
        this.#store.suspend(op.id)
        log.warn('重组后充值消失，归集无法上链，已挂起', { id: op.id, index: op.index, asset: op.asset })
      }
      // RT-03 / R24 统一三态自愈状态机：suspended erc20.transfer 仍占 maxUnverified 敞口，按链上实际余额分三支自动解除全站死锁
      if (op.method === 'erc20.transfer' && op.asset !== 'native' && !this.#isBackedOff(op.id) && !this.#store.operations('open').some((o) => o.index === op.index)) {
        const last = this.#store.attempts(op.id).findLast((a) => a.raw !== null)
        if (last) {
          const { address } = this.#address(op.index)
          const [tokenBal, ethBal, baseFee, rawFees] = await Promise.all([
            this.#sources.primary.readContract({ address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [address] }).catch(() => null),
            this.#sources.primary.getBalance({ address }),
            this.#sources.latestBaseFee(),
            this.#sources.currentFees(),
          ])
          const feeCap = BigInt(status.maxFeePerGas)
          const tipCap = BigInt(status.maxPriorityFeePerGas)
          if (baseFee <= feeCap && rawFees.maxPriorityFeePerGas <= tipCap) {
            const safeInitialFeeCap = feeCap >= 11n ? (feeCap * 10n) / 11n : feeCap
            const safeInitialTipCap = tipCap >= 11n ? (tipCap * 10n) / 11n : tipCap
            const effectiveInitialFeeCap = baseFee <= safeInitialFeeCap ? safeInitialFeeCap : feeCap
            const effectiveInitialTipCap = baseFee > safeInitialFeeCap && rawFees.maxPriorityFeePerGas > safeInitialTipCap ? tipCap : safeInitialTipCap
            const maxFeePerGas = max(baseFee, min(rawFees.maxFeePerGas, effectiveInitialFeeCap))
            const maxPriorityFeePerGas = min(rawFees.maxPriorityFeePerGas, min(effectiveInitialTipCap, maxFeePerGas - baseFee))
            const fees: Fees = { maxFeePerGas, maxPriorityFeePerGas: min(maxPriorityFeePerGas, maxFeePerGas) }
            const opAmount = BigInt(last.proposal.amount)
            if (tokenBal !== null && tokenBal >= opAmount) {
              const tokenInfo = status.tokens.find((t) => t.address === op.asset)
              if (!tokenInfo?.paused) {
                // 分支 A（ethBal > 0）：直接发同 nonce 低价新 erc20.transfer 覆写高价旧签（若仍缺气，#rejected 自动转入分支 B 补气）；
                // 分支 B（ethBal === 0）：直接补气至当前油价需求，下轮进分支 A 或令旧签恢复上链。
                const method: Method = ethBal > 0n ? 'erc20.transfer' : 'gas.topUp'
                const dest = method === 'gas.topUp' ? address : status.destination!.address
                const opened = await this.#start(method, op.index, op.asset, opAmount, dest, fees, status)
                if (!opened) this.#recordRetryBackoff(op.id)
              }
            } else if (tokenBal !== null && tokenBal < opAmount) {
              // 分支 C（代币消失）：有 >= 21k gas ETH 发 amount=0 清理 native.transfer（R25-A4：后续加价替换不撞 BELOW_MINIMUM）；否则先发极小额清理 gas.topUp
              if (ethBal >= 21_000n * fees.maxFeePerGas) {
                const opened = await this.#start('native.transfer', op.index, 'native', 0n, status.destination!.address, fees, status)
                if (!opened) this.#recordRetryBackoff(op.id)
              } else {
                const opened = await this.#start('gas.topUp', op.index, op.asset, opAmount, address, fees, status)
                if (!opened) this.#recordRetryBackoff(op.id)
              }
            }
          }
        }
      }
    }
  }

  /** 广播最新一份签名。禁止广播指向已过期冷地址的非补 gas 签名（21k relayer 自取消交易除外）；失败不影响状态，下一轮会重播。 */
  async #broadcast(op: Operation, currentDestination: Address, relayer?: Address): Promise<void> {
    const signed = this.#store.attempts(op.id).findLast((a) => a.raw !== null)
    if (!signed) return
    const selfCancel = relayer !== undefined && isSelfCancelRaw(signed.raw, relayer)
    if (!selfCancel && op.method !== 'gas.topUp' && signed.proposal.destination.toLowerCase() !== currentDestination.toLowerCase()) {
      alert(`stale-destination:${op.id}`, '签名目标为已过期冷地址，禁止广播', {
        id: op.id, destination: signed.proposal.destination, currentDestination,
      })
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

function raise(p: Proposal): Pick<Proposal, 'maxFeePerGas' | 'maxPriorityFeePerGas'> {
  const up = (v: string) => ((BigInt(v) * 115n) / 100n + 1n).toString()
  return { maxFeePerGas: up(p.maxFeePerGas), maxPriorityFeePerGas: up(p.maxPriorityFeePerGas) }
}

function nextFees(last: Proposal, status: SignerStatus, now?: Fees, baseFee?: bigint): Fees | null {
  if (last.attempt >= 200) return null
  const maxFeeCap = BigInt(status.maxFeePerGas)
  const maxTipCap = BigInt(status.maxPriorityFeePerGas)
  if (baseFee !== undefined && baseFee > maxFeeCap) return null
  if (now && now.maxPriorityFeePerGas > maxTipCap) return null
  const minBump = (v: string) => {
    const n = BigInt(v)
    return n === 0n ? 1n : (n * 11n + 9n) / 10n
  }
  const minFee = minBump(last.maxFeePerGas)
  const minTip = minBump(last.maxPriorityFeePerGas)
  const effectiveTipCap = max(maxTipCap, minTip)
  const bumped = raise(last)
  const clampedNowTip = now ? min(now.maxPriorityFeePerGas, effectiveTipCap) : 0n
  const targetTip = min(max(clampedNowTip, BigInt(bumped.maxPriorityFeePerGas)), effectiveTipCap)
  const atOrAboveFeeCap = baseFee !== undefined && baseFee >= maxFeeCap
  // R24-01 / F-03 / RT27-06B / F7 紧急替换安全梯：旧签贴顶或 baseFee 抵近/触及 feeCap 时，按最小合规步进上浮并留足有效小费
  const effectiveFeeCap = atOrAboveFeeCap
    ? max(max(maxFeeCap, minFee), baseFee + targetTip)
    : max(maxFeeCap, minFee)
  if (minTip > effectiveFeeCap) return null
  const clampedNowFee = now ? min(now.maxFeePerGas, effectiveFeeCap) : 0n
  const minBaseWithTip = atOrAboveFeeCap ? baseFee + targetTip : (baseFee ?? 0n)
  const maxFeePerGas = min(max(max(clampedNowFee, minBaseWithTip), BigInt(bumped.maxFeePerGas)), effectiveFeeCap)
  const maxPriorityFeePerGas = min(targetTip, maxFeePerGas)
  if (maxFeePerGas < minFee || maxPriorityFeePerGas < minTip) return null
  return { maxFeePerGas, maxPriorityFeePerGas }
}

function isSelfCancelRaw(raw: `0x${string}` | null | undefined, relayer: Address): boolean {
  if (!raw) return false
  try {
    const tx = parseTransaction(raw)
    return Boolean(tx.to && tx.to.toLowerCase() === relayer.toLowerCase() && (tx.value ?? 0n) === 0n && (!tx.data || tx.data === '0x'))
  } catch {
    return false
  }
}

function max(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}

function min(a: bigint, b: bigint): bigint {
  return a < b ? a : b
}
