import { randomUUID } from 'node:crypto'
import { parseTransaction, type Address } from 'viem'
import { erc20Abi, LOCAL_CHAIN_ID, selfCancelCost, type Fees } from '../shared/chain.ts'
import { crashpoint } from '../shared/crashpoint.ts'
import { buildReplacement, computeInitialFees, feePolicyOf, type Market } from '../shared/fees.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { isRelayed, Rejection, type Asset, type Method, type Proposal, type SignerClient, type SignerStatus } from '../shared/protocol.ts'
import { isSelfCancelRaw, STALE, staleReason } from '../shared/self-cancel.ts'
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
    const { market, fees } = await this.#initialFees(status)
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
      if ((await this.#start(method, index, asset, amount, status.destination!.address, fees, status)).occupied) {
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
    return { occupied: this.#store.operations('open').some((o) => o.index === index), rejected }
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
      const remedy = await this.#remedy(op, proposal, err.code, status)
      if (remedy) {
        const hasOpenTopUp = this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')
        if (!hasOpenTopUp) {
          const { address } = this.#address(op.index)
          const { fees } = await this.#initialFees(status)
          if (fees) await this.#start('gas.topUp', op.index, remedy.asset, remedy.amount, address, fees, status)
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

  /** 在途自付操作的替换因缺手续费被拒时，该以哪笔归集的名义补气；与手续费无关的拒绝返回 null。 */
  async #remedy(op: Operation, proposal: Proposal, code: string, status: SignerStatus): Promise<{ asset: Asset; amount: bigint } | null> {
    if (isRelayed(op.method)) return null
    const own = { asset: op.asset, amount: BigInt(proposal.amount) }
    if (code === 'NEEDS_GAS') return own
    // 自取消付不起手续费时报余额不足；其他情形的余额不足是本金没了，补气无济于事
    if (code !== 'INSUFFICIENT_BALANCE') return null
    const raw = this.#store.attempts(op.id).findLast((a) => a.raw !== null)?.raw
    const cancelling = await isSelfCancelRaw(raw)
    if (op.method === 'erc20.transfer') return cancelling || status.tokens.some((t) => t.address === op.asset && t.paused) ? own : null
    if (!cancelling) return null
    // 清理交易占着某笔挂起归集的 nonce，补气记在那笔归集的代币名下
    const { nonce } = parseTransaction(raw!)
    for (const o of this.#store.operations('suspended')) {
      if (o.index !== op.index || o.method !== 'erc20.transfer') continue
      const blocked = this.#store.attempts(o.id).findLast((a) => a.raw !== null)
      if (blocked && parseTransaction(blocked.raw!).nonce === nonce) return { asset: o.asset, amount: BigInt(blocked.proposal.amount) }
    }
    return null
  }

  // ---- 跟踪 ----

  async #track(op: Operation, status: SignerStatus): Promise<void> {
    const attempts = this.#store.attempts(op.id)
    const last = attempts.at(-1)!
    if (last.raw === null) {
      await this.#sign(op, last, status)
      return
    }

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

    const stale = await staleReason(last.proposal, last.raw, status)
    const awaitingTopUp = () => !isRelayed(op.method) && this.#store.operations('open').some((o) => o.index === op.index && o.method === 'gas.topUp')
    // 同地址已有补救性 gas.topUp 在途时先等待其确认，避免重复因缺气被拒、浪费提案配额
    if (awaitingTopUp() || this.#isBackedOff(op.id)) {
      if (!stale) await this.#broadcast(op, status)
      return
    }
    if (stale || Date.now() - last.createdAt >= this.#config.stuckAfterMs) {
      const next = buildReplacement(last.proposal, status, await this.#market(), HEADROOM_PCT)
      if (next) {
        this.#store.addAttempt(next)
        await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status)
        if (this.#store.attempts(op.id).length > attempts.length) {
          this.#retryBackoff.delete(op.id)
          return
        }
        if (stale) {
          if (!awaitingTopUp()) alert(`${stale}:${op.id}`, `${STALE[stale]}且替换交易未成功，停止广播旧签名`, { id: op.id })
          return
        }
      } else {
        alert(`${stale ?? 'stuck'}:${op.id}`, stale ? `${STALE[stale]}但加价会超过策略上限，停止广播旧签名` : '交易卡住且加价会超过策略上限，继续等待', { id: op.id })
        if (stale) return
      }
    }
    await this.#broadcast(op, status)
  }

  /** 结论被重组推翻的操作：按新主链重新核实；又变回未决时重新打开，走正常的重播与加价流程。 */
  async #recheck(op: Operation, status: SignerStatus): Promise<void> {
    const result = await this.#signer.settle(op.id)
    if (result.status === 'pending') {
      const reopened = this.#store.reopen(op)
      const attempts = this.#store.attempts(op.id)
      const latestAttempt = attempts.at(-1)
      if (!reopened && latestAttempt && latestAttempt.raw === null) {
        await this.#sign(op, latestAttempt, status)
        return
      }
      const last = attempts.findLast((a) => a.raw !== null)
      const relayed = isRelayed(op.method)
      const active = reopened
        ? undefined
        : this.#store.operations('open').find((o) => o.index === op.index && (o.method === 'native.transfer' || o.method === 'erc20.transfer'))
      const activeSigned = active ? this.#store.attempts(active.id).findLast((a) => a.raw !== null) : undefined
      const blocksActiveNonce = Boolean(
        !reopened && !relayed && last?.raw && active && activeSigned?.raw &&
        (active.method === 'native.transfer' || active.method === 'erc20.transfer') &&
        parseTransaction(last.raw).nonce! < parseTransaction(activeSigned.raw).nonce!,
      )
      const stale = last ? await staleReason(last.proposal, last.raw, status) : null
      // 旧签名已不能再广播：交给下一轮 #track 换签，绝不重播
      if (stale && reopened) return
      if (!reopened && !relayed && !blocksActiveNonce) {
        // 充值地址自付手续费的旧操作与同地址当前 open 操作共用同一地址 nonce，禁止重播劫持新操作
        if (stale) return
        log.warn('同地址已有活跃操作，跳过重播已挂起的旧签名', { id: op.id, method: op.method, index: op.index })
        return
      }
      // 对于未能 reopen 但阻塞 relayer 队列或同地址更早 nonce 的重组操作：
      // 只要旧签名已不能再广播、当前 baseFee 高于已签 maxFeePerGas 或已超时卡住（且未处于退避期），立即加价/改签疏通 nonce 空洞
      if (!reopened && last && (relayed || blocksActiveNonce)) {
        if (!this.#isBackedOff(op.id)) {
          const market = await this.#market()
          const needBump = stale !== null || market.baseFee > BigInt(last.proposal.maxFeePerGas) || Date.now() - last.createdAt >= this.#config.stuckAfterMs
          if (needBump) {
            const next = buildReplacement(last.proposal, status, market, HEADROOM_PCT)
            if (next) {
              this.#store.addAttempt(next)
              await this.#sign(op, this.#store.attempts(op.id).at(-1)!, status)
              if (this.#store.attempts(op.id).length > attempts.length) {
                this.#retryBackoff.delete(op.id)
                return
              }
              if (stale) {
                alert(`${stale}:${op.id}`, `${STALE[stale]}且重组操作替换未成功，停止广播旧签名`, { id: op.id })
                return
              }
            } else {
              alert(
                `${stale ?? 'stuck'}:${op.id}`,
                stale ? `${STALE[stale]}但重组操作加价会超过策略上限，停止广播旧签名` : '重组操作卡住且加价会超过策略上限，继续等待',
                { id: op.id },
              )
              if (stale) return
            }
          }
        } else if (stale) {
          return
        }
      }
      // relayer 发出的操作，或深重组回滚后 nonce 严格早于同地址活跃操作的旧自付交易，仍要重播以避免 nonce 空洞卡死后续操作
      await this.#broadcast(op, status)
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
          const [tokenBal, ethBal, { fees }] = await Promise.all([
            this.#sources.primary.readContract({ address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [address] }).catch(() => null),
            this.#sources.primary.getBalance({ address }),
            this.#initialFees(status),
          ])
          if (fees) {
            const opAmount = BigInt(last.proposal.amount)
            if (tokenBal !== null && tokenBal >= opAmount) {
              const tokenInfo = status.tokens.find((t) => t.address === op.asset)
              if (!tokenInfo?.paused) {
                // 分支 A（ethBal > 0）：直接发同 nonce 低价新 erc20.transfer 覆写高价旧签（若仍缺气，#rejected 自动转入分支 B 补气）；
                // 分支 B（ethBal === 0）：直接补气至当前油价需求，下轮进分支 A 或令旧签恢复上链。
                const method: Method = ethBal > 0n ? 'erc20.transfer' : 'gas.topUp'
                const dest = method === 'gas.topUp' ? address : status.destination!.address
                const { occupied } = await this.#start(method, op.index, op.asset, opAmount, dest, fees, status)
                if (!occupied) this.#recordRetryBackoff(op.id)
              }
            } else if (tokenBal !== null && tokenBal < opAmount) {
              // 分支 C（代币消失）：付得起就发 amount=0 清理 native.transfer（R25-A4：后续加价替换不撞 BELOW_MINIMUM）；
              // 付不起，或估算之后 L1 费用又上涨而被拒，则先发极小额清理 gas.topUp
              const cold = status.destination!.address
              const cost = await selfCancelCost(this.#sources.primary, address, parseTransaction(last.raw!).nonce!, fees)
              const cleanup = ethBal >= cost ? await this.#start('native.transfer', op.index, 'native', 0n, cold, fees, status) : null
              const { occupied } = cleanup && cleanup.rejected !== 'INSUFFICIENT_BALANCE'
                ? cleanup
                : await this.#start('gas.topUp', op.index, op.asset, opAmount, address, fees, status)
              if (!occupied) this.#recordRetryBackoff(op.id)
            }
          }
        }
      }
    }
  }

  /** 广播最新一份签名。付往旧冷地址或会调用已熔断代币的签名一律不广播；失败不影响状态，下一轮会重播。 */
  async #broadcast(op: Operation, status: SignerStatus): Promise<void> {
    const signed = this.#store.attempts(op.id).findLast((a) => a.raw !== null)
    if (!signed) return
    const stale = await staleReason(signed.proposal, signed.raw, status)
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

  /** 首签出价；网络费用已超出策略上限时 fees 为 null。 */
  async #initialFees(status: SignerStatus): Promise<{ market: Market; fees: Fees | null }> {
    const market = await this.#market()
    const policy = feePolicyOf(status)
    return { market, fees: market.marketTip > policy.tipCap ? null : computeInitialFees(policy, market, HEADROOM_PCT) }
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
