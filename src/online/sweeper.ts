import { randomUUID } from 'node:crypto'
import type { Address } from 'viem'
import { currentFees, LOCAL_CHAIN_ID, type Fees } from '../shared/chain.ts'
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

  constructor(sources: Sources, store: LedgerStore, config: Config, signer: SignerClient) {
    this.#sources = sources
    this.#store = store
    this.#config = config
    this.#signer = signer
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
    for (const op of this.#store.operations('open')) {
      await this.#isolated(op, () => this.#track(op, status))
    }
    for (const op of this.#store.operations('reorged')) {
      await this.#isolated(op, () => this.#recheck(op))
    }
    await this.#plan(status)
  }

  /** 单个操作出错不影响其他操作。 */
  async #isolated(op: Pick<Operation, 'id'>, fn: () => Promise<void>): Promise<void> {
    try {
      await fn()
    } catch (err) {
      log.warn('操作处理失败，稍后重试', { id: op.id, error: errorMessage(err) })
    }
  }

  // ---- 发起 ----

  async #plan(status: SignerStatus): Promise<void> {
    const accounts = this.#store.sweepable(Date.now())
    if (accounts.length === 0) return
    const fees = await currentFees(this.#sources.primary)
    if (fees.maxFeePerGas > BigInt(status.maxFeePerGas)) {
      alert('network-fee', '网络费用高于策略上限，暂停归集', { maxFeePerGas: fees.maxFeePerGas })
      return
    }
    const tokens = new Map(status.tokens.map((t) => [t.address as Asset, t]))
    const busy = new Set<number>()
    // sweepable 已把代币排在原生币之前：先用地址上现有的原生币支付代币归集
    for (const { index, asset, balance } of accounts) {
      const token = tokens.get(asset)
      if (busy.has(index) || (asset !== 'native' && !token)) continue
      if (balance < BigInt(token?.minSweep ?? status.nativeMinSweep)) continue
      const method: Method = !token ? 'native.transfer' : token.mode === 'eip3009' ? 'erc3009.transferWithAuthorization' : 'erc20.transfer'
      if (await this.#start(method, index, asset, balance, status.destination!.address, fees)) busy.add(index)
    }
  }

  /** 返回该地址是否因此被占用。 */
  async #start(method: Method, index: number, asset: Asset, amount: bigint, destination: Address, fees: Fees): Promise<boolean> {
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
    await this.#isolated(op, () => this.#sign(op, this.#store.attempts(op.id).at(-1)!))
    return this.#store.operations('open').some((o) => o.index === index)
  }

  /** 请求签名并广播；同一 attempt 可以安全地重复执行。 */
  async #sign(op: Operation, attempt: Attempt): Promise<void> {
    const { proposal } = attempt
    try {
      const signed = await this.#signer.propose(proposal)
      crashpoint('online:before-store-signature')
      this.#store.saveSignature(op.id, attempt.attempt, signed.hash, signed.raw)
      crashpoint('online:after-store-signature')
      log.info('已取得签名', { id: op.id, attempt: attempt.attempt, method: op.method, index: op.index, asset: op.asset, amount: signed.amount, tx: signed.hash })
      await this.#broadcast(op)
      crashpoint('online:after-broadcast')
    } catch (err) {
      if (!(err instanceof Rejection) || err.code === 'INTERNAL') throw err
      await this.#rejected(op, attempt, err)
    }
  }

  async #rejected(op: Operation, attempt: Attempt, err: Rejection): Promise<void> {
    const { proposal } = attempt
    if (err.code === 'DESTINATION_SUPERSEDED') {
      const { destination } = await this.#signer.status()
      this.#store.addAttempt({ ...proposal, attempt: attempt.attempt + 1, destination: destination!.address, ...raise(proposal) })
      return
    }
    if (attempt.attempt > 0) {
      // 替换被拒，之前的签名仍然有效，继续等它上链
      this.#store.removeAttempt(op.id, attempt.attempt)
      if (err.code === 'NONCE_CONSUMED') return // 刚好上链了，等结算即可
      alert(`replace:${op.id}:${err.code}`, '替换交易被签名机拒绝，继续等待原交易', { id: op.id, code: err.code, reason: err.message })
      return
    }
    this.#store.fail(op.id, err.code)
    if (err.code === 'NEEDS_GAS') {
      const { address } = this.#address(op.index)
      await this.#start('gas.topUp', op.index, op.asset, BigInt(proposal.amount), address, {
        maxFeePerGas: BigInt(proposal.maxFeePerGas),
        maxPriorityFeePerGas: BigInt(proposal.maxPriorityFeePerGas),
      })
      return
    }
    if (err.code === 'GAS_NOT_NEEDED') return
    this.#store.backoff(op.index, op.asset)
    // 金额太小是正常情况，不需要人工处理
    if (err.code === 'BELOW_MINIMUM' || err.code === 'UNECONOMIC') return
    alert(`rejected:${err.code}:${op.asset}`, '签名机拒绝提案，退避后重试', { id: op.id, index: op.index, asset: op.asset, code: err.code, reason: err.message })
  }

  // ---- 跟踪 ----

  async #track(op: Operation, status: SignerStatus): Promise<void> {
    const attempts = this.#store.attempts(op.id)
    const last = attempts.at(-1)!
    if (last.raw === null) return this.#sign(op, last)

    const result = await this.#signer.settle(op.id)
    if (result.status === 'settled') {
      // 等账本也扫到该区块再关闭，否则会用过期余额重复发起
      if (result.blockNumber > (this.#store.cursor()?.number ?? -1)) return
      crashpoint('online:before-close')
      this.#store.settle(op, result.hash, result.blockNumber, BigInt(result.received))
      log.info(op.method === 'gas.topUp' ? '补 gas 完成' : '归集完成', { id: op.id, index: op.index, asset: op.asset, received: result.received, tx: result.hash })
      return
    }
    if (result.status === 'failed') {
      this.#store.fail(op.id, result.reason, result.blockNumber)
      this.#store.backoff(op.index, op.asset)
      alert(`failed:${op.id}`, '归集失败，退避后重试', { id: op.id, index: op.index, asset: op.asset, reason: result.reason })
      return
    }

    if (result.status === 'suspended') {
      this.#store.suspend(op.id)
      log.warn('充值被重组带走，归集无法上链，已挂起', { id: op.id, index: op.index, asset: op.asset })
      return
    }

    const moved = op.method !== 'gas.topUp' && last.proposal.destination !== status.destination!.address
    if (moved || Date.now() - last.createdAt >= this.#config.stuckAfterMs) {
      const now = await currentFees(this.#sources.primary)
      const bumped = raise(last.proposal)
      const maxFeePerGas = max(now.maxFeePerGas, BigInt(bumped.maxFeePerGas))
      if (maxFeePerGas <= BigInt(status.maxFeePerGas)) {
        this.#store.addAttempt({
          ...last.proposal,
          attempt: last.attempt + 1,
          destination: op.method === 'gas.topUp' ? last.proposal.destination : status.destination!.address,
          maxFeePerGas: maxFeePerGas.toString(),
          maxPriorityFeePerGas: max(now.maxPriorityFeePerGas, BigInt(bumped.maxPriorityFeePerGas)).toString(),
        })
        await this.#sign(op, this.#store.attempts(op.id).at(-1)!)
        if (this.#store.attempts(op.id).length > attempts.length) return
      } else {
        alert(`stuck:${op.id}`, '交易卡住且加价会超过策略上限，继续等待', { id: op.id })
      }
    }
    await this.#broadcast(op)
  }

  /** 结论被重组推翻的操作：按新主链重新核实；又变回未决时重新打开，走正常的重播与加价流程。 */
  async #recheck(op: Operation): Promise<void> {
    const result = await this.#signer.settle(op.id)
    if (result.status === 'pending') {
      this.#store.reopen(op)
      // 该地址已有新操作时不重新打开，但仍要重播，避免 relayer 的 nonce 出现空洞
      await this.#broadcast(op)
    } else if (result.status === 'settled' && result.blockNumber <= (this.#store.cursor()?.number ?? -1)) {
      this.#store.settle(op, result.hash, result.blockNumber, BigInt(result.received))
    } else if (result.status === 'failed') {
      this.#store.fail(op.id, `重组后：${result.reason}`, result.blockNumber)
    }
  }

  /** 广播最新一份签名。失败不影响状态，下一轮会重播。 */
  async #broadcast(op: Operation): Promise<void> {
    const raw = this.#store.attempts(op.id).findLast((a) => a.raw !== null)!.raw!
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
}

function raise(p: Proposal): Pick<Proposal, 'maxFeePerGas' | 'maxPriorityFeePerGas'> {
  const up = (v: string) => ((BigInt(v) * 115n) / 100n + 1n).toString()
  return { maxFeePerGas: up(p.maxFeePerGas), maxPriorityFeePerGas: up(p.maxPriorityFeePerGas) }
}

function max(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}
