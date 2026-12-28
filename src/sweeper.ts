import {
  encodeFunctionData,
  keccak256,
  parseUnits,
  TransactionReceiptNotFoundError,
  type Address,
  type Hex,
  type TransactionReceipt,
} from 'viem'
import { currentFees, erc20Abi, isTransportError, opStackFee, type Client, type Fees } from './chain.ts'
import type { Config } from './config.ts'
import type { Asset, Attempt, DepositAddress, OutgoingTx, QueueEntry, Store } from './db.ts'
import { GAS_STATION_INDEX, type HdWallet } from './hd.ts'
import { errorMessage, log } from './log.ts'

/** 合约执行层面的失败（代币暂停、黑名单等），按退避重试。 */
class SweepRejected extends Error {}

interface Call {
  to: Address
  value: bigint
  data: Hex
}

const ALERT_INTERVAL_MS = 60_000

/**
 * 归集状态机，全部状态在数据库里，每一步都不等待上链：
 *   队列项 → （代币且 gas 不足时）gas 站补 gas → 签名落盘 → 广播 → 确认 / 加价重发 / 失败退避
 * 同一充值地址同时最多有一笔在途交易；确认后再读余额，低于门槛才移出队列。
 */
export class Sweeper {
  readonly #client: Client
  readonly #store: Store
  readonly #config: Config
  readonly #wallet: HdWallet
  readonly #opStack: boolean
  readonly #minSweep: Map<Asset, bigint>
  #lastAlert = 0

  constructor(
    client: Client,
    store: Store,
    config: Config,
    wallet: HdWallet,
    chainInfo: { opStack: boolean; decimals: Map<Address, number> },
  ) {
    this.#client = client
    this.#store = store
    this.#config = config
    this.#wallet = wallet
    this.#opStack = chainInfo.opStack
    this.#minSweep = new Map<Asset, bigint>([['native', config.nativeMinSweep]])
    for (const t of config.tokens) {
      const min = parseUnits(t.minSweep, chainInfo.decimals.get(t.address)!)
      if (min <= 0n) throw new Error(`${t.symbol} 的 minSweep 小于代币最小单位`)
      this.#minSweep.set(t.address, min)
    }
  }

  // ---- 在途交易跟踪 ----

  async track(head: number, safe: number): Promise<void> {
    for (const tx of this.#store.txs('pending')) {
      try {
        await this.#trackOne(tx, head, safe)
      } catch (err) {
        log.warn('跟踪交易失败，稍后重试', { txId: tx.id, error: errorMessage(err) })
      }
    }
  }

  async #trackOne(tx: OutgoingTx, head: number, safe: number): Promise<void> {
    const attempts = this.#store.attempts(tx.id)
    for (const attempt of attempts) {
      const receipt = await this.#receipt(attempt.hash)
      if (!receipt) continue
      // 以扫块游标为最终性标准，保证被归集的充值此时都已入库
      const cursor = this.#store.cursor()
      if (cursor && Number(receipt.blockNumber) <= Math.min(safe, cursor.number)) this.#settle(tx, attempt, receipt)
      return
    }

    const from = this.#address(tx.fromIndex)
    const minedNonce = await this.#client.getTransactionCount({ address: from, blockNumber: BigInt(safe) })
    if (minedNonce > tx.nonce) {
      // nonce 已被我们不认识的交易占用（例如有人用同一助记词手动转账）
      this.#store.dropTx(tx.id)
      log.error('nonce 被外部交易占用，放弃该笔交易', { txId: tx.id, kind: tx.kind, from, nonce: tx.nonce })
      return
    }

    const latest = attempts.at(-1)!
    if (Date.now() - latest.createdAt >= this.#config.stuckAfterMs && (await this.#bump(tx, latest, head))) return
    await this.#broadcast(tx, latest)
  }

  async #receipt(hash: Hex): Promise<TransactionReceipt | null> {
    try {
      return await this.#client.getTransactionReceipt({ hash })
    } catch (err) {
      if (err instanceof TransactionReceiptNotFoundError) return null
      throw err
    }
  }

  #settle(tx: OutgoingTx, attempt: Attempt, receipt: TransactionReceipt): void {
    const ok = receipt.status === 'success'
    this.#store.settleTx(tx, attempt, ok ? 'confirmed' : 'failed', Number(receipt.blockNumber))
    const fields = { txId: tx.id, kind: tx.kind, asset: tx.asset, amount: attempt.amount, to: tx.to, tx: attempt.hash }
    if (ok) {
      log.info(tx.kind === 'sweep' ? '归集完成' : '补 gas 完成', fields)
    } else {
      log.error('交易执行失败', fields)
      if (tx.kind === 'sweep') this.#store.backoff(tx.fromIndex, tx.asset, Date.now())
    }
  }

  /** 用相同 nonce 加价重签。返回是否已发出替换交易。 */
  async #bump(tx: OutgoingTx, last: Attempt, head: number): Promise<boolean> {
    const now = await currentFees(this.#client)
    // 节点一般要求替换交易至少加价 10%
    const raise = (v: bigint) => (v * 115n) / 100n + 1n
    const fees: Fees = {
      maxFeePerGas: max(now.maxFeePerGas, raise(last.maxFeePerGas)),
      maxPriorityFeePerGas: max(now.maxPriorityFeePerGas, raise(last.maxPriorityFeePerGas)),
    }
    if (fees.maxFeePerGas > this.#config.maxFeePerGas) {
      this.#alert('交易卡住且加价会超过 MAX_FEE_GWEI，继续等待', { txId: tx.id })
      return false
    }

    let amount = tx.amount
    const call = this.#call(tx.asset, tx.to, amount)
    const cost = await this.#cost(call, tx.nonce, tx.gas, fees)
    if (tx.kind === 'sweep') {
      const from = this.#address(tx.fromIndex)
      const balance = await this.#client.getBalance({ address: from, blockNumber: BigInt(head) })
      if (tx.asset === 'native') {
        amount = balance - cost
        if (amount <= 0n) return false
        call.value = amount
      } else if (balance < cost) {
        await this.#topUp(from, balance, cost, fees, head)
        return false
      }
    }
    const attempt = await this.#sign(tx.fromIndex, call, tx.nonce, tx.gas, fees, amount, head)
    this.#store.addAttempt(tx.id, attempt)
    log.warn('交易长时间未上链，加价重发', { txId: tx.id, nonce: tx.nonce, maxFeePerGas: fees.maxFeePerGas, tx: attempt.hash })
    await this.#broadcast(tx, attempt)
    return true
  }

  // ---- 发起归集 ----

  async process(head: number): Promise<void> {
    const due = this.#store.dueEntries(Date.now()).filter((e) => this.#minSweep.has(e.asset))
    if (due.length === 0) return

    const fees = await currentFees(this.#client)
    if (fees.maxFeePerGas > this.#config.maxFeePerGas) {
      this.#alert('网络费用高于 MAX_FEE_GWEI，暂停归集', { maxFeePerGas: fees.maxFeePerGas })
      return
    }

    const busy = new Set(this.#store.txs('pending').map((t) => t.fromIndex))
    const addresses = new Map(this.#store.addresses().map((a) => [a.index, a]))
    for (const [index, entries] of Map.groupBy(due, (e) => e.addressIndex)) {
      if (busy.has(index)) continue
      // 代币先走，原生币最后：先把地址上已有的原生币用作代币归集的 gas
      entries.sort((a, b) => Number(a.asset === 'native') - Number(b.asset === 'native'))
      for (const entry of entries) {
        try {
          if ((await this.#sweep(addresses.get(index)!, entry, fees, head)) === 'busy') break
        } catch (err) {
          if (err instanceof SweepRejected) {
            this.#store.backoff(index, entry.asset, Date.now())
            log.error('归集被合约拒绝，退避后重试', { addressIndex: index, asset: entry.asset, attempts: entry.attempts + 1, error: err.message })
            continue
          }
          log.warn('归集失败，稍后重试', { addressIndex: index, asset: entry.asset, error: errorMessage(err) })
          break
        }
      }
    }
  }

  /** busy：该地址已有动作在进行（已发出归集或在等 gas），本轮不再处理它的其他资产。 */
  async #sweep(source: DepositAddress, entry: QueueEntry, fees: Fees, head: number): Promise<'busy' | 'skipped'> {
    const { address, index } = source
    const { asset } = entry
    const at = { blockNumber: BigInt(head) }
    const minimum = this.#minSweep.get(asset)!
    const nativeBalance = await this.#client.getBalance({ address, ...at })
    let amount =
      asset === 'native'
        ? nativeBalance
        : await this.#client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], ...at })
    if (amount < minimum) {
      this.#store.dequeue(index, asset)
      return 'skipped'
    }

    const call = this.#call(asset, this.#config.coldAddress, amount)
    const gas = await this.#simulate(address, asset, call)
    const nonce = await this.#client.getTransactionCount({ address, ...at })
    const cost = await this.#cost(call, nonce, gas, fees)
    if (asset === 'native') {
      amount -= cost
      if (amount < minimum) {
        this.#store.dequeue(index, asset)
        return 'skipped'
      }
      call.value = amount
    } else if (nativeBalance < cost) {
      await this.#topUp(address, nativeBalance, cost, fees, head)
      return 'busy'
    }

    const attempt = await this.#sign(index, call, nonce, gas, fees, amount, head)
    const tx = this.#store.createTx(
      { kind: 'sweep', fromIndex: index, to: this.#config.coldAddress, asset, amount, nonce, gas },
      attempt,
    )
    log.info('发起归集', { txId: tx.id, addressIndex: index, asset, amount, to: tx.to, tx: attempt.hash })
    await this.#broadcast(tx, attempt)
    return 'busy'
  }

  /** 从 gas 站给充值地址补足 gas；已有在途补给时不重复发。 */
  async #topUp(target: Address, balance: bigint, cost: bigint, fees: Fees, head: number): Promise<void> {
    const inFlight = this.#store.txs('pending').filter((t) => t.kind === 'topup')
    if (inFlight.some((t) => t.to === target)) return

    // 多给 50%，避免等待上链期间费用上涨导致二次补给
    const amount = (cost * 3n) / 2n - balance
    const station = this.#wallet.gasStation
    const call: Call = { to: target, value: amount, data: '0x' }
    const at = { blockNumber: BigInt(head) }
    const [stationBalance, chainNonce, gas] = await Promise.all([
      this.#client.getBalance({ address: station, ...at }),
      this.#client.getTransactionCount({ address: station, ...at }),
      this.#estimate(station, { ...call, value: 0n }),
    ])
    const nonce = Math.max(chainNonce, ...inFlight.map((t) => t.nonce + 1))
    const ownCost = await this.#cost(call, nonce, gas, fees)
    // 已上链但未确认的补给会被重复计入，偏保守
    const reserved = inFlight.reduce((sum, t) => sum + t.amount + t.gas * fees.maxFeePerGas, 0n)
    if (stationBalance < reserved + amount + ownCost) {
      this.#alert('gas 站余额不足，请充值', { gasStation: station, balance: stationBalance, needed: reserved + amount + ownCost })
      return
    }

    const attempt = await this.#sign(GAS_STATION_INDEX, call, nonce, gas, fees, amount, head)
    const tx = this.#store.createTx(
      { kind: 'topup', fromIndex: GAS_STATION_INDEX, to: target, asset: 'native', amount, nonce, gas },
      attempt,
    )
    log.info('补 gas', { txId: tx.id, to: target, amount, tx: attempt.hash })
    await this.#broadcast(tx, attempt)
  }

  // ---- 工具 ----

  #address(index: number): Address {
    return index === GAS_STATION_INDEX ? this.#wallet.gasStation : this.#wallet.address(index)
  }

  #call(asset: Asset, recipient: Address, amount: bigint): Call {
    return asset === 'native'
      ? { to: recipient, value: amount, data: '0x' }
      : { to: asset, value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [recipient, amount] }) }
  }

  /** 上链前预演并估算 gas。余额会被 gas 占用，所以原生币用 1 wei 预演。 */
  async #simulate(from: Address, asset: Asset, call: Call): Promise<bigint> {
    try {
      if (asset !== 'native') {
        const { data } = await this.#client.call({ account: from, to: call.to, data: call.data })
        // 有的代币失败时返回 false 而不 revert；USDT 类代币不返回任何数据，视为成功
        if (data !== undefined && data !== '0x' && BigInt(data) === 0n) throw new SweepRejected('transfer 返回 false')
      }
      return await this.#estimate(from, asset === 'native' ? { ...call, value: 1n } : call)
    } catch (err) {
      if (err instanceof SweepRejected || isTransportError(err)) throw err
      throw new SweepRejected(errorMessage(err))
    }
  }

  async #estimate(from: Address, call: Call): Promise<bigint> {
    const gas = await this.#client.estimateGas({ account: from, ...call })
    return gas === 21_000n ? gas : (gas * 12n) / 10n
  }

  /** 发送该交易需要预留的最大原生币费用（不含 value）。 */
  async #cost(call: Call, nonce: number, gas: bigint, fees: Fees): Promise<bigint> {
    const execution = gas * fees.maxFeePerGas
    if (!this.#opStack) return execution
    return execution + (await opStackFee(this.#client, { chainId: this.#config.chainId, nonce, gas, ...call, ...fees }))
  }

  async #sign(
    fromIndex: number,
    call: Call,
    nonce: number,
    gas: bigint,
    fees: Fees,
    amount: bigint,
    snapshotBlock: number,
  ): Promise<Attempt> {
    const raw = await this.#wallet
      .account(fromIndex)
      .signTransaction({ type: 'eip1559', chainId: this.#config.chainId, nonce, gas, ...call, ...fees })
    return { hash: keccak256(raw), raw, amount, ...fees, snapshotBlock, createdAt: Date.now() }
  }

  /** 广播失败不影响状态：交易已落盘，下一轮 track 会重播同一份签名。 */
  async #broadcast(tx: OutgoingTx, attempt: Attempt): Promise<void> {
    try {
      await this.#client.sendRawTransaction({ serializedTransaction: attempt.raw })
    } catch (err) {
      const message = errorMessage(err)
      if (/already known|already imported|known transaction|nonce too low/i.test(message)) return
      log.warn('广播失败，稍后重试', { txId: tx.id, tx: attempt.hash, error: message })
    }
  }

  #alert(msg: string, fields: Record<string, unknown>): void {
    if (Date.now() - this.#lastAlert < ALERT_INTERVAL_MS) return
    this.#lastAlert = Date.now()
    log.error(msg, fields)
  }
}

function max(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}
