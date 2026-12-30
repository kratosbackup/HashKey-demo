import {
  decodeFunctionData,
  encodeFunctionData,
  numberToHex,
  parseEventLogs,
  parseTransaction,
  TransactionReceiptNotFoundError,
  type Address,
  type Hash,
  type Hex,
  type Log,
  type TransactionReceipt,
} from 'viem'
import {
  eip3009Abi, erc20Abi, eventsFrom, finalHeight, isCanonical, isContractFault, isTransportError, mapLimit, pinnedTo, receiptRollupFee, requiredBalance,
  type Client,
} from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { Rejection, type Settlement } from '../shared/protocol.ts'
import { isSelfCancelSignature } from '../shared/self-cancel.ts'
import type { Clock } from './clock.ts'
import { transfersIn, type Flows, type Transfer } from './flows.ts'
import type { Keystore } from './keystore.ts'
import type { Policy } from './policy.ts'
import type { FaultKind, Operation, Signature, SignerStore } from './store.ts'

/** 重放后每次只读查询的固定 gas：互不挤占，也不受原区块剩余 gas 影响。 */
const PROBE_GAS = 200_000n
/** 重放时临时放置探针转发器的地址，链上没有代码。 */
const PROBE_ADDRESS: Address = '0x9b1e7a3c5d2f48604b8ea17c93d05f6e2c4a81b7'
/** 把收到的调用原样用 STATICCALL 转给代币并返回结果：代币的只读方法无法写存储，也就不能在几次探针之间传话。 */
const probeCode = (token: Address): Hex => `0x365f5f375f5f365f73${lower(token).slice(2)}5afa3d5f5f3e6029573d5ffd5b3d5ff3`
/** 一笔外部 Multicall 里授权去向的搜索上限；真实交易只需几步，超出时按未到账处理。 */
const MAX_ALLOCATION_STEPS = 10_000

export interface SettlerDeps {
  client: Client
  store: SignerStore
  policy: Policy
  keys: Keystore
  clock: Clock
  flows: Flows
  destination: () => Promise<{ address: Address } | null>
  fault: (asset: Address, kind: FaultKind, index: number, operationId: string) => Promise<void>
}

/** 代币合约自身的只读方法故障（区别于节点错误）。任何结算出口遇到它都立即熔断。 */
class TokenFault extends Error {
  constructor(cause: unknown) {
    super(errorMessage(cause), { cause })
  }
}

interface Auth { authorizer: Address; nonce: Hex }

/** 要在一笔交易前后观测的代币状态；sender 是被核对的充值地址。 */
interface Probes { sender: Address; owners: Address[]; auths: Auth[] }

interface Snapshot {
  owner: string
  /** 充值地址（owner）的余额单列：历史状态可能已被节点裁剪，也可能被代币故意做成不可读，两者含义完全不同。 */
  sender: bigint | 'pruned' | 'fault'
  balances: Map<string, bigint>
  used: Map<string, boolean>
}

/** before、after 是单笔交易前后的状态，多数靠重放得出；start、end 是区块两端的真实状态。 */
interface Observed { before: Snapshot; after: Snapshot; start: Snapshot; end: Snapshot }

/** 已核实到账的一次交付。 */
interface Delivery {
  sig: Signature
  receipt: TransactionReceipt
  /** 充值地址在这笔交易里被扣的是否超过授权额（余额被代币做成不可读也算）；null 表示历史状态已被裁剪，需改用签发基准核对。 */
  overdebited: boolean | null
}

type FullBlock = Awaited<ReturnType<typeof fullBlock>>

const lower = (a: string): string => a.toLowerCase()
const authKey = (a: Auth): string => `${lower(a.authorizer)}:${lower(a.nonce)}`

export function sameAddress(a: Address | null | undefined, b: Address): boolean {
  return a != null && lower(a) === lower(b)
}

export function authorizationUsed(client: Client, token: Address, from: Address, nonce: Hex, blockNumber?: bigint): Promise<boolean> {
  return client.readContract({
    address: token, abi: eip3009Abi, functionName: 'authorizationState', args: [from, nonce],
    ...(blockNumber === undefined ? {} : { blockNumber }),
  })
}

/** 只有节点明确回答「该块没有代码」才算未部署；读取失败留给后续余额查询分类。 */
async function undeployed(client: Client, token: Address, blockNumber: bigint): Promise<boolean> {
  try {
    const code = await client.getCode({ address: token, blockNumber })
    return code === undefined || code === '0x'
  } catch {
    return false
  }
}

/** 交易里 EIP-3009 授权的失效时间；不是该类交易时返回 null。 */
export function authorizationExpiry(raw: Hex): bigint | null {
  const { data } = parseTransaction(raw)
  if (!data || data === '0x') return null
  try {
    const { functionName, args } = decodeFunctionData({ abi: eip3009Abi, data })
    return functionName === 'transferWithAuthorization' ? args[4] : null
  } catch {
    return null
  }
}

const fullBlock = (client: Client, blockHash: Hash) => client.getBlock({ blockHash, includeTransactions: true })
const isLive = (op: Operation): boolean => op.status === 'open' || op.status === 'reorged' || op.status === 'suspended'

/**
 * 结算核验。只回答一个问题：这笔操作在最终主链上到底做了什么。
 *
 * 三条原则：
 * 1. 金额只取自余额与 authorizationState 的真实变化，且精确到单笔交易；日志由代币合约自己写，只用来排除，从不用来加数。
 * 2. 单笔交易前后的状态靠重放得出，恶意代币总能设法认出重放并撒谎；所以还要用区块两端的真实余额做整块守恒，损失上限只依赖后者。
 * 3. 先持久化熔断，再给出结论：结论一落盘，这笔敞口就释放了。
 */
export class Settler {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #policy: Policy
  readonly #keys: Keystore
  readonly #clock: Clock
  readonly #flows: Flows
  readonly #destination: SettlerDeps['destination']
  readonly #fault: SettlerDeps['fault']
  /** 本轮核验所依据的最终区块。它没变，它以下的全部读取就来自同一条链；签名机串行处理请求，所以一次只有一轮。 */
  #anchor!: { number: bigint; hash: Hash }

  constructor(deps: SettlerDeps) {
    this.#client = deps.client
    this.#store = deps.store
    this.#policy = deps.policy
    this.#keys = deps.keys
    this.#clock = deps.clock
    this.#flows = deps.flows
    this.#destination = deps.destination
    // 熔断不可逆：任何故障落盘之前，都要确认它不是重组中途拼接两条分叉的状态造成的假象
    this.#fault = async (...args) => {
      await this.#requireAnchor()
      await deps.fault(...args)
    }
  }

  /** 每次都按当前主链重新判定，不依赖之前的结论：重组会让已结算或已失败的操作重新变成未决。 */
  async settle(op: Operation): Promise<Settlement> {
    const result = await this.#evaluateOnOneChain(op)
    if (result.status === 'pending') {
      if (op.status !== 'open') this.#store.reopen(op)
    } else {
      this.#store.conclude(op.id, result.status, result.status === 'settled' ? result.hash : null, await this.#clock.now())
    }
    return result
  }

  /** 核验途中遇到重组时，读到的状态和报出的错误都不可信：整轮作废，既不结案也不重开任何操作，由调用方原样重试。 */
  async #evaluateOnOneChain(op: Operation): Promise<Settlement> {
    const final = await finalHeight(this.#client, this.#policy.finality)
    if (final < 0) return { status: 'pending' }
    this.#anchor = await this.#client.getBlock({ blockNumber: BigInt(final) })
    try {
      const result = await this.#evaluate(op, this.#store.signatures(op.id), final)
      await this.#requireAnchor()
      return result
    } catch (err) {
      if (await isCanonical(this.#client, this.#anchor)) throw err
      throw new Rejection('BUSY', '结算途中发生重组，本轮核验作废，请稍后重试')
    }
  }

  async #requireAnchor(): Promise<void> {
    if (!(await isCanonical(this.#client, this.#anchor))) throw new Error('结算所依据的最终区块已被重组')
  }

  async #evaluate(op: Operation, signatures: Signature[], final: number): Promise<Settlement> {
    for (const sig of signatures) {
      const receipt = await this.#receipt(sig.hash)
      if (!receipt) continue
      if (Number(receipt.blockNumber) > final) return { status: 'pending' }
      if (receipt.status !== 'success') return this.#undelivered(op, signatures, final, '交易执行失败', { sig, receipt })
      if (this.#isSelfCancel(op, sig)) {
        // 清理交易的目的就是消费 nonce，上链即完成
        if (op.method === 'native.transfer') {
          return { status: 'settled', hash: receipt.transactionHash, blockNumber: Number(receipt.blockNumber), received: '0' }
        }
        return this.#undelivered(op, signatures, final, '已通过自取消交易释放 nonce')
      }
      return this.#delivered(op, sig, receipt, final)
    }

    if (await this.#nonceMined(op)) return this.#undelivered(op, signatures, final, 'nonce 被其他交易占用')

    // relayer 的 nonce 还没被消费，本系统签出的交易就仍可能上链：外部抢跑只触发核查与熔断，
    // 绝不提前结案，否则会提前释放 nonce（INV-6）和 24 小时预算（c >= mine_time）。
    if (op.authNonce) {
      await this.#guarded(op, undefined, async () => {
        if (await this.#authorizationConsumed(op, final)) await this.#authorizationResult(op, signatures, final)
        else await this.#verifySenderConservation(op, final)
      })
    }
    return { status: (await this.#executable(op, signatures)) ? 'pending' : 'suspended' }
  }

  /** 该操作的 nonce 在最终块是否已被消费。没有消费之前，它的任何签名都仍可能上链。 */
  async #nonceMined(op: Operation): Promise<boolean> {
    return (await this.#client.getTransactionCount({ address: op.sender, blockNumber: this.#anchor.number })) > op.nonce
  }

  /** 自己签出的交易执行成功：核对到账，再核对充值地址没有被多扣。 */
  #delivered(op: Operation, sig: Signature, receipt: TransactionReceipt, final: number): Promise<Settlement> {
    const failed = (reason: string): Settlement => ({ status: 'failed', reason, blockNumber: final })
    return this.#guarded(op, failed('结算到账核验遭遇代币合约故障，已立即熔断代币'), async () => {
      const delivery = await this.#match(op, [sig], receipt)
      if (!delivery) {
        await this.#shortfall(op, `not-received:${op.id}`, '交易成功但收款地址没有收到对应金额', { hash: receipt.transactionHash })
        return failed('收款地址没有收到对应金额')
      }
      const settled = await this.#settled(op, delivery)
      await this.#guarded(op, false, () => this.#verifySenderConservation(op, final, delivery))
      return settled
    })
  }

  /** 自己的交易没有交付资金（回滚、自取消、nonce 被占）：EIP-3009 授权仍可能由任何人提交，逐项排除后才释放敞口。 */
  #undelivered(
    op: Operation,
    signatures: Signature[],
    final: number,
    reason: string,
    reverted?: { sig: Signature; receipt: TransactionReceipt },
  ): Promise<Settlement> {
    // 普通 ERC-20 的 nonce 已被消费就再也不能执行，读不到余额也不必继续占着敞口与预算；授权则仍可能被任何人提交
    const onFault: Settlement = op.authNonce
      ? { status: 'suspended' }
      : { status: 'failed', reason: '充值地址余额不可读，已立即熔断代币', blockNumber: final }
    return this.#guarded<Settlement>(op, onFault, async () => {
      const authorized = await this.#authorizationResult(op, signatures, final)
      if (authorized) return authorized
      // 不轻信代币自报的 authorizationState == false
      if (await this.#verifySenderConservation(op, final)) {
        return { status: 'failed', reason: '充值地址余额异常减少，疑似恶意代币静默盗币', blockNumber: final }
      }
      if (reverted) await this.#classifyRevert(op, reverted.sig, reverted.receipt)
      if (await this.#authorizationStillValid(op, signatures, final)) return { status: 'suspended' }
      return { status: 'failed', reason, blockNumber: final }
    })
  }

  /** 结算期的合约故障一律先熔断再返回保守结论，绝不变成 INTERNAL 放行后续提案。 */
  async #guarded<T>(op: Operation, onFault: T, run: () => Promise<T>): Promise<T> {
    try {
      return await run()
    } catch (err) {
      if (!(err instanceof TokenFault)) throw err
      await this.#shortfall(op, `token-unreadable:${op.asset}`, '结算核验遭遇代币合约故障，已立即熔断代币', { error: err.message })
      return onFault
    }
  }

  async #shortfall(op: Operation, key: string, message: string, fields: Record<string, unknown> = {}): Promise<void> {
    if (op.asset !== 'native' && op.method !== 'gas.topUp') await this.#fault(op.asset, 'shortfall', op.index, op.id)
    alert(key, message, { id: op.id, asset: op.asset, index: op.index, ...fields })
  }

  async #settled(op: Operation, { sig, receipt }: Delivery): Promise<Extract<Settlement, { status: 'settled' }>> {
    if (op.method !== 'gas.topUp') {
      const current = await this.#destination()
      if (!sameAddress(current?.address, sig.destination)) {
        alert(`settled-old-destination:${op.id}`, '操作最终结算到了非当前授权的旧冷地址', {
          id: op.id, hash: receipt.transactionHash, destination: sig.destination, currentDestination: current?.address ?? null,
        })
      }
    }
    return { status: 'settled', hash: receipt.transactionHash, blockNumber: Number(receipt.blockNumber), received: sig.amount.toString() }
  }

  // ---- 到账 ----

  /** 候选签名中由这笔交易真实交付的那一份。 */
  async #match(op: Operation, candidates: Signature[], receipt: TransactionReceipt): Promise<Delivery | null> {
    for (const sig of candidates) {
      if (op.asset === 'native' || op.method === 'gas.topUp') {
        if (!this.#isSelfCancel(op, sig) && (await this.#nativeArrived(sig, receipt))) return { sig, receipt, overdebited: false }
      } else if (this.#deliversToken(op, sig) && transferred(receipt.logs, op.asset, this.#from(op), sig)) {
        const delivery = await this.#tokenDelivery(op, op.asset, sig, receipt)
        if (delivery) return delivery
      }
    }
    return null
  }

  /** 原生币余额不受合约控制，整块对账即可：收款地址自己的支出要加回来，同块付给它的其他签名机交易也要计入。 */
  async #nativeArrived(sig: Signature, { blockHash }: TransactionReceipt): Promise<boolean> {
    const target = sig.destination
    const block = await fullBlock(this.#client, blockHash)
    const [was, now] = await Promise.all([block.parentHash, blockHash].map((at) =>
      pinnedTo(this.#client, at).getBalance({ address: target }))) as [bigint, bigint]
    let expected = 0n
    let outflow = 0n
    for (const tx of block.transactions) {
      const signed = this.#store.signatureByHash(tx.hash)
      if (signed && sameAddress(signed.destination, target) && tx.value > 0n) {
        if (tx.hash === sig.hash || (await this.#receipt(tx.hash))?.status === 'success') expected += tx.value
      }
      if (sameAddress(tx.from, target)) {
        const r = (await this.#receipt(tx.hash))!
        outflow += r.gasUsed * r.effectiveGasPrice + receiptRollupFee(r) + (r.status === 'success' ? tx.value : 0n)
      }
    }
    return now - was + outflow >= expected
  }

  /**
   * 核对这一笔交易本身让冷地址增加了多少、让充值地址减少了多少。
   * 外部 Multicall 可以把多份授权塞进同一笔交易，所以还要观测其他未决操作：
   * 凡是在这笔交易里被执行的，都计入冷地址应收，防止用别人的到账掩盖这一笔的短缺。
   * 每份授权最多交付一个地址，但共用授权 nonce 的签名可能写着不同的冷地址；到底付给了谁由 #allocate 找出。
   */
  async #tokenDelivery(op: Operation, token: Address, sig: Signature, receipt: TransactionReceipt): Promise<Delivery | null> {
    const from = this.#from(op)
    const target = sig.destination
    const block = await fullBlock(this.#client, receipt.blockHash)
    const others = this.#store.liveOperations().filter((o) => o.id !== op.id && o.asset === token && o.method !== 'gas.topUp')
    const logged = parseEventLogs({ abi: eip3009Abi, eventName: 'AuthorizationUsed', logs: receipt.logs })
      .filter((l) => sameAddress(l.address, token))
      .map((l): Auth => l.args)
    const siblings = this.#siblings(op, token, [
      ...others.flatMap((o): Auth[] => (o.authNonce ? [{ authorizer: this.#from(o), nonce: o.authNonce }] : [])),
      ...logged,
    ])

    const seen = await this.#observe(token, block, receipt, {
      sender: from,
      owners: [...new Set([target, ...others.map((o) => this.#from(o)), ...siblings.flatMap((s) => s.signatures.map((x) => x.destination))])],
      auths: siblings.map((s) => s.auth),
    })
    if (!seen) return null
    const broken = await this.#unbalanced(token, block, seen)
    if (broken.some((owner) => !sameAddress(owner, from))) {
      alert(`block-unbalanced:${receipt.transactionHash}`, '整块核对：有地址的实际增减与日志和签名对不上，按未到账处理', { token, block: block.number, owners: broken })
      return null
    }
    const gained = (owner: Address) => seen.after.balances.get(lower(owner))! - seen.before.balances.get(lower(owner))!

    const loggedKeys = new Set(logged.map(authKey))
    const executed = siblings.filter(({ auth }) => loggedKeys.has(authKey(auth)))
    // 授权被执行却不发 AuthorizationUsed，只可能是代币在隐藏它
    const flipped = (key: string) => !seen.before.used.get(key) && seen.after.used.get(key)
    if (siblings.some((s) => !executed.includes(s) && flipped(authKey(s.auth)))) return null

    return allocate(executed.map(({ auth, signatures }) => claimsOf(auth.authorizer, signatures, target)), {
      claim: { from, destination: target, amount: sig.amount, log: transferKey(from, target, sig.amount) },
      logs: transferLogs(receipt.logs, token),
      gained,
      accept: (authorized) => {
        let covered = 0n
        for (const owner of new Set(others.map((o) => this.#from(o)))) {
          if (sameAddress(owner, from)) continue
          const unexplained = -gained(owner) - (authorized.get(lower(owner)) ?? 0n)
          if (unexplained <= 0n) continue
          const signed = others.filter((o) => sameAddress(this.#from(o), owner))
            .flatMap((o) => this.#store.signatures(o.id).filter((s) => this.#deliversToken(o, s) && sameAddress(s.destination, target)))
          covered += maxOf(unexplained, largest(signed))
        }
        const excess = broken.length > 0 || overdebited(seen.before.sender, seen.after.sender, authorized.get(lower(from))!)
        return { extra: covered, delivery: { sig, receipt, overdebited: excess } }
      },
    })
  }

  /** 可能与 op 在同一笔交易里执行的其他授权，连同共用该授权 nonce 的全部可交付签名。 */
  #siblings(op: Operation, token: Address, auths: Auth[]) {
    const own = op.authNonce ? authKey({ authorizer: this.#from(op), nonce: op.authNonce }) : null
    const unique = new Map(auths.map((a) => [authKey(a), a]))
    if (own) unique.delete(own)
    return [...unique.values()].flatMap((auth) => {
      const signatures = this.#authorized(token, auth)
      return signatures.length === 0 ? [] : [{ auth, signatures }]
    })
  }

  /** 共用这份授权的全部可交付签名；不是本系统签的授权则为空。 */
  #authorized(token: Address, { authorizer, nonce }: Auth): Signature[] {
    return this.#store.operationsByAuthNonce(token, nonce)
      .filter((o) => sameAddress(this.#from(o), authorizer))
      .flatMap((o) => this.#store.signatures(o.id).filter((s) => this.#deliversToken(o, s)))
  }

  /**
   * 本区块里确实执行了的本系统交付：自己签的交易，或在本区块内由未用变为已用的授权（谁提交的都算），
   * 且同一笔交易里留有与签名逐字段吻合的 Transfer。一笔交易、一份授权各至多算一次；没有执行过的授权不在其列。
   */
  async #deliveries(token: Address, block: FullBlock, logs: Log[], transfers: (Transfer & { hash: Hash })[]): Promise<(Transfer & { authorized: boolean })[]> {
    const found = new Map<string, Transfer & { authorized: boolean }>()
    const match = (key: string, from: Address, hash: Hash, signatures: Signature[], authorized: boolean): void => {
      const sig = signatures.find((s) =>
        transfers.some((t) => t.hash === hash && sameAddress(t.from, from) && sameAddress(t.to, s.destination) && t.value === s.amount))
      if (sig) found.set(key, { from, to: sig.destination, value: sig.amount, authorized })
    }
    for (const { hash } of block.transactions) {
      const own = this.#store.operationByHash(hash)
      if (!own || own.operation.asset !== token || !this.#deliversToken(own.operation, own.signature)) continue
      const { operation: op, signature } = own
      const from = this.#from(op)
      match(op.authNonce ? authKey({ authorizer: from, nonce: op.authNonce }) : hash, from, hash, [signature], op.authNonce !== null)
    }
    for (const { address, args, transactionHash } of parseEventLogs({ abi: eip3009Abi, eventName: 'AuthorizationUsed', logs })) {
      const signatures = sameAddress(address, token) && !found.has(authKey(args)) ? this.#authorized(token, args) : []
      if (signatures.length === 0) continue
      const [was, now] = await Promise.all([block.parentHash, block.hash].map((at) => this.#used(token, args.authorizer, args.nonce, at)))
      if (!was && now) match(authKey(args), args.authorizer, transactionHash, signatures, true)
    }
    return [...found.values()]
  }

  /**
   * 整块守恒，只看区块两端的真实余额：净增 + 本人签名转出 + 本区块执行的授权转出 ≥ 有日志的入账。返回不满足的被观测地址。
   * 本系统的每笔交付都必须留下付给收款地址的日志，所以同一笔入账无论被谁拿来冒充第二笔交付都会露馅；
   * 充值地址同理，被多扣或被别的操作顺手盗走，都会少于它应有的余额。签过授权的地址也不例外：没有执行的授权解释不了任何减少。
   * 其余入账只认有余额佐证的部分（见 Flows），否则一条假日志就能让诚实归集误熔断。
   */
  async #unbalanced(token: Address, block: FullBlock, { start, end }: Observed): Promise<Address[]> {
    const logs = await this.#client.getLogs({ address: token, blockHash: block.hash })
    const transfers = transfersIn(token, logs)
    const deliveries = await this.#deliveries(token, block, logs, transfers)
    const total = (list: Transfer[]) => list.reduce((sum, t) => sum + t.value, 0n)
    const broken: Address[] = []
    for (const owner of new Set([start.owner, ...start.balances.keys()]) as Set<Address>) {
      const [was, now] = [balanceIn(start, owner), balanceIn(end, owner)]
      // 被裁剪的历史改由签发基准核对，不可读的余额已按多扣处理
      if (typeof was !== 'bigint' || typeof now !== 'bigint') continue
      const spent = block.transactions.filter((tx) => sameAddress(tx.from, owner)).reduce((sum, tx) =>
        sum + minOf(signedTransfer(tx, token), total(transfers.filter((t) => t.hash === tx.hash && sameAddress(t.from, owner)))), 0n)
        + total(deliveries.filter((d) => d.authorized && sameAddress(d.from, owner)))
      const gained = now - was + spent
      if (gained < total(transfers.filter((t) => sameAddress(t.to, owner)))
        && gained < (await this.#flows.proven(token, owner, block, transfers, deliveries))) broken.push(owner)
    }
    return broken
  }

  // ---- 单笔交易的状态变化 ----

  /**
   * 取得一笔交易执行前后的真实代币状态；无法可靠取得时返回 null（调用方按未到账处理）。
   * - 区块里只有这一笔交易：父区块与本区块的状态就是它的前后状态；
   * - 否则在父区块上按原顺序重放，只有整块重放与真实收据、真实区块末状态完全一致才采信；
   * - 节点无法重放，或区块与父区块同秒而无法忠实重放时，仅当区块里没有其他交易碰过该代币，才退回整块对账。
   */
  async #observe(
    token: Address, block: FullBlock, receipt: TransactionReceipt, probes: Probes,
  ): Promise<Observed | null> {
    if (block.transactions.length > 1) {
      const replayed = await this.#replayAround(token, block, receipt.transactionIndex, probes)
      if (replayed === 'diverged') {
        alert(`replay-diverged:${receipt.transactionHash}`, '区块重放结果与链上真实结果不一致，按未到账处理', { token, block: block.number })
        return null
      }
      if (replayed !== 'unavailable') return replayed
      if (await this.#tokenContested(token, block, receipt, probes)) {
        alert(`replay-unavailable:${receipt.transactionHash}`, '区块内有其他交易涉及该代币但无法忠实重放，按未到账处理', { token, block: block.number })
        return null
      }
    }
    const [before, after] = await Promise.all([
      this.#readState(token, probes, block.parentHash, true),
      this.#readState(token, probes, block.hash),
    ])
    return { before, after, start: before, end: after }
  }

  /** 区块内除这笔交易外，是否还有交易由被观测地址发起、直接调用该代币或产生过它的日志。 */
  async #tokenContested(token: Address, block: FullBlock, receipt: TransactionReceipt, { sender, owners }: Probes): Promise<boolean> {
    const others = block.transactions.filter((tx) => tx.hash !== receipt.transactionHash)
    if (others.some((tx) => sameAddress(tx.to, token) || [sender, ...owners].some((o) => sameAddress(tx.from, o)))) return true
    const logs = await this.#client.getLogs({ address: token, blockHash: receipt.blockHash })
    return logs.some((l) => l.transactionHash !== receipt.transactionHash)
  }

  async #replayAround(
    token: Address, block: FullBlock, index: number, probes: Probes,
  ): Promise<Observed | 'diverged' | 'unavailable'> {
    const [parent, blobBaseFee, receipts] = await Promise.all([
      this.#client.getBlock({ blockHash: block.parentHash }),
      this.#blobBaseFee(block),
      mapLimit(block.transactions, 8, async (tx) => (await this.#receipt(tx.hash))!),
    ])
    // 每次只在末尾读余额：探针若插在交易之间，恶意代币的 balanceOf 可以借机改写状态，让重放与真实执行分叉
    const upTo = (count: number) => this.#replay(token, block, { parentTime: parent.timestamp, blobBaseFee }, receipts.slice(0, count), probes)
    try {
      const [start, before, after, replayed, end] = await Promise.all([
        this.#readState(token, { ...probes, auths: [] }, block.parentHash, true),
        upTo(index), upTo(index + 1), upTo(block.transactions.length), this.#readState(token, probes, block.hash),
      ])
      if (!before || !after || !replayed || !sameSnapshot(replayed, end)) {
        // 时间戳被迫改过的重放本来就可能分叉，不能归咎于代币
        return block.timestamp > parent.timestamp ? 'diverged' : 'unavailable'
      }
      return { before, after, start, end }
    } catch (err) {
      if (err instanceof TokenFault || isTransportError(err)) throw err
      log.warn('节点无法重放历史区块', { block: block.number, error: errorMessage(err) })
      return 'unavailable'
    }
  }

  /**
   * 该区块的 blob base fee。换算系数随硬分叉变化，所以问节点而不自己算；
   * 未启用 blob 的链，或节点答不上来时为 null，由重放节点自行推导。
   */
  async #blobBaseFee(block: FullBlock): Promise<bigint | null> {
    if (block.excessBlobGas == null) return null
    try {
      const history = await this.#client.request({ method: 'eth_feeHistory', params: ['0x1', numberToHex(block.number), []] }) as { baseFeePerBlobGas?: Hex[] }
      return history.baseFeePerBlobGas?.[0] ? BigInt(history.baseFeePerBlobGas[0]) : null
    } catch (err) {
      if (isTransportError(err)) throw err
      return null
    }
  }

  /** 在父区块上重放前 receipts.length 笔交易后读取状态；任何一笔与真实收据不同则返回 null。 */
  async #replay(
    token: Address, block: FullBlock, { parentTime, blobBaseFee }: { parentTime: bigint; blobBaseFee: bigint | null },
    receipts: TransactionReceipt[], probes: Probes,
  ): Promise<Snapshot | null> {
    const reads = [
      ...[probes.sender, ...probes.owners].map((owner) => encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [owner] })),
      ...probes.auths.map((a) => encodeFunctionData({ abi: eip3009Abi, functionName: 'authorizationState', args: [a.authorizer, a.nonce] })),
    ]
    // 重放接口要求时间戳严格递增；同一秒内连续出块的链（Anvil 与部分 L2）上只能取允许的最小值
    const time = maxOf(block.timestamp, parentTime + 1n)
    const fees = {
      ...(block.baseFeePerGas === null ? {} : { baseFeePerGas: block.baseFeePerGas }),
      ...(blobBaseFee === null ? {} : { blobBaseFee }),
    }
    // 只读查询单独放在下一块：接近满的区块没有余下的 gas 给它们，而改大原区块的上限又会让代币识别出重放。
    // 下一块沿用原区块的上限与 base fee：随查询条数变化的环境量会告诉代币正在结算哪一笔
    const [executed, probed] = await pinnedTo(this.#client, block.parentHash).simulateBlocks({
      blocks: [{
        blockOverrides: {
          number: block.number,
          time,
          feeRecipient: block.miner,
          gasLimit: block.gasLimit,
          prevRandao: BigInt(block.mixHash),
          ...fees,
        },
        calls: block.transactions.slice(0, receipts.length).map(replayCall) as { to: Address; data: Hex }[],
      }, {
        blockOverrides: { number: block.number + 1n, time: time + 1n, gasLimit: block.gasLimit, ...fees },
        stateOverrides: [{ address: PROBE_ADDRESS, code: probeCode(token) }],
        calls: reads.map((data) => ({ to: PROBE_ADDRESS, data, gas: PROBE_GAS })),
      }],
    })
    const calls = executed!.calls as { status: string; gasUsed: bigint; logs?: Log[] }[]
    const faithful = receipts.every((real, i) => {
      const call = calls[i]!
      return call.status === (real.status === 'success' ? 'success' : 'failure')
        && call.gasUsed === real.gasUsed
        && sameLogs(call.logs ?? [], real.logs)
    })
    if (!faithful) return null
    const [sender, ...words] = probed!.calls.map(({ status, data }) =>
      status === 'success' && /^0x[0-9a-f]{64}$/i.test(data) ? BigInt(data) : null)
    const flags = words.slice(probes.owners.length)
    if (words.includes(null) || flags.some((w) => w! > 1n)) throw new TokenFault(new Error('代币只读方法在重放中失败或返回异常数据'))
    return {
      owner: lower(probes.sender),
      sender: sender ?? 'fault',
      balances: new Map(probes.owners.map((o, i) => [lower(o), words[i]!])),
      used: new Map(probes.auths.map((a, i) => [authKey(a), flags[i] === 1n])),
    }
  }

  async #readState(token: Address, { sender, owners, auths }: Probes, at: Hash, mayBePruned = false): Promise<Snapshot> {
    const [senderBalance, balances, used] = await Promise.all([
      this.#balance(token, sender, at).catch((err: unknown) => {
        if (err instanceof TokenFault) return 'fault' as const
        if (mayBePruned && !isTransportError(err)) return 'pruned' as const
        throw err
      }),
      Promise.all(owners.map(async (owner) => [lower(owner), await this.#balance(token, owner, at)] as const)),
      Promise.all(auths.map(async (a) => [authKey(a), await this.#used(token, a.authorizer, a.nonce, at)] as const)),
    ])
    return { owner: lower(sender), sender: senderBalance, balances: new Map(balances), used: new Map(used) }
  }

  // ---- 充值地址守恒 ----

  /** 充值地址被扣的是否超过本系统授权并核实交付的数额；超出则立即熔断。两种代币方法共用。 */
  async #verifySenderConservation(op: Operation, final: number, delivery?: Delivery): Promise<boolean> {
    if (op.asset === 'native' || op.method === 'gas.topUp') return false
    // 没有交付就必须证明本金还在，不论哪种方法；已交付的普通 ERC-20 只会在自己的交易里被扣，当场已核对过，
    // 除非那时的状态已被裁剪；授权则可能由任何人在任何区块执行，必须看完整区间
    let bad = delivery?.overdebited === true
    if (!bad && (!delivery || op.authNonce)) bad = await this.#drainedSinceSigning(op, op.asset, final, delivery)
    else if (!bad && delivery?.overdebited === null) {
      bad = await this.#drainedSinceSigning(op, op.asset, Number(delivery.receipt.blockNumber), delivery)
    }
    if (bad) {
      await this.#shortfall(op, `sender-overdebit:${op.id}`, '充值地址余额不可读或减少超过已核实的授权转出额，疑似恶意代币，已立即熔断', {
        hash: delivery?.receipt.transactionHash,
      })
    }
    return bad
  }

  /** 从签发基准到 upTo 区块：期初余额 + 入账 − 已核实交付，必须不大于期末余额。入账先按日志全额计，对不上再只认有余额佐证的部分。 */
  async #drainedSinceSigning(op: Operation, token: Address, upTo: number, delivery?: Delivery): Promise<boolean> {
    const from = this.#from(op)
    const base = await this.#baseline(op, token, upTo)
    const now = await this.#balance(token, from, BigInt(upTo))
    if (upTo <= base.block) return now < base.balance
    const [{ incoming, outgoing, credited }, authorizations] = await Promise.all([
      this.#flows.between(token, from, base.block, upTo),
      op.authNonce
        ? this.#client.getContractEvents({
            address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: from },
            fromBlock: BigInt(base.block + 1), toBlock: BigInt(upTo), strict: true,
          })
        : [],
    ])
    // 核实过的交付最多抵掉同一笔交易里有日志的转出：签发时已按日志全额扣过，抵得更多就等于放过一笔盗币
    let explained = 0n
    const explain = ({ sig, receipt }: Delivery) => {
      const used = minOf(sig.amount, outgoing.get(receipt.transactionHash) ?? 0n)
      add(outgoing, receipt.transactionHash, -used)
      explained += used
    }
    if (delivery) explain(delivery)
    const counted = new Set<Hex>(delivery && op.authNonce ? [op.authNonce] : [])
    for (const other of this.#store.operationsForAccount(op.index, token, op.id)) {
      if (other.method === 'gas.topUp' || (other.authNonce && counted.has(other.authNonce))) continue
      const signatures = this.#store.signatures(other.id)
      const event = authorizations.find((e) => e.args.nonce === other.authNonce)
      for (const hash of new Set([...signatures.map((s) => s.hash), ...(event ? [event.transactionHash] : [])])) {
        if (!outgoing.has(hash)) continue
        const receipt = await this.#receipt(hash)
        if (receipt?.status !== 'success') continue
        const delivered = await this.#match(other, signatures, receipt)
        if (!delivered) continue
        explain(delivered)
        if (other.authNonce) counted.add(other.authNonce)
        break
      }
    }
    const short = (received: bigint) => now + explained < base.balance + received
    return short(incoming) && short(await credited())
  }

  /**
   * 守恒核对的期初余额。签发时所在的区块若已不在主链（或高于核对区间），落盘的余额属于被孤立的分叉，
   * 必须退回签发时就已终结的区块：未终结的重组可以远深于 confirmations，退得不够会把盗币之后的余额当成期初。
   * 链上读不到历史时改用签发时落盘的同高度余额；没有可用的落盘值则保留原始错误，由 #view 区分合约故障与节点裁剪。
   */
  async #baseline(op: Operation, token: Address, upTo: number): Promise<{ block: number; balance: bigint }> {
    const from = this.#from(op)
    const reorged = upTo < op.startBlock
      || !op.startBlockHash
      || lower((await this.#client.getBlock({ blockNumber: BigInt(op.startBlock) })).hash) !== lower(op.startBlockHash)
    const recorded = reorged
      ? { block: op.startFinalBlock ?? Math.max(0, op.startBlock - this.#policy.finality.confirmations), balance: op.finalBalance }
      : { block: op.startBlock, balance: op.sourceBalance < op.amount ? null : op.sourceBalance }
    const block = Math.min(recorded.block, upTo)
    if (await undeployed(this.#client, token, BigInt(block))) return { block, balance: 0n }
    try {
      return { block, balance: await this.#balance(token, from, BigInt(block)) }
    } catch (err) {
      if (err instanceof TokenFault || isTransportError(err) || recorded.balance === null || block !== recorded.block) throw err
      return { block, balance: recorded.balance }
    }
  }

  // ---- 回滚归因 ----

  /** 预演通过却在链上回滚，归因于代币；授权过期，或执行那一刻充值尚未到账（浅重组撤回或重排），则不是代币的错。 */
  async #classifyRevert(op: Operation, sig: Signature, receipt: TransactionReceipt): Promise<void> {
    if (op.asset === 'native' || op.method === 'gas.topUp') return
    const expiry = op.authNonce ? authorizationExpiry(sig.raw) : null
    const { timestamp } = await this.#client.getBlock({ blockHash: receipt.blockHash })
    if (expiry !== null && timestamp >= expiry) return
    if (await this.#unfundedAtExecution(op, op.asset, receipt)) return
    await this.#fault(op.asset, 'revert', op.index, op.id)
  }

  async #unfundedAtExecution(op: Operation, token: Address, receipt: TransactionReceipt): Promise<boolean> {
    const from = this.#from(op)
    try {
      const block = await fullBlock(this.#client, receipt.blockHash)
      const had = (await this.#observe(token, block, receipt, { sender: from, owners: [], auths: [] }))?.before.sender ?? 'pruned'
      if (had === 'fault') return false
      if (had !== 'pruned') return had < op.amount
      // 无法还原执行时刻：区块两端任一余额不足，都说明充值在这段时间内变动过
      const ends = await Promise.all([block.parentHash, block.hash].map((at) =>
        this.#balance(token, from, at).catch((err: unknown) => {
          if (err instanceof TokenFault || isTransportError(err)) throw err
          return null
        })))
      return ends.some((balance) => balance !== null && balance < op.amount)
    } catch (err) {
      if (err instanceof TokenFault) return false
      throw err
    }
  }

  // ---- EIP-3009 授权 ----

  /** final 与 latest 两个高度都查，消除按区块高度撒谎的代币制造的视差。 */
  async #authorizationConsumed(op: Operation, final: number): Promise<{ atFinal: boolean } | null> {
    if (!op.authNonce || op.asset === 'native') return null
    const from = this.#from(op)
    const [atFinal, atLatest] = await Promise.all([
      this.#used(op.asset, from, op.authNonce, BigInt(final)),
      this.#used(op.asset, from, op.authNonce),
    ])
    return atFinal || atLatest ? { atFinal } : null
  }

  /** 授权若已被用掉，按那笔交易核实到账；没有用掉返回 null。 */
  async #authorizationResult(op: Operation, signatures: Signature[], final: number): Promise<Settlement | null> {
    const consumed = await this.#authorizationConsumed(op, final)
    if (!consumed || !op.authNonce || op.asset === 'native') return null
    const token = op.asset
    const failed = (reason: string): Settlement => ({ status: 'failed', reason, blockNumber: final })
    const [event] = await this.#client.getContractEvents({
      address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: this.#from(op), nonce: op.authNonce },
      fromBlock: eventsFrom(op.startBlock, BigInt(final)), toBlock: BigInt(final),
    })
    if (!event) {
      if (!consumed.atFinal) return { status: 'pending' }
      await this.#shortfall(op, `missing-auth-event:${op.id}`, '授权在最终块已消费但缺少 AuthorizationUsed 事件，已立即熔断代币', { authNonce: op.authNonce })
      return failed('授权在最终块已消费但缺少 AuthorizationUsed 事件，无法核实到账')
    }

    // 授权确已在链上执行，之后的合约故障不能再落入 suspended
    return this.#guarded<Settlement>(op, failed('已消费授权的到账/余额核验遭遇代币合约故障，已立即熔断代币'), async () => {
      const claimed = failed('授权已由其他操作结算')
      // 重组后新旧操作可能共用一个授权 nonce，同一份授权只能归属其中一个
      if (this.#store.claimedAuthorizationByOther(op.id, token, op.authNonce!, event.transactionHash)) {
        await this.#verifySenderConservation(op, final)
        return claimed
      }
      const receipt = (await this.#receipt(event.transactionHash))!
      const own = await this.#match(op, signatures, receipt)
      if (own) {
        const settled = await this.#settled(op, own)
        await this.#verifySenderConservation(op, final, own)
        return settled
      }
      // 上链的可能是兄弟操作的旧冷地址或旧金额版本：把结算归给它，不误熔断诚实代币
      const rank = (o: Operation) => (o.status === 'settled' ? 0 : isLive(o) ? 1 : 2)
      const siblings = this.#store.operationsByAuthNonce(token, op.authNonce!)
        .filter((o) => o.id !== op.id && o.index === op.index)
        .sort((a, b) => rank(a) - rank(b))
      for (const other of siblings) {
        const delivery = await this.#match(other, this.#store.signatures(other.id), receipt)
        if (!delivery) continue
        await this.#settled(other, delivery)
        await this.#verifySenderConservation(other, final, delivery)
        await this.#verifySenderConservation(op, final)
        const mined = await this.#nonceMined(other)
        await this.#requireAnchor()
        // 与主路径同一条规则：nonce 未被消费就保持未决，继续占住 nonce 与 24 小时预算，并允许自取消
        if (!mined) this.#store.reopen(other)
        else if (other.status !== 'settled') this.#store.conclude(other.id, 'settled', receipt.transactionHash, await this.#clock.now())
        return claimed
      }
      await this.#shortfall(op, `not-received:${op.id}`, '交易成功但收款地址没有收到对应金额', { hash: receipt.transactionHash })
      return failed('收款地址没有收到对应金额')
    })
  }

  /** 尚未证实交付的授权在 validBefore 之前谁都能提交，绝不释放敞口。 */
  async #authorizationStillValid(op: Operation, signatures: Signature[], final: number): Promise<boolean> {
    if (!op.authNonce || op.asset === 'native') return false
    if (await this.#used(op.asset, this.#from(op), op.authNonce, BigInt(final))) {
      await this.#shortfall(op, `auth-state-discrepancy:${op.id}`, '授权状态前后不一致且未证实到账，已立即熔断代币并保持敞口锁定', { authNonce: op.authNonce })
      return true
    }
    const expiry = signatures.reduce((latest, s) => maxOf(latest, authorizationExpiry(s.raw) ?? 0n), 0n)
    const { timestamp } = await this.#client.getBlock({ blockNumber: BigInt(final) })
    return timestamp < expiry
  }

  // ---- 其他 ----

  /**
   * 充值地址自己付款的交易，在充值被重组带走后可能永远无法上链；排在它前面的挂起操作若还空着 nonce，它同样上不了链。
   * 放弃等待是安全的：敞口与预算照旧占用，地址空出来填补空洞，空洞填上后它会重新变回未决。
   */
  async #executable(op: Operation, signatures: Signature[]): Promise<boolean> {
    if (op.sender === this.#keys.relayer.address) return true
    const mined = await this.#client.getTransactionCount({ address: op.sender })
    if (mined > op.nonce) return true
    if (this.#store.liveOperations().some((o) => o.status === 'suspended' && o.sender === op.sender && o.nonce >= mined && o.nonce < op.nonce)) return false
    const balance = await this.#client.getBalance({ address: op.sender })
    const needed = await Promise.all(signatures.map((s) => requiredBalance(this.#client, s.raw)))
    const affordable = signatures.filter((_, i) => balance >= needed[i]!)
    if (affordable.length === 0) return false
    // 自取消不依赖代币余额
    if (affordable.some((s) => this.#isSelfCancel(op, s))) return true
    if (op.method !== 'erc20.transfer' || op.asset === 'native') return true
    const tokens = await this.#client.readContract({
      address: op.asset, abi: erc20Abi, functionName: 'balanceOf', args: [op.sender],
    }).catch(() => null)
    return tokens === null || tokens >= op.amount
  }

  #from(op: Operation): Address {
    return this.#keys.depositAddress(op.index)
  }

  #isSelfCancel(op: Operation, sig: Signature): boolean {
    return isSelfCancelSignature(sig, op.sender)
  }

  /** 真正会转出代币的签名；自取消和零额签名永远不能证明到账。 */
  #deliversToken(op: Operation, sig: Signature): boolean {
    return sig.amount > 0n && !this.#isSelfCancel(op, sig)
  }

  #balance(token: Address, owner: Address, at: bigint | Hash): Promise<bigint> {
    return this.#view(token, at, (chain, blockNumber) => chain.readContract({
      address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner], ...(blockNumber === undefined ? {} : { blockNumber }),
    }))
  }

  #used(token: Address, from: Address, nonce: Hex, at?: bigint | Hash): Promise<boolean> {
    return this.#view(token, at, (chain, blockNumber) => authorizationUsed(chain, token, from, nonce, blockNumber))
  }

  /** 所有结算期的代币只读调用都经过这里：确属合约故障时转成 TokenFault，节点错误原样抛出等待重试。 */
  async #view<T>(token: Address, at: bigint | Hash | undefined, read: (chain: Client, blockNumber?: bigint) => Promise<T>): Promise<T> {
    const [chain, blockNumber] = typeof at === 'string' ? [pinnedTo(this.#client, at), undefined] : [this.#client, at]
    try {
      return await read(chain, blockNumber)
    } catch (err) {
      if (await isContractFault(chain, token, err, blockNumber)) throw new TokenFault(err)
      throw err
    }
  }

  async #receipt(hash: Hash): Promise<TransactionReceipt | null> {
    try {
      return await this.#client.getTransactionReceipt({ hash })
    } catch (err) {
      if (err instanceof TransactionReceiptNotFoundError) return null
      throw err
    }
  }
}

/** 收据里有没有与签名逐字段吻合的 Transfer。这是到账的必要条件，从不作为充分条件。 */
function transferred(logs: TransactionReceipt['logs'], token: Address, from: Address, sig: Signature): boolean {
  return parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs }).some((l) =>
    sameAddress(l.address, token) && sameAddress(l.args.from, from) && sameAddress(l.args.to, sig.destination) && l.args.value === sig.amount)
}

/** 发送者签名直接调用代币 transfer 的数额，其余一律为 0：转出是否合法只认签过名的 calldata，不认代币自己写的日志。 */
function signedTransfer(tx: FullBlock['transactions'][number], token: Address): bigint {
  if (!sameAddress(tx.to, token)) return 0n
  try {
    const { functionName, args } = decodeFunctionData({ abi: erc20Abi, data: tx.input })
    return functionName === 'transfer' ? args[1] : 0n
  } catch {
    return 0n
  }
}

/** 一份授权的可能去向；log 是它必须独占的那条 Transfer 日志，null 表示日志对不上任何签名。 */
interface Claim { from: Address; destination: Address; amount: bigint; log: string | null }

const transferKey = (from: Address, to: Address, value: bigint): string => lower([from, to, value].join())

/** 每种 Transfer 日志各出现几次。 */
function transferLogs(logs: TransactionReceipt['logs'], token: Address): Map<string, bigint> {
  const counts = new Map<string, bigint>()
  for (const { address, args } of parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs })) {
    if (sameAddress(address, token)) add(counts, transferKey(args.from, args.to, args.value), 1n)
  }
  return counts
}

/** 已执行的授权可能付给它签过的任一地址；都说不通时按最大签名额计在 target 头上，过期与否都不能当作没发生。 */
function claimsOf(from: Address, signatures: Signature[], target: Address): Claim[] {
  const named = signatures.map(({ destination, amount }) => ({ from, destination, amount, log: transferKey(from, destination, amount) }))
  return [...new Map(named.map((c) => [c.log, c])).values(), { from, destination: target, amount: largest(signatures), log: null }]
}

/**
 * 给每份已执行的授权选定一个去向，使每条日志至多被认领一次、每个目的地实收都不少于应收。
 * 逐个贪心会因为选错先后而冤枉诚实代币，所以回溯；但凡存在一种说得通的分配就采信，一种都没有才算未到账。
 * 应收只增不减，任何一处超出实收即可剪枝。
 */
function allocate(parties: Claim[][], { claim: own, logs, gained, accept }: {
  claim: Claim
  logs: Map<string, bigint>
  gained: (owner: Address) => bigint
  /** 所有去向选定后，按各充值地址的授权额核对其余扣款；extra 是还要计在 own.destination 头上的应收。 */
  accept: (authorized: Map<string, bigint>) => { extra: bigint; delivery: Delivery }
}): Delivery | null {
  const [owed, authorized, unclaimed] = [new Map<string, bigint>(), new Map<string, bigint>(), new Map(logs)]
  const covers = ({ destination }: Claim, extra = 0n) => gained(destination) >= owed.get(lower(destination))! + extra
  const book = (c: Claim, sign: bigint) => {
    add(owed, lower(c.destination), sign * c.amount)
    add(authorized, lower(c.from), sign * c.amount)
    if (c.log) add(unclaimed, c.log, -sign)
  }
  let steps = MAX_ALLOCATION_STEPS
  const search = (i: number): Delivery | null => {
    if (i === parties.length) {
      const { extra, delivery } = accept(authorized)
      return covers(own, extra) ? delivery : null
    }
    let fallback: Delivery | null = null
    for (const c of parties[i]!) {
      if (steps-- <= 0) break
      if (c.log && !unclaimed.get(c.log)) continue
      book(c, 1n)
      const found = covers(c) ? search(i + 1) : null
      book(c, -1n)
      if (found && found.overdebited !== true) return found
      fallback ??= found
    }
    return fallback
  }
  book(own, 1n)
  return covers(own) ? search(0) : null
}

function add<K extends string>(counts: Map<K, bigint>, key: K, amount: bigint): void {
  counts.set(key, (counts.get(key) ?? 0n) + amount)
}

/** 原样重放一笔已上链的交易：保留发起人、nonce、gas 与真实出价，代币无法靠 tx.gasprice 等环境量识别出重放。 */
function replayCall(tx: FullBlock['transactions'][number]) {
  const { from, to, input: data, value, gas, nonce, accessList } = tx
  return {
    from, to, data, value, gas, nonce,
    ...(accessList ? { accessList } : {}),
    ...(tx.maxFeePerGas == null
      ? { gasPrice: tx.gasPrice }
      : { maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas }),
    ...(tx.blobVersionedHashes ? { blobVersionedHashes: tx.blobVersionedHashes, maxFeePerBlobGas: tx.maxFeePerBlobGas } : {}),
    ...(tx.authorizationList ? { authorizationList: tx.authorizationList } : {}),
  }
}

type LogLike = Pick<Log, 'address' | 'topics' | 'data'>

function sameLogs(a: readonly LogLike[], b: readonly LogLike[]): boolean {
  const text = (l: LogLike) => lower([l.address, ...l.topics, l.data].join())
  return a.length === b.length && a.every((l, i) => text(l) === text(b[i]!))
}

function overdebited(before: Snapshot['sender'], after: Snapshot['sender'], authorized: bigint): boolean | null {
  if (before === 'fault' || after === 'fault') return true
  if (before === 'pruned' || after === 'pruned') return null
  return before - after > authorized
}

const balanceIn = (s: Snapshot, owner: Address): Snapshot['sender'] => s.balances.get(lower(owner)) ?? s.sender

function sameSnapshot(a: Snapshot, b: Snapshot): boolean {
  return a.sender === b.sender && [...a.balances].every(([k, v]) => b.balances.get(k) === v) && [...a.used].every(([k, v]) => b.used.get(k) === v)
}

function largest(signatures: { amount: bigint }[]): bigint {
  return signatures.reduce((m, s) => maxOf(m, s.amount), 0n)
}

function minOf(a: bigint, b: bigint): bigint {
  return a < b ? a : b
}

function maxOf(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}
