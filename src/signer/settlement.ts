import {
  encodeFunctionData,
  numberToHex,
  parseEventLogs,
  TransactionReceiptNotFoundError,
  type Address,
  type Hash,
  type Hex,
  type Log,
  type TransactionReceipt,
} from 'viem'
import {
  authorizationExpiry, eip3009Abi, erc20Abi, eventsFrom, finalHeight, isCanonical, isTransportError, mapLimit, pinnedTo, receiptCost, requiredBalance,
  type Client,
} from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { Rejection, type Settlement } from '../shared/protocol.ts'
import { isSelfCancelSignature } from '../shared/self-cancel.ts'
import { conserved, countLogs, transferKey, type Claim, type Facts, type Party } from './allocation.ts'
import type { Clock } from './clock.ts'
import {
  blockLogKey, deliversToken, deliveryKey, fullBlock, loggedClaims, provenIncome, signedOutflow, sum, total, transfersIn,
  type Executed, type Flows, type FullBlock,
} from './flows.ts'
import type { Keystore } from './keystore.ts'
import type { Policy } from './policy.ts'
import { isLive, type FaultKind, type Operation, type Signature, type SignerStore } from './store.ts'
import { authKey, authorizationUsed, lower, readToken, sameAddress, TokenFault, type Auth } from './token.ts'

/** 重放后每次只读查询的固定 gas：互不挤占，也不受原区块剩余 gas 影响。 */
const PROBE_GAS = 200_000n
/** 重放时临时放置探针转发器的地址，链上没有代码。 */
const PROBE_ADDRESS: Address = '0x9b1e7a3c5d2f48604b8ea17c93d05f6e2c4a81b7'
/** 把收到的调用原样用 STATICCALL 转给代币并返回结果：代币的只读方法无法写存储，也就不能在几次探针之间传话。 */
const probeCode = (token: Address): Hex => `0x365f5f375f5f365f73${lower(token).slice(2)}5afa3d5f5f3e6029573d5ffd5b3d5ff3`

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

/** 内部结算结果：delegated 表示授权已证实交付给共用同一授权的另一笔操作，是未过 validBefore 时唯一允许提前 failed 的例外。 */
type Outcome = Settlement | (Extract<Settlement, { status: 'failed' }> & { delegated: true })

/** 只有节点明确回答「该块没有代码」才算未部署；读取失败留给后续余额查询分类。 */
async function undeployed(client: Client, token: Address, blockNumber: bigint): Promise<boolean> {
  try {
    const code = await client.getCode({ address: token, blockNumber })
    return code === undefined || code === '0x'
  } catch {
    return false
  }
}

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
  #anchor!: { number: bigint; hash: Hash; timestamp: bigint }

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
      if (this.#store.operation(op.id)?.status !== 'open') this.#store.reopen(op)
    } else {
      const settled = result.status === 'settled' ? await this.#receipt(result.hash) : null
      this.#store.conclude(op.id, result.status, settled && { hash: settled.transactionHash, blockHash: settled.blockHash }, await this.#clock.now())
    }
    return result
  }

  /** 核验途中遇到重组时，读到的状态和报出的错误都不可信：整轮作废，既不结案也不重开任何操作，由调用方原样重试。 */
  async #evaluateOnOneChain(op: Operation): Promise<Settlement> {
    const final = await finalHeight(this.#client, this.#policy.finality)
    if (final < 0) return { status: 'pending' }
    this.#anchor = await this.#client.getBlock({ blockNumber: BigInt(final) })
    try {
      const signatures = this.#store.signatures(op.id)
      // 深重组若已把原先结算所依据的交易从主链移除，或把它打包进另一个区块（代币在那里未必做了同样的事），先重开回 LIVE，后续发现的短缺才会重新触发熔断
      if (op.status === 'settled' && op.settledHash) {
        const receipt = await this.#receipt(op.settledHash)
        if (!receipt || Number(receipt.blockNumber) > final || receipt.status !== 'success'
          || (op.settledBlockHash !== null && receipt.blockHash !== op.settledBlockHash)) {
          await this.#requireAnchor()
          this.#store.reopen(op)
          op = this.#store.operation(op.id)!
        }
      }
      const outcome = await this.#evaluate(op, signatures, final)
      await this.#requireAnchor()
      // 凡 EIP-3009 操作未核实到账（且未证实交付给共用同一授权的兄弟操作），在最大已签 validBefore 于终结块过期之前，一律维持 suspended 锁住敞口
      if (outcome.status === 'failed' && !('delegated' in outcome) && !this.#authorizationExpired(op, signatures)) {
        return { status: 'suspended' }
      }
      return outcome.status === 'failed'
        ? { status: 'failed', reason: outcome.reason, blockNumber: outcome.blockNumber }
        : outcome
    } catch (err) {
      if (await isCanonical(this.#client, this.#anchor)) throw err
      throw new Rejection('BUSY', '结算途中发生重组，本轮核验作废，请稍后重试')
    }
  }

  async #requireAnchor(): Promise<void> {
    if (!(await isCanonical(this.#client, this.#anchor))) throw new Error('结算所依据的最终区块已被重组')
  }

  async #evaluate(op: Operation, signatures: Signature[], final: number): Promise<Outcome> {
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
  ): Promise<Outcome> {
    const onFault: Outcome = { status: 'failed', reason: '充值地址余额不可读，已立即熔断代币', blockNumber: final }
    return this.#guarded<Outcome>(op, onFault, async () => {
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
      } else if (deliversToken(op, sig) && transferred(receipt.logs, op.asset, this.#from(op), sig)) {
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
        outflow += receiptCost(r) + (r.status === 'success' ? tx.value : 0n)
      }
    }
    return now - was + outflow >= expected
  }

  /**
   * 核对这一笔交易本身让冷地址增加了多少、让充值地址减少了多少。
   * 外部 Multicall 可以把多份授权塞进同一笔交易，所以还要观测其他未决操作：
   * 凡是在这笔交易里被执行的，都计入冷地址应收，防止用别人的到账掩盖这一笔的短缺。
   * 本区块执行过的其他交付同样要观测，连同它们各自的收款地址：挪用别人的到账来填补这一笔，短缺就出现在那边。
   */
  async #tokenDelivery(op: Operation, token: Address, sig: Signature, receipt: TransactionReceipt): Promise<Delivery | null> {
    const from = this.#from(op)
    const target = sig.destination
    const block = await fullBlock(this.#client, receipt.blockHash)
    const others = this.#store.liveOperations().filter((o) => o.id !== op.id && o.asset === token && o.method !== 'gas.topUp')
    const used = parseEventLogs({ abi: eip3009Abi, eventName: 'AuthorizationUsed', logs: receipt.logs })
      .filter((l) => sameAddress(l.address, token))
      .map((l): Auth => l.args)
    const siblings = this.#siblings(op, token, [
      ...others.flatMap((o): Auth[] => (o.authNonce ? [{ authorizer: this.#from(o), nonce: o.authNonce }] : [])),
      ...used,
    ])
    const usedKeys = new Set(used.map(authKey))
    const ran = siblings.filter(({ auth }) => usedKeys.has(authKey(auth)))
    const transfers = transfersIn(token, receipt.logs)
    const logs = countLogs(transfers.map(transferKey))
    const own: Claim = { from, to: target, value: sig.amount, log: transferKey({ from, to: target, value: sig.amount }) }
    // 日志与任何签名都对不上的，按最大签名额计在 target 头上，不能当作没发生
    const parties: Party[] = [[own], ...ran.map(({ auth: { authorizer }, signatures }): Claim[] => {
      const claims = loggedClaims(authorizer, signatures, block.timestamp, logs, transferKey)
      return claims.length > 0 ? claims : [{ from: authorizer, to: target, value: largest(signatures), log: null }]
    })].map((claims) => ({ authorized: true, claims }))

    const blockLogs = await this.#flows.logs(token, block)
    const executed = await this.#flows.executed(token, block, blockLogs)
    const payers = distinct([...others.map((o) => this.#from(o)), ...executed.map((e) => e.claims[0]!.from), ...ran.map((s) => s.auth.authorizer)])
      .filter((payer) => !sameAddress(payer, from))
    const seen = await this.#observe(token, block, receipt, {
      sender: from,
      owners: distinct([target, ...payers, ...[...executed, ...parties].flatMap((e) => e.claims.map((c) => c.to))]),
      auths: siblings.map((s) => s.auth),
    })
    if (!seen) return null
    // 授权被执行却不发 AuthorizationUsed，只可能是代币在隐藏它
    if (siblings.some((s) => !ran.includes(s) && !seen.before.used.get(authKey(s.auth)) && seen.after.used.get(authKey(s.auth)))) return null

    const whole = await this.#balanced(token, block, seen, {
      logs: blockLogs, payers, executed,
      own: {
        key: deliveryKey(op, from, receipt.transactionHash),
        claims: [{ ...own, log: blockLogKey({ ...own, hash: receipt.transactionHash }) }],
      },
    })
    if (whole === null) {
      alert(`block-unbalanced:${receipt.transactionHash}`, '整块核对：有地址的实际增减与日志和签名对不上，按未到账处理', { token, block: block.number, target })
      return null
    }

    const gained = (owner: string) => seen.after.balances.get(owner)! - seen.before.balances.get(owner)!
    const owed = new Map<string, bigint>()
    for (const payer of payers) {
      const lost = -gained(lower(payer))
      const signed = sum(parties.filter((p) => sameAddress(p.claims[0]!.from, payer)).map((p) => largestOf(p.claims)))
      owed.set(lower(payer), minOf(lost, signed))
      if (lost <= signed) continue
      // 没有签名能解释的扣款，可能正被拿来填补这一笔：计在 target 头上
      const claimable = others.filter((o) => sameAddress(this.#from(o), payer))
        .flatMap((o) => this.#store.signatures(o.id).filter((s) => deliversToken(o, s) && sameAddress(s.destination, target)))
      parties.push({ authorized: false, claims: [{ from: payer, to: target, value: maxOf(lost - signed, largest(claimable)), log: null }] })
    }
    const overdebited = explained(parties, { logs, owed, room: gained }, from, seen.before.sender, seen.after.sender)
    if (overdebited === undefined) return null
    return { sig, receipt, overdebited: worse(whole.overdebited, overdebited) }
  }

  /** 可能与 op 在同一笔交易里执行的其他授权，连同共用该授权 nonce 的全部可交付签名。 */
  #siblings(op: Operation, token: Address, auths: Auth[]) {
    const own = op.authNonce ? authKey({ authorizer: this.#from(op), nonce: op.authNonce }) : null
    const unique = new Map(auths.map((a) => [authKey(a), a]))
    if (own) unique.delete(own)
    return [...unique.values()].flatMap((auth) => {
      const signatures = this.#flows.authorized(token, auth)
      return signatures.length === 0 ? [] : [{ auth, signatures }]
    })
  }

  /**
   * 整块守恒，只看区块两端的真实余额；说不通时为 null，overdebited 见 Delivery。
   * 本系统的每笔交付都必须留下付给收款地址的日志，所以同一笔入账无论被谁拿来冒充第二笔交付都会露馅；
   * 充值地址同理，被多扣或被别的操作顺手盗走，都会少于它应有的余额。签过授权的地址也不例外：没有执行的授权解释不了任何减少。
   * 其余入账只认有余额佐证的部分（见 Flows），否则一条假日志就能让诚实归集误熔断。
   * 收款地址只核对付给它的交付：旧冷地址恰好在同一区块被它的主人搬空，不是代币的错。
   */
  async #balanced(token: Address, block: FullBlock, { start, end }: Observed, { logs, payers, executed, own }: {
    logs: Log[]; payers: Address[]; executed: Executed[]; own: Pick<Executed, 'key' | 'claims'>
  }): Promise<Pick<Delivery, 'overdebited'> | null> {
    const transfers = transfersIn(token, logs)
    const changeOf = this.#flows.changes(token, block)
    const from = start.owner as Address
    // 正在核对的这一笔固定为它所声称的去向。充值地址的减少一律要由这里的交付来解释，不分直接转账还是授权
    const parties = [own, ...executed.filter((e) => e.key !== own.key)].map(({ claims }): Party => ({ authorized: true, claims }))
    /** 余额的净变化；两端有一端读不到时为 null，只有正在核对的充值地址会这样。 */
    const changed = (owner: Address): bigint | null => {
      const [was, now] = [balanceIn(start, owner), balanceIn(end, owner)]
      return typeof was === 'bigint' && typeof now === 'bigint' ? now - was : null
    }
    const incoming = (owner: Address) => total(transfers.filter((t) => sameAddress(t.to, owner)))

    const owed = new Map<string, bigint>()
    for (const payer of [from, ...payers]) {
      const left = changed(payer)
      if (left === null || left >= incoming(payer)) continue
      owed.set(lower(payer), minOf(incoming(payer), sum([...(await provenIncome(payer, transfers, changeOf)).values()])) - left)
    }
    const rooms = new Map<string, { room: bigint; proven: Map<string, bigint> }>()
    for (const cold of distinct(parties.flatMap((p) => p.claims.map((c) => c.to)))) {
      // 冷地址的主人自己签出的转出不是代币的错，加回来再算它的实收
      const left = changed(cold)! + signedOutflow(token, cold, block, transfers, [])
      const claimed = incoming(cold)
      const proven = left >= claimed ? new Map<string, bigint>() : await provenIncome(cold, transfers, changeOf)
      const room = minOf(left, claimed) - sum([...proven.values()])
      // 连已证实的入账都没有收足，就不可能再收到任何交付
      rooms.set(lower(cold), room < 0n ? { room: 0n, proven: new Map() } : { room, proven })
    }
    const facts = {
      logs: countLogs(transfers.map(blockLogKey)), owed,
      room: (to: string) => rooms.get(to)!.room,
      backed: (payer: string, to: string) => rooms.get(to)!.proven.get(payer) ?? 0n,
    }
    const known = changed(from) !== null
    if (known && conserved(parties, facts)) return { overdebited: false }
    owed.delete(lower(from))
    if (!conserved(parties, facts)) return null
    // 其余地址都说得通，只剩充值地址自己：读得到就是多扣；代币让它读不出来也按多扣；只是被节点裁剪，则留给签发基准核对
    return { overdebited: known || start.sender === 'fault' || end.sender === 'fault' ? true : null }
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
   * 该区块的 blob base fee。换算系数随硬分叉变化，所以问节点而不自己算；有的节点对历史区块只答得出最新值或 0，
   * 所以还要确认答的就是这个区块。未启用 blob 的链，或节点答不上来时为 null，由重放节点自行推导。
   */
  async #blobBaseFee(block: FullBlock): Promise<bigint | null> {
    if (block.excessBlobGas == null) return null
    try {
      const history = await this.#client.request({ method: 'eth_feeHistory', params: ['0x1', numberToHex(block.number), []] }) as { oldestBlock?: Hex; baseFeePerBlobGas?: Hex[] }
      const fee = BigInt(history.baseFeePerBlobGas?.[0] ?? 0)
      // 协议规定它至少是 1 wei，0 只可能是节点没有数据
      return fee > 0n && BigInt(history.oldestBlock ?? -1) === block.number ? fee : null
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
    // 结算那一刻读得到的只是交付所在的区块；代币可以在签发之后的任何一块动手，所以两种方法都要核对整段区间
    const bad = delivery?.overdebited === true || await this.#drainedSinceSigning(op, op.asset, final, delivery)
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
   * 链上读不到历史时改用签发时落盘的同高度余额；没有可用的落盘值则保留原始错误，由 readToken 区分合约故障与节点裁剪。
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
  async #authorizationResult(op: Operation, signatures: Signature[], final: number): Promise<Outcome | null> {
    const consumed = await this.#authorizationConsumed(op, final)
    if (!consumed || !op.authNonce || op.asset === 'native') return null
    const token = op.asset
    const failed = (reason: string): Outcome => ({ status: 'failed', reason, blockNumber: final })
    const [event] = await this.#client.getContractEvents({
      address: token, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: this.#from(op), nonce: op.authNonce },
      fromBlock: eventsFrom(op.startBlock, BigInt(final)), toBlock: BigInt(final),
    })
    if (!event) {
      if (!consumed.atFinal) return { status: 'pending' }
      await this.#shortfall(op, `missing-auth-event:${op.id}`, '授权在最终块已消费但缺少 AuthorizationUsed 事件，已立即熔断代币', { authNonce: op.authNonce })
      return failed('授权在最终块已消费但缺少 AuthorizationUsed 事件，无法核实到账')
    }

    return this.#guarded<Outcome>(op, failed('已消费授权的到账/余额核验遭遇代币合约故障，已立即熔断代币'), async () => {
      // 共用授权的另一笔操作未必交付了本操作的那一份：授权在本操作签发之前就已用掉、而它那时已经结案，不过是一笔旧账，
      // 证明不了本操作的签名不会再上链，只能当作未到账，一直锁住敞口直到 validBefore 过期
      const claimed = (other: Operation): Outcome => Number(event.blockNumber) >= op.startBlock || other.concludedAt === null || other.concludedAt > op.openedAt
        ? { status: 'failed', reason: '授权已由其他操作结算', blockNumber: final, delegated: true }
        : failed('授权在本操作签发之前已由一笔旧操作用掉')
      // 另一笔共用同一授权的操作已在这笔主链交易上核实到账：只补查本操作的守恒，不再重复归属
      const otherSettled = this.#store.operationsByAuthNonce(token, op.authNonce!)
        .find((o) => o.id !== op.id && o.status === 'settled' && o.settledHash === event.transactionHash)
      if (otherSettled) {
        await this.#verifySenderConservation(op, final)
        return claimed(otherSettled)
      }
      const receipt = (await this.#receipt(event.transactionHash))!
      // 另一操作直接签出的交易不能归给本操作，交由下面的兄弟循环先核实它自己的交付；外部 Multicall 打包的多笔不同授权则允许各自归属
      const signedByOther = this.#store.operationByHash(event.transactionHash)?.operation.id
      const own = signedByOther && signedByOther !== op.id ? null : await this.#match(op, signatures, receipt)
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
        else if (other.status !== 'settled') this.#store.conclude(other.id, 'settled', { hash: receipt.transactionHash, blockHash: receipt.blockHash }, await this.#clock.now())
        return claimed(other)
      }
      await this.#shortfall(op, `not-received:${op.id}`, '交易成功但收款地址没有收到对应金额', { hash: receipt.transactionHash })
      return failed('收款地址没有收到对应金额')
    })
  }

  /**
   * 该操作的授权是否已在当前主链上被执行、并核实把钱交到了它签给的冷地址（不必终结）。
   * 只有这样才证明它的授权 nonce 确已用掉：代币自报的 authorizationState 与它自己写的日志都可以是假的，余额的真实变化不会。
   */
  async delivered(op: Operation): Promise<boolean> {
    if (!op.authNonce || op.asset === 'native') return false
    const latest = await this.#client.getBlockNumber()
    const events = await this.#client.getContractEvents({
      address: op.asset, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: this.#from(op), nonce: op.authNonce },
      fromBlock: eventsFrom(op.startBlock, latest), toBlock: latest,
    })
    const signatures = this.#store.signatures(op.id)
    for (const { transactionHash } of events) {
      const receipt = await this.#receipt(transactionHash)
      if (receipt?.status !== 'success') continue
      const delivery = await this.#match(op, signatures, receipt).catch((err: unknown) => {
        if (err instanceof TokenFault) return null
        throw err
      })
      if (delivery) return true
    }
    return false
  }

  /** 该操作签出的全部 EIP-3009 授权在最终块是否都已过 validBefore。 */
  #authorizationExpired(op: Operation, signatures: Signature[]): boolean {
    if (!op.authNonce || op.asset === 'native') return true
    const expiry = signatures.reduce((latest, s) => maxOf(latest, authorizationExpiry(s.raw) ?? 0n), 0n)
    return this.#anchor.timestamp >= expiry
  }

  /** 尚未证实交付的授权在 validBefore 之前谁都能提交，绝不释放敞口。 */
  async #authorizationStillValid(op: Operation, signatures: Signature[], final: number): Promise<boolean> {
    if (!op.authNonce || op.asset === 'native') return false
    if (await this.#used(op.asset, this.#from(op), op.authNonce, BigInt(final))) {
      await this.#shortfall(op, `auth-state-discrepancy:${op.id}`, '授权状态前后不一致且未证实到账，已立即熔断代币并保持敞口锁定', { authNonce: op.authNonce })
    }
    return !this.#authorizationExpired(op, signatures)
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

  #balance(token: Address, owner: Address, at: bigint | Hash): Promise<bigint> {
    return readToken(this.#client, token, at, (chain, blockNumber) => chain.readContract({
      address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner], ...(blockNumber === undefined ? {} : { blockNumber }),
    }))
  }

  #used(token: Address, from: Address, nonce: Hex, at?: bigint | Hash): Promise<boolean> {
    return readToken(this.#client, token, at, (chain, blockNumber) => authorizationUsed(chain, token, { authorizer: from, nonce }, blockNumber))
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

/**
 * 这笔交易前后的变化能否用这些交付解释，充值地址 from 又是否被多扣：不能解释时为 undefined，历史已被裁剪而无从判断时为 null。
 * 能找到一种 from 没有被多扣的解释就采信；只有它自己被多扣，仍算到账，但要熔断。
 */
function explained(
  parties: Party[], facts: Facts & { owed: Map<string, bigint> }, from: Address, before: Snapshot['sender'], after: Snapshot['sender'],
): boolean | null | undefined {
  const known = typeof before === 'bigint' && typeof after === 'bigint'
  if (known && conserved(parties, { ...facts, owed: new Map([...facts.owed, [lower(from), before - after]]) })) return false
  if (!conserved(parties, facts)) return undefined
  return known || before === 'fault' || after === 'fault' ? true : null
}

/** 合并两次核对的结论：任何一次证实多扣就是多扣，任何一次无从判断就仍无从判断。 */
const worse = (a: Delivery['overdebited'], b: Delivery['overdebited']): Delivery['overdebited'] =>
  a === true || b === true ? true : a === null || b === null ? null : false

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

const balanceIn = (s: Snapshot, owner: Address): Snapshot['sender'] => s.balances.get(lower(owner)) ?? s.sender

function sameSnapshot(a: Snapshot, b: Snapshot): boolean {
  return a.sender === b.sender && [...a.balances].every(([k, v]) => b.balances.get(k) === v) && [...a.used].every(([k, v]) => b.used.get(k) === v)
}

const largestOf = (claims: Claim[]): bigint => claims.reduce((m, c) => maxOf(m, c.value), 0n)

const distinct = (list: Address[]): Address[] => [...new Map(list.map((a) => [lower(a), a])).values()]

function largest(signatures: { amount: bigint }[]): bigint {
  return signatures.reduce((m, s) => maxOf(m, s.amount), 0n)
}

function minOf(a: bigint, b: bigint): bigint {
  return a < b ? a : b
}

function maxOf(a: bigint, b: bigint): bigint {
  return a > b ? a : b
}
