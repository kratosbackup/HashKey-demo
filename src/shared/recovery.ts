import { parseTransaction, recoverTransactionAddress, type Address, type Hex, type TransactionSerialized } from 'viem'
import { CANCEL_GAS, erc20Abi, isContractFault, plainTransferCost, requiredBalance, type Client, type Fees } from './chain.ts'
import { PRICE_CODES } from '../agent/price-codes.ts'
import { computeInitialFees, feePolicyOf, type Headroom, type Market } from './fees.ts'
import { isRelayed, type Asset, type Method, type Proposal, type RejectionCode, type SignerStatus } from './protocol.ts'
import { CANCEL_FALLBACK_CODES, isSelfCancelRaw, staleReason } from './self-cancel.ts'

/** 充值地址自付操作卡住时怎样自愈。Sweeper 与 Dispatcher 共用这里的判断，两条链路各自只负责执行。 */

/** 已签出的一版提案。 */
export interface Signed { proposal: Proposal; raw: Hex }

const nonceOf = (raw: Hex): number => parseTransaction(raw).nonce ?? 0
const paused = (status: SignerStatus, asset: Asset): boolean => status.tokens.some((t) => t.address === asset && t.paused)

/**
 * 这份签名的 nonce 在最新区块上是否已被消费：同 nonce 的某一版已经上链，只等它终结即可，
 * 再提替换必被 NONCE_CONSUMED 拒绝，还要白白占用提案配额。
 */
export async function nonceSpent(client: Client, raw: Hex): Promise<boolean> {
  const sender = await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerialized })
  return (await client.getTransactionCount({ address: sender })) > nonceOf(raw)
}

/**
 * 轮到它上链，余额却已付不起它自己的签名时，返回等价的拒绝码，照常走补气；否则返回 null。
 * 重组后同一地址有几笔未决操作时，前一笔会用掉后一笔签名时还在的手续费；若它又已签到费率上限，等替换被拒永远等不到。
 */
export async function unaffordable(client: Client, { proposal, raw }: Signed, sender: Address): Promise<string | null> {
  if (isRelayed(proposal.method)) return null
  const [mined, balance, needed] = await Promise.all([
    client.getTransactionCount({ address: sender }),
    client.getBalance({ address: sender }),
    requiredBalance(client, raw),
  ])
  if (nonceOf(raw) !== mined || balance >= needed) return null
  return proposal.method === 'erc20.transfer' ? 'NEEDS_GAS' : 'INSUFFICIENT_BALANCE'
}

/**
 * 在途自付操作的替换被拒时，该以哪笔代币归集的名义补气；与缺手续费无关的拒绝返回 null。
 * raw 是它最近一版签名；suspended 是全部挂起的操作，清理交易据此找到它在为谁疏通 nonce。
 */
export async function remedyFor(
  next: Proposal, raw: Hex | null | undefined, code: string, suspended: Signed[],
): Promise<{ asset: Asset; amount: bigint } | null> {
  if (isRelayed(next.method)) return null
  const named = ({ asset, amount }: Proposal) => ({ asset, amount: BigInt(amount) })
  if (code === 'NEEDS_GAS') return named(next)
  // 代币归集只能改签自取消、却连自取消也付不起时，同样报余额不足；补多少由签名机判断
  if (code !== 'INSUFFICIENT_BALANCE') return null
  if (next.method === 'erc20.transfer') return named(next)
  if (!(await isSelfCancelRaw(raw))) return null
  const blocked = suspended.find(({ proposal: p, raw: other }) =>
    p.method === 'erc20.transfer' && p.index === next.index && nonceOf(other) >= nonceOf(raw!))
  return blocked ? named(blocked.proposal) : null
}

/** 签名机可能已经签过、只是这一刻答不上来：原样保留，下一轮立即重试，不算失败，也不退避。两个驱动共用。 */
export const KEPT: ReadonlySet<string> = new Set<RejectionCode>(['BUSY', 'RATE_LIMITED', 'DESTINATION_SUPERSEDED'])

/** 费率准入本身的拒绝：说明这个价不合规，而不是这笔操作办不成。 */
const INADMISSIBLE: ReadonlySet<string> = new Set<RejectionCode>(['FEE_TOO_LOW', 'FEE_TOO_HIGH', 'FEE_ABOVE_MARKET', 'ATTEMPT_OUT_OF_ORDER'])

/**
 * 先按带余量的价提交；若因付不起被拒，再依次按不留余量的市场价、单价最低的合法价提交。余量只是为 base fee 上涨预留的，不能因为它办不成事。
 * 签名机判断一笔操作是否还办得成时，用的正是后两者之一：驱动若不退到这个价，签名机认为办得成、驱动却办不出去，就会一直僵持。
 * 所以每一处出价都要经过这里，不论是新归集、补气、替换还是清理；善后（退避、补气、告警）等各种出价都被拒之后再做。
 * submit 返回仍然存在的拒绝码，成功为 null；策略根本不允许出价时返回 undefined。
 */
export async function withoutHeadroom<T extends { maxFeePerGas: bigint | string }>(
  headroomPct: bigint, bid: (headroom: Headroom) => T | null | Promise<T | null>, submit: (bid: T) => Promise<string | null>,
): Promise<string | null | undefined> {
  let last = await bid(headroomPct)
  if (!last) return undefined
  let code = await submit(last)
  for (const headroom of [0n, 'least'] as const) {
    if (code === null || !PRICE_CODES.has(code)) return code
    const lower = await bid(headroom)
    if (!lower || BigInt(lower.maxFeePerGas) >= BigInt(last.maxFeePerGas)) continue
    const refused = await submit(lower)
    // 不付足市场小费的价不一定合规；不合规时，原来的拒绝原因仍然成立
    if (headroom === 'least' && refused !== null && INADMISSIBLE.has(refused)) return code
    ;[last, code] = [lower, refused]
  }
  return code
}

/**
 * 首签出价，配合 withoutHeadroom 使用；owner 是充值地址。
 * 刚入账的 ERC-20 地址多半一点原生币都没有，降价也付不起，这时不出更低的价，省下一次提案配额。
 */
export const openingBid = (client: Client, status: SignerStatus, market: Market, method: Method, owner: Address) =>
  async (headroom: Headroom): Promise<Fees | null> => {
    if (headroom === 'least') return null // 首签总要付市场小费
    const fees = computeInitialFees(feePolicyOf(status), market, headroom)
    if (!fees || headroom > 0n || method !== 'erc20.transfer') return fees
    return (await client.getBalance({ address: owner })) < CANCEL_GAS * fees.maxFeePerGas ? null : fees
  }

/** 发起一笔新提案，由驱动按 withoutHeadroom 出价；返回拒绝码，成功或已有同类操作在途则为 null。 */
export type Start = (method: Method, sweep: { asset: Asset; amount: bigint }, destination: Address) => Promise<string | null>

/** 重试多少次都不会变的拒绝：代币再也发不出去，或足额补气走不通。余额不足则等充值终结，已有足够的 gas 则下一轮直接重发。 */
const isHopeless = (code: string): boolean =>
  CANCEL_FALLBACK_CODES.has(code) && code !== 'INSUFFICIENT_BALANCE' && code !== 'GAS_NOT_NEEDED'

/**
 * 挂起的自付归集一直占着敞口与手续费预算，按链上实况让它有个了结；一步走不通就换下一步，返回仍然存在的拒绝码：
 * - 还能发：用同一 nonce 按当前市场价重发，缺手续费就先补气；
 * - 发不出去，或补不起足额的气：发 0 额原生币提案消费掉挡路的 nonce，连清理的手续费都不够时再补气。
 * 付不付得起一律按 lowest（不留余量的市场价）判断：补来的气可能只够这个价，按更高的价判断就会一直以为还缺。
 */
export async function recoverSuspended(
  client: Client, { proposal, raw }: Signed, sender: Address, lowest: Fees, status: SignerStatus, start: Start,
): Promise<string | null> {
  const { asset } = proposal
  if (isRelayed(proposal.method)) return null
  const [mined, native] = await Promise.all([client.getTransactionCount({ address: sender }), client.getBalance({ address: sender })])
  const nonce = nonceOf(raw)
  if (nonce < mined) return null
  const reserve = await plainTransferCost(client, sender, mined, lowest)
  const cold = status.destination!.address
  const own = { asset, amount: BigInt(proposal.amount) }
  const topUp = () => start('gas.topUp', own, sender)
  const cleanup = async () => {
    // 补气只能以代币归集的名义；原生币归集的地址等下一笔入账，哪怕只够付清理的手续费
    if (native < reserve) return asset === 'native' ? null : topUp()
    const code = await start('native.transfer', { asset: 'native', amount: 0n }, cold)
    // 估算之后 L1 费用又上涨，清理交易付不起了
    return code === 'INSUFFICIENT_BALANCE' && asset !== 'native' ? topUp() : code
  }

  if (asset === 'native') {
    // 余额够常规归集（门槛与签名机的 R12 相同）时，它会用同一个 nonce 覆盖旧签名，不必多花一笔清理；
    // 旧签名若付往已轮换的冷地址，则要抢在下一笔充值之前作废
    return native >= BigInt(status.nativeMinSweep) && !(await staleReason(proposal, raw, status, 0)) ? null : cleanup()
  }
  // 前面留有空洞，或代币已不能再碰：只剩清理一途
  if (nonce > mined || paused(status, asset) || (await held(client, asset, sender)) < own.amount) return cleanup()
  if (native === 0n) return topUp()
  const code = await start('erc20.transfer', own, cold)
  if (code === 'NEEDS_GAS') {
    const refused = await topUp()
    return refused !== null && isHopeless(refused) && native >= reserve ? cleanup() : refused
  }
  return code !== null && isHopeless(code) ? cleanup() : code
}

/** 代币余额；合约自己读不出来时为 -1，节点错误原样抛出，不能把正常的归集误当成无可救药。 */
async function held(client: Client, token: Address, owner: Address): Promise<bigint> {
  try {
    return await client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner] })
  } catch (err) {
    if (await isContractFault(client, token, err)) return -1n
    throw err
  }
}
