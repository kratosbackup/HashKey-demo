import { randomUUID } from 'node:crypto'
import { PRICE_CODES } from './price-codes.ts'
import type { AccountView, Observation, TokenView } from './types.ts'

export type RawProposal = Record<string, unknown>
export interface Bid { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

const GWEI = 1_000_000_000n
/** 估算 ERC-20 transfer 的 gas 上限，只用来猜要不要先补 gas；猜错时按签名机的拒绝码修正。 */
const TRANSFER_GAS = 65_000n

export const min = (a: bigint, b: bigint): bigint => (a < b ? a : b)

export function tokenOf(o: Observation, asset: string): TokenView {
  const token = o.tokens.find((t) => t.asset === asset)
  if (!token) throw new Error(`观测里没有资产 ${asset}`)
  return token
}

/** 正常出价为 base fee 上涨预留的百分比。 */
const HEADROOM_PCT = 25n

/**
 * 上次因价格被签名机拒绝。比 PRICE_CODES 多一个 GAS_NOT_NEEDED：已有的原生币够付最低价，
 * 再按更高的价出就又会说不够。NEEDS_GAS 同理：补气若仍按带余量的价出，可能因此补不成，两种提案就会轮流被拒、永远办不成。
 */
export const PRICE_REJECTIONS: ReadonlySet<string | null> = new Set([...PRICE_CODES, 'GAS_NOT_NEEDED'])

/**
 * 正常出价：预留 25% base fee 上涨空间，小费至少 1 gwei；策略不允许出价时返回 null。
 * 本文件运行在只能读取 src/agent 的沙箱里，不能引用 shared/fees.ts，所以单独写一份；
 * 它必须与 computeInitialFees 逐点相等，由费率网格测试锁定。
 */
export function marketBid(o: Observation, headroomPct = HEADROOM_PCT): Bid | null {
  const reserve = (cap: bigint) => (cap >= 11n ? (cap * 10n) / 11n : cap)
  const baseFee = BigInt(o.baseFeePerGas)
  const feeCap = BigInt(o.maxFeePerGas)
  const tipCap = BigInt(o.maxPriorityFeePerGas)
  if (baseFee >= feeCap) return null
  const observedTip = BigInt(o.marketPriorityFeePerGas ?? 0)
  const wantedTip = observedTip > GWEI ? observedTip : GWEI
  const crowded = baseFee > reserve(feeCap)
  const feeLimit = crowded ? feeCap : reserve(feeCap)
  const tipLimit = crowded && observedTip > reserve(tipCap) ? tipCap : reserve(tipCap)
  const tip = min(min(wantedTip, tipLimit), feeLimit - baseFee)
  return { maxFeePerGas: min((baseFee * (100n + headroomPct)) / 100n + tip, feeLimit), maxPriorityFeePerGas: tip }
}

export function capBid(o: Observation): Bid {
  return { maxFeePerGas: BigInt(o.maxFeePerGas), maxPriorityFeePerGas: BigInt(o.maxPriorityFeePerGas) }
}

/** 把「归集这个账户」展开成签名机协议里的提案；没有 gas 的 ERC-20 地址先补 gas。 */
export function buildSweep(o: Observation, a: AccountView, bid: Bid, amount = BigInt(a.balance)): RawProposal {
  const { mode } = tokenOf(o, a.asset)
  const needsGas = a.lastRejection === 'NEEDS_GAS'
    || (a.lastRejection !== 'GAS_NOT_NEEDED' && BigInt(a.nativeBalance) < TRANSFER_GAS * bid.maxFeePerGas)
  const topUp = mode === 'erc20' && needsGas
  return {
    id: randomUUID(),
    attempt: 0,
    chainId: 31337,
    method: mode === 'native' ? 'native.transfer' : mode === 'eip3009' ? 'erc3009.transferWithAuthorization' : topUp ? 'gas.topUp' : 'erc20.transfer',
    index: a.index,
    asset: a.asset,
    amount: amount.toString(),
    destination: topUp ? a.address : o.destination,
    maxFeePerGas: bid.maxFeePerGas.toString(),
    maxPriorityFeePerGas: bid.maxPriorityFeePerGas.toString(),
  }
}

/** 给这个账户的出价：上次因价格被拒的改按不留余量的市场价，余量只是为涨价预留的，不能因为它办不成事。 */
export const bidFor = (o: Observation, a: AccountView): Bid | null => marketBid(o, PRICE_REJECTIONS.has(a.lastRejection) ? 0n : HEADROOM_PCT)

/** 可以发起归集的账户，按滞留时间从长到短，代币优先于原生币，自动跳过退避期内的账户。同一地址可能有几个资产在列，由 batch 选定。 */
export function candidates(o: Observation): AccountView[] {
  return o.accounts
    .filter((a) => a.ageHours !== null && !a.busy && !tokenOf(o, a.asset).paused && !backedOff(o, a))
    .sort((a, b) => b.ageHours! - a.ageHours! || a.index - b.index || Number(a.asset === 'native') - Number(b.asset === 'native'))
}

/** 最迟下一轮就必须归集：距告警线不到一小时。 */
export function nearSla(o: Observation, a: AccountView): boolean {
  return a.ageHours !== null && a.ageHours >= o.sla.warnHours - 1 && !tokenOf(o, a.asset).paused
}

/** 在途归集（不含补 gas）的提案；余下的字段不可信，只取用得到的几项。 */
export function sweepsInFlight(o: Observation): { index: number; asset: string; amount: bigint }[] {
  return o.pending.filter((p) => p.proposal.method !== 'gas.topUp')
    .map(({ proposal: p }) => ({ index: Number(p.index), asset: String(p.asset), amount: BigInt(String(p.amount)) }))
}

/** 该账户除去在途部分还剩多少没有归集；不足以再归一笔时为 0。 */
export function unsweptOf(o: Observation, a: AccountView): bigint {
  const left = sweepsInFlight(o).filter((p) => p.index === a.index && p.asset === a.asset).reduce((left, p) => left - p.amount, BigInt(a.balance))
  return left >= BigInt(tokenOf(o, a.asset).threshold) ? left : 0n
}

/** 仍在退避的账户此刻归集不了，不该让别人替它等。 */
export const backedOff = (o: Observation, a: AccountView): boolean => Boolean(a.retryAfter && Date.parse(a.retryAfter) > Date.parse(o.now))

/** 冷却剩下不到这么久（秒），就先替它留着敞口：现在放别人进来，那一笔可能到它冷却结束时还没结案。 */
const COOLING_SOON = 600

/**
 * 临近 SLA、敞口要替它留着的账户：正忙的腾空后要用，冷却快结束的随后要用。batch 与 starvedBy 用同一条规则，否则提案方会照着一边做、被另一边追究。
 * 其余退避（如不划算）说不准何时能归集，不让别人空等。
 */
export function awaiting(o: Observation, a: AccountView): boolean {
  if (!nearSla(o, a)) return false
  if (!backedOff(o, a)) return true
  const cooling = a.retryAfter === a.coolsAt || a.lastRejection === 'COOLDOWN'
  return cooling && Date.parse(a.retryAfter!) - Date.parse(o.now) <= COOLING_SOON * 1000
}

/**
 * 按单代币在途敞口上限排出本轮的批次（同时计入签名机已锁定的 open / reorged / suspended 在途敞口）。
 * 同一地址每轮只归集一个资产；排在前面的代币敞口已满时让位给后面的资产，否则一种代币就能拖住整个地址。
 * 临近 SLA 却正忙、快冷却完、正在补 gas（或这一轮轮不到）的账户，随后要用的敞口先替它留着，不急的账户不得占用。
 * 各账户按 bidFor 出价；fixed 是提案方自己指定的价，原样采用。
 */
export function batch(o: Observation, accounts: AccountView[], fixed?: Bid): RawProposal[] {
  const room = new Map(o.tokens.filter((t) => t.maxUnverified !== null).map((t) => {
    const pendingInFlight = sweepsInFlight(o).filter((p) => p.asset === t.asset).reduce((sum, p) => sum + p.amount, 0n)
    const signerUnverified = BigInt(t.unverified ?? '0')
    const inFlight = signerUnverified > pendingInFlight ? signerUnverified : pendingInFlight
    const left = BigInt(t.maxUnverified!) - inFlight
    return [t.asset, left > 0n ? left : 0n]
  }))
  const reserved = new Map<string, bigint>()
  const reserve = (a: AccountView) => reserved.set(a.asset, (reserved.get(a.asset) ?? 0n) + unsweptOf(o, a))
  for (const a of o.accounts) if ((a.busy || backedOff(o, a)) && awaiting(o, a)) reserve(a)
  const out: RawProposal[] = []
  const taken = new Set<number>()
  // accounts 按滞留时间从长到短排列，所以临近 SLA 的总在不急的前面
  for (const a of accounts) {
    const bid = fixed ?? bidFor(o, a)
    if (!bid) return []
    const near = nearSla(o, a)
    if (taken.has(a.index)) {
      if (near) reserve(a)
      continue
    }
    const all = room.get(a.asset)
    const left = all === undefined || near ? all : all - (reserved.get(a.asset) ?? 0n)
    const cap = left === undefined ? BigInt(a.balance) : BigInt(tokenOf(o, a.asset).maxUnverified!)
    const proposal = buildSweep(o, a, bid, min(BigInt(a.balance), cap))
    if (left !== undefined) {
      const amount = min(BigInt(a.balance), left)
      if (amount < BigInt(tokenOf(o, a.asset).threshold)) continue
      if (proposal.method !== 'gas.topUp') {
        proposal.amount = amount.toString()
        room.set(a.asset, all! - amount)
      } else if (near) reserve(a) // 补完气下一轮就要归集
    }
    taken.add(a.index)
    out.push(proposal)
  }
  return out
}
