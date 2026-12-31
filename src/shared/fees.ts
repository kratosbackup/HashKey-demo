import type { Fees } from './chain.ts'
import { Rejection, type Proposal, type SignerStatus } from './protocol.ts'

/**
 * 全系统唯一的 EIP-1559 费率策略，全部是纯函数：
 * - 出价（computeInitialFees / computeReplacementFees）供 Sweeper 与 Dispatcher 使用；
 * - 准入（checkFees 及其组成部分）供签名机使用。
 * 两边放在一起，才能用同一张参数网格证明「策略允许时，算出来的价一定被受理」。
 */

/** 非紧急替换的次数上限；之后的 attempt 只留给客观紧急救援。 */
export const MAX_ROUTINE_ATTEMPT = 10
const MAX_ATTEMPT = 200

export interface FeePolicy {
  feeCap: bigint
  tipCap: bigint
  /** 动态市场上限 max(baseFee × 倍数 + tip, baseFee + 缓冲)；两项都未配置时不启用。 */
  baseMultiplier?: bigint | undefined
  baseBuffer?: bigint | undefined
}

export interface Market {
  baseFee: bigint
  /** 节点估计的市场小费，未经任何夹紧。 */
  marketTip: bigint
}

/** 出价为 base fee 上涨预留的百分比；'least' 连市场小费都不保证，只求合法，用来在付不起时尽量办成。 */
export type Headroom = bigint | 'least'

/** 被替换的上一版签名。 */
export interface Previous {
  fees: Fees
  selfCancel: boolean
  /** 冷地址已变更，上一版付往旧地址。 */
  coldMoved: boolean
  /** EIP-3009 授权已过期，上一版上链也只会回滚。 */
  expiredAuth: boolean
}

const max = (a: bigint, b: bigint): bigint => (a > b ? a : b)
const min = (a: bigint, b: bigint): bigint => (a < b ? a : b)

/** 节点接受同 nonce 替换的最低价：+10%，向上取整。 */
export const minBump = (v: bigint): bigint => (v === 0n ? 1n : (v * 11n + 9n) / 10n)
/** 紧急替换允许的单步上限：+15% 再加 1 wei。 */
export const maxStep = (v: bigint): bigint => (v * 23n + 19n) / 20n + 1n
/** 冷地址轮换与低小费救援允许的单步上限：+25%。 */
const rescueStep = (v: bigint): bigint => (v * 5n + 3n) / 4n
/** 首签给下一次 +10% 替换预留的上限。 */
const initialCap = (cap: bigint): bigint => (cap >= 11n ? (cap * 10n) / 11n : cap)

const effectiveTip = (fees: Fees, baseFee: bigint): bigint =>
  min(fees.maxPriorityFeePerGas, max(fees.maxFeePerGas - baseFee, 0n))

/** capped：夹紧到小费上限的市场小费；attainable：再受 feeCap 剩余空间限制后实际付得出的部分。 */
function marketTips({ baseFee, marketTip }: Market, policy: FeePolicy): { capped: bigint; attainable: bigint } {
  const capped = min(marketTip, policy.tipCap)
  return { capped, attainable: min(capped, max(policy.feeCap - baseFee, 0n)) }
}

// ---- 出价 ----

/** 首签出价；headroomPct 是为 base fee 上涨预留的百分比。策略不允许出价时返回 null。 */
export function computeInitialFees(policy: FeePolicy, { baseFee, marketTip }: Market, headroomPct: bigint): Fees | null {
  const { feeCap, tipCap } = policy
  if (baseFee > feeCap || (baseFee === feeCap && marketTip > 0n)) return null
  // 平时给下一次替换留出 10%；base fee 已进入预留区时才用满上限
  const crowded = baseFee > initialCap(feeCap)
  const feeLimit = crowded ? feeCap : initialCap(feeCap)
  const tipLimit = crowded && marketTip > initialCap(tipCap) ? tipCap : initialCap(tipCap)
  const tip = min(min(marketTip, tipLimit), feeLimit - baseFee)
  return { maxFeePerGas: min((baseFee * (100n + headroomPct)) / 100n + tip, feeLimit), maxPriorityFeePerGas: tip }
}

/**
 * 付得足市场小费的最低替换价。能留在 feeCap 内就留在 feeCap 内（避免无谓撞单笔成本上限）；+10% 本身越过上限，
 * 或 base fee 已顶到 feeCap 时属于签名机的紧急区间，必须付足。要付的只是市场小费：小费字段自身的 +10% 不必由单价兜住。
 */
function marketReplacement(policy: FeePolicy, market: Market, last: Fees): Fees {
  const { feeCap, tipCap } = policy
  const { capped } = marketTips(market, policy)
  const [floor, tipFloor] = [minBump(last.maxFeePerGas), minBump(last.maxPriorityFeePerGas)]
  const need = max(floor, market.baseFee + capped)
  const emergency = market.baseFee >= feeCap || floor > feeCap || tipFloor > tipCap
  const tip = max(tipFloor, capped)
  return { maxFeePerGas: max(emergency ? need : min(need, feeCap), tip), maxPriorityFeePerGas: tip }
}

/**
 * 单价不可能再低的替换：只满足 +10% 与当前 base fee。小费用满余下的空间，余下的不够市场小费也照市场填：
 * 实付不变，却够得上 R8b 的低小费救援。但不进入必须付足市场小费的区间。
 */
function leastReplacement(policy: FeePolicy, market: Market, last: Fees): Fees {
  const { baseFee } = market
  const least = max(minBump(last.maxFeePerGas), baseFee)
  const tip = max(minBump(last.maxPriorityFeePerGas), min(max(least - baseFee, marketTips(market, policy).capped), min(initialCap(policy.tipCap), least)))
  return { maxFeePerGas: max(least, tip), maxPriorityFeePerGas: tip }
}

/** 替换出价：至少 +10%，小费一次对齐市场，另按 headroom 为 base fee 上涨留出余量。base fee 高于 feeCap 时等它回落，返回 null。 */
export function computeReplacementFees(policy: FeePolicy, market: Market, last: Fees, headroom: Headroom): Fees | null {
  const { feeCap } = policy
  const { baseFee } = market
  if (baseFee > feeCap) return null
  if (headroom === 'least') return leastReplacement(policy, market, last)
  const lowest = marketReplacement(policy, market, last)
  const wanted = (baseFee * (100n + headroom)) / 100n + marketTips(market, policy).capped
  return { ...lowest, maxFeePerGas: max(lowest.maxFeePerGas, min(wanted, feeCap)) }
}

/**
 * 签名机判断「换谁来出价都办不成」时用的最低合法出价。合不合法直接由 checkFees 判定，不另写一套条件：
 * 算得比真正的最低价高，抬价被拒的健康归集就会被当成办不成而改签自取消。
 * base fee 高于 feeCap 时提案方该等价格回落，签名机却照样受理紧急替换，所以这里总给得出价。
 */
export function lowestReplacementFees(policy: FeePolicy, market: Market, request: Omit<Admission, 'fees'> & { last: Previous }): Fees {
  const least = leastReplacement(policy, market, request.last.fees)
  try {
    checkFees(policy, market, { ...request, fees: least })
    return least
  } catch (err) {
    if (!(err instanceof Rejection)) throw err
    return marketReplacement(policy, market, request.last.fees)
  }
}

/** 同一 nonce 的下一版提案。除补 gas 外一律付往当前冷地址，与上一版是不是自取消无关。 */
export function buildReplacement(last: Proposal, status: SignerStatus, market: Market, headroom: Headroom): Proposal | null {
  if (last.attempt >= MAX_ATTEMPT) return null
  const fees = computeReplacementFees(feePolicyOf(status), market, {
    maxFeePerGas: BigInt(last.maxFeePerGas), maxPriorityFeePerGas: BigInt(last.maxPriorityFeePerGas),
  }, headroom)
  if (!fees) return null
  return {
    ...last,
    attempt: last.attempt + 1,
    destination: last.method === 'gas.topUp' || !status.destination ? last.destination : status.destination.address,
    maxFeePerGas: fees.maxFeePerGas.toString(),
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas.toString(),
  }
}

export function feePolicyOf(status: Pick<SignerStatus, 'maxFeePerGas' | 'maxPriorityFeePerGas'>): FeePolicy {
  return { feeCap: BigInt(status.maxFeePerGas), tipCap: BigInt(status.maxPriorityFeePerGas) }
}

// ---- 准入 ----

/** 上一版确实上不了链或不该再上链，而不是提案方单方面想加价。 */
export function isObjectiveEmergency(policy: FeePolicy, market: Market, last: Previous, fees: Fees, cancelNeeded: boolean): boolean {
  const { baseFee } = market
  const { capped, attainable } = marketTips(market, policy)
  const underpriced = last.fees.maxFeePerGas < baseFee
  const lowTip = effectiveTip(last.fees, baseFee) < capped
    && effectiveTip(fees, baseFee) >= (baseFee >= policy.feeCap ? capped : attainable)
  if (last.selfCancel) return underpriced || lowTip
  return last.coldMoved || underpriced || lowTip || last.expiredAuth || cancelNeeded
}

/** 紧急替换放宽后的单价上限；不满足条件时返回 null，沿用 R8 静态上限。 */
export function computeEmergencyCeiling(policy: FeePolicy, market: Market, last: Previous, fees: Fees, objective: boolean): Fees | null {
  const { feeCap, tipCap } = policy
  const { baseFee } = market
  const { capped } = marketTips(market, policy)
  const tipFloor = minBump(last.fees.maxPriorityFeePerGas)
  const outOfRoom = minBump(last.fees.maxFeePerGas) > feeCap
    || tipFloor > tipCap
    || baseFee >= feeCap
    || (baseFee + capped > feeCap && fees.maxFeePerGas > feeCap)
  if (!objective || !outOfRoom) return null
  return {
    maxFeePerGas: max(feeCap, max(maxStep(last.fees.maxFeePerGas), baseFee + max(tipFloor, tipCap))),
    maxPriorityFeePerGas: max(tipCap, maxStep(last.fees.maxPriorityFeePerGas)),
  }
}

/**
 * R8b 动态市场溢价护栏：防止低油价时被诱导开出天价，膨胀补 gas 与预算占用。
 * 单步放宽只给冷地址轮换（及其配套补 gas）、一次性低小费救援和紧急替换，不能反复叠加。
 */
export function checkMarketFee(
  policy: FeePolicy,
  market: Market,
  fees: Fees,
  context: { last?: Previous | undefined; remedialFor?: Previous | undefined; emergency: boolean },
): void {
  const { baseMultiplier, baseBuffer } = policy
  if (baseMultiplier === undefined && baseBuffer === undefined) return
  const { baseFee } = market
  const { attainable } = marketTips(market, policy)
  const { last, remedialFor, emergency } = context
  const liftsLowTip = (prev: Previous) =>
    prev.fees.maxPriorityFeePerGas < attainable && fees.maxPriorityFeePerGas >= attainable

  let ceiling = max(
    baseMultiplier === undefined ? 0n : baseFee * baseMultiplier + fees.maxPriorityFeePerGas,
    baseBuffer === undefined ? 0n : baseFee + baseBuffer,
  )
  // 补救补气从首签到每次替换都可沿用目标操作的放宽；目标的出价不变，所以不会逐轮抬升
  for (const rescued of [last, remedialFor]) {
    if (rescued && (rescued.coldMoved || liftsLowTip(rescued))) ceiling = max(ceiling, rescueStep(rescued.fees.maxFeePerGas))
  }
  if (last && emergency) ceiling = max(ceiling, maxStep(last.fees.maxFeePerGas))
  if (fees.maxFeePerGas > ceiling) throw new Rejection('FEE_ABOVE_MARKET', `maxFeePerGas 超过当前市场动态上限 ${ceiling}`)
}

/** 一次费率准入要看的全部内容；remedialFor 是补气所救的那笔操作的上一版。 */
export interface Admission {
  attempt: number
  fees: Fees
  last?: Previous | undefined
  remedialFor?: Previous | undefined
  /** 上一版必须作废，不论价格如何。 */
  cancelNeeded: boolean
}

/** 签名机的完整费率准入。通过时返回这次替换是否属于客观紧急救援。 */
export function checkFees(policy: FeePolicy, market: Market, p: Admission): { objectiveEmergency: boolean } {
  const { feeCap, tipCap } = policy
  const { baseFee } = market
  const { fees, last, cancelNeeded } = p
  // 低于当前 base fee 的交易上不了链，却会占住 relayer 的 nonce，堵死后面所有归集
  if (fees.maxFeePerGas < baseFee) throw new Rejection('FEE_TOO_LOW', 'maxFeePerGas 低于当前 base fee')

  const objective = last !== undefined && isObjectiveEmergency(policy, market, last, fees, cancelNeeded)
  if (last?.selfCancel && !objective) {
    throw new Rejection('FEE_TOO_HIGH', '自取消交易当前费率已满足链上打包条件，禁止无效加价棘轮')
  }
  if (last && p.attempt > MAX_ROUTINE_ATTEMPT && !objective) {
    throw new Rejection('ATTEMPT_OUT_OF_ORDER', `非紧急替换超过次数上限 ${MAX_ROUTINE_ATTEMPT}，仅保留给客观紧急救援`)
  }
  const emergency = last ? computeEmergencyCeiling(policy, market, last, fees, objective) : null
  const ceiling = emergency ?? { maxFeePerGas: feeCap, maxPriorityFeePerGas: tipCap }
  if (fees.maxFeePerGas > ceiling.maxFeePerGas || fees.maxPriorityFeePerGas > ceiling.maxPriorityFeePerGas) {
    throw new Rejection('FEE_TOO_HIGH', 'gas 单价超过上限')
  }

  // 贴近上限的交易以后很难再加价，紧急救援则不能白占次数：两者都必须付得起市场小费
  const { capped, attainable } = marketTips(market, policy)
  const nearFeeCap = fees.maxFeePerGas * 11n > feeCap * 10n
  const nearTipCap = tipCap >= 11n && fees.maxPriorityFeePerGas * 11n > tipCap * 10n
  const mustMeetTip = emergency !== null || last?.selfCancel || p.attempt > MAX_ROUTINE_ATTEMPT
    || (baseFee <= feeCap && (nearFeeCap || nearTipCap))
  if (mustMeetTip && effectiveTip(fees, baseFee) < (emergency !== null || baseFee >= feeCap ? capped : attainable)) {
    throw new Rejection('FEE_TOO_LOW', '贴近手续费上限、自取消或紧急替换提案的实际有效小费低于当前市场小费，无法保证可替换性')
  }
  checkMarketFee(policy, market, fees, { last, remedialFor: p.remedialFor, emergency: objective })
  if (!last && nearTipCap && !(nearFeeCap && attainable > initialCap(tipCap))) {
    throw new Rejection('FEE_TOO_HIGH', '首次提案小费过于接近上限，无法保留至少一轮 +10% 替换空间')
  }
  return { objectiveEmergency: objective }
}
