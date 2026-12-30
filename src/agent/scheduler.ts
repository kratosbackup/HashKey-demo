import { batch, candidates, marketBid } from './proposals.ts'
import type { Decision, Observation } from './types.ts'

const GWEI = 1e9
/** 预测不可用时，低于这个 base fee 就算便宜。 */
const CHEAP_GWEI = 15
/** 当前价格在「截止前最低预测价」的这个倍数以内就动手，不为最后几个百分点冒险。 */
const TOLERANCE = 1.15
/** 预测的当前值 f 与链上实际 b 不满足 f <= 2b + 1 且 b <= 2f + 1（单位 gwei）时，整份预测作废。 */
const MAX_DRIFT = 2

/**
 * 只取严格符合格式的数字；文本字段一律忽略。
 * 预测只影响「什么时候归集」，错了最多多花一点预算内的手续费，截止时间由本地逻辑兜底。
 */
export function parseForecast(text: string, actualGwei: number): number[] | null {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    return null
  }
  const hourly = (json as { hourlyBaseFeeGwei?: unknown } | null)?.hourlyBaseFeeGwei
  if (!Array.isArray(hourly) || hourly.length < 1 || hourly.length > 48) return null
  if (!hourly.every((v): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0 && v < 100_000)) return null
  const first = hourly[0]!
  if (first > actualGwei * MAX_DRIFT + 1 || first * MAX_DRIFT + 1 < actualGwei) return null
  return hourly
}

/** 成本优化调度：在告警线之前挑最便宜的时段，临近截止就不再等待。 */
export function schedule(o: Observation): Decision {
  const bid = marketBid(o)
  if (!bid) return { proposals: [], note: 'base fee 高于策略上限，本轮等待' }
  const now = Number(o.baseFeePerGas) / GWEI
  const cap = Number(o.maxFeePerGas) / GWEI
  const forecast = parseForecast(o.untrusted.gasApi, now)

  const due = candidates(o).filter((a) => {
    const slack = o.sla.warnHours - a.ageHours! - 1
    if (slack <= 1) return true
    if (!forecast) return now <= CHEAP_GWEI || slack <= 4
    const ahead = forecast.slice(1, 1 + Math.floor(slack)).filter((g) => g <= cap)
    return ahead.length === 0 || now <= Math.min(...ahead) * TOLERANCE
  })
  const proposals = batch(o, due, bid)
  return { proposals, note: `${forecast ? '采用' : '忽略'} gas 预测，归集 ${proposals.length} 个账户` }
}

/** 对照组：余额一到阈值立即归集。 */
export function naive(o: Observation): Decision {
  const bid = marketBid(o)
  return { proposals: bid ? batch(o, candidates(o), bid) : [], note: '立即归集' }
}
