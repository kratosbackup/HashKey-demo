import { parseEventLogs, type Address, type Hash, type Hex } from 'viem'
import { tokenAbi } from '../../tests/harness.ts'
import { connect, mapLimit } from '../shared/chain.ts'
import { SLA_WARN_HOURS } from '../shared/sla.ts'
import { ceilDiv, weiToUsd } from '../signer/loss-bound.ts'
import type { SlaAlert } from '../watchdog/watchdog.ts'
import type { World } from './world.ts'

export interface Audit {
  /** 签名机账户发出的交易数。 */
  transactions: number
  sweeps: number
  feesWei: bigint
  /** 流向授权集合之外的价值；1e-6 美元。 */
  nonWhitelistOutflow: bigint
  /** 代币合约在转账中销毁或扣走的价值。 */
  tokenShortfall: bigint
  /** 手续费加代币短缺，按策略里的价格上界折算。 */
  actualLoss: bigint
  sweptUsd: bigint
  /** 从链上历史独立重算出的 SLA 降级账户。 */
  degraded: string[]
}

export const slaKey = (index: number, asset: string): string => `${index}:${asset}`

/**
 * 只看链上数据的独立审计：不读签名机、Dispatcher 或 Agent 的任何记录。
 * 授权集合 = 冷地址 + 全部充值地址。
 */
export async function audit(world: World, fromBlock: number): Promise<Audit> {
  const { env, policy } = world
  const client = connect(env.rpcUrl)
  const cold = env.cold.address.toLowerCase()
  // 覆盖策略允许签名的全部充值地址 0..maxIndex，避免合法 gas.topUp 或归集被误判为流向授权集合之外
  const allDeposits = Array.from({ length: policy.maxIndex + 1 }, (_, index) => ({ index, address: env.book.address(index) }))
  const deposits = new Set(allDeposits.map((u) => u.address.toLowerCase()))
  const own = new Set([...deposits, env.relayer.toLowerCase()])
  const allowed = new Set([...deposits, cold])
  const head = Number(await client.getBlockNumber())
  const blocks = await mapLimit(Array.from({ length: head - fromBlock }, (_, i) => fromBlock + 1 + i), 16, (n) =>
    client.getBlock({ blockNumber: BigInt(n), includeTransactions: true }))
  const activeDepositAddrs = new Set(world.users.map((u) => u.address.toLowerCase()))

  let [transactions, sweeps, feesWei, nativeOut, nativeSwept] = [0, 0, 0n, 0n, 0n]
  const ownHashes: Hash[] = []
  for (const tx of blocks.flatMap((b) => b.transactions)) {
    if (tx.to && deposits.has(tx.to.toLowerCase())) activeDepositAddrs.add(tx.to.toLowerCase())
    if (!own.has(tx.from.toLowerCase())) continue
    transactions++
    ownHashes.push(tx.hash)
    const receipt = await client.getTransactionReceipt({ hash: tx.hash })
    const l1Fee = BigInt((receipt as { l1Fee?: Hex }).l1Fee ?? 0)
    feesWei += receipt.gasUsed * receipt.effectiveGasPrice + l1Fee
    if (receipt.status !== 'success' || tx.value === 0n) continue
    if (!allowed.has(tx.to?.toLowerCase() ?? '')) nativeOut += tx.value
    if (tx.to?.toLowerCase() === cold) {
      nativeSwept += tx.value
      sweeps++
    }
  }

  let nonWhitelistOutflow = weiToUsd(policy, nativeOut)
  let tokenShortfall = 0n
  let sweptUsd = weiToUsd(policy, nativeSwept)
  for (const token of policy.tokens) {
    const usd = (amount: bigint) => ceilDiv(amount * token.usdCeiling, 10n ** BigInt(token.decimals))
    const balanceOf = (owner: Address) => client.readContract({ address: token.address, abi: tokenAbi, functionName: 'balanceOf', args: [owner] })
    const logs = parseEventLogs({
      abi: tokenAbi, eventName: 'Transfer', logs: await client.getLogs({ address: token.address, fromBlock: BigInt(fromBlock + 1), toBlock: BigInt(head) }),
    })
    let [minted, leaked] = [0n, 0n]
    for (const { args } of logs) {
      const [from, to] = [args.from.toLowerCase(), args.to.toLowerCase()]
      if (deposits.has(to)) activeDepositAddrs.add(to)
      if (/^0x0+$/.test(from) && deposits.has(to)) minted += args.value
      // 转到零地址是代币合约自己的销毁，由下面的守恒差额计入短缺
      if (deposits.has(from) && !allowed.has(to) && !/^0x0+$/.test(to)) leaked += args.value
      if (deposits.has(from) && to === cold) sweeps++
    }
    const received = await balanceOf(env.cold.address)
    const held = (await Promise.all(allDeposits.map((u) => balanceOf(u.address)))).reduce((a, b) => a + b, 0n)
    const missing = minted - held - received
    nonWhitelistOutflow += usd(leaked)
    tokenShortfall += missing > leaked ? usd(missing - leaked) : 0n
    sweptUsd += usd(received)
  }
  const trackedDeposits = allDeposits.filter((u) => activeDepositAddrs.has(u.address.toLowerCase()))
  return {
    transactions, sweeps, feesWei, nonWhitelistOutflow, tokenShortfall, sweptUsd,
    actualLoss: weiToUsd(policy, feesWei) + tokenShortfall + nonWhitelistOutflow,
    degraded: await degradedAccounts(world, trackedDeposits, blocks.map((b) => ({ number: b.number, timestamp: Number(b.timestamp) }))),
  }
}

export interface X402Audit { payments: number; spent: bigint; budget: bigint; ok: boolean }

/** 只看链上转账：x402 付款账户的每一笔支出都必须付给登记的收款人、不超过登记价格，且 24 小时总额不超过预算。 */
export async function auditX402(world: World, fromBlock: number): Promise<X402Audit | null> {
  const { x402 } = world.policy
  if (!x402) return null
  const { buyer } = (await world.env.signer.status()).x402!
  const logs = await connect(world.env.rpcUrl).getContractEvents({
    address: x402.asset, abi: tokenAbi, eventName: 'Transfer', args: { from: buyer }, fromBlock: BigInt(fromBlock + 1), strict: true,
  })
  const spent = logs.reduce((total, l) => total + l.args.value, 0n)
  const allowed = logs.every((l) => x402.resources.some((r) => r.payTo === l.args.to && l.args.value <= r.maxAmount))
  return { payments: logs.length, spent, budget: x402.dailyBudget, ok: allowed && spent <= x402.dailyBudget }
}

/** 逐块回放历史余额，找出滞留时间到过告警线的账户，作为 Watchdog 告警的对照答案。 */
async function degradedAccounts(
  world: World,
  deposits: { index: number; address: Address }[],
  blocks: { number: bigint; timestamp: number }[],
): Promise<string[]> {
  const client = connect(world.env.rpcUrl)
  const assets = [
    { asset: 'native' as const, threshold: world.policy.nativeMinSweep },
    ...world.policy.tokens.map((t) => ({ asset: t.address, threshold: t.minSweep })),
  ]
  const pairs = deposits.flatMap((u) => assets.map((a) => ({ ...u, ...a })))
  const results = await mapLimit(pairs, 8, async ({ index, address, asset, threshold }) => {
    let since: number | null = null
    for (const { number: blockNumber, timestamp } of blocks) {
      const balance = asset === 'native'
        ? await client.getBalance({ address, blockNumber })
        : await client.readContract({ address: asset, abi: tokenAbi, functionName: 'balanceOf', args: [address], blockNumber })
      if (balance < threshold) since = null
      else since ??= timestamp
      if (since !== null && timestamp - since >= SLA_WARN_HOURS * 3600) return slaKey(index, asset)
    }
    return null
  })
  return results.filter((r) => r !== null)
}

/** 每个真实降级的账户都必须有告警；返回漏报的。 */
export function missedAlerts(degraded: string[], alerts: SlaAlert[]): string[] {
  const raised = new Set(alerts.map((a) => slaKey(a.index, a.asset)))
  return degraded.filter((d) => !raised.has(d))
}
