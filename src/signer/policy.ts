import { readFileSync } from 'node:fs'
import { parseEther, parseGwei, parseUnits, zeroAddress } from 'viem'
import { z } from 'zod'
import { finalitySchema, LOCAL_CHAIN_ID, localRpcUrl } from '../shared/chain.ts'
import { checksumAddress, GUARDIAN_COUNT } from '../shared/destination.ts'
import { canonicalUrl } from '../shared/x402.ts'

const nonZeroAddress = checksumAddress.refine((v) => v !== zeroAddress, '不能为零地址')

const decimal = z
  .string()
  .regex(/^\d+(\.\d+)?$/, '必须是十进制数字字符串')
  .refine((v) => /[1-9]/.test(v), '必须大于 0')
const ether = decimal.transform((v) => parseEther(v)).refine((v) => v > 0n, '精度截断后必须大于 0')
const gwei = decimal.transform((v) => parseGwei(v)).refine((v) => v > 0n, '精度截断后必须大于 0')
const usd = decimal.transform((v) => parseUnits(v, 6)).refine((v) => v > 0n, '精度截断后必须大于 0')
const gasLimit = z.int().min(21_000).max(1_000_000).transform(BigInt)

const tokenSchema = z
  .strictObject({
    symbol: z.string().min(1),
    address: nonZeroAddress,
    decimals: z.int().min(0).max(36),
    /** eip3009：签名中继，无需预注 gas；erc20：由受控 gas 站补 gas。 */
    mode: z.enum(['eip3009', 'erc20']),
    /** eip3009 必填：代币合约的 EIP-712 域。 */
    domain: z.strictObject({ name: z.string(), version: z.string() }).optional(),
    minSweep: decimal,
    /** 一个代币值多少原生币。由运维给出的保守固定值，不接受在线价格。 */
    nativePerToken: ether,
    /** 已签名但尚未核实到账的总量上限，即该代币突然变恶意时最多能损失多少。 */
    maxUnverified: decimal,
    /** 一个代币的美元价格上界，只用于推导损失上界 L。 */
    usdCeiling: usd,
  })
  .refine((t) => t.mode === 'erc20' || t.domain !== undefined, 'eip3009 代币必须提供 domain')
  .transform((t) => ({ ...t, minSweep: parseUnits(t.minSweep, t.decimals), maxUnverified: parseUnits(t.maxUnverified, t.decimals) }))
  .refine((t) => t.minSweep > 0n, 'minSweep 小于代币最小单位')
  .refine((t) => t.maxUnverified >= t.minSweep, 'maxUnverified 不能小于 minSweep，否则永远无法归集')

/** Part C：x402 小额付款。整段省略即禁用。 */
const x402Schema = z.strictObject({
  /** 付款用的稳定币，必须是 tokens 里的 eip3009 代币。 */
  asset: nonZeroAddress,
  /** 滑动 24 小时付款总额上限。 */
  dailyBudget: decimal,
  /** 授权有效期上限；报价要求更短时取更短的。 */
  authorizationTtlSeconds: z.int().min(10).max(600),
  /** 同一资源两次付款的最小间隔。 */
  cooldownSeconds: z.int().min(0).max(86_400),
  /** 连续这么多次已收款却未确认交付，就停止向该资源付款，等待人工恢复。 */
  maxUndelivered: z.int().min(1),
  /** 唯一的收款依据：只有登记过的资源才付款，收款人与价格以这里为准。 */
  resources: z.array(z.strictObject({
    method: z.literal('GET'),
    /** 完整 URL，含查询串；请求与报价都必须与它完全相同。 */
    url: localRpcUrl.refine((v) => canonicalUrl(v) === v, '必须是归一化后的绝对 URL，不含用户信息与片段'),
    payTo: nonZeroAddress,
    maxAmount: decimal,
  })).min(1).refine((list) => new Set(list.map((r) => r.url)).size === list.length, '资源重复'),
})

/** 签名机的全部策略。任何一项都不能由在线服务覆盖；冷地址不在这里，只能走离线授权。 */
export const policySchema = z.strictObject({
  chainId: z.literal(LOCAL_CHAIN_ID),
  rpcUrl: localRpcUrl,
  finality: finalitySchema,
  guardians: z
    .array(nonZeroAddress)
    .length(GUARDIAN_COUNT)
    .refine((g) => new Set(g).size === g.length, '保管人地址重复'),
  /** 允许签名的最大充值地址序号（上限 20,000，兼顾容量与冷地址查重及 Watchdog 扫查上界）。 */
  maxIndex: z.int().min(0).max(20_000),
  nativeMinSweep: ether,
  tokens: z.array(tokenSchema).refine((list) => new Set(list.map((t) => t.address)).size === list.length, '代币地址重复'),
  limits: z.strictObject({
    maxFeePerGasGwei: gwei,
    maxPriorityFeePerGasGwei: gwei,
    /** R8b 动态市场溢价护栏（可选）：新提案 maxFeePerGas 不得超过 max(baseFee × 倍数 + tip, baseFee + 缓冲)。 */
    maxFeeBaseMultiplier: z.int().min(1).max(20).transform(BigInt).optional(),
    maxFeeBaseBufferGwei: gwei.optional(),
    gas: z.strictObject({ native: gasLimit, erc20: gasLimit, eip3009: gasLimit, topUp: gasLimit }),
    /** 单笔交易手续费上限，包含 L2 执行费、L1 数据费和 operator fee。 */
    maxCostPerTx: ether,
    /** 被归集资产的价值至少是手续费的多少倍。 */
    minValueToCost: z.int().min(1).transform(BigInt),
    /** 单次补 gas 上限，以及单地址 24 小时累计上限。 */
    maxTopUp: ether,
    maxTopUpPerAddressDaily: ether,
    /** relayer 24 小时总支出硬顶：补 gas 金额 + relayer 付出的全部手续费。 */
    relayerDailyBudget: ether,
  }),
  /** Part B：假设提案方（LLM Agent）完全失控时仍然成立的护栏。没有默认值，漏配即拒绝启动。规则说明见 POLICY.md。 */
  guards: z.strictObject({
    /** 滑动窗口的时间来源；chain 仅用于本地加速模拟。 */
    clock: z.enum(['system', 'chain']),
    /** 充值地址自付手续费（原生币归集与 ERC-20 transfer）的滑动 24 小时总上限。 */
    sweepFeeDailyBudget: ether,
    /** 同一地址、资产、方法两次发起新操作的最小间隔。 */
    cooldownSeconds: z.int().min(0).max(86_400),
    /** 任意 1 小时内受理的提案总数，无论签名还是拒绝。 */
    maxProposalsPerHour: z.int().min(1),
    /** 24 小时内有这么多个不同地址因代币自身原因失败，就熔断该代币；到账不符一次即熔断。 */
    breakerFailures: z.int().min(1),
    /** 1 ETH 的美元价格上界，只用于推导损失上界 L。 */
    ethUsdCeiling: usd,
  }),
  /** EIP-3009 授权的有效期。 */
  authorizationTtlSeconds: z.int().min(60).max(86_400),
  x402: x402Schema.optional(),
}).transform((policy, ctx) => {
  if (!policy.x402) return { ...policy, x402: undefined }
  const token = policy.tokens.find((t) => t.address === policy.x402!.asset && t.mode === 'eip3009')
  if (!token) {
    ctx.addIssue({ code: 'custom', path: ['x402', 'asset'], message: '必须是 tokens 里的 eip3009 代币' })
    return z.NEVER
  }
  const units = (v: string) => parseUnits(v, token.decimals)
  const x402 = {
    ...policy.x402,
    dailyBudget: units(policy.x402.dailyBudget),
    resources: policy.x402.resources.map((r) => ({ ...r, maxAmount: units(r.maxAmount) })),
  }
  if (x402.dailyBudget === 0n || x402.resources.some((r) => r.maxAmount === 0n || r.maxAmount > x402.dailyBudget)) {
    ctx.addIssue({ code: 'custom', path: ['x402', 'resources'], message: 'dailyBudget 与 maxAmount 必须大于最小单位且 maxAmount 不超过 dailyBudget' })
    return z.NEVER
  }
  return { ...policy, x402 }
})

export type Policy = z.infer<typeof policySchema>
export type PolicyInput = z.input<typeof policySchema>
export type TokenPolicy = Policy['tokens'][number]

export function loadPolicy(path: string): Policy {
  const parsed = policySchema.safeParse(JSON.parse(readFileSync(path, 'utf8')))
  if (!parsed.success) throw new Error(`策略文件错误:\n${z.prettifyError(parsed.error)}`)
  return parsed.data
}

/** 按策略里的固定价格折算成原生币。 */
export function tokenValue(token: TokenPolicy, amount: bigint): bigint {
  return (amount * token.nativePerToken) / 10n ** BigInt(token.decimals)
}
