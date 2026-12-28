import { readFileSync } from 'node:fs'
import { parseEther, parseGwei, parseUnits } from 'viem'
import { z } from 'zod'
import { finalitySchema, LOCAL_CHAIN_ID, localRpcUrl } from '../shared/chain.ts'
import { checksumAddress, GUARDIAN_COUNT } from '../shared/destination.ts'

const decimal = z
  .string()
  .regex(/^\d+(\.\d+)?$/, '必须是十进制数字字符串')
  .refine((v) => /[1-9]/.test(v), '必须大于 0')
const ether = decimal.transform((v) => parseEther(v))
const gwei = decimal.transform((v) => parseGwei(v))
const gasLimit = z.int().min(21_000).max(1_000_000).transform(BigInt)

const tokenSchema = z
  .strictObject({
    symbol: z.string().min(1),
    address: checksumAddress,
    decimals: z.int().min(0).max(36),
    /** eip3009：签名中继，无需预注 gas；erc20：由受控 gas 站补 gas。 */
    mode: z.enum(['eip3009', 'erc20']),
    /** eip3009 必填：代币合约的 EIP-712 域。 */
    domain: z.strictObject({ name: z.string(), version: z.string() }).optional(),
    minSweep: decimal,
    /** 一个代币值多少原生币。由运维给出的保守固定值，不接受在线价格。 */
    nativePerToken: ether,
  })
  .refine((t) => t.mode === 'erc20' || t.domain !== undefined, 'eip3009 代币必须提供 domain')
  .transform((t) => ({ ...t, minSweep: parseUnits(t.minSweep, t.decimals) }))
  .refine((t) => t.minSweep > 0n, 'minSweep 小于代币最小单位')

/** 签名机的全部策略。任何一项都不能由在线服务覆盖；冷地址不在这里，只能走离线授权。 */
export const policySchema = z.strictObject({
  chainId: z.literal(LOCAL_CHAIN_ID),
  rpcUrl: localRpcUrl,
  finality: finalitySchema,
  guardians: z
    .array(checksumAddress)
    .length(GUARDIAN_COUNT)
    .refine((g) => new Set(g).size === g.length, '保管人地址重复'),
  /** 允许签名的最大充值地址序号。 */
  maxIndex: z.int().min(0).max(100_000),
  nativeMinSweep: ether,
  tokens: z.array(tokenSchema).refine((list) => new Set(list.map((t) => t.address)).size === list.length, '代币地址重复'),
  limits: z.strictObject({
    maxFeePerGasGwei: gwei,
    maxPriorityFeePerGasGwei: gwei,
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
  /** EIP-3009 授权的有效期。 */
  authorizationTtlSeconds: z.int().min(60).max(86_400),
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
