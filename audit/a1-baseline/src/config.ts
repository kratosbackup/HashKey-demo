import { readFileSync } from 'node:fs'
import { getAddress, isAddress, parseEther, parseGwei, zeroAddress, type Address } from 'viem'
import { z } from 'zod'

export interface TokenConfig {
  symbol: string
  address: Address
  /** 归集门槛，以代币单位表示的十进制字符串，如 "10.5"；decimals 启动时从链上读取。 */
  minSweep: string
}

export interface Config {
  rpcUrl: string
  chainId: number
  mnemonic: string
  coldAddress: Address
  tokens: TokenConfig[]
  /** 扣除手续费后的净额低于该值则不归集。 */
  nativeMinSweep: bigint
  confirmations: number
  startBlock: number | undefined
  /** toplevel：只看交易的 to/value；trace：另外识别合约内部转账（需要 debug API）。 */
  nativeDetection: 'toplevel' | 'trace'
  pollIntervalMs: number
  reconcileIntervalMs: number
  stuckAfterMs: number
  /** maxFeePerGas 上限；网络费用高于它时暂停归集。 */
  maxFeePerGas: bigint
  dbPath: string
}

const checksummed = z.string().refine((v) => isAddress(v) && getAddress(v) === v, {
  message: '必须是带 EIP-55 校验和的地址（大小写混合），以防止抄写错误',
}) as unknown as z.ZodType<Address>

const positiveDecimal = z
  .string()
  .regex(/^\d+(\.\d+)?$/, '必须是十进制数字字符串')
  .refine((v) => /[1-9]/.test(v), '必须大于 0')

const tokensJson = z.string().transform((raw, ctx) => {
  try {
    return JSON.parse(raw) as unknown
  } catch {
    ctx.addIssue({ code: 'custom', message: '不是合法的 JSON' })
    return z.NEVER
  }
})

const Env = z.object({
  RPC_URL: z.url({ protocol: /^https?$/ }),
  CHAIN_ID: z.coerce.number().int().positive(),
  MNEMONIC: z.string().optional(),
  MNEMONIC_FILE: z.string().optional(),
  COLD_ADDRESS: checksummed.refine((v) => v !== zeroAddress, '不能是零地址'),
  TOKENS: tokensJson
    .pipe(z.array(z.object({ symbol: z.string().min(1), address: checksummed, minSweep: positiveDecimal })))
    .refine((list) => new Set(list.map((t) => t.address)).size === list.length, '代币地址重复')
    .default([]),
  NATIVE_MIN_SWEEP: positiveDecimal.default('0.01'),
  CONFIRMATIONS: z.coerce.number().int().min(0).default(12),
  START_BLOCK: z.coerce.number().int().min(0).optional(),
  NATIVE_DETECTION: z.enum(['toplevel', 'trace']).default('toplevel'),
  POLL_INTERVAL_MS: z.coerce.number().int().min(100).default(3_000),
  RECONCILE_INTERVAL_MS: z.coerce.number().int().min(1_000).default(600_000),
  STUCK_AFTER_MS: z.coerce.number().int().min(1_000).default(120_000),
  MAX_FEE_GWEI: positiveDecimal.default('100'),
  DB_PATH: z.string().default('./data/collector.db'),
})

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // .env 里留空的键（KEY=）按未设置处理
  const present = Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined && v.trim() !== ''))
  const parsed = Env.safeParse(present)
  if (!parsed.success) throw new Error(`配置错误:\n${z.prettifyError(parsed.error)}`)
  const e = parsed.data

  if (Boolean(e.MNEMONIC) === Boolean(e.MNEMONIC_FILE)) {
    throw new Error('配置错误: MNEMONIC 与 MNEMONIC_FILE 必须且只能设置一个')
  }
  const mnemonic = e.MNEMONIC ?? readFileSync(e.MNEMONIC_FILE!, 'utf8')

  return {
    rpcUrl: e.RPC_URL,
    chainId: e.CHAIN_ID,
    mnemonic: mnemonic.trim().split(/\s+/).join(' '),
    coldAddress: e.COLD_ADDRESS,
    tokens: e.TOKENS,
    nativeMinSweep: parseEther(e.NATIVE_MIN_SWEEP),
    confirmations: e.CONFIRMATIONS,
    startBlock: e.START_BLOCK,
    nativeDetection: e.NATIVE_DETECTION,
    pollIntervalMs: e.POLL_INTERVAL_MS,
    reconcileIntervalMs: e.RECONCILE_INTERVAL_MS,
    stuckAfterMs: e.STUCK_AFTER_MS,
    maxFeePerGas: parseGwei(e.MAX_FEE_GWEI),
    dbPath: e.DB_PATH,
  }
}
