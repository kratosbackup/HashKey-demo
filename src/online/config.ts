import { z } from 'zod'
import { localRpcUrl } from '../shared/chain.ts'
import { checked, intervalMs } from '../shared/input.ts'

/**
 * 在线服务的全部配置，没有一项是秘密，也没有冷地址：
 * 冷地址、代币白名单、最终性规则都从签名机读取，改环境变量动不了它们。
 */
const Env = z.object({
  DEPOSIT_XPUB: z.string().min(1),
  /** 逗号分隔；要求至少两个相互独立的节点，所有节点一致才入账。 */
  RPC_URLS: z.string().transform((v) => v.split(',').map((u) => u.trim())).pipe(z.array(localRpcUrl).min(1)),
  ALLOW_SINGLE_RPC: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),
  SIGNER_SOCKET: z.string().default('./data/signer/signer.sock'),
  DB_PATH: z.string().default('./data/online/ledger.db'),
  MAX_USERS: z.coerce.number().int().min(1).default(10_000),
  START_BLOCK: z.coerce.number().int().min(0).optional(),
  POLL_INTERVAL_MS: intervalMs(50).default(2_000),
  RECONCILE_INTERVAL_MS: intervalMs(100).default(600_000),
  STUCK_AFTER_MS: intervalMs(100).default(120_000),
})

export interface Config {
  xpub: string
  rpcUrls: string[]
  signerSocket: string
  dbPath: string
  maxUsers: number
  startBlock: number | undefined
  pollIntervalMs: number
  reconcileIntervalMs: number
  stuckAfterMs: number
}

/** 只允许回环地址，所以主机名怎么写都是本机：协议、端口与路径相同就是同一个节点。只防误配，防不了代理转发到同一个节点。 */
function endpoint(url: string): string {
  const { protocol, port, pathname, search } = new URL(url)
  return [protocol, port, pathname, search].join()
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const present = Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined && v.trim() !== ''))
  // 只报告变量名，不回显值：防止有人把助记词填错地方
  const forbidden = Object.keys(present).filter((k) => /MNEMONIC|PRIVATE_KEY|SEED|XPRV|PRIVKEY|SECRET_KEY/i.test(k))
  if (forbidden.length > 0) throw new Error(`在线服务的环境中不允许出现密钥变量: ${forbidden.join(', ')}`)

  const e = checked(Env, present, '配置错误')
  if (new Set(e.RPC_URLS.map(endpoint)).size < 2 && !e.ALLOW_SINGLE_RPC) {
    throw new Error('RPC_URLS 需要至少两个独立节点；本地单节点演示请显式设置 ALLOW_SINGLE_RPC=true')
  }
  return {
    xpub: e.DEPOSIT_XPUB,
    rpcUrls: e.RPC_URLS,
    signerSocket: e.SIGNER_SOCKET,
    dbPath: e.DB_PATH,
    maxUsers: e.MAX_USERS,
    startBlock: e.START_BLOCK,
    pollIntervalMs: e.POLL_INTERVAL_MS,
    reconcileIntervalMs: e.RECONCILE_INTERVAL_MS,
    stuckAfterMs: e.STUCK_AFTER_MS,
  }
}
