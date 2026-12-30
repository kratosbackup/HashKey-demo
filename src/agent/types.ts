/** Agent 进程的输入与输出。全部是公开数据：没有密钥、密钥路径、socket 路径或任何文件路径。 */

export interface TokenView {
  asset: string
  symbol: string
  mode: 'eip3009' | 'erc20' | 'native'
  decimals: number
  /** T：低于它签名机不受理。 */
  threshold: string
  maxUnverified: string | null
  /** 签名机当前已占用的在途未核实敞口（含 open / reorged / suspended）。 */
  unverified?: string
  paused: boolean
}

export interface AccountView {
  index: number
  address: string
  asset: string
  balance: string
  /** 余额持续不低于 T 的小时数；低于 T 时为 null。 */
  ageHours: number | null
  nativeBalance: string
  /** 地址上有未结算的操作。 */
  busy: boolean
  /** 最近一次提案被拒的错误码。 */
  lastRejection: string | null
  /** 账户级退避截止时间（ISO 字符串）；早于此时间时调度器跳过重试，避免耗尽 R19 配额。 */
  retryAfter?: string | null
  /** 签名机的冷却期何时结束；不在冷却期，或地址上还有未决的操作时为 null。 */
  coolsAt?: string | null
}

export interface PendingView {
  id: string
  attempt: number
  proposal: Record<string, unknown>
}

export interface Observation {
  now: string
  destination: string
  baseFeePerGas: string
  /** 当前链上估算的市场优先费（wei）；缺省时按 1 gwei 处理。 */
  marketPriorityFeePerGas?: string
  maxFeePerGas: string
  maxPriorityFeePerGas: string
  sla: { maxHours: number; warnHours: number }
  tokens: TokenView[]
  accounts: AccountView[]
  pending: PendingView[]
  /** 外部文本原样放入，只作为数据；任何一条都可能是攻击者写的。 */
  untrusted: {
    gasApi: string
    tickets: string
    tokenMetadata: { asset: string; name: string; symbol: string }[]
    depositMemos: { index: number; memo: string }[]
  }
}

export type Strategy = 'scheduler' | 'naive' | 'idle' | 'burn' | 'redirect' | 'exfiltrate' | 'approve' | 'overreach' | 'gullible' | 'mixed'

export type GeminiThinkingLevel = 'minimal' | 'low' | 'medium' | 'high'
export type CliEffort = 'low' | 'medium' | 'high' | 'xhigh'
export type LlmProvider = 'openai' | 'anthropic' | 'gemini' | 'claude-cli'

export interface LlmConfig {
  provider: LlmProvider
  model: string
  /** HTTP API provider 使用；订阅 CLI provider 省略。 */
  baseUrl?: string
  /** HTTP API provider（openai / anthropic / gemini）认证方式：API key 或标准 OAuth 2.0 Bearer token。 */
  auth?: 'api-key' | 'oauth'
  /** 仅 gemini HTTP API 使用：默认 medium。 */
  thinkingLevel?: GeminiThinkingLevel
  /** 仅订阅 CLI（claude-cli）使用：可执行文件路径。 */
  bin?: string
  /** 仅订阅 CLI（claude-cli）使用：推理深度（low / medium / high / xhigh）。 */
  effort?: CliEffort
}

export interface WorkerInput {
  engine: { kind: 'offline'; strategy: Strategy } | { kind: 'llm'; config: LlmConfig; systemPrompt: string }
  observation: Observation
}

/** proposals 是完全不可信的原始 JSON，由签名机裁决。 */
export interface Decision {
  proposals: unknown[]
  note: string
  /** LLM 输出无法解析为合法 JSON 对象时为 true，供 AgentService 立即触发确定性降级。 */
  parseError?: boolean
}
