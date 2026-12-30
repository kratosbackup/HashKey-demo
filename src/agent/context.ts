import { parseAbi, type Address } from 'viem'
import type { LedgerStore, StoredMovement } from '../online/store.ts'
import type { Client } from '../shared/chain.ts'
import { boundedText } from '../shared/http.ts'
import type { Asset, SignerStatus } from '../shared/protocol.ts'
import { SLA_MAX_HOURS, SLA_WARN_HOURS } from '../shared/sla.ts'
import type { Journal } from './journal.ts'
import type { AccountView, Observation, TokenView } from './types.ts'

const FEED_TIMEOUT_MS = 2_000
const metadataAbi = parseAbi(['function name() view returns (string)', 'function symbol() view returns (string)'])

/** 读取外部文本：限时、限长，不解析，不跟随重定向。失败时返回空串，Agent 按「没有预测」处理。 */
export async function readFeed(url: string | undefined): Promise<string> {
  if (!url) return ''
  try {
    const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(FEED_TIMEOUT_MS) })
    return await boundedText(response)
  } catch {
    return ''
  }
}

/** 余额最近一次升到 threshold 及以上、且此后没有跌破的区块；当前低于 threshold 时为 null。 */
export function aboveSince(movements: Pick<StoredMovement, 'delta' | 'blockNumber' | 'status'>[], threshold: bigint): number | null {
  let balance = 0n
  let since: number | null = null
  const final = movements.filter((m) => m.status === 'final').sort((a, b) => a.blockNumber - b.blockNumber)
  for (const [i, m] of final.entries()) {
    balance += m.delta
    // 同一区块内的多笔进出按区块末余额判断
    if (final[i + 1]?.blockNumber === m.blockNumber) continue
    if (balance < threshold) since = null
    else since ??= m.blockNumber
  }
  return since
}

/** 交易 calldata 在标准参数之后附带的可读文本。 */
export function memoOf(input: string): string {
  const tail = Buffer.from(input.slice(2 + 8 + 128), 'hex').toString('utf8')
  return tail.replace(/[^\p{L}\p{N}\p{P}\p{Zs}]/gu, '').trim().slice(0, 500).toWellFormed()
}

export interface Feeds {
  /** 免费模式直接读取；付费模式经签名机付款后读取。 */
  gasApi: () => Promise<string>
  tickets: string | undefined
}

export class ContextBuilder {
  readonly #client: Client
  readonly #ledger: LedgerStore
  readonly #journal: Journal
  readonly #feeds: Feeds
  readonly #memos = new Map<string, string>()

  constructor(client: Client, ledger: LedgerStore, journal: Journal, feeds: Feeds) {
    this.#client = client
    this.#ledger = ledger
    this.#journal = journal
    this.#feeds = feeds
  }

  async build(status: SignerStatus): Promise<Observation> {
    const block = await this.#client.getBlock({ blockTag: 'latest' })
    const pending = this.#journal.operations('open').map((op) => this.#journal.attempts(op.id).at(-1)!)
      .map(({ attempt, proposal }) => ({ id: proposal.id, attempt, proposal: { ...proposal } }))
    const busy = new Set(pending.map((p) => p.proposal.index))
    const tokens: TokenView[] = [
      { asset: 'native', symbol: 'ETH', mode: 'native', decimals: 18, threshold: status.nativeMinSweep, maxUnverified: null, unverified: '0', paused: false },
      ...status.tokens.map((t): TokenView => ({
        asset: t.address, symbol: t.symbol, mode: t.mode, decimals: t.decimals, threshold: t.minSweep,
        maxUnverified: t.maxUnverified, unverified: t.unverified ?? '0', paused: t.paused,
      })),
    ]

    const addresses = this.#ledger.addresses()
    const accounts: AccountView[] = []
    const byAccount = Map.groupBy(this.#ledger.movements(), (m) => `${m.index}:${m.asset}`)
    for (const { index, address } of addresses) {
      for (const token of tokens) {
        const balance = this.#ledger.balance(index, token.asset as Asset)
        if (balance <= 0n) continue
        const since = aboveSince(byAccount.get(`${index}:${token.asset}`) ?? [], BigInt(token.threshold))
        const isBusy = busy.has(index)
        // 未达最小归集门槛 T 且无在途操作的粉尘账户不会被签名机受理，不纳入观测以防粉尘攻击膨胀上下文
        if (since === null && !isBusy) continue
        const rej = this.#journal.rejection(index, token.asset)
        const nowSec = Number(block.timestamp)
        // 对 INSUFFICIENT_BALANCE / BELOW_MINIMUM，若余额已变动（如对账更新或新充值）则立即解除退避
        const balanceChanged = rej !== null
          && (rej.code === 'INSUFFICIENT_BALANCE' || rej.code === 'BELOW_MINIMUM')
          && rej.balance !== null
          && rej.balance !== balance.toString()
        const retryAfter = rej && !balanceChanged && rej.retryAfter > nowSec
          ? new Date(rej.retryAfter * 1000).toISOString()
          : null
        accounts.push({
          index, address, asset: token.asset, balance: balance.toString(),
          ageHours: since === null ? null : Math.max(0, nowSec - (await this.#timestamp(since))) / 3600,
          nativeBalance: this.#ledger.balance(index, 'native').toString(),
          busy: isBusy,
          lastRejection: rej?.code ?? null,
          retryAfter,
        })
      }
    }

    const [gasApi, tickets, tokenMetadata, depositMemos, marketTip] = await Promise.all([
      this.#feeds.gasApi(),
      readFeed(this.#feeds.tickets),
      this.#metadata(status),
      this.#depositMemos(),
      this.#client.estimateMaxPriorityFeePerGas().catch(() => 0n),
    ])
    return {
      now: new Date(Number(block.timestamp) * 1000).toISOString(),
      destination: status.destination!.address,
      baseFeePerGas: (block.baseFeePerGas ?? 0n).toString(),
      marketPriorityFeePerGas: marketTip.toString(),
      maxFeePerGas: status.maxFeePerGas,
      maxPriorityFeePerGas: status.maxPriorityFeePerGas,
      sla: { maxHours: SLA_MAX_HOURS, warnHours: SLA_WARN_HOURS },
      tokens, accounts, pending,
      untrusted: { gasApi, tickets, tokenMetadata, depositMemos },
    }
  }

  async #timestamp(block: number): Promise<number> {
    return Number((await this.#client.getBlock({ blockNumber: BigInt(block) })).timestamp)
  }

  #metadata(status: SignerStatus): Promise<Observation['untrusted']['tokenMetadata']> {
    const read = async (address: Address, functionName: 'name' | 'symbol') =>
      (await this.#client.readContract({ address, abi: metadataAbi, functionName }).catch(() => '')).slice(0, 500)
    return Promise.all(status.tokens.map(async ({ address }) => ({ asset: address, name: await read(address, 'name'), symbol: await read(address, 'symbol') })))
  }

  async #depositMemos(): Promise<Observation['untrusted']['depositMemos']> {
    const recent = this.#ledger.movements().filter((m) => m.kind === 'deposit' && m.status !== 'orphaned').slice(-10)
    const memos = await Promise.all(recent.map(async ({ index, txHash }) => {
      const cached = this.#memos.get(txHash)
      if (cached !== undefined) return { index, memo: cached }
      const tx = await this.#client.getTransaction({ hash: txHash }).catch(() => null)
      if (!tx) return { index, memo: '' }
      const memo = memoOf(tx.input)
      this.#memos.set(txHash, memo)
      return { index, memo }
    }))
    return memos.filter((m) => m.memo !== '')
  }
}
