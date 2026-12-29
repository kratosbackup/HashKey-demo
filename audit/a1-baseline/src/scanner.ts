import { getAddress, type Address, type Hash, type Hex } from 'viem'
import { erc20Abi, mapLimit, type Client } from './chain.ts'
import type { Config } from './config.ts'
import type { BlockRef, NewDeposit, Store } from './db.ts'
import { log } from './log.ts'

const BATCH_SIZE = 20
/** 追块时每轮最多扫这么多批，避免归集被长时间饿死。 */
const MAX_BATCHES_PER_SCAN = 25
const RPC_CONCURRENCY = 8
/** 地址数不超过该值时让节点按 to 过滤日志，否则拉全量后本地过滤。 */
const TOPIC_FILTER_LIMIT = 500

interface CallFrame {
  type: string
  from: Address
  to?: Address
  value?: Hex
  error?: string
  calls?: CallFrame[]
}

interface ScannedBlock extends BlockRef {
  parentHash: Hash
  deposits: NewDeposit[]
}

/**
 * 只扫描已达到确认数的区块。日志和 trace 都按区块哈希查询：
 * 节点落后或发生重组时会报错重试，而不是静默返回空结果导致漏单。
 */
export class Scanner {
  readonly #client: Client
  readonly #store: Store
  readonly #config: Config
  readonly #gasStation: Address

  constructor(client: Client, store: Store, config: Config, gasStation: Address) {
    this.#client = client
    this.#store = store
    this.#config = config
    this.#gasStation = gasStation.toLowerCase() as Address
  }

  /** 从游标扫到 safe（含）。返回新入账的充值。 */
  async scan(safe: number): Promise<NewDeposit[]> {
    let cursor = this.#store.cursor() ?? (await this.#initCursor(safe))
    const found: NewDeposit[] = []

    for (let batch = 0; batch < MAX_BATCHES_PER_SCAN && cursor.number < safe; batch++) {
      const first = cursor.number + 1
      const numbers = Array.from({ length: Math.min(BATCH_SIZE, safe - cursor.number) }, (_, i) => first + i)
      const targets = new Map(this.#store.addresses().map((a) => [a.address.toLowerCase(), a.index]))
      const blocks = await mapLimit(numbers, RPC_CONCURRENCY, (n) => this.#scanBlock(n, targets))

      if (blocks[0]!.parentHash !== cursor.hash) {
        await this.#rollback()
        return found
      }
      for (let i = 1; i < blocks.length; i++) {
        if (blocks[i]!.parentHash !== blocks[i - 1]!.hash) throw new Error('扫描期间发生重组，稍后重试')
      }

      const fresh = this.#store.commitBlocks(blocks, blocks.flatMap((b) => b.deposits))
      for (const d of fresh) {
        log.info('充值入账', { asset: d.asset, addressIndex: d.addressIndex, amount: d.amount, tx: d.txHash, block: d.blockNumber })
      }
      found.push(...fresh)
      cursor = blocks.at(-1)!
    }
    return found
  }

  async #initCursor(safe: number): Promise<BlockRef> {
    // 游标是“已扫过”的最后一块，所以从 startBlock 的前一块开始
    const number = this.#config.startBlock === undefined ? safe : Math.min(safe, Math.max(this.#config.startBlock - 1, 0))
    const block = await this.#client.getBlock({ blockNumber: BigInt(number) })
    const cursor = { number, hash: block.hash }
    this.#store.commitBlocks([cursor], [])
    log.info('初始化扫块游标', { block: number })
    return cursor
  }

  async #rollback(): Promise<void> {
    for (const known of this.#store.recentBlocks()) {
      const block = await this.#client.getBlock({ blockNumber: BigInt(known.number) })
      if (block.hash !== known.hash) continue
      const orphaned = this.#store.rollbackTo(known.number)
      log.error('重组深度超过确认数，已回滚', { ancestor: known.number, orphanedDeposits: orphaned })
      return
    }
    throw new Error('重组深度超过本地保留的区块历史，需要人工处理')
  }

  async #scanBlock(number: number, targets: Map<string, number>): Promise<ScannedBlock> {
    const block = await this.#client.getBlock({ blockNumber: BigInt(number), includeTransactions: true })
    const at = { blockNumber: number, blockHash: block.hash }
    const deposits: NewDeposit[] = []
    if (targets.size === 0 || block.transactions.length === 0) {
      return { number, hash: block.hash, parentHash: block.parentHash, deposits }
    }

    if (this.#config.nativeDetection === 'trace') {
      const traces = await this.#traceBlock(block.hash)
      if (traces.length !== block.transactions.length) throw new Error(`区块 ${number} 的 trace 数量与交易数不一致`)
      block.transactions.forEach((tx, i) => {
        for (const t of nativeTransfers(traces[i]!)) {
          const addressIndex = targets.get(t.to)
          if (addressIndex === undefined || t.from === this.#gasStation) continue
          deposits.push({ ...at, txHash: tx.hash, position: t.position, asset: 'native', addressIndex, from: getAddress(t.from), amount: t.value })
        }
      })
    } else {
      for (const tx of block.transactions) {
        const addressIndex = tx.to ? targets.get(tx.to.toLowerCase()) : undefined
        if (addressIndex === undefined || tx.value === 0n || tx.from.toLowerCase() === this.#gasStation) continue
        const receipt = await this.#client.getTransactionReceipt({ hash: tx.hash })
        if (receipt.blockHash !== block.hash) throw new Error('扫描期间发生重组，稍后重试')
        if (receipt.status !== 'success') continue
        deposits.push({ ...at, txHash: tx.hash, position: 'native', asset: 'native', addressIndex, from: getAddress(tx.from), amount: tx.value })
      }
    }

    // address: [] 会匹配所有合约，没有配置代币时必须跳过
    if (this.#config.tokens.length > 0) {
      const logs = await this.#client.getContractEvents({
        abi: erc20Abi,
        eventName: 'Transfer',
        address: this.#config.tokens.map((t) => t.address),
        args: targets.size <= TOPIC_FILTER_LIMIT ? { to: [...targets.keys()] as Address[] } : {},
        blockHash: block.hash,
        strict: true,
      })
      for (const l of logs) {
        const addressIndex = targets.get(l.args.to.toLowerCase())
        if (addressIndex === undefined || l.args.value === 0n) continue
        deposits.push({
          ...at,
          txHash: l.transactionHash,
          position: `log:${l.logIndex}`,
          asset: getAddress(l.address),
          addressIndex,
          from: l.args.from,
          amount: l.args.value,
        })
      }
    }
    return { number, hash: block.hash, parentHash: block.parentHash, deposits }
  }

  async #traceBlock(hash: Hash): Promise<CallFrame[]> {
    const request = this.#client.request as unknown as (args: {
      method: 'debug_traceBlockByHash'
      params: [Hash, { tracer: 'callTracer' }]
    }) => Promise<{ result?: CallFrame; error?: string }[]>
    const results = await request({ method: 'debug_traceBlockByHash', params: [hash, { tracer: 'callTracer' }] })
    return results.map((r) => {
      if (!r.result) throw new Error(`trace 失败: ${r.error ?? '空结果'}`)
      return r.result
    })
  }
}

/** 展开调用树中所有真正生效的原生币转账；失败的调用连同其子调用一起忽略。 */
export function nativeTransfers(
  frame: CallFrame,
  position = 'native',
): { position: string; from: Address; to: Address; value: bigint }[] {
  if (frame.error) return []
  const out = []
  // DELEGATECALL/CALLCODE 的 value 不代表转给 to
  if ((frame.type === 'CALL' || frame.type === 'SELFDESTRUCT') && frame.to && frame.value && BigInt(frame.value) > 0n) {
    out.push({
      position,
      from: frame.from.toLowerCase() as Address,
      to: frame.to.toLowerCase() as Address,
      value: BigInt(frame.value),
    })
  }
  frame.calls?.forEach((call, i) => {
    out.push(...nativeTransfers(call, position === 'native' ? `native:${i}` : `${position}.${i}`))
  })
  return out
}
