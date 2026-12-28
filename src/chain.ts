import {
  BaseError,
  createPublicClient,
  defineChain,
  http,
  HttpRequestError,
  LimitExceededRpcError,
  ResourceUnavailableRpcError,
  TimeoutError,
  parseAbi,
  serializeTransaction,
  type Address,
  type Hex,
} from 'viem'

export const erc20Abi = parseAbi([
  'event Transfer(address indexed from, address indexed to, uint256 value)',
  'function balanceOf(address) view returns (uint256)',
  'function decimals() view returns (uint8)',
  'function transfer(address to, uint256 value) returns (bool)',
])

export function connect(rpcUrl: string, chainId: number) {
  const chain = defineChain({
    id: chainId,
    name: `evm-${chainId}`,
    nativeCurrency: { name: 'Native', symbol: 'NATIVE', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  })
  // cacheTime 0：getBlockNumber 不能返回缓存值
  return createPublicClient({ chain, transport: http(rpcUrl, { retryCount: 3, timeout: 20_000 }), cacheTime: 0 })
}

export type Client = ReturnType<typeof connect>

export interface Fees {
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
}

/** 当前 EIP-1559 费用；预留 50% base fee 上涨空间。 */
export async function currentFees(client: Client): Promise<Fees> {
  const [block, tip] = await Promise.all([client.getBlock({ blockTag: 'latest' }), client.estimateMaxPriorityFeePerGas()])
  if (block.baseFeePerGas === null) throw new Error('该链不支持 EIP-1559')
  return { maxFeePerGas: (block.baseFeePerGas * 3n) / 2n + tip, maxPriorityFeePerGas: tip }
}

/** OP Stack 的 GasPriceOracle 预部署合约。 */
export const OP_GAS_PRICE_ORACLE: Address = '0x420000000000000000000000000000000000000F'

const opOracleAbi = parseAbi([
  'function getL1Fee(bytes) view returns (uint256)',
  'function getOperatorFee(uint256) view returns (uint256)',
])

export async function isOpStack(client: Client): Promise<boolean> {
  const code = await client.getCode({ address: OP_GAS_PRICE_ORACLE })
  return code !== undefined && code !== '0x'
}

/**
 * OP Stack 在 gas * price 之外还要从余额里扣 L1 数据费和 operator fee，
 * 归集全部余额时不预留就会 insufficient funds。留 50% 余量应对 L1 费用波动。
 */
export async function opStackFee(
  client: Client,
  tx: { chainId: number; nonce: number; to: Address; value: bigint; data: Hex; gas: bigint } & Fees,
): Promise<bigint> {
  const [l1Fee, operatorFee] = await Promise.all([
    client.readContract({
      address: OP_GAS_PRICE_ORACLE,
      abi: opOracleAbi,
      functionName: 'getL1Fee',
      args: [serializeTransaction({ type: 'eip1559', ...tx })],
    }),
    // Isthmus 升级之前没有该方法
    client
      .readContract({ address: OP_GAS_PRICE_ORACLE, abi: opOracleAbi, functionName: 'getOperatorFee', args: [tx.gas] })
      .catch((err: unknown) => {
        if (isTransportError(err)) throw err
        return 0n
      }),
  ])
  return ((l1Fee + operatorFee) * 3n) / 2n
}

/** 网络/节点层面的失败（应原样重试），区别于合约执行失败（应退避）。 */
export function isTransportError(err: unknown): boolean {
  return (
    err instanceof BaseError &&
    err.walk(
      (e) =>
        e instanceof HttpRequestError ||
        e instanceof TimeoutError ||
        e instanceof LimitExceededRpcError ||
        e instanceof ResourceUnavailableRpcError,
    ) !== null
  )
}

export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const i = next++
      results[i] = await fn(items[i]!)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}
