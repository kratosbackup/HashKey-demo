import {
  AbiDecodingDataSizeTooSmallError,
  AbiDecodingZeroDataError,
  AbiErrorSignatureNotFoundError,
  BaseError,
  BlockNotFoundError,
  CallExecutionError,
  ContractFunctionExecutionError,
  ContractFunctionRevertedError,
  ContractFunctionZeroDataError,
  createPublicClient,
  decodeFunctionData,
  defineChain,
  ExecutionRevertedError,
  http,
  HttpRequestError,
  InvalidInputRpcError,
  LimitExceededRpcError,
  parseAbi,
  parseTransaction,
  RawContractError,
  ResourceUnavailableRpcError,
  RpcRequestError,
  serializeTransaction,
  TimeoutError,
  TransactionRejectedRpcError,
  type AccessList,
  type Address,
  type Hash,
  type Hex,
  type TransactionReceipt,
} from 'viem'
import { z } from 'zod'

/** 本原型只允许在本地 Anvil 上运行；签名机和在线服务都强制检查。 */
export const LOCAL_CHAIN_ID = 31337

export const localRpcUrl = z
  .url({ protocol: /^http$/ })
  .refine((v) => ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(v).hostname), 'RPC 只允许本机回环地址')

export const erc20Abi = parseAbi([
  'event Transfer(address indexed from, address indexed to, uint256 value)',
  'function balanceOf(address) view returns (uint256)',
  'function transfer(address to, uint256 value) returns (bool)',
])

export const eip3009Abi = parseAbi([
  'event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce)',
  'function authorizationState(address authorizer, bytes32 nonce) view returns (bool)',
  'function transferWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s)',
])

/** 交易里 EIP-3009 授权的失效时间；不是该类交易时返回 null。区块时间到达它时授权就已失效。 */
export function authorizationExpiry(raw: Hex): bigint | null {
  const { data } = parseTransaction(raw)
  if (!data || data === '0x') return null
  try {
    const { functionName, args } = decodeFunctionData({ abi: eip3009Abi, data })
    return functionName === 'transferWithAuthorization' ? args[4] : null
  } catch {
    return null
  }
}

export function connect(rpcUrl: string) {
  const chain = defineChain({
    id: LOCAL_CHAIN_ID,
    name: 'local',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  })
  // 只信任配置里的那个地址：跟随重定向，或按 EIP-3668 去取合约指定的网址，请求就会离开启动时核对过的本机节点
  return createPublicClient({ chain, transport: http(rpcUrl, { retryCount: 2, timeout: 20_000, fetchOptions: { redirect: 'error' } }), cacheTime: 0, ccipRead: false })
}

export type Client = ReturnType<typeof connect>

/** 会读取链上状态的方法；它们的第二个参数都是区块。 */
const STATE_READS = new Set(['eth_call', 'eth_estimateGas', 'eth_simulateV1', 'eth_getBalance', 'eth_getCode', 'eth_getTransactionCount'])

/**
 * 把全部状态读取钉死在同一个区块上的客户端。多步读取若各自取 latest 或只认高度，中途出块或分叉就会把两个
 * 时刻的状态拼在一起，让诚实代币看起来出了故障。按哈希定位（EIP-1898）时，该区块不可用只会报错，不会换成别的区块。
 */
export function pinnedTo(client: Client, blockHash: Hash): Client {
  const request = (({ method, params }: { method: string; params?: unknown[] }, options?: object) => client.request(
    { method, params: STATE_READS.has(method) ? [params![0], { blockHash }, ...params!.slice(2)] : params } as never, options,
  )) as Client['request']
  return createPublicClient({ chain: client.chain, cacheTime: 0, ccipRead: false, transport: () => ({ config: { ...client.transport, request }, request }) }) as Client
}

/** 该区块是否仍在主链上。 */
export async function isCanonical(client: Client, { number, hash }: { number: bigint; hash: Hash }): Promise<boolean> {
  try {
    return (await client.getBlock({ blockNumber: number })).hash === hash
  } catch (err) {
    if (err instanceof BlockNotFoundError) return false
    if (isTransportError(err)) throw err
    // 有的节点对超出链头的高度直接报参数错误：重组缩短了主链，该区块自然不在上面
    if ((await client.getBlockNumber()) < number) return false
    throw err
  }
}

export async function assertLocalChain(client: Client): Promise<void> {
  const id = await client.getChainId()
  if (id !== LOCAL_CHAIN_ID) throw new Error(`只允许本地测试链 ${LOCAL_CHAIN_ID}，RPC 返回 ${id}`)
}

export const finalitySchema = z.strictObject({
  /** finalized / safe：以节点标签为准，且仍需满足 confirmations；latest：只看确认数，仅限本地链。 */
  tag: z.enum(['finalized', 'safe', 'latest']),
  confirmations: z.int().min(1),
})
export type Finality = z.infer<typeof finalitySchema>

/** 已最终确定的最高区块；链太短时返回 -1。 */
export async function finalHeight(client: Client, finality: Finality): Promise<number> {
  const head = Number(await client.getBlockNumber())
  const confirmed = head - finality.confirmations
  if (finality.tag === 'latest') return Math.max(confirmed, -1)
  const tagged = await client.getBlock({ blockTag: finality.tag })
  return Math.max(Math.min(confirmed, Number(tagged.number)), -1)
}

/** 重组后交易可能落在比签名时更低的高度，查找事件时往前多看这么多块。 */
const REORG_MARGIN = 512

/** 查找签名之后事件的起始区块。最终高度可能远远落后于签名高度，起点越过终点时节点会拒绝整个查询。 */
export function eventsFrom(startBlock: number, toBlock: bigint): bigint {
  return BigInt(Math.min(Math.max(startBlock - REORG_MARGIN, 0), Number(toBlock)))
}

export interface Fees {
  maxFeePerGas: bigint
  maxPriorityFeePerGas: bigint
}

/** 预留 50% base fee 上涨空间。 */
export async function currentFees(client: Client): Promise<Fees> {
  const [block, tip] = await Promise.all([client.getBlock({ blockTag: 'latest' }), client.estimateMaxPriorityFeePerGas()])
  if (block.baseFeePerGas === null) throw new Error('该链不支持 EIP-1559')
  return { maxFeePerGas: (block.baseFeePerGas * 3n) / 2n + tip, maxPriorityFeePerGas: tip }
}

export const OP_GAS_PRICE_ORACLE: Address = '0x420000000000000000000000000000000000000F'

const opOracleAbi = parseAbi([
  'function getL1Fee(bytes) view returns (uint256)',
  'function getOperatorFee(uint256) view returns (uint256)',
])

type Unsigned = { nonce: number; to: Address; value: bigint; data: Hex; gas: bigint; accessList?: AccessList } & Fees

/**
 * OP Stack 按当前价格在 gas * price 之外为这笔交易收取的 L1 数据费与 operator fee；其他链为 0。
 * getL1Fee 要的是未签名交易的 RLP，签名的 68 字节由合约自己加上；把签过名的交易交给它就会重复计费。
 */
async function rollupCharge(client: Client, { nonce, to, value, data, gas, maxFeePerGas, maxPriorityFeePerGas, accessList = [] }: Unsigned): Promise<bigint> {
  const raw = serializeTransaction({ type: 'eip1559', chainId: LOCAL_CHAIN_ID, nonce, to, value, data, gas, maxFeePerGas, maxPriorityFeePerGas, accessList })
  const code = await client.getCode({ address: OP_GAS_PRICE_ORACLE })
  if (code === undefined || code === '0x') return 0n
  const oracle = { address: OP_GAS_PRICE_ORACLE, abi: opOracleAbi } as const
  const [l1Fee, operatorFee] = await Promise.all([
    client.readContract({ ...oracle, functionName: 'getL1Fee', args: [raw] }),
    // Isthmus 升级之前没有该方法，调用会回滚；节点读不到状态则必须报错重试，当成 0 会低估费用
    client.readContract({ ...oracle, functionName: 'getOperatorFee', args: [gas] }).catch(async (err: unknown) => {
      if (await isContractFault(client, OP_GAS_PRICE_ORACLE, err)) return 0n
      throw err
    }),
  ])
  return l1Fee + operatorFee
}

/** 为一笔新交易预留的 rollup 费用：实际收费之外再留 50% 余量，等待上链期间还可能涨价。 */
export async function rollupFee(client: Client, tx: Unsigned): Promise<bigint> {
  return ((await rollupCharge(client, tx)) * 3n) / 2n
}

/**
 * 已签名的交易要能上链，发送者现在必须拥有的余额。rollup 费用按实际收费计，不含余量：
 * 原生币归集签的是「余额 − 含余量的手续费」，若连余量也要求，费用稍涨就会把付得起的交易误判为付不起。
 */
export async function requiredBalance(client: Client, raw: Hex): Promise<bigint> {
  const { type, nonce = 0, to, value = 0n, data = '0x', gas = 0n, maxFeePerGas = 0n, maxPriorityFeePerGas = 0n, accessList } = parseTransaction(raw)
  // 本系统只签这一种；别的类型没有 maxFeePerGas，照算会把手续费当成 0
  if (type !== 'eip1559' || !to) throw new Error('只能核算 EIP-1559 转账交易')
  return value + gas * maxFeePerGas
    + (await rollupCharge(client, { nonce, to, value, data, gas, maxFeePerGas, maxPriorityFeePerGas, accessList: accessList ?? [] }))
}

/**
 * 回执里 gasUsed * effectiveGasPrice 之外实际扣掉的费用：OP Stack 的 L1 数据费与 operator fee；其他链为 0。
 * operator fee 只以系数形式出现在回执里，Jovian 升级起换算公式不同，以 daFootprintGasScalar 非零为标志；存款类交易不收。
 */
export function receiptRollupFee(receipt: TransactionReceipt): bigint {
  const r = receipt as unknown as Record<'type' | 'l1Fee' | 'operatorFee' | 'operatorFeeScalar' | 'operatorFeeConstant' | 'daFootprintGasScalar', Hex | bigint | null | undefined>
  if (r.type === '0x7e' || (r.type as string) === 'deposit') return 0n
  // 节点会用 0x 表示空值
  const read = (v: Hex | bigint | null | undefined) => (v == null || v === '0x' ? null : BigInt(v))
  const l1Fee = read(r.l1Fee) ?? 0n
  const operatorFee = read(r.operatorFee)
  if (operatorFee !== null) return l1Fee + operatorFee
  const scaled = receipt.gasUsed * (read(r.operatorFeeScalar) ?? 0n)
  return l1Fee + ((read(r.daFootprintGasScalar) ?? 0n) > 0n ? scaled * 100n : scaled / 1_000_000n) + (read(r.operatorFeeConstant) ?? 0n)
}

/** 发送者为这笔交易付出的全部手续费：执行、L1 数据与 operator fee，以及 blob。 */
export function receiptCost(receipt: TransactionReceipt): bigint {
  return receipt.gasUsed * receipt.effectiveGasPrice + receiptRollupFee(receipt) + (receipt.blobGasUsed ?? 0n) * (receipt.blobGasPrice ?? 0n)
}

/** 与 n 等字节长度的全 0xff 上界值，确保 native.transfer 的 L1 数据费预估不低于最终实际发送值的编码成本。 */
export function worstByteValue(n: bigint): bigint {
  if (n <= 0n) return 0n
  return BigInt(`0x${'ff'.repeat(Math.ceil(n.toString(16).length / 2))}`)
}

/** 自取消只是一笔付给自己的空转账。 */
export const CANCEL_GAS = 21_000n

/** 一笔不带数据的原生币转账的完整成本，含 OP Stack 的 L1 费用；自取消即 value 为 0。L1 费用随金额的字节数略有增加。 */
export async function plainTransferCost(client: Client, to: Address, nonce: number, fees: Fees, value = 0n): Promise<bigint> {
  return CANCEL_GAS * fees.maxFeePerGas + (await rollupFee(client, { nonce, to, value: worstByteValue(value), data: '0x', gas: CANCEL_GAS, ...fees }))
}

/** 节点或网络层面的失败（应重试），区别于合约执行失败。错误链里只要有合约自己的回滚，就不算：合约不能把回滚包装成网络故障来躲过核查。 */
export function isTransportError(err: unknown): boolean {
  return (
    err instanceof BaseError &&
    err.walk((e) => e instanceof ContractFunctionRevertedError || e instanceof ExecutionRevertedError || (e instanceof BaseError && e.name.startsWith('OffchainLookup'))) === null &&
    err.walk(
      (e) =>
        e instanceof HttpRequestError ||
        e instanceof TimeoutError ||
        e instanceof LimitExceededRpcError ||
        e instanceof ResourceUnavailableRpcError,
    ) !== null
  )
}

/**
 * 同步判定明确的合约回滚或本地 ABI 输出解码故障（无需发 RPC）：
 * 1. 错误链包含结构化合约回滚或 ABI 解码错误（EIP-1474 code=3 ExecutionReverted / ContractFunctionReverted /
 *    ContractFunctionZeroData / RawContractError / AbiDecoding* / AbiErrorSignatureNotFound / InvalidBytesLength）；
 * 2. 纯本地合约输出解码失败：错误链包含 ContractFunctionExecutionError 且不含任何 RPC/调用/传输层错误
 *    （说明 eth_call 已成功取回字节，异常 100% 源自 viem 本地解码合约返回数据，永久覆盖 InvalidBytesBooleanError 等全部解码异常）。
 * 严禁基于错误文本正则排除，防止恶意合约通过 `revert("missing trie node")` 伪装成节点裁剪。
 */
export function isContractRevertError(err: unknown): boolean {
  if (!(err instanceof BaseError) || isTransportError(err)) return false
  if (
    err.walk(
      (e) =>
        e instanceof ContractFunctionRevertedError ||
        e instanceof ContractFunctionZeroDataError ||
        e instanceof ExecutionRevertedError ||
        e instanceof RawContractError ||
        e instanceof AbiDecodingDataSizeTooSmallError ||
        e instanceof AbiDecodingZeroDataError ||
        e instanceof AbiErrorSignatureNotFoundError ||
        (e instanceof BaseError && (e.name.startsWith('AbiDecoding') || e.name === 'InvalidBytesLengthError')),
    ) !== null
  ) {
    return true
  }
  const hasContractExec = err.walk((e) => e instanceof ContractFunctionExecutionError) !== null
  const hasRpcOrTransport =
    err.walk(
      (e) =>
        e instanceof RpcRequestError ||
        e instanceof CallExecutionError ||
        e instanceof HttpRequestError ||
        e instanceof TimeoutError,
    ) !== null
  return hasContractExec && !hasRpcOrTransport
}

/**
 * 统一判定合约执行/返回故障（以「结构化合约/解码错误 + 同区块 getCode 金丝雀」区分恶意合约与节点网络/裁剪/RPC -32000 瞬态错）：
 * 1. 网络/传输层错误（isTransportError）-> 无条件 false；
 * 2. 结构化合约回滚与 ABI 解码错误（isContractRevertError）-> 无条件 true（杜绝 revert("missing trie node") 伪装）；
 * 3. 无自订文本参数的 EVM 异常终止（Anvil -32003 TransactionRejectedRpcError，如 invalid() 0xfe / OOG；
 *    或 Geth 风格 -32000 InvalidInputRpcError 且消息确属 out of gas / invalid opcode / execution halted / stack limit / max code size）：
 *    在同一 blockNumber（或 latest）执行不运行字节码的 eth_getCode 金丝雀探针；仅当金丝雀成功（证实该块状态树完整可读）时返回 true，
 *    否则返回 false（原样上抛重试，绝不因 RPC -32000 header not found / missing trie node 误熔断诚实代币）。
 */
export async function isContractFault(
  client: Client,
  token: Address,
  err: unknown,
  blockNumber?: bigint,
): Promise<boolean> {
  if (!(err instanceof BaseError) || isTransportError(err)) return false
  if (isContractRevertError(err)) return true

  const hasTxRejected = err.walk((e) => e instanceof TransactionRejectedRpcError) !== null
  const hasInvalidInput = err.walk((e) => e instanceof InvalidInputRpcError) !== null
  if (!hasTxRejected && !hasInvalidInput) return false

  if (!hasTxRejected && hasInvalidInput) {
    const msg = `${err.shortMessage ?? ''} ${err.message ?? ''}`
    if (!/\b(out of gas|invalid opcode|invalid jump|write protection|call depth|memory limit|execution halted|stack (limit|underflow|overflow)|max code size)\b/i.test(msg)) {
      return false
    }
  }

  try {
    await client.getCode({ address: token, ...(blockNumber === undefined ? { blockTag: 'latest' as const } : { blockNumber }) })
    return true
  } catch {
    return false
  }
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
