import { encodeFunctionData, keccak256, parseAbi, parseEventLogs, parseSignature, recoverTypedDataAddress, WaitForTransactionReceiptTimeoutError, type Address, type Hash, type LocalAccount } from 'viem'
import { z } from 'zod'
import { connect, eip3009Abi, erc20Abi } from '../shared/chain.ts'
import { listenLocal, readJson } from '../shared/http.ts'
import { errorMessage } from '../shared/log.ts'
import { Database, META_SCHEMA } from '../shared/sqlite.ts'
import {
  bindingNonce, NETWORK, paymentPayloadSchema, requirementsSchema, transferTypedData, X402_VERSION,
  type PaymentPayload, type PaymentRequirements, type SettlementResponse,
} from '../shared/x402.ts'

const domainAbi = parseAbi(['function name() view returns (string)', 'function version() view returns (string)'])
const bodySchema = z.object({ x402Version: z.literal(X402_VERSION), paymentPayload: paymentPayloadSchema, paymentRequirements: requirementsSchema })

/** 等交易上链的时限；收费路由等 /settle 的时限必须比它长，见 resource-server.ts。 */
export const RECEIPT_TIMEOUT_MS = 10_000
const MAX_BROADCASTS = 3

export interface FacilitatorOptions {
  rpcUrl: string
  asset: Address
  /** 付 gas 的账户，由调用方注资；与归集系统的任何账户无关。 */
  account: LocalAccount
  /** 广播后回调：模拟环境关闭了自动出块，由它出块。 */
  onBroadcast?: () => Promise<void>
  /**
   * 默认关闭，与规范的字面流程一致。打开后，授权若已在链上按本次条款结算过且没有被领用，
   * 就认作已付款，而不是报告结算失败。只用于对照实验：说明抢跑攻击的根因之一是把「结算失败」当成「没付款」。
   */
  reconcile?: boolean
  /** 可选 SQLite 路径：持久化已领用的 (from, nonce)，避免 reconcile 模式下重启后被重放。 */
  statePath?: string
}

const CLAIM_SCHEMA = `${META_SCHEMA}
CREATE TABLE IF NOT EXISTS claimed (
  payer TEXT NOT NULL,
  nonce TEXT NOT NULL,
  tx_hash TEXT NOT NULL,
  claimed_at INTEGER NOT NULL,
  PRIMARY KEY (payer, nonce)
) STRICT;
`

type Verdict = { ok: true; payer: Address; settled: Hash | null } | { ok: false; reason: string; payer?: Address }

/** 本地 facilitator：/verify、/settle、/supported，按 scheme_exact_evm.md 的 eip3009 方式校验与结算。 */
export async function startFacilitator(options: FacilitatorOptions) {
  const { asset, account } = options
  const client = connect(options.rpcUrl)
  const claimed = new Set<string>()
  const db = options.statePath ? new Database(options.statePath, CLAIM_SCHEMA) : null
  const claimKey = (from: Address, nonce: string) => `${from.toLowerCase()}:${nonce.toLowerCase()}`
  const isClaimed = (from: Address, nonce: string): boolean => {
    if (claimed.has(claimKey(from, nonce))) return true
    return db?.get('SELECT 1 FROM claimed WHERE payer = ? AND nonce = ?', from.toLowerCase(), nonce.toLowerCase()) !== undefined
  }
  const markClaimed = (from: Address, nonce: string, txHash: Hash): void => {
    claimed.add(claimKey(from, nonce))
    db?.run(
      'INSERT OR IGNORE INTO claimed (payer, nonce, tx_hash, claimed_at) VALUES (?, ?, ?, ?)',
      from.toLowerCase(), nonce.toLowerCase(), txHash, Date.now(),
    )
  }

  async function verify(p: PaymentPayload, r: PaymentRequirements): Promise<Verdict> {
    const { authorization: a, signature, salt } = p.payload
    const bad = (reason: string): Verdict => ({ ok: false, reason, payer: a.from })
    if (r.scheme !== 'exact' || p.accepted.scheme !== 'exact') return bad('unsupported_scheme')
    if (r.network !== NETWORK || p.accepted.network !== NETWORK) return bad('invalid_network')
    if (r.asset !== asset || p.accepted.asset !== asset) return bad('invalid_payment_requirements')
    if (a.to !== r.payTo || p.accepted.payTo !== r.payTo) return bad('invalid_exact_evm_payload_recipient_mismatch')
    if (a.value !== r.amount || p.accepted.amount !== r.amount) return bad('invalid_exact_evm_payload_authorization_value_mismatch')

    // 提案：要求带请求绑定时，nonce 必须由条款、请求哈希和盐重建出来
    const { requestHash } = r.extra
    if (requestHash !== undefined && (typeof requestHash !== 'string' || !salt || bindingNonce(r, requestHash, salt) !== a.nonce)) {
      return bad('invalid_exact_evm_request_binding')
    }

    const [name, version] = await Promise.all([
      client.readContract({ address: asset, abi: domainAbi, functionName: 'name' }),
      client.readContract({ address: asset, abi: domainAbi, functionName: 'version' }),
    ])
    const signer = await recoverTypedDataAddress({ ...transferTypedData(asset, { name, version }, a), signature }).catch(() => null)
    if (signer !== a.from) return bad('invalid_exact_evm_payload_signature')
    if (await client.readContract({ address: asset, abi: eip3009Abi, functionName: 'authorizationState', args: [a.from, a.nonce] })) {
      const settled = options.reconcile ? await findSettlement(p) : null
      return settled ? { ok: true, payer: a.from, settled } : bad('invalid_transaction_state')
    }
    const { timestamp } = await client.getBlock({ blockTag: 'latest' })
    if (BigInt(a.validAfter) >= timestamp) return bad('invalid_exact_evm_payload_authorization_valid_after')
    if (BigInt(a.validBefore) <= timestamp) return bad('invalid_exact_evm_payload_authorization_valid_before')
    const balance = await client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [a.from] })
    if (balance < BigInt(a.value)) return bad('insufficient_funds')
    const simulated = await client.simulateContract({ account: account.address, ...settleCall(asset, p) }).then(() => true, () => false)
    return simulated ? { ok: true, payer: a.from, settled: null } : bad('invalid_transaction_state')
  }

  async function findSettlement({ payload: { authorization: a } }: PaymentPayload): Promise<Hash | null> {
    if (isClaimed(a.from, a.nonce)) return null
    const [event] = await client.getContractEvents({
      address: asset, abi: eip3009Abi, eventName: 'AuthorizationUsed', args: { authorizer: a.from, nonce: a.nonce }, fromBlock: 0n,
    })
    if (!event) return null
    const { logs } = await client.getTransactionReceipt({ hash: event.transactionHash })
    const paid = parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs })
      .some((l) => l.address.toLowerCase() === asset.toLowerCase() && l.args.from === a.from && l.args.to === a.to && l.args.value === BigInt(a.value))
    return paid ? event.transactionHash : null
  }

  /**
   * 广播结算交易。应答丢了不等于没送达：报成失败，买方就付了钱却拿不到内容。所以先按交易哈希问节点，
   * 已在内存池或已上链就算送达，否则重发同一份签名，链上最多执行一次。
   */
  async function submit(p: PaymentPayload): Promise<Hash> {
    const [{ baseFeePerGas }, nonce] = await Promise.all([
      client.getBlock({ blockTag: 'latest' }), client.getTransactionCount({ address: account.address, blockTag: 'pending' }),
    ])
    const raw = await account.signTransaction({
      type: 'eip1559', chainId: client.chain.id, nonce, to: asset, data: encodeFunctionData(settleCall(asset, p)),
      gas: 150_000n, maxFeePerGas: (baseFeePerGas ?? 0n) * 4n + 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n,
    })
    const hash = keccak256(raw)
    for (let tries = 1; ; tries++) {
      try {
        return await client.sendRawTransaction({ serializedTransaction: raw })
      } catch (err) {
        if (await client.getTransaction({ hash }).then(() => true, () => false)) return hash
        if (tries === MAX_BROADCASTS) throw err
      }
    }
  }

  async function settle(p: PaymentPayload, r: PaymentRequirements): Promise<SettlementResponse> {
    const failed = (errorReason: string, payer?: Address, transaction: Hash | '' = ''): SettlementResponse =>
      ({ success: false, errorReason, transaction, network: NETWORK, ...(payer && { payer }) })
    const verdict = await verify(p, r)
    if (!verdict.ok) return failed(verdict.reason, verdict.payer)
    const { payer } = verdict
    let transaction = verdict.settled
    if (!transaction) {
      transaction = await submit(p)
      await options.onBroadcast?.()
      try {
        const receipt = await client.waitForTransactionReceipt({ hash: transaction, timeout: RECEIPT_TIMEOUT_MS, pollingInterval: 50 })
        if (receipt.status !== 'success') return failed('invalid_transaction_state', payer, transaction)
      } catch (err) {
        if (err instanceof WaitForTransactionReceiptTimeoutError) return failed('settlement_pending', payer, transaction)
        throw err
      }
    }
    markClaimed(p.payload.authorization.from, p.payload.authorization.nonce, transaction)
    return { success: true, transaction, network: NETWORK, payer }
  }

  // 逐个处理结算，避免付 gas 账户的 nonce 相互冲突
  let queue: Promise<unknown> = Promise.resolve()
  const server = await listenLocal(async (req, res) => {
    const reply = (status: number, body: unknown) => void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    try {
      if (req.method === 'GET' && req.url === '/supported') {
        return reply(200, { kinds: [{ x402Version: X402_VERSION, scheme: 'exact', network: NETWORK }], extensions: [], signers: { 'eip155:*': [account.address] } })
      }
      if (req.method !== 'POST' || (req.url !== '/verify' && req.url !== '/settle')) return reply(404, {})
      const body = bodySchema.safeParse(await readJson(req))
      const settling = req.url === '/settle'
      if (!body.success) {
        return reply(400, settling ? { success: false, errorReason: 'invalid_payload', transaction: '', network: NETWORK } : { isValid: false, invalidReason: 'invalid_payload' })
      }
      const { paymentPayload: p, paymentRequirements: r } = body.data
      if (settling) {
        const result = queue.then(() => settle(p, r))
        queue = result.catch(() => {})
        return reply(200, await result)
      }
      const verdict = await verify(p, r)
      reply(200, verdict.ok ? { isValid: true, payer: verdict.payer } : { isValid: false, invalidReason: verdict.reason, payer: verdict.payer })
    } catch (err) {
      reply(500, { error: errorMessage(err) })
    }
  })
  return {
    ...server,
    close: async () => {
      await server.close()
      db?.close()
    },
  }
}

/** 任何持有授权的人都能构造这笔调用：EIP-3009 不限制提交者。 */
export function settleCall(asset: Address, { payload: { authorization: a, signature } }: PaymentPayload) {
  const { r, s, yParity } = parseSignature(signature)
  return {
    address: asset, abi: eip3009Abi, functionName: 'transferWithAuthorization',
    args: [a.from, a.to, BigInt(a.value), BigInt(a.validAfter), BigInt(a.validBefore), a.nonce, 27 + yParity, r, s],
  } as const
}
