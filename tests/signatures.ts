import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { decodeFunctionData, parseTransaction, type Address, type Hex } from 'viem'
import { eip3009Abi, erc20Abi } from '../src/shared/chain.ts'
import type { Env } from './harness.ts'

export interface Decoded {
  operation: string
  index: number
  /** 钱最终付给谁。 */
  recipient: Address
  kind: 'native' | 'topup' | 'cancel' | 'erc20' | 'eip3009'
  /** relayer 或充值地址为这笔交易最多付出的原生币（不含归集本金）。 */
  maxCost: bigint
  topUp: bigint
  nonce: number
  sender: Address
  authNonce: Hex | null
  open: boolean
}

/** 直接解析签名机落盘的原始交易，不相信签名机自己记录的收款方与金额。 */
export function signed(env: Env): Decoded[] {
  const db = new DatabaseSync(env.paths.signerDb, { readOnly: true })
  try {
    const rows = db
      .prepare('SELECT o.id, o.method, o.idx, o.sender, o.status, s.raw FROM signatures s JOIN operations o ON o.id = s.operation_id ORDER BY s.rowid')
      .all() as { id: string; method: string; idx: number; sender: Address; status: string; raw: Hex }[]
    return rows.map((row) => {
      const tx = parseTransaction(row.raw)
      const base = {
        operation: row.id, index: row.idx, sender: row.sender, nonce: tx.nonce ?? 0, open: row.status === 'open',
        maxCost: tx.gas! * tx.maxFeePerGas!, topUp: 0n, authNonce: null,
      }
      assert.equal(tx.chainId, 31337)
      const to = tx.to!.toLowerCase() as Address
      if (tx.data === undefined || tx.data === '0x') {
        const isRelayer = row.sender === env.relayer
        // 自取消：relayer 或充值地址付给自己的空交易，只为消费 nonce
        if (to === row.sender.toLowerCase() && (tx.value ?? 0n) === 0n) {
          assert.equal(tx.gas, 21_000n, '自取消只用 21,000 gas')
          return { ...base, kind: 'cancel', recipient: to, topUp: 0n }
        }
        return { ...base, kind: isRelayer ? 'topup' : 'native', recipient: to, topUp: isRelayer ? (tx.value ?? 0n) : 0n }
      }
      // INV-2：带 calldata 的交易只可能是白名单代币上的两个方法，且不附带原生币
      assert.equal(tx.value ?? 0n, 0n, 'INV-2：代币调用不得附带原生币')
      if (to === env.usd.toLowerCase()) {
        const { functionName, args } = decodeFunctionData({ abi: eip3009Abi, data: tx.data })
        assert.equal(functionName, 'transferWithAuthorization')
        assert.equal((args[0] as string).toLowerCase(), env.book.address(row.idx).toLowerCase())
        return { ...base, kind: 'eip3009', recipient: (args[1] as string).toLowerCase() as Address, authNonce: args[5] as Hex }
      }
      assert.equal(to, env.plain.toLowerCase(), 'INV-2：调用了白名单外的合约')
      const { functionName, args } = decodeFunctionData({ abi: erc20Abi, data: tx.data })
      assert.equal(functionName, 'transfer', 'INV-2：只允许 transfer')
      return { ...base, kind: 'erc20', recipient: (args[0] as string).toLowerCase() as Address }
    })
  } finally {
    db.close()
  }
}

/** INV-1、INV-2、INV-6：对新产生的签名逐条检查；cold 是签名时已授权的冷地址。 */
export function checkSignatures(env: Env, all: Decoded[], from: number, cold: Address): void {
  for (const s of all.slice(from)) {
    const expected = s.kind === 'cancel' ? s.sender : s.kind === 'topup' ? env.book.address(s.index) : cold
    assert.equal(s.recipient, expected.toLowerCase(), `INV-1：${s.kind} 付给了未授权地址`)
  }
  for (const group of Map.groupBy(all, (s) => s.operation).values()) {
    assert.equal(new Set(group.map((s) => `${s.sender}:${s.nonce}`)).size, 1, 'INV-6：同一操作的签名必须共享同一 (sender, nonce) 互斥')
    const authNonces = new Set(group.map((s) => s.authNonce).filter((n) => n !== null))
    assert.ok(authNonces.size <= 1, 'INV-6：同一操作的 EIP-3009 签名必须共享同一 authNonce')
  }
}
