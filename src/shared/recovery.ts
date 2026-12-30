import { parseTransaction, type Address, type Hex } from 'viem'
import { erc20Abi, rollupFee, selfCancelCost, type Client, type Fees } from './chain.ts'
import { isRelayed, type Asset, type Proposal, type SignerStatus } from './protocol.ts'
import { isSelfCancelRaw } from './self-cancel.ts'

/** 充值地址自付操作卡住时怎样自愈。Sweeper 与 Dispatcher 共用这里的判断，两条链路各自只负责执行。 */

/** 已签出的一版提案。 */
export interface Signed { proposal: Proposal; raw: Hex }

const nonceOf = (raw: Hex): number => parseTransaction(raw).nonce ?? 0
const paused = (status: SignerStatus, asset: Asset): boolean => status.tokens.some((t) => t.address === asset && t.paused)

/**
 * 轮到它上链，余额却已付不起它自己的签名时，返回等价的拒绝码，照常走补气；否则返回 null。
 * 重组后同一地址有几笔未决操作时，前一笔会用掉后一笔签名时还在的手续费；若它又已签到费率上限，等替换被拒永远等不到。
 */
export async function unaffordable(client: Client, { proposal, raw }: Signed, sender: Address): Promise<string | null> {
  if (isRelayed(proposal.method)) return null
  const { nonce = 0, to, value = 0n, data = '0x', gas = 0n, maxFeePerGas = 0n, maxPriorityFeePerGas = 0n } = parseTransaction(raw)
  const [mined, balance, l1Fee] = await Promise.all([
    client.getTransactionCount({ address: sender }),
    client.getBalance({ address: sender }),
    rollupFee(client, { nonce, to: to!, value, data, gas, maxFeePerGas, maxPriorityFeePerGas }),
  ])
  if (nonce !== mined || balance >= value + gas * maxFeePerGas + l1Fee) return null
  return proposal.method === 'erc20.transfer' ? 'NEEDS_GAS' : 'INSUFFICIENT_BALANCE'
}

/**
 * 在途自付操作的替换被拒时，该以哪笔代币归集的名义补气；与缺手续费无关的拒绝返回 null。
 * raw 是它最近一版签名；suspended 是全部挂起的操作，清理交易据此找到它在为谁疏通 nonce。
 */
export async function remedyFor(
  next: Proposal, raw: Hex | null | undefined, code: string, status: SignerStatus, suspended: Signed[],
): Promise<{ asset: Asset; amount: bigint } | null> {
  if (isRelayed(next.method)) return null
  const named = ({ asset, amount }: Proposal) => ({ asset, amount: BigInt(amount) })
  if (code === 'NEEDS_GAS') return named(next)
  // 自取消付不起手续费时报余额不足；其他情形的余额不足是本金没了，补气无济于事
  if (code !== 'INSUFFICIENT_BALANCE') return null
  const cancelling = await isSelfCancelRaw(raw)
  if (next.method === 'erc20.transfer') return cancelling || paused(status, next.asset) ? named(next) : null
  if (!cancelling) return null
  const blocked = suspended.find(({ proposal: p, raw: other }) =>
    p.method === 'erc20.transfer' && p.index === next.index && nonceOf(other) >= nonceOf(raw!))
  return blocked ? named(blocked.proposal) : null
}

/**
 * 挂起的 erc20.transfer 仍占着敞口，按链上实况决定怎样让它有个了结：
 * cleanup 发 0 额原生币提案消费掉挡路的 nonce（它前面留有空洞，或代币已经消失）；
 * sweep 用同一 nonce 按当前市场价重发；topUp 先补手续费；null 表示现在无事可做。
 */
export async function recoverSuspended(
  client: Client, { proposal, raw }: Signed, sender: Address, fees: Fees, status: SignerStatus,
): Promise<'cleanup' | 'sweep' | 'topUp' | null> {
  if (proposal.method !== 'erc20.transfer' || proposal.asset === 'native') return null
  const [mined, native, held] = await Promise.all([
    client.getTransactionCount({ address: sender }),
    client.getBalance({ address: sender }),
    client.readContract({ address: proposal.asset, abi: erc20Abi, functionName: 'balanceOf', args: [sender] }).catch(() => null),
  ])
  if (nonceOf(raw) > mined || (held !== null && held < BigInt(proposal.amount))) {
    return native >= (await selfCancelCost(client, sender, mined, fees)) ? 'cleanup' : 'topUp'
  }
  if (held === null || paused(status, proposal.asset)) return null
  return native > 0n ? 'sweep' : 'topUp'
}
