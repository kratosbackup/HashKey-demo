import { parseTransaction, type Address, type Hex } from 'viem'
import { erc20Abi, isContractFault, requiredBalance, selfCancelCost, type Client, type Fees } from './chain.ts'
import { isRelayed, type Asset, type Method, type Proposal, type SignerStatus } from './protocol.ts'
import { CANCEL_FALLBACK_CODES, isSelfCancelRaw, staleReason } from './self-cancel.ts'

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
  const [mined, balance, needed] = await Promise.all([
    client.getTransactionCount({ address: sender }),
    client.getBalance({ address: sender }),
    requiredBalance(client, raw),
  ])
  if (nonceOf(raw) !== mined || balance >= needed) return null
  return proposal.method === 'erc20.transfer' ? 'NEEDS_GAS' : 'INSUFFICIENT_BALANCE'
}

/**
 * 在途自付操作的替换被拒时，该以哪笔代币归集的名义补气；与缺手续费无关的拒绝返回 null。
 * raw 是它最近一版签名；suspended 是全部挂起的操作，清理交易据此找到它在为谁疏通 nonce。
 */
export async function remedyFor(
  next: Proposal, raw: Hex | null | undefined, code: string, suspended: Signed[],
): Promise<{ asset: Asset; amount: bigint } | null> {
  if (isRelayed(next.method)) return null
  const named = ({ asset, amount }: Proposal) => ({ asset, amount: BigInt(amount) })
  if (code === 'NEEDS_GAS') return named(next)
  // 代币归集只能改签自取消、却连自取消也付不起时，同样报余额不足；补多少由签名机判断
  if (code !== 'INSUFFICIENT_BALANCE') return null
  if (next.method === 'erc20.transfer') return named(next)
  if (!(await isSelfCancelRaw(raw))) return null
  const blocked = suspended.find(({ proposal: p, raw: other }) =>
    p.method === 'erc20.transfer' && p.index === next.index && nonceOf(other) >= nonceOf(raw!))
  return blocked ? named(blocked.proposal) : null
}

/** 发起一笔新提案；返回拒绝码，成功或已有同类操作在途则为 null。 */
export type Start = (method: Method, sweep: { asset: Asset; amount: bigint }, destination: Address) => Promise<string | null>

/**
 * 挂起的自付归集一直占着敞口与手续费预算，按链上实况决定怎样让它有个了结：
 * cleanup 发 0 额原生币提案消费掉挡路的 nonce；sweep 用同一 nonce 按当前市场价重发；
 * topUp 先补手续费；null 表示现在无事可做。
 */
export async function recoveryStep(
  client: Client, { proposal, raw }: Signed, sender: Address, fees: Fees, status: SignerStatus,
): Promise<'cleanup' | 'sweep' | 'topUp' | null> {
  const { method, asset, amount } = proposal
  if (isRelayed(method)) return null
  const [mined, native] = await Promise.all([client.getTransactionCount({ address: sender }), client.getBalance({ address: sender })])
  const nonce = nonceOf(raw)
  if (nonce < mined) return null
  const reserve = await selfCancelCost(client, sender, mined, fees)
  // 余额够常规归集时，它会用同一个 nonce 覆盖旧签名，不必多花一笔清理；旧签名若付往已轮换的冷地址，则要抢在下一笔充值之前作废
  if (asset === 'native' && native >= BigInt(status.nativeMinSweep) + reserve && !(await staleReason(proposal, raw, status))) return null
  // 前面留有空洞、归集的是原生币（余额已付不起任何一版签名），或代币已不能再碰：只剩清理一途
  const hopeless = nonce > mined || asset === 'native' || paused(status, asset) || !((await held(client, asset, sender)) >= BigInt(amount))
  if (!hopeless) return native > 0n ? 'sweep' : 'topUp'
  if (native >= reserve) return 'cleanup'
  // 补气只能以代币归集的名义；原生币归集的地址等下一笔入账，哪怕只够付清理的手续费
  return asset === 'native' ? null : 'topUp'
}

/** 按 recoveryStep 的判断执行，一步走不通就换下一步；返回仍然存在的拒绝码。 */
export async function recoverSuspended(
  client: Client, stuck: Signed, sender: Address, fees: Fees, status: SignerStatus, start: Start,
): Promise<string | null> {
  const step = await recoveryStep(client, stuck, sender, fees, status)
  if (!step) return null
  const own = { asset: stuck.proposal.asset, amount: BigInt(stuck.proposal.amount) }
  const cold = status.destination!.address
  const topUp = () => start('gas.topUp', own, sender)
  const cleanup = async () => {
    const code = await start('native.transfer', { asset: 'native', amount: 0n }, cold)
    // 估算之后 L1 费用又上涨，清理交易付不起了
    return code === 'INSUFFICIENT_BALANCE' && own.asset !== 'native' ? topUp() : code
  }
  if (step !== 'sweep') return step === 'topUp' ? topUp() : cleanup()
  const code = await start('erc20.transfer', own, cold)
  if (code === 'NEEDS_GAS') return topUp()
  // 代币还在却再也发不出去（例如该地址被代币拉黑）；余额不足则是充值尚未终结，等它终结即可
  return code !== null && code !== 'INSUFFICIENT_BALANCE' && CANCEL_FALLBACK_CODES.has(code) ? cleanup() : code
}

/** 代币余额；合约自己读不出来时为 -1，节点错误原样抛出，不能把正常的归集误当成无可救药。 */
async function held(client: Client, token: Address, owner: Address): Promise<bigint> {
  try {
    return await client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner] })
  } catch (err) {
    if (await isContractFault(client, token, err)) return -1n
    throw err
  }
}
