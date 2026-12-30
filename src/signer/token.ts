import { type Address, type Hash, type Hex } from 'viem'
import { eip3009Abi, isContractFault, pinnedTo, type Client } from '../shared/chain.ts'
import { errorMessage } from '../shared/log.ts'

/** 一份 EIP-3009 授权在链上的身份。 */
export interface Auth { authorizer: Address; nonce: Hex }

/** 代币合约自身的只读方法故障（区别于节点错误）。签发时等同预演失败，结算时立即熔断。 */
export class TokenFault extends Error {
  constructor(cause: unknown) {
    super(errorMessage(cause), { cause })
  }
}

/** 代币只读调用的统一出口：确属合约故障时转成 TokenFault，节点错误原样抛出等待重试。at 是区块高度、区块哈希，省略时为最新。 */
export async function readToken<T>(
  client: Client, token: Address, at: bigint | Hash | undefined, read: (chain: Client, blockNumber?: bigint) => Promise<T>,
): Promise<T> {
  const [chain, blockNumber] = typeof at === 'string' ? [pinnedTo(client, at), undefined] : [client, at]
  try {
    return await read(chain, blockNumber)
  } catch (err) {
    if (await isContractFault(chain, token, err, blockNumber)) throw new TokenFault(err)
    throw err
  }
}

export function authorizationUsed(client: Client, token: Address, { authorizer, nonce }: Auth, blockNumber?: bigint): Promise<boolean> {
  return client.readContract({
    address: token, abi: eip3009Abi, functionName: 'authorizationState', args: [authorizer, nonce],
    ...(blockNumber === undefined ? {} : { blockNumber }),
  })
}

export const lower = (a: string): string => a.toLowerCase()
export const authKey = (a: Auth): string => `${lower(a.authorizer)}:${lower(a.nonce)}`

export function sameAddress(a: Address | null | undefined, b: Address): boolean {
  return a != null && lower(a) === lower(b)
}
