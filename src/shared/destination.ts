import { getAddress, isAddress, keccak256, recoverTypedDataAddress, stringToHex, zeroAddress, type Address, type Hex } from 'viem'
import { z } from 'zod'
import { LOCAL_CHAIN_ID } from './chain.ts'

/**
 * 冷地址变更授权。三名保管人离线持钥，任意两人对同一份 EIP-712 消息签名才生效；
 * 新冷地址自己也要签一次，证明有人真的持有它的私钥（防止抄错地址造成永久损失）。
 */
export const GUARDIAN_COUNT = 3
export const GUARDIAN_THRESHOLD = 2

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const SECP256K1_HALF_N = SECP256K1_N >> 1n

/** 强制 EIP-2 低-s（0 < s <= N/2）、0 < r < N 与正规 v ∈ {27, 28}，杜绝签名延展性与非正规编码。 */
function isCanonicalSignature(sig: Hex): boolean {
  if (!/^0x[0-9a-f]{130}$/.test(sig)) return false
  const r = BigInt(`0x${sig.slice(2, 66)}`)
  const s = BigInt(`0x${sig.slice(66, 130)}`)
  const v = Number.parseInt(sig.slice(130, 132), 16)
  return r > 0n && r < SECP256K1_N && s > 0n && s <= SECP256K1_HALF_N && (v === 27 || v === 28)
}

export const checksumAddress = z
  .string()
  .refine((v) => isAddress(v) && getAddress(v) === v, '必须是带 EIP-55 校验和的地址') as unknown as z.ZodType<Address>
export const uintString = z.string().regex(/^(0|[1-9]\d{0,77})$/, '必须是十进制非负整数')
const bytes32 = z.string().regex(/^0x[0-9a-f]{64}$/) as unknown as z.ZodType<Hex>
const signature = z.string().regex(/^0x[0-9a-f]{130}$/) as unknown as z.ZodType<Hex>

export const destinationChangeSchema = z.strictObject({
  /** 绑定到一套具体部署，防止跨部署重放。 */
  deployment: bytes32,
  previousDestination: checksumAddress,
  newDestination: checksumAddress,
  /** 从 1 开始，每次必须恰好 +1。 */
  nonce: z.int().min(1),
  /** Unix 秒；只在提交时检查。 */
  expiresAt: z.int().positive(),
})
export type DestinationChange = z.infer<typeof destinationChangeSchema>

export const authorizationSchema = z.strictObject({
  change: destinationChangeSchema,
  guardianSignatures: z.array(signature).min(GUARDIAN_THRESHOLD).max(GUARDIAN_COUNT),
  destinationSignature: signature,
})
export type Authorization = z.infer<typeof authorizationSchema>

export function deploymentId(xpub: string): Hex {
  return keccak256(stringToHex(`collector-deployment:${xpub}`))
}

export function changeTypedData(change: DestinationChange) {
  return {
    domain: { name: 'Collector Cold Destination', version: '1', chainId: LOCAL_CHAIN_ID },
    types: {
      DestinationChange: [
        { name: 'deployment', type: 'bytes32' },
        { name: 'previousDestination', type: 'address' },
        { name: 'newDestination', type: 'address' },
        { name: 'nonce', type: 'uint256' },
        { name: 'expiresAt', type: 'uint256' },
      ],
    },
    primaryType: 'DestinationChange',
    message: { ...change, nonce: BigInt(change.nonce), expiresAt: BigInt(change.expiresAt) },
  } as const
}

/** 纯函数校验：不读时钟、不访问网络，每次签名前都可以重新执行。不通过时返回原因。 */
export async function checkAuthorization(
  auth: Authorization,
  expected: { deployment: Hex; previous: Address | null; nonce: number; guardians: readonly Address[] },
): Promise<string | null> {
  const { change } = auth
  if (change.deployment !== expected.deployment) return '授权不属于本部署'
  if (change.nonce !== expected.nonce) return `nonce 必须是 ${expected.nonce}`
  if (change.previousDestination !== (expected.previous ?? zeroAddress)) return 'previousDestination 与当前冷地址不一致'
  if (change.newDestination === zeroAddress || change.newDestination === change.previousDestination) return '新冷地址无效'

  if (expected.guardians.some((g) => g === zeroAddress)) return '保管人列表不能包含零地址'

  const typedData = changeTypedData(change)
  const recover = async (sig: Hex): Promise<Address | null> => {
    if (!isCanonicalSignature(sig)) return null
    const addr = await recoverTypedDataAddress({ ...typedData, signature: sig }).catch(() => null)
    return addr && addr !== zeroAddress ? addr : null
  }
  const signers = new Set<Address>()
  for (const sig of auth.guardianSignatures) {
    const signer = await recover(sig)
    if (signer === null || !expected.guardians.includes(signer)) return '存在无效或非保管人的签名'
    signers.add(signer)
  }
  if (signers.size < GUARDIAN_THRESHOLD) return `需要 ${GUARDIAN_THRESHOLD} 名不同保管人的签名`
  const destSigner = await recover(auth.destinationSignature)
  if (destSigner === null || destSigner !== change.newDestination) return '新冷地址没有完成持钥证明'
  return null
}
