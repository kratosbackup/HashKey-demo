import { ECDH } from 'node:crypto'
import type { Address, Hex } from 'viem'
import { HDKey, publicKeyToAddress } from 'viem/accounts'

/** 只用账户层 xpub（m/44'/60'/0'）派生充值地址 0/{index}，没有签名能力。 */
export class AddressBook {
  readonly #external: HDKey

  constructor(xpub: string) {
    let account: HDKey
    try {
      account = HDKey.fromExtendedKey(xpub)
    } catch {
      throw new Error('DEPOSIT_XPUB 不是合法的扩展公钥')
    }
    // 有人误填 xprv 时必须拒绝，且不能回显
    if (account.privateKey) throw new Error('DEPOSIT_XPUB 是扩展私钥，拒绝启动；请立即视其为已泄露')
    if (account.depth !== 3) throw new Error("DEPOSIT_XPUB 必须是账户层 m/44'/60'/0' 的扩展公钥")
    this.#external = account.deriveChild(0)
  }

  address(index: number): Address {
    const compressed = this.#external.deriveChild(index).publicKey!
    const uncompressed = ECDH.convertKey(compressed, 'secp256k1', undefined, 'hex', 'uncompressed') as string
    return publicKeyToAddress(`0x${uncompressed}` as Hex)
  }
}
