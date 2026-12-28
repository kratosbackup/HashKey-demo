import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import type { Address } from 'viem'
import { HDKey, hdKeyToAccount, type HDAccount } from 'viem/accounts'

/** gas 站在 txs 表里的 from_index；充值地址从 0 开始。 */
export const GAS_STATION_INDEX = -1

const MAX_INDEX = 0x7fffffff

/**
 * BIP-44 布局：
 *   充值地址  m/44'/60'/0'/0/{index}
 *   gas 站    m/44'/60'/1'/0/0   （独立 account，不会与充值地址重叠）
 */
export class HdWallet {
  readonly gasStation: Address
  readonly #root: HDKey

  constructor(mnemonic: string) {
    if (!validateMnemonic(mnemonic, wordlist)) throw new Error('助记词无效（单词或校验和错误）')
    this.#root = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic))
    this.gasStation = this.account(GAS_STATION_INDEX).address
  }

  account(index: number): HDAccount {
    if (index === GAS_STATION_INDEX) return hdKeyToAccount(this.#root, { path: `m/44'/60'/1'/0/0` })
    if (!Number.isInteger(index) || index < 0 || index > MAX_INDEX) throw new Error(`派生序号越界: ${index}`)
    return hdKeyToAccount(this.#root, { path: `m/44'/60'/0'/0/${index}` })
  }

  address(index: number): Address {
    return this.account(index).address
  }
}
