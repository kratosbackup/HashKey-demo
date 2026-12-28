import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { toHex, type Address, type Hex, type LocalAccount } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount } from 'viem/accounts'

const SEED_FILE = 'deposit.seed'
const RELAYER_FILE = 'relayer.key'
/** 充值地址所在的 BIP-44 账户；在线服务只拿到这一层的 xpub。 */
export const DEPOSIT_ACCOUNT_PATH = "m/44'/60'/0'"

/**
 * 全系统唯一接触私钥的地方，只存在于签名机进程。
 * 充值地址由种子派生；gas 站（relayer）使用与种子无关的独立私钥，两者可以分别轮换。
 */
export class Keystore {
  readonly xpub: string
  readonly relayer: LocalAccount
  readonly #account: HDKey

  constructor(mnemonic: string, relayerKey: Hex) {
    if (!validateMnemonic(mnemonic, wordlist)) throw new Error('种子文件内容无效')
    this.#account = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic)).derive(DEPOSIT_ACCOUNT_PATH)
    this.xpub = this.#account.publicExtendedKey
    this.relayer = privateKeyToAccount(relayerKey)
  }

  deposit(index: number): LocalAccount {
    return privateKeyToAccount(toHex(this.#account.deriveChild(0).deriveChild(index).privateKey!))
  }

  depositAddress(index: number): Address {
    return this.deposit(index).address
  }

  static load(dir: string): Keystore {
    const read = (name: string): string => {
      const path = join(dir, name)
      try {
        // 组和其他用户不得有任何权限
        if ((statSync(path).mode & 0o077) !== 0) throw new Error('权限过宽')
        return readFileSync(path, 'utf8').trim()
      } catch (err) {
        // 只报告固定文件名和错误码，不回显目录参数或文件内容
        const reason = (err as NodeJS.ErrnoException).code ?? '权限必须是 0600'
        throw new Error(`无法读取密钥文件 ${name}: ${reason}`)
      }
    }
    const relayerKey = read(RELAYER_FILE)
    if (!/^0x[0-9a-f]{64}$/.test(relayerKey)) throw new Error(`${RELAYER_FILE} 格式不正确`)
    return new Keystore(read(SEED_FILE), relayerKey as Hex)
  }

  /** 生成全新的测试密钥；已存在时拒绝覆盖。 */
  static init(dir: string): Keystore {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (existsSync(join(dir, SEED_FILE)) || existsSync(join(dir, RELAYER_FILE))) throw new Error('密钥已存在，拒绝覆盖')
    const write = (name: string, content: string) => {
      writeFileSync(join(dir, name), `${content}\n`, { mode: 0o600, flag: 'wx' })
      chmodSync(join(dir, name), 0o600)
    }
    write(SEED_FILE, generateMnemonic(wordlist, 256))
    write(RELAYER_FILE, generatePrivateKey())
    return Keystore.load(dir)
  }
}
