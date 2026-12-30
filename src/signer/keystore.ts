import { ECDH } from 'node:crypto'
import { chmodSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { keccak256, toHex, type Address, type Hex, type LocalAccount } from 'viem'
import { generatePrivateKey, HDKey, privateKeyToAccount, publicKeyToAddress } from 'viem/accounts'

const SEED_FILE = 'deposit.seed'
const RELAYER_FILE = 'relayer.key'
const BUYER_FILE = 'x402-buyer.key'
const ASYNC_INDEX_CHUNK = 256
/** 充值地址所在的 BIP-44 账户；在线服务只拿到这一层的 xpub。 */
export const DEPOSIT_ACCOUNT_PATH = "m/44'/60'/0'"

/**
 * 全系统唯一接触私钥的地方，只存在于签名机进程。
 * 充值地址由种子派生；gas 站（relayer）与 x402 小额付款账户各用与种子无关的独立私钥，可以分别轮换。
 */
export class Keystore {
  readonly xpub: string
  readonly relayer: LocalAccount
  /** Part C 之前生成的密钥目录没有它，此时为 null。 */
  readonly buyer: LocalAccount | null
  readonly #account: HDKey
  readonly #external: HDKey
  readonly #addressIndex = new Map<string, number>()
  #indexedUpTo = -1
  #indexing: Promise<void> | null = null

  constructor(mnemonic: string, relayerKey: Hex, buyerKey?: Hex) {
    if (!validateMnemonic(mnemonic, wordlist)) throw new Error('种子文件内容无效')
    this.#account = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic)).derive(DEPOSIT_ACCOUNT_PATH)
    this.#external = this.#account.deriveChild(0)
    this.xpub = this.#account.publicExtendedKey
    this.relayer = privateKeyToAccount(relayerKey)
    this.buyer = buyerKey ? privateKeyToAccount(buyerKey) : null
  }

  deposit(index: number): LocalAccount {
    return privateKeyToAccount(toHex(this.#external.deriveChild(index).privateKey!))
  }

  depositAddress(index: number): Address {
    const compressed = this.#external.deriveChild(index).publicKey!
    const uncompressed = ECDH.convertKey(compressed, 'secp256k1', undefined, 'hex', 'uncompressed') as string
    return publicKeyToAddress(`0x${uncompressed}` as Hex)
  }

  #depositAddressLower(index: number): string {
    const compressed = this.#external.deriveChild(index).publicKey!
    const uncompressed = ECDH.convertKey(compressed, 'secp256k1', undefined, undefined, 'uncompressed') as Buffer
    return `0x${keccak256(uncompressed.subarray(1)).slice(-40)}`
  }

  /** 判断目标地址是否属于 [0, maxIndex] 内的热种子派生地址；按需缓存地址索引以加速重复查重。 */
  hasDepositAddress(target: Address, maxIndex: number): boolean {
    const needle = target.toLowerCase()
    const cached = this.#addressIndex.get(needle)
    if (cached !== undefined) return cached <= maxIndex
    while (this.#indexedUpTo < maxIndex) if (this.#indexNext() === needle) return true
    return false
  }

  #indexNext(): string {
    const index = this.#indexedUpTo + 1
    const address = this.#depositAddressLower(index)
    this.#addressIndex.set(address, index)
    this.#indexedUpTo = index
    return address
  }

  /** 异步分片查重：每处理一批即让出事件循环，避免首次填充大范围索引缓存时冻结签名机 IPC；并发的查询共用同一批，不重复派生。 */
  async hasDepositAddressAsync(target: Address, maxIndex: number): Promise<boolean> {
    const needle = target.toLowerCase()
    const cached = this.#addressIndex.get(needle)
    if (cached !== undefined) return cached <= maxIndex
    while (this.#indexedUpTo < maxIndex) {
      await (this.#indexing ??= this.#indexChunk(maxIndex).finally(() => { this.#indexing = null }))
      if (this.#addressIndex.has(needle)) break
    }
    return (this.#addressIndex.get(needle) ?? Infinity) <= maxIndex
  }

  async #indexChunk(maxIndex: number): Promise<void> {
    const end = Math.min(this.#indexedUpTo + ASYNC_INDEX_CHUNK, maxIndex)
    while (this.#indexedUpTo < end) this.#indexNext()
    await new Promise<void>((r) => setImmediate(r))
  }

  static load(dir: string): Keystore {
    const read = (name: string): string => {
      const path = join(dir, name)
      try {
        // 必须为普通文件（拒绝符号链接）且组与其他用户不得有任何权限
        const st = lstatSync(path)
        if (!st.isFile()) throw new Error('必须是普通文件，拒绝符号链接')
        if ((st.mode & 0o077) !== 0) throw new Error('权限必须是 0600')
        return readFileSync(path, 'utf8').trim()
      } catch (err) {
        // 只报告固定文件名和错误码/固定原因，不回显目录参数或文件内容
        const reason = (err as NodeJS.ErrnoException).code ?? (err instanceof Error ? err.message : '权限必须是 0600')
        throw new Error(`无法读取密钥文件 ${name}: ${reason}`)
      }
    }
    const readKey = (name: string): Hex => {
      const key = read(name)
      if (!/^0x[0-9a-f]{64}$/.test(key)) throw new Error(`${name} 格式不正确`)
      return key as Hex
    }
    const relayerKey = readKey(RELAYER_FILE)
    return new Keystore(read(SEED_FILE), relayerKey, present(dir, BUYER_FILE) ? readKey(BUYER_FILE) : undefined)
  }

  /** 生成全新的测试密钥；已存在时拒绝覆盖。 */
  static init(dir: string): Keystore {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    if ([SEED_FILE, RELAYER_FILE, BUYER_FILE].some((name) => present(dir, name))) throw new Error('密钥已存在，拒绝覆盖')
    writeSecret(dir, SEED_FILE, generateMnemonic(wordlist, 256))
    writeSecret(dir, RELAYER_FILE, generatePrivateKey())
    return Keystore.initBuyer(dir)
  }

  /** 为已有的密钥目录补一个 x402 付款账户；已存在时拒绝覆盖。 */
  static initBuyer(dir: string): Keystore {
    if (present(dir, BUYER_FILE)) throw new Error('付款账户密钥已存在，拒绝覆盖')
    Keystore.load(dir)
    writeSecret(dir, BUYER_FILE, generatePrivateKey())
    return Keystore.load(dir)
  }
}

/** 目录项是否存在。悬空的符号链接也算：当成不存在，就会把配置错误说成没有配置。 */
function present(dir: string, name: string): boolean {
  return lstatSync(join(dir, name), { throwIfNoEntry: false }) !== undefined
}

function writeSecret(dir: string, name: string, content: string): void {
  writeFileSync(join(dir, name), `${content}\n`, { mode: 0o600, flag: 'wx' })
  chmodSync(join(dir, name), 0o600)
}
