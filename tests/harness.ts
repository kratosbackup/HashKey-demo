import { spawn, type ChildProcess } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  createTestClient,
  getAddress,
  http,
  keccak256,
  parseAbi,
  parseEther,
  publicActions,
  walletActions,
  zeroAddress,
  type Abi,
  type Address,
  type Hex,
  type Transport,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { combine } from '../src/offline/authorize.ts'
import { AddressBook } from '../src/online/addresses.ts'
import type { Config } from '../src/online/config.ts'
import { OnlineService } from '../src/online/service.ts'
import { LedgerStore } from '../src/online/store.ts'
import { changeTypedData, type Authorization, type DestinationChange } from '../src/shared/destination.ts'
import { SignerClient } from '../src/shared/protocol.ts'
import type { PolicyInput } from '../src/signer/policy.ts'

process.env.LOG_LEVEL ??= 'silent'

const root = (path: string) => fileURLToPath(new URL(`../${path}`, import.meta.url))
export const CONFIRMATIONS = 3

export const tokenAbi = parseAbi([
  'event Transfer(address indexed from, address indexed to, uint256 value)',
  'function mint(address to, uint256 value)',
  'function mintTwo(address a, uint256 x, address b, uint256 y)',
  'function fakeTransfer(address to, uint256 value)',
  'function setMode(uint8 m)',
  'function balanceOf(address) view returns (uint256)',
])
export const Mode = { Normal: 0, TransferReverts: 1, TransferReturnsFalse: 2, BalanceReverts: 3 } as const
export const disperserAbi = parseAbi(['function pay(address to) payable', 'function payAndRevertInner(address to) payable'])

// ---- 合约编译 ----

type Artifact = { abi: Abi; evm: { bytecode: { object: string }; deployedBytecode: { object: string } } }
let compiled: Record<string, Artifact> | undefined

export function artifact(name: string): { abi: Abi; bytecode: Hex; runtime: Hex } {
  if (!compiled) {
    const solc = createRequire(import.meta.url)('solc') as { compile(input: string): string }
    const files = ['MockUSD.sol', 'TestFixtures.sol', 'EdgeTokens.sol']
    const output = JSON.parse(
      solc.compile(
        JSON.stringify({
          language: 'Solidity',
          sources: Object.fromEntries(files.map((f) => [f, { content: readFileSync(root(`contracts/${f}`), 'utf8') }])),
          settings: {
            optimizer: { enabled: true },
            outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } },
          },
        }),
      ),
    )
    const errors = (output.errors ?? []).filter((e: { severity: string }) => e.severity === 'error')
    if (errors.length > 0) throw new Error(errors.map((e: { formattedMessage: string }) => e.formattedMessage).join('\n'))
    compiled = Object.assign({}, ...files.map((f) => output.contracts[f])) as Record<string, Artifact>
  }
  const a = compiled[name]!
  return { abi: a.abi, bytecode: `0x${a.evm.bytecode.object}`, runtime: `0x${a.evm.deployedBytecode.object}` }
}

// ---- 子进程 ----

export class Process {
  output = ''
  readonly child: ChildProcess
  readonly #exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }>

  constructor(t: TestContext, command: string, args: string[], env: NodeJS.ProcessEnv = {}) {
    this.child = spawn(command, args, { env: { PATH: process.env.PATH, ...env }, stdio: ['ignore', 'pipe', 'pipe'] })
    this.child.stdout!.on('data', (c: Buffer) => (this.output += c))
    this.child.stderr!.on('data', (c: Buffer) => (this.output += c))
    this.#exited = new Promise((resolve, reject) => {
      this.child.once('error', reject)
      this.child.once('close', (code, signal) => resolve({ code, signal }))
    })
    t.after(() => void this.child.kill('SIGKILL'))
  }

  exit = () => this.#exited

  async until(text: string, timeoutMs = 20_000): Promise<void> {
    for (const deadline = Date.now() + timeoutMs; !this.output.includes(text); await sleep(10)) {
      if (this.child.exitCode !== null || this.child.signalCode !== null) throw new Error(`进程提前退出，未出现“${text}”:\n${this.output}`)
      if (Date.now() > deadline) throw new Error(`等待“${text}”超时:\n${this.output}`)
    }
  }

  /** 从外部发送真实的 SIGKILL（kill -9），进程没有任何清理机会。 */
  async kill9(): Promise<void> {
    this.child.kill('SIGKILL')
    const { signal } = await this.#exited
    if (signal !== 'SIGKILL') throw new Error(`进程不是被 SIGKILL 终止的: ${signal}`)
  }
}

export async function runNode(t: TestContext, args: string[], env: NodeJS.ProcessEnv = {}) {
  const p = new Process(t, process.execPath, args, env)
  const { code } = await p.exit()
  return { code, output: p.output }
}

// ---- 测试环境 ----

/**
 * 高负载下连接偶尔中断，viem 会自动重发请求；若第一次其实已送达，节点会回答「已导入」。
 * 交易此时已在内存池里，等同于发送成功。
 */
function idempotentHttp(url: string): Transport {
  return (options) => {
    const transport = http(url)(options)
    const request = (async (args: { method: string; params?: unknown[] }) => {
      try {
        return await transport.request(args as never)
      } catch (err) {
        if (args.method === 'eth_sendRawTransaction' && /already (imported|known)/i.test(String(err))) return keccak256(args.params![0] as Hex)
        throw err
      }
    }) as typeof transport.request
    return { ...transport, request }
  }
}

export interface Options {
  finality?: PolicyInput['finality']
  limits?: Partial<PolicyInput['limits']>
  maxIndex?: number
  policy?: Partial<PolicyInput> | ((base: PolicyInput) => PolicyInput)
  /** 普通 ERC-20 使用哪个合约夹具。 */
  plain?: 'PlainToken' | 'EdgeToken'
  /** 在签名机启动之前准备链上状态。 */
  authorize?: boolean
}

/** 每个用例独占：随机端口的 anvil、临时目录、全新随机密钥、独立签名机进程。 */
export async function setup(t: TestContext, options: Options = {}) {
  const anvil = new Process(t, 'anvil', ['--host', '127.0.0.1', '--port', '0'])
  await anvil.until('Listening on')
  const rpcUrl = `http://${/Listening on (127\.0\.0\.1:\d+)/.exec(anvil.output)![1]}`
  const funder = privateKeyToAccount(generatePrivateKey())
  const chain = createTestClient({ mode: 'anvil', chain: foundry, transport: idempotentHttp(rpcUrl), account: funder, cacheTime: 0, pollingInterval: 10 })
    .extend(publicActions)
    .extend(walletActions)
  await chain.setBalance({ address: funder.address, value: parseEther('1000000') })

  const wait = async (hash: Hex) => {
    const receipt = await chain.waitForTransactionReceipt({ hash })
    if (receipt.status !== 'success') throw new Error(`测试交易失败: ${hash}`)
    return receipt
  }
  const deploy = async (name: string, args: unknown[] = [], value = 0n): Promise<Address> => {
    const { abi, bytecode } = artifact(name)
    return getAddress((await wait(await chain.deployContract({ abi, bytecode, args, value } as never))).contractAddress!)
  }
  const usd = await deploy('MockUSD')
  const plain = await deploy(options.plain ?? 'PlainToken')

  const dir = mkdtempSync(join(tmpdir(), 'a2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const paths = {
    dir,
    keys: join(dir, 'keys'),
    policy: join(dir, 'policy.json'),
    signerDb: join(dir, 'signer.db'),
    socket: join(dir, 'ipc', 's.sock'),
    ledger: join(dir, 'ledger.db'),
  }
  const init = await runNode(t, [root('src/signer/main.ts'), 'init', '--keys', paths.keys])
  if (init.code !== 0) throw new Error(init.output)
  const { xpub, relayer, deployment } = JSON.parse(init.output) as { xpub: string; relayer: Address; deployment: Hex }

  const guardianKeys = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey()))
  const base: PolicyInput = {
    chainId: 31337,
    rpcUrl,
    finality: options.finality ?? { tag: 'latest', confirmations: CONFIRMATIONS },
    guardians: guardianKeys.map((g) => g.address),
    maxIndex: options.maxIndex ?? 50,
    nativeMinSweep: '0.01',
    tokens: [
      { symbol: 'mUSD', address: usd, decimals: 6, mode: 'eip3009', domain: { name: 'Mock USD', version: '1' }, minSweep: '1', nativePerToken: '0.0003', maxUnverified: '1000000000', usdCeiling: '1' },
      { symbol: 'PLAIN', address: plain, decimals: 18, mode: 'erc20', minSweep: '1', nativePerToken: '0.01', maxUnverified: '1000000000', usdCeiling: '1' },
    ],
    limits: {
      maxFeePerGasGwei: '50',
      maxPriorityFeePerGasGwei: '5',
      gas: { native: 60_000, erc20: 120_000, eip3009: 160_000, topUp: 60_000 },
      maxCostPerTx: '0.005',
      minValueToCost: 1,
      maxTopUp: '0.005',
      maxTopUpPerAddressDaily: '0.01',
      relayerDailyBudget: '1',
      ...options.limits,
    },
    // Part A 用例不测护栏，放宽到不干扰；Part B 用例通过 options.policy 收紧
    guards: { clock: 'system', sweepFeeDailyBudget: '1000', cooldownSeconds: 0, maxProposalsPerHour: 1_000_000, breakerFailures: 1000, ethUsdCeiling: '10000' },
    authorizationTtlSeconds: 3600,
    ...(typeof options.policy === 'function' ? {} : options.policy),
  }
  const policy = typeof options.policy === 'function' ? options.policy(base) : base
  writeFileSync(paths.policy, JSON.stringify(policy))

  const signer = new SignerClient(paths.socket)
  const startSigner = async (env: NodeJS.ProcessEnv = {}) => {
    const p = new Process(t, process.execPath, [
      root('src/signer/main.ts'), 'start', '--keys', paths.keys, '--policy', paths.policy, '--db', paths.signerDb, '--socket', paths.socket,
    ], env)
    await p.until('签名机就绪')
    return p
  }

  /** 按离线流程签一份冷地址变更；测试可以覆盖任何字段来构造非法授权。 */
  const authorization = async (
    to: ReturnType<typeof privateKeyToAccount>,
    overrides: Partial<DestinationChange> = {},
    signers = guardianKeys.slice(0, 2),
  ): Promise<Authorization> => {
    const current = await signer.status().then((s) => s.destination).catch(() => null)
    const change: DestinationChange = {
      deployment,
      previousDestination: current?.address ?? zeroAddress,
      newDestination: to.address,
      nonce: (current?.nonce ?? 0) + 1,
      // 签名机按自己的时钟判断有效期，用例可能已把链上时间推到墙钟之后
      expiresAt: Math.max(Math.floor(Date.now() / 1000), Number((await chain.getBlock()).timestamp)) + 3600,
      ...overrides,
    }
    return combine(change, await Promise.all([...signers, to].map((s) => s.signTypedData(changeTypedData(change)))))
  }

  const cold = privateKeyToAccount(generatePrivateKey())
  const processes = { signer: await startSigner() }
  if (options.authorize !== false) await signer.authorizeDestination(await authorization(cold))

  const config: Config = {
    xpub,
    rpcUrls: [rpcUrl],
    signerSocket: paths.socket,
    dbPath: paths.ledger,
    maxUsers: (options.maxIndex ?? 50) + 1,
    startBlock: 0,
    pollIntervalMs: 50,
    reconcileIntervalMs: 3_600_000,
    stuckAfterMs: 3_600_000,
  }
  const store = new LedgerStore(paths.ledger)
  t.after(() => store.close())
  const book = new AddressBook(xpub)

  return {
    chain, rpcUrl, usd, plain, paths, policy, xpub, relayer, cold, guardianKeys, signer, processes, config, store, book,
    startSigner, authorization, wait, deploy,
    restartSigner: async (env: NodeJS.ProcessEnv = {}) => (processes.signer = await startSigner(env)),
    startOnline: (env: NodeJS.ProcessEnv = {}) =>
      new Process(t, process.execPath, [root('src/online/main.ts'), 'start'], {
        DEPOSIT_XPUB: xpub, RPC_URLS: rpcUrl, ALLOW_SINGLE_RPC: 'true', SIGNER_SOCKET: paths.socket, DB_PATH: paths.ledger,
        MAX_USERS: String(config.maxUsers), START_BLOCK: '0', POLL_INTERVAL_MS: '50', RECONCILE_INTERVAL_MS: '3600000', ...env,
      }),
    /** 进程内的在线服务，便于逐轮推进。 */
    online: (overrides: Partial<Config> = {}) => OnlineService.create({ ...config, ...overrides }, store),
    user: (ref: string) => store.allocate(ref, book, config.maxUsers),
    mine: (blocks: number) => chain.mine({ blocks }),
    send: async (to: Address, value: bigint) => wait(await chain.sendTransaction({ to, value })),
    call: async (address: Address, functionName: string, args: unknown[], value = 0n, abi: Abi = tokenAbi) =>
      wait(await chain.writeContract({ address, abi, functionName, args, value } as never)),
    balance: (address: Address) => chain.getBalance({ address }),
    tokenBalance: (token: Address, owner: Address) =>
      chain.readContract({ address: token, abi: tokenAbi, functionName: 'balanceOf', args: [owner] }),
  }
}

export type Env = Awaited<ReturnType<typeof setup>>

/** RPC 请求的区块参数指向的高度，按哈希定位的也解析成高度；latest 等标签返回 null。供模拟裁剪节点的代理使用。 */
export async function heightOf(chain: Env['chain'], block: unknown): Promise<bigint | null> {
  if (typeof block === 'object' && block !== null && 'blockHash' in block) {
    return (await chain.getBlock({ blockHash: block.blockHash as Hex })).number
  }
  return typeof block === 'string' && block.startsWith('0x') ? BigInt(block) : null
}

/** 推进服务与区块，直到没有未结束的操作，且没有可归集的账户。 */
export async function drain(service: OnlineService, env: Env, rounds = 60): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    await service.tick()
    if (i > CONFIRMATIONS && env.store.operations('open').length === 0) return
    await env.mine(1)
  }
  throw new Error(`归集没有在预期轮数内完成: ${JSON.stringify(env.store.operations('open').map((o) => [o.method, o.index]))}`)
}

/** 所有已成功上链、付款人为 from 的代币转账。 */
export async function transfersFrom(env: Env, token: Address, from: Address) {
  return env.chain.getContractEvents({ address: token, abi: tokenAbi, eventName: 'Transfer', args: { from }, fromBlock: 0n, strict: true })
}
