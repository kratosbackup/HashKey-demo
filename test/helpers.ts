import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import {
  createTestClient,
  getAddress,
  http,
  parseAbi,
  parseGwei,
  publicActions,
  walletActions,
  type Abi,
  type Address,
  type Hex,
} from 'viem'
import { mnemonicToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import type { Config } from '../src/config.ts'
import { Store } from '../src/db.ts'
import { HdWallet } from '../src/hd.ts'
import { Collector } from '../src/service.ts'

process.env.LOG_LEVEL ??= 'silent'

export const MNEMONIC = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
export const COLD: Address = '0x000000000000000000000000000000000000dEaD'
export const CONFIRMATIONS = 3

export const tokenAbi = parseAbi([
  'function mint(address to, uint256 value)',
  'function setPaused(bool v)',
  'function setReturnsFalse(bool v)',
  'function balanceOf(address) view returns (uint256)',
])
export const disperserAbi = parseAbi(['function pay(address to) payable'])

type Artifact = { abi: Abi; evm: { bytecode: { object: string }; deployedBytecode: { object: string } } }
let compiled: Record<string, Artifact> | undefined

export function artifact(name: string): { abi: Abi; bytecode: Hex; runtime: Hex } {
  if (!compiled) {
    const solc = createRequire(import.meta.url)('solc') as { compile(input: string): string }
    const output = JSON.parse(
      solc.compile(
        JSON.stringify({
          language: 'Solidity',
          sources: { 'contracts.sol': { content: readFileSync(new URL('./contracts.sol', import.meta.url), 'utf8') } },
          settings: { outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } },
        }),
      ),
    )
    const errors = (output.errors ?? []).filter((e: { severity: string }) => e.severity === 'error')
    if (errors.length > 0) throw new Error(errors.map((e: { formattedMessage: string }) => e.formattedMessage).join('\n'))
    compiled = output.contracts['contracts.sol'] as Record<string, Artifact>
  }
  const a = compiled[name]!
  return { abi: a.abi, bytecode: `0x${a.evm.bytecode.object}`, runtime: `0x${a.evm.deployedBytecode.object}` }
}

async function startAnvil(t: TestContext): Promise<string> {
  const child = spawn('anvil', ['--port', '0'], { stdio: ['ignore', 'pipe', 'inherit'] })
  t.after(() => child.kill())
  return new Promise((resolve, reject) => {
    let out = ''
    child.once('error', reject)
    child.once('exit', (code) => reject(new Error(`anvil 退出: ${code}\n${out}`)))
    child.stdout.on('data', (chunk: Buffer) => {
      out += chunk
      const match = /Listening on ([\d.]+:\d+)/.exec(out)
      if (match) resolve(`http://${match[1]}`)
    })
  })
}

/** 每个用例一条独立的 anvil 链和一个独立的数据库文件。 */
export async function setup(t: TestContext, overrides: Partial<Config> = {}) {
  const rpcUrl = await startAnvil(t)
  const chain = createTestClient({
    mode: 'anvil',
    chain: foundry,
    transport: http(rpcUrl),
    account: mnemonicToAccount('test test test test test test test test test test test junk'),
    cacheTime: 0,
    pollingInterval: 20,
  })
    .extend(publicActions)
    .extend(walletActions)

  const dir = mkdtempSync(join(tmpdir(), 'collector-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const config: Config = {
    rpcUrl,
    chainId: foundry.id,
    mnemonic: MNEMONIC,
    coldAddress: COLD,
    tokens: [],
    nativeMinSweep: 10n ** 16n,
    confirmations: CONFIRMATIONS,
    startBlock: 0,
    nativeDetection: 'toplevel',
    pollIntervalMs: 100,
    reconcileIntervalMs: 3_600_000,
    stuckAfterMs: 3_600_000,
    maxFeePerGas: parseGwei('100'),
    dbPath: join(dir, 'collector.db'),
    ...overrides,
  }
  const wallet = new HdWallet(MNEMONIC)
  const store = new Store(config.dbPath)
  t.after(() => store.close())

  const wait = async (hash: Hex) => {
    const receipt = await chain.waitForTransactionReceipt({ hash })
    if (receipt.status !== 'success') throw new Error(`测试交易失败: ${hash}`)
    return receipt
  }

  return {
    chain,
    config,
    wallet,
    store,
    collector: (extra: Partial<Config> = {}) => Collector.create({ ...config, ...extra }, store, wallet),
    mine: (blocks: number) => chain.mine({ blocks }),
    send: async (to: Address, value: bigint) => wait(await chain.sendTransaction({ to, value })),
    deploy: async (name: string): Promise<Address> => {
      const { abi, bytecode } = artifact(name)
      // 节点返回的是全小写地址；真实配置由 loadConfig 强制校验和格式
      return getAddress((await wait(await chain.deployContract({ abi, bytecode }))).contractAddress!)
    },
    write: async (address: Address, abi: Abi, functionName: string, args: unknown[], value = 0n) =>
      wait(await chain.writeContract({ address, abi, functionName, args, value })),
    tokenBalance: (token: Address, owner: Address) =>
      chain.readContract({ address: token, abi: tokenAbi, functionName: 'balanceOf', args: [owner] }),
  }
}

/** 反复推进服务和区块，直到队列清空且没有在途交易。 */
export async function drain(collector: Collector, env: Pick<Awaited<ReturnType<typeof setup>>, 'store' | 'mine'>): Promise<void> {
  for (let i = 0; i < 40; i++) {
    await collector.tick()
    if (i > 0 && env.store.queueSize() === 0 && env.store.txs('pending').length === 0) return
    await env.mine(1)
  }
  throw new Error('归集没有在预期轮数内完成')
}
