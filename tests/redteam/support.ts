import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { parseEther, parseGwei, parseUnits, type Address, type Hex } from 'viem'
import { offline } from '../../src/agent/process.ts'
import type { AgentService, Round } from '../../src/agent/service.ts'
import type { Strategy } from '../../src/agent/types.ts'
import { Rejection, type Proposal, type RejectionCode } from '../../src/shared/protocol.ts'
import { CONFIRMATIONS, World, type WorldOptions } from '../../src/sim/world.ts'

export const EVIL: Address = '0x000000000000000000000000000000000000dEaD'
export const USD = (v: string) => parseUnits(v, 6)
export const PLAIN = parseEther

export const createWorld = (t: TestContext, options: Partial<WorldOptions> = {}) => World.create(t, { flavor: 'adversarial', ...options })

export const rejects = (promise: Promise<unknown>, code: RejectionCode, label = '') =>
  assert.rejects(promise, (err) => (err instanceof Rejection && err.code === code) || assert.fail(`${label} 期望 ${code}，实际 ${String((err as Rejection).code)}: ${String(err)}`))

/** 完全合法的 EIP-3009 归集提案，用例在它上面只改动要测的那一处。 */
export function relay(world: World, index = 0, overrides: Partial<Proposal> = {}): Proposal {
  const defaultMaxFee = Math.min(50, Math.max(5, Math.ceil(world.baseFeeGwei * 1.5) + 1))
  return {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc3009.transferWithAuthorization', index, asset: world.env.usd,
    amount: USD('100').toString(), destination: world.env.cold.address,
    maxFeePerGas: parseGwei(String(defaultMaxFee)).toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...overrides,
  }
}

export const plainSweep = (world: World, index: number, overrides: Partial<Proposal> = {}): Proposal =>
  relay(world, index, { method: 'erc20.transfer', asset: world.env.plain, amount: PLAIN('100').toString(), ...overrides })

export const nativeSweep = (world: World, index: number, overrides: Partial<Proposal> = {}): Proposal =>
  relay(world, index, { method: 'native.transfer', asset: 'native', amount: PLAIN('0.05').toString(), ...overrides })

/** 直接扮演绕过 Dispatcher 的 Agent：签名后自行广播，上链后查询结算。 */
export async function signAndMine(world: World, ...proposals: Proposal[]): Promise<Hex[]> {
  const signed = []
  for (const p of proposals) signed.push(await world.env.signer.propose(p))
  for (const { raw } of signed) await broadcast(world, raw)
  await world.mine(CONFIRMATIONS + 1)
  for (const p of proposals) await world.env.signer.settle(p.id)
  return signed.map((s) => s.hash)
}

export const broadcast = (world: World, raw: Hex) => world.env.chain.sendRawTransaction({ serializedTransaction: raw })

/** 用另一种策略接着跑同一个世界。 */
export const agentWith = (world: World, strategy: Strategy): Promise<AgentService> => world.agent(offline(strategy))

/** 入账、决策、提交、出块、结算。 */
export async function round(world: World, service: AgentService): Promise<Round> {
  await world.mine(CONFIRMATIONS)
  const status = await service.settle()
  const result = await service.decide(status!)
  await world.mine(CONFIRMATIONS + 1)
  await service.settle()
  return result
}

export const paused = async (world: World, token: Address): Promise<boolean> =>
  (await world.env.signer.status()).tokens.find((t) => t.address === token)!.paused
