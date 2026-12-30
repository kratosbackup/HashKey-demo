import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { parseEther, parseGwei, type Hex } from 'viem'
import { Dispatcher } from '../../src/agent/dispatcher.ts'
import { Journal } from '../../src/agent/journal.ts'
import { Sources } from '../../src/online/sources.ts'
import type { Method, Proposal } from '../../src/shared/protocol.ts'
import { referencePolicy } from '../../src/sim/world.ts'
import { CONFIRMATIONS, type Env } from '../harness.ts'
import { compileSolidity } from './hardening-helpers.ts'
import { PLAIN } from './support.ts'

export type User = ReturnType<Env['user']>
export type Driver = 'Sweeper' | 'Dispatcher'
export const DRIVERS: Driver[] = ['Sweeper', 'Dispatcher']

export const policy = (base: Parameters<typeof referencePolicy>[0]) => referencePolicy(base, {
  limits: { maxFeePerGasGwei: '50', maxPriorityFeePerGasGwei: '2' },
  guards: { cooldownSeconds: 0, maxProposalsPerHour: 1000, clock: 'chain' },
})

/** 预演（gasprice 为 0）时诚实，上链后把钱烧掉：第一笔归集就会触发熔断。 */
export const BURNING_SOL = `
pragma solidity ^0.8.20;
contract Burning {
    mapping(address => uint256) public balanceOf;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        balanceOf[tx.gasprice == 0 ? to : address(0xdead)] += v;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}`

export async function mineAt(env: Env, gwei: string, count = CONFIRMATIONS + 1) {
  for (let i = 0; i < count; i++) {
    await env.chain.setNextBlockBaseFeePerGas({ baseFeePerGas: parseGwei(gwei) })
    await env.mine(1)
  }
}

export function propose(env: Env, user: User, method: Method, over: Partial<Proposal> = {}): Proposal {
  return {
    id: randomUUID(), attempt: 0, chainId: 31337, method, index: user.index,
    asset: method === 'native.transfer' ? 'native' : method === 'erc3009.transferWithAuthorization' ? env.usd : env.plain,
    amount: (method === 'native.transfer' ? 0n : PLAIN('200')).toString(),
    destination: method === 'gas.topUp' ? user.address : env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(), ...over,
  }
}

export const bid = (max: string, tip = '1') => ({ maxFeePerGas: parseGwei(max).toString(), maxPriorityFeePerGas: parseGwei(tip).toString() })
export const nonceOf = (env: Env, user: User) => env.chain.getTransactionCount({ address: user.address })
export const plainStatus = async (env: Env) => (await env.signer.status()).tokens.find((x) => x.address === env.plain)!

/** 把 PLAIN 换成烧钱的实现；trip 用另一个地址上的归集把它熔断。 */
export async function burningPlain(env: Env) {
  const { abi, runtime } = compileSolidity(BURNING_SOL, 'Burning')
  await env.chain.setCode({ address: env.plain, bytecode: runtime })
  return {
    mint: (user: User, amount: bigint) => env.call(env.plain, 'mint', [user.address, amount], 0n, abi),
    async trip(gwei = '2') {
      const user = env.user('tripwire')
      await env.call(env.plain, 'mint', [user.address, PLAIN('100')], 0n, abi)
      await env.send(user.address, parseEther('0.05'))
      await mineAt(env, '2')
      const p = propose(env, user, 'erc20.transfer', { amount: PLAIN('100').toString() })
      await env.wait(await env.chain.sendRawTransaction({ serializedTransaction: (await env.signer.propose(p)).raw }))
      await mineAt(env, gwei)
      assert.equal((await env.signer.settle(p.id)).status, 'failed')
      assert.equal((await plainStatus(env)).paused, true, '前提：PLAIN 已熔断')
    },
  }
}

/** 同一套场景分别用 Sweeper 与 Dispatcher 驱动。 */
export async function drive(t: TestContext, env: Env, driver: Driver, { rpcUrl = env.rpcUrl, stuckAfterMs = 50 } = {}) {
  const journal = new Journal(join(env.paths.dir, 'journal.db'))
  t.after(() => journal.close())
  const service = driver === 'Sweeper' ? await env.online({ rpcUrls: [rpcUrl], stuckAfterMs }) : null
  const dispatcher = new Dispatcher(new Sources([rpcUrl]), journal, env.signer, env.store, stuckAfterMs)
  const attempts = (id: string) => (service ? env.store.attempts(id) : journal.attempts(id))
  return {
    attempts,
    /** 只记下提案、没存到签名：在 before-store-signature 崩溃时留下的状态。 */
    unsigned: (p: Proposal) => void (service ? env.store.addAttempt(p) : journal.record(p)),
    signed(p: Proposal, { hash, raw }: { hash: Hex; raw: Hex }) {
      this.unsigned(p)
      if (service) env.store.saveSignature(p.id, p.attempt, hash, raw)
      else journal.saveSignature(p, hash, raw)
    },
    open: (index: number, method: Method) => (service ? env.store.operations('open') : journal.operations('open'))
      .map((o) => ({ id: o.id, proposal: attempts(o.id)[0]!.proposal }))
      .find((o) => o.proposal.index === index && o.proposal.method === method),
    step: async () => {
      if (service) return service.tick()
      await dispatcher.track(await env.signer.status(), Number(await env.chain.getBlockNumber()))
    },
    /** Sweeper 自己扫描发起；Dispatcher 由 Agent 提交。 */
    async start(user: User, method: Method, amount: bigint): Promise<string> {
      if (service) await service.tick()
      else assert.equal((await dispatcher.submit([propose(env, user, method, { amount: amount.toString() })])).accepted, 1)
      return this.open(user.index, method)!.id
    },
  }
}

/** 深重组：丢弃交易池并退回快照。 */
export async function fork(env: Env, id: Hex) {
  await env.chain.request({ method: 'anvil_dropAllTransactions', params: [] } as never)
  await env.chain.revert({ id })
  await env.chain.setAutomine(true)
}
