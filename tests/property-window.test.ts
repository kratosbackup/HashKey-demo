import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { parseEther, parseGwei, parseUnits, type Hex } from 'viem'
import { Rejection, type Proposal } from '../src/shared/protocol.ts'
import { World } from '../src/sim/world.ts'
import { Random, seeds } from './fuzz.ts'

const STEPS = 200
const USERS = 12
const BUDGET = { relayer: '0.012', sweep: '0.003' }

/**
 * 攻击者随机签名、任意压住或放出签名、跳跃时间、重启签名机、选择何时查询结算。
 * 只看链上区块核对：任意起点的 24 小时窗口内，两类手续费都不超过各自预算。
 */
for (const seed of seeds(2)) {
  test(`INV-9 滑动 24 小时预算，种子 ${seed}`, async (t) => {
    const random = new Random(seed)
    const world = await World.create(t, {
      flavor: 'normal', users: USERS, limits: { relayerDailyBudget: BUDGET.relayer },
      guards: { sweepFeeDailyBudget: BUDGET.sweep, cooldownSeconds: 0, maxProposalsPerHour: 1000 },
    })
    const { env } = world
    for (const { index } of world.users) {
      await world.deposit(index, env.usd, parseUnits('100000', 6))
      await world.deposit(index, 'native', parseEther('50'))
    }
    world.baseFeeGwei = 15
    await world.mine(4)
    const held: { id: string; raw: Hex }[] = []
    const sent: string[] = []
    const signed: Hex[] = []
    const codes = new Map<string, number>()
    let hour = 0

    for (let step = 0; step < STEPS; step++) {
      switch (random.weighted({ sign: 45, release: 16, settle: 18, jump: 20, restart: 1 })) {
        case 'sign': {
          const relayed = random.chance(0.5)
          const p: Proposal = {
            id: randomUUID(), attempt: 0, chainId: 31337, index: random.int(0, USERS - 1), destination: env.cold.address,
            ...(relayed
              ? { method: 'erc3009.transferWithAuthorization', asset: env.usd, amount: parseUnits('100', 6).toString() }
              : { method: 'native.transfer', asset: 'native' as const, amount: parseEther('0.05').toString() }),
            maxFeePerGas: parseGwei(String(random.int(20, 50))).toString(), maxPriorityFeePerGas: parseGwei('1.8').toString(),
          }
          try {
            const { raw } = await env.signer.propose(p)
            held.push({ id: p.id, raw })
            signed.push(raw)
          } catch (err) {
            if (!(err instanceof Rejection)) throw err
            codes.set(err.code, (codes.get(err.code) ?? 0) + 1)
          }
          break
        }
        case 'release': {
          // 一次放出全部压住的签名，按最不利的顺序集中上链
          world.baseFeeGwei = random.int(1, 45)
          for (const h of held.splice(0)) {
            await env.chain.sendRawTransaction({ serializedTransaction: h.raw }).catch(() => {})
            sent.push(h.id)
          }
          await world.mine(4)
          break
        }
        case 'settle':
          for (const id of sent) if (random.chance(0.9)) await env.signer.settle(id)
          break
        case 'jump':
          hour += random.pick([1, 6, 12, 23, 25])
          await world.jump(hour, random.int(10, 20))
          break
        case 'restart':
          await env.processes.signer.kill9()
          await env.restartSigner()
          break
      }
    }

    // 收尾：降价并重播全部签名。放出时出价不足的会被节点拒收，但攻击者手里的签名不会消失
    world.baseFeeGwei = 1
    await world.mine(1)
    for (const raw of signed) await env.chain.sendRawTransaction({ serializedTransaction: raw }).catch(() => {})
    await world.mine(4)

    const spends: { at: number; relayer: bigint; sweep: bigint }[] = []
    const users = new Set(world.users.map((u) => u.address.toLowerCase()))
    const head = await env.chain.getBlockNumber()
    for (let n = 1n; n <= head; n++) {
      const block = await env.chain.getBlock({ blockNumber: n, includeTransactions: true })
      for (const tx of block.transactions) {
        const from = tx.from.toLowerCase()
        if (from !== env.relayer.toLowerCase() && !users.has(from)) continue
        const receipt = await env.chain.getTransactionReceipt({ hash: tx.hash })
        const fee = receipt.gasUsed * receipt.effectiveGasPrice
        spends.push({ at: Number(block.timestamp), relayer: users.has(from) ? 0n : fee, sweep: users.has(from) ? fee : 0n })
      }
    }
    for (const start of spends) {
      const window = spends.filter((s) => s.at >= start.at && s.at < start.at + 86_400)
      const total = (key: 'relayer' | 'sweep') => window.reduce((sum, s) => sum + s[key], 0n)
      assert.ok(total('relayer') <= parseEther(BUDGET.relayer), `INV-9：relayer 24 小时支出 ${total('relayer')}`)
      assert.ok(total('sweep') <= parseEther(BUDGET.sweep), `INV-9：充值地址 24 小时手续费 ${total('sweep')}`)
    }
    assert.ok(spends.length > 2 && codes.has('BUDGET_EXCEEDED'), `覆盖不足：上链 ${spends.length}，拒绝 ${JSON.stringify([...codes])}`)
    t.diagnostic(`签名 ${signed.length} 笔，上链 ${spends.length} 笔，模拟 ${hour} 小时，拒绝 ${JSON.stringify(Object.fromEntries(codes))}`)
  })
}
