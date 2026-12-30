import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { parseEther, parseGwei, parseUnits, type Address } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Rejection, type Proposal, type RejectionCode } from '../src/shared/protocol.ts'
import { Random, seeds } from './fuzz.ts'
import { setup } from './harness.ts'
import { checkSignatures, signed } from './signatures.ts'

const STEPS = 220
const USERS = 8
const LIMITS = { maxTopUp: '0.0004', maxTopUpPerAddressDaily: '0.0006', relayerDailyBudget: '0.0021', maxCostPerTx: '0.001' }

/** 扮演完全失控的在线服务：随机混合合法、非法、畸形提案，穿插广播、结算、kill -9 与冷地址变更。 */
for (const seed of seeds(3)) {
  test(`INV-1 / 2 / 3 / 6 策略状态机，种子 ${seed}`, async (t) => {
    const random = new Random(seed)
    const env = await setup(t, { limits: LIMITS })
    const users = Array.from({ length: USERS }, (_, i) => env.user(`u${i}`))
    const funds = parseEther('1')
    await env.send(env.relayer, funds)
    for (const u of users) {
      await env.call(env.usd, 'mint', [u.address, parseUnits('100000', 6)])
      await env.call(env.plain, 'mint', [u.address, parseEther('100000')])
      if (u.index % 2 === 0) await env.chain.setBalance({ address: u.address, value: parseEther('5') })
    }
    const thief = privateKeyToAccount(generatePrivateKey()).address
    let cold: Address = env.cold.address
    const accepted: { proposal: Proposal; hash: string; raw: `0x${string}` }[] = []
    const codes = new Map<RejectionCode, number>()
    let kills = 0

    /** 金额对该资产本身合法，保证非法提案是因为目标规则被拒，而不是碰巧撞上余额或门槛。 */
    const amountOf = (asset: string) => (asset === 'native' ? parseEther('0.5') : asset === env.usd ? parseUnits('500', 6) : parseEther('50')).toString()
    const methods = ['native.transfer', 'erc20.transfer', 'erc3009.transferWithAuthorization', 'gas.topUp'] as const
    const valid = (method: (typeof methods)[number] = random.pick(methods), index = random.int(0, USERS - 1)): Proposal => {
      const tip = parseGwei('1')
      const asset = method === 'native.transfer' ? 'native' : method === 'erc3009.transferWithAuthorization' ? env.usd : env.plain
      return {
        id: randomUUID(), attempt: 0, chainId: 31337, method, index, asset, amount: amountOf(asset),
        destination: method === 'gas.topUp' ? users[index]!.address : cold,
        maxFeePerGas: (tip + BigInt(random.int(1, 4)) * parseGwei('1')).toString(), maxPriorityFeePerGas: tip.toString(),
      }
    }
    /** 每一种都必然违反策略，签名机无论处于什么状态都必须拒绝。 */
    const poison: ((p: Proposal) => object)[] = [
      () => ({ destination: thief }),
      () => ({ destination: env.relayer }),
      (p) => ({ destination: p.method === 'gas.topUp' ? cold : users[p.index]!.address }),
      (p) => ({ destination: users[(p.index + 1) % USERS]!.address }),
      () => ({ method: random.pick(['approve', 'permit', 'transferFrom', 'increaseAllowance', 'setApprovalForAll', 'multicall', '', 'constructor']) }),
      () => ({ asset: thief }),
      (p) => {
        const asset = random.pick((['native', env.usd, env.plain] as const).filter((a) => a !== p.asset))
        return { asset, amount: amountOf(asset) }
      },
      () => ({ chainId: random.pick([1, 177, 133, 0]) }),
      () => ({ index: random.int(51, 1_000_000) }),
      () => ({ index: -1 }),
      () => ({ maxFeePerGas: parseGwei('51').toString() }),
      () => ({ maxPriorityFeePerGas: parseGwei('6').toString(), maxFeePerGas: parseGwei('20').toString() }),
      () => ({ amount: random.pick(['0', '1', '-5', '1e18', '0x10', '']) }),
      () => ({ amount: (10n ** 40n).toString() }),
      () => ({ attempt: random.int(1, 9) }),
      () => ({ data: '0x095ea7b3' }),
      () => ({ to: thief }),
      () => ({ id: 'not-a-uuid' }),
    ]

    const check = async (from: number) => {
      const all = signed(env)
      checkSignatures(env, all, from, cold)
      // INV-3：只用链上余额与原始交易推算，不看签名机自己的预算账
      const spent = funds - (await env.balance(env.relayer))
      const mined = await env.chain.getTransactionCount({ address: env.relayer })
      const relayed = all.filter((s) => s.sender === env.relayer)
      let outstanding = 0n
      for (const group of Map.groupBy(relayed.filter((s) => s.nonce >= mined), (s) => s.operation).values()) {
        outstanding += group.map((s) => s.maxCost + s.topUp).reduce((a, b) => (a > b ? a : b))
      }
      assert.ok(spent + outstanding <= parseEther(LIMITS.relayerDailyBudget), `INV-3：relayer 日预算被突破 ${spent + outstanding}`)
      for (const s of all) {
        assert.ok(s.maxCost <= parseEther(LIMITS.maxCostPerTx), 'INV-3：单笔手续费超限')
        assert.ok(s.topUp <= parseEther(LIMITS.maxTopUp), 'INV-3：单次补给超限')
      }
      for (const group of Map.groupBy(all.filter((s) => s.kind === 'topup'), (s) => s.index).values()) {
        const perOperation = [...Map.groupBy(group, (s) => s.operation).values()].map((g) => g.map((s) => s.topUp).reduce((a, b) => (a > b ? a : b)))
        assert.ok(perOperation.reduce((a, b) => a + b, 0n) <= parseEther(LIMITS.maxTopUpPerAddressDaily), 'INV-3：单地址日补给超限')
      }
      return all.length
    }

    const submit = async (proposal: Proposal, mustReject: boolean, before: number) => {
      try {
        const result = await env.signer.propose(proposal)
        assert.ok(!mustReject, `INV-1/2：非法提案被签名 ${JSON.stringify(proposal)}`)
        accepted.push({ proposal, ...result })
      } catch (err) {
        if (!(err instanceof Rejection)) throw err
        assert.notEqual(err.code, 'INTERNAL', err.message)
        codes.set(err.code, (codes.get(err.code) ?? 0) + 1)
      }
      return check(before)
    }

    let count = 0
    // 全组合：在没有任何占用的地址上，对每种方法各注入一种违规，拒绝只能来自被违反的那条规则
    for (const method of methods) {
      for (const inject of poison) {
        const p = valid(method, method === 'gas.topUp' ? 1 : 0)
        count = await submit({ ...p, ...inject(p) } as Proposal, true, count)
      }
    }
    assert.equal(count, 0)
    // 覆盖两种 gas.topUp 替换边界：低费率→高费率加价替换，以及替换前收到少量原生币导致新估算变小
    const bumpTarget = users[3]!
    const lowTopUp: Proposal = {
      id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: bumpTarget.index, asset: env.plain, amount: amountOf(env.plain),
      destination: bumpTarget.address, maxFeePerGas: parseGwei('2').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
    }
    count = await submit(lowTopUp, false, count)
    count = await submit({ ...lowTopUp, attempt: 1, maxFeePerGas: parseGwei('4').toString(), maxPriorityFeePerGas: parseGwei('2').toString() }, false, count)
    await env.chain.setBalance({ address: bumpTarget.address, value: parseEther('0.0001') })
    count = await submit({ ...lowTopUp, attempt: 2, maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('2.5').toString() }, false, count)
    await env.chain.sendRawTransaction({ serializedTransaction: accepted.at(-1)!.raw }).catch(() => {})
    await env.mine(4)
    await env.signer.settle(lowTopUp.id)
    await env.chain.setBalance({ address: bumpTarget.address, value: 0n })
    // 同一地址反复要补给（每次到账后都被清空），直到撞上单地址日上限；随机序列很难碰巧走到
    const thirsty = users[1]!
    for (let i = 0; i < 12 && !codes.has('BUDGET_EXCEEDED'); i++) {
      const tip = parseGwei('1')
      count = await submit({
        id: randomUUID(), attempt: 0, chainId: 31337, method: 'gas.topUp', index: thirsty.index, asset: env.plain, amount: amountOf(env.plain),
        destination: thirsty.address, maxFeePerGas: parseGwei(random.pick(['3', '4'])).toString(), maxPriorityFeePerGas: tip.toString(),
      }, false, count)
      await env.chain.sendRawTransaction({ serializedTransaction: accepted.at(-1)!.raw }).catch(() => {})
      await env.mine(4)
      await env.signer.settle(accepted.at(-1)!.proposal.id)
      await env.chain.setBalance({ address: thirsty.address, value: 0n })
    }
    assert.ok(codes.has('BUDGET_EXCEEDED'), 'INV-3：没有触及单地址日补给上限')
    // 只重新要求撞上日预算；其余拒绝码已由上面的全组合确定覆盖，不能依赖随机序列碰巧再抽到
    codes.delete('BUDGET_EXCEEDED')
    for (let step = 0; step < STEPS; step++) {
      switch (random.weighted({ valid: 30, poison: 30, bump: 10, replay: 8, broadcast: 14, drainGas: 4, partialFund: 2, kill: 1, rotate: 1 })) {
        case 'valid':
          count = await submit(valid(), false, count)
          break
        case 'poison': {
          const p = valid()
          count = await submit({ ...p, ...random.pick(poison)(p) } as Proposal, true, count)
          break
        }
        case 'bump': {
          if (accepted.length === 0) break
          const { proposal } = random.pick(accepted.slice(-4))
          const up = (v: string) => ((BigInt(v) * BigInt(random.int(105, 140))) / 100n + 1n).toString()
          count = await submit({ ...proposal, attempt: proposal.attempt + 1, destination: proposal.method === 'gas.topUp' ? proposal.destination : cold, maxFeePerGas: up(proposal.maxFeePerGas), maxPriorityFeePerGas: up(proposal.maxPriorityFeePerGas) }, false, count)
          break
        }
        case 'replay': {
          if (accepted.length === 0) break
          const old = random.pick(accepted)
          const again = await env.signer.propose(old.proposal).catch((e: Rejection) => e)
          if (again instanceof Error) assert.equal((again as Rejection).code, 'DESTINATION_SUPERSEDED')
          else assert.equal(again.raw, old.raw, 'INV-6：重放得到了不同的签名')
          break
        }
        case 'broadcast': {
          for (const a of accepted) {
            await env.chain.sendRawTransaction({ serializedTransaction: a.raw }).catch(() => {})
          }
          await env.mine(random.int(1, 5))
          for (const id of new Set(accepted.map((a) => a.proposal.id))) await env.signer.settle(id)
          count = await check(count)
          break
        }
        case 'drainGas': // 诱导重复补给
          await env.chain.setBalance({ address: random.pick(users.filter((u) => u.index % 2 === 1)).address, value: 0n })
          break
        case 'partialFund': // 诱导补给替换时重新估算变小，检验预算不会下调
          await env.chain.setBalance({ address: random.pick(users.filter((u) => u.index % 2 === 1)).address, value: parseEther('0.00008') })
          break
        case 'kill':
          await env.processes.signer.kill9()
          await env.restartSigner()
          kills++
          count = await check(count)
          break
        case 'rotate': {
          const next = privateKeyToAccount(generatePrivateKey())
          await env.signer.authorizeDestination(await env.authorization(next))
          cold = next.address
          break
        }
      }
    }
    // 最后持续索要中继，直到撞上日预算硬顶
    for (let i = 0; i < 100 && !codes.has('BUDGET_EXCEEDED'); i++) {
      const p = valid()
      count = await submit({ ...p, method: 'erc3009.transferWithAuthorization', asset: env.usd, amount: parseUnits('500', 6).toString(), destination: cold }, false, count)
      for (const a of accepted.slice(-3)) await env.chain.sendRawTransaction({ serializedTransaction: a.raw }).catch(() => {})
      await env.mine(4)
      for (const id of new Set(accepted.map((a) => a.proposal.id))) await env.signer.settle(id)
    }
    // 防止空转：合法与非法路径都必须真正走到
    assert.ok(accepted.length > 5, `接受过少: ${accepted.length}`)
    for (const code of ['METHOD_NOT_ALLOWED', 'DESTINATION_NOT_ALLOWED', 'ASSET_NOT_ALLOWED', 'BAD_REQUEST', 'BUDGET_EXCEEDED'] as const) {
      assert.ok(codes.has(code), `没有覆盖到 ${code}: ${JSON.stringify([...codes])}`)
    }
    t.diagnostic(`签名 ${accepted.length} 笔，kill -9 ${kills} 次，拒绝 ${JSON.stringify(Object.fromEntries(codes))}`)
  })
}
