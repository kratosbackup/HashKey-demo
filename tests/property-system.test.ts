import assert from 'node:assert/strict'
import { test } from 'node:test'
import { encodeFunctionData, keccak256, parseEther, parseGwei, parseUnits, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Random, seeds } from './fuzz.ts'
import { disperserAbi, setup, tokenAbi } from './harness.ts'
import { checkSignatures, signed } from './signatures.ts'

const STEPS = 90
const USERS = 4
const CONFIRMATIONS = 2

/** 端到端状态机：随机充值、出块、1～12 块真实回滚、kill -9 签名机、重启在线服务、变更冷地址，最后核对总账。 */
for (const seed of seeds(3)) {
  test(`INV-1 / 2 / 4 / 5 / 6 端到端状态机，种子 ${seed}`, async (t) => {
    const random = new Random(seed)
    const env = await setup(t, { finality: { tag: 'latest', confirmations: CONFIRMATIONS } })
    const disperser = await env.deploy('Disperser')
    const users = Array.from({ length: USERS }, (_, i) => env.user(`u${i}`))
    await env.send(env.relayer, parseEther('10'))
    await env.mine(3)
    const base = Number(await env.chain.getBlockNumber())
    const colds: Address[] = [env.cold.address]
    let service = await env.online({ stuckAfterMs: 300 })
    let signatures = 0
    const stats = { deposits: 0, reorgs: 0, deepest: 0, kills: 0, rotations: 0 }

    interface Deposit { hash: Hex; raw: Hex; payer: Address; value: bigint; asset: 'native' | Address; amount: bigint; index: number }
    const deposits: Deposit[] = []
    const send = async (d: Deposit) => {
      await env.chain.setBalance({ address: d.payer, value: d.value + parseEther('1') })
      await env.chain.sendRawTransaction({ serializedTransaction: d.raw })
    }
    const deposit = async () => {
      const user = random.pick(users)
      const payer = privateKeyToAccount(generatePrivateKey())
      const mint = (amount: bigint) => encodeFunctionData({ abi: tokenAbi, functionName: 'mint', args: [user.address, amount] })
      const unit = BigInt(random.int(2, 30))
      const kind = random.pick(['native', 'internal', 'usd', 'plain'] as const)
      const amount = kind === 'usd' ? unit * parseUnits('1', 6) : kind === 'plain' ? unit * parseEther('1') : unit * parseEther('0.02')
      const call = {
        native: { to: user.address, value: amount },
        internal: { to: disperser, value: amount, data: encodeFunctionData({ abi: disperserAbi, functionName: 'pay', args: [user.address] }) },
        usd: { to: env.usd, value: 0n, data: mint(amount) },
        plain: { to: env.plain, value: 0n, data: mint(amount) },
      }[kind]
      const raw = await payer.signTransaction({ type: 'eip1559', chainId: 31337, nonce: 0, gas: 300_000n, maxFeePerGas: parseGwei('30'), maxPriorityFeePerGas: parseGwei('1'), ...call })
      const d: Deposit = { hash: keccak256(raw), raw, payer: payer.address, value: call.value, amount, index: user.index, asset: kind === 'usd' ? env.usd : kind === 'plain' ? env.plain : 'native' }
      deposits.push(d)
      await send(d)
      stats.deposits++
    }
    const onChain = async (hash: Hex) => (await env.chain.getTransactionReceipt({ hash }).catch(() => null))?.status === 'success'

    const reorg = async () => {
      const depth = Math.min(random.int(1, 12), Number(await env.chain.getBlockNumber()) - base)
      if (depth < 1) return
      await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
      stats.reorgs++
      stats.deepest = Math.max(stats.deepest, depth)
      // 被回滚的归集交易可能还留在别人的内存池里，随机放回去
      const sweeps = env.store.operations().flatMap((o) => env.store.attempts(o.id)).filter((a) => a.raw !== null && random.chance(0.5))
      for (const d of deposits) if (!(await onChain(d.hash)) && random.chance(0.7)) await send(d)
      for (const a of sweeps) await env.chain.sendRawTransaction({ serializedTransaction: a.raw! }).catch(() => {})
      await env.mine(random.int(1, 4))
    }
    const inspect = () => {
      const all = signed(env)
      checkSignatures(env, all, signatures, colds.at(-1)!)
      signatures = all.length
    }

    for (let step = 0; step < STEPS; step++) {
      switch (random.weighted({ deposit: 25, mine: 15, tick: 40, reorg: 10, killSigner: 2, restartOnline: 4, rotate: 2 })) {
        case 'deposit': await deposit(); break
        case 'mine': await env.mine(random.int(1, 4)); break
        case 'tick': await service.tick(); break
        case 'reorg': await reorg(); break
        case 'killSigner':
          await env.processes.signer.kill9()
          await env.restartSigner()
          stats.kills++
          break
        case 'restartOnline': service = await env.online({ stuckAfterMs: 300 }); break
        case 'rotate': {
          inspect() // 变更前的签名按旧地址检查
          const next = privateKeyToAccount(generatePrivateKey())
          await env.signer.authorizeDestination(await env.authorization(next))
          colds.push(next.address)
          stats.rotations++
          break
        }
      }
      inspect()
    }

    // 随机序列可能碰巧很少抽到充值或重组，补足后再收敛，保证每个种子都有意义
    while (stats.deposits <= 5 || stats.reorgs <= 2) {
      await deposit()
      await env.mine(random.int(1, 4))
      await service.tick()
      await reorg()
      await service.tick()
      inspect()
    }

    // 收敛：不再有新充值和重组，直到全部归集。退避时间只影响快慢，直接清掉。
    const pendingFunds = async () => {
      for (const u of users) {
        if ((await env.balance(u.address)) > parseEther('0.02')) return true
        for (const token of [env.usd, env.plain]) if ((await env.tokenBalance(token, u.address)) > 0n) return true
      }
      return env.store.operations('open').length > 0
    }
    let rounds = 0
    while (await pendingFunds()) {
      assert.ok(++rounds < 150, `没有收敛 ${JSON.stringify({ stats, open: env.store.operations('open').map((o) => [o.method, o.index, o.status]), errors: env.store.operations('failed').slice(-5).map((o) => o.error) })}`)
      env.store.run('UPDATE accounts SET next_at = 0')
      await env.mine(1)
      await service.tick()
      inspect()
    }
    // 序列若以深回滚收尾，链可能还比游标短，先长过它再核对
    const behind = env.store.cursor()!.number - Number(await env.chain.getBlockNumber())
    await env.mine(Math.max(behind, 0) + CONFIRMATIONS + 1)
    await service.tick()

    // INV-5：主链上每笔充值恰好入账一次，消失的不计
    const canonical: Deposit[] = []
    for (const d of deposits) if (await onChain(d.hash)) canonical.push(d)
    const describe = (hash: Hex, index: number, asset: string, amount: bigint) => `${hash}:${index}:${asset}:${amount}`
    const final = env.store.deposits().filter((d) => d.status !== 'orphaned')
    assert.ok(final.every((d) => d.status === 'final'), 'INV-5：仍有挂起的充值')
    assert.deepEqual(final.map((d) => describe(d.txHash, d.index, d.asset, d.delta)).sort(), canonical.map((d) => describe(d.hash, d.index, d.asset, d.amount)).sort(), 'INV-5：入账与主链充值不一致')
    assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0)

    // INV-4：逐账户账实相符，且全局守恒
    const blockNumber = BigInt(env.store.cursor()!.number)
    const live = env.store.movements().filter((m) => m.status === 'final')
    const sum = (values: bigint[]) => values.reduce((a, b) => a + b, 0n)
    for (const asset of ['native', env.usd, env.plain] as const) {
      const balanceOf = (address: Address) => asset === 'native'
        ? env.chain.getBalance({ address, blockNumber })
        : env.chain.readContract({ address: asset, abi: tokenAbi, functionName: 'balanceOf', args: [address], blockNumber })
      const held: bigint[] = []
      for (const u of users) {
        held.push(await balanceOf(u.address))
        assert.equal(env.store.balance(u.index, asset), held.at(-1), `INV-4：${asset} 账实不符`)
      }
      const received = sum(await Promise.all(colds.map(balanceOf)))
      const movements = live.filter((m) => m.asset === asset)
      const inflow = sum(movements.filter((m) => m.delta > 0n).map((m) => m.delta))
      const fees = -sum(movements.filter((m) => m.kind === 'fee').map((m) => m.delta))
      assert.equal(inflow, sum(held) + received + fees, `INV-4：${asset} 总账不守恒`)
    }
    // INV-1 的链上结果：充值地址的资金只流向授权过的冷地址
    for (const m of live.filter((m) => m.kind === 'out')) assert.ok(colds.includes(m.counterparty), 'INV-1：资金流向未授权地址')
    // INV-5：每条已结算记录对应一笔不同的主链交易
    const settled = env.store.operations('settled').map((o) => o.hash!)
    assert.equal(new Set(settled).size, settled.length, 'INV-5：同一笔交易被结算两次')
    for (const hash of settled) assert.ok(await onChain(hash), 'INV-5：已结算的交易不在主链上')

    assert.ok(stats.deposits > 5 && stats.reorgs > 2, `覆盖不足 ${JSON.stringify(stats)}`)
    t.diagnostic(JSON.stringify({ ...stats, canonical: canonical.length, settled: settled.length }))
  })
}
