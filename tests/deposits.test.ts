import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test, type TestContext } from 'node:test'
import { encodeAbiParameters, encodeEventTopics, encodeFunctionData, keccak256, pad, parseEther, parseGwei, parseUnits, toHex, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { nativeTransfers } from '../src/online/scanner.ts'
import { CONFIRMATIONS, disperserAbi, drain, Mode, setup, tokenAbi } from './harness.ts'

const USD = (v: string) => parseUnits(v, 6)

/** 篡改应答的恶意 RPC，只监听回环地址；tamper 抛错表示该方法不受支持。 */
async function maliciousRpc(t: TestContext, upstream: string, tamper: (method: string, params: unknown[], result: any) => unknown): Promise<string> {
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const { id, method, params } = JSON.parse(body)
    let reply = (await (await fetch(upstream, { method: 'POST', headers: { 'content-type': 'application/json' }, body })).json()) as any
    try {
      if ('result' in reply) reply.result = tamper(method, params, reply.result)
    } catch {
      reply = { jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } }
    }
    res.setHeader('content-type', 'application/json').end(JSON.stringify(reply))
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

test('普通转账、合约内部转账、自毁强制转账、ERC-20 都能识别；失败的内部转账不计', async (t) => {
  const env = await setup(t)
  const disperser = await env.deploy('Disperser')
  const [a, b, c, d] = [env.user('a'), env.user('b'), env.user('c'), env.user('d')]
  await env.send(a.address, parseEther('0.001'))
  await env.call(disperser, 'pay', [b.address], parseEther('0.002'), disperserAbi)
  await env.deploy('ForceSend', [c.address], parseEther('0.003'))
  await env.call(disperser, 'payAndRevertInner', [d.address], parseEther('0.008'), disperserAbi)
  await env.call(env.usd, 'mint', [a.address, 5n])
  await env.call(env.plain, 'mint', [b.address, 7n])
  await env.mine(CONFIRMATIONS)
  await (await env.online()).tick()

  assert.deepEqual(
    env.store.deposits().map((x) => [x.index, x.asset, x.delta, x.status]),
    [
      [0, 'native', parseEther('0.001'), 'final'],
      [1, 'native', parseEther('0.002'), 'final'],
      [2, 'native', parseEther('0.003'), 'final'],
      [3, 'native', parseEther('0.004'), 'final'],
      [0, env.usd, 5n, 'final'],
      [1, env.plain, 7n, 'final'],
    ],
  )
  for (const user of [a, b, c, d]) assert.equal(env.store.balance(user.index, 'native'), await env.balance(user.address))
})

test('严格达到确认数才入账并参与归集，且只入账一次', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  const service = await env.online()
  await env.send(alice.address, parseEther('1'))
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  // 原生币那笔之后已有 1 个区块；补到恰好差一个确认
  await env.mine(CONFIRMATIONS - 2)
  await service.tick()
  assert.equal(env.store.deposits().length, 0)
  assert.equal(env.store.operations().length, 0)
  await env.mine(1)
  await service.tick()
  assert.deepEqual(env.store.deposits().map((d) => d.asset), ['native'])
  await env.mine(1)
  for (let i = 0; i < 3; i++) await service.tick()
  assert.deepEqual(env.store.deposits().map((d) => d.asset), ['native', env.usd])
})

test('finalized 模式：确认数足够但节点尚未标记 finalized 时不入账', async (t) => {
  const env = await setup(t, { finality: { tag: 'finalized', confirmations: 1 } })
  const alice = env.user('alice')
  const service = await env.online()
  await env.send(alice.address, parseEther('0.001'))
  await env.mine(20)
  await service.tick()
  assert.equal(env.store.deposits().length, 0)
  await env.mine(80)
  await service.tick()
  assert.equal(env.store.deposits().length, 1)
})

test('1,000 个用户地址同时监听，充值归属正确', async (t) => {
  const env = await setup(t, { maxIndex: 999 })
  const users = Array.from({ length: 1_000 }, (_, i) => env.user(`user-${i}`))
  const picked = users.filter((u) => u.index % 40 === 7)
  await env.chain.setAutomine(false)
  for (const u of picked) {
    await env.chain.sendTransaction({ to: u.address, value: BigInt(1_000 + u.index) })
    await env.chain.writeContract({ address: env.usd, abi: tokenAbi, functionName: 'mint', args: [u.address, BigInt(u.index)] })
  }
  await env.mine(1 + CONFIRMATIONS)
  await (await env.online()).tick()
  const deposits = env.store.deposits()
  assert.equal(deposits.length, picked.length * 2)
  for (const d of deposits) assert.equal(d.delta, d.asset === 'native' ? BigInt(1_000 + d.index) : BigInt(d.index))
})

test('A1 C-02：任一节点伪造或隐瞒日志，都停止推进而不入账', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.call(env.usd, 'mint', [alice.address, USD('10')])
  await env.mine(CONFIRMATIONS)
  const hiding = await maliciousRpc(t, env.rpcUrl, (method, _params, result) => (method === 'eth_getLogs' ? [] : result))
  const service = await env.online({ rpcUrls: [env.rpcUrl, hiding] })
  await service.tick()
  assert.equal(env.store.deposits().length, 0)
  assert.ok((env.store.cursor()?.number ?? 0) < Number(await env.chain.getBlockNumber()) - CONFIRMATIONS, '游标不得越过有分歧的区块')

  // 换回两个诚实节点后不漏单
  await (await env.online({ rpcUrls: [env.rpcUrl, env.rpcUrl.replace('127.0.0.1', 'localhost')] })).tick()
  assert.equal(env.store.deposits().length, 1)
})

test('A1 C-02：即使只有一个节点且它伪造充值，与余额不符也不入账、不归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  const { transactionHash } = await env.call(env.plain, 'mint', [env.relayer, 1n])
  await env.mine(CONFIRMATIONS)
  const forged = (log: any) => ({
    ...log,
    topics: encodeEventTopics({ abi: tokenAbi, eventName: 'Transfer', args: { from: env.relayer, to: alice.address } }),
    data: encodeAbiParameters([{ type: 'uint256' }], [parseEther('1000000')]),
  })
  const forging = await maliciousRpc(t, env.rpcUrl, (method, _params, result) => {
    if (method === 'eth_getLogs') return result.map((l: any) => (l.transactionHash === transactionHash ? forged(l) : l))
    if (method === 'eth_getTransactionReceipt' && result?.transactionHash === transactionHash) return { ...result, logs: result.logs.map(forged) }
    return result
  })
  const service = await env.online({ rpcUrls: [forging] })
  await service.tick()
  await service.tick()
  assert.deepEqual(env.store.deposits().map((d) => [d.delta, d.status]), [[parseEther('1000000'), 'held']])
  assert.equal(env.store.operations().length, 0)
})

test('代币合约只发事件不转账：确证 deficit 挂起后，不因后续余额自然增加或存储覆写而被错误放行（MED-2）', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.call(env.plain, 'fakeTransfer', [alice.address, 100n])
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await service.tick()
  assert.equal(env.store.deposits()[0]!.status, 'held')
  assert.equal(env.store.deposits()[0]!.holdReason, 'deficit')

  // 即使后续链上余额因非 Transfer 原因增加（如存储变动或正向 rebase），已被确证为 deficit 的假事件也不得晋升为 final
  await env.chain.setStorageAt({
    address: env.plain,
    index: keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [alice.address, 1n])),
    value: pad(toHex(100n)),
  })
  await env.mine(CONFIRMATIONS + 1)
  await service.tick()
  assert.equal(env.store.deposits()[0]!.status, 'held')
  assert.equal(env.store.deposits()[0]!.holdReason, 'deficit')
  assert.equal(env.store.balance(alice.index, env.plain), 0n)
})

test('先 fakeTransfer 后真实 mint：虚假事件保持 held 不污染余额，后续真实充值正常入账并归集', async (t) => {
  for (const sameBatch of [false, true]) {
    await t.test(sameBatch ? '同批次扫描' : '分批次扫描', async (t) => {
      const env = await setup(t)
      const alice = env.user('alice')
      await env.send(env.relayer, parseEther('1'))
      const service = await env.online()

      await env.call(env.plain, 'fakeTransfer', [alice.address, 100n])
      if (!sameBatch) {
        await env.mine(CONFIRMATIONS)
        await service.tick()
        assert.deepEqual(env.store.deposits().map((d) => [d.delta, d.status]), [[100n, 'held']])
        assert.equal(env.store.balance(alice.index, env.plain), 0n)
        assert.equal(env.store.heldBalance(alice.index, env.plain), 100n)
      }

      await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
      await env.mine(CONFIRMATIONS)
      await drain(service, env)

      assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('50'))
      assert.deepEqual(
        env.store.deposits().map((d) => [d.delta, d.status, d.swept]),
        [
          [100n, 'held', 0n],
          [parseEther('50'), 'final', parseEther('50')],
        ],
      )
      assert.equal(env.store.balance(alice.index, env.plain), 0n)
      assert.equal(env.store.heldBalance(alice.index, env.plain), 100n)
    })
  }
})

test('同区块夹带 fakeTransfer 与真实 mint：reconcile 不得将真实充值误转为 unattributed 并归集走', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  const service = await env.online({ reconcileIntervalMs: 1 })

  await env.chain.setAutomine(false)
  const fakeHash = await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'fakeTransfer', args: [alice.address, 10n] })
  const mintHash = await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'mint', args: [alice.address, parseEther('50')] })
  await env.mine(1)
  await env.chain.setAutomine(true)
  const [fakeReceipt, mintReceipt] = await Promise.all([
    env.chain.getTransactionReceipt({ hash: fakeHash }),
    env.chain.getTransactionReceipt({ hash: mintHash }),
  ])
  assert.equal(fakeReceipt.blockNumber, mintReceipt.blockNumber, '前提：fakeTransfer 与真实 mint 在同一区块')

  await env.mine(CONFIRMATIONS)
  for (let i = 0; i < 4; i++) {
    await service.tick()
    await env.mine(1)
  }

  assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0, '存在 held 时不得产生 unattributed')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n, '不得把挂起隔离中的真实充值当作来源不明资金归集走')
  assert.equal(await env.tokenBalance(env.plain, alice.address), parseEther('50'))
  assert.deepEqual(
    env.store.deposits().map((d) => [d.delta, d.status, d.holdReason]),
    [
      [10n, 'held', 'deficit'],
      [parseEther('50'), 'held', 'deficit'],
    ],
  )

  // 安全边界：随后若发生 BalanceReverts 并在期间混入假 fakeTransfer(20)，恢复后不得借用先前同区块遗留的 50 盈余错误放行
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  await env.call(env.plain, 'fakeTransfer', [alice.address, 20n])
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits().at(-1)!.holdReason, 'unavailable')
  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits().at(-1)!.status, 'held')
  assert.equal(env.store.deposits().at(-1)!.holdReason, 'deficit')
  assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0)
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), 0n)
})

test('先 fakeTransfer 后短暂 BalanceReverts 期间真实 mint：恢复后自动放行真实充值并归集，不误转 unattributed', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  const service = await env.online({ reconcileIntervalMs: 1 })

  await env.call(env.plain, 'fakeTransfer', [alice.address, 10n])
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.deepEqual(env.store.deposits().map((d) => [d.delta, d.status, d.holdReason]), [[10n, 'held', 'deficit']])

  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  await env.call(env.plain, 'mint', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.deepEqual(
    env.store.deposits().map((d) => [d.delta, d.status, d.holdReason]),
    [
      [10n, 'held', 'deficit'],
      [parseEther('50'), 'held', 'unavailable'],
    ],
  )

  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.mine(CONFIRMATIONS)
  await drain(service, env)

  assert.equal(env.store.movements().filter((m) => m.kind === 'unattributed').length, 0, '不得误转为 unattributed')
  assert.equal(await env.tokenBalance(env.plain, env.cold.address), parseEther('50'))
  assert.deepEqual(
    env.store.deposits().map((d) => [d.delta, d.status, d.holdReason, d.swept]),
    [
      [10n, 'held', 'deficit', 0n],
      [parseEther('50'), 'final', null, parseEther('50')],
    ],
  )
  assert.equal(env.store.balance(alice.index, env.plain), 0n)
})

test('A1 M-04：扫块范围之外的资金由对账发现，记为来源不明并告警，但仍会归集', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  // 直接改状态：没有任何交易或日志能解释这笔余额
  await env.chain.setBalance({ address: alice.address, value: parseEther('1') })
  await env.mine(CONFIRMATIONS + 1)
  await drain(await env.online(), env)
  assert.equal(env.store.deposits().length, 0)
  assert.deepEqual(env.store.movements().filter((m) => m.kind === 'unattributed').map((m) => m.delta), [parseEther('1')])
  assert.ok((await env.balance(env.cold.address)) > parseEther('0.99'))
})

test('A1 M-04：节点不支持 trace 时拒绝启动，而不是漏记内部转账', async (t) => {
  const env = await setup(t)
  const noTrace = await maliciousRpc(t, env.rpcUrl, (method, _params, result) => {
    if (method === 'debug_traceBlockByHash') throw new Error('unsupported')
    return result
  })
  await assert.rejects(env.online({ rpcUrls: [noTrace] }), /debug_traceBlockByHash/)
})

test('A1 M-02：同一笔交易重组后 logIndex 改变，充值不错记、不重复', async (t) => {
  const env = await setup(t)
  const [alice, bob] = [env.user('alice'), env.user('bob')]
  const sender = privateKeyToAccount(generatePrivateKey())
  await env.send(sender.address, parseEther('10'))
  await env.mine(2)
  const raw = await sender.signTransaction({
    type: 'eip1559', chainId: 31337, nonce: 0, to: env.plain, gas: 300_000n, maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('1'),
    data: encodeFunctionData({ abi: tokenAbi, functionName: 'mintTwo', args: [alice.address, 100n, bob.address, 200n] }),
  })
  const snapshot = await env.chain.snapshot()
  await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await env.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  await service.tick()
  const view = () => env.store.deposits().map((d) => [d.txHash, d.position, d.index, d.delta, d.status])
  const before = view()
  assert.deepEqual(before.map((d) => d.slice(1)), [['log:0', 0, 100n, 'final'], ['log:1', 1, 200n, 'final']])
  const oldBlock = env.store.deposits()[0]!.blockHash

  await env.chain.revert({ id: snapshot })
  await env.chain.setAutomine(false)
  await env.chain.writeContract({
    address: env.plain, abi: tokenAbi, functionName: 'mint', args: [env.relayer, 1n], maxFeePerGas: parseGwei('20'), maxPriorityFeePerGas: parseGwei('5'), gas: 200_000n,
  })
  await env.chain.sendRawTransaction({ serializedTransaction: raw })
  await env.mine(CONFIRMATIONS + 3)
  const receipt = await env.chain.getTransactionReceipt({ hash: before[0]![0] as Hex })
  assert.deepEqual(receipt.logs.map((l) => l.logIndex), [1, 2], '前提：区块级 logIndex 确实变了')
  await service.tick() // 发现重组并回滚
  await service.tick() // 重新扫描
  assert.deepEqual(view(), before)
  assert.notEqual(env.store.deposits()[0]!.blockHash, oldBlock)
  assert.equal(env.store.balance(0, env.plain), 100n)
  assert.equal(env.store.balance(1, env.plain), 200n)
})

test('重组后充值消失：标记为 orphaned 并冲回余额', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.mine(2)
  const snapshot = await env.chain.snapshot()
  await env.send(alice.address, parseEther('0.005'))
  await env.mine(CONFIRMATIONS)
  const service = await env.online()
  await service.tick()
  assert.equal(env.store.balance(0, 'native'), parseEther('0.005'))
  await env.chain.revert({ id: snapshot })
  await env.chain.increaseTime({ seconds: 500 })
  await env.mine(CONFIRMATIONS + 5)
  await service.tick()
  await service.tick()
  assert.equal(env.store.deposits()[0]!.status, 'orphaned')
  assert.equal(env.store.balance(0, 'native'), 0n)
})

test('trace 解析：忽略失败子树与 DELEGATECALL，位置只取决于调用路径', () => {
  const [a, b] = [pad('0xa', { size: 20 }), pad('0xb', { size: 20 })]
  const transfers = nativeTransfers({
    type: 'CALL', from: a, to: b, value: '0x1',
    calls: [
      { type: 'DELEGATECALL', from: b, to: a, value: '0x1' },
      { type: 'CALL', from: b, to: a, value: '0x2', error: 'execution reverted', calls: [{ type: 'CALL', from: a, to: b, value: '0x3' }] },
      { type: 'CALL', from: b, to: a, value: '0x0', calls: [{ type: 'SELFDESTRUCT', from: a, to: b, value: '0x4' }] },
    ],
  })
  assert.deepEqual(transfers.map((x) => [x.position, x.value]), [['call:0', 1n], ['call:0.2.0', 4n]])
})
