import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { type AddressInfo } from 'node:net'
import { test } from 'node:test'
import { getAddress, numberToHex, parseAbi, parseEther, parseGwei } from 'viem'
import { Scanner } from '../../src/online/scanner.ts'
import { Sources } from '../../src/online/sources.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { type Proposal } from '../../src/shared/protocol.ts'
import { CONFIRMATIONS, Mode, setup, tokenAbi, type Env } from '../harness.ts'
import { agentWith, createWorld, PLAIN, round, USD } from './support.ts'
import { compileSolidity, REBASE_FAKE_SOL } from './hardening-helpers.ts'

test('MED-2：正向 rebase 抬高链上余额时，先前确证为 deficit 的 fakeTransfer 不得被 releaseHeld 放行为 final', async (t) => {
  const env = await setup(t, { plain: 'EdgeToken' })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(REBASE_FAKE_SOL, 'RebaseFake')
  const token = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = token
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const u0 = env.user('u0')
  const service = await env.online()
  await env.call(token, 'mint', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  await env.call(token, 'fakeTransfer', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'held' && d.holdReason === 'deficit').length, 1)

  await env.call(token, 'rebase', [2n, 1n], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'final').length, 1, '虚假事件绝不得因正向 rebase 被晋升为 final')
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'held' && d.holdReason === 'deficit').length, 1)
})

test('R5-MED-5：未对账的正向 Rebase 盈余不得掩护 fakeTransfer 通过 #findDeficits 记为 final', async (t) => {
  const REBASE_FAKE_SOL = `
pragma solidity ^0.8.20;
contract RebaseFakeR5 {
    uint8 public constant decimals = 18;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) public view returns (uint256) { return _shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 v) external { _shares[to] += v * 1e18 / multiplier; emit Transfer(address(0), to, v); }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
    function rebase(uint256 n, uint256 d) external { multiplier = multiplier * n / d; }
    function transfer(address to, uint256 v) external returns (bool) {
        _shares[msg.sender] -= v * 1e18 / multiplier;
        _shares[to] += v * 1e18 / multiplier;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}
`
  const env = await setup(t, { plain: 'EdgeToken' })
  await env.processes.signer.kill9()
  const { abi, bytecode } = compileSolidity(REBASE_FAKE_SOL, 'RebaseFakeR5')
  const token = getAddress((await env.wait(await env.chain.deployContract({ abi, bytecode, args: [] } as never))).contractAddress!)
  const pol = JSON.parse(readFileSync(env.paths.policy, 'utf8'))
  pol.tokens[1].address = token
  writeFileSync(env.paths.policy, JSON.stringify(pol))
  await env.restartSigner()

  const u0 = env.user('u0')
  const service = await env.online({ reconcileIntervalMs: 600_000 })
  await env.call(token, 'mint', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()
  assert.equal(env.store.deposits('u0').filter((d) => d.status === 'final').length, 1)

  await env.call(token, 'rebase', [2n, 1n], 0n, abi)
  const fakeReceipt = await env.call(token, 'fakeTransfer', [u0.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS)
  await service.tick()

  const deps = env.store.deposits('u0')
  const fakeDep = deps.find((d) => d.txHash === fakeReceipt.transactionHash)
  assert.ok(fakeDep, 'fakeTransfer 应被记录并隔离')
  assert.equal(fakeDep.status, 'held', '未对账的正向 rebase 盈余绝不得让 fakeTransfer 记为 final')
  assert.equal(fakeDep.holdReason, 'deficit')
})

test('L2-LOW-1：Scanner.#findDeficits 多块扫描路径追加批末 endActual >= running 核验，同批次负向 rebase 保持游标处 INV-4 成立', async (t) => {
  const env = await setup(t, { plain: 'EdgeToken' })
  const alice = env.user('alice')
  const sources = new Sources([env.rpcUrl])
  const status = await env.signer.status()
  const scanner = new Scanner(sources, env.store, env.config, status)

  await env.mine(CONFIRMATIONS)
  await scanner.scan(await sources.finalHeight(status.finality))

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.call(env.plain, 'rebase', [1n, 2n], 0n, parseAbi(['function rebase(uint256,uint256)']))
  await env.call(env.plain, 'mint', [alice.address, parseEther('10')])
  await env.mine(CONFIRMATIONS)

  await scanner.scan(await sources.finalHeight(status.finality))
  const ledgerBal = env.store.balance(alice.index, env.plain)
  const chainBal = await env.tokenBalance(env.plain, alice.address)
  assert.equal(chainBal, parseEther('60'))
  assert.ok(ledgerBal <= chainBal, `游标处账面余额 (${ledgerBal}) 不得高于链上余额 (${chainBal})`)
})

test('R12-LOW-5：同批次 unavailable 真实充值叠加后续 fakeTransfer 时不重复扣除，真实充值恢复后正常释放', async (t) => {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.mine(CONFIRMATIONS + 1)
  const service = await env.online()
  await service.tick()
  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('50')])
  await env.mine(CONFIRMATIONS + 1)
  for (let i = 0; i < 4; i++) {
    await service.tick()
    await env.mine(1)
  }
  const deposits = env.store.deposits().filter((d) => d.asset === env.plain)
  assert.equal(deposits.find((d) => d.delta === parseEther('100'))!.status, 'final')
  assert.equal(deposits.find((d) => d.delta === parseEther('50'))!.status, 'held')
  assert.equal(deposits.find((d) => d.delta === parseEther('50'))!.holdReason, 'deficit')
})

test('R13-MED-1：Scanner.releaseHeld() 逐块校验单块净增，防止正向 rebase 洗白虚假事件且不连坐打死同窗口真实充值', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env } = world
  const u0 = env.store.addresses().find((a) => a.index === 0)!
  const u1 = env.store.addresses().find((a) => a.index === 1)!

  let failBalanceOfFor: string | null = null
  let injectFake: { blockHash: string; blockNumberHex: string; to: string; valueHex: string; txHash: string } | null = null
  const proxy = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = JSON.parse(raw) as { id: unknown; method: string; params?: unknown[] }
      const dataHex = Array.isArray(body.params) ? (body.params[0] as { data?: string } | undefined)?.data : undefined
      if (
        body.method === 'eth_call' && failBalanceOfFor && typeof dataHex === 'string' &&
        dataHex.toLowerCase().startsWith('0x70a08231') &&
        dataHex.toLowerCase().includes(failBalanceOfFor.slice(2).toLowerCase())
      ) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          jsonrpc: '2.0', id: body.id, error: { code: 3, message: 'execution reverted: transient' },
        }))
        return
      }
      const up = httpRequest(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' } }, (r) => {
        const respChunks: Buffer[] = []
        r.on('data', (c: Buffer) => respChunks.push(c)).on('end', () => {
          const reply = JSON.parse(Buffer.concat(respChunks).toString('utf8')) as { jsonrpc: string; id: unknown; result?: unknown }
          const fakeLog = injectFake ? {
            address: env.plain,
            topics: [
              '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
              '0x000000000000000000000000000000000000000000000000000000000000dead',
              `0x000000000000000000000000${injectFake.to.slice(2).toLowerCase()}`,
            ],
            data: injectFake.valueHex, blockNumber: injectFake.blockNumberHex,
            transactionHash: injectFake.txHash, transactionIndex: '0x0', blockHash: injectFake.blockHash, logIndex: '0x99', removed: false,
          } : null
          if (fakeLog && body.method === 'eth_getLogs' && Array.isArray(reply.result)) {
            const filter = (body.params?.[0] ?? {}) as { blockHash?: string }
            if (filter.blockHash?.toLowerCase() === injectFake!.blockHash.toLowerCase()) reply.result.push(fakeLog)
          }
          if (fakeLog && body.method === 'eth_getTransactionReceipt' && reply.result && typeof reply.result === 'object') {
            const rec = reply.result as { transactionHash?: string; logs?: unknown[] }
            if (rec.transactionHash?.toLowerCase() === injectFake!.txHash.toLowerCase() && Array.isArray(rec.logs)) rec.logs.push(fakeLog)
          }
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reply))
        })
      })
      up.on('error', () => res.destroy())
      up.end(raw)
    })
  })
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r))
  t.after(() => { proxy.closeAllConnections(); proxy.close() })
  const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`

  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([proxyUrl]), env.store, {
    xpub: status.xpub, rpcUrls: [proxyUrl], signerSocket: env.paths.socket, dbPath: env.paths.ledger,
    maxUsers: 10, startBlock: 0, pollIntervalMs: 50, reconcileIntervalMs: 600_000, stuckAfterMs: 60_000,
  }, status)

  // Part A: 正向 2x rebase 盈余 + 短暂 balanceOf 失败 + 虚假 Transfer(100) -> 恢复后绝不得洗白成 final
  await world.deposit(0, env.plain, PLAIN('100'))
  await world.mine(CONFIRMATIONS + 1)
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  await world.edge('rebase', [2n, 1n])
  const dummyHash = await env.chain.sendTransaction({ to: u1.address, value: parseEther('0.001') })
  await world.mine(1)
  const dummyRec = await env.chain.waitForTransactionReceipt({ hash: dummyHash })
  await world.mine(CONFIRMATIONS + 1)
  failBalanceOfFor = u0.address
  injectFake = {
    blockHash: dummyRec.blockHash, blockNumberHex: `0x${dummyRec.blockNumber.toString(16)}`,
    to: u0.address, valueHex: `0x${PLAIN('100').toString(16).padStart(64, '0')}`, txHash: dummyHash,
  }
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  failBalanceOfFor = null
  injectFake = null
  await scanner.releaseHeld()
  assert.equal(env.store.balance(0, env.plain), PLAIN('100'), '正向 rebase 盈余绝不得洗白虚假 Transfer')
  assert.equal(env.store.heldBalance(0, env.plain, 'deficit'), PLAIN('100'))

  // Part B: 同一 unavailable 窗口内先真实充值 U1=100（块 B1）、后虚假事件 U2=100（块 B2）-> 恢复后 U1 放行为 final，仅 U2 标为 deficit
  failBalanceOfFor = u1.address
  await world.deposit(1, env.plain, PLAIN('100'))
  await world.mine(1)
  const dummy2Hash = await env.chain.sendTransaction({ to: u0.address, value: parseEther('0.001') })
  await world.mine(1)
  const dummy2Rec = await env.chain.waitForTransactionReceipt({ hash: dummy2Hash })
  injectFake = {
    blockHash: dummy2Rec.blockHash, blockNumberHex: `0x${dummy2Rec.blockNumber.toString(16)}`,
    to: u1.address, valueHex: `0x${PLAIN('100').toString(16).padStart(64, '0')}`, txHash: dummy2Hash,
  }
  await world.mine(CONFIRMATIONS + 1)
  await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
  failBalanceOfFor = null
  injectFake = null
  await scanner.releaseHeld()
  assert.equal(env.store.balance(1, env.plain), PLAIN('100'), '真实充值 U1 必须逐块核实并放行为 final')
  assert.equal(env.store.heldBalance(1, env.plain, 'deficit'), PLAIN('100'), '仅虚假事件 U2 转为 deficit')
})

test('R14-MED-1：正向 rebase 后开启链上 BalanceReverts 发假 Transfer，releaseHeld() 定位 lastReadable 盈余阻断洗白', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract RebaseRevertFakeToken {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'RebaseRevertFakeToken')
  const env = await setup(t, { authorize: true })
  const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  const fakeRec = await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const fakeMov = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
  assert.equal(fakeMov?.status, 'held', '虚假 Transfer 绝不得借 BalanceReverts 回退被洗白成 final')
  assert.equal(fakeMov?.holdReason, 'deficit')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('R14-MED-2：同块合法归集出账（final）+ 合法新充值（unavailable），releaseHeld() 计入同块 finalDeltaInBlock 正常放行真实充值', async (t) => {
  const env = await setup(t, { authorize: true })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.send(alice.address, parseEther('0.1'))
  await env.call(env.plain, 'mint', [alice.address, parseEther('100')])
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  const p: Proposal = {
    id: randomUUID(), attempt: 0, chainId: 31337, method: 'erc20.transfer', index: alice.index, asset: env.plain,
    amount: parseEther('100').toString(), destination: env.cold.address,
    maxFeePerGas: parseGwei('5').toString(), maxPriorityFeePerGas: parseGwei('1').toString(),
  }
  const signed = await env.signer.propose(p)

  await env.chain.setAutomine(false)
  const sweepHash = await env.chain.sendRawTransaction({ serializedTransaction: signed.raw })
  const depHash = await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'mint', args: [alice.address, parseEther('80')] })
  await env.mine(1)
  const [sweepRec, depRec] = await Promise.all([env.wait(sweepHash), env.wait(depHash)])
  assert.equal(sweepRec.blockNumber, depRec.blockNumber)

  await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.BalanceReverts] })
  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS)
  await scanToFinal()

  await env.call(env.plain, 'setMode', [Mode.Normal])
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const depAfter = env.store.movements(alice.index).find((m) => m.txHash === depHash)
  assert.equal(depAfter?.status, 'final', '同块归集出账后真实 +80 充值必须正常放行')
  assert.equal(depAfter?.holdReason, null)
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('80'))
})

test('R15-MED-1：Scanner.#lastReadableBalance 线性逐块回溯防止交错 BalanceReverts 绕过洗白假 Transfer，且超窗口 fail-closed', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract InterleavedRebaseRevertToken {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'InterleavedRebaseRevertToken')
  const env = await setup(t, { authorize: true })
  const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
  const alice = env.user('alice')
  const status = await env.signer.status()
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, status)
  const scanToFinal = async () => {
    const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (final >= 0) await scanner.scan(final)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  // B-5 开启 BalanceReverts -> B-4 瞬时关闭+2x rebase（形成孤立可读盈余块）-> B-3 再开启 + 2 空块 -> B 发 fakeTransfer
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  await env.chain.setAutomine(false)
  const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
  const hReb = await env.chain.writeContract({ address: env.plain, abi, functionName: 'rebase', args: [2n, 1n] })
  await env.mine(1)
  await Promise.all([env.wait(hOff), env.wait(hReb)])
  await env.chain.setAutomine(true)
  await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
  await env.mine(2)
  const fakeRec = await env.call(env.plain, 'fakeTransfer', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()

  await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  await scanner.releaseHeld()

  const after = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
  assert.equal(after?.status, 'held', '交错 BalanceReverts 窗口内的孤立可读盈余必须被线性回溯捕获，绝不得洗白假 Transfer')
  assert.equal(after?.holdReason, 'deficit')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('R16-HIGH-1：prevActual 为 null（B-1 单块 BalanceReverts）时，#findDeficits 与 releaseHeld 均回溯 lastReadable 阻断假 Transfer 洗白', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract RebaseToggleR16 {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _mult() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _mult() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _mult() / 1e18;
    }
    function mint(address to, uint256 v) external {
        _shares[to] += v * 1e18 / _mult();
        emit Transfer(address(0), to, v);
    }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'RebaseToggleR16')

  // (a) #findDeficits 路径
  await t.test('(a) #findDeficits 在 B-1 BalanceReverts 下隔离 fakeTransfer 为 deficit', async (t) => {
    const env = await setup(t, { authorize: true })
    const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
    const alice = env.user('alice')
    const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
    const scanToFinal = async () => {
      const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
      if (final >= 0) await scanner.scan(final)
    }

    await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.chain.setAutomine(false)
    const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
    const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
    await env.mine(1)
    await env.chain.setAutomine(true)
    const [, fakeRec] = await Promise.all([env.wait(hOff), env.wait(hFake)])
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()

    const fakeMov = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
    assert.equal(fakeMov?.status, 'held')
    assert.equal(fakeMov?.holdReason, 'deficit')
    assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
  })

  // (b) releaseHeld 路径（blockActual !== null 且 prevActual === null）
  await t.test('(b) releaseHeld 在 blockActual 可读但 prevActual 为 null 时隔离 fakeTransfer 为 deficit', async (t) => {
    const env = await setup(t, { authorize: true })
    const deployed = await env.wait(await env.chain.deployContract({ abi, bytecode }))
    await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: deployed.contractAddress! }))! })
    const alice = env.user('alice')
    const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
    const scanToFinal = async () => {
      const final = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
      if (final >= 0) await scanner.scan(final)
    }

    await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await env.call(env.plain, 'rebase', [2n, 1n], 0n, abi)
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.chain.setAutomine(false)
    const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
    const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
    await env.mine(1)
    await env.chain.setAutomine(true)
    const [, fakeRec] = await Promise.all([env.wait(hOff), env.wait(hFake)])
    await env.call(env.plain, 'setBalanceReverts', [true], 0n, abi)
    await env.mine(CONFIRMATIONS)
    await scanToFinal()

    await env.call(env.plain, 'setBalanceReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanToFinal()
    await scanner.releaseHeld()

    const after = env.store.movements(alice.index).find((m) => m.txHash === fakeRec.transactionHash)
    assert.equal(after?.status, 'held')
    assert.equal(after?.holdReason, 'deficit')
    assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
  })
})

test('R17-HIGH-1：B-1 盲窗内同时开启 BalanceReverts + 正向 rebase，Scanner.#resolvePrevFloor() 按 fail-closed 拦截 B 的 fakeTransfer 不得入账为 final', async (t) => {
  const src = `
pragma solidity ^0.8.20;
contract BlindRebaseR17 {
    uint8 public constant decimals = 18;
    uint256 public multiplier;
    bool public balanceReverts;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function _m() internal view returns (uint256) { return multiplier == 0 ? 1e18 : multiplier; }
    function setBalanceReverts(bool v) external { balanceReverts = v; }
    function rebase(uint256 n, uint256 d) external { multiplier = _m() * n / d; }
    function balanceOf(address a) public view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * _m() / 1e18;
    }
    function mint(address to, uint256 v) external { _shares[to] += v * 1e18 / _m(); emit Transfer(address(0), to, v); }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
}`
  const { abi, bytecode } = compileSolidity(src, 'BlindRebaseR17')
  const env = await setup(t, { authorize: true })
  const dep = await env.wait(await env.chain.deployContract({ abi, bytecode }))
  await env.chain.setCode({ address: env.plain, bytecode: (await env.chain.getCode({ address: dep.contractAddress! }))! })

  const alice = env.user('alice')
  const scanner = new Scanner(new Sources([env.rpcUrl]), env.store, { ...env.config, startBlock: 0 }, await env.signer.status())
  const scanToFinal = async () => {
    const f = Number(await env.chain.getBlockNumber()) - CONFIRMATIONS
    if (f >= 0) await scanner.scan(f)
  }

  await env.call(env.plain, 'mint', [alice.address, parseEther('100')], 0n, abi)
  await env.mine(CONFIRMATIONS + 1)
  await scanToFinal()
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))

  await env.chain.setAutomine(false)
  const hOn = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [true] })
  const hReb = await env.chain.writeContract({ address: env.plain, abi, functionName: 'rebase', args: [2n, 1n] })
  await env.mine(1)
  await Promise.all([env.wait(hOn), env.wait(hReb)])

  const hOff = await env.chain.writeContract({ address: env.plain, abi, functionName: 'setBalanceReverts', args: [false] })
  const hFake = await env.chain.writeContract({ address: env.plain, abi, functionName: 'fakeTransfer', args: [alice.address, parseEther('100')] })
  await env.mine(1)
  await Promise.all([env.wait(hOff), env.wait(hFake)])
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)

  await scanToFinal()
  await scanner.releaseHeld()
  const fakeRow = env.store.movements(alice.index).find((m) => m.txHash === hFake)
  assert.equal(fakeRow?.status, 'held', '盲窗 B-1 之后的 fakeTransfer 绝不得洗白成 final')
  assert.equal(fakeRow?.holdReason, 'unavailable')
  assert.equal(env.store.balance(alice.index, env.plain), parseEther('100'))
})

test('RT-04：Scanner.releaseHeld() 盲窗首个可读块与整窗原子核验——阻断恢复后正向 rebase 洗白假事件，且防止假事件劫持诚实真充值', async (t) => {
  await t.test('(a) PoC 4A：BalanceReverts 期间 fakeTransfer，恢复首块余额不足后即使后续 2x 正向 rebase 也直接隔离为 deficit', async (t) => {
    const env = await setup(t)
    const compiled = compileSolidity(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract RebasePlainToken {
    uint8 public constant decimals = 18;
    bool public balanceReverts;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setBalanceReverts(bool on) external { balanceReverts = on; }
    function rebase(uint256 num, uint256 den) external { multiplier = multiplier * num / den; }
    function balanceOf(address a) external view returns (uint256) {
        require(!balanceReverts, "balance unavailable");
        return _shares[a] * multiplier / 1e18;
    }
    function mint(address to, uint256 value) external {
        _shares[to] += value * 1e18 / multiplier;
        emit Transfer(address(0), to, value);
    }
    function fakeTransfer(address to, uint256 value) external {
        emit Transfer(msg.sender, to, value);
    }
}`, 'RebasePlainToken')
    const rebaseAbi = parseAbi([
      'function setBalanceReverts(bool on)',
      'function rebase(uint256 num, uint256 den)',
      'function mint(address to, uint256 value)',
      'function fakeTransfer(address to, uint256 value)',
    ])
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('rt04-rebase')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'RPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))

    await env.call(token, 'setBalanceReverts', [true], 0n, rebaseAbi)
    const fakeReceipt = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setBalanceReverts', [false], 0n, rebaseAbi)
    await env.call(token, 'rebase', [2n, 1n], 0n, rebaseAbi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const after = env.store.deposits('rt04-rebase').find((d) => d.txHash === fakeReceipt.transactionHash)!
    assert.equal(after.status, 'held', '绝不得把假事件洗白成 final')
    assert.equal(after.holdReason, 'deficit', '恢复首块即不达标，必须立即转为 deficit 隔离')
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))
  })

  await t.test('(b) PoC 4B：原版 PlainToken 同一 BalanceReverts 盲窗内 fakeTransfer(100) + 真实 mint(100)，整窗原子暂挂不让假事件劫持真充值', async (t) => {
    const env = await setup(t)
    const u0 = env.user('rt04-hijack')
    const status = await env.signer.status()
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, status)

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    const fakeReceipt = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
    const realReceipt = await env.call(env.plain, 'mint', [u0.address, PLAIN('100')])
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(status.finality))

    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(status.finality))
    await scanner.releaseHeld()

    const deposits = env.store.deposits('rt04-hijack')
    const fakeAfter = deposits.find((d) => d.txHash === fakeReceipt.transactionHash)!
    const realAfter = deposits.find((d) => d.txHash === realReceipt.transactionHash)!
    assert.equal(fakeAfter.status, 'held', '假事件绝不得被放行为 final')
    assert.equal(fakeAfter.holdReason, 'unavailable')
    assert.equal(realAfter.status, 'held')
    assert.equal(realAfter.holdReason, 'unavailable', '诚实用户的真实充值绝不得被假事件顶掉并降级为 deficit')
  })
})

test('R24-04 / F-02：Scanner.releaseHeld() 盲窗双不变量——跨窗不扣 unavailableAtLast、非零余额合约盲窗 fail-closed', async (t) => {
  await t.test('(a) F-02：Window 1 留存 unavailable 后，Window 2 零增量假 Transfer(100) 立即隔离为 deficit 而非洗白成 final', async (t) => {
    const env = await setup(t, { plain: 'PlainToken' })
    const u0 = env.user('r24-f02')
    const sources = new Sources([env.rpcUrl])
    const status = await env.signer.status()
    const scanner = new Scanner(sources, env.store, env.config, status)
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    await env.call(env.plain, 'mint', [u0.address, PLAIN('100')])
    await env.call(env.plain, 'fakeTransfer', [u0.address, 1n])
    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
    await scanner.releaseHeld()

    await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
    const w2Fake = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
    await env.call(env.plain, 'setMode', [Mode.Normal])
    await env.mine(CONFIRMATIONS)
    await scanner.scan(Number(await env.chain.getBlockNumber()) - CONFIRMATIONS)
    await scanner.releaseHeld()

    const w2Row = env.store.deposits('r24-f02').find((d) => d.txHash === w2Fake.transactionHash)!
    assert.equal(w2Row.status, 'held')
    assert.equal(w2Row.holdReason, 'deficit', 'Window 2 零链上增量假事件必须立即转为 deficit')
    assert.equal(env.store.balance(u0.index, env.plain), 0n)
  })

  await t.test('(b) R24-04：地址持有非零余额进入 BalanceReverts 盲窗内 2x rebase 掩护假事件，fail-closed 维持 held 绝不升格 final', async (t) => {
    const env = await setup(t)
    const compiled = compileSolidity(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract InWindowRebase {
    uint8 public constant decimals = 18;
    bool public balanceReverts;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function setBalanceReverts(bool on) external { balanceReverts = on; }
    function rebase(uint256 num, uint256 den) external { multiplier = multiplier * num / den; }
    function balanceOf(address a) external view returns (uint256) { require(!balanceReverts, "reverts"); return _shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 value) external { _shares[to] += value * 1e18 / multiplier; emit Transfer(address(0), to, value); }
    function fakeTransfer(address to, uint256 value) external { emit Transfer(msg.sender, to, value); }
}`, 'InWindowRebase')
    const abi = parseAbi([
      'function setBalanceReverts(bool on)', 'function rebase(uint256 num, uint256 den)',
      'function mint(address to, uint256 value)', 'function fakeTransfer(address to, uint256 value)',
    ])
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r24-04')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'RPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setBalanceReverts', [true], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase', [2n, 1n], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setBalanceReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const row = env.store.deposits('r24-04').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(row.status, 'held', '非零余额盲窗内 rebase 掩护假事件绝不得升格为 final')
    assert.equal(env.store.balance(u0.index, token), PLAIN('100'))
  })
})

test('R25-A3/RT05：Scanner.releaseHeld() 对 getCode 走多源共识且 0 余额多交易盲窗 fail-closed', async (t) => {
  const BLIND_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R25BlindToken {
    mapping(address => uint256) private raw;
    uint256 public mul = 1;
    bool public reverts;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) external view returns (uint256) {
        require(!reverts, "rev");
        return raw[a] * mul;
    }
    function setReverts(bool v) external { reverts = v; }
    function mint(address to, uint256 v) external { raw[to] += v / mul; emit Transfer(address(0), to, v); }
    function rebase2x() external { mul *= 2; }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(address(0xdead), to, v); }
}`
  const compiled = compileSolidity(BLIND_SOL, 'R25BlindToken')
  const abi = parseAbi([
    'function setReverts(bool)',
    'function mint(address,uint256)',
    'function rebase2x()',
    'function fakeTransfer(address,uint256)',
  ])

  await t.test('(a) 主 RPC 裁剪 getCode 报错时多源共识 fail-closed，假 Transfer 保持 held', async (t) => {
    const env = await setup(t)
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r25-a3-rpc')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'BPLN' }] }

    let failPrimaryGetCode = false
    const primaryProxy = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c) => chunks.push(c as Buffer))
      req.on('end', () => {
        void (async () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: unknown; method?: string; params?: unknown[] }
          if (failPrimaryGetCode && !Array.isArray(body) && body.method === 'eth_getCode' && body.params?.[1] !== 'latest') {
            res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32000, message: 'missing trie node' } }))
            return
          }
          const up = await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
          res.writeHead(up.status, { 'content-type': 'application/json' }).end(await up.text())
        })()
      })
    })
    await new Promise<void>((r) => primaryProxy.listen(0, '127.0.0.1', r))
    t.after(() => void (primaryProxy.closeAllConnections(), primaryProxy.close()))
    const primaryUrl = `http://127.0.0.1:${(primaryProxy.address() as AddressInfo).port}`

    const sources = new Sources([primaryUrl, env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)
    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setReverts', [true], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase2x', [], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    failPrimaryGetCode = true
    await scanner.releaseHeld()
    const row = env.store.deposits('r25-a3-rpc').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(row.status, 'held', '主 RPC getCode 报错必须 fail-closed 保持 held')
  })

  await t.test('(b) 0 余额地址在盲窗内先 real mint + rebase2x + fakeTransfer：多交易盲窗 fail-closed', async (t) => {
    const env = await setup(t)
    const token = getAddress((await env.wait(await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode } as never))).contractAddress!)
    const u0 = env.user('r25-rt05b')
    const status = await env.signer.status()
    const customStatus = { ...status, tokens: [{ ...status.tokens[1]!, address: token, symbol: 'BPLN' }] }
    const sources = new Sources([env.rpcUrl])
    const scanner = new Scanner(sources, env.store, env.config, customStatus)

    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))

    await env.call(token, 'setReverts', [true], 0n, abi)
    await env.call(token, 'mint', [u0.address, PLAIN('100')], 0n, abi)
    await env.call(token, 'rebase2x', [], 0n, abi)
    const fakeR = await env.call(token, 'fakeTransfer', [u0.address, PLAIN('100')], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await env.call(token, 'setReverts', [false], 0n, abi)
    await env.mine(CONFIRMATIONS + 1)
    await scanner.scan(await sources.finalHeight(customStatus.finality))
    await scanner.releaseHeld()

    const fakeRow = env.store.deposits('r25-rt05b').find((d) => d.txHash === fakeR.transactionHash)!
    assert.equal(fakeRow.status, 'held', '0 余额多交易盲窗内的假 Transfer 绝不得洗白为 final')
  })
})

test('R26-F01（HIGH）：Scanner.releaseHeld() 盲窗边界包含 firstReadable.block（<=），假事件不得劫持首个可读块真实充值', async (t) => {
  const env = await setup(t)
  const u0 = env.user('r26-f01')
  const status = await env.signer.status()
  const sources = new Sources([env.rpcUrl])
  const scanner = new Scanner(sources, env.store, env.config, status)
  await env.mine(CONFIRMATIONS + 1)
  await scanner.scan(await sources.finalHeight(status.finality))

  await env.call(env.plain, 'setMode', [Mode.BalanceReverts])
  const fakeR = await env.call(env.plain, 'fakeTransfer', [u0.address, PLAIN('100')])
  await env.chain.setAutomine(false)
  await env.chain.writeContract({ address: env.plain, abi: tokenAbi, functionName: 'setMode', args: [Mode.Normal] })
  const realHash = await env.chain.writeContract({
    address: env.plain, abi: tokenAbi, functionName: 'mint', args: [u0.address, PLAIN('1000')],
  })
  await env.chain.mine({ blocks: 1 })
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 1)
  await scanner.scan(await sources.finalHeight(status.finality))
  await scanner.releaseHeld()

  const fakeRow = env.store.deposits('r26-f01').find((d) => d.txHash === fakeR.transactionHash)!
  const realRow = env.store.deposits('r26-f01').find((d) => d.txHash === realHash)!
  assert.equal(fakeRow.status, 'held', '盲窗尾块假事件不得劫持首个可读块真充值升格为 final')
  assert.notEqual(realRow.holdReason, 'deficit', '真实充值不得被假事件反转为 deficit')
  assert.equal(env.store.balance(u0.index, env.plain), 0n)
})

// ---- R38：重组后的新分叉比账本游标还短 ----

const rollback = (env: Env, blocks: number) => env.chain.request({ method: 'anvil_rollback', params: [blocks] } as never)

test('R38-L3-1（Agent 服务）：新分叉比游标短时也立即回滚账本并重开操作，不必等它长过旧高度', async (t) => {
  const world = await createWorld(t, { users: 2, guards: { cooldownSeconds: 0 } })
  const { env, journal } = world
  for (const i of [0, 1]) await world.deposit(i, env.usd, USD('200'))
  await world.jump(0, 5)
  await world.mine(CONFIRMATIONS)
  const agent = await agentWith(world, 'scheduler')
  await round(world, agent)
  await world.mine(CONFIRMATIONS + 1)
  await agent.settle()
  const mined = journal.operations('settled').map((o) => o.blockNumber!)
  assert.equal(mined.length, 2, '前提：两笔都已结算')
  const cursor = env.store.cursor()!.number
  await rollback(env, Number(await env.chain.getBlockNumber()) - Math.max(...mined) + 2)
  const head = Number(await env.chain.getBlockNumber())
  assert.ok(head < cursor && head >= CONFIRMATIONS, '前提：新链头低于游标')
  await agent.settle()
  assert.ok(env.store.cursor()!.number <= head)
  assert.deepEqual([journal.operations('settled').length, journal.operations('open').length], [0, 2])
})

for (const { label, keep } of [{ label: '仍有终结区块', keep: 4 }, { label: '短到一个终结区块都没有', keep: CONFIRMATIONS - 1 }]) {
  test(`R38-L3-1（在线服务）：新分叉比游标短（${label}），账本回滚、归集重新核实，之后照常归集`, async (t) => {
    const env = await setup(t)
    await env.send(env.relayer, parseEther('5'))
    const [first, second] = [env.user('first'), env.user('second')]
    const service = await env.online()
    await env.call(env.usd, 'mint', [first.address, USD('200')])
    const minted = Number(await env.chain.getBlockNumber())
    for (let i = 0; i < 10 && env.store.operations('settled').length === 0; i++) {
      await env.mine(1)
      await service.tick()
    }
    const { blockNumber } = env.store.operations('settled')[0]!
    await env.call(env.usd, 'mint', [second.address, USD('300')])
    await env.mine(CONFIRMATIONS + 1)
    await service.tick()
    const head = Number(await env.chain.getBlockNumber())
    const target = keep < CONFIRMATIONS ? keep : Math.max(minted, blockNumber! - 1)
    await rollback(env, head - target)
    assert.ok(env.store.cursor()!.number > target, '前提：新链头低于游标')
    await service.tick()
    assert.ok((env.store.cursor()?.number ?? -1) <= target)
    assert.equal(env.store.operations('settled').length, 0)
    assert.equal(env.store.balance(second.index, env.usd), 0n, '被孤立的充值不留在账上')
  })
}

test('R38-L3-1 基线：双节点里只有一个落后时，绝不误当成短分叉而回滚', async (t) => {
  const env = await setup(t)
  let behind = 0n
  const lagging = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { id: unknown; method: string; params?: unknown[] }
    const head = (await env.chain.getBlockNumber()) - behind
    const asked = body.method === 'eth_getBlockByNumber' && String(body.params?.[0]).startsWith('0x') ? BigInt(body.params![0] as string) : null
    const own = body.method === 'eth_blockNumber' ? { result: numberToHex(head) } : asked !== null && asked > head ? { result: null } : null
    const reply = own ? JSON.stringify({ jsonrpc: '2.0', id: body.id, ...own })
      : await (await fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).text()
    res.writeHead(200, { 'content-type': 'application/json' }).end(reply)
  })
  t.after(lagging.close)
  const service = await env.online({ rpcUrls: [env.rpcUrl, lagging.url] })
  await env.mine(10)
  await service.tick()
  const before = env.store.cursor()!.number
  assert.ok(before >= 6)
  behind = 8n
  await service.tick()
  assert.equal(env.store.cursor()!.number, before)
  behind = 0n
  await env.mine(2)
  await service.tick()
  assert.ok(env.store.cursor()!.number > before)
})
