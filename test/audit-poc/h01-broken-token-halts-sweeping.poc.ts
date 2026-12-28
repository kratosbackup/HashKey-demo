import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getAddress, parseAbi, parseEther } from 'viem'
import { COLD, CONFIRMATIONS, setup, tokenAbi } from '../helpers.ts'
import { compileInline } from './poc-helpers.ts'

const BROKEN_TOKEN_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BrokenBalanceToken {
    mapping(address => uint256) internal _balances;
    uint8 public constant decimals = 18;
    bool public revertBalance;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function setRevertBalance(bool v) external { revertBalance = v; }

    function mint(address to, uint256 value) external {
        _balances[to] += value;
        emit Transfer(address(0), to, value);
    }

    function balanceOf(address owner) external view returns (uint256) {
        require(!revertBalance, "balanceOf broken");
        return _balances[owner];
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _balances[msg.sender] -= value;
        _balances[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}
`

const brokenAbi = parseAbi([
  'function mint(address to, uint256 value)',
  'function setRevertBalance(bool v)',
])

test('PoC H-01（路径 1）：单个代币 balanceOf revert 导致对账持续抛错，全服务所有资产归集永久停摆', async (t) => {
  const env = await setup(t)
  const goodTkn = await env.deploy('TestToken')

  const compiled = compileInline(BROKEN_TOKEN_SOL, 'BrokenBalanceToken')
  const deployHash = await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode })
  const deployReceipt = await env.chain.waitForTransactionReceipt({ hash: deployHash })
  const brokenTkn = getAddress(deployReceipt.contractAddress!)

  const alice = env.store.allocateAddress('alice', env.wallet)
  await env.send(env.wallet.gasStation, parseEther('1'))

  // 启动时 brokenTkn 正常，decimals() 校验通过
  const collector = await env.collector({
    tokens: [
      { symbol: 'GOOD', address: goodTkn, minSweep: '1' },
      { symbol: 'BROKEN', address: brokenTkn, minSweep: '1' },
    ],
  })

  // 充值原生币 + 正常代币，随后 brokenTkn 的 balanceOf 开始 revert
  await env.send(alice.address, parseEther('2'))
  await env.write(goodTkn, tokenAbi, 'mint', [alice.address, parseEther('50')])
  await env.write(brokenTkn, brokenAbi, 'setRevertBalance', [true])
  await env.mine(CONFIRMATIONS)

  // 连续多轮 tick() 都在 #reconcile 抛错，#lastReconcile 从未更新，#sweeper.process() 永远不执行
  for (let i = 0; i < 3; i++) {
    await assert.rejects(collector.tick(), /balanceOf broken|reverted/i)
    await env.mine(1)
  }

  // 验证 1：扫块发生在对账之前，所以两笔正常充值已入账为 confirmed
  const deposits = env.store.deposits('alice')
  assert.equal(deposits.length, 2)
  assert.ok(deposits.every((d) => d.status === 'confirmed'))

  // 验证 2：尽管原生币与 GOOD 代币完全正常，但无任何归集交易发出，冷地址余额为 0
  assert.equal(env.store.txs().length, 0)
  assert.equal(await env.chain.getBalance({ address: COLD }), 0n)
  assert.equal(await env.tokenBalance(goodTkn, COLD), 0n)
})

test('PoC H-01（路径 2）：即使不在对账窗口，#sweep 中 balanceOf revert 不进入退避并中断同地址原生币归集', async (t) => {
  const env = await setup(t, { reconcileIntervalMs: 3_600_000 })

  const compiled = compileInline(BROKEN_TOKEN_SOL, 'BrokenBalanceToken')
  const deployHash = await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode })
  const deployReceipt = await env.chain.waitForTransactionReceipt({ hash: deployHash })
  const brokenTkn = getAddress(deployReceipt.contractAddress!)

  const bob = env.store.allocateAddress('bob', env.wallet)
  const collector = await env.collector({
    tokens: [{ symbol: 'BROKEN', address: brokenTkn, minSweep: '1' }],
  })

  // 先在正常状态下完成首次对账，使 #lastReconcile 更新，接下来 1 小时内不再触发对账
  await env.mine(CONFIRMATIONS)
  await collector.tick()

  // 给 bob 充值 brokenTkn 和 2 ETH 原生币，然后让 brokenTkn 的 balanceOf 开始 revert
  await env.write(brokenTkn, brokenAbi, 'mint', [bob.address, parseEther('10')])
  await env.send(bob.address, parseEther('2'))
  await env.write(brokenTkn, brokenAbi, 'setRevertBalance', [true])
  await env.mine(CONFIRMATIONS)

  // 多轮 tick() 不抛错，但因代币排在原生币之前且 balanceOf 失败不属于 SweepRejected，直接 break
  for (let i = 0; i < 5; i++) {
    await collector.tick()
    await env.mine(1)
  }

  // 验证：brokenTkn 没有被 backoff（attempts 仍为 0），同地址 2 ETH 原生币始终无法归集
  const due = env.store.dueEntries(Date.now())
  const brokenEntry = due.find((e) => e.asset === brokenTkn)
  assert.ok(brokenEntry)
  assert.equal(brokenEntry.attempts, 0)
  assert.equal(env.store.txs().length, 0)
  assert.equal(await env.chain.getBalance({ address: COLD }), 0n)
})
