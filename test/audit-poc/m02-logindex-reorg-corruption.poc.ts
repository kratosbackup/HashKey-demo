import assert from 'node:assert/strict'
import { test } from 'node:test'
import { encodeFunctionData, getAddress, parseAbi, parseEther, parseGwei } from 'viem'
import { mnemonicToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { CONFIRMATIONS, setup } from '../helpers.ts'
import { compileInline } from './poc-helpers.ts'

const BATCH_TOKEN_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BatchToken {
    mapping(address => uint256) public balanceOf;
    uint8 public constant decimals = 18;
    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function batchTransfer(address a, uint256 amountA, address b, uint256 amountB) external {
        balanceOf[msg.sender] -= (amountA + amountB);
        balanceOf[a] += amountA;
        emit Transfer(msg.sender, a, amountA);
        balanceOf[b] += amountB;
        emit Transfer(msg.sender, b, amountB);
    }
}
`

const batchAbi = parseAbi([
  'function mint(address to, uint256 value)',
  'function batchTransfer(address a, uint256 amountA, address b, uint256 amountB)',
])

test('PoC M-02：深度重组导致同笔交易的区块级 logIndex 偏移，旧幂等键被原地篡改归属且产生新键', async (t) => {
  const env = await setup(t)
  const compiled = compileInline(BATCH_TOKEN_SOL, 'BatchToken')
  const deployHash = await env.chain.deployContract({ abi: compiled.abi, bytecode: compiled.bytecode })
  const deployReceipt = await env.chain.waitForTransactionReceipt({ hash: deployHash })
  const tkn = getAddress(deployReceipt.contractAddress!)

  const alice = env.store.allocateAddress('alice', env.wallet)
  const bob = env.store.allocateAddress('bob', env.wallet)

  // 使用 Anvil 第二个测试账户作为独立发送方，确保两分叉上签名出完全相同的 txHash
  const sender = mnemonicToAccount('test test test test test test test test test test test junk', {
    addressIndex: 1,
  })
  await env.write(tkn, batchAbi, 'mint', [sender.address, parseEther('1000')])
  await env.mine(CONFIRMATIONS + 1)

  // 设高 minSweep，聚焦入账幂等键本身的变化
  const collector = await env.collector({
    tokens: [{ symbol: 'BTKN', address: tkn, minSweep: '999999' }],
  })
  await collector.tick()

  const senderNonce = await env.chain.getTransactionCount({ address: sender.address })
  const rawBatchTx = await sender.signTransaction({
    type: 'eip1559',
    chainId: foundry.id,
    nonce: senderNonce,
    to: tkn,
    value: 0n,
    gas: 120_000n,
    maxFeePerGas: parseGwei('50'),
    maxPriorityFeePerGas: parseGwei('1'),
    data: encodeFunctionData({
      abi: batchAbi,
      functionName: 'batchTransfer',
      args: [alice.address, parseEther('100'), bob.address, parseEther('200')],
    }),
  })

  const snapshot = await env.chain.snapshot()

  // ---- 分叉 A：rawBatchTx 为区块内第一笔交易，发出 log:0 (Alice 100) 与 log:1 (Bob 200) ----
  const txHashA = await env.chain.sendRawTransaction({ serializedTransaction: rawBatchTx })
  await env.chain.waitForTransactionReceipt({ hash: txHashA })
  await env.mine(CONFIRMATIONS + 1)
  await collector.tick()

  const before = env.store.deposits()
  assert.equal(before.length, 2)
  assert.deepEqual(
    before.map((d) => [d.txHash, d.position, d.addressIndex, d.amount, d.status]),
    [
      [txHashA, 'log:0', alice.index, parseEther('100'), 'confirmed'],
      [txHashA, 'log:1', bob.index, parseEther('200'), 'confirmed'],
    ],
  )
  const bobOriginalRowId = before[1]!.id

  // ---- 分叉 B：回滚到快照，在同一区块中于 rawBatchTx 之前插入另一笔发日志的交易 ----
  await env.chain.revert({ id: snapshot })
  await env.chain.increaseTime({ seconds: 100 })
  await env.chain.setAutomine(false)

  // 先发一笔无关 mint（较高 priority fee），占掉该区块的 logIndex 0
  await env.chain.writeContract({
    address: tkn,
    abi: batchAbi,
    functionName: 'mint',
    args: [sender.address, 1n],
    maxFeePerGas: parseGwei('60'),
    maxPriorityFeePerGas: parseGwei('5'),
  })
  // 再广播完全相同的 rawBatchTx（txHash 相同！），其日志偏移为 log:1 (Alice) 和 log:2 (Bob)
  const txHashB = await env.chain.sendRawTransaction({ serializedTransaction: rawBatchTx })
  assert.equal(txHashB, txHashA)

  await env.mine(1)
  await env.chain.setAutomine(true)
  await env.mine(CONFIRMATIONS + 4)

  // 触发回滚 + 重扫
  await collector.tick()
  await collector.tick()

  const after = env.store.deposits()
  // 验证 1：单笔 2 条转账的交易在库中变成 3 条记录
  assert.equal(after.length, 3)

  const rowLog0 = after.find((d) => d.position === 'log:0')!
  const rowLog1 = after.find((d) => d.position === 'log:1')!
  const rowLog2 = after.find((d) => d.position === 'log:2')!

  // 验证 2：(txHash, log:0) 原 Alice 记录保持 orphaned
  assert.equal(rowLog0.status, 'orphaned')
  assert.equal(rowLog0.addressIndex, alice.index)

  // 验证 3：(txHash, log:1) 原属 Bob（200）的那一行被原地篡改为 Alice（100）并恢复 confirmed！
  assert.equal(rowLog1.id, bobOriginalRowId)
  assert.equal(rowLog1.status, 'confirmed')
  assert.equal(rowLog1.addressIndex, alice.index)
  assert.equal(rowLog1.amount, parseEther('100'))

  // 验证 4：(txHash, log:2) 作为全新幂等键插入 Bob（200），按 (tx_hash, position) 去重的业务侧会重复给 Bob 入账
  assert.equal(rowLog2.status, 'confirmed')
  assert.equal(rowLog2.addressIndex, bob.index)
  assert.equal(rowLog2.amount, parseEther('200'))
})
