import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseEther, parseGwei } from 'viem'
import { OP_GAS_PRICE_ORACLE } from '../../src/chain.ts'
import { CONFIRMATIONS, setup, tokenAbi } from '../helpers.ts'
import { compileInline } from './poc-helpers.ts'

const HIGH_L1_ORACLE_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// 模拟 OP Stack GasPriceOracle：L1 数据费飙升（或异常）至 0.5 ETH。
contract HighL1FeeOracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) {
        return 0.5 ether;
    }
}
`

test('PoC H-02：OP Stack L1 费用不受 MAX_FEE_GWEI 约束且被双重 1.5x 放大，单次补 gas 即耗尽 gas 站', async (t) => {
  const env = await setup(t, { maxFeePerGas: parseGwei('100') })
  const oracle = compileInline(HIGH_L1_ORACLE_SOL, 'HighL1FeeOracle')
  await env.chain.setCode({ address: OP_GAS_PRICE_ORACLE, bytecode: oracle.runtime })

  const tkn = await env.deploy('TestToken')
  const alice = env.store.allocateAddress('alice', env.wallet)
  const bob = env.store.allocateAddress('bob', env.wallet)

  // gas 站初始存入 2 ETH（足够正常情况下数千次补 gas）
  const initialStationBalance = parseEther('2')
  await env.send(env.wallet.gasStation, initialStationBalance)

  // alice 与 bob 各仅转入刚好达到 minSweep（1 TKN）的代币
  await env.write(tkn, tokenAbi, 'mint', [alice.address, parseEther('1')])
  await env.write(tkn, tokenAbi, 'mint', [bob.address, parseEther('1')])
  await env.mine(CONFIRMATIONS)

  const collector = await env.collector({
    tokens: [{ symbol: 'TKN', address: tkn, minSweep: '1' }],
  })

  // L2 baseFee 远低于 MAX_FEE_GWEI（100 gwei），但单次补 gas 毫无上限
  await collector.tick()
  await env.mine(CONFIRMATIONS + 1)
  await collector.tick()

  const topups = env.store.txs().filter((tx) => tx.kind === 'topup')
  // 验证 1：尽管配置了 MAX_FEE_GWEI=100，仍对 alice 发出巨额补给
  assert.equal(topups.length, 1)
  assert.equal(topups[0]!.to, alice.address)

  // 验证 2：opStackFee 先 * 1.5（0.75 ETH），#topUp 再 * 1.5（>= 1.125 ETH），
  // 仅为归集 1 TKN，单笔补给就转出了超过 1.125 ETH（占 gas 站总余额 > 56%）
  const expectedMinTopup = parseEther('1.125')
  assert.ok(
    topups[0]!.amount >= expectedMinTopup,
    `预期单次补给 >= ${expectedMinTopup}，实际为 ${topups[0]!.amount}`,
  )

  // 验证 3：bob 因 gas 站剩余余额不足以再支付另一笔 >= 1.125 ETH 补给，被永久阻塞
  const remainingStation = await env.chain.getBalance({ address: env.wallet.gasStation })
  assert.ok(remainingStation < expectedMinTopup)
  assert.equal(
    env.store.txs().some((tx) => tx.kind === 'topup' && tx.to === bob.address),
    false,
  )
})
