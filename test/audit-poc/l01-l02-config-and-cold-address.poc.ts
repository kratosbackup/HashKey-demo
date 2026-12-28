import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseEther } from 'viem'
import { loadConfig } from '../../src/config.ts'
import { errorMessage } from '../../src/log.ts'
import { COLD, CONFIRMATIONS, MNEMONIC, setup } from '../helpers.ts'

test('PoC L-01：尚未分配的派生地址绕过冷地址启动校验，后续被分配给用户后会将全站归集误记为其充值并触发自转循环', async (t) => {
  const env = await setup(t)
  // 误将同助记词下尚未分配的 index=1 地址配置为冷地址
  const derivedIndex1 = env.wallet.address(1)

  // 仅预先分配 index=0，index=1 尚未分配
  const alice = env.store.allocateAddress('alice', env.wallet)
  assert.equal(alice.index, 0)

  // 验证 1：Collector.create 未拦截该派生地址，正常启动
  const collector = await env.collector({ coldAddress: derivedIndex1 })

  // 后续业务正常分配下一个用户 bob，刚好分配到 index=1（即 coldAddress）
  const bob = env.store.allocateAddress('bob', env.wallet)
  assert.equal(bob.address, derivedIndex1)

  // alice 充值 1 ETH，被归集到 coldAddress（也就是 bob 的充值地址）
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)

  // 推进多轮使 alice 归集上链、确认，并被 scanner 扫到
  for (let i = 0; i < 12; i++) {
    await collector.tick()
    await env.mine(1)
  }

  // 验证 2：alice 的归集交易被 Scanner 记为 bob 的 confirmed 充值，并触发 bob -> coldAddress 的自转归集
  const bobDeposits = env.store.deposits('bob')
  assert.ok(bobDeposits.length >= 1, 'alice 的归集被错误记为 bob 的充值')
  assert.ok(env.store.txs().some((tx) => tx.fromIndex === bob.index && tx.to === derivedIndex1))
})

test('PoC L-02：将助记词误填到 MNEMONIC_FILE 时，报错文本原样包含完整助记词', () => {
  let caught: unknown
  try {
    loadConfig({
      RPC_URL: 'http://127.0.0.1:8545',
      CHAIN_ID: '31337',
      MNEMONIC_FILE: MNEMONIC,
      COLD_ADDRESS: COLD,
    })
  } catch (err) {
    caught = err
  }
  assert.ok(caught instanceof Error)
  const msg = errorMessage(caught)
  assert.match(msg, /ENOENT/)
  assert.ok(msg.includes(MNEMONIC), `预期错误信息包含测试助记词，实际: ${msg}`)
})
