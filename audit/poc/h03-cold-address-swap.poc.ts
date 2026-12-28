// 由 audit/run-poc.sh 复制到 a282221 的 test/audit-poc/ 后运行，下面的相对路径以那里为准。
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { getAddress, parseEther } from 'viem'
import { loadConfig } from '../../src/config.ts'
import { Store } from '../../src/db.ts'
import { HdWallet } from '../../src/hd.ts'
import { Collector } from '../../src/service.ts'
import { COLD, CONFIRMATIONS, drain, MNEMONIC, setup } from '../helpers.ts'

const COLD_A = COLD
const COLD_B = getAddress('0x000000000000000000000000000000000000beef')

test('PoC H-03：同一数据库只改 COLD_ADDRESS 后重启，启动成功且后续归集付往新地址', async (t) => {
  const env = await setup(t)
  const alice = env.store.allocateAddress('alice', env.wallet)

  // 与 cli.ts 的 start 相同的启动步骤：读环境变量、开库、绑定、创建服务
  const start = async (coldAddress: string) => {
    const config = loadConfig({
      RPC_URL: env.config.rpcUrl,
      CHAIN_ID: String(env.config.chainId),
      MNEMONIC,
      COLD_ADDRESS: coldAddress,
      CONFIRMATIONS: String(CONFIRMATIONS),
      START_BLOCK: '0',
      DB_PATH: env.config.dbPath,
    })
    const wallet = new HdWallet(config.mnemonic)
    const store = new Store(config.dbPath)
    try {
      store.bind(config.chainId, wallet)
      return { store, collector: await Collector.create(config, store, wallet) }
    } catch (err) {
      store.close()
      throw err
    }
  }

  // 第一次运行：归集到 A
  await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)
  const first = await start(COLD_A)
  await drain(first.collector, { store: first.store, mine: env.mine })
  first.store.close()
  const receivedByA = await env.chain.getBalance({ address: COLD_A })
  assert.ok(receivedByA > parseEther('0.99'))
  assert.equal(await env.chain.getBalance({ address: COLD_B }), 0n)

  // 替换前到账、尚未归集的余额
  await env.send(alice.address, parseEther('2'))
  await env.mine(CONFIRMATIONS)

  // 第二次运行：同一个库，只改 COLD_ADDRESS；同时记录日志
  const lines: { level: string; msg: string; coldAddress?: string }[] = []
  const capture = (line: unknown) => void lines.push(JSON.parse(String(line)))
  t.mock.method(console, 'log', capture)
  t.mock.method(console, 'error', capture)
  const previousLevel = process.env.LOG_LEVEL
  process.env.LOG_LEVEL = 'info'
  try {
    const second = await start(COLD_B)
    // 启动成功，只有一条 info 日志，内容与正常启动相同
    assert.deepEqual(lines.map((l) => [l.level, l.msg, l.coldAddress]), [['info', '归集服务就绪', COLD_B]])
    await drain(second.collector, { store: second.store, mine: env.mine })
    second.store.close()
  } finally {
    process.env.LOG_LEVEL = previousLevel
    t.mock.restoreAll()
  }

  // 资金到了 B；A 不再增加；全程没有 warn 或 error
  assert.ok((await env.chain.getBalance({ address: COLD_B })) > parseEther('1.99'))
  assert.equal(await env.chain.getBalance({ address: COLD_A }), receivedByA)
  assert.deepEqual(env.store.txs('confirmed').map((x) => x.to), [COLD_A, COLD_B])
  assert.deepEqual(lines.filter((l) => l.level !== 'info'), [])

  // 原因：库里只绑定了链和 gas 站
  const db = new DatabaseSync(env.config.dbPath, { readOnly: true })
  t.after(() => db.close())
  assert.deepEqual(db.prepare('SELECT key FROM meta ORDER BY key').all().map((r) => r.key), ['chain_id', 'gas_station'])
})
