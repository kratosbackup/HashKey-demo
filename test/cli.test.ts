import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { parseEther } from 'viem'
import { COLD, MNEMONIC, setup } from './helpers.ts'

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url))
const run = promisify(execFile)

test('CLI：服务运行中分配地址、充值、归集，第二个实例被拒绝，SIGTERM 正常退出', async (t) => {
  const env = await setup(t)
  const childEnv = {
    PATH: process.env.PATH,
    RPC_URL: env.config.rpcUrl,
    CHAIN_ID: '31337',
    MNEMONIC,
    COLD_ADDRESS: COLD,
    CONFIRMATIONS: '2',
    POLL_INTERVAL_MS: '100',
    DB_PATH: env.config.dbPath,
  }
  const cli = async (...args: string[]) => (await run(process.execPath, [CLI, ...args], { env: childEnv })).stdout

  const service = spawn(process.execPath, [CLI, 'start'], { env: childEnv, stdio: ['ignore', 'pipe', 'pipe'] })
  t.after(() => service.kill('SIGKILL'))
  let logs = ''
  service.stdout.on('data', (c: Buffer) => (logs += c))
  service.stderr.on('data', (c: Buffer) => (logs += c))
  const until = async (condition: () => boolean) => {
    for (let i = 0; i < 100 && !condition(); i++) {
      await env.mine(1)
      await sleep(100)
    }
    assert.ok(condition(), `等待超时，服务日志:\n${logs}`)
  }
  await until(() => logs.includes('初始化扫块游标'))

  const { address } = JSON.parse(await cli('address', 'user-42'))
  assert.equal(address, env.wallet.address(0))
  await env.send(address, parseEther('1'))
  await assert.rejects(cli('start'), /已有另一个归集进程/)

  await until(() => logs.includes('归集完成'))
  const [deposit] = JSON.parse(await cli('deposits', 'user-42'))
  assert.deepEqual([deposit.amount, deposit.status], [parseEther('1').toString(), 'confirmed'])
  assert.ok(deposit.sweepTxId)
  assert.ok((await env.chain.getBalance({ address: COLD })) > parseEther('0.99'))
  assert.equal(JSON.parse(await cli('status')).pending.length, 0)

  service.kill('SIGTERM')
  const [code] = await once(service, 'exit')
  assert.equal(code, 0)
  assert.ok(!logs.includes('winner'), '日志不得包含助记词')
})
