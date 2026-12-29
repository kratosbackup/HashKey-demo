import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { parseEther, parseUnits } from 'viem'
import { Journal } from '../../src/agent/journal.ts'
import { CONFIRMATIONS, Process, setup, transfersFrom, type Env } from '../harness.ts'

type Kind = 'usd' | 'native'

/** 真实的 Agent 服务进程；没有配置 gas 预测，base fee 很低时调度器会立即归集。 */
const startAgent = (t: TestContext, env: Env, extra: NodeJS.ProcessEnv = {}) =>
  new Process(t, process.execPath, ['src/agent/main.ts'], {
    DEPOSIT_XPUB: env.xpub, RPC_URLS: env.rpcUrl, ALLOW_SINGLE_RPC: 'true', SIGNER_SOCKET: env.paths.socket, DB_PATH: env.paths.ledger,
    MAX_USERS: String(env.config.maxUsers), START_BLOCK: '0', POLL_INTERVAL_MS: '50', AGENT_JOURNAL: join(env.paths.dir, 'agent.db'), AGENT_OFFLINE: '1', ...extra,
  })

async function until(env: Env, what: string, condition: () => boolean | Promise<boolean>, logs: () => string, mine = 1): Promise<void> {
  for (let i = 0; i < 300; i++) {
    if (await condition()) return
    if (mine > 0) await env.mine(mine)
    await sleep(40)
  }
  throw new Error(`等待“${what}”超时\n${logs()}`)
}

async function scenario(t: TestContext, kind: Kind, point: string, signerPoint?: string): Promise<void> {
  const env = await setup(t)
  const alice = env.user('alice')
  await env.send(env.relayer, parseEther('1'))
  if (kind === 'usd') await env.call(env.usd, 'mint', [alice.address, parseUnits('200', 6)])
  else await env.send(alice.address, parseEther('1'))
  await env.mine(CONFIRMATIONS)

  // 归集途中 kill -9：Agent 服务停在指定位置，由测试进程从外部发送 SIGKILL
  if (signerPoint) {
    await env.processes.signer.kill9()
    await env.restartSigner({ CRASHPOINT: signerPoint })
  }
  const doomed = startAgent(t, env, { CRASHPOINT: point })
  const victim = signerPoint ? env.processes.signer : doomed
  await until(env, 'crashpoint', () => victim.output.includes(`CRASHPOINT ${signerPoint ?? point}`), () => doomed.output, 0)
  await doomed.kill9()
  if (signerPoint) {
    await env.processes.signer.kill9()
    await env.restartSigner()
  }

  // 归集可能已经上链，再叠加一次把它回滚掉的重组
  await env.mine(2)
  await env.chain.request({ method: 'anvil_rollback', params: [2] } as never)

  const journal = new Journal(join(env.paths.dir, 'agent.db'))
  t.after(() => journal.close())
  const settled = () => journal.operations('settled').length === 1 && journal.operations('open').length === 0
  const second = startAgent(t, env)
  await until(env, '首次结算', settled, () => second.output)
  const [op] = journal.operations('settled')

  // 结算之后再来一次越过最终性的重组：结论必须被复查，归集必须重新上链
  await second.kill9()
  const depth = Number(await env.chain.getBlockNumber()) - op!.blockNumber! + 1
  await env.chain.request({ method: 'anvil_rollback', params: [depth] } as never)
  assert.equal(await env.chain.getTransactionReceipt({ hash: op!.hash! }).catch(() => null), null, '前提：归集交易已被重组带走')
  const third = startAgent(t, env)
  await until(env, '重组后重新结算', async () => {
    const receipt = await env.chain.getTransactionReceipt({ hash: op!.hash! }).catch(() => null)
    const [now] = journal.operations('settled')
    return receipt !== null && now !== undefined && now.blockHash !== op!.blockHash
  }, () => third.output)

  // 恰好一次
  await env.mine(CONFIRMATIONS)
  if (kind === 'usd') {
    assert.equal(await env.tokenBalance(env.usd, env.cold.address), parseUnits('200', 6))
    assert.equal((await transfersFrom(env, env.usd, alice.address)).length, 1)
    assert.equal(await env.chain.getTransactionCount({ address: env.relayer }), 1)
  } else {
    assert.equal(await env.chain.getTransactionCount({ address: alice.address }), 1)
    assert.ok((await env.balance(env.cold.address)) > parseEther('0.99'))
  }
  assert.equal(journal.operations().filter((o) => o.status !== 'rejected').length, 1)
}

for (const kind of ['usd', 'native'] as const) {
  for (const point of ['agent:after-intent', 'agent:before-store-signature', 'agent:after-broadcast']) {
    test(`用例 8：${kind} 归集在 ${point} 被 kill -9，叠加两次重组，资金恰好归集一次`, (t) => scenario(t, kind, point))
  }
  test(`用例 8：${kind} 归集时签名机在落盘后被 kill -9，叠加两次重组，资金恰好归集一次`, (t) => scenario(t, kind, 'none', 'signer:after-persist'))
}
