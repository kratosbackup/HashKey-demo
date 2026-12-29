/** 一条命令看完整流程：本地 anvil、独立签名机进程、独立在线服务进程，全部使用一次性随机密钥。 */
import type { TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { formatEther, formatUnits, parseEther, parseUnits } from 'viem'
import { CONFIRMATIONS, setup } from '../tests/harness.ts'

const cleanups: (() => void)[] = []
const context = { after: (fn: () => void) => void cleanups.unshift(fn) } as unknown as TestContext

try {
  const env = await setup(context)
  const [alice, bob] = [env.user('alice'), env.user('bob')]
  console.log(`冷地址（2-of-3 离线授权）  ${env.cold.address}`)
  console.log(`relayer / gas 站          ${env.relayer}`)
  console.log(`alice ${alice.address}\nbob   ${bob.address}\n`)

  await env.send(env.relayer, parseEther('1'))
  await env.send(alice.address, parseEther('1'))
  await env.call(env.usd, 'mint', [bob.address, parseUnits('250', 6)])
  await env.call(env.plain, 'mint', [bob.address, parseEther('40')])
  await env.mine(CONFIRMATIONS)
  console.log('已充值：alice 1 ETH；bob 250 mUSD（EIP-3009）与 40 PLAIN（普通 ERC-20）\n')

  const online = env.startOnline()
  for (let i = 0; i < 200 && env.store.operations('settled').length < 4; i++) {
    await env.mine(1)
    await sleep(50)
  }
  if (env.store.operations('settled').length < 4) throw new Error(`归集未完成:\n${online.output}`)
  for (const op of env.store.operations('settled')) console.log(`${op.method.padEnd(34)} 序号 ${op.index}  ${op.hash}`)
  console.log(`\n冷地址余额：${formatEther(await env.balance(env.cold.address))} ETH，`
    + `${formatUnits(await env.tokenBalance(env.usd, env.cold.address), 6)} mUSD，`
    + `${formatEther(await env.tokenBalance(env.plain, env.cold.address))} PLAIN`)
} finally {
  for (const fn of cleanups) fn()
}
