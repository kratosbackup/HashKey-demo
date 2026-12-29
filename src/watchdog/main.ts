/**
 * 独立进程：npm run watchdog -- --policy policy.json --xpub <xpub> --users 100 --state data/watchdog.db
 * 与 Agent、在线服务、签名机没有任何进程间依赖。策略文件只提供代币与阈值，不含秘密。
 */
import { setTimeout as sleep } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { AddressBook } from '../online/addresses.ts'
import { assertLocalChain, connect } from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { loadPolicy } from '../signer/policy.ts'
import { SlaWatchdog } from './watchdog.ts'

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      policy: { type: 'string' }, xpub: { type: 'string' }, users: { type: 'string' }, state: { type: 'string' },
      interval: { type: 'string', default: '30000' },
    },
  })
  if (!values.policy || !values.xpub || !values.state) {
    throw new Error('用法: node src/watchdog/main.ts --policy <文件> --xpub <xpub> --state <文件> [--users <数量>] [--interval <毫秒>]')
  }
  const policy = loadPolicy(values.policy)
  const users = values.users === undefined ? policy.maxIndex + 1 : Number(values.users)
  if (!Number.isInteger(users) || users < 1 || users > policy.maxIndex + 1) {
    throw new Error(`--users 必须是 1..${policy.maxIndex + 1} 之间的整数`)
  }
  if (users < policy.maxIndex + 1) {
    log.warn('Watchdog 仅覆盖部分可签名序号范围', { users, signableMax: policy.maxIndex + 1 })
  }
  const client = connect(policy.rpcUrl)
  await assertLocalChain(client)
  const book = new AddressBook(values.xpub)
  const watchdog = new SlaWatchdog(client, {
    addresses: Array.from({ length: users }, (_, index) => ({ index, address: book.address(index) })),
    assets: [
      { asset: 'native', symbol: 'ETH', threshold: policy.nativeMinSweep },
      ...policy.tokens.map((t) => ({ asset: t.address, symbol: t.symbol, threshold: t.minSweep })),
    ],
  }, values.state)
  log.info('Watchdog 就绪', { users })
  for (;;) {
    await watchdog.check().catch((err: unknown) => alert('watchdog-blind', 'Watchdog 检查失败，SLA 状态未知', { error: errorMessage(err) }))
    await sleep(Number(values.interval))
  }
}

main().catch((err: unknown) => {
  console.error(errorMessage(err))
  process.exitCode = 1
})
