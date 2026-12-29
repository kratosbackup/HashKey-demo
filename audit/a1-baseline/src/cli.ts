import { loadConfig } from './config.ts'
import { acquireLock, Store } from './db.ts'
import { HdWallet } from './hd.ts'
import { errorMessage, log } from './log.ts'
import { Collector } from './service.ts'

const USAGE = `用法: npm run cli -- <命令>
  start             启动监听与归集
  address <ref>     为业务标识（如用户 ID）分配充值地址，重复调用返回同一地址
  gas-station       显示 gas 站地址（需要预先充入原生币）
  deposits [ref]    列出充值记录（JSON）
  status            显示游标、队列与在途交易（JSON）`

function print(value: unknown): void {
  console.log(JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v), 2))
}

async function main([command, arg]: string[]): Promise<void> {
  if (!command || !['start', 'address', 'gas-station', 'deposits', 'status'].includes(command)) {
    console.error(USAGE)
    process.exitCode = 1
    return
  }

  const config = loadConfig()
  const wallet = new HdWallet(config.mnemonic)
  if (command === 'gas-station') return console.log(wallet.gasStation)

  const store = new Store(config.dbPath)
  try {
    store.bind(config.chainId, wallet)
    switch (command) {
      case 'start': {
        const release = acquireLock(config.dbPath)
        const stop = new AbortController()
        for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort())
        try {
          const collector = await Collector.create(config, store, wallet)
          await collector.run(stop.signal)
          log.info('已停止')
        } finally {
          release()
        }
        break
      }
      case 'address': {
        if (!arg) throw new Error('缺少 ref')
        print(store.allocateAddress(arg, wallet))
        break
      }
      case 'deposits':
        print(store.deposits(arg))
        break
      case 'status':
        print({ cursor: store.cursor() ?? null, addresses: store.addresses().length, queued: store.queueSize(), pending: store.txs('pending') })
        break
    }
  } finally {
    store.close()
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  log.error('启动失败', { error: errorMessage(err) })
  process.exitCode = 1
})
