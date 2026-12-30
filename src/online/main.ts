import { setTimeout as sleep } from 'node:timers/promises'
import { alert, errorMessage, log, toJson } from '../shared/log.ts'
import { SignerUnavailable } from '../shared/protocol.ts'
import { acquireLock } from '../shared/sqlite.ts'
import { AddressBook } from './addresses.ts'
import { loadConfig, type Config } from './config.ts'
import { OnlineService } from './service.ts'
import { LedgerStore } from './store.ts'

const USAGE = `用法: node src/online/main.ts <命令>
  start            启动扫块、记账与归集编排
  address <ref>    为业务标识分配充值地址（幂等，不需要签名机在线）
  deposits [ref]   列出充值；status=final 才可入账，幂等键为 (txHash, position, index)
  status           游标、账户余额与未完成的操作`

/** 启动顺序不作要求：签名机还没起来或正在重启时等待，其他错误照常退出。 */
async function createWhenSignerReady(config: Config, store: LedgerStore, signal: AbortSignal): Promise<OnlineService | undefined> {
  while (!signal.aborted) {
    try {
      return await OnlineService.create(config, store)
    } catch (err) {
      if (!(err instanceof SignerUnavailable)) throw err
      alert('signer-unavailable', '签名机不可用，等待其启动')
      await sleep(config.pollIntervalMs, undefined, { signal }).catch(() => {})
    }
  }
  return undefined
}

async function main([command, arg]: string[]): Promise<void> {
  if (!command || !['start', 'address', 'deposits', 'status'].includes(command)) throw new Error(USAGE)
  const config = loadConfig()
  // 先拿到锁再碰数据库：打开它就会建表、改日志模式
  const release = command === 'start' ? acquireLock(config.dbPath) : undefined
  const store = new LedgerStore(config.dbPath)
  try {
    switch (command) {
      case 'start': {
        const stop = new AbortController()
        for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort())
        const service = await createWhenSignerReady(config, store, stop.signal)
        await service?.run(stop.signal)
        log.info('已停止')
        return
      }
      case 'address': {
        if (!arg) throw new Error('缺少 ref')
        // 先验证再落盘：误填的 xprv 不能进数据库（INV-8）
        const book = new AddressBook(config.xpub)
        store.pin('xpub', config.xpub)
        console.log(toJson(store.allocate(arg, book, config.maxUsers), 2))
        return
      }
      case 'deposits':
        console.log(toJson(store.deposits(arg), 2))
        return
      case 'status':
        console.log(toJson({
          cursor: store.cursor() ?? null,
          addresses: store.addresses().length,
          balances: store.all(`SELECT idx, asset, balance FROM accounts WHERE balance <> '0' ORDER BY idx`),
          open: store.operations('open'),
          held: store.heldAccounts(),
        }, 2))
        return
    }
  } finally {
    store.close()
    release?.()
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  console.error(errorMessage(err))
  process.exitCode = 1
})
