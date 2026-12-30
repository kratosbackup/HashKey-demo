import { parseArgs } from 'node:util'
import { assertLocalChain, connect } from '../shared/chain.ts'
import { authorizationSchema, checksumAddress, deploymentId } from '../shared/destination.ts'
import { readJsonFile } from '../shared/input.ts'
import { errorMessage } from '../shared/log.ts'
import { SignerClient } from '../shared/protocol.ts'
import { acquireLock } from '../shared/sqlite.ts'
import { canonicalUrl } from '../shared/x402.ts'
import { SignerEngine } from './engine.ts'
import { Keystore } from './keystore.ts'
import { loadPolicy } from './policy.ts'
import { serve } from './server.ts'
import { SignerStore } from './store.ts'

const USAGE = `用法: node src/signer/main.ts <命令>
  init      --keys <目录>                       生成全新测试密钥，只打印公开信息
  start     --keys <目录> --policy <文件> --db <文件> --socket <路径>
  authorize --socket <路径> --authorization <文件>  提交离线签好的冷地址变更
  init-buyer --keys <目录>                       为已有密钥目录补一个 x402 付款账户
  reset-breaker --db <文件> --token <地址>          人工排查后恢复被熔断的代币（须先停止签名机）
  reset-x402 --db <文件> --url <资源 URL>         人工排查后恢复向该资源付款（须先停止签名机）`

async function main(): Promise<void> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      keys: { type: 'string' },
      policy: { type: 'string' },
      db: { type: 'string' },
      socket: { type: 'string' },
      authorization: { type: 'string' },
      token: { type: 'string' },
      url: { type: 'string' },
    },
  })
  const need = (name: keyof typeof values): string => {
    const value = values[name]
    if (!value) throw new Error(`缺少 --${name}\n${USAGE}`)
    return value
  }

  switch (positionals[0]) {
    case 'init': {
      const keys = Keystore.init(need('keys'))
      console.log(JSON.stringify({ xpub: keys.xpub, relayer: keys.relayer.address, x402Buyer: keys.buyer!.address, deployment: deploymentId(keys.xpub) }, null, 2))
      return
    }
    case 'init-buyer': {
      console.log(JSON.stringify({ x402Buyer: Keystore.initBuyer(need('keys')).buyer!.address }, null, 2))
      return
    }
    case 'authorize': {
      const authorization = readJsonFile(need('authorization'), '--authorization', authorizationSchema)
      console.log(JSON.stringify(await new SignerClient(need('socket')).authorizeDestination(authorization), null, 2))
      return
    }
    case 'reset-breaker': {
      console.log(offlineStore(need('db'), (s) => s.resetBreaker(checksumAddress.parse(need('token')))) ? '已恢复' : '该代币没有被熔断')
      return
    }
    case 'reset-x402': {
      const url = canonicalUrl(need('url'))
      if (!url) throw new Error('无效的 --url：必须是合法的 http/https 绝对 URL，不含用户信息与片段')
      const key = `GET ${url}`
      console.log(offlineStore(need('db'), (s) => s.resetX402(key)) ? '已恢复' : '该资源没有未交付的付款')
      return
    }
    case 'start': {
      const policy = loadPolicy(need('policy'))
      const release = acquireLock(need('db'))
      const client = connect(policy.rpcUrl)
      await assertLocalChain(client)
      const store = new SignerStore(need('db'))
      const engine = new SignerEngine(client, store, policy, Keystore.load(need('keys')))
      await engine.destination()
      const server = await serve(engine, need('socket'))
      // 签名先落盘才离开进程，所以限时内没答完的请求可以直接放弃：调用方会用同一 id 重试
      const stop = () => void server.shutdown().then(() => {
        store.close()
        release()
        process.exit(0)
      })
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
      return
    }
    default:
      throw new Error(USAGE)
  }
}

/** 只有拿到进程锁（签名机已停止）才能改动它的数据库。 */
function offlineStore<T>(db: string, fn: (store: SignerStore) => T): T {
  const release = acquireLock(db)
  const store = new SignerStore(db)
  try {
    return fn(store)
  } finally {
    store.close()
    release()
  }
}

main().catch((err: unknown) => {
  console.error(errorMessage(err))
  process.exit(1)
})
