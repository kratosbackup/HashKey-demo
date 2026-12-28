import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { assertLocalChain, connect } from '../shared/chain.ts'
import { authorizationSchema, deploymentId } from '../shared/destination.ts'
import { errorMessage } from '../shared/log.ts'
import { SignerClient } from '../shared/protocol.ts'
import { acquireLock } from '../shared/sqlite.ts'
import { SignerEngine } from './engine.ts'
import { Keystore } from './keystore.ts'
import { loadPolicy } from './policy.ts'
import { serve } from './server.ts'
import { SignerStore } from './store.ts'

const USAGE = `用法: node src/signer/main.ts <命令>
  init      --keys <目录>                       生成全新测试密钥，只打印公开信息
  start     --keys <目录> --policy <文件> --db <文件> --socket <路径>
  authorize --socket <路径> --authorization <文件>  提交离线签好的冷地址变更`

async function main(): Promise<void> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      keys: { type: 'string' },
      policy: { type: 'string' },
      db: { type: 'string' },
      socket: { type: 'string' },
      authorization: { type: 'string' },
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
      console.log(JSON.stringify({ xpub: keys.xpub, relayer: keys.relayer.address, deployment: deploymentId(keys.xpub) }, null, 2))
      return
    }
    case 'authorize': {
      const authorization = authorizationSchema.parse(JSON.parse(readFileSync(need('authorization'), 'utf8')))
      console.log(JSON.stringify(await new SignerClient(need('socket')).authorizeDestination(authorization), null, 2))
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
      const stop = () => server.close(() => {
        store.close()
        release()
      })
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
      return
    }
    default:
      throw new Error(USAGE)
  }
}

main().catch((err: unknown) => {
  console.error(errorMessage(err))
  process.exit(1)
})
