// 由 audit/run-poc.sh 复制到 a282221 的 test/audit-poc/ 后运行，下面的相对路径以那里为准。
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { connect, erc20Abi } from '../../src/chain.ts'
import { errorMessage } from '../../src/log.ts'
import { COLD } from '../helpers.ts'

const PASSWORD = 'example-password'
const API_KEY = 'example-api-key'

async function messagesFor(rpcUrl: string): Promise<string[]> {
  const client = connect(rpcUrl, 31337)
  const calls = [
    () => client.getChainId(),
    () => client.readContract({ address: COLD, abi: erc20Abi, functionName: 'decimals' }),
  ]
  return Promise.all(
    calls.map((call) =>
      call().then(
        () => assert.fail('请求应当失败'),
        (err: unknown) => errorMessage(err),
      ),
    ),
  )
}

test('核对：RPC 请求失败时，日志用的错误文本不含 URL 里的密码和 key；响应正文会原样带入', async (t) => {
  const server = createServer((req, res) => {
    res.statusCode = req.url!.startsWith('/401') ? 401 : 500
    res.end(req.url!.startsWith('/echo') ? `bad key in ${req.url}` : 'denied')
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  t.after(() => server.close())

  // 占用后立即释放一个端口，用来得到“连接被拒绝”
  const closed = createServer()
  await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve))
  const closedPort = (closed.address() as AddressInfo).port
  await new Promise((resolve) => closed.close(resolve))

  for (const [name, target] of [
    ['HTTP 401', `127.0.0.1:${port}/401`],
    ['HTTP 500', `127.0.0.1:${port}/500`],
    ['连接被拒绝', `127.0.0.1:${closedPort}`],
  ]) {
    for (const message of await messagesFor(`http://user:${PASSWORD}@${target}/${API_KEY}`)) {
      assert.match(message, /HTTP request failed/, name)
      assert.ok(!message.includes(PASSWORD) && !message.includes(API_KEY), `${name} 泄露了 URL: ${message}`)
    }
  }

  // 边界：errorMessage 会带上响应正文，RPC 若在正文里回显 key，key 就会进日志
  const echoed = await messagesFor(`http://127.0.0.1:${port}/echo/${API_KEY}`)
  assert.ok(echoed.some((message) => message.includes(API_KEY)))
})
