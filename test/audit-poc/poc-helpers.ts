import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createRequire } from 'node:module'
import type { TestContext } from 'node:test'
import type { Abi, Hex } from 'viem'

type SolcArtifact = {
  abi: Abi
  evm: { bytecode: { object: string }; deployedBytecode: { object: string } }
}

/** 仅用于 PoC 测试的本地 Solidity 编译工具，不修改原有 test/contracts.sol。 */
export function compileInline(
  source: string,
  contractName: string,
): { abi: Abi; bytecode: Hex; runtime: Hex } {
  const solc = createRequire(import.meta.url)('solc') as { compile(input: string): string }
  const output = JSON.parse(
    solc.compile(
      JSON.stringify({
        language: 'Solidity',
        sources: { 'poc.sol': { content: source } },
        settings: {
          outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } },
        },
      }),
    ),
  ) as {
    errors?: { severity: string; formattedMessage: string }[]
    contracts: Record<string, Record<string, SolcArtifact>>
  }
  const errors = (output.errors ?? []).filter((e) => e.severity === 'error')
  if (errors.length > 0) throw new Error(errors.map((e) => e.formattedMessage).join('\n'))
  const a = output.contracts['poc.sol']![contractName]!
  return { abi: a.abi, bytecode: `0x${a.evm.bytecode.object}`, runtime: `0x${a.evm.deployedBytecode.object}` }
}

export interface JsonRpcRequest {
  jsonrpc: string
  id: number | string | null
  method: string
  params?: unknown[]
}

export interface JsonRpcResponse {
  jsonrpc: string
  id: number | string | null
  result?: unknown
  error?: unknown
}

/**
 * 本地环回 HTTP JSON-RPC 代理，用于模拟 C-02 中被劫持或恶意的单一 RPC 节点。
 * 仅监听 127.0.0.1 随机端口，不访问外部网络。
 */
export async function startRpcProxy(
  t: TestContext,
  upstreamUrl: string,
  intercept: (req: JsonRpcRequest, res: JsonRpcResponse) => JsonRpcResponse,
): Promise<string> {
  const readBody = (req: IncomingMessage): Promise<string> =>
    new Promise((resolve, reject) => {
      let data = ''
      req.setEncoding('utf8')
      req.on('data', (chunk) => (data += chunk))
      req.on('end', () => resolve(data))
      req.on('error', reject)
    })

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const body = await readBody(req)
      const upstream = await fetch(upstreamUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
      })
      const text = await upstream.text()
      const parsedReq = JSON.parse(body) as JsonRpcRequest | JsonRpcRequest[]
      const parsedRes = JSON.parse(text) as JsonRpcResponse | JsonRpcResponse[]

      let out: unknown
      if (Array.isArray(parsedReq) && Array.isArray(parsedRes)) {
        const reqById = new Map(parsedReq.map((r) => [r.id, r]))
        out = parsedRes.map((r) => {
          const orig = reqById.get(r.id)
          return orig ? intercept(orig, r) : r
        })
      } else if (!Array.isArray(parsedReq) && !Array.isArray(parsedRes)) {
        out = intercept(parsedReq, parsedRes)
      } else {
        out = parsedRes
      }

      const payload = JSON.stringify(out)
      res.writeHead(upstream.status, { 'content-type': 'application/json' })
      res.end(payload)
    } catch (err) {
      res.writeHead(500, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: String(err) }))
    }
  })

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('无法获取本地代理端口')
  return `http://127.0.0.1:${addr.port}`
}
