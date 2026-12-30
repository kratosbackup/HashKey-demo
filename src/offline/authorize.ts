import { chmodSync, lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { recoverTypedDataAddress, zeroAddress, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { z } from 'zod'
import {
  authorizationSchema,
  changeTypedData,
  destinationChangeSchema,
  type Authorization,
  type DestinationChange,
} from '../shared/destination.ts'
import { checked, readJsonFile } from '../shared/input.ts'

/**
 * 冷地址变更的离线工具。应在不联网的机器上运行：不访问网络，不依赖在线服务或签名机。
 * 私钥只从 0600 文件读取，不接受命令行参数，也不会打印。
 */
const USAGE = `用法: node src/offline/authorize.ts <命令>
  keygen  --out <key 文件>                       生成保管人或冷钱包测试密钥，打印地址
  request --deployment <hex> --previous <地址|none> --new <地址> --nonce <n> --hours <有效小时> --out <文件>
  sign    --request <文件> --key <key 文件> --out <签名文件>
  combine --request <文件> --signature <文件>（可重复）--out <授权文件>`

const signatureFile = z.object({ signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/, '不是 65 字节的签名').transform((s) => s as Hex) })

export async function combine(change: DestinationChange, signatures: Hex[]): Promise<Authorization> {
  const guardianSignatures: Hex[] = []
  let destinationSignature: Hex | undefined
  for (const signature of signatures) {
    const signer = await recoverTypedDataAddress({ ...changeTypedData(change), signature })
    if (signer === change.newDestination) destinationSignature = signature
    else guardianSignatures.push(signature)
  }
  return checked(authorizationSchema, { change, guardianSignatures, destinationSignature }, '签名不完整')
}

function readKey(path: string): Hex {
  let key: string
  try {
    // 与签名机的密钥目录同一规则：必须是普通文件（拒绝符号链接），组和其他用户不得有任何权限
    const st = lstatSync(path)
    if (!st.isFile() || (st.mode & 0o077) !== 0) throw new Error('不合要求')
    key = readFileSync(path, 'utf8').trim()
  } catch (err) {
    // 不回显参数：可能有人把私钥本身当成路径填进来
    const reason = (err as NodeJS.ErrnoException).code ?? '必须是普通文件，且权限为 0600'
    throw new Error(`无法读取 --key 指定的文件: ${reason}`)
  }
  if (!/^0x[0-9a-f]{64}$/.test(key)) throw new Error('key 文件内容格式不正确')
  return key as Hex
}

async function main(): Promise<void> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      out: { type: 'string' },
      deployment: { type: 'string' },
      previous: { type: 'string' },
      new: { type: 'string' },
      nonce: { type: 'string' },
      hours: { type: 'string' },
      request: { type: 'string' },
      key: { type: 'string' },
      signature: { type: 'string', multiple: true },
    },
  })
  const need = (name: keyof typeof values): string => {
    const value = values[name]
    if (typeof value !== 'string') throw new Error(`缺少 --${name}\n${USAGE}`)
    return value
  }
  const readChange = () => readJsonFile(need('request'), '--request', destinationChangeSchema)
  const write = (value: unknown) => writeFileSync(need('out'), `${JSON.stringify(value, null, 2)}\n`)

  switch (positionals[0]) {
    case 'keygen': {
      const out = need('out')
      if (lstatSync(out, { throwIfNoEntry: false })) throw new Error('输出文件已存在，拒绝覆盖')
      const key = generatePrivateKey()
      writeFileSync(out, `${key}\n`, { mode: 0o600, flag: 'wx' })
      chmodSync(out, 0o600)
      console.log(privateKeyToAccount(key).address)
      return
    }
    case 'request': {
      const previous = need('previous')
      const hours = Number(need('hours'))
      const ttlSeconds = Math.round(hours * 3600)
      if (!Number.isFinite(hours) || hours <= 0 || ttlSeconds <= 0) {
        throw new Error('--hours 必须是大于 0 的有限数字')
      }
      write(
        checked(destinationChangeSchema, {
          deployment: need('deployment'),
          previousDestination: previous === 'none' ? zeroAddress : previous,
          newDestination: need('new'),
          nonce: Number(need('nonce')),
          expiresAt: Math.floor(Date.now() / 1000) + ttlSeconds,
        }, '参数错误'),
      )
      return
    }
    case 'sign': {
      const change = readChange()
      const account = privateKeyToAccount(readKey(need('key')))
      console.error(`即将签署冷地址变更（请与其他保管人通过独立渠道核对）:\n${JSON.stringify(change, null, 2)}`)
      write({ signature: await account.signTypedData(changeTypedData(change)) })
      console.log(account.address)
      return
    }
    case 'combine': {
      const signatures = (values.signature ?? []).map((path) => readJsonFile(path, '--signature', signatureFile).signature)
      write(await combine(readChange(), signatures))
      return
    }
    default:
      throw new Error(USAGE)
  }
}

if (import.meta.main) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : '执行失败')
    process.exitCode = 1
  })
}
