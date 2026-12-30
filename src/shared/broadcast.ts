import type { Client } from './chain.ts'
import { alert, errorMessage, log } from './log.ts'
import type { SignerClient } from './protocol.ts'
import type { Signed } from './recovery.ts'
import { STALE, staleReason } from './self-cancel.ts'

/**
 * 广播一份已取得的签名，Sweeper 与 Dispatcher 共用。付往旧冷地址、会调用已熔断代币或授权已过期的一律不广播：
 * 崩溃后从签名机取回的旧签名，签出时合规，此刻未必。状态当场向签名机查询，本轮早些时候读到的可能已经过时。
 * 失败不影响任何状态，下一轮会重播。
 */
export async function broadcast(clients: readonly Client[], signer: SignerClient, { proposal, raw }: Signed): Promise<void> {
  const { id, asset, destination } = proposal
  try {
    const [status, { timestamp }] = await Promise.all([signer.status(), clients[0]!.getBlock({ blockTag: 'latest' })])
    const stale = await staleReason(proposal, raw, status, Number(timestamp))
    if (stale) return void alert(`stale-signature:${id}`, `${STALE[stale]}，禁止广播旧签名`, { id, asset, destination })
  } catch (err) {
    log.warn('无法确认签名是否仍然有效，这一轮不广播', { id, error: errorMessage(err) })
    return
  }
  for (const client of clients) {
    try {
      await client.sendRawTransaction({ serializedTransaction: raw })
      return
    } catch (err) {
      const message = errorMessage(err)
      if (/already known|already imported|known transaction|nonce too low/i.test(message)) return
      log.warn('广播失败，稍后重试', { id, error: message })
    }
  }
}
