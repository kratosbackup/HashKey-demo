import { resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { z } from 'zod'
import { loadConfig } from '../online/config.ts'
import { LedgerStore } from '../online/store.ts'
import { localRpcUrl } from '../shared/chain.ts'
import { checked } from '../shared/input.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import { SignerUnavailable } from '../shared/protocol.ts'
import { acquireLock } from '../shared/sqlite.ts'
import { Journal } from './journal.ts'
import { SYSTEM_PROMPT } from './llm.ts'
import { llmConfig, offline } from './process.ts'
import { AgentService } from './service.ts'

/** 复用在线服务的配置（同样拒绝任何密钥变量），另加两个仅限本机回环的文本源。 */
const Env = z.object({
  GAS_API_URL: localRpcUrl.optional(),
  GAS_API_PAID: z.stringbool().default(false),
  TICKETS_URL: localRpcUrl.optional(),
  AGENT_JOURNAL: z.string().default('./data/online/agent.db'),
  /** 生产级确定性降级兜底：设为 1/true 时在 Agent 异常、连续全拒或临近 SLA 摆烂时自动告警并切换至 schedule()。 */
  AGENT_DETERMINISTIC_FALLBACK: z.stringbool().default(false),
})

async function main(): Promise<void> {
  const config = loadConfig()
  // 与 loadConfig 一致：留空等于没有配置
  const env = checked(Env, Object.fromEntries(Object.entries(process.env).filter(([, v]) => v?.trim())), '配置错误')
  const llm = llmConfig()
  // 两个数据库都要独占：共用同一份日志的另一个 Agent 会各自推进同一笔操作
  const releases = [...new Set([config.dbPath, env.AGENT_JOURNAL].map((p) => resolve(p)))].map(acquireLock)
  const [ledger, journal] = [new LedgerStore(config.dbPath), new Journal(env.AGENT_JOURNAL)]
  const stop = new AbortController()
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort())
  const agent = {
    engine: llm ? { kind: 'llm' as const, config: llm, systemPrompt: SYSTEM_PROMPT } : offline('scheduler'),
    gasApiUrl: env.GAS_API_URL, gasApiPaid: env.GAS_API_PAID, ticketsUrl: env.TICKETS_URL,
    ...(env.AGENT_DETERMINISTIC_FALLBACK ? { fallback: 'scheduler' as const } : {}),
  }
  let service: AgentService | undefined
  while (!stop.signal.aborted) {
    try {
      service ??= await AgentService.create(config, agent, ledger, journal)
      const round = await service.tick(stop.signal)
      if (round && round.decision.proposals.length > 0) {
        log.info('本轮决策', { note: round.decision.note, accepted: round.accepted, rejected: round.rejected })
      }
    } catch (err) {
      if (stop.signal.aborted) break
      alert('agent-service', err instanceof SignerUnavailable ? '签名机不可用，等待其启动' : '本轮执行失败，稍后重试', { error: errorMessage(err) })
    }
    await sleep(config.pollIntervalMs, undefined, { signal: stop.signal }).catch(() => {})
  }
  journal.close()
  ledger.close()
  for (const release of releases) release()
  log.info('已停止')
}

main().catch((err: unknown) => {
  console.error(errorMessage(err))
  process.exitCode = 1
})
