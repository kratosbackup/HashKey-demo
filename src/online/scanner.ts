import { getAddress, zeroAddress, type Address, type Hash, type Hex, type TransactionReceipt } from 'viem'
import { erc20Abi, isTransportError, mapLimit, receiptRollupFee, type Client } from '../shared/chain.ts'
import { alert, errorMessage, log } from '../shared/log.ts'
import type { Asset, SignerStatus } from '../shared/protocol.ts'
import type { Config } from './config.ts'
import { accountKey, movementKey, type BlockRef, type HoldReason, type LedgerStore, type Movement } from './store.ts'
import { SourceDisagreement, type Sources } from './sources.ts'

const BATCH_SIZE = 20
/** 追块时每轮最多扫这么多批，避免归集被长时间饿死。 */
const MAX_BATCHES = 25
const RPC_CONCURRENCY = 8
/** 历史余额不可读时逐块线向回溯查找最近可读基线的最大区块窗口；超出则 fail-closed 拒绝自动放行。 */
const MAX_REVERT_LOOKBACK = 256

export interface CallFrame {
  type: string
  from: Address
  to?: Address
  value?: Hex
  error?: string
  calls?: CallFrame[]
}

interface ScannedBlock extends BlockRef {
  parentHash: Hash
  movements: Movement[]
}

/**
 * 把最终区块里与充值地址有关的每一笔资金进出写进账本，并在入账前与链上余额核对。
 * 日志与 trace 都按区块哈希查询，节点落后时会报错，而不是返回空结果造成漏单。
 */
export class Scanner {
  readonly #sources: Sources
  readonly #store: LedgerStore
  readonly #config: Config
  readonly #tokens: Address[]
  readonly #relayer: string

  constructor(sources: Sources, store: LedgerStore, config: Config, signer: SignerStatus) {
    this.#sources = sources
    this.#store = store
    this.#config = config
    this.#tokens = signer.tokens.map((t) => t.address)
    this.#relayer = signer.relayer.toLowerCase()
  }

  /** 从游标扫到 final（含）。 */
  async scan(final: number): Promise<void> {
    // 重组后新分叉可能还没长过游标，此时没有新块可扫，也必须先发现并回滚，否则会拿旧账本去比新分叉的余额
    const known = this.#store.cursor()
    if (known && (await this.#hashAt(known.number)) !== known.hash) await this.#rollback()
    let cursor = this.#store.cursor() ?? (await this.#initCursor(final))
    for (let batch = 0; batch < MAX_BATCHES && cursor.number < final; batch++) {
      const first = cursor.number + 1
      const numbers = Array.from({ length: Math.min(BATCH_SIZE, final - cursor.number) }, (_, i) => first + i)
      const targets = new Map(this.#store.addresses().map((a) => [a.address.toLowerCase(), a.index]))
      const blocks = await mapLimit(numbers, RPC_CONCURRENCY, (n) =>
        this.#sources.agree(`区块 ${n}`, (client) => this.#scanBlock(client, n, targets)),
      )
      if (blocks[0]!.parentHash !== cursor.hash) return this.#rollback()
      for (let i = 1; i < blocks.length; i++) {
        if (blocks[i]!.parentHash !== blocks[i - 1]!.hash) throw new Error('扫描期间发生重组，稍后重试')
      }

      const movements = blocks.flatMap((b) => b.movements)
      const held = await this.#findDeficits(blocks, movements)
      this.#store.commit(blocks, movements, held)
      for (const m of movements) {
        if (m.kind === 'deposit') {
          const isHeld = held.has(accountKey(m.index, m.asset)) || held.has(movementKey(m))
          log.info(isHeld ? '充值待核实' : '充值入账', { index: m.index, asset: m.asset, amount: m.delta, tx: m.txHash, position: m.position })
        }
      }
      cursor = blocks.at(-1)!
    }
  }

  /** 链上实际余额；合约层失败返回 null，网络错误与节点分歧照常抛出。 */
  async balanceAt(index: number, asset: Asset, address: Address, block: number): Promise<bigint | null> {
    const blockNumber = BigInt(block)
    try {
      return await this.#sources.agree(`地址 ${index} 的 ${asset} 余额`, (client) =>
        asset === 'native'
          ? client.getBalance({ address, blockNumber })
          : client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber }),
      )
    } catch (err) {
      if (err instanceof SourceDisagreement || isTransportError(err)) throw err
      alert(`balance:${asset}`, '读取代币余额失败，仅暂停该代币', { asset, error: errorMessage(err) })
      return null
    }
  }

  /** 读取充值区块前一高度的链上余额作为单块净增基线；合约尚未部署时静默返回 0n，避免误告警。 */
  async #balanceBefore(index: number, asset: Asset, address: Address, block: number): Promise<bigint | null> {
    if (block <= 0) return 0n
    const blockNumber = BigInt(block)
    try {
      return await this.#sources.agree(`地址 ${index} 的 ${asset} 基线余额`, (client) =>
        asset === 'native'
          ? client.getBalance({ address, blockNumber })
          : client.readContract({ address: asset, abi: erc20Abi, functionName: 'balanceOf', args: [address], blockNumber }),
      )
    } catch (err) {
      if (err instanceof SourceDisagreement || isTransportError(err)) throw err
      if (asset !== 'native') {
        const noCode = await this.#sources.agree(`合约 ${asset} 代码检查`, async (client) => {
          const code = await client.getCode({ address: asset, blockNumber })
          return !code || code === '0x'
        }).catch(() => false)
        if (noCode) return 0n
      }
      return null
    }
  }

  /**
   * 找出“账面 > 实际余额”、“单块真实净增不足（防止未对账正向 rebase 盈余洗白伪造 Transfer 事件）”或余额暂不可查的充值：
   * 区分 deficit 与 unavailable，先挂起且不计入可用余额。
   */
  async #findDeficits(blocks: ScannedBlock[], movements: Movement[]): Promise<Map<string, HoldReason>> {
    const held = new Map<string, HoldReason>()
    if (movements.length === 0) return held
    const addresses = new Map(this.#store.addresses().map((a) => [a.index, a.address]))
    const touched = Map.groupBy(movements, (m) => accountKey(m.index, m.asset))
    const lastBlock = blocks.at(-1)!.number
    await mapLimit([...touched], RPC_CONCURRENCY, async ([key, list]) => {
      const { index, asset } = list[0]!
      if (!list.some((m) => m.kind === 'deposit')) return
      const address = addresses.get(index)!
      const base = this.#store.balance(index, asset)
      const byBlock = Map.groupBy(list, (m) => m.blockNumber)
      if (byBlock.size === 1) {
        const blockNumber = list[0]!.blockNumber
        const delta = list.reduce((sum, m) => sum + m.delta, 0n)
        const [prevActual, blockActual, endActual] = await Promise.all([
          this.#balanceBefore(index, asset, address, blockNumber - 1),
          this.balanceAt(index, asset, address, blockNumber),
          blockNumber === lastBlock ? Promise.resolve(undefined) : this.balanceAt(index, asset, address, lastBlock),
        ])
        const actualEnd = endActual === undefined ? blockActual : endActual
        const prev = await this.#resolvePrevFloor(index, asset, address, blockNumber, prevActual, base)
        if (prev.kind === 'blind') {
          // B-1 为已部署合约主动回滚造成的不可观测盲窗：若更早可读基线已确证 shortfall 则隔离为 deficit；否则严禁假设盲窗内无正向 rebase 而放行为 final
          if (blockActual !== null && actualEnd !== null && prev.lowerBound !== null && blockActual < prev.lowerBound + delta) {
            held.set(key, 'deficit')
            alert(`deficit:${key}`, '账面高于链上余额或单块净增不足，充值暂不入账', {
              index, asset, expected: prev.lowerBound + delta, actual: actualEnd,
            })
            return
          }
          held.set(key, 'unavailable')
          alert(`held-unverifiable:${key}`, '前置区块被代币合约回滚形成不可观测盲窗，无法排除盲窗内隐藏增发，充值暂不入账待人工核查', {
            index, asset, blockNumber, lookback: MAX_REVERT_LOOKBACK,
          })
          return
        }
        const expectedBlock = prev.floor + delta
        const expectedEnd = base + delta
        if (blockActual !== null && actualEnd !== null && blockActual >= expectedBlock && actualEnd >= expectedEnd) return
        held.set(key, blockActual === null || actualEnd === null ? 'unavailable' : 'deficit')
        alert(`deficit:${key}`, '账面高于链上余额或单块净增不足，充值暂不入账', {
          index, asset, expected: expectedBlock, actual: actualEnd ?? blockActual,
        })
        return
      }
      const endActual = await this.balanceAt(index, asset, address, lastBlock)
      let running = base
      const acceptedDeltas: { blockNumber: number; delta: bigint }[] = []
      for (const [blockNumber, blockList] of [...byBlock.entries()].sort(([a], [b]) => a - b)) {
        const delta = blockList.reduce((sum, m) => sum + m.delta, 0n)
        if (!blockList.some((m) => m.kind === 'deposit')) {
          running += delta
          acceptedDeltas.push({ blockNumber, delta })
          continue
        }
        const [prevActual, blockActual] = await Promise.all([
          this.#balanceBefore(index, asset, address, blockNumber - 1),
          blockNumber === lastBlock ? Promise.resolve(endActual) : this.balanceAt(index, asset, address, blockNumber),
        ])
        const prev = await this.#resolvePrevFloor(index, asset, address, blockNumber, prevActual, running, (afterBlock) =>
          acceptedDeltas
            .filter((e) => e.blockNumber > afterBlock && e.blockNumber < blockNumber)
            .reduce((sum, e) => sum + e.delta, 0n),
        )
        if (prev.kind === 'blind') {
          const provenDeficit = blockActual !== null && endActual !== null && prev.lowerBound !== null && blockActual < prev.lowerBound + delta
          const reason: HoldReason = provenDeficit ? 'deficit' : 'unavailable'
          let nonDepositDelta = 0n
          for (const m of blockList) {
            if (m.kind === 'deposit') held.set(movementKey(m), reason)
            else {
              running += m.delta
              nonDepositDelta += m.delta
            }
          }
          if (nonDepositDelta !== 0n) acceptedDeltas.push({ blockNumber, delta: nonDepositDelta })
          if (provenDeficit) {
            alert(`deficit:${key}`, '账面高于链上余额或单块净增不足，充值暂不入账', {
              index, asset, expected: prev.lowerBound! + delta, actual: blockActual,
            })
          } else {
            alert(`held-unverifiable:${key}`, '前置区块被代币合约回滚形成不可观测盲窗，无法排除盲窗内隐藏增发，充值暂不入账待人工核查', {
              index, asset, blockNumber, lookback: MAX_REVERT_LOOKBACK,
            })
          }
          continue
        }
        const floor = prev.floor
        if (blockActual !== null && endActual !== null && blockActual >= floor + delta) {
          running += delta
          acceptedDeltas.push({ blockNumber, delta })
          continue
        }
        const reason: HoldReason = blockActual === null || endActual === null ? 'unavailable' : 'deficit'
        let nonDepositDelta = 0n
        for (const m of blockList) {
          if (m.kind === 'deposit') held.set(movementKey(m), reason)
          else {
            running += m.delta
            nonDepositDelta += m.delta
          }
        }
        if (nonDepositDelta !== 0n) acceptedDeltas.push({ blockNumber, delta: nonDepositDelta })
        alert(`deficit:${key}`, '账面高于链上余额或单块净增不足，充值暂不入账', {
          index, asset, expected: floor + delta, actual: blockActual ?? endActual,
        })
      }
      // 多块批末核验：若批内发生负向 rebase 等导致批末链上余额低于拟入账余额，按时间倒序将本批新增充值挂起为 deficit，保证游标处 INV-4 成立
      if (endActual !== null && endActual < running) {
        const expectedBeforeHold = running
        const acceptedDeposits = list
          .filter((m) => m.kind === 'deposit' && !held.has(movementKey(m)))
          .sort((a, b) => b.blockNumber - a.blockNumber)
        for (const m of acceptedDeposits) {
          if (endActual >= running) break
          held.set(movementKey(m), 'deficit')
          running -= m.delta
        }
        alert(`deficit:${key}`, '批末链上余额低于账面预期，充值暂不入账', {
          index, asset, expected: expectedBeforeHold, actual: endActual,
        })
      }
    })
    return held
  }

  /**
   * 重新核对因 balanceOf 查询失败而暂挂的 unavailable 充值：
   * - 按 blockNumber 递增逐块核验每批 unavailable 记录，复用与 #findDeficits() 一致的单块真实净增规则，
   *   防止未对账正向 rebase 盈余在 balanceOf 恢复时洗白虚假 Transfer 事件，也不让同窗口的虚假事件连坐打死真实充值；
   * - 若历史区块因合约当时 revert（如 Mode.BalanceReverts）而永久不可读，但当前游标已恢复可读，则回退至游标基线净增核验；
   * - 已确证为 deficit 的虚假事件绝不因后续链上余额自然增加（如正向 rebase）自动放行为 final。
   */
  async releaseHeld(): Promise<void> {
    const cursor = this.#store.cursor()
    const held = this.#store.heldAccounts()
    if (!cursor || held.length === 0) return
    const addresses = new Map(this.#store.addresses().map((a) => [a.index, a.address]))
    for (const { index, asset } of held) {
      const rows = this.#store.heldMovements(index, asset, 'unavailable')
      if (rows.length === 0) continue
      const address = addresses.get(index)!
      const actual = await this.balanceAt(index, asset, address, cursor.number)
      if (actual === null) continue

      const byBlock = Map.groupBy(rows, (m) => m.blockNumber)
      const orderedBlocks = [...byBlock.entries()]
        .sort(([a], [b]) => a - b)
        .map(([blockNumber, blockRows]) => ({
          blockNumber,
          blockRows,
          blockDelta: blockRows.reduce((sum, m) => sum + m.delta, 0n),
        }))
      for (let i = 0; i < orderedBlocks.length; i++) {
        const { blockNumber, blockDelta } = orderedBlocks[i]!
        const [prevActual, blockActual] = await Promise.all([
          this.#balanceBefore(index, asset, address, blockNumber - 1),
          blockNumber === cursor.number ? Promise.resolve(actual) : this.balanceAt(index, asset, address, blockNumber),
        ])
        const confirmedNow = this.#store.balance(index, asset)
        if (blockActual !== null) {
          // 单块历史状态可读：严格校验单块真实净增（计入同块已确认 final 出账/手续费，防止正向 rebase 盈余洗白虚假事件，也不误杀同块出账+真充值）且游标处账面不超链上余额
          const bookBefore = this.#store.finalBalanceUpTo(index, asset, blockNumber - 1)
          const finalBlockDelta = this.#store.finalDeltaInBlock(index, asset, blockNumber)
          const prev = await this.#resolvePrevFloor(index, asset, address, blockNumber, prevActual, bookBefore)
          if (prev.kind === 'blind') {
            if (prev.lowerBound !== null && blockActual < prev.lowerBound + finalBlockDelta + blockDelta) {
              this.#store.markHeldDeficitBlock(index, asset, blockNumber)
              alert(`deficit:${accountKey(index, asset)}`, '余额查询恢复后单块净增不足，转为缺口隔离', {
                index, asset, blockNumber, expected: prev.lowerBound + finalBlockDelta + blockDelta, actual: blockActual,
              })
            } else {
              alert(`held-unverifiable:${accountKey(index, asset)}`, '前置区块被代币合约回滚形成不可观测盲窗，无法排除盲窗内隐藏增发，暂不自动放行待人工核查', {
                index, asset, blockNumber, lookback: MAX_REVERT_LOOKBACK,
              })
            }
            continue
          }
          const floor = prev.floor
          if (blockActual >= floor + finalBlockDelta + blockDelta && actual >= confirmedNow + blockDelta) {
            this.#store.releaseBlock(index, asset, blockNumber, 'unavailable')
            log.info('余额查询恢复，单块暂挂充值核实通过并入账', { index, asset, blockNumber })
          } else {
            this.#store.markHeldDeficitBlock(index, asset, blockNumber)
            alert(`deficit:${accountKey(index, asset)}`, '余额查询恢复后单块净增不足，转为缺口隔离', {
              index, asset, blockNumber, expected: floor + finalBlockDelta + blockDelta, actual: blockActual,
            })
          }
          continue
        }
        // RT-04：历史区块合约本身 revert（如 Mode.BalanceReverts），当前游标已恢复：
        // 1) 定位该连续不可读盲窗结束后的首个可读区块 firstReadableAfter，阻断恢复后再正向 rebase 洗白（PoC 4A）；
        // 2) 将同一连续盲窗内全部 unavailable 区块合并为整窗原子核验，禁止逐块贪婪放行让假事件劫持诚实用户真充值（PoC 4B）。
        const firstReadable = await this.#firstReadableBalance(index, asset, address, blockNumber + 1, cursor.number, actual)
        if (firstReadable.kind === 'exhausted') {
          alert(`held-unverifiable:${accountKey(index, asset)}`, '盲窗后续区块连续不可读，无法定位窗口恢复点，暂不自动放行待人工核查', {
            index, asset, blockNumber, lookback: MAX_REVERT_LOOKBACK,
          })
          continue
        }
        const windowBlocks = [orderedBlocks[i]!]
        // F-01：边界包含 firstReadable.block（<=），防止盲窗尾块内的虚假事件劫持首个可读块内的真实充值
        while (i + 1 < orderedBlocks.length && orderedBlocks[i + 1]!.blockNumber <= firstReadable.block) {
          i++
          windowBlocks.push(orderedBlocks[i]!)
        }
        const windowDelta = windowBlocks.reduce((sum, b) => sum + b.blockDelta, 0n)
        const windowTxCount = windowBlocks.reduce((sum, b) => sum + b.blockRows.length, 0)

        let priorSurplus = 0n
        const deficitBlock = this.#store.latestDeficitBlock(index, asset)
        if (deficitBlock !== null && deficitBlock < blockNumber) {
          const baseline = await this.balanceAt(index, asset, address, deficitBlock)
          if (baseline === null) continue
          const confirmedAtBaseline = this.#store.finalBalanceUpTo(index, asset, deficitBlock)
          if (baseline > confirmedAtBaseline) {
            priorSurplus = baseline - confirmedAtBaseline
          }
        }
        const lastReadable = prevActual !== null
          ? ({ kind: 'found', block: blockNumber - 1, balance: prevActual } as const)
          : await this.#lastReadableBalance(index, asset, address, blockNumber - 1)
        if (lastReadable.kind === 'exhausted') {
          alert(`held-unverifiable:${accountKey(index, asset)}`, '历史区块连续不可读，无法核实前期盈余，暂不自动放行待人工核查', {
            index, asset, blockNumber, lookback: MAX_REVERT_LOOKBACK,
          })
          continue
        }
        // R24 F-02 不变量 A：严禁扣除先前尚未放行的 unavailableAtLast 来垫高新盲窗可用余额，
        // 必须同时校验本盲窗自身区间净增 firstReadable.balance >= lastReadable.balance + finalBetween + windowDelta！
        const confirmedAtLast = this.#store.finalBalanceUpTo(index, asset, lastReadable.block)
        const surplusAtLast = lastReadable.balance > confirmedAtLast ? lastReadable.balance - confirmedAtLast : 0n
        if (surplusAtLast > priorSurplus) priorSurplus = surplusAtLast

        const confirmedAtFirst = this.#store.finalBalanceUpTo(index, asset, firstReadable.block)
        const finalBetween = confirmedAtFirst - confirmedAtLast
        const windowBase = lastReadable.balance + finalBetween
        const confirmedBase = confirmedAtFirst + priorSurplus
        const baselineAtFirst = windowBase > confirmedBase ? windowBase : confirmedBase
        const expectedAtFirst = baselineAtFirst + windowDelta
        const expectedAtCursor = confirmedNow + priorSurplus + windowDelta
        if (firstReadable.balance >= expectedAtFirst && actual >= expectedAtCursor) {
          // R24-04 / R25-A3 / RT25-05 不变量 B：
          // 1) 通过 #sources.agree() 多节点共识核查盲窗处合约代码，任何 RPC 报错或节点分歧一律 fail-closed 视为已部署合约盲窗（PoC-5A）；
          // 2) 对已部署合约制造的盲窗，仅当进入盲窗前余额为 0 且窗内严格只有单块单笔充值（防止窗内「真充 + 2x rebase + 假事件」洗白，PoC-5B）才自动放行，
          //    其余一律 fail-closed 维持 held 等待人工核查（仍完整保留 deposits.test.ts 单块单笔零初值自动放行）。
          let contractBlinded = false
          if (asset !== 'native') {
            try {
              const code = await this.#sources.agree(`盲窗合约代码 ${asset}`, (c) =>
                c.getCode({ address: asset, blockNumber: BigInt(blockNumber) }),
              )
              contractBlinded = Boolean(code && code !== '0x')
            } catch {
              contractBlinded = true
            }
          }
          if (contractBlinded && (lastReadable.balance > 0n || windowBlocks.length > 1 || windowTxCount > 1)) {
            alert(`held-unverifiable:${accountKey(index, asset)}`, '代币合约制造不可读盲窗（已有余额或含多笔变动），无法排除窗内正向 rebase 洗白虚假事件，暂不自动放行待人工核查', {
              index, asset, blocks: windowBlocks.map((b) => b.blockNumber), priorBalance: lastReadable.balance, txCount: windowTxCount, actual: firstReadable.balance,
            })
          } else {
            for (const b of windowBlocks) {
              this.#store.releaseBlock(index, asset, b.blockNumber, 'unavailable')
              log.info('余额查询恢复，暂挂充值核实通过并入账', { index, asset, blockNumber: b.blockNumber })
            }
          }
        } else if (windowTxCount === 1 || firstReadable.balance <= baselineAtFirst) {
          // 单笔盲窗交易不达标（如 PoC 4A）或整窗零净增（如 F-02 Window 2 全部确证为假事件）：立即转为 deficit 隔离，彻底阻断后续正向 rebase 洗白
          for (const b of windowBlocks) {
            this.#store.markHeldDeficitBlock(index, asset, b.blockNumber)
          }
          alert(`deficit:${accountKey(index, asset)}`, '余额查询恢复首块即低于待核实金额，转为缺口隔离', {
            index, asset, blocks: windowBlocks.map((b) => b.blockNumber), expected: expectedAtFirst, actual: firstReadable.balance,
          })
        } else {
          // 盲窗内含多笔充值且部分真实、部分虚假（如 PoC 4B）：无法自动区分真假，严禁贪婪放行，整窗保持 held 等待人工核查
          alert(`held-unverifiable:${accountKey(index, asset)}`, '同一不可读盲窗内多笔充值总额高于恢复后实际余额，无法区分真假，整窗暂挂待人工核查', {
            index, asset, blocks: windowBlocks.map((b) => b.blockNumber), expected: expectedAtFirst, actual: firstReadable.balance,
          })
        }
      }
    }
  }

  /**
   * 核定 blockNumber 之前的真实链上基线下界（不低于账面 bookBefore）：
   * - prevActual 可读时（含 #balanceBefore 对 block <= 0 或未部署合约返回的 0n）返回 exact 精确基线；
   * - prevActual === null 表示已部署合约在 blockNumber - 1 主动回滚形成不可观测盲窗：
   *   返回 blind（严禁自动放行为 final，防止在 B-1 盲窗内执行正向 rebase 洗白 B 的假 Transfer）；
   *   同时附带从最近可读块推算出的 lowerBound，若连 lowerBound 都已超标则直接判为 deficit 隔离。
   */
  async #resolvePrevFloor(
    index: number,
    asset: Asset,
    address: Address,
    blockNumber: number,
    prevActual: bigint | null,
    bookBefore: bigint,
    batchDeltaAfter?: (afterBlock: number) => bigint,
  ): Promise<{ kind: 'exact'; floor: bigint } | { kind: 'blind'; lowerBound: bigint | null }> {
    if (prevActual !== null) {
      return { kind: 'exact', floor: prevActual > bookBefore ? prevActual : bookBefore }
    }
    const last = await this.#lastReadableBalance(index, asset, address, blockNumber - 1)
    if (last.kind === 'exhausted') return { kind: 'blind', lowerBound: null }
    const finalInStore = this.#store.finalBalanceUpTo(index, asset, blockNumber - 1)
      - this.#store.finalBalanceUpTo(index, asset, last.block)
    const batchDelta = batchDeltaAfter ? batchDeltaAfter(last.block) : 0n
    const inferredPrev = last.balance + finalInStore + batchDelta
    return { kind: 'blind', lowerBound: inferredPrev > bookBefore ? inferredPrev : bookBefore }
  }

  /**
   * 从 fromBlock 往后逐块线性分批扫描（每批并行查 RPC_CONCURRENCY 个相邻区块），找到盲窗结束后的首个可读余额区块。
   * 超过 MAX_REVERT_LOOKBACK 仍全部不可读时返回 exhausted 以 fail-closed 拒绝自动放行。
   */
  async #firstReadableBalance(
    index: number,
    asset: Asset,
    address: Address,
    fromBlock: number,
    cursorNumber: number,
    cursorBalance: bigint,
  ): Promise<{ kind: 'found'; block: number; balance: bigint } | { kind: 'exhausted' }> {
    if (fromBlock > cursorNumber) return { kind: 'found', block: cursorNumber, balance: cursorBalance }
    const limitBlock = Math.min(cursorNumber, fromBlock + MAX_REVERT_LOOKBACK - 1)
    for (let batchLow = fromBlock; batchLow <= limitBlock; batchLow += RPC_CONCURRENCY) {
      const batchTop = Math.min(limitBlock, batchLow + RPC_CONCURRENCY - 1)
      const blocks: number[] = []
      for (let b = batchLow; b <= batchTop; b++) blocks.push(b)
      const results = await Promise.all(
        blocks.map((b) => (b === cursorNumber ? Promise.resolve(cursorBalance) : this.balanceAt(index, asset, address, b))),
      )
      for (let i = 0; i < blocks.length; i++) {
        if (results[i] !== null) return { kind: 'found', block: blocks[i]!, balance: results[i]! }
      }
    }
    return { kind: 'exhausted' }
  }

  /**
   * 从 fromBlock 往回逐块线性分批扫描（每批并行查 RPC_CONCURRENCY 个相邻区块），找到最高的可读历史余额区块。
   * 不假设合约可读性单调（防止交错 BalanceReverts 窗口绕过指数跳跃）；超过 MAX_REVERT_LOOKBACK 仍全部不可读时返回 exhausted 以 fail-closed 拒绝放行。
   */
  async #lastReadableBalance(
    index: number,
    asset: Asset,
    address: Address,
    fromBlock: number,
  ): Promise<{ kind: 'found'; block: number; balance: bigint } | { kind: 'exhausted' }> {
    if (fromBlock <= 0) return { kind: 'found', block: 0, balance: 0n }
    const floorBlock = Math.max(0, fromBlock - MAX_REVERT_LOOKBACK + 1)
    for (let batchTop = fromBlock; batchTop >= floorBlock; batchTop -= RPC_CONCURRENCY) {
      const batchLow = Math.max(floorBlock, batchTop - RPC_CONCURRENCY + 1)
      const blocks: number[] = []
      for (let b = batchTop; b >= batchLow; b--) blocks.push(b)
      const results = await Promise.all(blocks.map((b) => this.#balanceBefore(index, asset, address, b)))
      for (let i = 0; i < blocks.length; i++) {
        if (results[i] !== null) return { kind: 'found', block: blocks[i]!, balance: results[i]! }
      }
    }
    return { kind: 'exhausted' }
  }

  /**
   * 全量对账：逐账户隔离错误。
   * - 实际余额低于账面（如负向 rebase 或合约扣减）时告警并记录负向校准，恢复账链一致（INV-4），避免归集永久卡死；
   * - 实际余额高于账面且无未核实 held 充值时，记为 unattributed 并告警；存在 held 时暂不转为 unattributed。
   */
  async reconcile(): Promise<boolean> {
    const cursor = this.#store.cursor()
    if (!cursor) return false
    await mapLimit(this.#store.addresses(), RPC_CONCURRENCY, async ({ index, address }) => {
      for (const asset of ['native', ...this.#tokens] as Asset[]) {
        const actual = await this.balanceAt(index, asset, address, cursor.number)
        if (actual === null) continue
        const expected = this.#store.balance(index, asset)
        const held = this.#store.heldBalance(index, asset)
        if (actual < expected) {
          alert(`deficit:${accountKey(index, asset)}`, '账面高于链上余额，已按链上余额校准，需要人工核查', { index, asset, expected, actual })
          this.#store.commit([], [{
            txHash: cursor.hash, position: `reconcile:${asset}`, index, asset, kind: 'unattributed', delta: actual - expected,
            counterparty: zeroAddress, blockNumber: cursor.number, blockHash: cursor.hash,
          }], new Map())
          this.#store.clearBackoff(index, asset)
        } else if (actual > expected) {
          if (held > 0n) {
            alert(`held-reconcile:${accountKey(index, asset)}`, '账户存在未核实充值，暂不将差额记为来源不明', {
              index, asset, expected, held, actual,
            })
            continue
          }
          alert(`unattributed:${accountKey(index, asset)}`, '发现来源不明的资金，等待人工认领', { index, asset, amount: actual - expected })
          this.#store.commit([], [{
            txHash: cursor.hash, position: `reconcile:${asset}`, index, asset, kind: 'unattributed', delta: actual - expected,
            counterparty: zeroAddress, blockNumber: cursor.number, blockHash: cursor.hash,
          }], new Map())
        }
      }
    })
    return true
  }

  /** 区块不存在时抛错：可能只是节点落后，等它追上，不能当作重组。 */
  #hashAt(number: number): Promise<Hash> {
    return this.#sources.agree(`区块 ${number}`, async (c) => (await c.getBlock({ blockNumber: BigInt(number) })).hash)
  }

  async #initCursor(final: number): Promise<BlockRef> {
    const number = this.#config.startBlock === undefined ? final : Math.min(final, Math.max(this.#config.startBlock - 1, 0))
    const hash = await this.#hashAt(number)
    this.#store.commit([{ number, hash }], [], new Set())
    log.info('初始化扫块游标', { block: number })
    return { number, hash }
  }

  async #rollback(): Promise<void> {
    for (const known of this.#store.recentBlocks()) {
      if ((await this.#hashAt(known.number)) !== known.hash) continue
      const orphaned = this.#store.rollbackTo(known.number)
      alert('reorg', '重组越过了最终性边界，已回滚', { ancestor: known.number, orphanedDeposits: orphaned })
      return
    }
    throw new Error('重组深度超过本地保留的区块历史，需要人工处理')
  }

  async #scanBlock(client: Client, number: number, targets: Map<string, number>): Promise<ScannedBlock> {
    const block = await client.getBlock({ blockNumber: BigInt(number), includeTransactions: true })
    const movements: Movement[] = []
    const result = { number, hash: block.hash, parentHash: block.parentHash, movements }
    if (targets.size === 0 || block.transactions.length === 0) return result

    const receipts = new Map<Hash, TransactionReceipt>()
    const receiptOf = async (hash: Hash): Promise<TransactionReceipt> => {
      const receipt = receipts.get(hash) ?? (await client.getTransactionReceipt({ hash }))
      if (receipt.blockHash !== block.hash) throw new Error('扫描期间发生重组，稍后重试')
      receipts.set(hash, receipt)
      return receipt
    }
    /** 一次转账两端都可能是充值地址，分别记账。 */
    const record = (txHash: Hash, position: string, asset: Asset, from: string, to: string, amount: bigint) => {
      const at = { txHash, position, asset, blockNumber: number, blockHash: block.hash }
      const incoming = targets.get(to)
      const outgoing = targets.get(from)
      if (incoming !== undefined && incoming === outgoing) return
      if (incoming !== undefined) {
        const kind = asset === 'native' && from === this.#relayer ? 'topup' : 'deposit'
        movements.push({ ...at, index: incoming, kind, delta: amount, counterparty: getAddress(from) })
      }
      if (outgoing !== undefined) movements.push({ ...at, index: outgoing, kind: 'out', delta: -amount, counterparty: getAddress(to) })
    }

    const traces = await traceBlock(client, block.hash)
    if (traces.length !== block.transactions.length) throw new Error(`区块 ${number} 的 trace 数量与交易数不一致`)
    for (const [i, tx] of block.transactions.entries()) {
      for (const t of nativeTransfers(traces[i]!)) record(tx.hash, t.position, 'native', t.from, t.to, t.value)
      const sender = targets.get(tx.from.toLowerCase())
      if (sender !== undefined) {
        const receipt = await receiptOf(tx.hash)
        const fee = receipt.gasUsed * receipt.effectiveGasPrice + receiptRollupFee(receipt)
        movements.push({
          txHash: tx.hash, position: 'fee', index: sender, asset: 'native', kind: 'fee', delta: -fee,
          counterparty: zeroAddress, blockNumber: number, blockHash: block.hash,
        })
      }
    }

    // address: [] 会匹配所有合约，没有配置代币时必须跳过
    if (this.#tokens.length > 0) {
      const logs = await client.getContractEvents({ abi: erc20Abi, eventName: 'Transfer', address: this.#tokens, blockHash: block.hash, strict: true })
      for (const l of logs) {
        const [from, to] = [l.args.from.toLowerCase(), l.args.to.toLowerCase()]
        if (l.args.value === 0n || !(targets.has(from) || targets.has(to))) continue
        // logIndex 是区块级序号，重组后会变；换算成回执内序号
        const ordinal = (await receiptOf(l.transactionHash)).logs.findIndex((x) => x.logIndex === l.logIndex)
        if (ordinal < 0) throw new Error('日志与回执不一致')
        record(l.transactionHash, `log:${ordinal}`, getAddress(l.address), from, to, l.args.value)
      }
    }
    return result
  }
}

async function traceBlock(client: Client, hash: Hash): Promise<CallFrame[]> {
  const request = client.request as unknown as (args: {
    method: 'debug_traceBlockByHash'
    params: [Hash, { tracer: 'callTracer' }]
  }) => Promise<{ result?: CallFrame; error?: string }[]>
  const results = await request({ method: 'debug_traceBlockByHash', params: [hash, { tracer: 'callTracer' }] })
  return results.map((r) => {
    if (!r.result) throw new Error(`trace 失败: ${r.error ?? '空结果'}`)
    return r.result
  })
}

/** 启动前确认节点支持 trace；不支持就拒绝启动，而不是悄悄漏记合约内部转账。 */
export async function assertTraceSupport(client: Client): Promise<void> {
  const { hash, number } = await client.getBlock({ blockTag: 'latest' })
  if (number === 0n) {
    // 创世区块没有交易，节点不允许追踪它。此时无从判断，也不妨碍安全：真正扫块时追踪不了照样报错，不会漏单
    log.warn('链上还没有任何区块，跳过 debug_traceBlockByHash 检查')
    return
  }
  try {
    await traceBlock(client, hash)
  } catch (err) {
    throw new Error(`节点不支持 debug_traceBlockByHash，无法识别合约内部转账: ${errorMessage(err)}`)
  }
}

/** 展开调用树中所有真正生效的原生币转账；失败的调用连同其子调用一起忽略。 */
export function nativeTransfers(frame: CallFrame, path = '0'): { position: string; from: string; to: string; value: bigint }[] {
  if (frame.error) return []
  const out = []
  // DELEGATECALL/CALLCODE 的 value 不代表转给 to；CREATE 的 to 是新合约，不可能是充值地址
  if ((frame.type === 'CALL' || frame.type === 'SELFDESTRUCT') && frame.to && frame.value && BigInt(frame.value) > 0n) {
    out.push({ position: `call:${path}`, from: frame.from.toLowerCase(), to: frame.to.toLowerCase(), value: BigInt(frame.value) })
  }
  frame.calls?.forEach((call, i) => out.push(...nativeTransfers(call, `${path}.${i}`)))
  return out
}
