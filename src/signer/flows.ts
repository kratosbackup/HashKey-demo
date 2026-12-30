import { decodeFunctionData, parseEventLogs, type Address, type Hash, type Log } from 'viem'
import { authorizationExpiry, eip3009Abi, erc20Abi, isTransportError, mapLimit, pinnedTo, type Client } from '../shared/chain.ts'
import { isSelfCancelSignature } from '../shared/self-cancel.ts'
import { claimsOf, transferKey, type Claim, type Party } from './allocation.ts'
import type { Operation, Signature, SignerStore } from './store.ts'
import { authKey, authorizationUsed, lower, readToken, sameAddress, type Auth } from './token.ts'

export interface Transfer { from: Address; to: Address; value: bigint }

export type FullBlock = Awaited<ReturnType<typeof fullBlock>>
type BlockRef = Pick<FullBlock, 'hash' | 'parentHash'>
type LoggedTransfer = Transfer & { hash: Hash }

/**
 * 一个区块里确实执行了的一份本系统交付。claims 是与日志逐字段吻合的可能去向，多于一个时由调用方决定采信哪个。
 * authorized 表示走的是 EIP-3009 授权；false 是充值地址自己发出的 transfer，signedOutflow 已从 calldata 计入。
 */
export interface Executed extends Party { key: string }

/** 一段区间内有 Transfer 日志可查的收支；自转不算。 */
export interface LoggedFlows {
  /** 日志自称的入账总额。 */
  incoming: bigint
  /** 每笔交易的转出额。 */
  outgoing: Map<Hash, bigint>
  /** 入账总额里有真实余额佐证的部分。要逐块读历史余额，所以只在按 incoming 核对不过时才用。 */
  credited: () => Promise<bigint>
  /** 确由本系统签出的转出。其余转出日志谁都能伪造，真实的那些已让余额减少。 */
  signedOut: () => Promise<bigint>
}

/** 余额在一个区块里的净变化；任一端读不出来时为 null。 */
type Change = (owner: Address) => Promise<bigint | null>

export const sum = (list: bigint[]): bigint => list.reduce((a, b) => a + b, 0n)
export const total = (list: Transfer[]): bigint => sum(list.map((t) => t.value))
const clamp = (value: bigint, limit: bigint): bigint => (value < 0n ? 0n : value < limit ? value : limit)
const extreme = (claims: Claim[], larger: boolean): Claim => claims.reduce((a, b) => ((b.value > a.value) === larger ? b : a))

/** 同一条 Transfer 在整个区块里的身份。 */
export const blockLogKey = (t: LoggedTransfer): string => `${t.hash}:${transferKey(t)}`

export const fullBlock = (client: Client, blockHash: Hash) => client.getBlock({ blockHash, includeTransactions: true })

/** 真正会转出代币的签名；自取消和零额签名永远不能证明到账。 */
export function deliversToken(op: Operation, sig: Signature): boolean {
  return sig.amount > 0n && !isSelfCancelSignature(sig, op.sender)
}

/**
 * 按 Transfer 日志核算代币收支。签发前（#finalBasis）、整块守恒与区间守恒必须共用这一口径：
 * 任何一边漏算一项，没有日志的收支就能互相抵消，成为盗币的掩护；
 * 而有的诚实代币谁都能让它发一条假的 Transfer，照单全收又会让一条假日志误熔断它，或让诚实的本金一直签不出来。
 * 所以日志只是线索：入账只认有余额佐证的部分，转出只认本系统签过名的数额（signedOut）。
 */
export class Flows {
  readonly #client: Client
  readonly #store: SignerStore
  readonly #addressOf: (index: number) => Address

  constructor(client: Client, store: SignerStore, addressOf: (index: number) => Address) {
    this.#client = client
    this.#store = store
    this.#addressOf = addressOf
  }

  /** (after, upTo] 内 owner 的收支。 */
  async between(token: Address, owner: Address, after: number, upTo: number): Promise<LoggedFlows> {
    const outgoing = new Map<Hash, bigint>()
    if (after >= upTo) return { incoming: 0n, outgoing, credited: () => Promise.resolve(0n), signedOut: () => Promise.resolve(0n) }
    const transfers = (args: { from: Address } | { to: Address }) => this.#client.getContractEvents({
      address: token, abi: erc20Abi, eventName: 'Transfer', args, fromBlock: BigInt(after + 1), toBlock: BigInt(upTo), strict: true,
    }).then((logs) => logs.filter((l) => !sameAddress(l.args.from, l.args.to)))
    const [received, sent] = await Promise.all([transfers({ to: owner }), transfers({ from: owner })])
    for (const { transactionHash: hash, args } of sent) outgoing.set(hash, (outgoing.get(hash) ?? 0n) + args.value)

    const perBlock = async (logs: typeof received, part: (hash: Hash) => Promise<bigint>) =>
      sum(await mapLimit([...new Set(logs.map((l) => l.blockHash))], 8, part))
    return {
      incoming: total(received.map((l) => l.args)),
      outgoing,
      credited: () => perBlock(received, (hash) =>
        this.#creditedIn(token, owner, hash, total(received.filter((l) => l.blockHash === hash).map((l) => l.args)))),
      signedOut: () => perBlock(sent, async (hash) => {
        const block = await fullBlock(this.#client, hash)
        return this.#signedIn(token, owner, block, await this.logs(token, block), true)
      }),
    }
  }

  /** 一个区块里可以认定的入账：owner 自己真实多出来的，或付款方确实付出的，取较大者。历史读不到时从严，全额认定。 */
  async #creditedIn(token: Address, owner: Address, hash: Hash, claimed: bigint): Promise<bigint> {
    const block = await fullBlock(this.#client, hash)
    const changeOf = this.changes(token, block)
    const change = await changeOf(owner)
    if (change === null || change >= claimed) return claimed
    const logs = await this.logs(token, block)
    const gained = clamp(change + (await this.#signedIn(token, owner, block, logs, false)), claimed)
    if (gained === claimed) return claimed
    const proven = sum([...(await provenIncome(owner, transfersIn(token, logs), changeOf)).values()])
    return gained > proven ? gained : proven
  }

  /** 一份授权可能按几种数额执行、日志又都在时：签发要从严，按最大的扣；认定入账也要从严，按最小的加回。 */
  async #signedIn(token: Address, owner: Address, block: FullBlock, logs: Log[], larger: boolean): Promise<bigint> {
    const executed = await this.executed(token, block, logs, owner)
    return signedOutflow(token, owner, block, transfersIn(token, logs), executed.filter((e) => e.authorized).map((e) => extreme(e.claims, larger)))
  }

  /** 共用这份授权的全部可交付签名；不是本系统签的授权则为空。 */
  authorized(token: Address, { authorizer, nonce }: Auth): Signature[] {
    return this.#store.operationsByAuthNonce(token, nonce)
      .filter((o) => sameAddress(this.#addressOf(o.index), authorizer))
      .flatMap((o) => this.#store.signatures(o.id).filter((s) => deliversToken(o, s)))
  }

  /**
   * 本区块里确实执行了的本系统交付：自己签的交易，或在本区块内由未用变为已用的授权（谁提交的都算），
   * 且同一笔交易里留有与签名逐字段吻合的 Transfer。一笔交易、一份授权各至多算一次；没有执行过的授权不在其列。
   */
  async executed(token: Address, block: FullBlock, logs: Log[], owner?: Address): Promise<Executed[]> {
    const found = new Map<string, Executed>()
    const logged = new Set(transfersIn(token, logs).map(blockLogKey))
    const add = (key: string, from: Address, hash: Hash, signatures: Signature[], authorized: boolean): void => {
      const claims = loggedClaims(from, signatures, block.timestamp, logged, (c) => blockLogKey({ ...c, hash }))
      if (claims.length > 0) found.set(key, { key, authorized, claims })
    }
    for (const { hash } of block.transactions) {
      const own = this.#store.operationByHash(hash)
      if (!own || own.operation.asset !== token || !deliversToken(own.operation, own.signature)) continue
      const from = this.#addressOf(own.operation.index)
      if (owner && !sameAddress(owner, from)) continue
      add(deliveryKey(own.operation, from, hash), from, hash, [own.signature], own.operation.authNonce !== null)
    }
    for (const { address, args, transactionHash } of parseEventLogs({ abi: eip3009Abi, eventName: 'AuthorizationUsed', logs })) {
      if (!sameAddress(address, token) || found.has(authKey(args)) || (owner && !sameAddress(owner, args.authorizer))) continue
      const signatures = this.authorized(token, args)
      if (signatures.length === 0) continue
      const [was, now] = await Promise.all([block.parentHash, block.hash].map((at) =>
        readToken(this.#client, token, at, (chain) => authorizationUsed(chain, token, args))))
      if (!was && now) add(authKey(args), args.authorizer, transactionHash, signatures, true)
    }
    return [...found.values()]
  }

  /** 同一区块内的余额变化，每个地址只读一次。 */
  changes(token: Address, block: BlockRef): Change {
    const known = new Map<string, Promise<bigint | null>>()
    const read = async (owner: Address): Promise<bigint | null> => {
      const [was, now] = await Promise.all([block.parentHash, block.hash].map((at) =>
        pinnedTo(this.#client, at).readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [owner] })
          .catch((err: unknown) => {
            if (isTransportError(err)) throw err
            return null
          })))
      return was == null || now == null ? null : now - was
    }
    return (owner) => {
      const key = owner.toLowerCase()
      const change = known.get(key) ?? read(owner)
      known.set(key, change)
      return change
    }
  }

  logs(token: Address, block: BlockRef): Promise<Log[]> {
    return this.#client.getLogs({ address: token, blockHash: block.hash })
  }
}

/**
 * 这些签名里有日志对得上的去向。到区块时间已过期的授权，诚实的代币不会执行，攻击者却能替它附上假日志，
 * 所以只在没有别的签名对得上时才考虑它：那是无视有效期的代币，照样要计入应收。
 */
export function loggedClaims(
  from: Address, signatures: Signature[], at: bigint, logged: Pick<ReadonlySet<string>, 'has'>, keyOf: (t: Transfer) => string,
): Claim[] {
  const among = (list: Signature[]) => claimsOf(from, list).map((c) => ({ ...c, log: keyOf(c) })).filter((c) => logged.has(c.log))
  const live = among(signatures.filter((s) => (authorizationExpiry(s.raw) ?? at + 1n) > at))
  return live.length > 0 ? live : among(signatures)
}

/** 一份交付的身份：授权无论由谁提交都只执行一次，其余按交易哈希。 */
export function deliveryKey(op: Operation, from: Address, hash: Hash): string {
  return op.authNonce ? authKey({ authorizer: from, nonce: op.authNonce }) : hash
}

/**
 * owner 在一个区块里由本系统签出的转出，系统里唯一的口径：
 * 本人签名直接调用 transfer 的数额，加上 authorized 里本区块执行的授权数额。都不超过签名数额，也都要有付给签名所写收款地址的日志。
 */
export function signedOutflow(token: Address, owner: Address, block: FullBlock, transfers: LoggedTransfer[], authorized: Transfer[]): bigint {
  const direct = block.transactions.filter((tx) => sameAddress(tx.from, owner)).map((tx) => {
    const signed = signedTransfer(tx, token)
    return signed ? clamp(signed.value, total(transfers.filter((t) => t.hash === tx.hash && sameAddress(t.from, owner) && sameAddress(t.to, signed.to)))) : 0n
  })
  return sum(direct) + total(authorized.filter((t) => sameAddress(t.from, owner)))
}

/**
 * 一个区块里付给 owner、且有付款方余额佐证的入账，按付款地址（小写）列出：只认「余额净减少 − 付给别人的」，零地址铸币也一样。
 * 任何付款地址都不例外，包括冷地址与充值地址：日志谁都能伪造，凭地址免检就等于让一条假日志误熔断诚实代币。
 * 本系统的交付另有签名为证，由 conserved 照单全收：否则代币谎报付款方余额，就能用一笔入账冒充两次交付。
 */
export async function provenIncome(owner: Address, transfers: Transfer[], changeOf: Change): Promise<Map<string, bigint>> {
  const payers = new Map(transfers.filter((t) => sameAddress(t.to, owner)).map((t) => [t.from.toLowerCase(), t.from]))
  return new Map(await mapLimit([...payers.values()], 8, async (payer) => {
    const paid = transfers.filter((t) => sameAddress(t.from, payer))
    const claimed = total(paid.filter((t) => sameAddress(t.to, owner)))
    const change = await changeOf(payer)
    return [lower(payer), change === null ? claimed : clamp(-change - (total(paid) - claimed), claimed)] as const
  }))
}

/** 该代币的全部 Transfer，自转除外。 */
export function transfersIn(token: Address, logs: Log[]): LoggedTransfer[] {
  return parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs })
    .filter(({ address, args }) => sameAddress(address, token) && !sameAddress(args.from, args.to))
    .map((l) => ({ ...l.args, hash: l.transactionHash! }))
}

/** 发送者签名直接调用代币 transfer 的去向与数额，其余一律为 null：转出是否合法只认签过名的 calldata，不认代币自己写的日志。 */
function signedTransfer(tx: FullBlock['transactions'][number], token: Address): Pick<Transfer, 'to' | 'value'> | null {
  if (!sameAddress(tx.to, token)) return null
  try {
    const { functionName, args } = decodeFunctionData({ abi: erc20Abi, data: tx.input })
    return functionName === 'transfer' ? { to: args[0], value: args[1] } : null
  } catch {
    return null
  }
}
