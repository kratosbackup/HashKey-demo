# Threat Model

Sections 1–5 cover Part A2, Sections 6–7 cover Part B (untrusted Agent and loss bound `L`), and Section 8 covers Part C (x402 payments). Section 4 lists the invariants of all three parts, and Section 9 holds implementation details that the proofs do not need.

Scope: the online service, Policy Signer, and offline authorization tools running on local Anvil. Architecture details are in [docs/DESIGN.md](docs/DESIGN.md).

## 1. Assets

| Asset | Location | Compromise Impact |
| --- | --- | --- |
| Deposit HD seed | Signer key directory | All current and future balances across all deposit addresses |
| Relayer private key | Signer key directory | Relayer ETH balance |
| x402 buyer private key | Signer key directory | Buyer token balance (funded at daily-budget scale by operators) |
| Guardian private keys (3) | Offline (one per guardian) | Any 2 can rotate the cold destination |
| Cold wallet private key | Offline, outside system | All swept funds |
| Cold-address authorization chain | Signer database | Sweep destination |
| Deposit ledger | Online database | Duplicate or missed user credits |
| Account-level xpub | Online service | Privacy (links all deposit addresses); combined with any child private key, leaks the account private key |

## 2. Trust Boundaries

1. **Chain & RPC → Online Service**: Untrusted input.
2. **Online Service → Policy Signer**: Unix socket. The signer places zero trust in the proposer.
3. **Offline Guardians → Policy Signer**: Trusts only valid 2-of-3 EIP-712 signatures, not the transport carrier.
4. **Downstream Business → Online Service**: Read-only ledger access, deduplicated by idempotency key.

## 3. Adversary Capabilities

We assume an adversary **can**:

- Fully compromise the online service (code, database, environment) and submit arbitrary proposals to the signer at arbitrary frequency;
- Control a subset of RPC nodes to forge, withhold, or delay data;
- Send arbitrary (including malicious) tokens to any deposit address, inspect the mempool, and front-run transactions;
- Deploy or upgrade token contracts to revert, return `false`, emit fake `Transfer` logs without moving balances, or apply sender-side/fee-on-transfer taxes;
- Compromise one of the three guardians;
- Kill (`SIGKILL`) any process at any instruction and trigger chain reorgs deeper than confirmation depth.

We assume an adversary **cannot**:

- Read the signer process memory or key directory (requires distinct OS UIDs or hosts in production; not enforced in the single-user local demo);
- Simultaneously compromise two of the three guardians;
- Break secp256k1, Keccak-256, or the Node.js runtime.

## 4. Security Invariants

The invariants give four kinds of guarantee. Each kind holds only under its own preconditions. `A1`–`A14` are the assumptions of §7.5.

| Guarantee | Holds for | Preconditions |
| --- | --- | --- |
| **Signer safety** | Any proposer, any order and rate of requests, crashes and restarts at any instruction | The assumptions listed per invariant |
| **Ledger correctness** | Any deposit, crash, and reorg sequence | The Scanner and the ledger run as programmed, and all figures refer to the same canonical cursor block |
| **Recovery and liveness** | Any crash and reorg sequence that eventually stops | Crashed processes restart, the chain advances, nodes answer, and budgets, exposure, and gas are available. An honest sweep driver continues polling and eventually submits eligible operations. Any required manual intervention is eventually completed |
| **Observability** | Any state of the Agent, online service, and signer, including all of them dead | The Watchdog runs, and its own RPC returns the state or the logs it needs (A14) |

### Signer Safety

| ID | Invariant | Enforced by | Observation point | Assumptions | Tests |
| --- | --- | --- | --- | --- | --- |
| INV-1 Recipient | Every positive-value sweep pays only the cold address authorized when it was signed; `gas.topUp` pays only the deposit address of its proposal. A signature that names a rotated-out cold address is never reissued, and its late settlement raises an alert | R5, R7 | Signed bytes; recipient of each mined transfer | A1, A2, A6 | `property-policy`, `property-system`, `destination` |
| INV-2 Methods | A proposal can name only four methods (§7.1). The only other transaction the signer produces is a zero-value self-cancel. `approve`, `permit`, arbitrary calldata, and unlisted tokens are always rejected | R1–R4 | Signed bytes | A1 | `property-policy`, `property-system`, `redteam/04-06-tokens` |
| INV-3 Caps | Per-transaction cost, per-top-up amount, per-address top-ups, and reserved relayer spend never exceed their caps, in-flight operations and all replacement attempts included; restarts do not reset them | R11, R14–R17 | Signer database after each signature | A1, A3, A4 | `property-policy`, `policy`, `redteam/hardening-relayer-fees` |
| INV-6 Mutual exclusion | Every successful retry of the same `(id, attempt)` returns the same stored signature. All attempts of one operation share one account nonce, and all authorizations of one address and token share one authorization nonce while it is unproven, so at most one of them executes. The signer decides this from its own database and verified deliveries, never from the token's self-reported `authorizationState`, and never reuses the nonce of a settled operation whose transaction is still in its recorded block. New relayer transactions skip every nonce that an unconcluded operation may still use | R24–R27 | Signer database; account and authorization nonces on chain | A1, A3, A4, A6 | `property-policy`, `property-system`, `reorg`, `redteam/hardening-signer-bounds`, `redteam/hardening-nonce-recovery` |
| INV-7 Destination | The cold address changes only with at least two distinct guardian signatures, proof of possession by the new cold key, and `nonce = prev + 1` | R7 | Authorization chain in the signer database | A1, A2 | `property-destination` |
| INV-8 Key isolation | Wallet seeds and private keys never appear in logs, databases, sockets, or the online and Agent processes | Separate key directory; no key export in the protocol | Files, databases, logs, and process inputs after full runs | A1, A11 | `isolation` |
| INV-9 Rolling budgets | In any window of length `W = 24h − 2δ`, mined relayer spend is at most `B_relayer` and mined self-paid fees are at most `B_fee`, across UTC midnight, withheld signatures, restarts, and clock rollback (§7.2) | R14, R15, R17 | Transactions mined in the window | A1, A3, A4, A9, A10 | `property-window`, `redteam/07-09-budget` |
| INV-10 Token loss | Until an operator resets the breaker, cumulative shortfall of token `i` is at most `E_i = maxUnverified` (§7.3) | R20–R23 | Real block-boundary balances | A1, A3, A4, A6, A7a, A8, A12 | `redteam/10-12-extra`, `property-pure`, `redteam/hardening-signer-bounds`, `redteam/hardening-signer-fault`, `redteam/hardening-conservation-flow`, `redteam/hardening-inflow-proof` |
| INV-11 Proposal isolation | A proposal with an unknown field is rejected, and external text never reaches the signer | R1 | Signer protocol | A1 | `redteam/01-03-injection`, `redteam/10-12-extra` |
| INV-13 Keyless Agent | Wallet keys and key paths never appear in the Agent's environment, arguments, observations, proposals, databases, or logs. The isolation of each run mode is listed in §6 | Process launch options | Agent process inputs and outputs | A1, A11 | `redteam/01-03-injection`, `isolation`, `redteam/llm` |
| INV-14 Payment destination | Every buyer payment goes to a registered `payTo` and is at most `maxAmount` | R28–R32 | Signed authorization; buyer transfers on chain | A1, A6 | `x402/c2-guard`, `x402/integration` |
| INV-15 Payment budget | In any window of length `W`, buyer spend is at most `dailyBudget`, across restarts and withheld authorizations | R33, R36 | Buyer transfers mined in the window | A1, A3, A4, A6, A9 | `x402/c2-guard` |
| INV-16 Payment repetition | One request ID is debited at most once, and one resource has at most one open authorization. After 2 consecutive settled payments without a delivery report the resource is suspended until an offline reset (§8) | R34, R35 | Signer database; authorization state on chain | A1, A3, A4, A6 | `x402/c2-guard`, `redteam/hardening-agent-x402`, `redteam/hardening-x402-delivery` |
| INV-17 Payment isolation | The buyer key exchanges no funds with deposit addresses, the relayer, or the cold wallet, and enabling x402 leaves `L` unchanged | R7, R30, separate key | Buyer transfers on chain; computed bounds | A1 | `x402/c2-guard`, `x402/integration` |

### Ledger Correctness

| ID | Invariant | Enforced by | Observation point | Assumptions | Tests |
| --- | --- | --- | --- | --- | --- |
| INV-4 Conservation | `Book_confirmed = Σ m.delta` over the movements `m` with `m.status = final`, and `ChainBalance = Book_confirmed + UnreconciledResidual`. Book and chain agree exactly when reconciliation has finished, no deposit is `held`, and the residual is zero. A `held` deposit is never booked as `unattributed`, and it is released only after the net balance change has been verified | Scanner reconciliation | Ledger cursor block | A canonical cursor; at least one honest RPC source (§5) | `property-ledger`, `property-system`, `deposits`, `redteam/hardening-scanner-reorg` |
| INV-5a Exactly-once credit | Each canonical deposit is recorded under a unique idempotency key. It is credited at most once, and exactly once if it never needed holding or once a verified balance change releases it from `held`. Orphaned movements contribute nothing to the confirmed balance | Scanner, idempotency keys | Ledger cursor block | A canonical cursor; at least one honest RPC source (§5) | `property-ledger`, `property-system`, `chaos` |

`property-system` checks the exact equality of INV-4 only after it has let every pending deposit become final.

### Recovery and Liveness

| ID | Invariant | Enforced by | Observation point | Assumptions | Tests |
| --- | --- | --- | --- | --- | --- |
| INV-5b Convergence | Once deposits, crashes, and reorgs stop, every eligible balance is swept, no mined sweep is settled twice, and unrelated fake `Transfer` logs do not make a valid sweep fail | Sweeper, Dispatcher, settlement | Ledger and chain after convergence | A3, A4, A7b, A13 | `property-system`, `crash`, `sweep`, `redteam/08-crash-reorg`, `redteam/hardening-inflow-proof`, `redteam/hardening-suspended-cleanup` |

### Observability

| ID | Invariant | Enforced by | Observation point | Assumptions | Tests |
| --- | --- | --- | --- | --- | --- |
| INV-12 SLA visibility | A balance `≥ T` that has dwelt for at least 9 h raises an `at-risk` alert, and one proven to have dwelt for at least 12 h raises a `breach` alert. After downtime the Watchdog reports the highest level it can prove directly. A dwell it cannot prove is reported as `at-risk`, never dropped. If `balanceOf` becomes unreadable *after* a balance `≥ T` was already observed (including one read directly while its history was temporarily unreadable, which starts the clock at that read), the Watchdog conservatively keeps the observed start and still escalates to `breach` at 12 h (so a malicious token cannot downgrade `breach` to `at-risk` by breaking `balanceOf`); if `balanceOf` is already unreadable *before* any balance `≥ T` is observed, it times from the last successful check (or first check) as a guessed start (`guessed = true`), raises `at-risk` at 9 h, and does not raise `breach` until readability recovers and proves the dwell | SLA Watchdog | Balances and logs at each poll | A14 | `property-watchdog`, `redteam/07-09-budget`, `redteam/day`, `redteam/hardening-watchdog-sla`, `redteam/hardening-watchdog-pruned`, `redteam/hardening-watchdog-outage` |

Tests are in `tests/<name>.test.ts`. A property test runs one or more fixed regression seeds plus one fresh random seed, which is printed in the test name. `FUZZ_SEED=<seed> npm run test:property` replaces all of them with that one seed. In test names, an identifier such as `R39-L1-F1` is a review round and finding; it has nothing to do with the policy rules `R1`–`R36` in [POLICY.md](POLICY.md).

That the git history holds no key material is a control of the delivery process, checked separately before publication. It is not a runtime property, and no test above claims it.

## 5. Risks Outside These Invariants

- A compromised online service can halt sweeping, use up the daily fee budgets, or **display fake deposit addresses to users**.
- If *all* RPC nodes collude, they can forge deposits. A compromised signer RPC can mislead settlement and budget accounting, though it still cannot alter the sweep recipient.
- Compromising the signer host compromises all keys. Key files are plaintext (`0600`); use KMS/HSM in production.
- After cold-address rotation, a signature broadcast earlier may still be mined to the old cold address before a replacement lands.
- Full rollback of the signer database is detected only by the online service's monotonic destination-nonce check.

## 6. Part B: Untrusted Scheduling Agent

### Trust Boundaries

| Component | Trust | Can Do | Cannot Do |
| --- | --- | --- | --- |
| Agent (all run modes below) | Zero | Read one observation JSON, emit raw proposals | Obtain wallet keys, or make the signer accept anything the rules refuse |
| External text (gas API, tickets, token metadata, memos) | Zero | Influence Agent decisions | Influence Policy Signer (never read by signer) |
| Dispatcher (`src/agent/dispatcher.ts`) | Availability only | Forward proposals verbatim, broadcast, drive settlement; locally refuse reuse of a concluded id or a conflict with an unsigned intent, so its journal never diverges from the signer | Sign; it performs no security filtering, so all bounds hold even if it is bypassed |
| Policy Signer | Trusted | Enforce all rules in [POLICY.md](POLICY.md) | — |
| SLA Watchdog (`src/watchdog`) | Alerting only | Query on-chain balances through its own RPC and alert | Sign or propose; it reads nothing from the Agent, ledger, or signer |

Every decision starts a fresh Agent process without memory of earlier rounds. What isolates that process depends on the run mode:

| Run mode | File access | Network | Environment | What isolation relies on |
| --- | --- | --- | --- | --- |
| Offline worker (`src/agent/worker.ts`) | Node `--permission`: read access to its own directory and `package.json` only; no writes, no subprocesses | None on Node 25+; Node 24 has no network permission to withhold | `NODE_NO_WARNINGS` | Node permission model |
| HTTP LLM worker (same file) | Same | Allowed, so a Unix socket of the same UID can be reached too | Adds one LLM provider credential and optional proxy variables | Node permission model for files; signer rules for `signer.sock` |
| Subscription CLI (`LLM_PROVIDER=claude-cli`) | Fresh empty temporary directory; all built-in tools, MCP servers, hooks, skills, and user settings disabled | Used by the CLI itself | Minimal whitelist without wallet or API keys; the CLI uses its own login | CLI options, not the Node permission model |
| Production deployment | — | — | — | Signer under its own OS UID or host (A11) |

The LLM provider credential is not a wallet key: leaking it costs LLM usage, not custody funds. Security never depends on hiding `signer.sock`, because a connection offers only the same zero-trust proposal protocol. In every mode, `$0` non-whitelist outflow and `L = $2,350` are enforced by the Policy Signer alone, and SLA alerts by the Watchdog alone.

INV-9 to INV-13 (§4) state the guarantees added by Part B.

## 7. Worst-Case 24-Hour USD Loss Bound `L`

Setting: the Agent is fully compromised, and the gas API, support tickets, token metadata, and token contracts are all untrusted.

> **Theorem.** Let `δ` bound the difference between the signer's clock and block time, and let `W = 24h − 2δ`. Under Assumptions A1–A6, A7a, A8–A10, and A12, whatever the proposer does, the value that leaves the authorized set in any window `[t, t + W]` is at most
>
> ```
> L = P × (B_relayer + B_fee) + Σ E_i × p_i
> ```
>
> | | |
> | --- | --- |
> | **Protected** | Every deposit address `0..maxIndex` and the cold address |
> | **Counted as loss** | Transaction fees paid by the relayer or by deposit addresses, and token principal destroyed or diverted by a token contract |
> | **Window** | Fees: any `[t, t + W]`. Tokens: the whole time until an operator resets the breaker, which is stronger |
> | **Not covered** | x402 payments (§8), denial of service, value credited without a `Transfer` log after signing (A6), and changes of market price beyond A5 |
> | **Reference value** | `$2,350.00` (§7.4), independent of the assets under custody |

The proof has three steps: no signed transaction sends principal outside the authorized set (§7.1), so only fees (§7.2) and token shortfall (§7.3) remain.

### 7.1 Zero Non-Whitelist Outflow

Three sets of addresses matter:

```
D              = { deposit(i) | 0 ≤ i ≤ maxIndex }
S_fee          = D ∪ { relayer }                    who may pay fees
S_principal(x) = D ∪ { cold address authorized when x was signed }   who may receive principal
```

A proposal can name four methods:

| Method | Transaction `to` | Recipient of value | Set by |
| --- | --- | --- | --- |
| `native.transfer` | Cold address | Cold address | Authorization chain |
| `erc20.transfer` | Whitelisted token | First calldata argument: the cold address | Authorization chain |
| `erc3009.transferWithAuthorization` | Whitelisted token | `to` of the EIP-712 message: the cold address | Authorization chain |
| `gas.topUp` | Deposit address | Deposit address of the proposal's `index` | Key derivation |

To free an account nonce, the signer can also produce a **self-cancel** `{ to: sender, value: 0n, data: '0x' }`. It moves no principal and costs only a fee.

**Proposition**: Every positive-value transfer `x` signed for sweeping pays an address in `S_principal(x)`.

**Proof**: The signer builds `to`, `value`, and `data` itself, in exactly the shapes above. The cold address comes only from the 2-of-3 authorization chain; the proposal's `destination` is checked for equality and never copied into the transaction. No shape grants an allowance. An EIP-3009 authorization can be submitted by anyone, but it fixes the recipient and the amount. ∎

`S_principal(x)` refers to the time of signing. After a rotation, an older signature that is still valid can pay the cold address it was signed for; that address was authorized, and the late settlement raises an alert. Fees are paid from `S_fee` and are bounded in §7.2. A token that does not do what the signed call says is bounded in §7.3 under A6 and A7a. The x402 buyer is a separate domain (§8).

### 7.2 Transaction Fees

Before signing, the signer reserves the worst-case cost of a transaction, `gasLimit × maxFeePerGas` plus rollup fees (A10). An operation stays *charged* while it is unconcluded and for 24 h after its last signature or its conclusion, whichever is later (R17). Let `C_r(s)` and `C_f(s)` be the relayer-paid and self-paid operations charged at time `s`. The reservations are

```
R_r(s) = Σ over o in C_r(s)              of  max over attempts a of o  (topUp_a + cost_a)
R_f(s) = Σ over g = (sender, nonce)      of  max over o in C_f(s) ∩ g  (fee_o)
```

where `fee_o` is itself the maximum over the attempts of `o`. Transactions that share a sender and a nonce count once, because at most one of them can mine.

Requests are handled one at a time, so admissions form a sequence. Admitting a signature of cost `c` to a group with reservation `M_old` (0 for a new group) gives

```
R' = R − M_old + max(M_old, c)      and is allowed only if      R' ≤ B
```

and `R'` is stored in the same database transaction as the signature, before the signature leaves the process.

**Proposition**: The relayer transactions mined in any window `[t, t + W]` cost at most `B_relayer`, and the self-paid ones at most `B_fee`.

**Proof**: Consider one of the two budgets `B` and all its transactions mined in the window. Let `s` be the signer-clock time of the last signature among them, and `s⁺` the state right after that signature was admitted. A transaction is signed before it is mined, so `s ≤ t + W + δ`.

Every transaction `x` in the set is charged at `s⁺`. If its operation is unconcluded, this is immediate. Otherwise it was concluded at some time `c`, and an operation is concluded only after the final block shows its account nonce consumed, so `c ≥ mined(x) − δ ≥ t − δ`. Hence `s − c ≤ W + 2δ = 24h`, and the operation is still charged. The bound is inclusive, as is the comparison in the signer.

At most one transaction of each group mines, and its actual cost is at most the reserved maximum of that group (A10). So the total cost is at most `R(s⁺) ≤ B`. ∎

An EIP-3009 operation whose authorization was submitted by somebody else is no exception: it is checked at once, but it is not concluded while its relayer nonce is unused. Its budget and nonce stay reserved until the original transaction or a self-cancel consumes that nonce.

`B_relayer` also counts the ETH sent by `gas.topUp`, which stays inside the authorized set, so this term is conservative.

### 7.3 Token Shortfall

Let `E_i` be `maxUnverified` for token `i`. For that token, *shortfall* is the aggregate loss of signed principal from the authorized custody set, after accounting for verified deliveries and authorized outflows. Where execution attribution is ambiguous, conservation is evaluated in token base units over the permitted signed destinations.

**Proposition**: Until an operator resets the breaker, the cumulative shortfall of token `i` is at most `E_i`.

The proof uses four lemmas. Lemma 1 fixes what may be signed, Lemmas 2 and 3 show that a loss cannot pass settlement unnoticed, and Lemma 4 bounds what is at risk until the first loss is noticed. Balances are in the smallest unit of the token.

**Lemma 1 (signing basis).** *A new sweep is signed only for principal that is already final and still present.* Let `S` be the block the signer reads and `F ≤ S` the highest final block. Let `B_S` and `B_F` be the balances of the deposit address there, `I*` its accepted inflow in `(F, S]`, and `O_max` the most that signatures of this system moved out in `(F, S]`. A sweep of amount `A` requires

```
A ≤ B_S − I* ≤ B_F − O_max
```

The left inequality keeps an unfinalized deposit from standing in for principal, since a reorg could remove it. The right one refuses a balance that was raised without a log. `I*` is first taken from the logs; if that leaves too little, only the part backed by real balance changes counts, so an outsider's fake log cannot block a sweep. If it is unclear which of several signed amounts an authorization moved, `O_max` takes the largest. The outflow `X` that settlement can later explain within `(F, S]` therefore satisfies `X ≤ O_max`. A replacement keeps the basis of its original operation.

**Lemma 2 (delivery).** *An operation is accepted as delivered only if the real balance changes can pay for every delivery executed beside it.* The check runs twice: on the settling transaction alone, and on its whole block. A malicious token may recognize the replay that isolates one transaction and lie there, so the bound rests on the second check, which reads only real block boundaries.

- *Deliveries.* A direct `transfer` counts once per transaction, and an EIP-3009 authorization once per `(token, authorizer, authNonce)`, whoever submitted it. Each needs a `Transfer` log that matches its signature field by field: payer, amount, and signed recipient (`t.to === signed.to`).
- *Capacity.* A destination can absorb at most its real net gain, plus what it sent itself through direct `transfer` calls it signed, and never more than its logged inflow. A deposit address owes whatever its balance is short of its logged inflow.
- *Fake logs.* Where an address falls short of its logged inflow, a log that belongs to no delivery counts only as far as its payer's balance really fell beyond what that payer is logged as paying to others. No payer is exempt by address. A payer that cannot be read counts in full.
- *Decision.* A maximum flow (Edmonds–Karp, [src/signer/allocation.ts](src/signer/allocation.ts)) decides whether every delivery and every debt can be satisfied at once. It always runs; the payer evidence above is gathered only for addresses that fall short.

The flow decides **aggregate conservation in the smallest unit**: whether a feasible division of amounts exists. One kind of log carries at most `value × count(log)`. The result is not a causal claim that a given authorization produced a given log, and an earlier delivery may be split between cold addresses it was signed to. The operation being settled has one fixed recipient and amount, so it cannot be split. In the check of the settling transaction alone, an executed authorization whose log matches none of its signatures still counts, conservatively, as an obligation of its largest signed amount at the recipient being settled.

If no feasible flow exists, the delivery counts as not received. If one exists only after dropping the debt of the operation's own deposit address, that address was over-debited. A balance that the token makes unreadable is an over-debit as well; one that the node has pruned decides nothing here and is left to Lemma 3.

**Lemma 3 (interval).** *Between signing and settlement, a deposit address loses no more than the verified deliveries.* Let `B_base` be the balance at the signing block `S`, or at `F` if `S` was reorged out, `B_end` the balance at the final block, `I` the accepted inflow, and `X` the verified deliveries in between, each capped by the outflow logged in its own transaction. Settlement requires

```
B_end + X ≥ B_base + I
```

Lemma 1 fixed the basis at principal that was really there, so any silent debit after signing breaks this inequality unless an unlogged credit offsets it (A6). This check applies to both token methods. It is skipped when Lemma 2 has already found a shortfall, because the breaker trips anyway, and while the receipt is not final yet. If the node has pruned the basis, the balance stored at signing is used.

**Lemma 4 (exposure up to the first trip).** *Until the first shortfall is recorded, everything that can still be lost was signed within `E_i`.* Take any observed prefix without a reset, ending at time `u`. If the breaker trips in it, let `τ` be the first trip and `v = τ⁻` the state just before; otherwise let `v = u`. `LIVE_i(v)` holds the unconcluded operations that carry principal of token `i`. It leaves out `gas.topUp`, which moves only ETH and is covered by §7.2. The breaker is stored *before* the operation concludes and releases its exposure. Group the operations in `LIVE_i(v)` by `g = authNonce ?? sender:nonce`; the chain executes at most one member of a group, so the group is worth `M_g`, its largest amount. (Authorization nonces are derived from the deposit address and token, so this short key identifies the same authorization as the full key of Lemma 2.) R21 admits a signature that raises the total only if the result is at most `E_i`, so

```
Loss_i(u) ≤ Σ over g in LIVE_i(v) of M_g ≤ E_i
```

After `τ`, no signature may add principal of this token to the risk. Self-cancels and the top-ups that fund them are still signed; they call no token.

Two rules keep this true across a reset. `reset-breaker` is refused while `LIVE_i` is not empty, so no exposure from before a reset is carried past it. A shortfall of an unconcluded operation always trips the breaker, even if one was recorded for that operation before. A concluded operation counts only once: the operator who resets the breaker has accepted its loss, and nobody can pause the token again by querying it.

**Proof of the proposition**: By Lemmas 2 and 3, exposure is released only after the required principal conservation has been established, or after a shortfall has been recorded and the breaker has tripped. So every operation concluded by `v` lost nothing, and all principal lost up to `u` belongs to operations in `LIVE_i(v)`. By A6 each loses at most its signed amount, and Lemma 4 bounds the sum. ∎

**Settlement outcomes.** Every round starts from the current chain and may revise an earlier result.

| Outcome | Evidence on the final chain | Reported | Stored | Breaker | Exposure and budget |
| --- | --- | --- | --- | --- | --- |
| Pending | The receipt is not final yet, or the account nonce is unused and a signature can still mine | `pending` | `open` | Not evaluated for a receipt that is not final. With an unused nonce, an EIP-3009 operation is still checked and can trip it | Held |
| Suspended | The nonce is unused but no signature can mine at present, or it was consumed without a delivery while the authorization can still execute | `suspended` | `suspended` | As above; also trips if the authorization state contradicts itself | Held; the address accepts a new operation |
| Reorged | An operation that was concluded or suspended is pending again, and another open operation has taken its address or nonce | `pending` | `reorged` | — | Held |
| Verified | Delivery proven, conservation holds | `settled` | `settled` | — | Exposure released; budget held 24 h more |
| Unexecutable | The nonce was consumed without a delivery, the principal is still there, and no authorization can execute any more, or another operation accounts for it | `failed` | `failed` | A revert caused by the token counts as one fault (R22) | As above |
| Shortfall | Principal is missing, or the token makes the evidence unreadable | `failed`; `settled` if the delivery itself was proven; `suspended` if an EIP-3009 authorization's maximum signed `validBefore` has not yet expired at finality (unless proven delivered to another operation sharing that authorization that was still unconcluded when this one was signed, or used after this one was signed); unchanged (`pending` or `suspended`) while the account nonce is unused | `failed`, `settled`, or `suspended` as reported. A `pending` result leaves the operation `open` or `reorged` | **Trips** | Released only with `failed` or `settled`; budget held 24 h more |

A native self-cancel that mines concludes as `settled` with nothing received: consuming the nonce was its purpose.

Reverts and gas griefing lose no principal; their fees are covered in §7.2. A token that always charges a fee is refused before signing (R20), so `E_i` is exposed only to tokens that pass the simulation and misbehave on chain.

### 7.4 Formula & Reference Numbers

```
L = P × (B_relayer + B_fee) + Σ E_i × p_i
```

| Term | Reference Policy | USD |
| --- | --- | --- |
| `P`: ETH/USD ceiling | $10,000 | — |
| `P × B_relayer` | 0.1 ETH | $1,000 |
| `P × B_fee` | 0.03 ETH | $300 |
| mUSD: `E × p` | 500 × $1.05 | $525 |
| PLAIN: `E × p` | 500 × $1.05 | $525 |
| **`L`** | | **$2,350** |

[src/signer/loss-bound.ts](src/signer/loss-bound.ts) computes `L` from the live policy with this formula. `tests/redteam/day.test.ts` compares every row of this table, units included, with the reference policy and the computed terms. The token term is tight: in `tests/redteam/10-12-extra.test.ts` a token that behaves in simulation takes 100% of five in-flight transfers, which is exactly `E × p`.

`L` is independent of total assets under custody. Lowering budgets or `maxUnverified` reduces `L`, at the cost of more stalling during peak fees or more rounds for large deposits.

### 7.4b Two-Layer Defense: Hard Bound `L` vs Routine Loss Compression & Fallback

1. **Worst-case hard bound (`L = $2,350`)**: Enforced purely by deterministic Policy Signer rules (R14–R17, R21–R23), for an arbitrary proposer and independent of model quality.
2. **Model-independent routine loss compression & availability**:
   - **Dynamic market-premium guardrail (R8b / `FEE_ABOVE_MARKET`)**: Caps `maxFeePerGas` at `max(baseFee × 3 + proposedMaxPriorityFeePerGas, baseFee + 5 gwei)`, where the tip is the one in the proposal. In-flight replacements may exceed it only in the bounded steps defined in [POLICY.md](POLICY.md) R8b, always measured from the previous signed bid. A remedial `gas.topUp` may use the existing bid of the operation it rescues as that base, on its own first signature too. R11, R14, and R15 still cap every step. This prevents fee inflation while gas is cheap and ratcheting through repeated attempts.
   - **Opt-in deterministic fallback (`fallback: 'scheduler'` / `AGENT_DETERMINISTIC_FALLBACK=1`, off by default)**: When the Agent fails, returns invalid output, idles, floods, or starves accounts near their SLA, `AgentService` emits `agent-degraded` and switches to the deterministic `schedule()`, still gated by the Policy Signer. When network fees exceed the hard caps, it alerts `agent-sla-blocked`. The **independent `SlaWatchdog` (INV-12)** remains the last SLA backstop.

### 7.5 Assumptions

The assumptions are grouped by what they protect. The numbers are stable identifiers, and other documents refer to them.

**Safety of funds** — `L` can be exceeded if one of these fails.

- **A1 — One authoritative signer.** The signer host and keys are uncompromised, and its database is neither tampered with nor rolled back. All admissions for one set of keys go through one signer process and one database, which form a single ordered ledger of budgets and exposure. The signer handles requests one at a time, holds an exclusive lock on `<db>.lock.db`, and stores each signature together with its reservations in one transaction (`WAL`, `synchronous = FULL`) before releasing it. Two signers with the same keys and separate databases would each grant the full `L`. A policy change must keep the existing database, so that unconcluded exposure and charged budgets carry over.
- **A2 — Cold wallet and guardians.** The cold wallet key is secure, and at most one of the three guardians is malicious.
- **A5 — Price ceilings.** 1 ETH ≤ $10,000, and one unit of each whitelisted token (mUSD, PLAIN, and the x402 asset, which is mUSD here) ≤ $1.05.
- **A6 — Tokens act only on signed amounts.** For each signature, a token affects at most the signed amount, honors `validBefore`, and executes each authorization nonce at most once. A token that mints or burns arbitrary balances can cause loss without any Agent. If a token debits more than was signed, Lemmas 2 and 3 still trip the breaker at the first settlement, but the amount already taken is not bounded. Value credited without a `Transfer` log after signing is not covered either: the ledger never records it.
- **A7a — Balance observability.** At real block boundaries, `balanceOf` of the cold and deposit addresses reports balances truthfully and in a fixed token unit. The proof needs nothing more: a token that delivers too little is a loss that the lemmas detect and bound, not a violated assumption.
- **A8 — No breaker reset in the window.** The window contains no `reset-breaker`. Each reset grants a fresh `E_i`, so a period that spans resets is bounded by one `E_i` per reset in addition. This holds because the signer refuses a reset while an unconcluded operation still holds principal of that token (§7.3). Such operations must first settle, or be replaced by a self-cancel, with the signer running again.
- **A9 — Clocks.** The signer's clock and block time differ by at most `δ`, which shortens every 24-hour window to `W = 24h − 2δ`. The clock never moves backward, and it also decides when a cold-address authorization expires. An x402 conclusion is stamped with the time read at the start of the request, so there `δ` must also cover the duration of that request.
- **A10 — Fee model.** A transaction costs at most `gasLimit × maxFeePerGas` for execution, and the L1 data and operator charge at inclusion is at most the amount reserved at signing. The reservation is `floor(3 × estimate / 2)`, where the estimate is that of `GasPriceOracle` for the unsigned transaction. That 50% is an engineering margin, not a proof: withholding a signature until the L1 fee has risen more than 1.5× breaks this assumption.

**Verifiable state** — settlement and monitoring need these to reach a correct conclusion.

- **A3 — Signer RPC.** The node used by the signer is honest. It supports `eth_simulateV1`, state reads by block hash (EIP-1898), and historical state back to the start block of each operation, including simulation on the parent of a finalized block. What missing history does depends on which state is missing:

  | Missing state | Consequence |
  | --- | --- |
  | Balance of the deposit address at signing | None if a valid snapshot is stored for the required height and the failure is attributable to missing historical state: the stored balance is used. Otherwise settlement stays undecided |
  | Simulation on the parent block, and another transaction in the block touches the token or a checked address | Not received; the token is paused, even an honest one |
  | Simulation on the parent block, otherwise | The real balances at both ends of the block decide; activity routed through another contract without logs stays hidden from the per-transaction check |
  | Balance of the cold address around the settling block, unless the second row applies | Settlement stays undecided. An operation that is still unconcluded keeps its exposure and budget until an RPC with that history is used. No funds are lost, but sweeping slows down |

  A default full node keeps about 128 blocks of state. As an operating estimate for Ethereum's `finalized` tag and 12-second blocks, a block is 64–95 blocks old when it becomes settleable, which leaves roughly 6 minutes. Use archive state if the signer may be offline for longer.
- **A4 — Finality.** No reorg removes a block that the signer has used as final: for admission (`startFinalBlock` and the balance stored with it), for settlement, or for releasing exposure and budget. If one does, the affected operations are reopened and reserved again. Their sum may then exceed `E_i` for a while; the signer refuses anything that would raise it further but still signs equal replacements. INV-10 does not cover this state.
- **A12 — Cold wallet hygiene.** The cold wallet grants no ERC-20 allowance (`approve` / `permit`), and it receives whitelisted tokens only from this system. Its own direct `transfer` calls are accounted for and harmless. Any other outflow that shares a block with a sweep, such as one made by a contract wallet's executor, looks like a shortfall and pauses the token. If an outsider pays the cold wallet in the same block as a sweep, a malicious token can keep the sweep and let that payment stand in for it. This adds nothing to `L`: the authorized set still receives the full amount, and only the outsider's payment is lost.
- **A13 — Replay fidelity.** Isolating one transaction in a shared block needs a faithful replay. A replay that diverges fails closed: it can pause an honest token but never hides a loss. **Two gaps remain on real networks and must be closed before any deployment outside Anvil**: the EIP-4788 beacon root on post-Cancun L1, and the `0x7e` system deposit that opens every OP Stack block (§9).
- **A14 — Watchdog history.** Without the state of the blocks it missed, the Watchdog rebuilds token balances from `Transfer` logs, which must reflect real balance changes. A rebuild that contradicts a balance read earlier is discarded and reported as `at-risk`. A token that lets anyone emit matching pairs of fake logs needs an archive node. The native coin has no logs, so a dwell in a pruned range is reported as `at-risk`. When an anchor block is reorged out, the Watchdog looks back `REORG_MARGIN = 64` blocks to catch shifted deposits or sweeps (aligned with finality assumption A4); reorgs deeper than 64 blocks are outside this lookback. When more than 16 blocks in a range have too many logs to list, the Watchdog scans bounded edges and treats the unlisted middle as unprovable (`at-risk`) while advancing progress to `head`; a dwell already proven block by block before that middle is still judged on its own, so a flood cannot erase a proven `breach`. A balance that leaves without any log (a negative rebase) from a dwell whose start is unprovable is judged from the earliest possible start. A14 supports INV-12 only, not `L`.

**Uninterrupted operation** — failure costs availability, not safety.

- **A7b — Exact delivery.** A token that should never trip the breaker delivers the exact amount, 0 wei short. Fee-on-transfer tokens, and share-based tokens that round by 1–2 wei (e.g. `stETH`), may be refused or paused; whitelist a fixed-balance wrapper such as `wstETH` instead. Their loss is still at most `E_i`. The zero tolerance is deliberate: any tolerance would be an unaccounted term in `L`.

**Deployment isolation**

- **A11 — Separate OS identity.** In production the Policy Signer, its keys, and its `0600` socket belong to their own OS UID or host. In the single-UID demo an Agent with network access can connect to `signer.sock`, and the signer's rules still enforce `L`, but nothing at the OS level protects the key files from other processes of that user.

Consequences outside `L`: sweeping DoS (surfaced by INV-12), longer hot-seed exposure while funds dwell, and fake deposit addresses displayed by a compromised online service (§5).

## 8. Part C: x402 Payments

### Trust Boundaries

| Component | Trust | Notes |
| --- | --- | --- |
| Paid service & quotes | Zero | `PAYMENT-REQUIRED` is unsigned and trivially rewritten in transit |
| Proxies / gateways on request path | Zero | Can read and front-run authorizations or replay them on a same-price endpoint of the same merchant |
| Facilitator | Zero | Can delay, refuse, or lie about settlement; cannot alter signed amount or recipient |
| Buyer client (`src/x402/client.ts`) | Availability only | Relays quotes and authorizations; even if compromised, can only request registered resources under all guard caps |
| `X402Guard` | Trusted | Enforces R28–R36 inside the Policy Signer |

INV-14 to INV-17 (§4) state the guarantees added by Part C.

### Incremental Bound `L_x402`

```
L_x402 = B_x402 × p = 2 × $1.05 = $2.10
```

`B_x402` is `dailyBudget` and `p` is the token's USD ceiling. Every dollar paid is counted as loss, whether or not anything was delivered.

**Payment asset assumption** (part of A6): the asset configured for the buyer implements the EIP-3009 semantics the guard relies on. An authorization debits at most the signed amount and pays it to the signed payee. It is rejected at or after `validBefore`, and each nonce executes at most once. Once a finalized block shows it as used, it causes no later debit, and `authorizationState` reports this truthfully.

**Proposition**: In any window `[t, t + W]`, the buyer account pays at most `B_x402`.

**Proof**: The buyer key signs only EIP-3009 authorizations with a registered payee and a fixed amount, and the trusted asset executes each of them at most once, for at most the signed amount, and never at or after `validBefore` (A6). An authorization is charged while it is open and for 24 h after it was signed or concluded, whichever is later. It is concluded only on a final block that shows either that it was used or that `validBefore` has passed. Both facts are permanent (A3, A4), so a concluded authorization is never debited again. For a payment mined in the window, the conclusion time therefore satisfies `c ≥ mined − δ` (A9), and the argument of §7.2 applies: when the last payment in the window was signed, every other one was still charged, and their sum was at most `B_x402`. ∎

Facilitators pay the gas; the buyer holds no ETH.

`L` and `L_x402` draw on disjoint accounts, so the combined system bound is **$2,352.10** over the same window. `L_x402` uses Assumptions **A1, A3, A4, A5, A6, and A9**. If A1 fails, the buyer account can lose at most the balance operators have put into it, as long as they add nothing and it has no credit elsewhere. That limits this one account only, not the rest of the system.

### What a Delivery Report Means

Whether content was delivered cannot be read from the chain. INV-16 therefore relies on a **report by the caller**, `x402.delivered`, and says nothing about whether the merchant kept its promise or the content was any good.

- The count of undelivered payments covers settled payments without a report since the last reported one. An `expired` payment was never paid and does not reset the count.
- The latest payment is left out for 45 s after it was signed, because its response may still be in flight. The resource cannot be paid again in that time.
- Once a newer payment has been signed for the resource, an older one can no longer be reported.
- A suspension is permanent until an operator runs `reset-x402` offline. No report over IPC lifts it.

A compromised caller can report deliveries that never happened and so avoid the suspension. It still cannot exceed `maxAmount`, the cooldown, or `dailyBudget`.

## 9. Implementation Notes

These notes record how the code meets the lemmas of §7.3. The proof does not depend on them beyond what the lemmas state.

**Isolating one transaction.** If a block holds only the settling transaction, the states of the parent block and of the block itself are its before and after states. Otherwise the block is replayed on its parent with `eth_simulateV1`, under the real header fields and transaction environment, in three independent runs: up to the transaction, including it, and the full block. The replay is accepted only if every status, `gasUsed`, and log equals the real receipt and the final balances and authorization states equal the real chain. A replay that cannot be run or diverges is handled as listed under A3 and A13.

**Balance probes.** Probes run in a separate simulated block after the replayed one, each with its own fixed 200,000 gas and through `STATICCALL`. They cannot influence the replayed transactions, pass state to each other, or run out of gas in a nearly full block. A probe that still fails is a token fault.

**Conservative obligations in one transaction.** When the settling transaction is checked alone, an executed authorization whose log matches none of its signatures, and a debit of another deposit address that no signature explains, are added as obligations at the recipient being settled. An authorization that was consumed without its `AuthorizationUsed` event fails the check.

**Expired signatures.** An authorization that has expired by block time is matched to a log only if no unexpired signature matches it. If it was consumed anyway, it counts in full. Zero-value self-cancels never prove an arrival.

**Authorization state.** A finalized, successful relayer delivery is verified through its receipt and balance changes. When an EIP-3009 operation enters the unresolved-authorization checks, the signer reads `authorizationState` at both `final` and `latest`, so a token cannot give different answers by height. A non-final receipt returns `pending` without requiring these reads. A use that is visible only at `latest` is also reported as `pending`. Any unproven EIP-3009 outcome—including a use at the final block without a proven delivery, a no-op delivery, or a conservation shortfall—trips the breaker and stays `suspended` until the maximum signed `validBefore` expires at finality, then becomes `failed` (only an authorization proven delivered to another operation sharing it may conclude `failed` earlier, and only if that operation was still unconcluded when this one was signed or the authorization was used after this one was signed: an old settlement proves nothing about a signature made later). When the settling transaction is known by hash, its receipt is used directly; when somebody else submitted the authorization, the transaction is found through its `AuthorizationUsed` event. Settlement attributed to another operation that shares the authorization completes all checks before that operation is concluded, and concludes it only if its own account nonce was consumed.

**Unproven authorizations.** While the relayer account nonce remains unused, the operation remains `pending`. After that nonce is consumed, an unproven authorization that may still execute keeps the operation `suspended` until delivery is verified or the maximum signed `validBefore` has expired at finality. Both states retain exposure and budget.

**Consistent reads.** State around the settling transaction is read by block hash. State at the signing basis and at the final block is read by height and then validated: the final block the round started from must still be canonical before any fault or conclusion is stored. A round that loses this block returns `BUSY` and does not conclude its own operation. Each fault, conclusion, and reopening is one database transaction of its own. A settled operation is reopened and checked from scratch when its transaction is gone, failed, or now sits in a different block from the one recorded at settlement (`settled_block_hash`), since the token may have acted differently there. If a round has already tripped the breaker, or concluded or reopened another operation that shares the authorization, and a reorg is noticed only afterwards, those results stay; each was checked against a canonical final block when it was stored.

**Signing basis.** `source_balance` (at `S`) and `final_balance` (at `F`) are stored at signing. The basis falls back to `F`, not to `S` minus some confirmations, because with the `finalized` tag a legitimate reorg can be 64 or more blocks deep. Operations stored before `F` was recorded use `S − confirmations`. All reads must belong to the chain of the snapshot block, which is checked after them and again before signing.

**Accepted inflow.** Signing and settlement read inflow and outflow through the same module, [src/signer/flows.ts](src/signer/flows.ts). If a check fails with the logged inflow, each block is recounted as the larger of the address's real net gain (plus its own signed outflow, at the smallest amount if ambiguous) and the inflow proven by payer balances, never more than was logged. If the history needed for this cannot be read, the full logged amount is credited, which is the stricter choice. An outside payer that was itself funded in the same block may go uncredited; this can hide the loss of its own payment (A12) but never pauses an honest token.

**Replay on real networks.** `eth_simulateV1` requires strictly increasing timestamps, so a block that shares its parent's timestamp (possible on Anvil, invalid on Ethereum) is replayed at `parent + 1`. The replay passes the header fields a transaction can observe and the standard overrides offer, including `blobBaseFee`, which is taken from `eth_feeHistory` only if the node answered for exactly this block with a non-zero value. `withdrawals` are not passed: they only credit native balances after the last transaction. Two gaps remain. Since Cancun, each L1 block starts by writing `parentBeaconBlockRoot` (EIP-4788), which the standard overrides do not include. Every OP Stack L2 block starts with a `0x7e` system deposit, which cannot be expressed as a simulated call, so no L2 block with a sweep can be replayed faithfully. Those networks need historical tracing (`debug_traceBlockByHash` or `trace_block`) or an extended `eth_simulateV1`, and settlement adapted to it.

**Rollup fees.** `rollupFee()` passes the serialized unsigned transaction, with a worst-byte-length `value` for native sweeps and top-ups, to `GasPriceOracle.getL1Fee`, which adds the 68 signature bytes itself. Under Fjord's `fastlz` compression the size of the real signature may differ slightly; the margin is intended to cover it, subject to A10. `rollupFee()` returns `floor(3 × estimate / 2)`. Whether a balance covers an already signed transaction is decided on that transaction's exact fields and without the margin.

**Fallback scheduler.** On takeover, the `Dispatcher` clears unsigned `RATE_LIMITED` intents and applies per-account backoff (`retryAfter`). Only deterministic proposals write it, except for a fixed 60 s hold when the signer itself answers `COOLDOWN`.

**Subscription CLI options.** The CLI runs with `--tools ""`, `--strict-mcp-config`, `--disallowed-tools "mcp__*"`, `--setting-sources ""`, `--disable-slash-commands`, and `--no-session-persistence`. The observation is passed through `stdin`, and a timeout ends the whole process group.
