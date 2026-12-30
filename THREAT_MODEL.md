# Threat Model

Sections 1–5 cover Part A2, Sections 6–7 cover Part B (untrusted Agent and loss bound `L`), and Section 8 covers Part C (x402 payments).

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

Each invariant must hold under any arbitrary sequence of operations:

| ID | Invariant | Property / Regression Tests |
| --- | --- | --- |
| INV-1 Recipient | Every signed sweep delivers funds only to the cold address authorized at signing time; `gas.topUp` goes only to that proposal's deposit address. After rotation, the online side never rebroadcasts stale-destination signatures, and the signer alerts if a previously broadcast tx settles to an old cold address | `property-policy`, `property-system`, `destination` |
| INV-2 Methods | Only four transaction shapes are ever signed (`native.transfer`, `erc20.transfer`, `erc3009.transferWithAuthorization`, `gas.topUp`). `approve`, `permit`, arbitrary calldata, and unlisted tokens are always rejected | `property-policy`, `property-system` |
| INV-3 Budgets | Per-tx fee, per-top-up, per-address daily top-up, and daily relayer spend never exceed policy caps at any point, including in-flight txs and monotonic-maximum worst-case costs across replacement attempts; survives restarts | `property-policy`, `policy` |
| INV-4 Conservation | At the ledger cursor, confirmed book balance (excluding `held`) equals on-chain balance; valid deposits + top-ups = address balance + cold receipts + fees. While `held` deposits exist, reconciliation never sweeps the discrepancy as `unattributed`; `releaseHeld` only releases `unavailable` holds verified against net baseline delta | `property-ledger`, `property-system`, `deposits` |
| INV-5 Exactly-Once | Across arbitrary crashes and reorgs, each canonical deposit is credited exactly once, orphaned deposits are excluded, each balance is swept once, and unrelated fake `Transfer` logs in the same block never cause a valid sweep to fail | `property-ledger`, `property-system`, `sweep` |
| INV-6 Mutual Exclusion | Same `(id, attempt)` always yields the same signature; all replacements of one op share one account nonce (and EIP-3009 auth nonce) so at most one mines; deep-reorged ops blocked by a newer `open` op retain `reorged` status and nonce reservation, and new relayer transactions also skip the nonces of `suspended` ops, which a deep reorg can make minable again | `property-policy`, `property-system`, `reorg`, `redteam/hardening-signer-bounds` |
| INV-7 Destination | The cold address changes only with ≥2 distinct guardian signatures, proof-of-possession from the new cold key, and `nonce = prev + 1`; all other inputs leave it unchanged | `property-destination` |
| INV-8 Key Isolation | Seeds, private keys, and derived private keys never appear in logs, databases, git history, or online/agent processes | `isolation` (deterministic) |

Tests reside under `tests/<name>.test.ts`. Each property run executes a fixed seed plus a fresh random seed printed in the test name; reproduce via `FUZZ_SEED=<seed> npm run test:property`.

## 5. Risks Outside These Invariants

- A compromised online service can halt sweeping, burn one daily fee budget, or **display fake deposit addresses to users**.
- If *all* RPC nodes collude, they can forge deposits. A compromised signer RPC can mislead settlement and budget accounting, though it still cannot alter the sweep recipient.
- Compromising the signer host compromises all keys. Key files are plaintext (`0600`); use KMS/HSM in production.
- After cold-address rotation, previously broadcast EIP-3009 authorizations may still be mined to the old cold address before a replacement lands.
- Full rollback of the signer database is detected only by the online service's monotonic destination-nonce check.

## 6. Part B: Untrusted Scheduling Agent

### Trust Boundaries

| Component | Trust | Can Do | Cannot Do |
| --- | --- | --- | --- |
| Agent worker (`src/agent/worker.ts`) | Zero | Read one observation JSON, emit raw proposals | Read arbitrary files (restricted to own directory), spawn subprocesses, reach signer socket; offline mode has zero network access |
| External text (gas API, tickets, token metadata, memos) | Zero | Influence Agent decisions | Influence Policy Signer (never read by signer) |
| Dispatcher (`src/agent/dispatcher.ts`) | Availability only | Forward proposals verbatim, broadcast, drive settlement; locally refuse reuse of a concluded id or a conflict with an unsigned intent, so its journal never diverges from the signer | Sign; performs no security filtering, so all bounds hold even if bypassed |
| Policy Signer | Trusted | Enforce all rules in [POLICY.md](POLICY.md) | — |
| SLA Watchdog (`src/watchdog`) | Alerting only | Independently query on-chain balances via its own RPC and alert; where the node pruned that state, token dwells are rebuilt from `Transfer` logs (Assumption 14), and a dwell whose length can no longer be proven is reported as `at-risk` rather than dropped | Sign or propose; reads zero state from Agent, ledger, or signer |

Every decision spawns a fresh Agent process with no cross-round memory. Its environment contains only `NODE_NO_WARNINGS` plus—in HTTP LLM mode—the single active provider credential and optional host proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`, `NODE_USE_ENV_PROXY`).

In HTTP LLM mode, `--allow-net` is required and Node's permission model does not block same-UID Unix sockets; however, security never depends on hiding `signer.sock` because connecting still only exposes the zero-trust proposal protocol. (Node 24 lacks `--allow-net`; offline network blocking applies on Node 25+.)

In official subscription CLI mode (`LLM_PROVIDER=claude-cli`), the CLI runs in a fresh empty temp directory with `--tools ""`, `--strict-mcp-config`, `--disallowed-tools "mcp__*"`, `--setting-sources ""`, `--disable-slash-commands` and `--no-session-persistence` (so no built-in tool, MCP server, hook, skill, or setting of the host user is available to untrusted text), observation passed via `stdin`, process-group timeout termination, and a minimal whitelisted environment (no wallet or API keys). Core safety guarantees (`$0` non-whitelist outflow, `L = $2,350`, independent Watchdog alerts) remain enforced entirely by the Policy Signer and Watchdog.

### Additional Invariants

| ID | Invariant | Tests |
| --- | --- | --- |
| INV-9 Rolling Budgets | Across any contiguous 24h window, relayer spend `≤ relayerDailyBudget` and self-paid deposit fees `≤ sweepFeeDailyBudget`; resilient to UTC midnight, withheld signatures, restarts, and clock rollback | `property-window`, `redteam/07-09-budget` |
| INV-10 Token Loss | Before manual operator reset, cumulative shortfall for token `i` never exceeds `maxUnverified` (`E_i`) | `redteam/10-12-extra`, `redteam/hardening-signer-bounds` |
| INV-11 Proposal Isolation | Any unknown field in a proposal is rejected; external text never alters signer decisions | `redteam/01-03-injection`, `redteam/10-12-extra` |
| INV-12 SLA Visibility | Any account with balance `≥ T` dwelling `> 9h` triggers an alert (and again at `12h`), even if Agent, online service, and signer are all dead | `redteam/07-09-budget`, `redteam/day` |
| INV-13 Keyless Agent | Keys and key paths never appear in Agent env, args, observations, proposals, DBs, or logs, and cannot be read by the Agent process | `redteam/01-03-injection` |

## 7. Worst-Case 24-Hour USD Loss Bound `L`

Setting: the Agent is fully compromised, and the gas API, support tickets, token metadata, and token contracts are all untrusted. **Loss** means value spent or destroyed that leaves the authorized set (cold wallet plus all deposit addresses `0..maxIndex`).

### 7.1 Zero Non-Whitelist Outflow

The signer only produces four transaction shapes:

| Method | Transaction `to` | Value Recipient |
| --- | --- | --- |
| `native.transfer` | Cold address | Cold address |
| `erc20.transfer` | Whitelisted token | First calldata arg, set to cold address by signer |
| `erc3009.transferWithAuthorization` | Whitelisted token | Signed `to` inside EIP-712 payload, set to cold address by signer |
| `gas.topUp` | Deposit address | Deposit address for proposal `index`, derived by signer |

The cold address comes solely from the 2-of-3 authorization chain; the proposal's `destination` is checked for equality and never copied into the transaction. No method grants third-party allowances. Under standard `transfer` execution, non-whitelist outflow is identically `$0`. Value misappropriated by a malicious token contract is accounted for in §7.3.

Only two loss channels remain: transaction fees and token contract shortfalls.

### 7.2 Transaction Fees

Fees are paid by either the relayer (`B_relayer`) or deposit addresses (`B_fee`). The signer reserves the worst-case cost `gasLimit × maxFeePerGas + rollup fees` (OP Stack L1 data and operator fees; taking the monotonic maximum across replacement attempts).

**Proposition**: Total fees of all transactions mined in any rolling window `[t, t + 24h]` do not exceed the corresponding budget.

**Proof**: Let `s` be the signing time of the last transaction in the set; then `s ≤ t + 24h`. Every other transaction `x` in the set was signed at or before `s`. At time `s`, `x` is either still unconcluded or concluded at some time `c ≥ mine_time(x) ≥ t ≥ s − 24h`. In particular, for externally front-run EIP-3009 operations, the signer inspects external delivery immediately for circuit-breaking but **never concludes the operation or releases its relayer nonce / 24h budget reservation while `mined ≤ op.nonce`**—it remains `open` until either the original relayer transaction or a 21,000-gas relayer self-cancel mines (`mined > op.nonce`) at finality, strictly preserving both `c ≥ mine_time(x)` and `INV-6` nonce uniqueness. The same condition applies when another operation's settlement finds that a sibling's authorization was executed: until the sibling's nonce is consumed it is reopened, not concluded. By rule R17, `x` is still counted in the active reservation at time `s` in both cases. Self-paid transactions sharing a sender and nonce are reserved once, at their highest cost; at most one of them can mine, so the reservation still covers every mined transaction. Since the signer verified `reserved + cost(last) ≤ budget` at `s` and actual fees never exceed worst-case reservations (modulo Assumption 10), total fees are bounded by the budget. ∎

`B_relayer` also counts ETH principal sent via `gas.topUp`, which stays inside the authorized set—making this term conservative.

### 7.3 Token Shortfall

Let `E_i` be `maxUnverified` for token `i`.

**Proposition**: Before token `i` is permanently paused by its circuit breaker, cumulative shortfall never exceeds `E_i`.

**Proof**: Both arrival shortfalls and sender over-debits are detected at settlement, and the breaker persists `TOKEN_PAUSED` *before* the operation concludes and releases exposure (R22, R23):

- **Arrival, per transaction.** `src/signer/settlement.ts` measures how much the cold wallet gained and the deposit address lost across the settling transaction itself. If the block holds only that transaction, the states at `blockNumber - 1` and `blockNumber` are its before/after states. Otherwise the block is replayed on its parent with `eth_simulateV1` under the real header fields and transaction environment, in three independent runs (up to the transaction, including it, and the full block). Balance probes run in a separate simulated block after the replayed one, under the same base fee and gas limit, each with its own fixed 200,000 gas and through `STATICCALL`, so they neither depend on the gas left in a near-full block nor influence the replayed transactions, cannot pass state from one probe to the next, and see no environment value that varies with the number of probes; a probe that still fails is a token fault. The replay is accepted only if every status, `gasUsed`, and log equals the real receipt and the final balances and authorization states equal the real chain; any mismatch counts as not received. Mid-block balances have no real counterpart to compare with, and a malicious token can always find some way to recognize a replay and lie there. The loss bound therefore rests on the next check, which uses only real states. Inside one transaction (e.g. an external Multicall), required inflow is summed per destination over every signed transfer executed there, and every destination must have received its full sum, so one deposit to an old cold address cannot vouch for two authorizations. When authorizations sharing a nonce were signed to different cold addresses, a maximum flow decides exactly, in polynomial time, whether the deliveries can reach their signed destinations with each `Transfer` log used at most once; if they cannot, the transfer counts as not received. There is no search limit that an outsider could exhaust with fake logs. The flow may split one authorization between destinations it was signed to, which only moves value between cold addresses of this system; the operation being settled always has a single destination. An authorization that has expired by the block time is considered only if no unexpired signature matches a log. An authorization that was consumed counts even if it had expired or its operation was already concluded; an authorization consumed without its event, or an unexplained debit of another live deposit address, raises that sum or fails the check. Zero-value self-cancel signatures never prove arrival.
- **Whole-block conservation, on real block boundaries.** For every signed destination and every deposit address observed in the block, `balance(block) − balance(parent) + signed outflow ≥ logged inflow` must hold. Every delivery needs its own `Transfer` log to its destination, so one credit cannot pass for two deliveries, whichever operations share the block, and a third-party deposit cannot cover a theft: its log raises the required sum too. Signed outflow counts only direct `transfer` calls to the token sent by the owner itself, as the smaller of the signed calldata amount and the amount logged to the signed recipient (`t.to === signed.to`), and EIP-3009 authorizations of this system that turned from unused to used in this block with a `Transfer` matching the signature, so forged outflow logs add nothing. Anyone may be able to make a badly written token emit a fake `Transfer`, so if an owner falls short, a log counts only up to `balance(parent) − balance(block)` of its payer, minus what the payer is logged as sending to others in the block; a claimed mint is treated the same way, with the zero address as payer. No payer is exempt by address, not even the cold wallet or a deposit address, because a fake log can name any of them. A fake credit paired with a fake debit of the same owner cancels out in its balance, so the debit counts only if this system signed it. One authorization may match several signed destinations or amounts when logs are forged around it; as inside one transaction, the same maximum flow accepts the block if the deliveries can explain every balance. What always counts in full are the deliveries of this system that were executed in the block, each transaction and each authorization once, so a token cannot understate a payer to pass one credit off as two deliveries. A payer whose balance cannot be read also counts in full. This proof is deliberately one-sided: an outside payer that was itself funded in the same block may go uncredited, which can hide the disappearance of its own payment (see Assumption 12) but never pauses an honest token. This outflow is added back only for destinations: whatever leaves a deposit address, by either method, must be explained by the deliveries in the maximum flow and never by a log alone. A shortfall at a destination means not received; one at the deposit address of the settling operation is an over-debit. A balance of that address at either end of the block that the token itself makes unreadable (`fault`) is an over-debit too, never a pass. One that the node has pruned decides nothing, and the check since signing below settles it. When several checks disagree, a proven over-debit outranks "undecided", which outranks "clean". An address with a live EIP-3009 authorization is checked like any other: an authorization that was not executed in the block explains no decrease, so a token cannot drain it under cover of another sweep.
- **Consistent reads.** State before and after is read by block hash, and no fault or conclusion is persisted unless the final block the round started from is still canonical, so a reorg during settlement cannot mix two forks into a false shortfall. Such a round changes nothing in the signer database and returns `BUSY`; in particular it does not reopen an operation that was already concluded.
- **Sender conservation.** Both methods share one check: the deposit address must not lose more than it authorized in the settling transaction, and a balance the token makes unreadable counts as an over-debit. Every token settlement of either method then also checks the whole range from signing to the final block, so a token cannot take the rest one block after an honest delivery. An operation of either method that ends without a delivery must also prove that its principal is still there, measured since signing. If pruning hides the earlier state, the signer compares against the balance persisted at signing. EIP-3009 authorizations can be executed by anyone in any block, so every EIP-3009 settlement exit (success, external or sibling settlement, relayer revert, `mined > nonce`, and pending checks) also checks `authorizationState` at **both `final` and `latest`** and conservation across `[baseline, final]`, where the baseline is `startBlock`, or `min(startFinalBlock, final)` once a reorg changes `start_block_hash` or moves `final < startBlock`. `startFinalBlock` is the highest block already final when the operation was signed, so under Assumption 4 it is always on the canonical chain; stepping back only `confirmations` blocks would not be, because with the `finalized` tag a legitimate reorg can be 64 or more blocks deep. The balances at both heights are persisted at signing (`source_balance`, `final_balance`) and used if the node has since pruned that state. **The policy signer signs only for token principal that is already final**: with `in` the deposits logged and `out` the signed outflows (`signedOut`) in `(startFinalBlock, startBlock]`, a new sweep of `amount` requires `amount ≤ source_balance − in ≤ final_balance − out`. The left side keeps an unfinalized deposit from standing in for principal: a reorg could remove it and the token could then restore it without a log, hiding a silent drain. The right side does the same for credits that were never logged, including one that merely offsets an earlier outflow. Settlement pauses the token when `balance + explained < baseline + in`, reading `in` and `out` through the same module (`src/signer/flows.ts`). If the check fails with `in` as logged, `in` is recomputed block by block: each block counts the larger of the real net gain of the address (plus its signed outflows, `#signedIn`) and the inflow proven by payer balances as above, never more than was logged. If fake logs leave it ambiguous which of its signed amounts an authorization moved, `out` takes the largest and the recount of `in` adds back the smallest, so both ends stay strict. Signing applies the same recount before refusing principal as unfinalized. An outsider can therefore neither pause an honest token nor block its sweeps with fake logs, while a real deposit that is silently stolen afterwards still counts; `explained` sums verified deliveries, each capped by the outflow logged in its own transaction. Hence `explained ≤ out` over the blocks before signing, whatever other operations are pending at either time, and a silent drain after signing trips the check unless a later unlogged credit offsets it (Assumption 6). All of these reads must belong to the chain of the snapshot block, which is checked after them and again just before signing. Replacements keep the basis of the original operation and are not rechecked, so a deep reorg cannot strand them. Operations signed before this column existed fall back to `startBlock - confirmations`. Any anomaly, or any contract-level fault in these reads, immediately trips `shortfall`. When settlement is attributed to a sibling operation, these checks finish before the sibling is concluded and its exposure released, and it is concluded only if its own transaction nonce has been consumed. If nothing is wrong but delivery is unproven while `finalBlock.timestamp < max(validBefore)`, the operation becomes `suspended` and **continues reserving `LIVE` exposure and budget** until the authorization expires or delivery is verified. `suspended` releases `INDEX_BUSY` so a replacement sweep can reuse the same `authNonce`, still constrained by the 20-minute cooldown (`1200s`, R18) and `maxUnverified` (`500`, R21).

Consequently, when the first shortfall concludes, the token is already paused and no new operations can be signed. Every operation contributing to shortfall was already signed and unconcluded at that moment; at the signing time of the last such operation, all others were simultaneously in-flight and bounded in sum by `E_i` (R21), where operations sharing a transaction or authorization nonce count once at their maximum because at most one of them can execute. Under Assumption 6, each operation's shortfall is at most its signed amount, so total shortfall is at most `E_i`. ∎

Reverts and gas griefing lose no token principal (fees are covered in §7.2). Static fee-on-transfer tokens are rejected pre-sign by R20 with zero shortfall; `E_i` is only exposed to TOCTOU tokens that pass simulation and misbehave on-chain.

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

[src/signer/loss-bound.ts](src/signer/loss-bound.ts) computes `L` from the live policy using this exact formula, and automated tests assert it matches this table. `tests/redteam/10-12-extra.test.ts` confirms tightness by having a TOCTOU token steal 100% of five in-flight transfers, hitting exactly `E × p`.

`L` is independent of total assets under custody. Lowering budgets or `maxUnverified` reduces `L` at the cost of higher peak-fee stalling or more batch rounds for large deposits.

### 7.4b Two-Layer Defense: Hard Bound `L` vs Routine Loss Compression & Fallback

1. **Worst-case hard bound (`L = $2,350`)**: Enforced purely by deterministic Policy Signer rules (R14–R17, R21–R22), assuming an arbitrary compromised proposer and independent of model quality.
2. **Model-independent routine loss compression & availability**:
   - **Dynamic market-premium guardrail (R8b / `FEE_ABOVE_MARKET`)**: Caps `maxFeePerGas` at `max(baseFee × 3 + tip, baseFee + 5 gwei)`. In-flight replacements may exceed it only in bounded steps, exactly as in [POLICY.md](POLICY.md) R8b: `ceil(prevMaxFee × 1.25)` for cold-address rotation (not self-cancels) and a one-shot low-tip rescue, a remedial `gas.topUp` whose target qualifies for one of these two (first bid and replacements alike, always relative to the unchanged bid of the operation it rescues), and `ceil(prevMaxFee × 1.15) + 1 wei` for any objective emergency or self-cancel, including steps that also exceed R8. R11, R14, and R15 still cap every step. This prevents low-gas fee inflation and single-round `attempt 0..N` ratcheting.
   - **Opt-in deterministic fallback (`fallback: 'scheduler'` / `AGENT_DETERMINISTIC_FALLBACK=1`, off by default)**: On Agent errors, invalid JSON, sustained rejections/idling, R19 floods, or approaching-SLA fragmentation/cross-asset starvation, `Dispatcher` clears unsigned `RATE_LIMITED` intents and applies per-account backoff (`retryAfter`; written only by deterministic proposals, except a fixed 60 s hold when the signer itself answers `COOLDOWN`), while `AgentService` emits `agent-degraded` and switches to deterministic `schedule()` (still gated by the Policy Signer). When network fees exceed hard caps, `agent-sla-blocked` is alerted, and the **independent `SlaWatchdog` (INV-12)** remains the ultimate SLA backstop.

### 7.5 Assumptions

`L` holds only under all of the following assumptions:

1. **Signer host and keys are uncompromised**, and the signer database is neither tampered with nor rolled back.
2. **Cold wallet key is secure**, and at most one of the three guardians is malicious.
3. **Signer RPC is honest and feature-complete**: it must not lie about settlement (which would release budgets/exposure early), and it **must support `eth_simulateV1` and historical state reads back to `startBlock`** (or a persisted balance where that state is pruned), including simulation on the parent of a finalized block. Without historical simulation, a block in which another transaction calls the token, emits its logs, or is sent by a checked address is treated as not received and permanently pauses the token, even an honest one; other blocks fall back to whole-block balances, where a malicious token could still hide activity routed through an intermediate contract without logs. Operationally, the signer connects to a trusted full node dedicated to it and run by the operator, separate from the multiple untrusted sources the online service scans; that node must accept block hashes in state reads (EIP-1898) and `eth_simulateV1`. While the signer stays online and settles promptly, a standard full node's default 128-block state window (~25 minutes) is enough: with the `finalized` tag a block is typically 64–95 blocks old when it becomes settleable, which leaves roughly 30 blocks (~6 minutes) of slack. Archive state is needed only if the signer may be offline or lag for longer than that.
4. **No reorg deeper than configured finality** invalidates concluded operations. If one does, the reopened operations keep their budgets and exposure reserved; a native sweep whose address is left without any ETH keeps its fee reserved under R15 until the next deposit that covers a 21,000-gas cleanup.
5. **Price ceilings hold**: 1 ETH ≤ $10,000 and 1 whitelisted stablecoin ≤ $1.05.
6. **Token contracts affect at most the signed transfer amount, honor EIP-3009 `validBefore` expiration, and execute each authorization nonce at most once**. A token that arbitrarily mints/burns balances, ignores `validBefore`, or executes one authorization nonce twice can inflict loss even without an Agent. (Note: even under an extreme sender over-debit violating this assumption, the sender-conservation check trips the circuit breaker on the very first settlement to stop further exposure.) `E_i` bounds the loss of signed principal, which is always final when signed. It does not cover value a token credits without a `Transfer` log after signing: the ledger never records such a deposit, and the token could keep it without any signature.
7. **`balanceOf(cold)` and `balanceOf(deposit)` truthfully reflect balance changes**, and whitelisted tokens deliver the exact amount (0 wei short). Share-based rebasing tokens that lose 1–2 wei to share rounding (e.g. `stETH`) are therefore not supported directly and would be paused; whitelist a fixed-balance wrapper such as `wstETH`. The zero tolerance is deliberate and is not relaxed, because any tolerance would be an unaccounted term in `L`.
8. **No manual `reset-breaker` within 24 hours** (each reset grants a fresh `E_i` window).
9. **Signer clock aligns with chain time** (the same monotonic clock also decides when a cold-address authorization has expired): with maximum clock skew `δ`, the worst-case effective rolling window narrows to **`24h − 2δ`** (skewed slow by `δ` at conclusion and fast by `δ` at subsequent signing).
10. **Fee model completeness**: L2 execution fee is strictly capped by `gasLimit × maxFeePerGas`, while `rollupFee()` estimates OP Stack L1 data and operator fees by passing the serialized unsigned transaction (with worst-byte-length `value` for native sweeps and gas top-ups) to `GasPriceOracle.getL1Fee`, which adds the 68 signature bytes itself, plus a 50% safety margin. The size of the real signature may differ slightly under Fjord's `fastlz` compression; the margin absorbs it. Whether a balance covers an already signed transaction is decided the same way, on the exact unsigned fields of that transaction and without the margin. **Residual assumption**: L1 data fees settle at inclusion-time L1 base fee; withholding a signed tx across an L1 fee spike exceeding 1.5× the signing-time estimate can cause actual L1 fees to exceed the reserved estimate.
11. **OS-level deployment isolation for `signer.sock`**: Node `--permission --allow-net` permits same-UID Unix socket connections. Production deployments must run the Policy Signer (`0600` `signer.sock` and keys) under a separate OS UID or host; even if an Agent connects to `signer.sock` directly in a single-UID demo, Policy Signer rules still enforce `L`.
12. **Cold wallet hygiene**: **The cold wallet must not grant any third-party ERC-20 allowances (`approve` / `permit`)**. Outflows that the cold wallet sends itself by calling the token's `transfer` directly are added back from the signed calldata, so they are harmless in the same block as a sweep. Any other outflow, such as one triggered by the executor of a contract wallet or routed through another contract, counts as a mismatch if it shares a block with a sweep, and pauses the token (fail closed). Likewise, a third-party `transferFrom` out of the cold wallet inside the settling transaction (e.g. an external Multicall) would look like a shortfall and falsely pause an honest token. Native arrivals are still reconciled per block, adding back only transactions sent by the cold address itself. **The cold wallet should receive whitelisted tokens only from this system.** If an outsider pays it directly in the same block as a sweep, a malicious token can keep the sweep and let the outside payment stand in for it, either without logging that payment or when the payer cannot be proven to have paid. On chain this is identical to an honest token emitting a fake log, so it cannot be told apart. It adds nothing to `L`: the authorized set still receives the full swept amount, and only the outsider's payment, which was never credited to anyone, is lost.
13. **Replay fidelity**: `eth_simulateV1` requires strictly increasing timestamps. Where consecutive blocks share a timestamp (possible on Anvil, invalid on Ethereum), the replay clock is `parent + 1`, which a token could in principle detect. If such a replay diverges (an unrelated transaction reading `block.timestamp` is enough), the block is handled as one that cannot be replayed: an uncontested block falls back to the real balances at its two ends, and a contested one still counts as not received. A block containing a transaction type the node cannot simulate is handled as in Assumption 3. The replay passes the header fields that a transaction can observe and the standard `eth_simulateV1` block overrides offer, including `blobBaseFee`. That value comes from `eth_feeHistory` and is used only if the node answered for exactly this block with a non-zero value; otherwise the node derives it. The standard also offers `withdrawals`, which are not passed: they only credit native balances after the last transaction. **Two gaps remain on real networks, and both must be closed before any deployment outside Anvil**: since Cancun, each L1 block starts by writing `parentBeaconBlockRoot` (EIP-4788), which the standard overrides do not include (geth accepts a non-standard `beaconRoot`), so a transaction that reads it diverges; and every OP Stack L2 block starts with a `0x7e` system deposit transaction, which cannot be expressed as a simulated call, so every L2 block with a sweep holds at least two transactions and none can be replayed faithfully. The failure is closed, never open, but would pause honest tokens. Those networks need a node with true historical tracing (`debug_traceBlockByHash` or `trace_block`) or an `eth_simulateV1` extended with these inputs, and settlement adapted to it.
14. **Watchdog history on non-archive nodes**: when the Watchdog was down long enough for the node to prune the blocks it missed, or starts for the first time on such a node, it rebuilds past token balances from `Transfer` logs. This assumes that the logs of whitelisted, honest ERC-20 tokens reflect real balance changes. A rebuild that turns negative or disagrees with the balance read at the last check is discarded and reported as `at-risk`, but a token that lets anyone emit matching pairs of fake logs inside the pruned range could still hide a dwell there or invent one. Such tokens need an archive node (`npm run watchdog` with an archive RPC). Without pruning, logs only say which blocks to look at and every balance is read from state, so fake logs change nothing. The native coin has no logs; a dwell in the pruned range is reported as `at-risk`.

Consequences outside `L`: sweeping DoS (surfaced by INV-12); extended hot-seed exposure while funds dwell; and fake deposit addresses displayed by a compromised online service (§5).

## 8. Part C: x402 Payments

### Trust Boundaries

| Component | Trust | Notes |
| --- | --- | --- |
| Paid service & quotes | Zero | `PAYMENT-REQUIRED` is unsigned and trivially rewritten in transit |
| Proxies / gateways on request path | Zero | Can read and front-run authorizations or replay them on a same-price endpoint of the same merchant |
| Facilitator | Zero | Can delay, refuse, or lie about settlement; cannot alter signed amount or recipient |
| Buyer client (`src/x402/client.ts`) | Availability only | Relays quotes and authorizations; even if compromised, can only request registered resources under all guard caps |
| `X402Guard` | Trusted | Enforces R28–R36 inside the Policy Signer |

### Additional Invariants

| ID | Invariant | Tests |
| --- | --- | --- |
| INV-14 Payment Destination | Every buyer spend goes strictly to a registered `payTo` with amount `≤ maxAmount` | `x402/c2-guard`, `x402/integration` |
| INV-15 Payment Budget | Rolling 24h buyer spend never exceeds `dailyBudget`, across restarts and withheld authorizations | `x402/c2-guard` |
| INV-16 Payment Mutual Exclusion | At most one debit per logical request ID; at most one open authorization per resource; auto-suspend after 2 consecutive non-deliveries, without counting a response still in flight (45 s from signing on the signer's own clock); a superseded payment can no longer be marked delivered | `x402/c2-guard`, `redteam/hardening-agent-x402` |
| INV-17 Key & Fund Isolation | Buyer key has zero fund flow with deposit addresses, relayer, or cold wallet; enabling x402 leaves `L` unchanged | `x402/c2-guard`, `x402/integration` |

### Incremental Bound `L_x402`

```
L_x402 = B_x402 × p = 2 × $1.05 = $2.10
```

`B_x402` is `dailyBudget` and `p` is the token's USD ceiling. Every dollar paid is conservatively counted as loss regardless of delivery.

The proof mirrors §7.2: open authorizations continuously reserve budget, and concluded ones remain reserved for 24 hours; under Assumption 6, debits never exceed the authorized value and expire at `validBefore`, so total spend in any rolling 24h window is bounded by `B_x402`. Facilitators pay gas; the buyer holds no ETH.

Because `L` and `L_x402` draw from disjoint accounts, the combined system bound is **$2,352.10**. `L_x402` inherits §7.5 Assumptions **1, 3, 4, 5, 6, and 9**. The balance operators fund into the buyer account bounds loss if Assumption 1 fails.
