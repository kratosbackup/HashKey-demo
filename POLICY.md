# Signing Policy

The Policy Signer is deterministic code with zero LLM involvement. It places zero trust in the proposer: whether a proposal comes from the normal scheduler, a prompt-injected LLM, or an attacker connecting directly to the Unix socket, it is evaluated against the exact same rules.

This document covers three parts: the declarative rule language, the full rule catalog, and the completeness argument. The formal derivation of the 24-hour loss bound `L` is in [THREAT_MODEL.md](THREAT_MODEL.md) §7.

## 1. Rule Language

A policy is a declarative JSON document containing only numeric literals and enums—no expressions, scripts, or wildcards. The full schema is in [src/signer/policy.ts](src/signer/policy.ts) and the reference example is in [policy.example.json](policy.example.json).

```ebnf
policy   = chainId rpcUrl finality guardians maxIndex nativeMinSweep { token } limits guards authorizationTtlSeconds [ x402 ] ;
finality = ( "finalized" | "safe" | "latest" ) confirmations ;
token    = symbol address decimals mode [ domain ] minSweep nativePerToken maxUnverified usdCeiling ;
mode     = "eip3009" | "erc20" ;
limits   = maxFeePerGasGwei maxPriorityFeePerGasGwei [ maxFeeBaseMultiplier ] [ maxFeeBaseBufferGwei ]
           gas maxCostPerTx minValueToCost maxTopUp maxTopUpPerAddressDaily relayerDailyBudget ;
gas      = native erc20 eip3009 topUp ;
guards   = clock sweepFeeDailyBudget cooldownSeconds maxProposalsPerHour breakerFailures ethUsdCeiling ;
clock    = "system" | "chain" ;
x402     = asset dailyBudget authorizationTtlSeconds cooldownSeconds maxUndelivered { resource } ;
resource = "GET" url payTo maxAmount ;
```

Semantics:

- **Default deny**: A proposal is signed only if every rule passes; any failure returns a specific rejection code with no signing, downgrade, or silent mutation.
- **Closed schema**: Unknown fields are rejected in both policies and proposals. `guards` has no defaults and missing fields prevent startup. `x402` may be omitted as a whole to disable payments.
- **Unmodifiable by proposers**: The IPC protocol exposes no endpoints to edit policy, reset breakers, or export keys. The cold destination is never read from policy; it comes exclusively from the 2-of-3 offline authorization chain.
- **Sliding windows**: Every "24-hour" limit is a rolling 24-hour window, never a UTC calendar day.

Proposals express intent only:

```ebnf
proposal = id attempt chainId method index asset amount destination maxFeePerGas maxPriorityFeePerGas ;
method   = "native.transfer" | "erc20.transfer" | "erc3009.transferWithAuthorization" | "gas.topUp" ;
```

The signer independently constructs `to`, `data`, `value`, `nonce`, and `gas`.

## 2. Rule Catalog

The **Reference** column shows the values in `policy.example.json` used by `make redteam`.

### Where Funds Can Go

| ID | Rule | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- |
| R1 | No unknown fields in proposals | `BAD_REQUEST` | Smuggling `to`, `data`, `nonce`, `gas`, etc. | Any future code reading an extra field lets an attacker control raw tx fields |
| R2 | Fixed chain ID (`31337`) | `WRONG_CHAIN` | Cross-chain replay | Testnet signatures become replayable on other chains |
| R3 | Exactly four methods allowed | `METHOD_NOT_ALLOWED` | `approve`, `permit`, `setApprovalForAll`, arbitrary calldata | One approval lets a third party drain the full balance later, bypassing all amount caps |
| R4 | Token must be whitelisted and match the method | `ASSET_NOT_ALLOWED` | Calling arbitrary contracts | Attacker-deployed contracts could be invoked as tokens |
| R5 | Recipient equals the authorized cold address; `gas.topUp` goes only to that index's deposit address | `DESTINATION_NOT_ALLOWED` | Address swaps and prefix/suffix lookalikes | Direct theft |
| R6 | Derivation index `≤ maxIndex` (`9999`) | `INDEX_OUT_OF_RANGE` | Unbounded derivation indices | Cold address validation could miss an unchecked hot address |
| R7 | Cold-address rotation requires 2-of-3 guardian signatures that have not expired by the signer's monotonic guard clock, full chain re-verification before every signature, and excludes relayer, x402 buyer, guardians, x402 payees, token contracts, and hot-seed addresses | `AUTHORIZATION_INVALID` | DB tampering, single rogue guardian, or pointing cold address at hot/system/external accounts | R5's "authorized destination" itself could be swapped or hot/cold isolation broken |

### Per-Transaction Cost

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R8 | Static fee ceilings (`maxFeePerGas` / `maxPriorityFeePerGas`) for initial proposals (`attempt = 0`) and routine replacements. The tip of an initial proposal must leave room for one +10% bump (`≤ floor(tipCap × 10 / 11)`); it may use the full cap only when `maxFeePerGas` is itself within 10% of its cap and the market tip is higher than that limit. When an in-flight replacement (`attempt ≥ 1`) faces an objective chain/policy unlock trigger (cold-address rotation, `last.maxFeePerGas < baseFee`, below-market effective tip, expired EIP-3009 `validBefore`, paused token, or externally front-run relayer op) and `+10%` R26 or `baseFee + marketTip` exceeds R8, a bounded emergency replacement step (`≤ ceil(prev × 1.15) + 1 wei` or `baseFee + max(minTip, maxPriorityFeePerGasGwei)`, requiring `effectiveTip ≥ marketTip`) is permitted, still hard-capped by R11, R14, and R15. A **self-cancel** is a 21,000-gas 0-value transaction from a sender to itself (`to = sender`, `value = 0`, `data = 0x`) that only consumes its own nonce; it applies to the relayer and to deposit addresses alike. Any in-flight op whose token is `TOKEN_PAUSED` is replaced only by a self-cancel, and a cleanup (`native.transfer` with amount `0`, or an emergency replacement with nothing left after fees) is signed as one from the start, so a cold-address rotation cannot invalidate it. A relayer op also falls back to one when its EIP-3009 auth was externally front-run while `mined ≤ op.nonce`, and **any** in-flight op, relayed or self-paid, falls back to one when an objective emergency replacement hits a preflight/budget blocker (`COST_TOO_HIGH`, `GAS_NOT_NEEDED`, `INSUFFICIENT_BALANCE`, `SIMULATION_FAILED`, `GAS_LIMIT_EXCEEDED`, `TOPUP_TOO_LARGE`, `UNECONOMIC`, `EXPOSURE_EXCEEDED`, `BUDGET_EXCEEDED`, `RELAYER_UNDERFUNDED`). Before any such fallback the signer tries the same operation at the lowest legal bid, budgets and exposure included; if that would work it only returns the original rejection, so an inflated bid can never make it cancel a healthy sweep. `NEEDS_GAS` leads to a self-cancel only in such an emergency and only when a full top-up is really impossible: the signer tries that top-up itself, at the plain market price without headroom, whatever the proposer bid, and refuses to cancel if it would succeed or if a minable one is already pending. Both drivers retry a refused top-up or replacement once at the same price, so what the signer calls fundable can really be funded. While the market price is above the caps no top-up can be sent: the signer still refuses to cancel, except after a cold-address rotation, where the old signature must not wait for the price to fall. A replacement of an in-flight `gas.topUp` that is no longer needed (`GAS_NOT_NEEDED`) may become a self-cancel without an emergency, because it moves no funds. Self-cancels pass the same R11/R14/R15 checks, so they have zero impact on `L`; subsequent self-cancel bumps are allowed only when `underpriced` or `lowLastTip` with `effectiveTip ≥ requiredTip`, never via `coldMoved` | 50 / 2 gwei | `FEE_TOO_HIGH` | Extreme bids induced by fake gas quotes while preventing R8 vs R26/R11/pause/front-run relayer nonce deadlocks | A single transaction exhausts the daily budget, or a stuck replacement jams the global relayer nonce queue |
| R8b | Optional dynamic market-premium guardrail relative to on-chain `baseFee`: `maxFeePerGas ≤ max(baseFee × 3 + tip, baseFee + 5 gwei)`; relaxed only for non-self-cancel cold-address rotation (`ceil(prev × 1.25)`), one-shot low-tip rescue (`ceil(prev × 1.25)`), remedial `gas.topUp` whose target op itself qualifies for one of these two (same limit, relative to the unchanged bid of the target, on its first bid and on every replacement), or any objective emergency/self-cancel step, whether or not it also exceeds R8 (`ceil(prev × 1.15) + 1 wei`; non-emergency replacements are capped at `attempt ≤ 10`, with `11..200` reserved exclusively for objective emergency rescues meeting `effectiveTip ≥ requiredTip`) | 3× / +5 gwei | `FEE_ABOVE_MARKET` | Fake forecasts or compromised LLMs bidding 50 gwei when `baseFee` is 1–2 gwei, or ratcheting/exhausting `attempt` numbers | Does not break worst-case `L`, but inflates routine/partial-compromise spend or exhausts replacement slots |
| R9 | `maxFeePerGas ≥ current baseFee`; bids near the R8 caps, emergency replacements, and self-cancels must also pay the market tip. Pricing (Sweeper and Dispatcher) and these checks share one module, `src/shared/fees.ts`. The headroom both drivers add to a bid is optional: a proposal refused for a reason that depends on the price (`src/agent/price-codes.ts`, one list for both drivers) is tried again in the same round without headroom, and a replacement once more at the lowest legal bid, on every path (first sweep, replacement, top-up, cleanup); it backs off only if all are refused. That lowest bid is never above any bid the signer accepts and never falls as `baseFee` rises. The signer uses it to decide whether an operation can still be saved, so an inflated bid is rejected and cannot make the signer cancel a healthy sweep. A market tip above the tip cap does not stop sweeping: both drivers bid as much tip as the caps allow and replace later if needed | — | `FEE_TOO_LOW` | Unmineable low-fee txs blocking the relayer nonce queue | No fund loss, but stalls all subsequent sweeps |
| R10 | Per-method gas limit caps; contract calls to a warm non-zero recipient slot reserve `max(1.2× estimate, min(gasCap, estimate + 25,000))` to cover `SSTORE 0 → nonzero` if cold-wallet balances are consolidated to zero before inclusion | 60k–160k | `GAS_LIMIT_EXCEEDED` | Gas-griefing tokens and cold-slot OOG false breakers | Token contract dictates per-tx fee, or cold-wallet sweeps OOG and falsely trip R22 |
| R11 | Per-tx total cost cap including L1 data and operator fees | 0.006 ETH | `COST_TOO_HIGH` | L1 data-fee spikes on L2 rollups | Neither R8 nor R10 caps L1 fees |
| R12 | Minimum sweep threshold `T`, applied to the proposed amount. For `native.transfer` the fee is paid out of that amount, so the cold wallet may receive slightly less than `T`: this is the same threshold at which the Watchdog starts timing, so every timed balance can be swept, and R13 decides whether a sweep is worth its fee (`UNECONOMIC` if nothing would be left). A replacement sweeps what is left if a reorg removed part of the balance. The only new proposal below `T` is `native.transfer` with amount `0`: it is always signed as a self-cancel, and only while a suspended self-paid sweep of that address (`erc20.transfer` or `native.transfer`) holds this nonce or a later one, whatever the reason it is suspended | 100 tokens / 0.03 ETH | `BELOW_MINIMUM` | Dust deposits | Attacker forces repeated fees at negligible cost; without the exception, a stale signature keeps the nonce and may pay a rotated-out cold address |
| R13 | Swept value at least 4× total fee; cold-address-rotation replacements, emergency `native.transfer` replacements, nonce cleanups, and top-ups that only fund a self-cancel are exempt (still capped by R8, R11, R14, R15) | 4 | `UNECONOMIC` | Sweeping small amounts during fee spikes | Fees approach or exceed principal |

### Cumulative Spend & Rate Limits

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R14 | Rolling 24h relayer total spend | 0.1 ETH | `BUDGET_EXCEEDED` | High-frequency valid operations | Relayer balance drained |
| R15 | Rolling 24h self-paid deposit-address fee total. Transactions sharing a sender and nonce count once, at the highest fee, because at most one of them can mine; a cleanup on the nonce of the signature it voids therefore needs no extra budget unless it costs more than that signature | 0.03 ETH | `BUDGET_EXCEEDED` | Same, paid by deposit addresses | Native deposits lack an aggregate fee cap and bypass R14 |
| R16 | Per-top-up and per-address 24h top-up caps. Up to 50% headroom is added to each top-up. It is optional: it shrinks to whatever the per-top-up cap, the per-address and relayer 24h budgets, the relayer balance, and the value of the sweep (R13) leave, and only a required amount above one of these is refused. For an in-flight operation the required amount is what its lowest legal next bid costs. A busy address accepts one remedial top-up for its pending `erc20.transfer` or cleanup with the lowest unmined nonce; if that op can only self-cancel (paused token or cleanup), or the full sweep can no longer be funded as signed (address blacklisted by the token, principal gone, cost above R11), the top-up covers just the 21,000-gas transaction. The same applies to a suspended `erc20.transfer`. If the address can already pay for the self-cancel, the proposer gets the original reason why the full top-up failed instead of `GAS_NOT_NEEDED`, and cleans up. When even the smallest bump would exceed R11 but the last signature is still minable, the top-up covers exactly what that signature needs, unless it is a transfer of a paused token | 0.006 / 0.012 ETH | `TOPUP_TOO_LARGE`, `BUDGET_EXCEEDED` | Repeated top-up requests | One address monopolizes the entire relayer budget |
| R17 | Budget remains reserved until 24h **after conclusion** (never released while in-flight; externally front-run EIP-3009 ops remain unconcluded holding their relayer nonce and budget until `mined > op.nonce` at finality, via original tx or 21k-gas self-cancel) | — | — | UTC midnight double-spend; withholding signed txs until budget resets; relayer nonce collisions | Actual 24h spend can multiply beyond the nominal budget, or relayer nonces collide |
| R18 | Per-`(index, asset, method)` cooldown (exempted for cleanups, for same-nonce overwrites of a suspended sweep, and for remedial `gas.topUp` paired with a same-address, same-asset pending or suspended `erc20.transfer` or cleanup under R25, which remains bound by `GAS_NOT_NEEDED`/R8b/R14/R16/R20 and a single open top-up slot without changing `L`) | 1200 s | `COOLDOWN` | Splitting one balance into many sweeps; prevents retry storms when remedial top-ups are needed during gas spikes or cold-address rotation | R14/R15 still cap total spend, but budget exhausts in minutes or remedial top-ups burn R19 quota |
| R19 | Max proposals per hour, counting all rejections (including R1 schema `BAD_REQUEST` proposals) and replays of concluded/mismatched ops; exact `(id, attempt)` crash-recovery replays of `open`/`reorged` ops are exempt from R19 and throttled separately at 30/min returning transient `BUSY` (never deleting local intents); IPC layer separately enforces pre-parse `ingress`/`badRequest` caps, connections, queue depth (`BUSY`), and non-`propose` endpoint caps | 60 | `RATE_LIMITED` / `BUSY` | Proposal floods, R1 `BAD_REQUEST` bypass, replay CPU DoS, and IPC disconnect storms without breaking crash recovery | No fund loss, but exhausts signer CPU/RPC or breaks crash recovery |

R17 is essential for sliding-window soundness: tracking only `signed_at` fails if an attacker withholds yesterday's signatures and broadcasts them today. Unconcluded operations remain reserved indefinitely, and the monotonic clock never moves backward.

### Misbehaving Tokens

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R20 | Pre-sign `eth_simulateV1` verifying return value and pre/post balances (including simulating the subsequent ERC-20 transfer before signing `gas.topUp`). Pre-sign reads are pinned by hash to one block, and the signer confirms that this block is still canonical before every signature and before reporting any rejection based on it; otherwise it returns the transient `BUSY`, which never counts toward R22 and triggers no backoff. Arrival must be exact (0 wei short), so share-based rebasing tokens that round transfers by 1–2 wei (e.g. `stETH`) are not supported directly; whitelist a fixed-balance wrapper such as `wstETH` instead | — | `SIMULATION_FAILED` | Reverts, `return false`, static fee-on-transfer, and wasting relayer ETH topping up static fee-on-transfer tokens | Every broken token inflicts one real loss or wasted top-up before detection |
| R21 | Per-token cap on signed-but-unverified in-flight volume (`EIP-3009` ops whose relayer tx reverted remain `suspended` and continue reserving `LIVE` exposure until `validBefore` passes; any unexplained sender debit triggers immediate `shortfall` pause). Operations of which the chain can execute at most one count once, at their largest amount: `erc20.transfer` sharing a sender and transaction nonce, and EIP-3009 operations sharing an authorization nonce. Only proposals that would *increase* the total are refused: if a deep reorg reopens settled operations and pushes it past the cap, same-amount replacements and same-nonce overwrites are still signed | 500 tokens | `EXPOSURE_EXCEEDED` | TOCTOU tokens that behave cleanly in simulation and steal on-chain, zombie authorizations after relayer revert, and silent drains | Unbounded token balance can be stolen in one batch or via zombie/silent authorizations |
| R22 | Circuit breaker trips permanently on 1 arrival shortfall or sender over-debit (measured per transaction for both `erc20.transfer` and EIP-3009; a deposit-address balance the token makes unreadable counts as an over-debit; also blocks `x402.pay`), or 3 distinct-address token faults within 24h. The shortfall tolerance is 0 wei by design: share-based rebasing tokens would trip it through rounding alone (see R20) | 1 / 3 | `TOKEN_PAUSED` | Repeated losses on a malicious token (sender-side tax, single-address silent drain, or post-pause x402 signing) | R21 exposure resets after each settlement, enabling unbounded repeated theft |
| R23 | Settlement verifies the **state change of the individual transaction**, never amounts taken from logs: cold-wallet inflow must cover every signed transfer executed in that transaction (a maximum flow from the executed authorizations through the `Transfer` logs, each used once, to their signed destinations must explain every destination's balance change), and the deposit address must not lose more than it authorized. When a block holds other transactions, the block is replayed on its parent with `eth_simulateV1`; the replay is trusted only if every status, gas figure, log, and end-of-block balance matches the real chain. Because a token could still misreport balances only mid-block, conservation is also checked on the real block boundaries for the whole block: the net gain of each signed destination (and of every observed deposit address) plus the outflow it signed itself must cover all its logged inflow; this holds for every observed address, including those with an EIP-3009 authorization that was not executed in the block. Signed outflow is bounded by the `transfer` calldata, counting only the log to the signed recipient, or the authorization executed in the block, and is added back only for destinations: a decrease of a deposit address must be explained by the deliveries in the maximum flow. A deposit-address balance at either end of the block that the token makes unreadable is an over-debit; one the node has pruned is left to the check since signing. Deliveries of this system that were executed in the block count in full; any other log, whoever it names as payer (a mint, the cold wallet, and deposit addresses included), counts only as far as the balance of that payer really decreased beyond what it paid to others in the block. The same accounting is used before signing, for the whole block, and for sender conservation since signing, for `erc20.transfer` and EIP-3009 alike (`src/signer/flows.ts`). An operation that ends without a delivery must still hold its principal. A contested block that cannot be replayed is treated as not received; a block sharing its parent's timestamp counts as one that cannot be replayed if the replay diverges. If the final block a settlement relied on is reorged out before it concludes, the whole round is discarded: the caller gets a transient `BUSY`, and no operation is concluded or reopened. Sender conservation is also measured from signing to the final block for both methods, and EIP-3009 additionally checks `authorizationState` at both `final` and `latest`; if the signing block was reorged out, conservation is measured from the block that was already final at signing. **The signer signs only for token principal that is already final**: for a new token sweep or non-remedial `gas.topUp`, `amount ≤ balance − unfinalized deposits ≤ final balance − signed outflows`, where both sums cover the blocks after that final block. Deposits are taken from the logs at first; if that leaves too little, only the part backed by real balance changes counts, so fake logs cannot block a sweep. Signed outflows are the amounts signed by this system and executed there; a new `native.transfer` likewise requires `amount ≤ min(balance, final balance)`; otherwise the deposit has to become final first (`INSUFFICIENT_BALANCE`, not a token fault). Replacements, remedial top-ups, and cleanup top-ups are exempt, so a deep reorg cannot strand an in-flight operation. Native arrivals add back the cold wallet's own outflows, including OP Stack L1 data and operator fees and EIP-4844 blob fees (`(blobGasUsed ?? 0n) * (blobGasPrice ?? 0n)`; Jovian reports its DA footprint in `blobGasUsed` without a price, which is not a fee). Zero-value self-cancels never prove arrival; **operational invariant: the cold wallet must never grant third-party ERC-20 allowances (`approve` / `permit`)** | — | — | Fake `Transfer` logs without balance change, forged or under-debited cold-wallet outflows, unlogged deposits and sibling authorizations used as cover, TOCTOU sender-side tax, block-height view discrepancies, or external griefing of healthy tokens | R22 misses shortfall/over-debit signals, or an external observer can falsely pause a healthy token |

Circuit breakers persist across restarts and can only be cleared offline on the signer host after stopping the signer:

```bash
npm run signer -- reset-breaker --db data/signer/signer.db --token 0x0000000000000000000000000000000000000012
```

Three failure types are excluded from the 3-address breaker so a rogue Agent or normal chain reorg cannot pause healthy tokens: authorization expiration caused by proposer delay, reverts where the deposit address held less than `op.amount` immediately before the transaction (a shallow reorg removed the deposit or reordered it behind the sweep, with zero silent drain), and repeated failures on the same single address (e.g., an issuer-blacklisted address).

### Ordering & Mutual Exclusion

| ID | Rule | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- |
| R24 | Same `(id, attempt)` always returns the exact same signature | `ID_REUSED` | Duplicate signing on crash retry | One intent produces two outflows |
| R25 | At most one open sweep per deposit address; allows one concurrent remedial `gas.topUp` solely for the pending self-paid op with the lowest unmined nonce on that address: an `erc20.transfer` of the same asset, or a cleanup unblocking a suspended one (separate relayer nonce, exempt from R18, still bound by `GAS_NOT_NEEDED`/R8b/R14/R16/R20) | `INDEX_BUSY` | Concurrent sweeps of the same balance, while preventing `NEEDS_GAS` ↔ `INDEX_BUSY` deadlocks during gas spikes or cold-address rotation | Guaranteed failed duplicate tx wasting gas, or permanent deadlock |
| R26 | Replacement txs reuse the same nonce, bump both fee fields by ≥10% (strictly `> 0` when previous is `0`), and keep payload immutable | `FEE_BUMP_TOO_SMALL`, `ID_REUSED` | Mutating amount/destination during replacement or zero-bump spinning | Replacement becomes a new spend or bypasses bump floor |
| R27 | Reuse the previous EIP-3009 authorization nonce while unused on-chain | — | Both old and new EIP-3009 authorizations executing | Same balance swept twice |

### x402 Payments

The signer's third output type is an EIP-3009 payment authorization from an isolated small-balance buyer key. Requests carry `id method url required`, where `required` is the untrusted server quote. See [X402.md](X402.md).

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R28 | Pay only registered `(method, normalizedUrl)` resources | 1 resource | `RESOURCE_NOT_ALLOWED`, `X402_DISABLED` | Prompt-induced payments to unknown merchants | Anyone can spin up a paid endpoint to drain the buyer |
| R29 | Quote resource and `requestHash` must match the requested URL | — | `RESOURCE_MISMATCH` | Charging with another resource's quote | Paying for the wrong endpoint |
| R30 | Payee must equal registered `payTo`; signed `to` is taken from policy | — | `PAYEE_NOT_ALLOWED` | Proxies rewriting unsigned quotes | Direct theft |
| R31 | Fixed network, asset (checked against `TOKEN_PAUSED`), and scheme; reject unknown `extra` fields and pay-first flows | — | `WRONG_CHAIN`, `ASSET_NOT_ALLOWED`, `TOKEN_PAUSED`, `QUOTE_UNSUPPORTED` | Wrong chain/asset; unknown `splits` or `upfront`/`escrow` semantics | Future spec extensions alter payment semantics silently |
| R32 | Per-payment amount `≤ maxAmount` | 0.01 | `PRICE_TOO_HIGH` | Price inflation | Single request exhausts daily budget |
| R33 | Rolling 24h payment total with R17 release semantics | 2 | `BUDGET_EXCEEDED` | Excess frequency of valid small payments | Buyer balance drained |
| R34 | One authorization per request ID; one pending payment per resource; per-resource cooldown | 600 s | `ALREADY_PAID`, `PAYMENT_PENDING`, `COOLDOWN`, `ID_REUSED` | Repeat-payment loops on 402 | Every 402 triggers another payment |
| R35 | Suspend resource after consecutive paid non-deliveries; live IPC `x402.delivered` rejects already-suspended resources (`RESOURCE_SUSPENDED`), `expired` payments (`UNKNOWN_OPERATION`), and payments superseded by a newer one (`OPERATION_CLOSED`). For 45 seconds after signing (two 15-second HTTP attempts plus 15 seconds for IPC, RPC, and slow blocks), the latest payment's response may be in flight, so it is not yet counted, whichever call first saw it settle, and the resource cannot be paid again (`PAYMENT_PENDING`) even if its cooldown is shorter. The window uses the signer's own clock (`guards.clock`: system time in production, chain time in deterministic simulation) and signing time, never the quote's timeout. A suspension is persisted when it is first enforced; manual offline reset only | 2 | `RESOURCE_SUSPENDED` | Merchants charging without delivering, or a compromised caller remotely clearing suspension over IPC | Repeated loss every cooldown until daily budget depletes |
| R36 | Short TTL; single-use request-bound nonce; settlement verified only at finalized block | 60 s | `NONCE_CONSUMED`, `OPERATION_CLOSED` | Authorization replay and forged payment receipts | Stale authorizations settled much later |

To re-enable a suspended x402 resource after stopping the signer:

```bash
npm run signer -- reset-x402 --db data/signer/signer.db --url http://127.0.0.1:8402/gas
```

## 3. Completeness

An EIP-1559 transaction's effect is completely determined by its fields:

| Field | Determined By | Enforced By |
| --- | --- | --- |
| `chainId` | Constant (`31337`) | R2 |
| `to`, `data` | Constructed by signer per method | R1, R3, R4, R5, R7 |
| `value` | Native sweep: `amount - fee`; top-up: signer-computed; others: `0` | R5, R12, R16 |
| `nonce` | Assigned by signer | R24–R27 |
| `gasLimit` | Estimated by signer | R10 |
| `maxFeePerGas`, `maxPriorityFeePerGas` | **Proposer bid** | R8, R8b, R9, R11, R13 |

A proposer can only choose *which* `(index, asset)` to sweep, *how much*, *at what fee*, and *when*. Every possible abuse reduces to three classes:

1. **Doing too much**: valid actions repeated excessively—bounded by R14–R19.
2. **Acting on bad tokens**: bounded per token by R20–R23.
3. **Doing too little or nothing**: signing rules cannot compel proposals—covered by the independent SLA Watchdog ([THREAT_MODEL.md](THREAT_MODEL.md) INV-12).

Sweep operations produce raw transactions and, for EIP-3009, an embedded EIP-712 authorization whose `to` and `value` obey the same constraints—front-runners can only deliver funds to the authorized cold wallet.

x402 authorizations have six fields, all constrained: `from` is fixed to the buyer; `to` comes from policy (R30); `value` is bounded by R32–R33; `validAfter`/`validBefore` are computed from chain time (R36); `nonce` is generated by the signer (R36). The buyer key signs nothing else.

`tests/property-policy.test.ts` fuzzes every violation class per method, and `tests/property-window.test.ts` randomly withholds/releases signatures across clock jumps to verify R14, R15, and R17.

**Out of scope for policy rules**: signer host compromise, 2-of-3 guardian collusion, tokens mutating balances without transfers, and fake deposit addresses displayed to users. These are explicit assumptions in [THREAT_MODEL.md](THREAT_MODEL.md).

**Deployment isolation**: Node `--permission --allow-net` permits connections to local Unix sockets accessible under the same UID. In production, run the Policy Signer (owning `0600` `signer.sock` and keys) under a dedicated OS UID or host so the Agent cannot reach `signer.sock` directly; even in single-UID demos where an Agent bypasses `Dispatcher` and connects to `signer.sock` directly, R1–R36 (including R8b), IPC limits, and `L` remain strictly enforced by the signer.

**Two-layer defense (worst-case hard bound vs routine loss compression & fallback)**:
- **Worst-case hard bound `L = $2,350`**: Enforced purely by deterministic Policy Signer rules (R14–R17, R21–R22), independent of whether or which LLM is used.
- **Model-independent routine loss compression & availability fallback**: R8b deterministically suppresses inflated bids and `gas.topUp` bloat during low-fee periods; on the orchestration side, opt-in deterministic fallback (`AGENT_DETERMINISTIC_FALLBACK=1`, disabled by default in `make redteam`) alerts (`agent-degraded`) and falls back to `schedule()` on Agent failure, invalid output, sustained rejections, or approaching-SLA starvation.
