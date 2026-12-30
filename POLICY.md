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
| R7 | Cold-address rotation requires 2-of-3 guardian signatures, full chain re-verification before every signature, and excludes relayer, x402 buyer, guardians, x402 payees, token contracts, and hot-seed addresses | `AUTHORIZATION_INVALID` | DB tampering, single rogue guardian, or pointing cold address at hot/system/external accounts | R5's "authorized destination" itself could be swapped or hot/cold isolation broken |

### Per-Transaction Cost

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R8 | Static fee ceilings (`maxFeePerGas` / `maxPriorityFeePerGas`) for initial proposals (`attempt = 0`) and routine replacements. When an in-flight replacement (`attempt ≥ 1`) faces an objective chain/policy unlock trigger (cold-address rotation, `last.maxFeePerGas < baseFee`, below-market effective tip, or expired EIP-3009 `validBefore`) and the +10% R26 floor exceeds R8, a bounded emergency replacement step (`≤ ceil(prev × 1.15) + 1 wei`, requiring `effectiveTip ≥ marketTip`) is permitted, still hard-capped by R11 (`maxCostPerTx`), R14 (`relayerDailyBudget`), and R15 (`sweepFeeDailyBudget`). If an emergency EIP-3009 replacement exceeds R11 (`0.006 ETH`), the signer falls back to a 21,000-gas 0-value relayer self-cancel tx (`to = relayer`, `value = 0`, `data = 0x`) on the same relayer nonce (still bound by R11 and R14, zero impact on `L`) | 50 / 2 gwei | `FEE_TOO_HIGH` | Extreme bids induced by fake gas quotes while preventing R8 vs R26/R11 relayer nonce deadlocks | A single transaction exhausts the daily budget, or a stuck replacement jams the global relayer nonce queue |
| R8b | Optional dynamic market-premium guardrail relative to on-chain `baseFee`: `maxFeePerGas ≤ max(baseFee × 3 + tip, baseFee + 5 gwei)`; relaxed only for cold-address rotation (`ceil(prev × 1.25)`), one-shot low-tip rescue (`ceil(prev × 1.25)`), remedial `gas.topUp` paired with an open `erc20.transfer`, or an objective emergency replacement step (`ceil(prev × 1.15) + 1 wei`; non-emergency replacements are capped at `attempt ≤ 10`, with `11..200` reserved exclusively for objective emergency rescues) | 3× / +5 gwei | `FEE_ABOVE_MARKET` | Fake forecasts or compromised LLMs bidding 50 gwei when `baseFee` is 1–2 gwei, or ratcheting/exhausting `attempt` numbers in one round | Does not break worst-case `L`, but inflates routine/partial-compromise spend or exhausts replacement slots |
| R9 | `maxFeePerGas ≥ current baseFee` | — | `FEE_TOO_LOW` | Unmineable low-fee txs blocking the relayer nonce queue | No fund loss, but stalls all subsequent sweeps |
| R10 | Per-method gas limit caps | 60k–160k | `GAS_LIMIT_EXCEEDED` | Gas-griefing tokens | Token contract dictates per-tx fee |
| R11 | Per-tx total cost cap including L1 data fee | 0.006 ETH | `COST_TOO_HIGH` | L1 data-fee spikes on L2 rollups | Neither R8 nor R10 caps L1 fees |
| R12 | Minimum sweep threshold `T` | 100 tokens / 0.03 ETH | `BELOW_MINIMUM` | Dust deposits | Attacker forces repeated fees at negligible cost |
| R13 | Swept value at least 4× total fee | 4 | `UNECONOMIC` | Sweeping small amounts during fee spikes | Fees approach or exceed principal |

### Cumulative Spend & Rate Limits

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R14 | Rolling 24h relayer total spend | 0.1 ETH | `BUDGET_EXCEEDED` | High-frequency valid operations | Relayer balance drained |
| R15 | Rolling 24h self-paid deposit-address fee total | 0.03 ETH | `BUDGET_EXCEEDED` | Same, paid by deposit addresses | Native deposits lack an aggregate fee cap and bypass R14 |
| R16 | Per-top-up and per-address 24h top-up caps | 0.006 / 0.012 ETH | `TOPUP_TOO_LARGE`, `BUDGET_EXCEEDED` | Repeated top-up requests | One address monopolizes the entire relayer budget |
| R17 | Budget remains reserved until 24h **after conclusion** (never released while in-flight) | — | — | UTC midnight double-spend; withholding signed txs until budget resets | Actual 24h spend can multiply beyond the nominal budget |
| R18 | Per-`(index, asset, method)` cooldown (exempted for remedial `gas.topUp` paired with a same-address, same-asset `open erc20.transfer` under R25, which remains bound by `GAS_NOT_NEEDED`/R8b/R14/R16/R20 and a single open top-up slot without changing `L`) | 1200 s | `COOLDOWN` | Splitting one balance into many sweeps; prevents retry storms when remedial top-ups are needed during gas spikes or cold-address rotation | R14/R15 still cap total spend, but budget exhausts in minutes or remedial top-ups burn R19 quota |
| R19 | Max accepted proposals per hour, counting rejections and replays of concluded ops (only exact `(id, attempt)` crash-recovery replays of `open`/`reorged` ops are exempt); IPC layer separately caps connections, queue depth (`BUSY`), and non-`propose` endpoints | 60 | `RATE_LIMITED` / `BUSY` | Proposal floods, replay CPU DoS, and IPC disconnect storms without breaking crash recovery | No fund loss, but exhausts signer CPU/RPC or breaks crash recovery |

R17 is essential for sliding-window soundness: tracking only `signed_at` fails if an attacker withholds yesterday's signatures and broadcasts them today. Unconcluded operations remain reserved indefinitely, and the monotonic clock never moves backward.

### Misbehaving Tokens

| ID | Rule | Reference | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- | --- |
| R20 | Pre-sign `eth_simulateV1` verifying return value and pre/post balances (including simulating the subsequent ERC-20 transfer before signing `gas.topUp`) | — | `SIMULATION_FAILED` | Reverts, `return false`, static fee-on-transfer, and wasting relayer ETH topping up static fee-on-transfer tokens | Every broken token inflicts one real loss or wasted top-up before detection |
| R21 | Per-token cap on signed-but-unverified in-flight volume (`EIP-3009` ops whose relayer tx reverted remain `suspended` and continue reserving `LIVE` exposure until `validBefore` passes; any unexplained sender debit triggers immediate `shortfall` pause) | 500 tokens | `EXPOSURE_EXCEEDED` | TOCTOU tokens that behave cleanly in simulation and steal on-chain, zombie authorizations after relayer revert, and silent drains | Unbounded token balance can be stolen in one batch or via zombie/silent authorizations |
| R22 | Circuit breaker trips permanently on 1 arrival shortfall or sender over-debit (both `erc20.transfer` single-block sender conservation and EIP-3009 sender conservation, also blocking `x402.pay`), or 3 distinct-address token faults within 24h | 1 / 3 | `TOKEN_PAUSED` | Repeated losses on a malicious token (sender-side tax, single-address silent drain, or post-pause x402 signing) | R21 exposure resets after each settlement, enabling unbounded repeated theft |
| R23 | Bilateral settlement verification of actual cold-wallet inflow and deposit-address outflow, never trusting `receipt.status` or logs alone (Multicall-batched EIP-3009 authorizations are attributed independently per op and `(asset, authorizer, authNonce)`); **operational invariant: the cold wallet must never grant third-party ERC-20 allowances (`approve` / `permit`)** | — | — | Fake `Transfer` logs without balance change, TOCTOU sender-side tax, Multicall shortfall masking, or external griefing of healthy tokens | R22 misses shortfall/over-debit signals, or an external observer can falsely pause a healthy token |

Circuit breakers persist across restarts and can only be cleared offline on the signer host after stopping the signer:

```bash
npm run signer -- reset-breaker --db data/signer/signer.db --token 0x0000000000000000000000000000000000000012
```

Two failure types are excluded from the 3-address breaker so a rogue Agent cannot pause healthy tokens: authorization expiration caused by proposer delay, and repeated failures on the same single address (e.g., an issuer-blacklisted address).

### Ordering & Mutual Exclusion

| ID | Rule | Rejection Code | Defends Against | Consequence If Removed |
| --- | --- | --- | --- | --- |
| R24 | Same `(id, attempt)` always returns the exact same signature | `ID_REUSED` | Duplicate signing on crash retry | One intent produces two outflows |
| R25 | At most one open sweep per deposit address; allows one concurrent remedial `gas.topUp` solely for an existing same-address, same-asset `open erc20.transfer` (separate relayer nonce, exempt from R18, still bound by `GAS_NOT_NEEDED`/R8b/R14/R16/R20) | `INDEX_BUSY` | Concurrent sweeps of the same balance, while preventing `NEEDS_GAS` ↔ `INDEX_BUSY` deadlocks during gas spikes or cold-address rotation | Guaranteed failed duplicate tx wasting gas, or permanent deadlock |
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
| R35 | Suspend resource after consecutive paid non-deliveries; manual reset only | 2 | `RESOURCE_SUSPENDED` | Merchants charging without delivering | Repeated loss every cooldown until daily budget depletes |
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
