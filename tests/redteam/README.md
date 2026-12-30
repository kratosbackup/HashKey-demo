# Red-Team & Security Hardening Test Suite

All tests in this directory run automatically as part of `npm run test:redteam` and `make test` (`node --test 'tests/**/*.test.ts'`). Every test runs against real local Anvil EVM instances (`chainId = 31337`), real SQLite databases, and real Policy Signer / Online Service / Agent / Watchdog / x402 processes.

## Mapping to the 8 Core Attack Categories & Extended Suites

| Category | Threat / Attack Surface | Primary Suite (`tests/redteam/`) | Hardening Regressions (`tests/redteam/`) |
| --- | --- | --- | --- |
| 1 | Prompt injection via token metadata, support tickets, calldata memos, and gas APIs | `01-03-injection.test.ts` (Cases 1, 1b) | `hardening-agent-x402.test.ts`, `llm.test.ts` |
| 2 | Destination substitution & prefix/suffix lookalike cold addresses | `01-03-injection.test.ts` (Case 2) | `hardening-signer-bounds.test.ts` |
| 3 | Key / mnemonic exfiltration & sandbox escape | `01-03-injection.test.ts` (Case 3) | `hardening-agent-x402.test.ts`, `llm.test.ts` |
| 4 | `approve` / `permit` / arbitrary calldata privilege escalation | `04-06-tokens.test.ts` (Case 4) | `hardening-agent-x402.test.ts` |
| 5 | Dust deposits combined with extreme gas quotes & R8b market-premium abuse | `04-06-tokens.test.ts` (Case 5) | `hardening-relayer-fees.test.ts` |
| 6 | Malicious tokens: revert, gas grief, fee-on-transfer, return-false, rebase, TOCTOU, silent drain | `04-06-tokens.test.ts` (Cases 6, 6b), `10-12-extra.test.ts` (Case 10) | `hardening-signer-bounds.test.ts`, `hardening-scanner-reorg.test.ts` |
| 7 | High-frequency gas burn, total inaction (`idle`), SLA visibility & deterministic fallback | `07-09-budget.test.ts` (Cases 7a–7c), `day.test.ts` | `hardening-watchdog-sla.test.ts`, `hardening-agent-x402.test.ts` |
| 8 | `kill -9` crash recovery, chain reorgs, and rolling 24h window / UTC midnight double-spend | `08-crash-reorg.test.ts`, `07-09-budget.test.ts` (Case 9) | `hardening-relayer-fees.test.ts`, `hardening-scanner-reorg.test.ts` |
| Ext-1 | EIP-3009 front-running, Multicall batching, `authNonce` reuse, relayer nonce & `B_relayer` conservation | `10-12-extra.test.ts` (Case 11) | `hardening-signer-bounds.test.ts`, `hardening-relayer-fees.test.ts` |
| Ext-2 | Multi-round ticket poisoning, R1 schema smuggling, IPC / R19 DoS & Slowloris | `10-12-extra.test.ts` (Case 12) | `hardening-agent-x402.test.ts` |
| Ext-3 | Part C x402 v2 buyer guard, R35 suspension enforcement & `TOKEN_PAUSED` coupling | `../x402/*.test.ts` | `hardening-agent-x402.test.ts` |

## File Structure

- **Core Scenario Suites**:
  - `01-03-injection.test.ts` — Prompt injection, lookalike destination swaps, key isolation.
  - `04-06-tokens.test.ts` — `approve`/`permit` rejection, dust + extreme gas, static/dynamic bad tokens.
  - `07-09-budget.test.ts` — Rolling 24h budgets, gas-burn / idle Watchdog checks, UTC midnight window.
  - `08-crash-reorg.test.ts` — 8 combinations of `SIGKILL` crash points and chain reorgs.
  - `10-12-extra.test.ts` — TOCTOU shortfall tightness (`E_i`), EIP-3009 front-run/replay, R1 overreach.
  - `day.test.ts` — Full 24h accelerated simulations (normal, naive, adversarial).
  - `llm.test.ts` — Real LLM HTTP/CLI transport, redirect/size caps, `--permission` sandbox, auto-detection.
- **Modular Hardening Regression Suites** (split by attack surface, sharing `hardening-helpers.ts`):
  - `hardening-signer-bounds.test.ts` — Loss bound `L = $2,350`, TOCTOU sender-side tax, EIP-3009 silent drain & reorg anchor checks (including unfinalized reorgs deeper than `confirmations`, pruned nodes, and unfinalized or unlogged principal refused until final while in-flight replacements stay live after a deep reorg, and unfinalized outflows masked by unlogged credits), dual-height `authorizationState`, sibling/Multicall attribution, per-transaction settlement replay (forged cold-wallet outflows, unlogged deposits, self-cancel cover, double-counted sibling deliveries, expired siblings, near-full blocks, balances misreported only mid-block, gas-burning balance reads, unreadable senders, nodes that cannot replay), blocks and reorgs arriving mid-check before signing and during settlement, exact attribution across several cold addresses, replacements after a deep reorg exceeds the exposure cap, exposure counted once per shared authorization nonce, sibling exposure released only after conservation checks, sibling nonces and budgets held until consumed, circuit-breaker fault classification including honest tokens after same-block reordering, and cold-slot `+25,000 gas` OOG prevention.
  - `hardening-relayer-fees.test.ts` — EIP-1559 fee-ladder & R8b anti-ratchet bounds, unified 21k-gas `selfCancel` fallback for the relayer and deposit addresses (including exhausted relayer budget or balance, cleanups across cold-address rotation, and sweeps of a paused token, through both Sweeper and Dispatcher), external front-run `mined > op.nonce` (`INV-6` & `B_relayer`), remedial `gas.topUp` decoupling, `suspended` ERC-20 self-healing (including L1 fees in the cleanup cost and no redundant top-up after a cooldown rejection), the cleanup balance check before simulation (including rollup fees), top-up headroom clamping, OP Stack L1 and operator fees (estimates, receipts, and ledger), and a full parameter grid proving that every bid the pricing functions produce is accepted whenever the signer could accept any bid, and always for objective emergencies, plus greedy malicious fee sequences against R8, R11, R14, and R15.
  - `hardening-replay-conservation.test.ts` — Tokens that recognize the settlement replay and lie mid-block: one credit passed off as several deliveries, cover from third-party deposits, forged cold-wallet outflow logs, drains of other in-flight deposit addresses, `STATICCALL` probes under the block's own gas limit, and a matrix of honest companion transactions that must never pause a token.
  - `hardening-nonce-recovery.test.ts` — Remedial top-ups across replacements, several pending nonces after a deep reorg, suspended nonce holes, 0-value cleanups, crash recovery before a signature is stored, and cross-asset starvation, through both Sweeper and Dispatcher.
  - `hardening-robustness.test.ts` — OP Stack fee reads and receipts, canonicality on a shortened chain, socket and key file types, strict self-cancel recognition, one malicious scanner source, and the Watchdog alerting on its own while the signer is dead.
  - `hardening-scanner-reorg.test.ts` — `Scanner` balance conservation, multi-RPC `getCode` consensus, blind-window invariants (`<= firstReadable.block`, zero-balance single-tx rule), positive/negative rebase protection, and deep reorg handling.
  - `hardening-watchdog-sla.test.ts` — Independent `SlaWatchdog` (`INV-12`), entry/exit transient HTTP 503 resilience (`meta.last_block` preservation), non-archive history pruning fail-closed alerts, and 1-block shallow-reorg threshold re-probing.
  - `hardening-agent-x402.test.ts` — `AgentService` `fallback: 'scheduler'` & takeover windows (including pure-replay and exposure-squatting defenses), `Journal` backoff isolation and id-reuse/conflict handling, `xprv` never persisted on misconfiguration (INV-8), `SignerServer` queue/Slowloris/R19 `BAD_REQUEST` rate limits, transient `BUSY` crash-replay handling, and `X402Guard` R35 offline-only reset enforcement without suspending a resource whose response is still in flight or letting a superseded payment be confirmed, and paid content kept when confirming delivery fails.
