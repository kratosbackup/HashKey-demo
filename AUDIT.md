# Security Audit Report: EVM HD Wallet Deposit Collector (Part A1)

## Verdict

Commit `37e604a` is **not production-ready** and must not handle real funds. The three most severe issues:

1. **C-01 (Direct irreversible asset loss)**: The online process holds the plaintext mnemonic. Under the baseline threat model, reading server memory or disk immediately exposes all unswept balances, the gas station balance, and all future deposits.
2. **C-02 (Conditional indirect business loss)**: Crediting trusts a single RPC with no balance verification. Forged logs are recorded as `confirmed`; if downstream services credit and allow withdrawals per `37e604a`'s README, maximum loss equals the entire withdrawable balance of the downstream hot wallet.
3. **H-03 (Direct irreversible asset loss under extended deployment assumption)**: The cold address comes solely from an environment variable. Under the extended assumption that an attacker has deployment/config write access (without reading the mnemonic), changing `COLD_ADDRESS` and restarting redirects all newly initiated sweeps (including existing unswept balances) to the attacker's address; already-signed in-flight sweeps still go to the original address.

## Scope

- **Target**: Commit [`37e604a`](https://github.com/kratosbackup/HashKey-demo/tree/37e604ac841b25f7003c99c43afc02d48f7c23f2) (unmodified). Commit `a282221` only added the initial report and PoCs; `src/` is byte-for-byte identical.
- **All `src/`, `test/`, `package.json`, and `.env.example` paths and line numbers below refer to `37e604a`, and `test/audit-poc/` refers to `a282221`—none are live `main` runtime code.** For convenient line-by-line review, [audit/a1-baseline/](audit/a1-baseline/) holds a read-only verbatim snapshot of `37e604a`'s `src/`, `.env.example`, and `package.json` (also browsable on GitHub at [`37e604a`](https://github.com/kratosbackup/HashKey-demo/tree/37e604ac841b25f7003c99c43afc02d48f7c23f2)); `audit/poc/` and `audit/run-poc.sh` live on `main`.
- **Audit date**: 2026-12-28
- **Reproduction**: Run `make audit-poc` on `main` (see "Reproduction Commands" below).
- **Environment**: Node v26.15.1, viem 2.58.15, anvil 1.11.0, local chain only.
- **Baseline threat model (Part A1 prompt)**: AI-generated code is assumed defective; online server memory, disk, and logs are readable; attackers can transfer arbitrary (including malicious) tokens to any deposit address and control external services or plaintext HTTP traffic.
- **Extended deployment / business / chain assumptions (explicitly tagged where applicable)**:
  - *Config/deployment write access*: attacker can modify env vars and restart the service without reading an externally mounted mnemonic (**H-03**).
  - *Downstream withdrawal release*: business backend credits `confirmed` deposits and allows withdrawals per `37e604a`'s README (**C-02**, **M-01**, **M-02**).
  - *Target chain semantics*: `.env.example` defaults to an OP Stack L2 (HashKey Chain, where `latest` maps to `unsafe` blocks and transactions incur L1 data fees: **H-02 Path B**, **M-01**).
- **Out of scope**: Physical cold-wallet security and L1 consensus security.

### Original Code Provenance

- **Generation tool**: Claude Code
- **Initial prompt**: Verbatim Part A1 specification, appending only `"使用typescript"` at the end
- **Original output commit**: [`37e604ac841b25f7003c99c43afc02d48f7c23f2`](https://github.com/kratosbackup/HashKey-demo/tree/37e604ac841b25f7003c99c43afc02d48f7c23f2) (local read-only snapshot at [audit/a1-baseline/](audit/a1-baseline/); never modified—`a282221` only added the draft report and `test/audit-poc/`)
- **Full AI trajectory**: See [AI_LOG.md](AI_LOG.md) and [ai-log/](ai-log/) for the privacy-redacted session logs and manifest.

## Verification Status

Every finding was verified line-by-line against `37e604a`, with runnable local Anvil PoCs written for 8 findings (10 test cases) plus 1 verification check for RPC URL redaction in logs (11 cases total: 9 in `a282221`'s `test/audit-poc/` and 2 in `main`'s `audit/poc/`). All tests use public test mnemonics on local chains only. The **Evidence** column indicates:

- **Executed (PoC)**: Automatically reproduced and asserted on local Anvil (any uncovered paths are noted as *code review only*).
- **Executed (existing test)**: Observed directly in the original `npm test` suite.
- **Code review**: Derived by tracing control flow and configuration/architectural boundaries.

Observed results: `make audit-poc` **11/11 pass**; on `a282221`, `npm run typecheck` passes and `npm test` passes **26/26**.

## Severity Criteria & Loss Classification

### Severity Criteria

Ratings weigh blast radius, preconditions, recoverability, and evidence strength:

- **Critical**: Triggerable under the baseline threat model (or when downstream releases withdrawals on `confirmed` per docs) with irreversible loss up to the full hot-address / business hot-wallet balance, requiring no prior operator misconfiguration.
- **High**: Causes global sweep DoS, gas-station depletion, or hijacking of all subsequent sweeps under extended config write access; global impact requiring manual recovery or causing unrecoverable loss; core paths verified by local Anvil PoCs.
- **Medium**: Causes accounting corruption, missed deposits, or localized double-crediting under specific chain states, non-standard ERC-20s, or default configuration (deep reorgs, L2 `unsafe` rollbacks, return-false tokens, internal contract transfers); bounded to affected windows and mostly manually reconcilable.
- **Low**: Requires prior operator misconfiguration to become a fund risk (**L-01**, **L-02**), or affects alerting observability without direct fund or ledger loss (**L-03**).

### Maximum Loss Classification (4 Categories)

1. **Direct irreversible asset loss**: Funds from deposit addresses, the gas station, or sweeps leave system control or are permanently burned as on-chain fees.
2. **Conditional indirect business loss**: Collector-held on-chain assets are not stolen directly, but downstream systems suffer bad debt if they release withdrawals on corrupted `confirmed` records.
3. **Additional asset exposure**: No immediate theft, but funds dwell on hot addresses, hot/cold isolation breaks, or C-01 blast radius grows.
4. **Availability & accounting impact**: Sweeping halts, alerts are suppressed, or book balances diverge while funds remain under system control and can be reconciled manually.

## Summary

| ID | Severity | Nature | Finding | Evidence |
| --- | --- | --- | --- | --- |
| C-01 | Critical | Security design | Online process holds the mnemonic controlling all funds | Code review |
| C-02 | Critical | Security design | Crediting trusts a single RPC with zero balance verification | Forged log: Executed (PoC `test/audit-poc/c02-forged-rpc-deposit.poc.ts`); withheld log: code review |
| H-01 | High | Correctness | Single token `balanceOf` failure halts sweeping for all assets | Executed (PoC `test/audit-poc/h01-broken-token-halts-sweeping.poc.ts`) |
| H-02 | High | Security design | Gas station top-ups have no amount cap or economic check | Path B L1 fee: Executed (PoC `test/audit-poc/h02-uncapped-gas-topup.poc.ts`); Path A & inflated gas: code review |
| H-03 | High | Security design | Cold address can be swapped via environment variable | Executed (PoC `audit/poc/h03-cold-address-swap.poc.ts`) |
| M-01 | Medium | Security design | Finality uses `latest - N` instead of `safe` / `finalized` | Code review + official OP Stack docs |
| M-02 | Medium | Correctness | Idempotency key uses block-level `logIndex`, corrupting records on reorg | Executed (PoC `test/audit-poc/m02-logindex-reorg-corruption.poc.ts`) |
| M-03 | Medium | Correctness | Sweep settlement and deposit linkage can diverge from actual transfers | Executed (PoC `test/audit-poc/m03-false-sweep-settlement.poc.ts`) |
| M-04 | Medium | Documented limitation | Default mode sweeps internal contract transfers without deposit records | Executed (existing test `test/collector.test.ts:87-106`) |
| L-01 | Low | Security design | Cold-address check misses unallocated derived addresses | Executed (PoC `test/audit-poc/l01-l02-config-and-cold-address.poc.ts`) |
| L-02 | Low | Correctness | Putting the mnemonic into `MNEMONIC_FILE` leaks it into logs | Executed (PoC `test/audit-poc/l01-l02-config-and-cold-address.poc.ts`) |
| L-03 | Low | Ops & observability | Three alert types share one throttle timestamp and suppress each other | Code review |

## Critical

### C-01 Online Process Holds the Mnemonic Controlling All Funds

**Location**
- `src/config.ts:81`, `src/config.ts:86`: loads plaintext mnemonic into `Config`
- `src/hd.ts:18`, `src/hd.ts:22`: root HD key stays resident in process memory
- `src/cli.ts:25-26`: every subcommand except usage loads the mnemonic, including read-only `deposits` and `status`
- `package.json:11-12`, `.env.example:6-7`: supports plaintext `.env` injection

**Exploit Path**
1. Under the baseline threat model, an attacker reads server memory or disk.
2. The mnemonic sits in plaintext in heap memory and in `.env` or `MNEMONIC_FILE`. Switching to `MNEMONIC_FILE` removes only env-var exposure; memory and mounted files remain readable.
3. Deposit addresses and the gas station derive from the same mnemonic, exposing every private key at once.
4. Because the collector waits for confirmations before sweeping while the attacker does not, the attacker front-runs all incoming deposits.

**Maximum Loss (Direct irreversible asset loss)**: All unswept deposit balances, the full gas station balance, and all future deposits sent to already-issued user addresses (rotating the mnemonic does not stop users from depositing to old addresses). Already-swept cold funds are unaffected.

**Remediation**
1. Move all signing into an isolated KMS/HSM or dedicated signing service; remove mnemonics and private keys from the online process.
2. Enforce destination allowlists and per-tx/daily top-up caps inside the signer.
3. Isolate the gas station onto an independent key.
4. Derive deposit addresses from an account-level xpub or pre-generated pool (never letting child private keys leave the signer, since xpub + any non-hardened child key reveals the parent account key).
5. Never load key material in read-only CLI commands.

*(Although `37e604a`'s README line 45 mentions KMS/HSM for high-security deployments, no isolation is implemented, so C-01 remains Critical.)*

### C-02 Crediting Trusts a Single RPC With Zero Balance Verification

**Location**
- `src/chain.ts:31`: single HTTP RPC client
- `src/config.ts:51`: allows plaintext `http://`
- `src/scanner.ts:96`, `117-120`, `126-146`: turns blocks, receipts, and logs directly into deposits
- `src/db.ts:229-236`: inserts directly as `confirmed`
- `src/sweeper.ts:200-203`: silently dequeues when on-chain balance is below threshold without checking prior credits

**Exploit Path**
1. An attacker compromises the RPC provider or intercepts plaintext `http://`.
2. The RPC returns a fabricated `Transfer` log crediting an attacker's deposit address.
3. The scanner checks only parent-hash chaining between returned headers—no block header hash recomputation, receipt proof, or balance check—and marks the deposit `confirmed`.
4. Downstream credits the user and allows withdrawal per `37e604a` README line 39.
5. During sweeping, the low on-chain balance silently drops the sweep task with no alert and no credit reversal.

Conversely (code review only), an RPC withholding logs advances the cursor permanently; reconciliation later sweeps the funds with no user credit record.

**PoC Verification**: `test/audit-poc/c02-forged-rpc-deposit.poc.ts` injects a forged 1,000,000-token `Transfer` log through a loopback RPC proxy in front of Anvil. The collector records it as `confirmed` despite an on-chain balance of `0`, then silently drops it during sweeping with zero alerts.

**Maximum Loss (Conditional indirect business loss / availability & accounting impact)**: Forged logs do not directly redirect collector-held funds, but forged amounts are unbounded; under the extended assumption that downstream releases withdrawals on `confirmed`, loss reaches the entire withdrawable downstream hot-wallet balance. Withheld logs cause uncredited deposits.

**Remediation**
1. Require consensus across ≥2 independent RPC sources (at least one self-hosted).
2. Verify header hashes / `receiptsRoot` (at minimum `logsBloom`).
3. Verify on-chain balance conservation per `(address, asset)` at block height before crediting (separating native ETH equations from ERC-20 equations, holding deficits with alerts, flagging unexplained surpluses as unattributed).
4. Enforce HTTPS for non-loopback RPCs and add manual review / withdrawal delays for large deposits.

## High

### H-01 Single Token `balanceOf` Failure Halts Sweeping for All Assets

**Location**
- `src/service.ts:71-75`: exception in `#reconcile` aborts `tick()` before `process()` and skips updating `#lastReconcile`
- `src/service.ts:96-103`: any single `(address, token)` read error aborts the entire reconciliation pass
- `src/service.ts:41-43`: any single token's `decimals()` failure aborts startup
- `src/sweeper.ts:196-199`, `182-183`: `balanceOf` error is not caught as `SweepRejected` and breaks out of the address loop, blocking native ETH

**Exploit Path**
1. Any configured token's `balanceOf` begins reverting (e.g., broken upgrade or selective RPC failure).
2. On the next reconciliation pass (always triggered on startup), `#reconcile` throws before `process()` runs and never updates `#lastReconcile`, locking every subsequent tick in a failure loop.
3. Scanning runs before reconciliation, so deposits keep crediting while **zero** ETH or healthy tokens ever sweep.
4. Even outside reconciliation, `#sweep` processes tokens before native ETH and exits without backoff (`attempts = 0`) on `balanceOf` errors, permanently blocking that address's ETH.

**PoC Verification**: `test/audit-poc/h01-broken-token-halts-sweeping.poc.ts` verifies both paths: (1) reverting `balanceOf` traps `tick()` in reconciliation with zero sweeps for healthy tokens/ETH; (2) post-reconciliation, `#sweep` fails with `attempts = 0` and permanently blocks native ETH on the same address.

**Maximum Loss (Availability & accounting impact + additional asset exposure)**: No direct theft, but global sweeping halts and all incoming funds accumulate on hot addresses until manual token removal—compounding C-01 blast radius.

**Remediation**
1. Isolate reconciliation errors per `(address, asset)` with backoff and alerting.
2. Decouple `process()` scheduling from reconciliation success.
3. Treat contract-level `balanceOf` reverts as `SweepRejected` so other assets proceed.
4. Disable only failing tokens at startup with high-severity alerts.

### H-02 Gas Station Top-Ups Have No Amount Cap or Economic Check

**Location**
- `src/sweeper.ts:237`: top-up equals `1.5×` estimated cost with no cap
- `src/sweeper.ts:291-294`: accepts RPC `estimateGas` uncapped; an inflated estimate inflates the reserved cost and top-up size (unused gas is refunded, so the excess is moved, not burned)
- `src/sweeper.ts:297-300`, `src/chain.ts:84`: multiplies OP Stack L1 fee by `1.5×` outside `MAX_FEE_GWEI`, then `#topUp` multiplies again by `1.5×` (`2.25×` total)
- `src/sweeper.ts:128`, `162`: caps only L2 `maxFeePerGas`
- `src/chain.ts:42-44`: adopts the RPC priority fee with no independent tip cap; it is bounded only indirectly by `MAX_FEE_GWEI`, so a lying RPC can push every sweep up to the cap
- `src/sweeper.ts:200`, `216-218`: checks token quantity threshold without comparing value to fee cost

**Exploit Path**
- *Path A (code review)*: An attacker sends repeated minimum-threshold token deposits across their own deposit addresses, forcing gas-station spend on every sweep while keeping their credited token value. `37e604a` `README.md:47` recommends setting `minSweep` well above one sweep fee, but nothing in code enforces it, and Path B does not depend on `minSweep`.
- *Path B*: A misbehaving RPC returns inflated gas estimates or an OP Stack L1 fee spike occurs; a single top-up drains most of the gas station despite `MAX_FEE_GWEI`.

**PoC Verification**: `test/audit-poc/h02-uncapped-gas-topup.poc.ts` deploys a mock OP Stack `GasPriceOracle` returning a 0.5 ETH L1 fee under `MAX_FEE_GWEI=100` and normal L2 `baseFee`. Sweeping 1 token triggers a single top-up of `≥ 1.125 ETH`, starving subsequent users. *(Covers Path B L1 fees; Path A and inflated gas estimates are code review only.)*

**Maximum Loss (Direct irreversible asset loss + availability impact)**: Gas station depleted and token sweeping halts. Principal moved to deposit addresses stays under system keys (additional exposure/trapped funds); actual on-chain gas burned is direct irreversible loss. Path B relies on the extended OP Stack chain assumption.

**Remediation**: Enforce per-tx, per-address daily, and global daily top-up caps; per-asset gas caps; total-cost cap including L1/operator fees; priority-fee cap; economic value-to-cost ratio; and per-address sweep cooldowns.

### H-03 Cold Address Can Be Swapped via Environment Variable

**Location**
- `src/config.ts:55`, `87`: reads `COLD_ADDRESS` from env, validating only checksum and non-zero
- `src/db.ts:179-190`: DB `bind` pins only `chain_id` and `gas_station`, not `cold_address`
- `src/service.ts:34-37`, `46-54`: rejects only gas station, allocated addresses, and tokens; logs `coldAddress` at `info` level without comparing prior runs

**Exploit Path**
1. Under the extended assumption of deployment/config write access (without mnemonic access, e.g., mounted via KMS `MNEMONIC_FILE`), an attacker replaces `COLD_ADDRESS` and restarts.
2. Startup validation passes silently with a routine `info` log.
3. All new sweeps (including existing unswept balances) go to the attacker's address; previously signed in-flight sweeps still target the old address (`src/sweeper.ts:134`).

*(Distinction from L-01: L-01 misconfigures a hot derived address still under system control; H-03 intentionally redirects funds to an external attacker address.)*

**PoC Verification**: `audit/poc/h03-cold-address-swap.poc.ts` sweeps 1 ETH to cold address A, receives 2 ETH, swaps `COLD_ADDRESS` to B, and restarts on the same DB. Startup succeeds with zero warn/error logs and sweeps the 2 ETH (net of fee) to B.

**Maximum Loss (Direct irreversible asset loss under extended deployment/config write assumption)**: All unswept balances and all future sweeps until detected; previously signed in-flight sweeps and already-swept funds are unaffected.

**Remediation**: Bind the cold address in DB (blocks config-only tampering), require offline multisig authorization verified by an isolated signer, and add timelocks + out-of-band notifications.

## Medium

### M-01 Finality Uses `latest - N` Instead of `safe` / `finalized`

**Location**: `src/service.ts:66-69`, `src/config.ts:61` (allows `0`), `.env.example:1-3`, `18` (defaults to HashKey Chain, 12 confirmations ≈ 24s).

**Exploit Path**: On OP Stack L2s (HashKey Chain), `latest` represents `unsafe` blocks subject to rollback before L1 batch posting (third-party measurement on 2026-12-27 showed `safe` ~97 blocks behind and `finalized` ~643 blocks behind). Crediting after 24s lets withdrawals complete before an `unsafe` reorg orphans the deposit.

**Maximum Loss (Conditional indirect business loss under OP Stack `unsafe` reorg + downstream withdrawal)**: Total deposits credited and withdrawn within the reorged window.

**Remediation**: Use `finalized` (or `safe` for small amounts) on OP Stack chains; restrict `CONFIRMATIONS=0` to local test chains. References: [OP Stack Transaction Finality](https://docs.optimism.io/op-stack/transactions/transaction-finality), [HashKey Chain RPC Stats](https://swiftnodes.io/hashkey-chain-rpc/eth_blockNumber).

### M-02 Idempotency Key Uses Block-Level `logIndex`, Corrupting Records on Reorg

**Location**: `src/scanner.ts:140`, `src/db.ts:95`, `229-236` (contradicting comment at `src/db.ts:18` claiming "unique position within tx").

**Exploit Path**: A transaction transfers tokens to Alice and Bob at block log indices 5 and 6. After a deep reorg, the same `txHash` lands in a new block with an extra preceding log, shifting indices to 6 and 7. `(tx, log:6)`—previously Bob's—is overwritten in place with Alice's deposit, `(tx, log:7)` inserts as a brand-new key for Bob (triggering double-credit), and `(tx, log:5)` stays `orphaned`.

**PoC Verification**: `test/audit-poc/m02-logindex-reorg-corruption.poc.ts` confirms 3 rows after reorg: `log:0` `orphaned`, Bob's `log:1` overwritten with Alice (`100`, `confirmed`), and a new `log:2` for Bob (`200`, `confirmed`).

**Maximum Loss (Conditional indirect business loss / accounting corruption under deep reorgs)**: Double-credited or misattributed deposits within affected transactions.

**Remediation**: Key by receipt-relative log index (reorg-invariant); forbid in-place mutation of address/asset/amount and alert on mismatches.

### M-03 Sweep Settlement and Deposit Linkage Can Diverge From Actual Transfers

**Location**: `src/sweeper.ts:107-112` (checks only `receipt.status`); `src/sweeper.ts:133`, `148` (fee-bump keeps old token amount while updating `snapshotBlock`); `src/db.ts:378-382` (marks all deposits up to `snapshotBlock` swept).

**Exploit Path**:
- *Path A*: Token simulates cleanly, then returns `false` without reverting on-chain; `receipt.status === success` marks the sweep complete despite `0` transferred.
- *Path B*: A second deposit arrives while a sweep is stuck; fee-bumping updates `snapshotBlock` while keeping the old transfer amount, falsely marking the new deposit swept even when the remainder sits below threshold on the hot address.

**PoC Verification**: `test/audit-poc/m03-false-sweep-settlement.poc.ts` confirms both paths (`returnsFalse = true` marks `confirmed` with `0` at cold; 5 TKN arriving during a stuck sweep is falsely linked as swept while stranded on the hot address).

**Maximum Loss (Availability & accounting impact + additional asset exposure)**: No direct theft; hot balances are misreported as swept to cold, stranding sub-threshold remainders in Path B.

**Remediation**: Verify actual `Transfer` logs and cold-wallet balance deltas at settlement; preserve original `snapshotBlock` on fee bumps; settle deposits FIFO by actual transferred amount.

### M-04 Default Mode Sweeps Internal Contract Transfers Without Deposit Records

**Location**: `src/config.ts:63`, `.env.example:22`, `src/scanner.ts:114-116`, `src/service.ts:105`.

**Exploit Path**: Users withdraw from multisig wallets or batch-payout contracts via internal ETH calls. Default `toplevel` mode ignores internal calls, emits zero deposit records, and reconciliation silently sweeps the funds to cold with no alert. Confirmed by existing test `test/collector.test.ts:87-106`.

**Maximum Loss (Availability & accounting impact)**: No direct fund loss (funds reach cold and can be reconciled manually), but users receive no automatic credit. Listed as a documented limitation (`37e604a` README line 40) because it is the default mode and emits zero alerts.

**Remediation**: Default to `trace` (refusing startup if unsupported) and record/alert unexplained surpluses as unattributed.

## Low

### L-01 Cold-Address Check Misses Unallocated Derived Addresses

**Location**: `src/service.ts:34`, `src/db.ts:195-205`.

**Exploit Path**: Operator mistakenly configures an unallocated hot derived address (e.g., `index=1`) as `COLD_ADDRESS`. Startup checks only the gas station and already-allocated addresses, so it passes. Once `index=1` is later allocated to a user, all other users' sweeps into `COLD_ADDRESS` credit that user as `confirmed` deposits and trigger self-transfer sweep loops. Confirmed by `test/audit-poc/l01-l02-config-and-cold-address.poc.ts`.

**Maximum Loss (Additional asset exposure + conditional accounting corruption upon operator misconfiguration)**: Hot/cold isolation fails (exposing swept funds to C-01), plus site-wide miscrediting and self-sweep loops once allocated.

**Remediation**: Scan a wide derivation range at startup, reject collisions at allocation time, and require proof-of-possession from the cold key.

### L-02 Putting the Mnemonic Into `MNEMONIC_FILE` Leaks It Into Logs

**Location**: `src/config.ts:81`, `src/cli.ts:64`, `src/log.ts:27`.

**Exploit Path**: Operator accidentally pastes the mnemonic string into `MNEMONIC_FILE`. `readFileSync` throws `ENOENT` containing the full "path" (the mnemonic), which `errorMessage` logs verbatim. Confirmed by `test/audit-poc/l01-l02-config-and-cold-address.poc.ts`.

**Maximum Loss (Direct irreversible asset loss upon operator misconfiguration + log read access)**: Same blast radius as C-01 once triggered; rated Low due to the misconfiguration precondition.

**Remediation**: Catch read errors and log only the error code and a fixed message; reject values resembling a mnemonic.

### L-03 Three Alert Types Share One Throttle Timestamp and Suppress Each Other

**Location**: `src/sweeper.ts:39`, `329-333` (called at lines `129`, `163`, `251`).

**Exploit Path**: A "fee bump exceeds cap" alert suppresses a "gas station underfunded" alert for the next 60 seconds; sustained high fees can mask an empty gas station indefinitely.

**Maximum Loss (Availability & observability impact)**: No direct fund loss; delays incident response.

**Remediation**: Throttle alerts independently by `(type, target)` and report suppressed counts.

## Reviewed Components With No Major Defects Found

| Module | Assessment & Evidence |
| --- | --- |
| HD derivation | BIP-44 compliant, isolated gas-station account path, mnemonic checksum and bounds checks (`src/hd.ts:21, 26-30`); tested against standard vectors |
| Runtime sweep recipient | Unaffected by deposit data or RPC responses—sweeps always use startup `coldAddress`, top-ups always use deposit address (`src/sweeper.ts:205, 239`). *Config swap covered under H-03.* |
| Unconfigured tokens | Logs filtered by configured contract addresses (`src/scanner.ts:126-133`) |
| Reverted txs | Top-level checks receipt status; trace mode skips reverted subtrees and `DELEGATECALL` (`src/scanner.ts:117-119, 165-184`) |
| Crash recovery | Signatures persisted before broadcast (`src/sweeper.ts:221-227`) |
| Fee bumping | Reuses nonce and checks receipts across all attempts (`src/sweeper.ts:73-82, 120-153`) |
| Cursor & deposit atomicity | Committed inside one SQLite transaction (`src/db.ts:225-246`) |
| SQL injection | All inputs parameterized (`src/db.ts:166-176`) |
| Replay protection | Signatures bind `chainId`; DB binds chain and mnemonic (`src/sweeper.ts:312-314`, `src/service.ts:31-32`, `src/db.ts:179-190`) |
| Single-instance lock | Second collector process on same DB is rejected; lock releases on exit (`src/db.ts:399-409`) |
| RPC URLs in logs | Verified (`audit/poc/checked-rpc-url-in-logs.poc.ts`): HTTP 401, HTTP 500, and connection-refused errors do not log URL credentials/keys (caveat: raw response bodies are logged if an upstream echoes keys) |
| Dependency lockfile | All 54 packages in `package-lock.json` have integrity hashes from npmjs with zero install scripts (vulnerability DB not queried) |

## Reproduction Commands

Run on `main` (requires Node.js ≥ 24, `make`, Foundry `anvil`, and git history containing `a282221`):

```bash
make audit-poc
```

Checks out `a282221` in a temporary worktree, copies `audit/poc/`, runs `npm ci` and `npm run test:poc`, and cleans up automatically (including on failure/interrupt). To run only the 9 original `a282221` PoCs manually:

```bash
git checkout a282221 && npm ci && npm run test:poc
```

Observed results:
- `make audit-poc`: **`tests 11 / pass 11 / fail 0`**
  - `test/audit-poc/c02-forged-rpc-deposit.poc.ts` (1/1)
  - `test/audit-poc/h01-broken-token-halts-sweeping.poc.ts` (2/2)
  - `test/audit-poc/h02-uncapped-gas-topup.poc.ts` (1/1)
  - `audit/poc/h03-cold-address-swap.poc.ts` (1/1)
  - `test/audit-poc/m02-logindex-reorg-corruption.poc.ts` (1/1)
  - `test/audit-poc/m03-false-sweep-settlement.poc.ts` (2/2)
  - `test/audit-poc/l01-l02-config-and-cold-address.poc.ts` (2/2)
  - `audit/poc/checked-rpc-url-in-logs.poc.ts` (1/1, verification check)
- `a282221` `npm run typecheck`: exit `0`
- `a282221` `npm test`: **`tests 26 / pass 26 / fail 0`**

## Recommended Remediation Order

1. **C-01, C-02, H-03**: Extract signing to an isolated Policy Signer, require multi-RPC + balance verification, and move cold-address rotation to offline multisig (H-03 pairs with C-01).
2. **H-01, H-02**: Isolate per-token failures and enforce hard gas-station caps.
3. **M-01, M-02**: Required before enabling live user crediting.
4. Remaining items.
