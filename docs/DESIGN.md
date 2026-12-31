# Architecture & Design Notes

## 1. Trust Boundaries

| Process | Holds | Can Do | Cannot Do |
| --- | --- | --- | --- |
| Online Service (`src/online`) | Account-level xpub, ledger DB | Allocate addresses, scan blocks, credit deposits, propose sweeps, broadcast | Sign; choose recipient, nonce, gas limit, or calldata |
| Policy Signer (`src/signer`) | Deposit HD seed, relayer key, x402 buyer key, policy, authorization chain | Validate policy, sign, verify on-chain settlement | Broadcast; sign arbitrary payloads; unilaterally change cold address |
| Offline Tool (`src/offline`) | Single guardian private key | Sign cold-address rotation | Access network |

- The Policy Signer is deterministic code with no LLM, listening exclusively on a `0600` Unix socket. The protocol defines exactly seven operations: sweep operations (`status`, `propose`, `settle`, `authorizeDestination`) and Part C x402 buyer operations (`x402.pay`, `x402.settle`, `x402.delivered`).
- The relayer (gas station) uses an independent private key unrelated to the HD seed. Under non-hardened derivation, an xpub plus any child private key leaks the parent account private key, so child private keys never leave the signer.
- **Worst-case impact of full online-service compromise**: sweeping stalls, up to one daily fee budget is burned, and funds still go only to the authorized cold wallet. Displaying fake deposit addresses to users cannot be prevented by the signer (§9).

**Part B interface**: `proposalSchema` in `src/shared/protocol.ts`. Every proposer (including an untrusted LLM Agent) is constrained to this strict schema with zero trust from the signer.

## 2. Signing Policy

The signer's policy logic is split so that each rule has exactly one implementation:

| Module | Responsibility |
| --- | --- |
| `src/signer/engine.ts` | Cold-address authorization chain, proposal admission, exposure, budgets, transaction construction, and signing |
| `src/signer/settlement.ts` | Decides what a signed operation actually did on-chain: per-transaction state verification, whole-block and sender conservation, revert attribution, and EIP-3009 authorization tracking |
| `src/signer/flows.ts` | The only accounting of token income and outflow from `Transfer` logs, shared by the pre-signing check, whole-block conservation, and sender conservation: income counts as far as balances back it, outflow as far as this system signed it |
| `src/signer/allocation.ts` | Whether the deliveries executed in a block or transaction can all be explained by the logs and balance changes, decided exactly by maximum flow in polynomial time |
| `src/shared/recovery.ts` | How stuck or suspended self-paid sweeps recover, and at which prices a refused proposal is tried again, shared by the Sweeper and Dispatcher |
| `src/shared/broadcast.ts` | The only way either driver broadcasts a signature: never one that pays a rotated-out cold address, calls a paused token, or has expired |
| `src/shared/fees.ts` | The only EIP-1559 fee policy: pricing for the Sweeper and Dispatcher, and admission checks for the signer |
| `src/shared/self-cancel.ts` | The only definition of a self-cancel (relayer or deposit address), and of when a signature must be replaced instead of rebroadcast |

The `src/shared` modules live there because the online process must never import signer code. The Agent worker's sandbox can only read `src/agent`, so `marketBid` keeps its own copy of the initial bid; a differential test locks it to the shared implementation.

`engine.ts` validates each proposal in order and returns an explicit rejection code on any failure:

1. **Schema**: strict object; unknown fields (`data`, `to`, `nonce`, etc.) are rejected immediately.
2. **Allowlists**: fixed chain ID, four allowed methods (`approve`/`permit` → `METHOD_NOT_ALLOWED`), whitelisted tokens, bounded derivation index. Signer constructs all calldata.
3. **Recipient**: must match the current offline authorization chain; `gas.topUp` must target the proposal's own deposit address.
4. **Fees & cost**: static caps (`maxFeePerGas` and `maxPriorityFeePerGas`, both exposed via `status`), optional dynamic market-premium cap (R8b), per-method gas cap, and total cost cap including OP Stack L1 data and operator fees.
5. **On-chain simulation**: all pre-sign reads use one client pinned to a single block hash (`pinnedTo` in `src/shared/chain.ts`), so a new block or reorg mid-check cannot look like a token fault; sufficient balance, `eth_simulateV1` succeeds without `return false`, and pre/post balances match.
6. **Economics**: swept value is at least `minValueToCost × fee` using policy-defined prices.
7. **Relayer budgets**: per-top-up, per-address daily, and global daily rolling caps. Across replacement attempts of one operation, `top_up` and `budget` persist the BigInt monotonic maximum so replacements can never under-count or lower reserved worst-case spend.
8. **Mutual exclusion & replacement**: at most one open sweep per deposit address (with one concurrent remedial `gas.topUp` allowed solely for the pending self-paid op with the lowest unmined nonce, on the independent relayer nonce); replacements reuse the same nonce and bump fees by ≥10%.

## 3. Sweeping Gasless ERC-20 Deposits

| Aspect | EIP-3009 Gasless Relay | Controlled Gas Station |
| --- | --- | --- |
| Applicability | Tokens implementing `transferWithAuthorization` | All other whitelisted ERC-20s |
| On-chain txs | 1 (submitted by relayer) | 2 (top-up + sweep) |
| ETH on deposit address | None | Required; leaves dust |
| Relayer exposure | Gas fee only | Gas fee + top-up principal (stays under own keys) |
| Replay protection | Token-level `authNonce` | Account nonce |

**Design choice**: prefer EIP-3009 whenever supported; fall back to the capped gas station otherwise.

EIP-3009 considerations:
- **Front-running**: Anyone can submit a seen authorization, but `to` is signed so funds only reach the cold wallet. Settlement checks `AuthorizationUsed` and actual cold-wallet inflow immediately for circuit-breaking, but never concludes the operation or releases the relayer nonce / 24h budget until `mined > op.nonce` at finality (either the original relayer tx mines/reverts or a 21,000-gas relayer self-cancel fills the nonce). `receiveWithAuthorization` is not used because it requires `msg.sender == to`, which would require the cold wallet to send online transactions.
- **Retries & reorgs**: One address and token have at most one unproven `authNonce` at a time, decided from the signer's own database and verified deliveries, never from the token's self-reported `authorizationState`: a new operation reuses the nonce of an unconcluded one unless that one's delivery is verified on chain, and never reuses the nonce of a settled one whose transaction still sits in its recorded block. An expired failed one's nonce is reused only while unused on-chain.
- **Why not EIP-2612 `permit`**: `permit` grants a reusable allowance rather than a single directed transfer, enlarging key/signature leak blast radius.

Gas station bounds: top-up amounts are sized to 1.5× the simulated transfer cost (the extra half is clamped to the per-top-up cap) and constrained by per-tx, per-address daily, global daily, gas-limit, and economic caps. Budgets commit atomically with the signature and survive restarts.

## 4. Deposit Crediting

1. **Finality**: minimum of the `finalized`/`safe` block tag and confirmation count (`latest` with confirmations is test-only).
2. **Native ETH**: `callTracer` traverses the full call tree—covering top-level transfers, internal contract transfers, and self-destruct transfers while ignoring reverted subcalls. Startup refuses RPCs without trace support.
3. **Multi-RPC consensus**: block scans must match byte-for-byte across all configured RPC sources before advancing the cursor.
4. **Balance conservation**: the ledger records every movement (deposits, top-ups, sweeps, fees). Before crediting, on-chain balance must be at least book balance (checked per block and at multi-block batch end); otherwise deposits are marked `held` and **excluded from `accounts.balance`** (sub-dividing batches per block and distinguishing confirmed `deficit` from RPC `unavailable`). `releaseHeld` verifies `getCode` via multi-RPC consensus (`sources.agree`), merges contiguous unreadable blind windows inclusively up to `firstReadable.block` (`<=`), requires single-block/single-tx zero-baseline provenance for contract-blinded windows, and **never auto-releases confirmed `deficit` events**—preventing positive rebases or blind-window splits from laundering fake `Transfer` logs.
5. **Reconciliation**: surplus balance above book is recorded as `unattributed` (swept normally, not auto-credited to users) only when the account has zero `held` deposits; while `held` exists, discrepancies alert without sweeping.
6. **Idempotency key**: `log:<receiptLogIndex>` or `call:<tracePath>`, invariant across reorgs. If content (`asset`, `delta`, `kind`, `counterparty`) changes after a reorg, a new `#2`/`#3` record is created while the old record stays `orphaned`.

Sweepable amounts come strictly from finalized ledger balances.

## 5. Cold-Address Rotation

The cold address never lives in config files or environment variables; it is derived exclusively from the append-only authorization chain in `signer.db`. Each entry requires:

- 2-of-3 guardian EIP-712 signatures;
- A signature from the new cold address proving key possession (preventing typos);
- `nonce = prev + 1` and `previousDestination` matching the active cold address;
- `deployment` bound to this xpub and an unexpired deadline;
- Not matching any hot-seed deposit address in `0..maxIndex` (using a cached `m/44'/60'/0'/0` node and public-key/index cache to stay fast even at high `maxIndex`), nor the relayer, guardians, x402 buyer/payees, or token contracts.

SQLite triggers enforce append-only storage, and **the signer re-verifies the entire chain from genesis before every signature**. Guardian addresses are pinned at first boot. Offline CLI tools require `0600` permissions on `--key` and finite positive `--hours`.

On rotation, in-flight sweeps replace onto the new cold address using the same nonce; the signer never returns stale-destination signatures, and the online/agent layers refuse to rebroadcast stale-destination signatures (alerting if replacement exceeds policy caps). If a previously broadcast tx still settles to an old cold address, settlement emits an explicit alert.

## 6. Crash Safety

| Crash Point (`SIGKILL`) | Recovery Behavior |
| --- | --- |
| Mid ledger commit | SQLite transaction rolls back; next tick rescans |
| Intent saved, pre-propose | Retries with same `id` |
| Signed by signer, unsaved online | Same `(id, attempt)` replays identical signature (exempt from R19; a full queue, >30/min replay throttling, or a reorg during signing returns transient `BUSY` so local open intents/attempts are never dropped) |
| Saved, pre-broadcast / pre-settle | Rebroadcasts identical raw tx and polls settlement |
| Pre-persist in signer | Signature never left process; re-signs cleanly |
| Post-persist, pre-reply in signer | Retry returns persisted signature |

Settlement is decided by the signer at finality. For tokens it measures the balance change of the settling transaction itself, replaying the block with `eth_simulateV1` when other transactions share it (balance probes run through `STATICCALL` in a separate simulated block), checks whole-block conservation on the real block boundaries, and fails closed on any mismatch ([THREAT_MODEL.md](../THREAT_MODEL.md) §7.3); a reorg during the check returns a transient `BUSY` and neither concludes nor reopens the operation, while a breaker trip, or the conclusion or reopening of a sibling operation, already stored in that round stays; it also requires sender balance conservation, measured from the block that was final at signing if the signing block was reorged out. Signing and settlement count logged deposits and outflows with the same module (`src/signer/flows.ts`): logged deposits are used as they are while the books balance, and once they do not, each block counts the larger of the address's own net gain and the part its payers really paid, never more than was logged (the full logged amount if that history cannot be read); outflows count only as far as this system signed them, whoever the log names, so a fake `Transfer` neither pauses an honest token nor blocks its sweeps. Only principal that is already final is signed for, native or token. Native arrivals compare the cold wallet's balance change over the block (adding back its own outflows, including OP Stack L1 data and operator fees; `receiptRollupFee` in `src/shared/chain.ts` is the single conversion shared with the ledger scanner, and `receiptCost` adds the EIP-4844 blob fee `blobGasUsed × blobGasPrice` when the receipt reports both) against signer-signed transfers. The cold wallet must never grant third-party ERC-20 allowances. `tests/crash.test.ts` halts child processes at each point and sends real `SIGKILL`, plus a randomized continuous-kill stress test.

A replacement can be lost between signing and saving while an earlier version of it mines. Both drivers therefore ask the signer for a conclusion whenever any version was ever signed, and propose nothing more once the nonce is spent; they only wait for finality.

**Process boundaries.** Each database file is locked by one process before it is opened (ledger, Agent journal, signer database, Watchdog state). On `SIGINT` / `SIGTERM` the signer stops accepting connections, answers the requests it already accepted within 10 seconds, and exits; clients that never read or close cannot hold it up, and the connection of every answered client is closed within a second. The online service and the Agent finish the current step and exit; if a hung node keeps them longer than 5 seconds, or a second signal arrives, they exit at once, which is safe because every step is persisted before it is carried out (`src/shared/shutdown.ts`). Database files are created with mode `0600` even in an existing world-readable directory. A mistyped `DEPOSIT_XPUB` is compared with the signer before it is pinned, so correcting it is enough. IPC requests are limited to 64 KiB of UTF-8. The Agent aborts a running decision without counting it as a failure, and kills the whole process group of its sandbox or CLI (`src/agent/child.ts`); on exit it kills every child before it removes any of their temporary directories. File arguments that are not valid JSON are reported by option name only, since the file may be a key (`src/shared/input.ts`). `tests/lifecycle.test.ts` covers these, and `tests/chaos.test.ts` covers node faults and concurrent clients.

## 7. Chain Reorgs

Reorgs shallower than finality never enter the ledger. Deeper reorgs are handled as follows:

1. **Cursor check first**: every tick verifies the cursor block hash is still canonical before scanning; on divergence, rolls back to the common ancestor and skips reconciliation on failed scans. This also holds when the new fork is still shorter than the cursor, or so short that it has no final block yet. After a failed scan, operations in flight still advance but no new sweep starts, since the ledger may describe an orphaned fork.
2. **Rollback**: affected movements become `orphaned` and reverse from `accounts.balance`. Re-included transactions reactivate with updated block numbers and unchanged idempotency keys.
3. **Non-final conclusions & fault isolation**: rolled-back sweeps are re-evaluated by the signer on the new canonical chain (`settled`, reopened `pending`, or `suspended`). If an op reopens while its `idx` is held by another `open` op, the signer clears stale `settled` state into `reorged` so its nonce and budget remain reserved. Per-token contract read reverts on `suspended` EIP-3009 ops stay isolated as `suspended` without halting unrelated healthy ETH or token sweeps.
4. **No duplicate sweeps**: native/ERC-20 retries share account nonces; EIP-3009 retries share `authNonce`. A suspended self-paid sweep that can no longer be sent (deposit gone, token paused or unreadable, address blacklisted) is cleared by a self-cancel on the same nonce, topped up first if a token sweep cannot pay for it. A suspended native sweep is cleared as soon as the address holds enough for the 21,000 gas, unless a regular sweep to the same cold address is about to overwrite it.
5. **Nonce holes**: if a rolled-back operation is suspended and leaves its nonce empty, signed operations of the same address with higher nonces cannot mine. The signer suspends them as well, keeping their exposure and budget reserved, so the address is free to fill the hole with a sweep or a 0-value self-cancel; they become pending again as soon as it is filled. An EIP-3009 signature whose `validBefore` has passed is replaced, never rebroadcast: it could only revert at the expense of the relayer. Sweeper and Dispatcher share these decisions in `src/shared/recovery.ts`.
6. **No budget refund**: monotonic-max worst-case costs remain reserved for 24h after conclusion because rolled-back or replaced txs may still mine.
7. **Dispatcher rechecks**: the ledger marks conclusions above the common ancestor as `reorged` when it rolls back. The Agent journal is a separate database, so it stores the cursor at which every conclusion was last confirmed canonical, and each round rechecks everything concluded from 512 blocks below that point. The mark advances only after a round in which every recheck succeeded and was written down, so downtime, a crash, or a jump of many blocks cannot push a rolled-back conclusion out of the window.

Downstream systems must reverse credits on `orphaned`; production deployments should use `finalized`.

## 8. Traceability Matrices

### Requirements vs Tests

| Requirement | Tests |
| --- | --- |
| 1. 1,000-user HD derivation | `derivation.test.ts`; 1,000 monitored addresses in `deposits.test.ts` |
| 2. Deposit monitoring & EIP-3009 stablecoin | `deposits.test.ts`, `contracts/MockUSD.sol` |
| 3. Sweeping & gasless relay | `sweep.test.ts` |
| 4. Process isolation & signing policy | `policy.test.ts`, `isolation.test.ts` |
| 5. Cold-address rotation | `destination.test.ts` |
| 6. Crash safety | `crash.test.ts` |
| 7. Chain reorgs | `reorg.test.ts` (1/6/12-block & deep reorgs, `logIndex` shift, sweep rollback) |
| Security invariants | `property-*.test.ts` (mapped in [THREAT_MODEL.md](../THREAT_MODEL.md)) |

### Part A1 Audit Remediation

| Finding | Remediation in Part A2 |
| --- | --- |
| C-01 | Keys isolated inside Policy Signer; online service holds xpub only and refuses startup if secret env vars (`MNEMONIC`, `PRIVATE_KEY`, `SEED`, `XPRV`, `PRIVKEY`, `SECRET_KEY`) are present |
| C-02 | Multi-RPC consensus required before cursor advance; pre-credit balance verification |
| H-01 | Per-stage, per-account, and per-token fault isolation; broken tokens hold/back off/suspend without halting healthy assets |
| H-02 | Per-tx total cost cap includes L1 fees; three-tier top-up caps plus economic ratio check |
| H-03 | Cold address removed from env/config; controlled solely by offline 2-of-3 EIP-712 chain verified by signer (`destination.test.ts`) |
| M-01 | `finalized` tag supported and default in `policy.example.json`; `confirmations = 0` rejected |
| M-02 | Receipt-relative log index; mutated reorg entries create new records rather than overwriting |
| M-03 | Settlement verifies actual balance deltas; deposits reconcile FIFO against actual on-chain outflows |
| M-04 | `callTracer` mandatory at startup; unexplained surpluses logged as `unattributed` with alerts |
| L-01 | Rotation checks entire signable derivation range and requires proof-of-possession signature |
| L-02 | Key read failures log only fixed filenames and error codes |
| L-03 | Alerts rate-limited per key and subject, reporting suppressed counts |

## 9. Known Limitations

- **Unaudited prototype** locked to local Anvil (`chainId = 31337`, loopback RPC, HTTP redirects refused, CCIP-Read (EIP-3668) disabled).
- **Single OS user in demo**: production requires separate OS UIDs or hosts plus KMS/HSM.
- **Plaintext `0600` key files** and non-zeroizable JS heap memory.
- **Single signer RPC**: connect the signer to a self-hosted trusted node supporting `eth_simulateV1` and historical state reads.
- **Block replay is only faithful on Anvil-like chains**: on post-Cancun L1 (EIP-4788 beacon root) and on OP Stack L2 (a `0x7e` system deposit opens every block), the standard `eth_simulateV1` cannot reproduce a block exactly. Before going live, settlement needs true historical tracing (`debug_traceBlockByHash` / `trace_block`) or an extended `eth_simulateV1` ([THREAT_MODEL.md](../THREAT_MODEL.md) §7.5, Assumption 13).
- **Deposit address display**: a compromised online service can display fake addresses; verify independently from `xpub`.
- **Signer DB rollback**: detected only by the online service's monotonic destination-nonce tracking.
- **Stale EIP-3009 window**: previously broadcast authorizations remain valid until `validBefore` or replacement; if an old cold wallet is compromised, stop the signer and wait for expiry before rotating.
- **Online DB loss**: signer still tracks open ops (`INDEX_BUSY`) requiring manual settlement by ID; back up databases.
- **EOA cold wallet only**: smart-contract cold wallets (e.g., Safe) require EIP-1271 verification.
- **Static policy prices**: update periodically as market prices move.
- **Strict multi-RPC liveness**: any offline RPC source pauses crediting by design.
- **Cold wallet allowance invariant**: the cold wallet must never grant third-party ERC-20 allowances (`approve` / `permit`).
