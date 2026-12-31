# Dependency Selection

Principles: never hand-roll cryptographic primitives; prefer Node.js built-ins over external packages; document the audit posture of every cryptographic dependency. Audit records below were verified against upstream repositories on 2026-12-28.

## Cryptographic Dependencies

| Package (Locked Version) | Role | Used By |
| --- | --- | --- |
| `@scure/bip39` 2.5.0 (direct) | Mnemonic generation, checksum validation, seed derivation | Signer only |
| `@scure/bip32` 1.7.0 (via viem) | HD derivation (private keys in signer, xpub in online service) | Both |
| `@noble/curves` 1.9.1 (via viem) | secp256k1 signing and public-key recovery | Signer, offline tool, verification |
| `@noble/hashes` 1.8.x / 2.5.0 (transitive) | Keccak-256, HMAC-SHA512, PBKDF2 | Both |
| `viem` 2.58.15 (direct) | Transaction serialization, EIP-712, ABI encoding, RPC | Both |
| `ox` 0.16.9, `@noble/ciphers` 1.3.0, `@noble/post-quantum` 0.4.1, `@scure/base` 1.2.6, nested `@scure/bip39` 1.6.0 (transitive) | Pulled in transitively via `viem`/`ox`; not called directly by this project; same paulmillr/wevm family | Lockfile only |
| `node:crypto` (built-in OpenSSL) | Public-key decompression; independent reference checks in tests | Both & tests |

### `@scure/bip39` & `@scure/bip32`

- **Audit status**: Version 1.0.x of both packages was independently audited by Cure53 in January 2022, funded by the Ethereum Foundation ([report](https://cure53.de/pentest-report_hashing-libs.pdf)); v2.2.0 was self-audited by the author. Sources: [scure-bip39](https://github.com/paulmillr/scure-bip39#security), [scure-bip32](https://github.com/paulmillr/scure-bip32#security).
- **Rationale**: Built for Ethereum's `js-ethereum-cryptography` with zero runtime dependencies outside the noble/scure family. Common alternatives (`bip39` / `bip32` from the bitcoinjs ecosystem) pull in a larger dependency tree and a second curve/hash stack.
- **Caveat**: Locked versions are newer than the audited 1.0.x releases and cannot be claimed as audited as-is. To mitigate regression risk, `tests/derivation.test.ts` re-implements BIP-32/BIP-44 derivation from scratch using `node:crypto` and cross-checks 1,000 derived addresses.

### `@noble/curves`

- **Audit status**: Trail of Bits audited 0.7.3 including `secp256k1` (Feb 2023); Kudelski audited 1.2.0 abstraction modules (Sep 2023); Cure53 audited 1.6.0 focusing on other curves (Sep 2024); Trail of Bits completed a full-scope audit of 2.3.0 (Aug 2026). Source: [noble-curves](https://github.com/paulmillr/noble-curves#security).
- **Caveat**: `viem` pins 1.9.1, which predates the 2.3.0 audit; upgrade once `viem` moves to `@noble/curves` 2.x.
- **Rationale**: Already required by `viem`. Adding native `secp256k1` bindings introduces native compilation and install scripts, while `elliptic` has a history of signature verification bugs.
- **Side channels**: The author explicitly notes that pure JavaScript cannot guarantee constant-time execution or reliable memory zeroization. This reinforces isolating the signer in a separate process and replacing plaintext files with a KMS/HSM in production.

### `@noble/hashes`

- **Audit status**: Version 1.0.0 audited by Cure53 in January 2022, funded by the Ethereum Foundation. Source: [noble-hashes](https://github.com/paulmillr/noble-hashes#security).
- **Rationale**: Node's built-in `sha3-256` implements NIST SHA-3 padding, not Ethereum's Keccak-256.

### `viem`

- **Audit status**: `viem` / `ox` have no public independent security audit. All underlying cryptographic primitives come from the noble/scure packages above.
- **Risk & mitigation**: Residual risk lies in transaction and EIP-712 encoding. Tests decode every signed transaction to verify recipient, value, and selector, and validate signatures against a real EVM (Anvil) and Solidity contracts.
- **Rationale**: Compared to `ethers`, `viem` reuses noble/scure directly, offers stricter TypeScript types, and cleanly separates signing from broadcasting—matching our non-broadcasting signer design.

### Deliberately Omitted

- **Multisig / threshold-signature libraries**: Cold-address rotation only needs two independent EIP-712 guardian signatures verified via public-key recovery.
- **OpenZeppelin**: `MockUSD` is test-only and kept self-contained for easy inspection. Production token contracts are not deployed by this system.

## Other Dependencies

| Package | Role | Notes |
| --- | --- | --- |
| `zod` 4.6.7 | IPC request, policy, and config validation | Signer's first gate; uses `strictObject` to reject unknown fields |
| `node:sqlite` (built-in) | Persistent ledgers on both sides | Zero native addons; WAL mode + `synchronous=FULL` |
| `solc` 0.8.36 (dev only) | Compiling test contracts | `overrides` raises `tmp` to `^0.2.7` to remediate its known vulnerability |

`overrides` also raises `ws`, a transitive dependency of `viem`, to `^8.23.4` (CVE-2026-162250 to CVE-2026-162253, all fixed by 8.23.4). This project only uses HTTP transports, so the affected WebSocket code never runs; the override keeps `npm audit` clean.

`package-lock.json` pins exact versions and integrity hashes; install with `npm ci`.
