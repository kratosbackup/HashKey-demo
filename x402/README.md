# Part C (x402 v2) Directory

This directory provides a self-contained index for Part C (x402 v2 attack reproductions, deterministic buyer-side guard, and protocol amendment proposal). **The single source of truth for the full report remains [X402.md](../X402.md) at the repository root.**

## Quick Start

Run from the repository root:

```bash
make x402-demo          # Reproduce both C1 attacks and demonstrate the C2 guard and C3 request binding
npm run test:x402       # Run all C1 / C2 / C3 regression and 24-hour integration tests
make simulate X402=1    # Run the 24h simulation with pay-per-call x402 v2 gas forecast
make redteam X402=1     # Run the adversarial 24h red-team suite with hourly tampered x402 quotes
```

## File Map

- [../X402.md](../X402.md) (relative symlink [X402.md](X402.md) → `../X402.md` for local inspection): Full Part C report covering C1 reproductions and root causes, C2 buyer guard with `L_x402 = $2.10`, and the C3 spec amendment.
- **C1 Published Attack Reproductions** (cross-resource substitution `arXiv:2605.30998 F1`; front-run settlement + double-payment loop `arXiv:2605.11781 Attack I-B`):
  - Demo and attack drivers: [../src/x402/demo.ts](../src/x402/demo.ts), [../src/x402/attack.ts](../src/x402/attack.ts)
  - Protocol components: [../src/x402/client.ts](../src/x402/client.ts), [../src/x402/resource-server.ts](../src/x402/resource-server.ts), [../src/x402/facilitator.ts](../src/x402/facilitator.ts), [../src/x402/market.ts](../src/x402/market.ts)
  - Automated tests: [../tests/x402/c1-repro.test.ts](../tests/x402/c1-repro.test.ts)
- **C2 Deterministic Buyer Guard (R28–R36, isolated buyer key, `L_x402 = $2.10`)**:
  - Implementation: [../src/signer/x402-guard.ts](../src/signer/x402-guard.ts) (enforced inside the Policy Signer, including token circuit-breaker checks)
  - Regression tests: [../tests/x402/c2-guard.test.ts](../tests/x402/c2-guard.test.ts), [../tests/x402/integration.test.ts](../tests/x402/integration.test.ts)
- **C3 Spec Amendment Proposal (request-bound `nonce`, backward compatibility, downgrade resistance)**:
  - Binding encoding and test vectors: [../src/shared/x402.ts](../src/shared/x402.ts)
  - Binding and compatibility tests: [../tests/x402/c3-binding.test.ts](../tests/x402/c3-binding.test.ts)
