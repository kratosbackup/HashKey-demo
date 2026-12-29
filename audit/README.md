# Part A1 Audit Directory

This directory collects the read-only Part A1 baseline snapshot and reproducible PoCs for local verification. **The single source of truth for the audit report remains [AUDIT.md](../AUDIT.md) at the repository root, and original commits [`37e604a`](https://github.com/kratosbackup/HashKey-demo/tree/37e604ac841b25f7003c99c43afc02d48f7c23f2) and [`a282221`](https://github.com/kratosbackup/HashKey-demo/tree/a282221) remain untouched.**

## Contents

- [../AUDIT.md](../AUDIT.md) (relative symlink [AUDIT.md](AUDIT.md) → `../AUDIT.md` for local inspection): Part A1 security audit report (12 findings with severity ratings, loss classification, root causes, and evidence).
- [a1-baseline/](a1-baseline/): Byte-for-byte read-only snapshot of `src/`, `.env.example`, and `package.json` from commit `37e604a`, matching every file path and line number cited in `AUDIT.md` (see [a1-baseline/README.md](a1-baseline/README.md)).
- [poc/](poc/): Supplementary local Anvil PoCs (11 total cases together with `test/audit-poc/` in `a282221`).
- [run-poc.sh](run-poc.sh): One-command runner invoked by `make audit-poc` from the repository root; checks out `a282221` in a temporary git worktree and runs all 11 PoCs without modifying the working tree.
