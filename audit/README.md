# Part A1 独立审计区索引

本目录汇总 Part A1 的原始代码只读基线与可复现 PoC，便于评审者就地核对；**审计报告唯一真源仍位于仓库根目录 [AUDIT.md](../AUDIT.md)，原始初始提交 [`37e604a`](https://github.com/kratosbackup/HashKey-demo/tree/37e604ac841b25f7003c99c43afc02d48f7c23f2) 与 [`a282221`](https://github.com/kratosbackup/HashKey-demo/tree/a282221) 均保持原位未改。**

## 目录清单

- [../AUDIT.md](../AUDIT.md)（同目录相对软链接 [AUDIT.md](AUDIT.md) → `../AUDIT.md`，本地 `git clone` 后可就地查阅）：Part A1 安全审计报告（12 项缺陷评级、损失口径、根因分析与验证依据）
- [a1-baseline/](a1-baseline/)：commit `37e604a` 的 `src/`、`.env.example`、`package.json` 逐字节只读快照（与 `AUDIT.md` 路径行号一一对应，详见 [a1-baseline/README.md](a1-baseline/README.md)）
- [poc/](poc/)：补充的本地 Anvil 审计 PoC（配合 `a282221` 中的 `test/audit-poc/` 共 11 个用例）
- [run-poc.sh](run-poc.sh)：一键复现脚本，在仓库根目录执行 `make audit-poc` 即可在临时 worktree 中基于 `a282221` 实跑全部 11 项 PoC，不改动当前工作区
