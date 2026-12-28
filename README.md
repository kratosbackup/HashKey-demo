# 自托管 EVM 归集系统原型（A2）

从单一种子为用户派生充值地址，识别原生币与 ERC-20 充值，达到最终性后归集到离线授权的冷地址。

**只能在本地 Anvil 上运行**：链 ID 固定为 31337，RPC 必须是本机回环地址，两个进程都会强制检查。未经第三方审计，不要用于真实资金。

```
离线：3 名保管人 ──2-of-3 EIP-712 授权──┐
                                        ▼
在线服务（只有 xpub）──Unix socket 提案──▶ Policy Signer（唯一持有私钥）
  扫块 / 账本 / 地址分配 / 广播  ◀──签名──   策略校验 / 签名 / 核验到账
```

## 运行

需要 Node.js ≥ 24、`make` 和 [Foundry](https://getfoundry.sh) 的 `anvil`。npm 依赖会自动安装。

```bash
make demo   # 一次性随机密钥，自动跑完充值到归集
make test   # typecheck，加单测、kill -9 崩溃、重组、property/fuzz 全部测试
```

只跑其中一类：`npm run test:crash`、`npm run test:reorg`、`npm run test:property`。

复现 A1 原始代码的审计 PoC：`make audit-poc`（在临时 worktree 里运行，不动当前目录）。手动方式：`git checkout a282221 && npm ci && npm run test:poc`，只含 `a282221` 自带的用例。

手动部署的顺序：

1. `npm run signer -- init --keys data/signer/keys`：生成测试密钥，只打印 xpub、relayer 地址和 deployment。
2. 保管人和冷钱包各自离线执行 `npm run authorize -- keygen --out <文件>`。
3. 参照 `policy.example.json` 写策略文件（填入保管人地址和代币），再执行
   `npm run signer -- start --keys data/signer/keys --policy policy.json --db data/signer/signer.db --socket data/signer/signer.sock`。
4. 离线依次执行 `authorize request`、`sign`（两名保管人加新冷地址）、`combine`，然后
   `npm run signer -- authorize --socket data/signer/signer.sock --authorization auth.json`。
5. 复制 `.env.example` 为 `.env` 并填写，执行 `npm run online -- start`；用 `npm run online -- address <用户 ID>` 分配地址。

业务侧入账：只认 `npm run online -- deposits` 里 `status = "final"` 的记录，幂等键是 `(txHash, position, index)`；`held` 表示账面与链上余额不符，`orphaned` 需要冲正。

## 文档

- [THREAT_MODEL.md](THREAT_MODEL.md)：资产、信任边界、攻击者能力、安全不变量与对应的属性测试
- [AUDIT.md](AUDIT.md)：第一版代码的安全审计报告（A1）
- [docs/DESIGN.md](docs/DESIGN.md)：信任边界、免 gas 方案论证、崩溃安全、需求与测试对照、A1 缺陷根治对照、已知局限
- [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)：密码学依赖的选型理由
