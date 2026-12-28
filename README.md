# EVM HD 钱包归集服务

从一份助记词派生充值地址，监听原生币和 ERC-20 充值，自动归集到一个冷地址。

需要 Node.js ≥ 24（直接运行 TypeScript，使用内置 SQLite，无需构建）。跑测试还需要 [Foundry](https://getfoundry.sh) 的 `anvil`。

## 使用

```bash
npm install
cp .env.example .env            # 填写 RPC、助记词、冷地址、代币
npm run cli -- gas-station      # 显示 gas 站地址，先往里充一些原生币
npm run cli -- address user-42  # 为用户分配充值地址（幂等）
npm start                       # 启动监听与归集
npm run cli -- deposits user-42 # 查询充值记录
npm run cli -- status           # 游标、队列、在途交易
```

服务运行时可以随时用 CLI 分配地址，下一轮扫块就会生效。

## 工作方式

| 用途 | 派生路径 |
| --- | --- |
| 充值地址 | `m/44'/60'/0'/0/{index}` |
| gas 站 | `m/44'/60'/1'/0/0` |

每轮依次执行：

1. **扫块**（`src/scanner.ts`）：只处理达到 `CONFIRMATIONS` 的区块，按区块哈希取日志。游标、充值和归集队列在同一个数据库事务里提交。重组超过确认数时回滚到共同祖先，相关充值标为 `orphaned`。
2. **跟踪在途交易**（`src/sweeper.ts`）：确认、重播，或以相同 nonce 加价重发。
3. **对账**（`src/service.ts`）：定期检查所有地址余额，兜底扫块没识别到的资金。
4. **归集**：代币先走，gas 不足时由 gas 站补给；原生币最后走。金额以链上余额为准，不是逐笔充值。

交易签名先落盘再广播，崩溃重启后重播同一份签名，不会重复转账。

## 入账须知

- `deposits` 表里 `status = 'confirmed'` 的记录可以用来给用户入账，`(tx_hash, position)` 是幂等键。已入账的记录变成 `orphaned` 时需要业务侧冲正。
- `toplevel` 模式识别不到合约内部转账（部分交易所和多签的提币方式）。这类资金会由对账归集走，但**没有充值记录**。需要给这类充值入账就用 `NATIVE_DETECTION=trace`。
- 转账收税或自动调整余额（rebase）的代币，到账余额可能与 `Transfer` 事件金额不同，不建议加入 `TOKENS`。

## 上线前

- 助记词能动用所有未归集的资金和 gas 站余额。用 `MNEMONIC_FILE` 从密钥管理系统挂载，不要放进镜像或仓库；冷地址的私钥不要出现在这台机器上。更高要求的场景应把 `HdWallet.account()` 换成 KMS/HSM 签名。
- 冷地址先用小额充值走通一遍再放量。
- `minSweep` 应明显高于一次归集的手续费，否则有人可以用小额充值消耗 gas 站。gas 站只放够用的余额。
- 对 `level = "error"` 的日志告警（gas 站余额不足、代币拒绝转账、深度重组、nonce 被占用）。
- 备份数据库。丢失后可用相同顺序重新分配地址恢复派生关系，但 ref 与地址的对应关系只在库里。
- 一个数据库只对应一条链和一份助记词；同一助记词不要同时在同一条链上跑两个库，否则会争用 nonce。

## 测试

```bash
npm test
npm run typecheck
```

集成测试为每个用例启动独立的本地 anvil 链，不访问外网。
