# 依赖选型

原则：不自己实现密码学原语；能用 Node 内置就不加依赖；每个依赖都要能说清审计状况。审计信息于 2026-12-28 从各项目仓库核对。

## 密码学相关

| 依赖（锁定版本） | 用途 | 使用位置 |
| --- | --- | --- |
| `@scure/bip39` 2.5.0（直接） | 生成与校验助记词、助记词转种子 | 仅签名机 |
| `@scure/bip32` 1.7.0（经 viem） | HD 派生：签名机用私钥，在线服务用 xpub | 两侧 |
| `@noble/curves` 1.9.1（经 viem） | secp256k1 签名与公钥恢复 | 签名机签名；离线工具签名；验签 |
| `@noble/hashes` 1.8.x / 2.5.0（经上述库） | Keccak-256、HMAC-SHA512、PBKDF2 | 两侧 |
| `viem` 2.58.15（直接） | 交易序列化、EIP-712、ABI 编码、RPC | 两侧 |
| `node:crypto`（内置 OpenSSL） | 公钥解压缩；测试中的独立参考实现 | 在线服务、测试 |

### `@scure/bip39`、`@scure/bip32`

- **审计**：两者的 1.0.x 版本由 Cure53 于 2022 年 1 月独立审计，由以太坊基金会资助（[报告](https://cure53.de/pentest-report_hashing-libs.pdf)）；2.2.0 为作者自审。来源：[scure-bip39](https://github.com/paulmillr/scure-bip39#security)、[scure-bip32](https://github.com/paulmillr/scure-bip32#security)。
- **选型**：最初为以太坊的 `js-ethereum-cryptography` 开发，除同作者的 noble/scure 外没有其他运行时依赖。常见替代 `bip39` / `bip32`（bitcoinjs 系）依赖更多，且会引入第二套曲线与哈希实现。
- **注意**：锁定版本晚于独立审计的版本，不能说“当前版本已审计”。为此测试里用 `node:crypto` 按规范重写了一遍派生，对 1,000 个地址逐一比对（`test/derivation.test.ts`）。

### `@noble/curves`

- **审计**：其中覆盖 `secp256k1` 的是 Trail of Bits 对 0.7.3 的审计（2023 年 2 月）；Kudelski（1.2.0，2023 年 9 月）覆盖相关抽象模块；Cure53（1.6.0，2024 年 9 月）主要针对其他曲线。项目还列出 Trail of Bits 对 2.3.0 的全范围审计（2026 年 8 月）。来源：[noble-curves](https://github.com/paulmillr/noble-curves#security)。
- **注意**：viem 锁定的是 1.9.1，不在 2.3.0 那次审计之内。viem 升级到 2.x 后应跟进。
- **选型**：viem 本身依赖它，另选 `secp256k1`（原生绑定）或 `elliptic` 只会增加第二套实现。原生绑定的抗侧信道能力更好，但引入编译与安装脚本；`elliptic` 历史上有多个签名验证漏洞，不考虑。
- **侧信道**：作者明确说明纯 JS 无法保证恒定时间，也无法可靠清零内存。这是选择“签名机独立进程”的原因之一，生产环境应改用 KMS/HSM。

### `@noble/hashes`

- **审计**：Cure53 于 2022 年 1 月审计 1.0.0，由以太坊基金会资助。来源：[noble-hashes](https://github.com/paulmillr/noble-hashes#security)。
- **选型**：Node 内置的 `sha3-256` 是 NIST SHA-3，与以太坊的 Keccak-256 填充不同，不能替代。

### `viem`

- **审计**：未找到公开的独立安全审计报告。它的密码学原语全部来自上面的 noble/scure。
- **风险与对策**：风险集中在交易与 EIP-712 的编码。测试把签出的交易重新解析后核对收款地址、金额和方法选择器，并由真实 EVM（Anvil）和 Solidity 合约独立验签。
- **选型**：对比 `ethers`，viem 直接复用 noble/scure，类型更严格，且能把“构造并签名”与“广播”分开，适合签名机不广播的结构。

### 没有引入的

- **多签或门限签名库**：冷地址授权只需要两份独立的 EIP-712 签名，用现有的公钥恢复即可，不需要门限密码学。
- **OpenZeppelin**：`MockUSD` 只用于本地测试，为便于通读而自写。生产代币不由本系统部署。

## 其他

| 依赖 | 用途 | 说明 |
| --- | --- | --- |
| `zod` 4.6.7 | 校验 IPC 请求、策略与配置 | 签名机的第一道关口；使用 `strictObject` 拒绝多余字段 |
| `node:sqlite`（内置） | 两侧账本 | 免去原生模块；WAL + `synchronous=FULL` |
| `solc` 0.8.36（仅开发） | 编译测试合约 | 用 `overrides` 把 `tmp` 固定到 0.2.7，修复其已知漏洞 |

`package-lock.json` 锁定全部版本和完整性哈希，安装使用 `npm ci`。
