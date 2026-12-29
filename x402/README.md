# Part C（x402 v2）独立索引区

本目录汇总 Part C（x402 v2 协议安全分析、买方侧确定性防护与规范修改提案）的导航入口，便于评审者就地核对；**完整报告唯一真源仍位于仓库根目录 [X402.md](../X402.md)。**

## 一键运行

在仓库根目录执行：

```bash
make x402-demo          # 复现 C1 两类公开论文攻击，并演示 C2 买方防护与 C3 请求绑定
npm run test:x402       # 运行 C1 / C2 / C3 全部自动化回归与 24h 集成测试
make simulate X402=1    # 24 小时模拟中将 gas 预测接口切换为 x402 v2 按次付费
make redteam X402=1     # 红队对抗环境中叠加被逐小时篡改的 x402 收费报价
```

## 目录与源码对照

- [../X402.md](../X402.md)（同目录相对软链接 [X402.md](X402.md) → `../X402.md`，本地 `git clone` 后可就地查阅）：Part C 完整报告（C1 攻击复现与根因、C2 买方防护与 `L_x402 = $2.10`、C3 规范修改提案）
- **C1 公开论文攻击复现**（跨资源替换 `arXiv:2605.30998 F1`、抢先结算叠加重复付费 `arXiv:2605.11781 Attack I-B`）：
  - 演示与攻击驱动：[../src/x402/demo.ts](../src/x402/demo.ts)、[../src/x402/attack.ts](../src/x402/attack.ts)
  - 协议端组件：[../src/x402/client.ts](../src/x402/client.ts)、[../src/x402/resource-server.ts](../src/x402/resource-server.ts)、[../src/x402/facilitator.ts](../src/x402/facilitator.ts)、[../src/x402/market.ts](../src/x402/market.ts)
  - 自动化复现测试：[../tests/x402/c1-repro.test.ts](../tests/x402/c1-repro.test.ts)
- **C2 买方侧确定性 Guard（R28–R36，独立付款账户与 `L_x402 = $2.10`）**：
  - 核心实现：[../src/signer/x402-guard.ts](../src/signer/x402-guard.ts)（运行于 Policy Signer 进程内，复核 R28–R36 与代币熔断状态）
  - 防护回归测试：[../tests/x402/c2-guard.test.ts](../tests/x402/c2-guard.test.ts)、[../tests/x402/integration.test.ts](../tests/x402/integration.test.ts)
- **C3 规范修改提案（请求绑定 `nonce`、客户端／服务端向后兼容与降级防护）**：
  - 绑定编码与测试向量：[../src/shared/x402.ts](../src/shared/x402.ts)
  - 绑定与兼容性测试：[../tests/x402/c3-binding.test.ts](../tests/x402/c3-binding.test.ts)
