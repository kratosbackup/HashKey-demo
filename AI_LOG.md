# AI 使用总结与完整轨迹（AI_LOG）

本文第一部分为一页总结，回答题面指定的三个问题；第二部分索引随仓提交的完整、未删改 AI 轨迹导出（`ai-log/`）。

---

## 一页总结：AI 写错的最重要 3 处、发现方式与工作方式调整

### 1. 第一版归集服务（`37e604a`）测试全绿，却存在 12 处安全与账务缺陷

- **AI 写错了什么**：按题面 A1 原样 prompt 生成的基线代码自带 26/26 本地 Anvil 单测全部通过，但逐行审计后暴露出致命与高危问题：在线进程常驻明文助记词（C-01）；入账单信唯一 RPC 且归集余额不足时静默出队不告警（C-02）；单个代币 `balanceOf` revert 拖死全站所有资产归集（H-01）；OP Stack L1 数据费绕过 `MAX_FEE_GWEI` 还被双重 `1.5×` 放大成 `2.25×` 耗尽 gas 站（H-02）；冷地址仅靠环境变量无独立授权（H-03）；幂等键误用区块级 `logIndex` 导致深度重组后原地篡改 Bob 的入账归属（M-02）。
- **怎么发现的**：不以 AI 汇报的“26/26 单测全过”为验收依据，逐行对照威胁模型审读 `src/*.ts`，并为其中 8 项编写 11 个可运行的本地 Anvil 自动化 PoC（环回 RPC 代理注入伪造 `Transfer`、部署返回 0.5 ETH 的模拟 `GasPriceOracle`、真实 `snapshot/revert` 让同笔 `txHash` 偏移 `logIndex`），全部实跑打穿（`make audit-poc` 11/11）。
- **改了什么工作方式**：把开发顺序改为**“先定威胁模型与可测不变量（`THREAT_MODEL.md`），再写实现”**；将系统拆成两个物理边界清晰的进程（在线侧只持账户级 `xpub`，私钥与策略全部下沉至零 LLM 的确定性 Policy Signer）；任何安全主张都要求配可复现的反例测试。

### 2. A2 重建初版（`120c341` 前后）隐藏了 17 处深度重组、预算与状态机缺陷

- **AI 写错了什么**：
  1. **深度重组与授权互斥（5 处）**：归集被重组回滚后，新旧两份 EIP-3009 授权可能同时有效引发重复扣款；已回滚归集账面仍停在 `settled`；充值消失后付不起手续费的归集永久占住地址；新分叉尚未超过旧游标高度时差额被误记为 `unattributed`；重组后被同地址 `open` 操作阻挡的 `reorged` 操作若释放 nonce 会与 relayer 冲突。
  2. **预算、冷地址与对账状态机（12 处，见 `087790a`、`ea7989e`）**：`gas.topUp` 加价替换未对 `top_up` 与预算取单调最大，导致日预算漏计；冷地址变更后在线侧仍可能重播旧冷地址签名；伪造日志标为 `held` 后仍计入账户余额，阻塞后续真实充值；ERC-20 结算只看任意 `Transfer` 日志而未核验签名机发出的真实到账；原生币含 L1 费用扣减核算偏差。
  3. **并发测试竞态（1 处，见 `2ac3942`）**：全量 210 个用例并发跑时，`tests/reorg.test.ts` 在 `replay.send()` 后直接调 `getTransactionReceipt` 偶发抢在 Anvil 自动出块索引前失败。
- **怎么发现的**：① 补写 1/6/12 块与超确认数真实重组测试及随机属性测试时当场抓出前 5 处；② 引入**跨模型、跨会话的独立只读代码审计**与**变异测试**（故意破坏 14 处 A2 保护逻辑时首轮有 3 处测试竟然没报错，随即补强用例），系统性揪出 `087790a`（8 处）与 `ea7989e`（4 处）；③ 合并后全量并发重跑 `make test` 暴露出 `2ac3942` 竞态。
- **改了什么工作方式**：把**“跨模型独立只读复核 + 逐条删护栏变异测试 + 全量并发回归”**固化为合并门槛。这套经验直接带入 Part B 和 Part C：提前识别出“按签名时间滚动的 24 小时预算会被压住签名延后上链绕过”，改为“得出结论后再满 24 小时才释放”（规则 R17）并用随机时间跳跃属性测试锁死（`tests/property-window.test.ts`）；Part B 12 处护栏与 Part C 20 处 x402 检查全部做过逐条删除变异验证，确认删掉任意一条都有对应测试失败。

### 3. 工程协作层的静默偏航：长指令截断、安全分类器中断与沙箱边界

- **AI 写错了什么 / 出了什么事故**：① A2 粘贴较长需求时在第 6 项末尾被截断，AI 按收到内容交卷，漏掉第 7 项（12 块 Reorg）与属性测试；② 在用 Claude Opus 5.6 编写 A1 攻击 PoC 时，触发了服务端安全分类器中止并黏性降级，任务停在半路（完整记录保留在 `02-claude-part1-audit-9b589d97.jsonl`）；③ 若不加约束，AI 会话默认具备宿主机外部读取、联网或误触无关工具的风险。
- **怎么发现的**：实时核查工具日志、逐项对照题面交付表，并在每次派工前检查输入完整性与工作区权限拦截记录。
- **改了什么工作方式**：
  1. **仓库级最小权限沙箱**：在本仓库本地配置 fail-closed `PreToolUse` 钩子（不入版控），强制工作区外只读拒绝、禁止非回环绑定与外部网络客户端、禁用个人/金融 MCP；外部会话对本仓库业务代码一律只读。
  2. **独立 `git worktree` 隔离**：A2 与 Part B/C 均在独立 worktree 开发并跑通全量测试后再快进合并回 `main`，保证 commit #1（`37e604a`）和 commit #2（`a282221`）原封不动。
  3. **多模型互补接力**：Claude Opus 5.6 负责核心架构、策略证明与文档，触发分类器或需独立验证时无缝切换 Gemini Neon High 补齐 PoC、修补缺陷与全量验收，再结合独立只读审查核对 `AUDIT.md` 论证口径。

---

## 完整 AI 对话与工具轨迹导出（`ai-log/`）

本仓库在 `ai-log/` 下提交了全部 5 个参与代码编写、审计、修复与验证的 AI 会话完整轨迹（合计 890 条原始记录），校验清单见 [ai-log/MANIFEST.json](ai-log/MANIFEST.json)：

| 文件 | 工具与模型 | 负责阶段与对应 Commit | 记录数 |
| --- | --- | --- | ---: |
| [01-claude-part1-build-ecc468d2.jsonl](ai-log/01-claude-part1-build-ecc468d2.jsonl) | Claude Code (`claude-opus-5-6`) | Part A1 原始基线（`37e604a`）与 Part A2 重建（`120c341`） | 248 |
| [02-claude-part1-audit-9b589d97.jsonl](ai-log/02-claude-part1-audit-9b589d97.jsonl) | Claude Code (`claude-opus-5-6`) | Part A1 审计起草、安全分类器中断记录、`AUDIT.md` 修订与 `audit/run-poc.sh`（`7c5e7c0`） | 88 |
| [03-antigravity-part1-poc-4e9925da.jsonl](ai-log/03-antigravity-part1-poc-4e9925da.jsonl) | Antigravity (`gemini-4-neon-high`) | Part A1 源码逐行复核与 6 份本地 Anvil PoC / 9 用例（`a282221`） | 74 |
| [04-antigravity-part1-fixes-4f97588c.jsonl](ai-log/04-antigravity-part1-fixes-4f97588c.jsonl) | Antigravity (`gemini-4-neon-xhigh`) | 审计缺陷修补（`087790a`、`ea7989e`）、Part B+C 合并（`349ec10`）、`AUDIT.md` 口径收紧（`c1fba73`）、竞态修复（`2ac3942`）与全量验收 | 241 |
| [05-claude-part-b-c-cb51d53e.jsonl](ai-log/05-claude-part-b-c-cb51d53e.jsonl) | Claude Code (`claude-opus-5-6`) | Part B 不可信 Agent 调度 + `POLICY.md` + `THREAT_MODEL.md` 损失上界 `L` + 红队套件；Part C x402 v2 买方防护与 `X402.md`（`349ec10`） | 239 |

**导出完整度说明**：所有用户输入、模型回复、可见思考过程、工具调用参数与工具输出、报错及安全分类器中断记录均**原样保留、未做任何删改**。导出脚本仅剥离宿主客户端的传输层冗余封装与宿主机元数据包（如 Claude Desktop 的 `api-request-blob`/`api-request-route`、含宿主账号邮箱的 `attachment` 外壳及不透明的 `thinking.signature` 校验串），并经全文件密钥与个人隐私扫描确认为 0 命中。此外，独立只读复核（含对 `AUDIT.md` 威胁模型、评级准则与损失口径的五项修订建议）来自外部只读会话，已体现在 `c1fba73` 提交记录中。
