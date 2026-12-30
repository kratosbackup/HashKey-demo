# AI 使用总结与完整轨迹（AI_LOG）

本文第一部分为一页总结，回答题面指定的三个问题；第二部分索引随仓提交的完整 AI 轨迹导出（`ai-log/`，仅作隐私脱敏）。

---

## 一页总结：AI 写错的最重要 3 处、发现方式与工作方式调整

### 1. 第一版归集服务（`37e604a`）测试全绿，却存在 12 处安全与账务缺陷

- **AI 写错了什么**：按题面 A1 原样 prompt 生成的基线代码自带 26/26 本地 Anvil 单测全部通过，但逐行审计后暴露出致命与高危问题：在线进程常驻明文助记词（C-01）；入账单信唯一 RPC 且归集余额不足时静默出队不告警（C-02）；单个代币 `balanceOf` revert 拖死全站所有资产归集（H-01）；OP Stack L1 数据费绕过 `MAX_FEE_GWEI` 还被双重 `1.5×` 放大成 `2.25×` 耗尽 gas 站（H-02）；冷地址仅靠环境变量无独立授权（H-03）；幂等键误用区块级 `logIndex` 导致深度重组后原地篡改 Bob 的入账归属（M-02）。
- **怎么发现的**：不以 AI 汇报的“26/26 单测全过”为验收依据，逐行对照威胁模型审读 `src/*.ts`，并为其中 8 项编写 11 个可运行的本地 Anvil 自动化 PoC（环回 RPC 代理注入伪造 `Transfer`、部署返回 0.5 ETH 的模拟 `GasPriceOracle`、真实 `snapshot/revert` 让同笔 `txHash` 偏移 `logIndex`），全部实跑打穿（`make audit-poc` 11/11）。
- **改了什么工作方式**：把开发顺序改为**“先定威胁模型与可测不变量（`THREAT_MODEL.md`），再写实现”**；将系统拆成两个物理边界清晰的进程（在线侧只持账户级 `xpub`，私钥与策略全部下沉至零 LLM 的确定性 Policy Signer）；任何安全主张都要求配可复现的反例测试。

### 2. 重建与强化后仍隐含 19 处深层状态机与数学上界漏洞（实弹击穿 `L = $2,350`）

- **AI 写错了什么**：即使在 211/211 单测与属性测试全绿之后，独立四轮红队攻防仍打穿了多层隐蔽缺陷：
  1. **EIP-3009 结算状态机三连绕过（`CRIT-1`、`R2-CRIT-1`、`R3-CRIT-1`，分别在 `f42e3e1`、`d7afb76`、`78ecacb` 根治）**：relayer 交易 revert 只消耗 relayer nonce，EIP-3009 授权在 `validBefore` 前仍是“僵尸有效授权”，早期 `settle()` 立刻标 `failed` 释放敞口，导致 40 分钟打穿 `L = $2,350`；随后修复又被“恶意代币静默盗币且不写 `authorizationState`”以及“成功结算／`claimedAuthorizationByOther` 早退出口漏检发送方余额守恒”连续绕过。
  2. **Multicall 批次打包与抢跑误熔断（`CRIT-2`、`HIGH-1`、`HIGH-2`）**：`#arrived` 与 `claimedByOther` 按整个 `txHash` 排他去重，导致恶意代币可遮蔽短缺，且零入侵外部 mempool 观察者打包 2 笔正常归集重复 3 次即可永久熔断健康 `MockUSD`；OP Stack `rollupFee()` 未含 65B 签名导致零波动低估真实 L1 费用 87.6%（`HIGH-3`）。
  3. **深度重组、崩溃恢复与 Rebase 边界（`087790a`、`ea7989e`、`R2-HIGH-1`、`R2-MED-1/2`）**：`gas.topUp` 加价未取单调最大；`held(deficit)` 假事件被正向 rebase 误放行；崩溃重放被 `RATE_LIMITED` / `DESTINATION_SUPERSEDED` 误关导致全局 relayer nonce 队列永久死锁；Watchdog 冷启动非单调二分对 1 秒新存款误报 `SLA BREACH`；重组合并冷地址轮换使 `property-system.test.ts`（`FUZZ_SEED=2286745732`）不收敛。
- **怎么发现的**：不满足于“写完代码自己写单测自证”，在隔离沙箱内派出独立红队会话（`06-antigravity-redteam-d55fbc15.jsonl`）不限 24h、自主白盒读码并编写 20+ 个真实 Anvil 攻击 PoC 与真实 LLM（`gemini-4-neon-medium` + `X402=1`）24h 实弹演练，连续执行四轮“**独立攻击 → 逐项修补 → 攻击修复逻辑本身找新绕过 → 回归复测**”，直到第四轮确认 0 绕过放行（全量测试由 211 增至 233/233）。
- **改了什么工作方式**：把**“多轮独立白盒对抗复测 + 逐条删护栏变异测试（A2 14 处 / Part B 12 处 / Part C 20 处）+ 全部出口统一做余额守恒核查 + 永久回归沉淀进 `tests/`”**固化为合并门槛，不再相信单轮修复或局部断言。

### 3. 工程协作层的静默偏航：长指令截断、安全分类器中断与沙箱边界

- **AI 写错了什么 / 出了什么事故**：① A2 粘贴较长需求时在第 6 项末尾被截断，AI 按收到内容交卷，漏掉第 7 项（12 块 Reorg）与属性测试；② 用 Claude Opus 5.6 编写 A1 攻击 PoC 时触发服务端安全分类器中止并黏性降级（完整保留在 `02-claude-part1-audit-9b589d97.jsonl`）；③ 若不加约束，AI 会话默认具备宿主机外部读取、联网或误触无关工具的风险。
- **怎么发现的**：逐项对照题面交付表核查输出、实时审阅工具日志与权限拦截记录。
- **改了什么工作方式**：
  1. **仓库级最小权限沙箱**：本地配置 fail-closed `PreToolUse` 钩子（不入版控），强制工作区外只读拒绝、禁止非回环绑定与外部网络客户端、禁用个人/金融 MCP；外部会话对本仓库业务代码一律只读。
  2. **独立 `git worktree` 隔离**：A2 与 Part B/C 均在独立 worktree 开发验证后再合并回 `main`，保证 commit #1（`37e604a`）和 commit #2（`a282221`）原封不动，并在 `audit/a1-baseline/` 与 `audit/AUDIT.md` 软链接提供就地只读对照。
  3. **多模型互补接力**：Claude Opus 5.6 负责核心架构、策略证明与文档；触发分类器或需要高强度对抗红队与核心状态机修补时无缝切换 Gemini 4 Neon（High / XHigh），形成攻防闭环。

---

## 完整 AI 对话与工具轨迹导出（`ai-log/`）

本仓库按仓库权限边界，在 `ai-log/` 下逐条收录了**全部 6 个具本仓库写入／沙箱实测权限的 AI 会话完整轨迹**（合计 **1,931 条**原始记录，覆盖截至封口前 `f1be237` 的全部代码、测试与文档提交），校验清单见 [ai-log/MANIFEST.json](ai-log/MANIFEST.json)：

| 文件 | 工具与模型 | 负责阶段与对应 Commit | 记录数 |
| --- | --- | --- | ---: |
| [01-claude-part1-build-ecc468d2.jsonl](ai-log/01-claude-part1-build-ecc468d2.jsonl) | Claude Code (`claude-opus-5-6`) | Part A1 原始基线（`37e604a`）与 Part A2 重建（`120c341`） | 248 |
| [02-claude-part1-audit-9b589d97.jsonl](ai-log/02-claude-part1-audit-9b589d97.jsonl) | Claude Code (`claude-opus-5-6`) | Part A1 审计起草、安全分类器中断记录、`AUDIT.md` 修订与 `audit/run-poc.sh`（`7c5e7c0`） | 88 |
| [03-antigravity-part1-poc-4e9925da.jsonl](ai-log/03-antigravity-part1-poc-4e9925da.jsonl) | Antigravity (`gemini-4-neon-high`) | Part A1 源码逐行复核与 6 份本地 Anvil PoC / 9 用例（`a282221`） | 74 |
| [04-antigravity-part1-fixes-4f97588c.jsonl](ai-log/04-antigravity-part1-fixes-4f97588c.jsonl) | Antigravity (`gemini-4-neon-xhigh` / `high` / `medium`) | A2 缺陷修补（`087790a`、`ea7989e`）、Part B+C 合并（`349ec10`）、`AUDIT.md` 收紧（`c1fba73`）、竞态修复（`2ac3942`）、`tests/` 与 LLM 通道（`ef1f53b`、`df8713c`、`f25e275`）、三轮红队漏洞根治（`f42e3e1`、`d7afb76`、`78ecacb`）、`audit/a1-baseline/`、`audit/README.md`、`audit/AUDIT.md` 软链接与三巨头 API/OAuth 双路径（`92139e4`、`13e9917`、`f1be237`） | 870 |
| [05-claude-part-b-c-cb51d53e.jsonl](ai-log/05-claude-part-b-c-cb51d53e.jsonl) | Claude Code (`claude-opus-5-6`) | Part B 不可信 Agent 调度 + `POLICY.md` + `THREAT_MODEL.md` 损失上界 `L` + 红队套件；Part C x402 v2 买方防护与 `X402.md`（`349ec10`） | 239 |
| [06-antigravity-redteam-d55fbc15.jsonl](ai-log/06-antigravity-redteam-d55fbc15.jsonl) | Antigravity (`gemini-4-neon-xhigh` / `high`) | 仓库沙箱内 4 轮独立白盒对抗红队攻击与真实 LLM 24h `make redteam X402=1` 实弹验证（发现并复测验证全部 19 项漏洞关闭，最终放行） | 412 |

**导出完整度与权限边界说明**：
- 所有用户输入、模型回复、可见思考过程、工具调用参数与工具输出、报错及安全分类器中断记录均**逐条保留**，没有增删或重排任何一条记录，仅作隐私脱敏：仓库之外的个人配置文件原文、宿主用户名、个人称呼、私人工作区路径、提交邮箱与账号 ID 均替换为 `[REDACTED…]` 占位符。导出脚本仅剥离宿主客户端的传输层冗余封装与宿主机元数据包（如 Claude Desktop 的 `api-request-blob`/`api-request-route`、含宿主账号邮箱的 `attachment` 外壳及不透明的 `thinking.signature` 校验串），并将 `04` 号轨迹中 3 处推送前隐私扫描正则里出现的作者另一非提交个人账号名透明脱敏为 `[REDACTED_PERSONAL_GITHUB_HANDLE]`，经全文件密钥、个人隐私与主网关键字扫描确认为 0 命中。
- 本目录严格按权限边界收录上述 6 条沙箱内会话，100% 覆盖截至 `f1be237` 的全部代码、测试与文档变更（仅本轮最后 1 次纯归档 `ai-log/` 封口提交发生在导出之后）。其余跨模型独立只读审查／统筹验收会话对本仓库严格只有只读权限，未直接修改任何仓库代码或 Git 历史，其审查结论作为修复输入已保留在 `04` 与 `05` 号轨迹中。
