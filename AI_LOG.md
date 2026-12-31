# AI 使用总结与完整轨迹（AI_LOG）

上半部分用一页回答题面三个问题；下半部分索引随仓提交的完整 AI 轨迹（`ai-log/`，只做隐私脱敏）。

## 一页总结：AI 写错的最重要 3 处

### 1. 第一版测试全绿，却有 12 处安全／账务缺陷

- **写错了什么**：按 A1 原样 prompt 生成的 `37e604a` 自带 26/26 单测全绿，实际却有 12 处缺陷：在线进程常驻明文助记词、入账只信单个 RPC、OP Stack L1 费用绕过 `MAX_FEE_GWEI` 并被放大到 2.25×、重组后篡改入账归属等。
- **怎么发现的**：不把“测试全过”当验收，逐行对照威胁模型审读源码，为其中 8 项写了 11 个本地 Anvil PoC，全部实跑复现（`make audit-poc` 11/11）。
- **改了什么工作方式**：先写威胁模型和可测不变量，再写实现；拆成只持 `xpub` 的零密钥在线服务和确定性 Policy Signer（零 LLM、唯一持钥）；每条安全主张都要有能复现的反例测试。

### 2. 重建后单测全绿，状态机和 `L = $2,350` 仍被击穿

- **写错了什么**：EIP-3009 授权未过期就提前标 `failed`、释放敞口，40 分钟打穿 `L`；`reset-breaker` 后残留授权仍可落地；`#authorizationNonce` 轻信代币自报的 `authorizationState`；viem 默认开启 EIP-3668 CCIP-Read，让 Watchdog 在恶意合约下 48 小时 0 告警。
- **怎么发现的**：多轮跨模型冷启动白盒红队，每轮都在本地 Anvil 实跑复现，再攻击修复本身寻找新绕过。
- **改了什么工作方式**：固定为“先红后绿回归测试 + 删护栏变异测试 + 多模型独立攻防闭环”，每个缺陷都留下永久回归测试，全套测试增至 908/908。

### 3. AI 容易走偏方向陷入极端细节优化，以及安全证明与文档过度承诺

- **写错了什么**：① AI 容易走偏方向，在题面核心过关线与 8 类要求已稳固后，仍反复揪着远超题面范围的极端边界（如自编拜占庭木马代币、限页代理多阶段洪泛）无止境开启修复循环，且局部补丁本身又会引入新状态机边界；② 早期安全证明与文档存在过度承诺（不变量缺前置假设、文档与实现漂移，以及早期长指令截断漏做第 7 项）。
- **怎么发现的**：跳出局部红队循环，回头逐行对照题面原文与五项评分权重做全局复核，并结合跨模型形式化审计（Codex 用 Z3 验算 41 组推论与 17,496 组穷举）与自动化文档一致性测试（`day.test.ts`）。
- **改了什么工作方式**：由人工设定明确的收敛止损标准（聚焦题面核心过关线与真实场景，不对超纲假设无限打补丁），并在 R42 把所有安全承诺改写为带显式假设（A1–A14）的范围保证、逐条绑定可运行测试。

---

## 完整轨迹索引（`ai-log/`）

截至 `ef51e6c`，`ai-log/` 收录 **76 个会话**的轨迹（仓内全部 75 个沙箱原生会话 + 1 个外部主协调思考会话）：**81 个 JSONL 文件，共 24,072 条原始记录**，另有 2 个 Claude Code 落盘的完整工具输出文本，总计约 104 MB，单文件均小于 15 MB（外部主协调段按 `≤ 8 MB` 分片）。每个文件的格式、记录数、字节数、SHA-256、模型、首末时间戳、角色和对应 commit 见 [ai-log/MANIFEST.json](ai-log/MANIFEST.json)。

### 有写入／执行权限的会话（8 个，覆盖 `37e604a` 至 `ef51e6c` 的全部代码、测试与文档 commit）

| 文件 | 工具与模型 | 阶段与 commit | 记录数 |
| --- | --- | --- | ---: |
| [01-claude-part1-build-ecc468d2.jsonl](ai-log/01-claude-part1-build-ecc468d2.jsonl) | Claude Code（`claude-opus-5-6`） | A1 原始基线 `37e604a`、A2 重建 `120c341` | 248 |
| [02-claude-part1-audit-9b589d97.jsonl](ai-log/02-claude-part1-audit-9b589d97.jsonl) | Claude Code（`claude-opus-5-6`） | A1 审计起草、安全分类器中断记录、`7c5e7c0` | 88 |
| [03-antigravity-part1-poc-4e9925da.jsonl](ai-log/03-antigravity-part1-poc-4e9925da.jsonl) | Antigravity（`gemini-4-neon-high`） | A1 源码复核与 Anvil PoC `a282221` | 74 |
| [04-antigravity-part1-fixes-4f97588c.jsonl](ai-log/04-antigravity-part1-fixes-4f97588c.jsonl) | Antigravity（Gemini 4 Neon） | A2 修补、Part B+C 合并、前三轮红队修复，至 `23a410a` | 870 |
| [04b-antigravity-r5-r28-fixes-4f97588c-cont.jsonl](ai-log/04b-antigravity-r5-r28-fixes-4f97588c-cont.jsonl) | 同上会话续篇 | R5–R28 全部修复 commit（`acd0d2b` 至 `28e7ec0`） | 2,035 |
| [05-claude-part-b-c-cb51d53e.jsonl](ai-log/05-claude-part-b-c-cb51d53e.jsonl) | Claude Code（`claude-opus-5-6`） | Part B 调度与 `POLICY.md`／`THREAT_MODEL.md`、Part C x402（`349ec10`） | 239 |
| [06-antigravity-redteam-d55fbc15.jsonl](ai-log/06-antigravity-redteam-d55fbc15.jsonl) | Antigravity（Gemini 4 Neon） | 沙箱内红队前四轮 | 412 |
| [06b-antigravity-redteam-r5-r23-d55fbc15-cont.jsonl](ai-log/06b-antigravity-redteam-r5-r23-d55fbc15-cont.jsonl) | 同上会话续篇 | 红队 R5–R23 及复测 | 830 |
| [07-…ecc468d2-cont.part1](ai-log/07-claude-r29-r45-ecc468d2-cont.part1.jsonl) / [part2](ai-log/07-claude-r29-r45-ecc468d2-cont.part2.jsonl) | `01` 会话续篇（`claude-opus-5-6`） | R29 `b73668d` 至 R43 `a789aeb`、R42 证明重写、R45-02/03 前半 | 1,609 + 2,005 |
| [08-antigravity-r45-0fa59562.jsonl](ai-log/08-antigravity-r45-0fa59562.jsonl) | Antigravity（`gemini-4-neon-xhigh`） | R45 续做 `e66dc4d` | 263 |
| [09-antigravity-r47-c874cf63.jsonl](ai-log/09-antigravity-r47-c874cf63.jsonl) | Antigravity（`claude-opus-5-5-high`） | R47 实现 `ef51e6c` | 233 |

### 独立只读验证与外部协调会话（68 个）

| 位置 | 内容 | 会话数 |
| --- | --- | ---: |
| [10-codex-math-and-planD/](ai-log/10-codex-math-and-planD/) | Codex：`05d6cc4` 跨家族白盒审查与两轮 `THREAT_MODEL.md` 形式化数学审计（`01a2c38b`）；方案 D R43 三路审查和两次重试，额度与分类器中断原样保留（`01a2c970-*`、`01a2c974-*`） | 6 |
| [audits/](ai-log/audits/) `01`–`03` | 早期红队 worker、双路终审（Claude 形式化审查、Neon 第二路） | 3 |
| [audits/](ai-log/audits/) `04`–`41` | R16、R23–R41 冷启动白盒终审（R35 起按 Signer／Online／Supply／Diff 分路） | 38 |
| [audits/](ai-log/audits/) `42`–`61` | 方案 D：R42 三条及格线、R43 调度与 3 路 Claude、R44 调度与 4 路 Claude 及 Neon 复核、R46 四路、R48 两路复核与面试官视角全卷审阅（`033dd66d`） | 20 |
| [audits/62-…3d32fc47.part1](ai-log/audits/62-orchestrator-takehome-3d32fc47.part1.jsonl) / [part2](ai-log/audits/62-orchestrator-takehome-3d32fc47.part2.jsonl) | 外部主协调会话 `3d32fc47` 的纯 HashKey 思考与调度段（涵盖威胁模型、架构重构、多模型攻防循环与收敛决策；前期无关个人事务与隐私细节已脱敏排除） | 1 |

### 导出原则与权限边界

- **逐条完整**：仓内全部 75 个开发与审计沙箱会话 100% 完整未截取，保留每条用户输入、模型回复、可见思考、工具调用与输出、报错、钩子拦截和安全分类器中断（0 删减、0 重排）；`62-orchestrator-takehome-3d32fc47` 为外部主协调会话的纯 HashKey 思考与调度段，前期无关个人事务与隐私细节已脱敏排除。`01`–`06` 保持原封存内容，本轮只把 `02`、`05` 里 4 处 Darwin 临时路径换成 `/tmp`，并脱敏 `04` 里一条隐私扫描正则中的 6 处学校域名。之后继续的会话用续篇文件（`04b`、`06b`、`07`）从下一条记录接上。
- **只剥离宿主封装**：Claude Code 与 `01` 一致，只保留 user/assistant 记录，去掉 `api-request-blob`/`route`、宿主 `attachment` 外壳、遥测行、`thinking.signature` 和自动压缩的辅助调用（压缩摘要本身仍在轨迹中）；Codex 把厂商基础指令、宿主 developer 消息、工具 schema 和不透明的 `encrypted_content` 换成 `[STRIPPED…]` 标记；Antigravity 直接导出 `transcript_full.jsonl`（外部主协调会话导出 `transcript.jsonl` 对应段）。
- **隐私脱敏**：真实姓名、操作者称呼、宿主用户名、临时路径、主机名、个人 GitHub 账号、个人邮箱、账号与聊天 ID、无关机构／学校／项目名、私人工作区名称与路径，以及私人交付与宿主配置记录，都替换为 `[REDACTED…]` 占位符。对全部 Git 跟踪文件和 `ai-log/**` 扫描上述项与 API key、私钥样式，结果均为 0 命中；轨迹中仅出现 Anvil 公开测试助记词／私钥和公开 BIP-39 测试向量。
- **权限边界**：仓库级 fail-closed 钩子禁止工作区外写入、外网客户端和个人 MCP；只读验证与外部协调会话不改代码，结论作为修复输入交给写入会话。本封装会话及其封口 commit 发生在导出之后，不在清单内。
