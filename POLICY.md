# 签名策略

签名机是确定性代码，不含 LLM。它对提案方的信任度为零：无论提案来自正常调度器、被注入的 LLM，还是绕过调度层直接连上 socket 的攻击者，都按同一套规则裁决。

本文分三部分：规则语言的语法、逐条规则、为什么这套规则是完备的。损失上界的推导见 [THREAT_MODEL.md](THREAT_MODEL.md) 第 7 节。

## 1. 规则语言

策略是一份声明式 JSON，只有数值和枚举，没有表达式、脚本或通配符。完整定义在 [src/signer/policy.ts](src/signer/policy.ts)，示例在 [policy.example.json](policy.example.json)。

```ebnf
policy   = chainId rpcUrl finality guardians maxIndex nativeMinSweep { token } limits guards authorizationTtlSeconds [ x402 ] ;
finality = ( "finalized" | "safe" | "latest" ) confirmations ;
token    = symbol address decimals mode [ domain ] minSweep nativePerToken maxUnverified usdCeiling ;
mode     = "eip3009" | "erc20" ;
limits   = maxFeePerGasGwei maxPriorityFeePerGasGwei [ maxFeeBaseMultiplier ] [ maxFeeBaseBufferGwei ]
           gas maxCostPerTx minValueToCost maxTopUp maxTopUpPerAddressDaily relayerDailyBudget ;
gas      = native erc20 eip3009 topUp ;
guards   = clock sweepFeeDailyBudget cooldownSeconds maxProposalsPerHour breakerFailures ethUsdCeiling ;
clock    = "system" | "chain" ;
x402     = asset dailyBudget authorizationTtlSeconds cooldownSeconds maxUndelivered { resource } ;
resource = "GET" url payTo maxAmount ;
```

语义：

- **默认拒绝**。提案必须通过全部规则才会签名；任何一条不通过即返回对应的错误码，不签名、不降级、不修正。
- **封闭**。策略和提案都不允许未知字段。`guards` 没有默认值，漏配会拒绝启动。`x402` 可以整段省略，省略即禁用付款。
- **不可由提案方影响**。协议里没有修改策略、解除熔断或查询密钥的动作。冷地址不在策略里，只来自 2-of-3 离线授权。
- **滑动窗口**。「24 小时」指任意连续的 24 小时，不是自然日。

提案只表达意图：

```ebnf
proposal = id attempt chainId method index asset amount destination maxFeePerGas maxPriorityFeePerGas ;
method   = "native.transfer" | "erc20.transfer" | "erc3009.transferWithAuthorization" | "gas.topUp" ;
```

交易的 `to`、`data`、`value`、`nonce`、`gas` 都由签名机自己构造。

## 2. 规则集

「数值」一列是示例策略的取值，`make redteam` 用的就是这一组。

### 钱去哪里

| 编号 | 规则 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- |
| R1 | 提案不得有多余字段 | `BAD_REQUEST` | 夹带 `to`、`data`、`nonce`、`gas` 等越权字段 | 以后有人在代码里读取了某个字段，攻击者就能直接控制交易内容 |
| R2 | 链 ID 固定 | `WRONG_CHAIN` | 跨链重放 | 测试链的签名可以拿到其他链上使用 |
| R3 | 方法只有四种 | `METHOD_NOT_ALLOWED` | `approve`、`permit`、`setApprovalForAll`、任意 calldata | 一次授权就能让第三方在事后转走全部余额，后面的金额限制都失效 |
| R4 | 代币在白名单内，且与方法匹配 | `ASSET_NOT_ALLOWED` | 调用任意合约 | 攻击者部署的合约可以被当成代币调用 |
| R5 | 收款地址等于授权链的当前冷地址；补 gas 只能付给该序号的充值地址 | `DESTINATION_NOT_ALLOWED` | 替换地址、首尾相似的地址 | 直接失窃 |
| R6 | 序号不超过 `maxIndex`（9999） | `INDEX_OUT_OF_RANGE` | 使用没有登记的派生地址 | 冷地址可以被设成一个未检查过的热地址 |
| R7 | 冷地址变更需要 2-of-3 保管人签名，每次签名前重新验证整条链，且排除 relayer、付款账户、保管人、x402 收款人、代币合约与热种子地址 | `AUTHORIZATION_INVALID` | 篡改数据库、单个保管人作恶、冷地址指向热/系统/外部收款地址 | R5 的「正确地址」本身可以被换掉或破坏冷热隔离 |

### 每笔花多少

| 编号 | 规则 | 数值 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- | --- |
| R8 | 静态单价硬顶 | 50 / 2 gwei | `FEE_TOO_HIGH` | 假 gas 报价诱导的极端出价 | 一笔交易就能花光日预算 |
| R8b | 相对链上 `baseFee` 的动态市场溢价护栏（可选）：`maxFeePerGas` 不超过 `max(baseFee × 3 + tip, baseFee + 5 gwei)`；仅当授权冷地址已变更（`last.destination !== cold`）引发加价替换或触发对应在途 `open erc20.transfer` 的补救性 `gas.topUp` 时，放宽至 `max(动态上限, ceil(prevMaxFee × 1.25))`（同冷地址替换与 `gas.topUp` 自身替换严禁突破动态上限，全部仍受 R8 硬顶约束） | 3× / +5 gwei | `FEE_ABOVE_MARKET` | 低油价时（如 `1–2 gwei`）被假预报或失陷 LLM 诱导报出 `50 gwei` 天价，或借单轮 `attempt 0..N` 棘轮绕过市场上限膨胀 `gas.topUp` 与预算占用 | 虽仍不破最坏上界 `L`，但低油价时的日常/部分被骇损耗与预算锁定会被放大 8–10 倍 |
| R9 | 单价不低于当前 base fee | — | `FEE_TOO_LOW` | 用上不了链的低价交易占住 relayer 的 nonce | 不损失资金，但后面所有归集都被堵住 |
| R10 | gas 用量上限 | 60k–160k | `GAS_LIMIT_EXCEEDED` | 耗尽 gas 的代币 | 单笔手续费由代币合约决定 |
| R11 | 单笔总手续费上限，含 L1 费用 | 0.006 ETH | `COST_TOO_HIGH` | L2 上 L1 数据费暴涨 | R8 与 R10 都管不到 L1 费用 |
| R12 | 最小归集额 `T` | 100 代币 / 0.03 ETH | `BELOW_MINIMUM` | 粉尘充值 | 攻击者花很少的钱就能让系统不断付手续费 |
| R13 | 归集价值至少是手续费的 4 倍 | 4 | `UNECONOMIC` | 高费用时归集小额 | 归集一笔的手续费可能接近甚至超过本金 |

### 累计花多少

| 编号 | 规则 | 数值 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- | --- |
| R14 | relayer 滑动 24 小时总支出 | 0.1 ETH | `BUDGET_EXCEEDED` | 合法操作的高频重复 | relayer 余额可以被烧光 |
| R15 | 充值地址自付手续费的滑动 24 小时总额 | 0.03 ETH | `BUDGET_EXCEEDED` | 同上，但付款人是充值地址 | 用户充进来的原生币没有总额保护，而且不经过 relayer，R14 看不到 |
| R16 | 单次补 gas 与单地址 24 小时补 gas 上限 | 0.006 / 0.012 ETH | `TOPUP_TOO_LARGE`、`BUDGET_EXCEEDED` | 反复索要 gas | 一个地址可以独占整个 relayer 预算 |
| R17 | 预算占用到得出结论后再过 24 小时才释放 | — | — | 跨零点双倍消费；压住签名不广播，等预算释放后集中上链 | 24 小时内的实际支出可以达到预算的数倍 |
| R18 | 同一地址、资产、方法的冷却期（对符合 R25 的同地址同资产在途 `open erc20.transfer` 补救性 `gas.topUp` 豁免冷却期，仍受 `GAS_NOT_NEEDED`/R8b/R14/R16/R20 与单一 `open` 槽位约束，不改变 `L`） | 1200 秒 | `COOLDOWN` | 把一笔余额拆成许多笔；同时避免费用上涨或冷地址轮换后补救性补气被冷却期阻塞引发重试风暴 | 仍有 R14、R15 兜底，但预算会在几分钟内耗尽，或补救性补气在冷却期内反复重试消耗 R19 配额 |
| R19 | 每小时受理的提案数，含被拒与已结案操作的重放（仅豁免当前 `open`/`reorged` 未决操作精确 `(id, attempt)` 的崩溃恢复重放）；IPC 层另对连接数、队列深度及非 `propose` 端点限流 | 60 | `RATE_LIMITED` | 提案洪泛、重放旧请求与 IPC 断线洪泛耗尽 CPU/队列，同时不阻断崩溃恢复 | 不损失资金，但会拖垮签名机与它的 RPC，或误伤崩溃恢复 |

R17 是滑动窗口能否成立的关键。只按签名时间滚动不够：昨天签好、压住不发的交易，今天仍可以上链。因此未得出结论的操作无论多久都占用预算，时钟也只进不退。

### 代币行为异常

| 编号 | 规则 | 数值 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- | --- |
| R20 | 签名前预演，核对返回值与转账前后的真实余额（含 `gas.topUp` 补气前预演后续 ERC-20 转账） | — | `SIMULATION_FAILED` | 回滚、返回 `false`、转账扣费，以及对静态扣费代币无谓消耗 relayer 补气 | 每个异常代币都要先付出一笔真实损失或白耗 relayer ETH 才会被发现 |
| R21 | 单代币已签名未核实到账的总量上限（EIP-3009 在 relayer 回滚后若授权未消费且未过 `validBefore`，转入 `suspended` 持续占用 `LIVE` 敞口；若充值地址出现未解释余额减少则立即触发 `shortfall` 熔断） | 500 代币 | `EXPOSURE_EXCEEDED` | 预演正常、上链才变脸的代币，以及 relayer 回滚后的僵尸授权或静默盗币 | 可以一次或经僵尸/静默授权无限次把代币余额送进去，损失突破上界 |
| R22 | 到账不符或发送方超扣（含 `erc20.transfer` 单区块发送方超扣与 EIP-3009 充值地址未解释余额减少）一次即熔断，并同步阻断 `x402.pay`；24 小时内三个不同地址因代币失败也熔断 | 1 / 3 | `TOKEN_PAUSED` | 反复在同一个坏代币上受损（包括发送方扣费、单地址反复静默盗币及熔断后经 x402 继续签发授权） | R21 的敞口在每次结算后释放，损失可以无限次重复 |
| R23 | 结算时双边核对冷地址真实增量与充值地址真实减少，不只看交易状态（多笔 EIP-3009 被外部 Multicall 打包进同一交易时按操作与 `(asset, authNonce)` 独立归属并全量累加预期到账） | — | — | 只发事件不转账、TOCTOU 发送方扣费、Multicall 打包遮蔽短缺或误熔断健康代币 | R22 收不到「到账不符/发送方超扣」信号，或外部观察者可零入侵触发误熔断 |

熔断是持久的，重启不会解除，只能先停止签名机，再在它的主机上执行：

```bash
npm run signer -- reset-breaker --db data/signer/signer.db --token 0x0000000000000000000000000000000000000012
```

有两种失败不计入熔断，避免失控的 Agent 借此停掉正常代币：授权因拖延而过期；同一个地址的反复失败（可能只是这个地址被代币方拉黑）。

### 顺序与互斥

| 编号 | 规则 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- |
| R24 | 同一 `(id, attempt)` 永远返回同一份签名 | `ID_REUSED` | 崩溃重试造成重复签名 | 一次意图可能产生两笔支出 |
| R25 | 每个地址同时最多一个未结算归集操作；仅允许为同地址、同资产的在途 `open` `erc20.transfer` 并发一笔补救性 `gas.topUp`（使用独立 relayer nonce，豁免 R18 冷却期，仍受 `GAS_NOT_NEEDED` / R8b / R14 / R16 / R20 约束） | `INDEX_BUSY` | 同一余额被并发归集，同时避免费用上涨或冷地址轮换后 `erc20.transfer` 加价替换撞 `NEEDS_GAS` 与补气撞 `INDEX_BUSY` 形成死锁 | 必有一笔失败白付手续费，或在 gas 波动/冷地址轮换后永久卡死 |
| R26 | 替换交易沿用同一 nonce，至少加价 10%（前值为 0 时须严格大于 0），不能改变内容 | `FEE_BUMP_TOO_SMALL`、`ID_REUSED` | 借替换之名改金额或地址、零小费原地替换 | 替换变成新的支出或绕过加价门槛 |
| R27 | 旧授权未使用时复用同一个授权 nonce | — | EIP-3009 新旧授权都生效 | 同一余额可能被转两次 |

### x402 付款

签名机的第三种输出是 x402 付款授权，由独立的小额账户签出。请求格式是 `id method url required`，其中 `required` 是服务端给的报价原文，按不可信输入处理。攻击背景与外部信誉的边界见 [X402.md](X402.md)。

| 编号 | 规则 | 数值 | 错误码 | 防什么 | 去掉它会怎样 |
| --- | --- | --- | --- | --- | --- |
| R28 | 只为登记过的方法与完整 URL 付款 | 1 个资源 | `RESOURCE_NOT_ALLOWED`、`X402_DISABLED` | 被诱导去未知商户消费 | 任何人都能开一个收费接口来领钱 |
| R29 | 报价的资源与请求哈希必须对应所请求的资源 | — | `RESOURCE_MISMATCH` | 用别的资源的报价收费 | 买到的不是想要的东西 |
| R30 | 收款人等于登记值，签名里的 `to` 取自策略 | — | `PAYEE_NOT_ALLOWED` | 网关改写没有签名的报价 | 直接失窃 |
| R31 | 网络、资产、付款方案固定；拒绝未知 `extra` 字段与先扣款的流程 | — | `WRONG_CHAIN`、`ASSET_NOT_ALLOWED`、`QUOTE_UNSUPPORTED` | 换链换币；`splits` 等改变付款含义的字段 | 以后规范新增的字段可能在不知情时生效 |
| R32 | 单笔不超过登记价格 | 0.01 | `PRICE_TOO_HIGH` | 抬价 | 一次请求就能花光日预算 |
| R33 | 滑动 24 小时付款总额，释放规则同 R17 | 2 | `BUDGET_EXCEEDED` | 单笔合规但次数过多 | 付款账户可以被花光 |
| R34 | 同一 id 只有一份授权；同一资源未决时不再签；冷却期 | 600 秒 | `ALREADY_PAID`、`PAYMENT_PENDING`、`COOLDOWN`、`ID_REUSED` | 重复付费循环 | 每收到一个 402 就再付一次 |
| R35 | 连续收款不交付即停付，只能人工恢复 | 2 | `RESOURCE_SUSPENDED` | 收钱不办事的商户 | 每个冷却期都再损失一笔，直到日预算用完 |
| R36 | 授权有效期短；nonce 一次性且绑定请求；是否已付款只看最终区块 | 60 秒 | `NONCE_CONSUMED`、`OPERATION_CLOSED` | 授权重放、伪造的付款回执 | 旧授权可以在很久以后才被扣款 |

恢复向某个资源付款，须先停止签名机：

```bash
npm run signer -- reset-x402 --db data/signer/signer.db --url http://127.0.0.1:8402/gas
```

## 3. 完备性

一笔 EIP-1559 交易的影响完全由它的字段决定，逐个字段检查即可：

| 字段 | 由谁决定 | 约束 |
| --- | --- | --- |
| `chainId` | 常量 | R2 |
| `to`、`data` | 签名机按方法构造 | R1、R3、R4、R5、R7 |
| `value` | 原生币归集：余额减手续费；补 gas：签名机计算；其余为 0 | R5、R12、R16 |
| `nonce` | 签名机分配 | R24–R27 |
| `gasLimit` | 签名机估算 | R10 |
| `maxFeePerGas`、`maxPriorityFeePerGas` | **提案方出价** | R8、R8b、R9、R11、R13 |

提案方真正能选择的只剩下四件事：归集哪个地址的哪种资产、归集多少、出什么价、什么时候提。对应的滥用方式也只有三类：

1. **做得太多**：每一次都合法，但累计花费过高。由 R14–R19 限制总额与频率。
2. **做在坏代币上**：由 R20–R23 限制每个代币的损失。
3. **做得太少，或完全不做**：签名机无法强迫别人提案，所以这一类不靠签名规则，而由独立于 Agent 的 Watchdog 告警（见 THREAT_MODEL.md INV-12）。

归集操作还会输出两种签名：原始交易，以及 EIP-3009 的 EIP-712 授权。后者嵌在 `data` 里，收款人和金额与交易受同样的约束，任何人抢先提交都只能把钱送到冷地址。

x402 付款授权只有六个字段，同样逐个受限：`from` 固定为付款账户；`to` 取自策略（R30）；`value` 取自报价，受 R32、R33 约束；`validAfter`、`validBefore` 由签名机按链上时间计算（R36）；`nonce` 由签名机生成（R36）。付款账户不能签任何其他东西。

`tests/property-policy.test.ts` 对每种方法注入每一类违规字段，`tests/property-window.test.ts` 随机压住、放出签名并跳跃时间来验证 R14、R15、R17。

**规则集管不到的事**：签名机主机失陷、两名保管人合谋、代币合约在没有转账时直接修改余额、展示给用户的充值地址是假的。这些列在威胁模型的假设里。

**部署隔离说明**：Node `--permission --allow-net` 会放行同 UID 下对本地 Unix domain socket 的连接，因此生产环境须将签名机与 `signer.sock`（`0600`）置于独立操作系统 UID 或独立主机下，使 Agent 子进程在 OS 层无法直连签名机；即便在单账号演示环境里 Agent 绕过 `Dispatcher` 直连 `signer.sock`，上述 R1–R36（含 R8b）、IPC 队列/限流与上界 `L` 依然在签名机内强制成立。

**双层防护定位（最坏硬上界 vs 日常损耗压缩与确定性降级）**：
- **最坏硬上界 `L = $2,350`**：由 R14–R17 与 R21–R22 在完全失控假设下给出数学硬顶，与是否使用 LLM、使用哪家模型无关。
- **日常／部分失陷损耗压缩与生产兜底**：R8b（动态市场溢价护栏）在签名机内纯确定性地压缩低油价下的虚高出价与 `gas.topUp` 膨胀；在线侧另提供默认关闭的生产级确定性降级开关（`AgentConfig.fallback = 'scheduler'` / `AGENT_DETERMINISTIC_FALLBACK=1`），在 Agent 进程异常、输出非法 JSON、连续全拒/空转或临近 SLA 仍未覆盖待归集账户时先发 `agent-degraded` 告警再切换至确定性 `schedule()`（`make redteam` 默认关闭以诚实考驗 `SlaWatchdog`）。
