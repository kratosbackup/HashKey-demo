# 安全审计报告：EVM HD 钱包归集服务

- 审计对象：commit `37e604a`（未修改）
- 审计日期：2026-12-28
- 复现 A1 原始代码 PoC 请 `git checkout a282221 && npm run test:poc`。
- 环境：Node v26.15.1、viem 2.58.15、anvil 1.11.0，仅本地链
- 威胁模型：AI 生成代码默认有缺陷；在线服务器的内存、磁盘、日志可被读取；攻击者可向任意充值地址转入任意代币，并可控制外部服务或网络。冷钱包物理安全和链本身的共识安全不在范围内。

## 验证状态

本报告逐行对照 commit `37e604a` 源码核实，并为其中 7 项最具代表性的问题编写了可运行的本地 Anvil 自动化 PoC 验证测试（`test/audit-poc/`，共 9 个用例；沿用本仓库内置的 `node --test` 框架与公开测试助记词，不依赖外网、不涉及主网或真实资金）。每项的“依据”一栏写明结论来源：

- **已实跑（PoC）**：已在本地 Anvil 链上通过 `npm run test:poc` 自动化复现并断言确认。
- **已实跑（原有测试）**：原有 `npm test` 测试用例已覆盖并观察到该行为。
- **代码核对**：逐行跟踪控制流与配置/架构边界得出。

实跑结果：`npm run typecheck` 通过、`npm test` 26/26 通过、`npm run test:poc` 9/9 通过。

## 汇总

| 编号 | 严重度 | 问题 | 依据 |
| --- | --- | --- | --- |
| C-01 | Critical | 在线进程持有能动用全部资金的助记词 | 代码核对 |
| C-02 | Critical | 入账完全相信单一 RPC，也不与余额核对 | 已实跑（PoC：`test/audit-poc/c02-forged-rpc-deposit.poc.ts`） |
| H-01 | High | 一个代币的余额查询失败会停掉所有资产的归集 | 已实跑（PoC：`test/audit-poc/h01-broken-token-halts-sweeping.poc.ts`） |
| H-02 | High | gas 站补给没有金额上限，也不判断是否划算 | 已实跑（PoC：`test/audit-poc/h02-uncapped-gas-topup.poc.ts`） |
| M-01 | Medium | 最终性只看“最新高度减 N”，不看 `safe` / `finalized` | 代码核对 + 官方文档 |
| M-02 | Medium | 幂等键使用区块级 `logIndex`，重组后会错位 | 已实跑（PoC：`test/audit-poc/m02-logindex-reorg-corruption.poc.ts`） |
| M-03 | Medium | 归集完成的判定和充值关联可能与实际转账不符 | 已实跑（PoC：`test/audit-poc/m03-false-sweep-settlement.poc.ts`） |
| M-04 | Medium | 默认模式下，合约内部转账被归集但没有充值记录 | 已实跑（原有测试 `test/collector.test.ts:87-106`） |
| L-01 | Low | 冷地址校验漏掉尚未分配的派生地址 | 已实跑（PoC：`test/audit-poc/l01-l02-config-and-cold-address.poc.ts`） |
| L-02 | Low | 助记词误填到 `MNEMONIC_FILE` 时会被写进日志 | 已实跑（PoC：`test/audit-poc/l01-l02-config-and-cold-address.poc.ts`） |
| L-03 | Low | 三类告警共用一个限流时间戳，会互相压制 | 代码核对 |

## Critical

### C-01 在线进程持有能动用全部资金的助记词

**位置**
- `src/config.ts:81`、`src/config.ts:86`：读入明文助记词并保存在 `Config` 里
- `src/hd.ts:18`、`src/hd.ts:22`：根密钥在进程存活期间常驻
- `src/cli.ts:25-26`：除用法提示外，所有子命令都加载助记词，包括只读的 `deposits` 和 `status`
- `package.json:11-12`、`.env.example:6-7`：支持经 `.env` 明文注入

**利用路径**
1. 按威胁模型，攻击者能读取这台服务器的内存或磁盘。
2. 助记词以明文存在于进程内存，也存在于 `.env` 或 `MNEMONIC_FILE` 指向的文件中。改用 `MNEMONIC_FILE` 只去掉了环境变量这一处暴露，内存和挂载文件仍然可读。
3. 充值地址和 gas 站都由同一份助记词派生，读到一次就等于得到全部私钥。
4. 服务要等够确认数才归集，攻击者不用等，因此能抢先转走新到账的资金。

**最大损失**：所有充值地址的未归集余额、gas 站全部余额，以及今后转入这些地址的全部充值。用户会继续使用旧地址，所以更换助记词不能立即止损。已进入冷地址的资金不受影响。

**修复方案**
1. 把签名移到独立的 KMS/HSM 或隔离的签名服务，在线进程不接触助记词和私钥。
2. 签名端自行执行策略：归集交易的收款方只能是固定冷地址；补 gas 只能发给已登记的充值地址，并有单笔和单日限额。
3. gas 站使用与充值地址无关的独立密钥。
4. 地址分配改用账户级 xpub 或预先生成的地址池。注意：非硬化派生下，xpub 加任意一个子私钥可以推出父私钥，因此子私钥也不能离开签名端。
5. 只读子命令不加载任何密钥。

README 第 45 行已建议高要求场景使用 KMS/HSM，但当前实现没有提供该能力，所以仍按 Critical 计。

### C-02 入账完全相信单一 RPC，也不与余额核对

**位置**
- `src/chain.ts:31`：只有一个 HTTP 数据源
- `src/config.ts:51`：允许明文 `http://`
- `src/scanner.ts:96`、`src/scanner.ts:117-120`、`src/scanner.ts:126-146`：区块、回执和日志直接转成充值
- `src/db.ts:229-236`：直接写成 `confirmed`
- `src/sweeper.ts:200-203`：余额低于门槛时静默出队，不检查是否与已入账金额矛盾

**利用路径**
1. 攻击者控制 RPC 服务商，或在使用 `http://` 时处于网络中间。
2. RPC 对某个区块返回一条链上不存在的、转给攻击者充值地址的 `Transfer` 日志。
3. 服务只检查返回数据之间的哈希衔接，不重算区块头哈希，也不验证回执或日志的证明，于是记为 `confirmed`。
4. README 第 39 行说明 `confirmed` 可用于入账，业务侧据此给攻击者加余额并允许提现。
5. 归集时查到余额不足，只会移出队列，不告警，也不改动充值状态。

反方向同样成立：RPC 隐瞒日志时游标照常前进，该笔充值不再被扫描；对账会把资金归集走，但用户没有入账记录。

**PoC 验证**：`test/audit-poc/c02-forged-rpc-deposit.poc.ts` 在本地 Anvil 前置环回 RPC 代理，向 `eth_getLogs` 注入一笔 1,000,000 代币的伪造 `Transfer` 日志。实测服务将其直接记为 `confirmed`，链上余额为 `0`，归集阶段静默出队且不告警、不回滚虚假入账。

**最大损失**：伪造金额不受链上余额限制，上限是业务侧热钱包中可提现的全部资金。隐瞒日志时，损失为被隐瞒的用户充值未入账。本服务的归集资金不会因此转给攻击者，因为收款方固定为冷地址。

**修复方案**
1. 至少使用两个独立来源（其中一个为自建节点），区块哈希、回执和日志一致才入账。
2. 重算区块头哈希，并用 `receiptsRoot` 验证回执；至少核对 `logsBloom`。
3. 入账前按地址和资产核对：累计充值应等于当前余额加已归集金额，有差异就冻结入账并告警。
4. 非本机 RPC 强制使用 `https`。
5. 大额充值增加人工复核或延迟提现。

## High

### H-01 一个代币的余额查询失败会停掉所有资产的归集

**位置**
- `src/service.ts:71-75`：对账抛错后，同一轮的 `process()` 不执行，`#lastReconcile` 也不更新
- `src/service.ts:96-103`：任一地址、任一代币查询失败都会让整个对账失败
- `src/service.ts:41-43`：启动时任一代币的 `decimals()` 失败就拒绝启动
- `src/sweeper.ts:196-199`、`src/sweeper.ts:182-183`：`balanceOf` 失败不属于 `SweepRejected`，会中断该地址的其余资产

**利用路径**
1. `TOKENS` 中某个代币的 `balanceOf` 开始 revert，例如可升级合约出错；或外部 RPC 只对该调用持续报错。
2. 到了对账时间（进程重启后的第一轮必定对账），`#reconcile` 抛错，`tick()` 在归集之前退出。
3. `#lastReconcile` 没有更新，所以下一轮再次对账、再次失败，如此循环。
4. 扫块在对账之前执行，因此充值仍在入账，但原生币和其他正常代币都不再归集。

地址数乘以代币数越大，一次对账中出现偶发失败的概率越高，也会反复推迟归集。此外，即使不在对账窗口内，`#sweep` 在 `balanceOf` 失败时也不会将其归入 `SweepRejected`（不触发退避），且因代币排序在原生币之前，直接 `break` 会持续阻断同一地址的原生币归集。

**PoC 验证**：`test/audit-poc/h01-broken-token-halts-sweeping.poc.ts` 实测两条路径：路径 1 确认任一代币 `balanceOf` revert 后，`tick()` 持续在对账阶段抛错，充值照常入账但原生币与健康代币零归集；路径 2 确认对账完成后，故障代币在 `#sweep` 中不退避（`attempts = 0`）并永久阻断同地址原生币归集。

**最大损失**：不直接丢失资金，但所有新充值会滞留在热地址，直到人工移除该代币。与 C-01 叠加时，可被盗金额持续累积。

**修复方案**
1. 对账按“地址 + 资产”隔离错误，单项失败只对该项退避并告警。
2. `process()` 不依赖对账是否成功，两者分开调度。
3. 余额查询的合约层失败归入 `SweepRejected`，继续处理同一地址的其他资产。
4. 单个代币初始化失败时只停用该代币，并发出高级别告警。

### H-02 gas 站补给没有金额上限，也不判断是否划算

**位置**
- `src/sweeper.ts:237`：补给额为估算费用的 1.5 倍，没有上限
- `src/sweeper.ts:291-294`：直接采用 RPC 返回的 gas 估算
- `src/sweeper.ts:297-300`、`src/chain.ts:84`：L1 费用计入成本（先乘 1.5 倍），不受 `MAX_FEE_GWEI` 约束；进入 `#topUp` 后再乘 1.5 倍（合计 2.25 倍）
- `src/sweeper.ts:128`、`src/sweeper.ts:162`：上限只检查 L2 的 `maxFeePerGas`
- `src/chain.ts:42-44`：优先费直接采用 RPC 返回值，没有单独上限
- `src/sweeper.ts:200`、`src/sweeper.ts:216-218`：代币只比较数量门槛，不比较归集成本

**利用路径**
- 路径 A，小额消耗：攻击者用多个自己的充值地址反复转入刚好达到 `minSweep` 的代币，每次都触发 gas 站付费。代币仍会计入攻击者的余额，其主要成本只是自己的转账费。
- 路径 B，外部数据异常：RPC 返回偏大的 gas 估算或 L1 费用。只要 gas 站余额足够，一次补给就可以转出其中大部分余额。L1 费用真实飙升时，服务同样不会暂停。

**PoC 验证**：`test/audit-poc/h02-uncapped-gas-topup.poc.ts` 在本地 Anvil 部署模拟 OP Stack `GasPriceOracle`（L1 费用 0.5 ETH），配置 `MAX_FEE_GWEI=100` 且 L2 `baseFee` 正常。实测为归集 1 个代币，单笔补给绕过 `MAX_FEE_GWEI` 直接转出 `>= 1.125 ETH`，导致后续用户的补 gas 因 gas 站余额不足而阻塞。

**最大损失**：gas 站全部余额被转出或耗尽，代币归集随之停止。需要区分的是：转出的部分留在本服务控制的充值地址，不会直接到攻击者手中；真正烧掉的是实际消耗的 gas 费用。

README 第 47 行提示了 `minSweep` 应高于手续费，但代码没有强制，也没有覆盖路径 B。

**修复方案**
1. 设置单笔、单地址单日和全局单日的补给限额，超出后停止并告警。
2. 为每种资产设置 gas 上限，估算值超出就拒绝。
3. 总成本上限同时覆盖 L2 执行费、L1 费用和 operator fee，优先费单独设上限。
4. 用可信价格判断代币价值是否明显高于归集总成本，不划算的先累积。
5. 对同一地址的归集设置最短间隔，合并小额充值。

## Medium

### M-01 最终性只看“最新高度减 N”，不看 `safe` / `finalized`

**位置**：`src/service.ts:66-69`、`src/config.ts:61`（允许为 0）、`.env.example:18`（默认 12）、`.env.example:1-3`（默认链为 HashKey Chain）

**利用路径**
1. HashKey Chain 是 OP Stack L2，出块约 2 秒，默认 12 个确认约为 24 秒。
2. OP Stack 的 `latest` 对应 `unsafe` 区块，数据上 L1 之前仍可能被重组。第三方于 2026-12-27 测得该链 `safe` 落后约 97 块，`finalized` 落后约 643 块。
3. 充值在 24 秒后被记为 `confirmed`，业务侧入账并放行提现。
4. 若该段 `unsafe` 区块随后被重组，充值变为 `orphaned`，但提现已经完成。

**最大损失**：重组窗口内已入账且已提现的充值总额。需要定序器故障、作恶或批次未按时上链，正常情况下少见，所以定为 Medium。

**修复方案**：OP Stack 链以 `finalized` 作为入账边界，小额可用 `safe`；在支持这些标签的链上禁止仅凭区块数入账；`CONFIRMATIONS=0` 只允许本地测试链。

参考：[OP Stack 交易最终性](https://docs.optimism.io/op-stack/transactions/transaction-finality)（文档要求交易所至少等到 `safe`）、[HashKey Chain 实测数据](https://swiftnodes.io/hashkey-chain-rpc/eth_blockNumber)（第三方来源）。

### M-02 幂等键使用区块级 `logIndex`，重组后会错位

**位置**：`src/scanner.ts:140`、`src/db.ts:95`、`src/db.ts:229-236`；`src/db.ts:18` 的注释称其为“交易内的唯一位置”，与实际不符

**利用路径**
1. 一笔交易给 Alice 和 Bob 各转一次代币，日志序号为 5 和 6，两条充值都已入账。
2. 发生超过确认数的重组，同一笔交易进入新区块，前面多了一条日志，序号变成 6 和 7。
3. `(tx, log:6)` 原属 Bob，被更新成 Alice 的充值；`(tx, log:7)` 作为 Bob 的新充值插入；`(tx, log:5)` 保持 `orphaned`。
4. 业务侧按 README 以 `(tx_hash, position)` 去重：`log:7` 是新键，Bob 可能再次入账；`log:6` 已处理过，Alice 的记录可能被跳过。

**PoC 验证**：`test/audit-poc/m02-logindex-reorg-corruption.poc.ts` 在本地 Anvil 用同一笔签名交易（相同 `txHash`）在重组前后分别以 `log:0/log:1` 与 `log:1/log:2` 打包入块。实测重组后库内生成 3 条记录：原 `log:0` 保持 `orphaned`，原属 Bob 的 `log:1` 行被原地改写为 Alice（100、`confirmed`），并新增 `log:2`（Bob、200、`confirmed`）。

**最大损失**：受影响交易中的充值被重复入账或错记给他人，金额以这些充值为限。前提是发生深度重组，具体结果取决于业务侧如何处理 `orphaned`。

**修复方案**：`position` 改为该日志在本交易回执中的序号，重组不会改变它；已有记录的地址、资产和金额不允许原地改写，不一致时新建记录并告警。

### M-03 归集完成的判定和充值关联可能与实际转账不符

**位置**
- `src/sweeper.ts:107-112`：只看 `receipt.status`
- `src/sweeper.ts:133`、`src/sweeper.ts:148`：代币加价重发沿用旧金额，却记录新的快照高度
- `src/db.ts:378-382`：按快照高度把充值标记为已归集

**利用路径**
- 路径 A：代币预演成功，但上链前状态变化，`transfer` 返回 `false` 而不 revert。回执状态仍为成功，服务记录“归集完成”，实际没有转账。
- 路径 B：归集 100 个代币的交易卡住期间，同一地址又到账 50 个。加价重发的金额仍是 100，但快照高度已更新，结算时两笔充值都被关联到这次归集。

**PoC 验证**：`test/audit-poc/m03-false-sweep-settlement.poc.ts` 实测两条路径：路径 A 确认预演通过后合约切为 `returnsFalse = true` 时，回执 `status = success` 使账面记为 `confirmed` 并关联 `sweepTxId`，但冷地址实际收到 `0`；路径 B 确认卡住期间新到账的 5 TKN（低于门槛 10）因加价重发更新 `snapshotBlock` 被误标已归集，实际仍滞留热地址且队列已清空。

**最大损失**：没有直接资金损失。账面会把仍在热地址的代币当成已进入冷地址。余额仍达到门槛时，后续归集会继续处理；路径 B 中剩余金额低于门槛时会一直滞留，而账面显示已归集。

**修复方案**：结算时要求回执中存在由该代币合约发出、收款方为冷地址且金额相符的 `Transfer` 日志；加价重发沿用原快照高度；按实际到账金额核销充值。

### M-04 默认模式下，合约内部转账被归集但没有充值记录

**位置**：`src/config.ts:63`、`.env.example:22`、`src/scanner.ts:114-116`、`src/service.ts:105`

**利用路径**
1. 用户从多签钱包或使用合约批量付款的平台提币到充值地址。
2. 默认的 `toplevel` 模式不识别这类转账，不产生充值记录。
3. 对账发现余额后把资金归集到冷地址，全程没有“资金来源不明”的告警。

原有测试 `test/collector.test.ts:87-106` 已实际运行并确认：冷地址收到资金，而充值记录数为 0。

**最大损失**：所有经合约内部转账到账的原生币充值都不会给用户入账。资金在冷地址，可人工补账。README 第 40 行已说明该限制；仍列出是因为它是默认配置，且发生时没有告警。

**修复方案**：默认使用 `trace`，RPC 不支持时拒绝启动或要求显式确认；对账归集的金额超过已记录充值时，写入“待认领”记录并告警。

## Low

### L-01 冷地址校验漏掉尚未分配的派生地址

**位置**：`src/service.ts:34`、`src/db.ts:195-205`

**利用路径**
1. 运维误把同一助记词派生的、尚未分配的地址（例如序号 7）配置为冷地址。
2. 启动校验只比较 gas 站和已分配地址，因此通过。
3. 资金被归集到热助记词控制的地址；之后该地址还可能被分配给用户，分配时不检查冲突。一旦被分配给某用户，其他用户向冷地址发起的所有归集都会被扫块识别为该用户的 `confirmed` 充值，并进一步触发该地址向自身的循环归集。

**PoC 验证**：`test/audit-poc/l01-l02-config-and-cold-address.poc.ts` 实测将尚未分配的 `index=1` 派生地址配为 `coldAddress` 可顺利启动；后续分配给 `bob` 后，`alice` 的归集被记为 `bob` 的充值并触发 `bob -> coldAddress` 自转归集。

**最大损失**：冷热隔离失效，已归集资金重新暴露在 C-01 的风险下。前提是配置错误。

**修复方案**：启动时检查足够大的派生序号范围和常见派生路径；分配地址时拒绝与冷地址相同的结果；要求冷地址先完成一次签名证明。

### L-02 助记词误填到 `MNEMONIC_FILE` 时会被写进日志

**位置**：`src/config.ts:81`、`src/cli.ts:64`、`src/log.ts:27`

**利用路径**
1. 运维误把助记词本身填到 `MNEMONIC_FILE`。
2. `readFileSync` 报错，错误信息带有完整“路径”，也就是助记词。
3. 该信息原样写入错误日志，能读日志的攻击者即可得到助记词。

**PoC 验证**：`test/audit-poc/l01-l02-config-and-cold-address.poc.ts` 用公开测试助记词调用 `loadConfig` 和 `errorMessage` 确认：报错输出含 `ENOENT` 及完整助记词原文。

**最大损失**：与 C-01 相同，但需要先发生配置错误。

**修复方案**：捕获读取错误，只输出错误码和固定提示，不输出变量内容；读取前检查该值是否像助记词。

### L-03 三类告警共用一个限流时间戳，会互相压制

**位置**：`src/sweeper.ts:39`、`src/sweeper.ts:329-333`；调用处为 `src/sweeper.ts:129`、`163`、`251`

**利用路径**：一条“加价会超过上限”的告警发出后，60 秒内的“gas 站余额不足”会被丢弃。前者持续出现时，后者可能长期发不出来。

**最大损失**：没有直接资金损失，但会推迟发现 gas 站耗尽。

**修复方案**：按告警类型和对象分别限流，并记录被压制的次数。

## 已检查且未发现明显缺陷的部分

| 模块 | 结论与依据 |
| --- | --- |
| HD 派生 | 路径符合 BIP-44，gas 站使用独立账户路径；助记词有校验和检查，序号有边界检查。`src/hd.ts:21`、`26-30`，测试已对照标准向量 |
| 归集收款方 | 代码中归集只发往 `coldAddress`，补 gas 只发往充值地址。`src/sweeper.ts:205`、`239` |
| 未配置的代币 | 日志按合约地址过滤，攻击者自建的假代币不会入账，也不会触发补 gas。`src/scanner.ts:126-133` |
| 失败交易 | 顶层转账检查回执状态，trace 模式忽略失败的调用子树和 `DELEGATECALL`。`src/scanner.ts:117-119`、`165-184` |
| 崩溃恢复 | 签名先落盘再广播，重启后重播同一签名，原有测试确认只归集一次。`src/sweeper.ts:221-227` |
| 加价重发 | 使用相同 nonce，多次签名中只有一笔能上链，所有签名的回执都会检查。`src/sweeper.ts:73-82`、`120-153` |
| 游标与充值写入 | 在同一数据库事务中提交，不会只推进游标而漏写充值。`src/db.ts:225-246` |
| SQL 注入 | 外部输入全部通过参数绑定。`src/db.ts:166-176` |
| 重放保护 | 签名包含配置的 `chainId`，启动时与 RPC 核对，数据库也绑定链和助记词。`src/sweeper.ts:312-314`、`src/service.ts:31-32`、`src/db.ts:179-190` |
| 重复运行 | 对同一数据库的第二个归集进程会被拒绝，进程退出后锁自动释放。`src/db.ts:399-409` |
| 日志中的 RPC 地址 | 实测 HTTP 401、500、连接失败和域名解析失败四种情况，日志均不含 URL 中的密码或 key。`src/log.ts:23-28` |
| 依赖锁定 | `package-lock.json` 中 54 个包都有完整性哈希，来源均为 npm 官方源，没有安装脚本。未查询漏洞数据库 |

## 复现命令

复现 A1 原始代码 PoC 请 `git checkout a282221 && npm run test:poc`。

全部测试仅使用本地 Anvil 链与公开测试助记词，不访问外网、不涉及主网或真实资金：

```bash
npm run typecheck
npm test
npm run test:poc
```

实测输出摘要：

- `npm run typecheck`：退出码 `0`（无类型错误）
- `npm test`：`tests 26 / pass 26 / fail 0`（约 2.2s）
- `npm run test:poc`：`tests 9 / pass 9 / fail 0`（约 1.0s），覆盖 C-02、H-01（路径 1/2）、H-02、M-02、M-03（路径 A/B）、L-01、L-02：
  - `test/audit-poc/c02-forged-rpc-deposit.poc.ts`（1/1 pass）
  - `test/audit-poc/h01-broken-token-halts-sweeping.poc.ts`（2/2 pass）
  - `test/audit-poc/h02-uncapped-gas-topup.poc.ts`（1/1 pass）
  - `test/audit-poc/m02-logindex-reorg-corruption.poc.ts`（1/1 pass）
  - `test/audit-poc/m03-false-sweep-settlement.poc.ts`（2/2 pass）
  - `test/audit-poc/l01-l02-config-and-cold-address.poc.ts`（2/2 pass）

## 建议修复顺序

1. C-01、C-02：密钥移出在线进程，入账改为多来源核对。
2. H-01、H-02：隔离单个代币的失败，给 gas 站加硬性限额。
3. M-01、M-02：上线入账功能之前完成，否则会影响账务正确性。
4. 其余各项。
