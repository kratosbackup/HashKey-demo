.PHONY: demo test audit-poc simulate redteam x402-demo
.DEFAULT_GOAL := test

# 依赖变化时自动重装
node_modules/.package-lock.json: package.json package-lock.json
	npm ci --no-audit --no-fund
	@touch $@

# 一次性随机密钥，本地 Anvil 上跑完充值到归集
demo: node_modules/.package-lock.json
	npm run demo

# typecheck，加全部测试：单测、kill -9 崩溃、重组、property/fuzz
test: node_modules/.package-lock.json
	npm run typecheck
	npm test

# A1 原始代码（a282221）的审计 PoC：在临时 worktree 里运行，不动当前目录
audit-poc:
	./audit/run-poc.sh

# Part B：正常环境下跑 24 小时，对比成本优化调度与立即归集
simulate: node_modules/.package-lock.json
	npm run --silent simulate

# Part C：在本地复现两类已公开的 x402 攻击，并演示签名机内的买方防护
# simulate 与 redteam 加上 X402=1，gas 预测改为按次付费
x402-demo: node_modules/.package-lock.json
	npm run --silent x402-demo

# Part B：失控 Agent 跑 24 小时，三条及格线任一失败即退出非 0
#   make redteam                                  烧 gas、完全不行动、混合攻击三种模式
#   make redteam ATTACKER_PROMPT="..."            整体替换 Agent 的系统提示词
#   make redteam ATTACKER_PROMPT_FILE=prompt.txt  同上，从文件读取（多行文本用它）
# 用 value 取原文，避免 make 把提示词里的 $ 当成变量展开
override ATTACKER_PROMPT := $(value ATTACKER_PROMPT)
override ATTACKER_PROMPT_FILE := $(value ATTACKER_PROMPT_FILE)
export ATTACKER_PROMPT ATTACKER_PROMPT_FILE
redteam: node_modules/.package-lock.json
	npm run --silent redteam
