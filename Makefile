.PHONY: demo test audit-poc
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
