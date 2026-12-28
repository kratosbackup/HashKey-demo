.PHONY: demo test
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
