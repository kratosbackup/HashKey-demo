#!/bin/sh
# 在临时 worktree 里对 A1 原始代码运行全部审计 PoC，结束后（包括失败和中断）清理。
set -eu

BASE=a282221
cd "$(dirname "$0")/.."
root=$PWD

if ! git cat-file -e "$BASE^{commit}" 2>/dev/null; then
  echo "找不到 commit $BASE；浅克隆请先执行 git fetch --unshallow" >&2
  exit 1
fi

tmp=$(mktemp -d)
cleanup() {
  status=$?
  trap - EXIT
  cd /
  git -C "$root" worktree remove --force "$tmp/repo" 2>/dev/null || true
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

git worktree add --quiet --detach "$tmp/repo" "$BASE"
cp audit/poc/*.poc.ts "$tmp/repo/test/audit-poc/"
cd "$tmp/repo"
npm ci --no-audit --no-fund
npm run test:poc
