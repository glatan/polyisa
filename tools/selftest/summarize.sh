#!/bin/bash
# devtool selftest:shard の出力ディレクトリを集計し、ネイティブ基準結果との対称性を報告する。
# 使い方: summarize.sh <shard-outdir> [native-log]
set -u
if [ $# -lt 1 ] || [ -z "${1:-}" ]; then
  echo "使い方: summarize.sh <shard-outdir> [native-log]" >&2
  exit 2
fi
OUT=$1
NATIVE=${2:-.local/selftest/native-baseline-full.txt}
cd "$(dirname "$0")/../.."

pass=0; fail=0; ign=0; missing=0; errbin=0
merged=$(mktemp)
trap 'rm -f "$merged"' EXIT

for rc in "$OUT"/*.rc; do
  [ -e "$rc" ] || continue
  name=$(basename "$rc" .rc)
  log="$OUT/$name.log"
  if ! grep -q '^rc=0' "$rc"; then
    # テスト失敗を含むバイナリは rc!=0 になりうるので内容も見る
    if ! grep -aq 'test result' "$log" 2>/dev/null; then
      errbin=$((errbin+1))
      echo "[err] $name ($(cat "$rc"))"
      continue
    fi
  fi
  # NUL を落として連結
  tr -d '\0' < "$log" >> "$merged"
  echo >> "$merged"
done

cargo run -q -p polyisa-devtool -- selftest:compare "$NATIVE" "$merged" 2>/dev/null | grep -E '^\[|symmetry|missing|status' | head -8
echo "binaries with error/no output: $errbin"
