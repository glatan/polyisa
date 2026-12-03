#!/bin/bash
# M0 追加実験(JIT  backend は決定済みなので JIT のみ・各 30s 程度):
# 1. RT_COUNT: machine code exec 内の helper 分布
# 2. threshold sweep: warmup コストの tradeoff (16/64/256)
# 3. jemalloc: allocator 差し替えの RSS/時間への影響
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=$ROOT/.testdata/perf
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
mkdir -p "$ROOT/.testdata/tmp"

runcompile() {
  # $1=tag、残りは host 側 env(KEY=VAL 空白区切り)
  local tag=$1; shift
  touch crates/os-linux/src/lib.rs
  local s e
  s=$(date +%s)
  env "$@" POLYISA_JIT=1 POLYISA_STATS=1 \
    EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
    tools/selftest/run-emulated.sh "$OUT/x-$tag" -- \
    "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  e=$(date +%s)
  local rss
  rss=$(grep -a peak_rss_bytes "$OUT/x-$tag.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
  echo "$tag: wall=$((e-s))s peak_rss_mb=$((${rss:-0}/1048576))"
}

echo "=== rt count $(date -Is) ==="
runcompile rtcount POLYISA_RT_COUNT=1 POLYISA_JIT_PROF=1
echo "=== threshold sweep $(date -Is) ==="
runcompile th16 POLYISA_JIT_THRESHOLD=16 POLYISA_JIT_PROF=1
runcompile th256 POLYISA_JIT_THRESHOLD=256 POLYISA_JIT_PROF=1
echo "=== jemalloc $(date -Is) ==="
runcompile je LD_PRELOAD=/usr/lib/libjemalloc.so
echo "=== done $(date -Is) ==="
