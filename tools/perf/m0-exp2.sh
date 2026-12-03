#!/bin/bash
# M0 追加実験ラウンド2: threshold 拡張 sweep + jemalloc(th16 で)
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=$ROOT/.testdata/perf
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
mkdir -p "$ROOT/.testdata/tmp"

runcompile() {
  local tag=$1; shift
  touch crates/os-linux/src/lib.rs
  local s e
  s=$(date +%s)
  env "$@" POLYISA_JIT=1 POLYISA_STATS=1 \
    EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
    tools/selftest/run-emulated.sh "$OUT/x-$tag" -- \
    "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  e=$(date +%s)
  local rss wt
  rss=$(grep -a peak_rss_bytes "$OUT/x-$tag.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
  wt=$(grep -a prof_wall_ticks "$OUT/x-$tag.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
  echo "$tag: wall=$((e-s))s ticks=${wt:-0} peak_rss_mb=$((${rss:-0}/1048576))"
}

# warm は host seed で代替済み
echo "=== warm SKIP(seed済み) $(date -Is) ==="
true
true
true
true
true

echo "=== threshold sweep拡張 $(date -Is) ==="
runcompile th256 POLYISA_JIT_THRESHOLD=256 POLYISA_JIT_PROF=1
runcompile th4 POLYISA_JIT_THRESHOLD=4 POLYISA_JIT_PROF=1
runcompile th1 POLYISA_JIT_THRESHOLD=1 POLYISA_JIT_PROF=1
runcompile th16b POLYISA_JIT_THRESHOLD=16 POLYISA_JIT_PROF=1
echo "=== jemalloc(th16) $(date -Is) ==="
runcompile je16 POLYISA_JIT_THRESHOLD=16 LD_PRELOAD=/usr/lib/libjemalloc.so
runcompile gl16 POLYISA_JIT_THRESHOLD=16
echo "=== done $(date -Is) ==="
