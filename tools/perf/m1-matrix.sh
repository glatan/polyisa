#!/bin/bash
# M1 設計の決定打: allocator 差・seccap 差の matrix(全て th16)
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
    tools/selftest/run-emulated.sh "$OUT/m1-$tag" -- \
    "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  e=$(date +%s)
  local rss wt mu mf nc
  rss=$(grep -a peak_rss_bytes "$OUT/m1-$tag.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
  wt=$(grep -a prof_wall_ticks "$OUT/m1-$tag.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
  mu=$(grep -a "malloc used" "$OUT/m1-$tag.log" 2>/dev/null | tail -1 | sed 's/.*used=\([0-9]*\).*/\1/')
  mf=$(grep -a "arena_free" "$OUT/m1-$tag.log" 2>/dev/null | tail -1 | sed 's/.*arena_free=\([0-9]*\).*/\1/')
  nc=$(grep -a "jit compiled" "$OUT/m1-$tag.log" 2>/dev/null | tail -1 | sed 's/.*compiled=\([0-9]*\).*/\1/')
  echo "$tag: wall=$((e-s))s ticks=${wt:-0} rss_mb=$((${rss:-0}/1048576)) malloc_used_mb=$((${mu:-0}/1048576)) arena_free_mb=$((${mf:-0}/1048576)) ncompiled=${nc:-0}"
}

echo "=== M1 matrix $(date -Is) ==="
# 素の th16(mallinfo 分解の基準)
runcompile base POLYISA_JIT_THRESHOLD=16 POLYISA_JIT_PROF=1
# jemalloc clean(gl16 後なので cache は温い)
runcompile je2 POLYISA_JIT_THRESHOLD=16 LD_PRELOAD=/usr/lib/libjemalloc.so
# jemalloc 再確認(前の je2 で cache が温いまま)
runcompile je3 POLYISA_JIT_THRESHOLD=16 LD_PRELOAD=/usr/lib/libjemalloc.so
# seccap 縮小で translation 蓄積を絞る
runcompile sec16k POLYISA_JIT_THRESHOLD=16 POLYISA_JIT_SECCAP=16384
# seccap 極小
runcompile sec4k POLYISA_JIT_THRESHOLD=16 POLYISA_JIT_SECCAP=4096
echo "=== done $(date -Is) ==="
