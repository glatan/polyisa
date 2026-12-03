#!/bin/bash
# jemalloc LD_PRELOAD 実験: 同じ compile ワークロードで peak RSS と
# wall time を glibc malloc と比較する。frame pool 投資の前提実験。
# 使い方: test-jemalloc.sh <tag>
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TAG=${1:-je}
OUT=$ROOT/.testdata/perf
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
JE=/usr/lib/libjemalloc.so
[ -f "$JE" ] || { echo "no libjemalloc"; exit 2; }

for mode in base jemalloc; do
  touch crates/os-linux/src/lib.rs
  s=$(date +%s)
  if [ "$mode" = jemalloc ]; then
    LD_PRELOAD="$JE" POLYISA_JIT=1 POLYISA_STATS=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
      tools/selftest/run-emulated.sh "$OUT/$TAG-compile-$mode" -- \
      "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  else
    POLYISA_JIT=1 POLYISA_STATS=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
      tools/selftest/run-emulated.sh "$OUT/$TAG-compile-$mode" -- \
      "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  fi
  e=$(date +%s)
  rss=$(grep -a peak_rss_bytes "$OUT/$TAG-compile-$mode.log" | tail -1 | grep -o '[0-9]*')
  echo "$mode: wall=$((e-s))s peak_rss_mb=$((rss/1048576))"
done
