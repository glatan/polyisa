#!/bin/bash
# M2 検証シリーズ: noircache の効果測定(ircache 無効化の速度コストと
# メモリ削減のトレードオフ)。マルチクレート強制のため依存を touch してから。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=$ROOT/.testdata/perf
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
mkdir -p "$ROOT/.testdata/tmp"

touch crates/os-linux/src/lib.rs
s=$(date +%s)
env POLYISA_JIT=1 POLYISA_STATS=1 POLYISA_JIT_NOIRCACHE=1 \
  EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
  tools/selftest/run-emulated.sh "$OUT/m2-noircache" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
rss=$(grep -a peak_rss_bytes "$OUT/m2-noircache.log" 2>/dev/null | tail -1 | grep -o '[0-9]*')
ir=$(grep -a "jitmem" "$OUT/m2-noircache.log" 2>/dev/null | tail -1 | sed 's/.*irc_ir_mb=\([0-9]*\).*/\1/')
echo "noircache: wall=$((e-s))s rss_mb=$((${rss:-0}/1048576)) irc_ir_mb=${ir:-?}"
