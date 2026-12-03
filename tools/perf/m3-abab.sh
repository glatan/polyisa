#!/bin/bash
# M3 計測: compile bench の ABAB 交差 min-of-3。
# 腕: B=m3-cli-new (二サイト既定) / A=m3-cli-new +POLYISA_JIT_NOCHAIN2
#     / O=m3-cli-base (旧バイナリ参照点)
# 順序は B,A,O,B,A,O,B,A,O のインターリーブ。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
export TMPDIR=$ROOT/.testdata/tmp
mkdir -p "$TMPDIR"
OUT=$ROOT/.testdata/perf
TAG=m3

run_compile() { # $1=label $2=cli $3=extraenv(""/"POLYISA_JIT_NOCHAIN2=1")
  touch crates/os-linux/src/lib.rs
  local s e
  s=$(date +%s.%N)
  env $3 POLYISA_CLI="$2" POLYISA_STATS=1 POLYISA_JIT_PROF=1 POLYISA_CHAIN_MEASURE=1 \
    POLYISA_JIT=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1" \
    tools/selftest/run-emulated.sh "$OUT/$TAG-$1" -- \
    "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  e=$(date +%s.%N)
  local w
  w=$(echo "$e $s" | awk '{printf "%.3f", $1-$2}')
  local ticks
  ticks=$(grep prof_wall_ticks "$OUT/$TAG-$1.log" | awk '{print $NF}')
  local unres
  unres=$(grep "hook unres" "$OUT/$TAG-$1.log" | sed 's/^stats: //')
  echo -e "$1\twall=${w}\tticks=${ticks}\t${unres}" | tee -a "$OUT/$TAG-abab.tsv"
}

: > "$OUT/$TAG-abab.tsv"
for i in 1 2 3; do
  run_compile "new-$i"    "$OUT/m3-cli-new"  ""
  run_compile "single-$i" "$OUT/m3-cli-new"  "POLYISA_JIT_NOCHAIN2=1"
  run_compile "base-$i"   "$OUT/m3-cli-base" ""
done
echo done
