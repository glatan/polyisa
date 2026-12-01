#!/bin/bash
# fixture ctest の warm/cold 計測を統一的に行う。before/after 比較用。
# 使い方: bench-fixture.sh <tag> [cold|warm|both]
# 出力: .local/selftest/bench-<tag>.txt に wall/ticks-per-block/hit率を集約
set -u
cd "$(dirname "$0")/../.."
TAG=${1:?tag}; MODE=${2:-both}
TC=$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu
OUT=.local/selftest/bench-$TAG.txt
: > "$OUT"

runone() {
  local label=$1; shift
  local tdir=$1; shift
  local start end
  start=$(date +%s)
  EMU_TARGET_DIR="$tdir" POLYISA_STATS=1 POLYISA_JIT_PROF=1 POLYISA_JIT=1 \
    tools/selftest/run-emulated.sh "/tmp/bench-$TAG-$label" -- \
    "$TC/bin/cargo" test --manifest-path "$PWD/.testdata/cargo-fixtures/ctest/Cargo.toml" >/dev/null 2>&1
  end=$(date +%s)
  local log=/tmp/bench-$TAG-$label.log
  local wall=$((end-start))
  local ticks ran comp hit miss irx
  ticks=$(grep -a prof_guest_ticks "$log" | tail -1 | grep -o '[0-9]*')
  ran=$(grep -a 'jit compiled' "$log" | tail -1 | sed 's/.*ran=\([0-9]*\).*/\1/')
  comp=$(grep -a 'jit compiled' "$log" | tail -1 | sed 's/.*compiled=\([0-9]*\).*/\1/')
  irx=$(grep -a 'jit compiled' "$log" | tail -1 | sed 's/.*ir_interp=\([0-9]*\).*/\1/')
  hit=$(grep -a 'jit_sec' "$log" | tail -1 | sed 's/.*hit=\([0-9]*\).*/\1/')
  miss=$(grep -a 'jit_sec' "$log" | tail -1 | sed 's/.*miss=\([0-9]*\).*/\1/')
  local tpb="-"
  [ -n "$ticks" ] && [ -n "$ran" ] && [ "$ran" -gt 0 ] && tpb=$((ticks/ran))
  echo "$label: wall=${wall}s ticks/block=$tpb compiled=$comp ir_interp=$irx sec_hit=$hit sec_miss=$miss" | tee -a "$OUT"
}

if [ "$MODE" = cold ] || [ "$MODE" = both ]; then
  rm -rf ".testdata/emu-bench-$TAG-cold"
  runone cold "$PWD/.testdata/emu-bench-$TAG-cold"
fi
if [ "$MODE" = warm ] || [ "$MODE" = both ]; then
  runone warm "$PWD/.testdata/emu-target"
fi
