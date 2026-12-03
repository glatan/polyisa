#!/bin/bash
# M3 計測: cpubench の ABAB 交差 min-of-3。
# B=m3-cli-new 既定 / A=m3-cli-new +POLYISA_JIT_NOCHAIN2 / O=m3-cli-base
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=$ROOT/.testdata/perf
CPU='x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe'

run() { # $1=label $2=cli $3=extraenv
  local s e w
  s=$(date +%s.%N)
  env $3 POLYISA_JIT=1 POLYISA_X86_STEPS=400000000000 "$2" run --cpu "$CPU" \
    "$ROOT/.local/bench/cpubench" 1000000 >"$OUT/m3-cpu-$1.out" 2>&1
  e=$(date +%s.%N)
  w=$(echo "$e $s" | awk '{printf "%.3f", $1-$2}')
  local ok
  ok=$(tail -1 "$OUT/m3-cpu-$1.out" | grep -c primes)
  echo -e "$1\twall=${w}\tok=${ok}" | tee -a "$OUT/m3-cpu-abab.tsv"
}

: > "$OUT/m3-cpu-abab.tsv"
for i in 1 2 3; do
  run "new-$i"    "$OUT/m3-cli-new"  ""
  run "single-$i" "$OUT/m3-cli-new"  "POLYISA_JIT_NOCHAIN2=1"
  run "base-$i"   "$OUT/m3-cli-base" ""
done
echo done
