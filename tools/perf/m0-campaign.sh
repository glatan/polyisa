#!/bin/bash
# M0 計測キャンペーン。全て逐次実行(タイミング計測のため静かなマシンが前提)。
# 1. emu-target のウォーム(現ソースで依存を全ビルド)
# 2. compile ベンチ: os-linux touch リビルド x host/jit/interp
# 3. micro ベンチ 5 種 x host/jit/interp
# 結果は .testdata/perf/results.tsv と個別ログ。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
OUT=$ROOT/.testdata/perf
mkdir -p "$OUT"
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
mkdir -p $ROOT/.testdata/tmp
TSV=$OUT/results.tsv
GIT=$(git rev-parse --short HEAD 2>/dev/null)
CPU='x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe'
CLI=$ROOT/target/release/polyisa-cli
BENCH=$ROOT/.local/bench

[ -f "$TSV" ] || echo -e "date\ttag\tgit\tdirty\tbench\tbackend\twall_s\titers\textra" > "$TSV"
record() {
  echo -e "$(date -Is)\tm0\t$GIT\t0\t$1\t$2\t$3\t${4:-}\t${5:-}" >> "$TSV"
  echo "[$1/$2] ${3}s"
}

echo "=== phase 1: warm emu-target $(date -Is) ==="
POLYISA_JIT=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
  tools/selftest/run-emulated.sh "$OUT/m0-warm" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
echo "warm done rc=$? $(date -Is)"

echo "=== phase 2: compile bench $(date -Is) ==="
# host
touch crates/os-linux/src/lib.rs
s=$(date +%s)
CARGO_BUILD_JOBS=1 "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record compile host $((e-s))

# jit
touch crates/os-linux/src/lib.rs
s=$(date +%s)
POLYISA_JIT=1 POLYISA_STATS=1 POLYISA_JIT_PROF=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
  tools/selftest/run-emulated.sh "$OUT/m0-compile-jit" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record compile jit $((e-s))

# interp
touch crates/os-linux/src/lib.rs
s=$(date +%s)
POLYISA_JIT=0 POLYISA_STATS=1 POLYISA_JIT_PROF=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1 TMPDIR=$ROOT/.testdata/tmp" \
  tools/selftest/run-emulated.sh "$OUT/m0-compile-interp" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record compile interp $((e-s))

echo "=== phase 3: micro bench $(date -Is) ==="
# host は min-of-3・emu は 1 回。時間計測関数。
measure() {
  local backend=$1; shift
  local reps=3
  [ "$backend" != host ] && reps=1
  local best=999999 i
  for i in $(seq $reps); do
    local s e w
    s=$(date +%s.%N)
    "$@" >/dev/null 2>&1
    e=$(date +%s.%N)
    w=$(echo "$e $s" | awk '{printf "%.3f", $1-$2}')
    best=$(echo "$best $w" | awk '{print ($2<$1)?$2:$1}')
  done
  echo "$best"
}
emurun() {
  if [ "$1" = interp ]; then
    POLYISA_JIT=0 POLYISA_X86_STEPS=400000000000 "$CLI" run --cpu "$CPU" "${@:2}"
  else
    POLYISA_JIT=1 POLYISA_X86_STEPS=400000000000 "$CLI" run --cpu "$CPU" "${@:2}"
  fi
}
micropass() {
  local name=$1; shift
  local w
  w=$(measure host "$@"); record "$name" host "$w"
  w=$(measure jit emurun jit "$@"); record "$name" jit "$w"
  w=$(measure interp emurun interp "$@"); record "$name" interp "$w"
}
micropass compute "$BENCH/cpubench" 1000000
micropass memcpy "$BENCH/memcpbench" 16 8
micropass syscall "$BENCH/scbench" 2000
micropass mmap "$BENCH/mmapbench" 100
micropass forkexec "$BENCH/spawnbench-dyn" 50 "$BENCH/truebench-dyn"
echo "=== all done $(date -Is) ==="
