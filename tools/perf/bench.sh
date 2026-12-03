#!/bin/bash
# polyisa 性能ベンチマーク。host / emu-jit / emu-interp の 3 系統で
# 各ワークロードの wall time を計り、append-only の TSV に記録する。
#
# 使い方: bench.sh <tag> [micro|full]
#   micro: マイクロベンチ5種のみ(数分)
#   full : micro + os-linux コンパイルベンチ(数十分)
# 結果: .testdata/perf/results.tsv (TSV・追記のみ) と .testdata/perf/<tag>-*.log
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TAG=${1:?tag}; MODE=${2:-micro}
OUT=$ROOT/.testdata/perf
mkdir -p "$OUT"
TSV=$OUT/results.tsv
CLI=$ROOT/target/release/polyisa-cli
BENCH=$ROOT/.local/bench
CPU='x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe'
N=3  # min-of-N

[ -x "$CLI" ] || { echo "error: release cli がありません" >&2; exit 2; }
echo "config: jit=${POLYISA_JIT-} mc=${POLYISA_JIT_MC-}${POLYISA_JIT_NOMC-} th=${POLYISA_JIT_THRESHOLD-} maxblock=${POLYISA_JIT_MAX_INSNS-} prof=${POLYISA_JIT_PROF-}" | tee "$OUT/$TAG-config.txt"
GIT=$(git rev-parse --short HEAD 2>/dev/null)
DIRTY=$(git status --porcelain 2>/dev/null | grep -v '^??' | wc -l)
NOW=$(date -Is)

# TSV ヘッダ
[ -f "$TSV" ] || echo -e "date\ttag\tgit\tdirty\tbench\tbackend\twall_s\titers\textra" > "$TSV"

# 時間計測: min-of-N。emu も実行間ばらつきが 7-15% ある実績なので
# micro では min-of-N を使う(compile 級の長いものは交差 A/B で扱う)。
measure() {
  local label=$1 backend=$2; shift 2
  local reps=$N
  local best=999999
  for i in $(seq $reps); do
    local start end
    start=$(date +%s.%N)
    "$@" >/dev/null 2>&1
    end=$(date +%s.%N)
    local w
    w=$(echo "$end $start" | awk '{printf "%.3f", $1-$2}')
    best=$(echo "$best $w" | awk '{print ($2<$1)?$2:$1}')
  done
  echo "$best"
}

# emu 実行ラッパー。$1=jit|interp $2+=command
emu() {
  local backend=$1; shift
  if [ "$backend" = interp ]; then
    POLYISA_JIT=0 POLYISA_X86_STEPS=400000000000 "$CLI" run --cpu "$CPU" "$@"
  else
    POLYISA_JIT=1 POLYISA_X86_STEPS=400000000000 "$CLI" run --cpu "$CPU" "$@"
  fi
}

record() {
  # $1=bench $2=backend $3=wall $4=iters $5=extra
  echo -e "$NOW\t$TAG\t$GIT\t$DIRTY\t$1\t$2\t$3\t$4\t$5" >> "$TSV"
  echo "$1/$2: ${3}s"
}

# ---- マイクロベンチ(反復数は host が 0.3-1s 程度になるよう較正済み) ----
micro() {
  # compute: cpubench 1000000 (素数カウント)
  local w
  w=$(measure compute host "$BENCH/cpubench" 1000000); record compute host "$w" 1000000
  w=$(measure compute jit emu jit "$BENCH/cpubench" 1000000); record compute jit "$w" 1000000
  w=$(measure compute interp emu interp "$BENCH/cpubench" 1000000); record compute interp "$w" 1000000

  # memcpy: memcpbench 16MB x8
  w=$(measure memcpy host "$BENCH/memcpbench" 16 8); record memcpy host "$w" 16x8
  w=$(measure memcpy jit emu jit "$BENCH/memcpbench" 16 8); record memcpy jit "$w" 16x8
  w=$(measure memcpy interp emu interp "$BENCH/memcpbench" 16 8); record memcpy interp "$w" 16x8

  # syscall: scbench 2000 iters
  w=$(measure syscall host "$BENCH/scbench" 2000); record syscall host "$w" 2000
  w=$(measure syscall jit emu jit "$BENCH/scbench" 2000); record syscall jit "$w" 2000
  w=$(measure syscall interp emu interp "$BENCH/scbench" 2000); record syscall interp "$w" 2000

  # mmap churn: mmapbench 100 iters
  w=$(measure mmap host "$BENCH/mmapbench" 100); record mmap host "$w" 100
  w=$(measure mmap jit emu jit "$BENCH/mmapbench" 100); record mmap jit "$w" 100
  w=$(measure mmap interp emu interp "$BENCH/mmapbench" 100); record mmap interp "$w" 100

  # fork+exec: forkbench 50 iters (emu では fork+exec が重いので少なめ)
  w=$(measure forkexec host "$BENCH/forkbench" 50 "$BENCH/truebench"); record forkexec host "$w" 50
  w=$(measure forkexec jit emu jit "$BENCH/forkbench" 50 "$BENCH/truebench"); record forkexec jit "$w" 50
  w=$(measure forkexec interp emu interp "$BENCH/forkbench" 50 "$BENCH/truebench"); record forkexec interp "$w" 50
}

# ---- コンパイルベンチ(os-linux クレート・touch リビルド) ----
compilebench() {
  # os-linux の touch リビルド。依存は emu-target に banked 済みの前提。
  # 分解データ(stats)は $log.log に残る。host 側も同じ touch 条件で測る。
  TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
  touch crates/os-linux/src/lib.rs
  local start end w
  start=$(date +%s)
  CARGO_BUILD_JOBS=1 "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
  end=$(date +%s)
  record compile host $((end-start)) - ""
  for backend in jit interp; do
    local log=$OUT/$TAG-compile-$backend
    touch crates/os-linux/src/lib.rs
    start=$(date +%s)
    if [ "$backend" = interp ]; then POLYISA_JIT=0; export POLYISA_JIT; fi
    POLYISA_STATS=1 POLYISA_JIT_PROF=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1" \
      tools/selftest/run-emulated.sh "$log" -- \
      "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
    end=$(date +%s)
    unset POLYISA_JIT
    record compile "$backend" $((end-start)) - "see $log.log"
  done
}

case "$MODE" in
  micro) micro ;;
  full) micro; compilebench ;;
  *) echo "usage: bench.sh <tag> [micro|full]" >&2; exit 2 ;;
esac
echo "done: $TSV"
