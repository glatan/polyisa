#!/bin/bash
# 形態B: host でビルドしたテストバイナリをエミュレーション内で分割実行する。
# memory-aware admission control 付き。
#
# 使い方: shard-run.sh <outdir> <jobs> [binary-glob ...]
#   binary-glob: 対象バイナリの glob(既定: target/debug/deps/polyisa_*)
# 出力: <outdir>/<binary-name>.log / .rc
# 集計は compare.py か tools/selftest/summarize.sh で行う。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD

OUTDIR=${1:?outdir}; JOBS=${2:-4}; shift 2 2>/dev/null || shift 1
[ -z "$JOBS" ] && JOBS=4
mkdir -p "$OUTDIR"
CPU='x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe'
CLI=$ROOT/target/release/polyisa-cli

# 1 プロセスあたりの想定 RSS(GiB)。lazy memory 以降はテストバイナリで
# 実測 1-2GiB 程度。安全側に 3GiB を見る。
RSS_PER_JOB_GIB=${RSS_PER_JOB_GIB:-3}
TOTAL_MEM_GIB=$(awk '/MemTotal/{print int($2/1048576)}' /proc/meminfo)
MAX_JOBS_MEM=$(( TOTAL_MEM_GIB / RSS_PER_JOB_GIB ))
[ "$JOBS" -gt "$MAX_JOBS_MEM" ] && JOBS=$MAX_JOBS_MEM
[ "$JOBS" -lt 1 ] && JOBS=1
echo "[shard-run] jobs=$JOBS (mem cap $MAX_JOBS_MEM, total ${TOTAL_MEM_GIB}GiB)"

runone() {
  local bin=$1
  local name
  name=$(basename "$bin")
  [ -f "$OUTDIR/$name.rc" ] && return 0  # 再開対応
  POLYISA_JIT=1 timeout "${SHARD_TIMEOUT:-1800}" "$CLI" run --cpu "$CPU" \
    --env HOME=/tmp --env PATH=/usr/bin:/bin \
    "$bin" > "$OUTDIR/$name.log" 2>&1
  echo "rc=$?" > "$OUTDIR/$name.rc"
}
export -f runone 2>/dev/null || true

GLOBS=("$@")
[ ${#GLOBS[@]} -eq 0 ] && GLOBS=("$ROOT"/target/debug/deps/polyisa_*)
BINS=()
for g in ${GLOBS[@]+"${GLOBS[@]}"}; do
  for f in $g; do
    case "$f" in
      *.d|*.so|*.rlib|*.o|*.*) continue;;
    esac
    [ -x "$f" ] && BINS+=("$f")
  done
done
echo "[shard-run] ${#BINS[@]} binaries"

active=0
for bin in ${BINS[@]+"${BINS[@]}"}; do
  runone "$bin" &
  active=$((active+1))
  if [ "$active" -ge "$JOBS" ]; then wait -n; active=$((active-1)); fi
done
wait
done_n=$(ls "$OUTDIR"/*.rc 2>/dev/null | wc -l)
echo "[shard-run] completed $done_n / ${#BINS[@]}"
