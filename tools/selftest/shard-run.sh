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

# バイナリ stem → crate root の対応表を毎回生成(cargo test は crate root で走る)
mkdir -p "$ROOT/.local/selftest"
cargo metadata --no-deps --format-version 1 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
out={}
for p in d['packages']:
    for t in p['targets']:
        if 'test' in t['kind'] or t['kind']==['lib']:
            out[t['name'].replace('-','_')]=p['manifest_path'].rsplit('/',1)[0]
json.dump(out,open('$ROOT/.local/selftest/binary-cwd.json','w'))
" 2>/dev/null || echo '[shard-run] warn: binary-cwd.json の生成に失敗(既存を使う)' 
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

# バイナリ stem から crate root を引く(cargo test は crate root が cwd)。
# 対応がなければ repo root のままにする。
cwddir() {
  python3 - "$1" "$ROOT/.local/selftest/binary-cwd.json" <<'PYEND'
import json, os, re, sys
stem = re.sub(r"-[0-9a-f]{16}$", "", os.path.basename(sys.argv[1]))
try:
    m = json.load(open(sys.argv[2]))
    print(m.get(stem, ""))
except Exception:
    print("")
PYEND
}

runone() {
  local bin=$1
  local name
  name=$(basename "$bin")
  [ -f "$OUTDIR/$name.rc" ] && return 0  # 再開対応
  local cwd
  cwd=$(cwddir "$bin")
  [ -z "$cwd" ] && cwd=$ROOT
  ( cd "$cwd" && POLYISA_X86_STEPS="${EMU_STEPS:-400000000000}" POLYISA_JIT=1 timeout "${SHARD_TIMEOUT:-1800}" "$CLI" run --cpu "$CPU" \
    --env HOME=/tmp --env PATH=/usr/bin:/bin \
    "$bin" ) > "$OUTDIR/$name.log" 2>&1
  echo "rc=$?" > "$OUTDIR/$name.rc"
}
export -f runone 2>/dev/null || true

mapfile -t BINS < <(python3 - "$ROOT" <<'PYEND'
import glob, os, re, sys
root = sys.argv[1]
pats = sys.argv[2:] if len(sys.argv) > 2 else [root + "/target/debug/deps/polyisa_*", root + "/target/debug/deps/bare_*", root + "/target/debug/deps/sem_unit-*", root + "/target/debug/deps/heavy_*"]
cand = []
for p in pats:
    for f in glob.glob(p):
        base = os.path.basename(f)
        if "." in base:
            continue
        if os.path.isfile(f) and os.access(f, os.X_OK):
            cand.append(f)
# stem ごとに最新のみ
best = {}
for f in cand:
    stem = re.sub(r"-[0-9a-f]{16}$", "", os.path.basename(f))
    if stem not in best or os.path.getmtime(f) > os.path.getmtime(best[stem]):
        best[stem] = f
for f in sorted(best.values()):
    print(f)
PYEND
)
echo "[shard-run] ${#BINS[@]} binaries(after dedup)"

active=0
for bin in ${BINS[@]+"${BINS[@]}"}; do
  runone "$bin" &
  active=$((active+1))
  if [ "$active" -ge "$JOBS" ]; then wait -n; active=$((active-1)); fi
done
wait
done_n=$(ls "$OUTDIR"/*.rc 2>/dev/null | wc -l)
echo "[shard-run] completed $done_n / ${#BINS[@]}"
