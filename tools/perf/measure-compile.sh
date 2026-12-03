#!/bin/bash
# os-linux touch リビルドの両 backend 分解計測(M0-3)。
# host/jit/interp を同条件(touch リビルド・-j1)で測り、emu 側は
# POLYISA_STATS+JIT_PROF の分解を .testdata/perf/ に残す。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TAG=${1:-m0}
OUT=$ROOT/.testdata/perf
mkdir -p "$OUT"
TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
export EMU_TARGET_DIR=$ROOT/.testdata/selfhost-target
TSV=$OUT/results.tsv
GIT=$(git rev-parse --short HEAD 2>/dev/null)
NOW=$(date -Is)
[ -f "$TSV" ] || echo -e "date\ttag\tgit\tdirty\tbench\tbackend\twall_s\titers\textra" > "$TSV"

record() {
  echo -e "$NOW\t$TAG\t$GIT\t0\tcompile\t$1\t$2\t-\t${3:-}" >> "$TSV"
  echo "compile/$1: ${2}s"
}

# host
touch crates/os-linux/src/lib.rs
s=$(date +%s)
CARGO_BUILD_JOBS=1 "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record host $((e-s))

# emu jit
touch crates/os-linux/src/lib.rs
s=$(date +%s)
POLYISA_STATS=1 POLYISA_JIT_PROF=1 POLYISA_JIT=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1" \
  tools/selftest/run-emulated.sh "$OUT/$TAG-compile-jit" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record jit $((e-s)) "see $OUT/$TAG-compile-jit.log"

# emu interp。run-emulated.sh は変数が未設定だと 1 を export するため、
# 明示的に 0 を渡す(cli は 0/空/未設定を無効と判定する)。
touch crates/os-linux/src/lib.rs
s=$(date +%s)
POLYISA_JIT=0 POLYISA_STATS=1 POLYISA_JIT_PROF=1 EMU_EXTRA_ENV="CARGO_BUILD_JOBS=1" \
  tools/selftest/run-emulated.sh "$OUT/$TAG-compile-interp" -- \
  "$TC/bin/cargo" build -p polyisa-os-linux --offline >/dev/null 2>&1
e=$(date +%s)
record interp $((e-s)) "see $OUT/$TAG-compile-interp.log"
echo done
