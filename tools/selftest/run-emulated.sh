#!/bin/bash
# polyisa エミュレーション内でコマンド（主に cargo test）を実行する共通ランナー。
# x86-64 ホスト専用。他アーキテクチャのホストは JIT がなく実用にならないため明示エラーとする。
#
# 使い方:
#   run-emulated.sh <log-prefix> -- <command...>
# 環境変数:
#   POLYISA_CLI      polyisa-cli バイナリ（既定: target/release/polyisa-cli）
#   EMU_TARGET_DIR   エミュレーション用 CARGO_TARGET_DIR（既定: .testdata/emu-target）
#   EMU_HOME         ゲスト HOME（既定: .testdata/emu-home）
#   EMU_STEPS        ステップ予算（既定: 400000000000）
#   EMU_EXTRA_ENV    追加で渡す環境変数（スペース区切り KEY=VAL）
#   POLYISA_JIT      1 なら JIT 有効（既定で有効。0 でインタプリタ）
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD

if [ "$(uname -m)" != "x86_64" ]; then
  echo "エラー: エミュレーション内セルフテストは x86-64 ホスト専用（他アーキテクチャは JIT 未対応）" >&2
  exit 2
fi

if [ $# -lt 2 ]; then
  echo "使い方: run-emulated.sh <log-prefix> -- <command...>" >&2
  exit 2
fi
LOGPREFIX=$1; shift
[ "${1:-}" = "--" ] && shift
[ $# -ge 1 ] || { echo "使い方: run-emulated.sh <log-prefix> -- <command...>" >&2; exit 2; }

TC=${RUSTUP_TOOLCHAIN_DIR:-$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}
POLYISA_CLI=${POLYISA_CLI:-$ROOT/target/release/polyisa-cli}
EMU_TARGET_DIR=${EMU_TARGET_DIR:-$ROOT/.testdata/emu-target}
EMU_HOME=${EMU_HOME:-$ROOT/.testdata/emu-home}
EMU_CARGO_HOME=${EMU_CARGO_HOME:-$ROOT/.testdata/emu-cargo-home}
EMU_STEPS=${EMU_STEPS:-400000000000}

if [ ! -x "$POLYISA_CLI" ]; then
  echo "エラー: $POLYISA_CLI が見つからない（cargo build --release -p polyisa-cli でビルドが必要）" >&2
  exit 2
fi
mkdir -p "$EMU_TARGET_DIR" "$EMU_HOME" "$EMU_CARGO_HOME"

# JIT は polyisa-cli が host 側 env の POLYISA_JIT で判断する(opt-in)。
# 既定で有効にするため、呼び出し側で未設定ならここで立てる。
if [ "${POLYISA_JIT-1}" != "0" ]; then export POLYISA_JIT=1; fi
JITENV=()

# host 側の診断変数(POLYISA_STATS 等)は polyisa-cli が直接読む。
# 呼び出し側で POLYISA_STATS=1 を環境に設定しておけば自動で効く。

# shellcheck disable=SC2206
EXTRA=(${EMU_EXTRA_ENV:-})
ENVS=(--env HOME="$EMU_HOME" --env CARGO_HOME="$EMU_CARGO_HOME" \
  --env PATH="$TC/bin:/usr/bin:/bin" --env CARGO_NET_OFFLINE=true \
  --env CARGO_TARGET_DIR="$EMU_TARGET_DIR")
for kv in ${EXTRA[@]+"${EXTRA[@]}"}; do ENVS+=(--env "$kv"); done

echo "[run-emulated] cmd: $*" | tee "$LOGPREFIX.meta"
echo "[run-emulated] start: $(date -Is)" | tee -a "$LOGPREFIX.meta"
POLYISA_X86_STEPS="$EMU_STEPS" "$POLYISA_CLI" run \
  --cpu 'x86:,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+movbe' \
  "${ENVS[@]}" ${JITENV[@]+"${JITENV[@]}"} \
  "$@" > "$LOGPREFIX.log" 2>&1
rc=$?
echo "[run-emulated] exit=$rc end: $(date -Is)" | tee -a "$LOGPREFIX.meta"
exit $rc
