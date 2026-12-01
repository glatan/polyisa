#!/bin/bash
# riscv-tests の .S を host で事前ビルドし、形態B エミュレーション実行で
# emu 内コンパイルを不要にする。出力は target/rv-test-artifacts/。
# テスト側は artifact があれば toolchain を呼ばずにそれを使う。
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TD=$ROOT/.testdata/riscv-tests
OUT=$ROOT/target/rv-test-artifacts
mkdir -p "$OUT"

CC=$(command -v clang || echo /usr/bin/clang)
SYSROOT=$(rustc --print sysroot)
HOST=$(rustc -vV | sed -n 's/^host: //p')
LLD=$SYSROOT/lib/rustlib/$HOST/bin/gcc-ld/ld.lld
[ -x "$LLD" ] || { echo "rust-lld not found: $LLD" >&2; exit 1; }

n=0
for src in "$TD"/isa/rv32*/*.S "$TD"/isa/rv64*/*.S; do
  [ -f "$src" ] || continue
  sub=$(basename "$(dirname "$src")")
  name=$(basename "$src" .S)
  if [ "${sub#rv32}" != "$sub" ]; then
    target=riscv32-unknown-elf; march=rv32g; abi=ilp32d; emul=elf32lriscv
  else
    target=riscv64-unknown-elf; march=rv64g; abi=lp64d; emul=elf64lriscv
  fi
  obj="$OUT/${sub}_${name}.o"
  elf="$OUT/${sub}_${name}.elf"
  [ -f "$elf" ] && [ "$elf" -nt "$src" ] && continue
  "$CC" "--target=$target" "-march=$march" "-mabi=$abi" \
    -mcmodel=medany -fvisibility=hidden -nostdlib -nostartfiles \
    -I "$TD/env/p" -I "$TD/isa/macros/scalar" \
    -c "$src" -o "$obj" 2>/dev/null
  "$LLD" -m "$emul" -T "$TD/env/p/link.ld" "$obj" -o "$elf" 2>/dev/null
  n=$((n+1))
done
echo "prebuilt $n artifacts -> $OUT"
