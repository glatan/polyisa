# AArch64

## 概要と対応範囲

Armv8.0-A を起点とする 64 ビット固定長（32 ビット命令語）の ISA を `guests/aarch64` で扱う。整数命令一式、浮動小数点命令、および musl/BusyBox が使用する AdvSIMD の転送・ロード・ストア系を実装している。

- **CPU モデル**：`generic`、`generic_v81`、`armv8_0a`、`armv8_1a`、`armv8_2a`、`cortex_a53`、`cortex_a57`、`cortex_a72`、`cortex_a55`、`cortex_a75`、`neoverse_n1`（計 11 モデル）。
  - **ARMv8.0-A 系（`generic`・`armv8_0a`・`cortex_a53`・`cortex_a57`・`cortex_a72`）**：`fp`・`asimd` を持つ構成（LSE なし）。`cortex_a53`・`cortex_a57`・`cortex_a72` の命令セットは `generic` と同一である。
  - **ARMv8.1-A 系（`generic_v81`・`armv8_1a`）**：ARMv8.0-A の構成に `lse` フラグを追加する。
  - **ARMv8.2-A 系（`armv8_2a`・`cortex_a55`・`cortex_a75`・`neoverse_n1`）**：`armv8_2a` は `armv8_1a` に `fp16` フラグを追加する。ドット積（`SDOT`/`UDOT`、機能フラグ `dotprod`）は ARMv8.2-A ではオプションであるため、`cortex_a75`・`neoverse_n1` にのみ標準付与し、`cortex_a55` では既定で含めず `+dotprod` 指定で有効化する。
  - 実機モデルはいずれも MIDR による識別情報の配線が未整備であり、`lse`・`fp16`・`dotprod` の命令本体は未実装である。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::aarch64`）**：LP64（リトルエンディアン・ビッグエンディアン）。asm-generic 番号表およびゲストルート名前空間解決（`--root`、`resolve_guest_path_links`）に対応する。
- **Semihosting 2.0（`os-semihost::SemiA64`）**：`hlt #0xf000` 入口で `polyisa run --os semihost` に対応している。
- **JIT**：`crates/cli/src/run_aarch64.rs` が `POLYISA_JIT` で x86-64 ホスト JIT に対応している（Linux・Semihosting 双方）。

## 実装の構造と特記事項

命令は 32 ビット固定長であり、`guests/aarch64/spec/a64i.rs` のビットパターンで記述する。`DecodeBitMasks` や `UBFM`/`SBFM` 等のビットフィールド命令を含め、命令意味論は `guests/aarch64/src/sem.rs` および `sem/` 配下でジェネリックな `Backend` 上に実装している。

機能フラグのうち `fp`・`asimd` は命令の `when` 条件に接続しており、スカラー FP 命令は `fp`、ベクタ要素・128 ビットアクセスは `asimd` でゲートする。実アーキテクチャでは FP と AdvSIMD の同時実装が必須だが、デバッグ用途で機能集合を個別に無効化した場合にも利用面に近い側で制御できる。

## 既知の簡略化と未対応範囲

- **LSE・FP16・ドット積の未実装**：`lse`・`fp16`・`dotprod` の機能フラグは宣言済みだが、対応する命令本体と `when` 条件への接続は未実装である（[GAP-0101](../known-issues.md)）。
- **AdvSIMD**：musl・配布物バイナリが要求する転送・ロード・ストア系の部分集合に限られ、ベクトル算術演算系の多くは未実装である。
- **上位拡張**：SVE、SME（ストリーミングモード）、MTE（メモリタギング）は未実装である。
- **`brk` の暫定動作**：`do_brk` が既存写像の確認なしに `mem.map` で上書きする箇所が残っている（[GAP-0034](../known-issues.md)）。

## 検証手段

- **OS なし・単体**：`bit_masks`、`decode`
- **デコーダオラクル**：`heavy_oracle_llvm`
- **ABI・プログラム・JIT**：`heavy_abi_aarch64`、`heavy_program_aarch64`、`heavy_program_net`、`heavy_program_semihosting`、`heavy_jit_diff`
