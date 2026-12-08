# MIPS

## 概要と対応範囲

MIPS I（R3000）、MIPS32 Release 2、MIPS64 Release 2、および Release 6（32/64 ビット、コンパクト分岐 19 系・乗除・PC 相対ロード等）を `guests/mips` で扱う。リトルエンディアン・ビッグエンディアン双方に対応する。

- **CPU モデル**：`r3000`、`mips32r1`、`mips32r2`、`r6`、`mips64r1`、`mips64r2`、`mips64r6`、`r4000`、`r10000`（計 9 モデル）。
  - `r4000`（MIPS III）は `mips2` 層の `LL`/`SC`・`SYNC`・`TEQ` 系を持ち、`MOVZ`/`MOVN` を持たない構成である。`r10000`（MIPS IV）は `mips4` 層（`MOVZ`/`MOVN`・`PREF`・`MADD`/`MSUB`）までを含む。
  - `mips32r1`・`mips64r1` は Release 2 追加命令を持たず、`LL`/`SC`・`MOVZ`/`MOVN`・`SYNC`・`PREF`・`TEQ` および SPECIAL2 の `MUL`/`MADD`/`MSUB`/`CLZ`/`CLO` 系を `mips32r1` フラグで Release 2 とは別にゲートする（`CLZ`/`CLO`・`MUL` は MIPS32 固有である）。
  - 実機コアモデル（24Kf 等）は未追加である。
- **タイミング**：R3000 の `exact` タイミングモデルを持つ（`heavy_timing_r3000` で全検証列が一致する）。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::mips`）**：`o32`・`n32`・`n64` の 3 ABI（両エンディアン）。ELF クラスと `EF_MIPS_ARCH` から CPU モデルを自動選択する。

## 実装の構造と特記事項

遅延スロット、branch likely、MIPS I のロード遅延スロットを実行ステップ側で再現している。Release 6 で旧オペコード（`ADDI` 等）が再割当てされた命令（`BOVC`・`BEQZALC`・`BEQC` 等）は、`when`（`!mips_r6` / `mips_r6`）とフィールド間比較の `where` 句で区別する。実行ループは `engine::run` へ統合済みである。

## 既知の簡略化と未対応範囲

- **未実装の拡張**：microMIPS、MIPS16e、DSP、MSA、ベンダー拡張（R5900 MMI 等）は未実装である。
- **o32 旧 `mmap` の引数順**：テストが不足している。
- **判断待ちの細則**：Release 6 コンパクト分岐 2R 形式における `rs > rt` の厳格化、および `lui` の `rs` フィールドの厳格化は方針が未確定である（[横断的な未実装・暫定課題](../known-issues.md)）。
- **JIT**：`crates/cli/src/run_mips.rs`（および `run_mips/`）への JIT 統合は未実施である。

## 検証手段

- **OS なし・単体**：`bare_mipsi`、`bare_mips_model`
- **ABI・プログラム**：`heavy_abi_uapi`、`heavy_program_mips`
- **タイミング**：`heavy_timing_r3000`
