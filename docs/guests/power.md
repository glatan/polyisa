# Power

## 概要と対応範囲

64 ビット Power（ppc64le / ELFv2）を主対象とし、整数演算、CR/XER、予約付きロード／条件付きストア、浮動小数点、VSX/AltiVec、および十進演算（`decimal` クレート経由の十進浮動小数点・`bcdadd.`）を `guests/power` で実装している。

- **CPU モデル**：`generic`、`power6`、`power7`、`power8`、`power9`、`power10`（計 6 モデル）。POWER6 は AltiVec まで、POWER7（ISA 2.06）以降が VSX に対応する構成であり、`fp`・`altivec`・`vsx` の機能フラグは命令の `when` 条件に接続済みである（POWER6 では VSX 群をデコードしない）。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::power`）**：ppc64le（ELFv2、TOC 規約、エラー返却は CR0.SO ビット）。`--root` のゲスト名前空間パス解決、フォルト駆動スタック成長、`os-linux::sock`・`os-linux::wait` 共通層を接続済みである。

## 実装の構造と特記事項

`guests/power/spec/poweri.rs` に 32 ビット命令群を記述し、ジェネリックな `Backend` 上で意味論を実装している。配布物の実バイナリ検証で CA 更新範囲、`mfocrf`、VSX フィールド配置、`cmpi` の `ra` 規約、VR 番号対応を確認済みである。

## 既知の簡略化と未対応範囲

- **ISA バージョンフラグのデコード未接続**：`isa2_05`〜`isa3_1` のバージョンフラグを各世代モデルへ割り当てているが、命令の `when` 条件には未接続である。そのため `power8`・`power9`・`power10` 間でバージョン差による命令の利用可否は変化せず、カバレッジ表上もモデル参照あり・ゲートなしとして集計される（[GAP-0101](../known-issues.md)）。また、主オペコードの粗分類では個別命令まで分かれないため、`x59`/`x63` は最小要件の `fp`、`x4` は `altivec` でゲートする近似としている。厳密には POWER9 は ISA 3.0B の実装であり、ISA バージョンは完全な累積関係ではない（ISA 3.1 はトランザクショナルメモリを削除）点にも注意が必要である。
- **未対応の ABI・機能**：ppc32、ppc64 ビッグエンディアン（ELFv1）、Power ISA 3.1（POWER10）の 8 バイト接頭辞付き命令、Book E / e500 SPE、601 の POWER 互換機能は未実装である。
- **浮動小数点・VSX の残り**：FPSCR/FPCC/CR1 更新の一部、`lxvl`/`stxvl`、`xvmadd` 系の単一丸めは簡略化が残る。
- **JIT**：`crates/cli/src/run_power.rs` への JIT 統合は未実施である。

## 検証手段

- **OS なし・単体**：`sem_unit`
- **デコーダオラクル**：`heavy_oracle_power`
- **ABI・プログラム**：`heavy_abi_power`、`heavy_program_power`
