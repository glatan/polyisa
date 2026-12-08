# SPARC

## 概要と対応範囲

SPARC V7・V8・V9 および VIS のうち、ユーザーモード実行に必要な命令群（整数、ロード／ストア、分岐・annul・DCTI couple、レジスタウィンドウ、ユーザー ASR、FPU、`movcc`/`movr`、`cas`/`casx`）を `guests/sparc` で実装している。

- **CPU モデル**：`v7`、`v8`、`v9`、`ultrasparc`、`ultrasparc3`、`leon3`、`supersparc`、`microsparc`、`leon4`、`ultrasparc2`、`ultrasparc4`、`ultrasparc_t1`、`ultrasparc_t2`（計 13 モデル）。
  - `supersparc`〜`ultrasparc4` および `leon4` は親モデルと同一の命令集合を持つ構成である。
  - `ultrasparc_t1` は OpenSPARC T1 Supplement §5.4 のとおり VIS1 の中核命令（`FCMPEQ`/`FPACK`/`PDIST` 等）がトラップしてソフトウェア補完に回るため、`vis` フラグを持たない構成としている（ハードウェア実装される残存サブセットの細粒化はフラグ分割待ち）。
  - `ultrasparc_t2` は OpenSPARC T2 Supplement の記述（"fully supports all VIS 2.0 instructions"）に基づき、`vis2` までを有効とする構成（`ultrasparc3` と同じ機能集合）である。VIS3 以降は未実装である。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::sparc`）**：`sparc32`・`sparc64` の両 ABI。レジスタウィンドウのあふれ・不足トラップのスタック退避／復元を OS パーソナリティ側で再現し、`os-linux::sock`・`os-linux::wait` 共通層を接続済みである。

## 実装の構造と特記事項

レジスタウィンドウは `StateArray` による動的レジスタ参照で表現し、32 ビットプログラム用のアドレスマスク（`PSTATE.AM`）は実行モードとして扱う。遅延スロット・annul ビット・遅延スロット内の分岐（DCTI couple）はステップ構成で再現している。

## 既知の簡略化と未対応範囲

- **対象範囲内の未実装命令**：ユーザー可読 ASR のうち `%tick`（`rd %tick`）と `%pic`、V8 タグ演算（`taddcc`/`tsubcc`/`taddcctv`/`tsubcctv`）、V7/V8 コプロセッサ命令（`cpop1`/`cpop2`・`ldc`/`stc` 系）、V9 の四倍精度 FPU（`faddq` 等と非 ASI 形の `ldqf`/`stqf`）は未宣言・未実装である。VIS3 以降の拡張と特権 ASR（`%stick`/`%tick_cmpr` 等）は対象外としている。
- **仕様書が実装依存とする領域（UltraSPARC 系の設計選択）**：SPARC V9 仕様書で実装依存とされる以下の挙動は、UltraSPARC 系の設計選択に沿って実装している。
  - **ASI・メモリアクセス**：BLK 系 ASI の 64 バイト転送・整列・`fd` 8 の倍数制約、FL8/FL16 の SHORT ASI 部分転送、`LDQFA`/`STQFA` の非整列 `rd` に対する `illegal` 扱い。
  - **制御レジスタ**：`RDGSR`/`WRGSR` の `fp_disabled` 規則、`WRFPRS` 予約ビットの 32 ビット保持。
  - **VIS 命令群（`IMPDEP1` 空間）**：VIS 命令群の意味論、`EDGE` 比較への `PSTATE.AM` 適用、`FMUL8x16AU` の符号拡張。

## 検証手段

- **OS なし・単体**：`bare_sparc`（`bare_sparc/` 配下に分割）
- **デコーダオラクル**：`heavy_oracle_sparc`（llvm-mc 差分）
- **ABI・プログラム**：`heavy_abi_sparc`、`heavy_program_sparc`（sparc32/sparc64 配布物コマンド群）
