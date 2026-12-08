# Alpha

## 概要と対応範囲

Alpha 21064〜21364 と拡張（BWX・FIX・CIX・MVI）を対象とし、整数 Operate・乗除・ロード／ストア（非整列を含む）・分岐・IEEE 浮動小数点一式を `guests/alpha` で実装している。`AMASK` と `IMPLVER` はモデル識別情報として返す。

- **CPU モデル**：`21064`、`21064a`、`21066`、`21068`、`21164`、`21164a`、`21164pc`、`21264`、`21264a`、`21264b`、`21264c`、`21264d`、`21364`（計 13 モデル）。
  - 世代ごとの拡張として、`21164a`（EV56）で `bwx`、`21164pc` で `mvi`、`21264`（EV6）で `fix`、`21264a`（EV67）で `cix` が追加される。
  - `21064a`・`21066`・`21068` と EV67 系の `21264b`〜`21264d` は命令セットが親モデルと同一であり、識別情報やタイミング層での区別用モデルである。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::alpha`）**：Alpha Linux ABI（8 KiB ページ、OSF errno・定数差を反映）。`CALL_PAL`（`callsys`・`rduniq`/`wruniq`）を Linux パーソナリティが処理する。

## 実装の構造と特記事項

`guests/alpha/spec/alpha.rs` に 32 ビット固定長命令を記述し、`isagen` が生成する型付きオペランド抽出関数（`ops_*`）を `sem.rs` で使用している。

## 既知の簡略化と未対応範囲

- **AMASK の近似**：`AMASK` の値とモデルの対応は世代フラグベースの近似であり、モデルごとの正確なビット列の検証は残っている。
- **浮動小数点の未実装・簡略化**：
  - VAX F/G 形式命令（`ldf`/`ldg`/`stf`/`stg`、opcode `0x15` 群、`sqrtf`/`sqrtg`、`itoff`）は未実装で `Ok(false)` を返す（`softfloat::decfp` との接続は未着手である）。
  - `/s`（ソフトウェア完了）・`/i`（inexact）修飾の例外モデルと FPCR 例外集約ビット更新は未実装である（`mf_fpcr`/`mt_fpcr` はレジスタ読み書きのみ）。
  - `/d` 動的丸めは `Backend` 経由で FPCR を読めないため最近接偶数丸めに近似している。
  - `cvttq` は飽和変換であり、仕様の modulo 変換（符号なし変換用途）と範囲外値で差がある。`CVTQL/V` はデコード対象外である。
  - FEN はユーザー空間実行で 1 固定である。
- **仕様上の未定義動作・例外の扱い**：`ITOF` 系で `Rb != R31` の未定義符号化も受理して実行する。`R31`/`F31` 宛てロードは prefetch として完全な no-op 扱いとし、整数オーバーフロー例外の内部コードは `1` 固定である。
- **Linux ABI の簡略化**：
  - `fork`・`vfork`・`clone`・`exec`・`preadv`・`pwritev`・`mremap`・`rt_sigreturn`・`osf_select(93)` は `ENOSYS` を返す。
  - `dup*` での fd 0〜2 の付け替えは未対応であり、`nanosleep` は実時間待機を行わない。
  - `statfs*`・`sysinfo`・`times` は合成値を返し、`getdents64` は `.`・`..` を含めない。`MAP_FIXED` は既存写像の単純置換として扱う。
  - `/proc` 合成は `/proc/self/exe` と `/proc/self/fd/<fd>` の `readlink` のみ対応している。

## 検証手段

- **OS なし・単体**：`bare_alpha`、`bare_alpha_model`
- **ABI・プログラム**：`heavy_abi_alpha`（`syscall.tbl` 照合）、`heavy_program_alpha`
