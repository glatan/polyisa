# RISC-V

## 概要と対応範囲

RV32 / RV64 の基本拡張（I・M・A・F・D・C・Zicsr・Zifencei）に加え、ビット操作（`Zba`/`Zbb`/`Zbc`/`Zbs`）、スカラー暗号（`Zbkb`/`Zbkc`/`Zbkx`/`Zknd`/`Zkne`/`Zknh`/`Zksed`/`Zksh`）、半精度・BF16（`Zfh`/`Zfhmin`/`Zfbfmin`）、拡張原子操作（`Zabha`/`Zacas`）、圧縮・条件ゼロ化・キャッシュブロック操作・MOP 等（`Zcb`/`Zcmop`/`Zicond`/`Zimop`/`Zicbom`/`Zicboz`/`Zibi`）の各ユーザーモード拡張と、汎用モデル・RVA プロファイル・SiFive モデルを `guests/riscv` で実装している。

- **CPU モデル**：`rv64gc`、`rv64imac`、`sifive_u74`、`rv32i`、`rv32im`、`rv32ima`、`rv32imac`、`rv32gc`、`rv64i`、`rv64im`、`rv64ima`、`sifive_e31`、`rva20u64`、`rva22u64`、`rva23u64`（計 15 モデル）。
  - 整数系プロファイル（`rv32i` 系・`rv64i` 系）は `Zicsr`・`Zifencei` を含まない純粋な拡張列である。
  - RVA プロファイル（`rva20u64`・`rva22u64`・`rva23u64`）はいずれも定義済みである。`rva20u64`（`Zba`/`Zbb`/`Zbs`）と `rva22u64`（`Zihintpause`/`Zicbom`/`Zicbop`/`Zicboz`/`Zfhmin`）の拡張は実装済みだが、`rva23u64` で追加されるベクトル系（`V`/`Zvfhmin`/`Zvbb`）・`Zfa`・`Zawrs` は機能フラグの宣言のみで命令は未実装である。
- **タイミング**：`sifive_u74` モデルが `timing::inorder`（デュアルイシュー・インオーダー）を使用する `approx_uncalibrated` 宣言を持つ（`guests/riscv/src/timing.rs`）。

## 対応する OS・ABI と実行環境

- **Linux（`os-linux::rv64`）**：RV64 の最小システムコール（`exit`・`exit_group`・`write` 等）。動的リンクを含むテストプログラムを実行できる。
- **Semihosting 2.0（`os-semihost`）**：ebreak 標識列経由で `polyisa run --os semihost` に対応している（`cli` の `SemiRv` 適合層を使用）。semihosting は OS なし実行の入出力であるため、初期特権レベルは M モードとする。Linux 実行は従来どおり U モードで開始する。
- **GDB 接続（`gdbstub::riscv`）**：`polyisa run -g <ポート>` に対応している唯一の ISA であり、`x0`〜`x31`・`pc`・`f0`〜`f31`・`fcsr` のレジスタ表と `target.xml` 生成を持つ。
- **CLI `disasm`**：`polyisa disasm <hex-word>` の現行対象 ISA である。

## 実装の構造と特記事項

- **命令長判別と RV32/RV64 切替**：16 ビット圧縮命令（C 拡張）と 32 ビット命令を先頭 2 ビットで判別し、`C.JR` 群は `where` 句、RV32/RV64 間の符号化重複（`C.FLW` と `C.LD` 等）は `when` 述語で区別する。RV32 実行時は GPR に下位 32 ビットの符号拡張値を保持し、アドレスは 32 ビットにマスクする。
- **拡張機能フラグのデコード接続**：`m`・`a`・`f`・`d`・`c`・`zicsr`・`zifencei` および実装済みの各種 `Z*` 拡張フラグは命令の `when` 条件へ接続済みであり、`rv64i` や `rv64imac` では非対応の拡張命令をデコードしない。RV32/RV64 で符号化が重なる圧縮命令と、RV64 限定の浮動小数点変換・移動もモデルに応じて振り分ける。

## 既知の簡略化と未対応範囲

- **未実装の拡張命令**：`rva23u64` に含まれるベクトル系（`V`/`Zvfhmin`/`Zvbb`）・`Zfa`・`Zawrs` は機能フラグのみ宣言されており、命令記述と意味論は未実装である。
- **Linux syscall の範囲**：`os-linux::rv64` は初期の最小構成のままであり、`os-linux::sock`・`os-linux::wait` 共通層は未接続である。また、CLI からのトラップ境界に独自の `EcallHandler` 変換層が残っている（[GAP-0024](../known-issues.md)）。
- **JIT**：`crates/cli/src/run_riscv.rs`（および `run_riscv/`）への `polyisa_jit::Jit` 統合は未実施である。
- **SiFive U74 のタイミング近似と未較正**：
  - 実機計測が未実施のため、L2 ヒットレイテンシと主記憶応答時間は仮値のままであり、忠実度は `approx_uncalibrated` である（較正手順は [実機タイミング計測ガイド](../guides/calibration.md)）。
  - L1 D$ のバイト・ハーフワードアクセスに対する 3 サイクル応答（word/dword は 2 サイクル）を `CacheLevel` の単一 `hit_latency = 2` に近似している。
  - ストアパイプヒット時の 5 サイクルペナルティ、未完了ラインフィル 1 本制約、L2 の 2 バンク構成は簡略化している。
  - 整数除算の可変レイテンシ（6〜68 サイクル）は `div_latency()` 規約を定義済みだが、意味論からの `hint` 送出が未接続のため代表値 6 固定としている。`fdiv`/`fsqrt`/`fcvt`/`fmv.d`・CSR・分岐誤予測（4 固定）も代表値で近似している。
- **GDB レジスタ表**：FPU レジスタは `fcsr` のみ掲載し、`fflags`/`frm` の個別項目は省略している（XML で regnum を明示しているため GDB 動作に支障はない）。
- **適合テストスイートの未実行範囲**：ACT4 のうち `Zfa`・ベクトル拡張・特権拡張などは未実行であり、riscv-arch-test 全体の網羅には至っていない（[GAP-0010](../known-issues.md)）。

## 検証手段

- **OS なし・単体**：`bare_rv64i`、`bare_sifive_u74`
- **適合テスト**：
  - `heavy_conformance_rv64ui`：riscv-tests の RV32/RV64 ユーザーモード対象を広く実行する。
  - `heavy_conformance_riscv_tests`：riscv-arch-test（ACT4）の 41 拡張スイート・計 686 件を実行する。内訳は基本（RV64I/M/F/D）、圧縮（Zca/Zcb/Zcd/Zcmop）、原子操作（Zaamo/Zalrsc/Zabha/Zacas）、ビット操作・スカラー暗号（Zba/Zbb/Zbc/Zbs/Zbkb/Zbkc/Zbkx/Zknd/Zkne/Zknh/Zksed/Zksh）、半精度・BF16（Zfh/Zfhmin/Zfbfmin）、およびその他（Zicsr/Zifencei/Zicclsm/Zmmul/Zicond/Zimop/Zihintntl/Zihintpause/Zicntr/Zicbom/Zicbop/Zicboz/Zihpm/Zibi）である。
  - **ACT4 ハーネス構成**：`qemu-RVI20U64` のリンカスクリプトと Sail 設定を用いて Sail 0.16 で期待 signature を生成し、Clang と `rust-lld` で自己検査 ELF を構築して、M モード開始の semihosting 実行系で合否を判定する。ACT 全体フレームワーク（Ruby/UDB や Python/uv）には依存せず、`rvtest_config.h` は最小構成としている。polyisa は `qemu-RVI20U64` の PC16550 UART を持たないため入出力マクロを no-op に置き換え、終了規約とメモリ配置を保ったまま semihosting の終了コードで合否を判定する（期待 signature を壊した負のテストで失敗コード 1 を観測できることも確認済み）。
- **オラクル・実行差分**：`heavy_oracle_llvm`、`heavy_diff_qemu`（RV64I/M/A・幅違いロード・分岐）
- **ABI・プログラム・GDB**：`heavy_abi_uapi`、`heavy_program_hello`、`heavy_program_dyn`、`heavy_program_semihosting`、`heavy_program_gdbstub`、`heavy_host_wasi`（wasm32 ホスト上で RV64 ELF を実行）
