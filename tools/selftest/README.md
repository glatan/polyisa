# selftest — エミュレーション内セルフテスト

x86-64 ホスト上で、polyisa 自身の `cargo test` やテストバイナリを polyisa のエミュレーション内で実行・検証するためのスクリプト群である（他アーキテクチャのホストは JIT がなく実用にならないため、実行時にエラーとする）。

## スクリプト一覧

| ファイル | 役割 |
|---|---|
| `run-emulated.sh` | 指定コマンドをリリース版 `polyisa-cli`（JIT 有効）配下で実行し、標準出力・ログを保存する |
| `shard-run.sh` | ホストで事前ビルドした全ワークスペースのテストバイナリを、エミュレーション内で並列分割実行する |
| `compare.py` | ネイティブ実行の基準結果とエミュレーション実行結果を比較し、件数・成否の対称性を検証する |
| `summarize.sh` | `shard-run.sh` の出力ディレクトリと基準ファイルをまとめて集計し、エラーや差分を報告する |
| `prebuild-rv-tests.sh` | RISC-V 向けテストアーティファクトを事前ビルドする補助スクリプト |

## `Taskfile.yml` からの実行

```sh
task test:emulated:fixture                   # fixture の cargo test をエミュレーション内で回帰実行
task test:emulated:build CRATE=polyisa-bits  # 指定クレートの cargo check をエミュレーション内で実行
task test:emulated:shard JOBS=4              # ホストビルド済みテストバイナリを分割実行（JOBS は並列数）
task test:emulated:report                    # 実行結果とネイティブ基準値の差分を報告
```

主な環境変数・引数：

- `EMU_STEPS`：ゲスト命令ステップ数の上限（既定：`400000000000`）
- `JOBS`：`test:emulated:shard` のホスト並列数（メモリ消費を考慮して小さい値から始める）

`test:emulated:report` が参照するネイティブ基準ファイルは、ホスト上で `cargo test --workspace` の結果を取得して指定パス（既定では `BASELINE` 変数、未指定時は `.testdata/emu-shards/native-baseline.txt`）へ保存して使用する。
