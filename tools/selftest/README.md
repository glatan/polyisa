# selftest — エミュレーション内セルフテスト

x86-64 ホスト上で、polyisa 自身の `cargo test` やテストバイナリを polyisa のエミュレーション内で実行・検証するためのスクリプト群である（他アーキテクチャのホストは JIT がなく実用にならないため、実行時にエラーとする）。

## スクリプト一覧

| ファイル | 役割 |
|---|---|
| `run-emulated.sh` | 指定コマンドをリリース版 `polyisa-cli`（JIT 有効）配下で実行し、標準出力・ログを保存する |
| `summarize.sh` | `devtool selftest:shard` の出力ディレクトリと基準ファイルをまとめて集計し、エラーや差分を報告する |
| `prebuild-rv-tests.sh` | RISC-V 向けテストアーティファクトを事前ビルドする補助スクリプト |

ネイティブ基準結果とエミュレーション実行結果の比較（件数・成否の対称性の検証）は `devtool selftest:compare` が担う（かつての `compare.py` から移行した）。`summarize.sh` と `test:emulated:report` の内部でもこれが呼ばれる。

テストバイナリの列挙・並列分割実行は `devtool selftest:shard` が担う（かつての `shard-run.sh` から移行した）。列挙は cargo の compiler-artifact json を正とし、メモリ量に応じた並列数上限・`.rc` 済みバイナリの再開スキップ・バイナリごとの TMPDIR 隔離を備える。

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

`test:emulated:report` が参照するネイティブ基準ファイルは、ホスト上で `cargo test --workspace` の結果を取得して指定パス（`BASELINE` 変数、未指定時は `.local/selftest/native-baseline-full.txt`）へ保存して使用する。なお cargo test は失敗バイナリで停止するため、基準の取得には `cargo test --workspace --no-fail-fast` を使う。
