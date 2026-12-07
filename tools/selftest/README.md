# selftest — エミュレーション内セルフテスト

x86-64 ホスト上で、polyisa 自身の `cargo test` やワークスペースビルドを polyisa のエミュレーション内で実行・検証するための基盤である（他アーキテクチャのホストは JIT がなく実用にならないため、実行時にエラーとする）。実行・分割・集計・比較および 12 セルマトリクス検証の本体は `tools/devtool` に実装している。

## `devtool` サブコマンドと補助スクリプト

| コマンド／ファイル | 役割 |
|---|---|
| `devtool selftest:run` | 指定コマンドをエミュレーション内で実行しログを保存する |
| `devtool selftest:shard` | cargo の `compiler-artifact` JSON からテストバイナリを列挙し、メモリ量に応じた並列数制限・`.rc` 済みバイナリの再開スキップ・バイナリ単位の `TMPDIR` 隔離を伴って分割実行する |
| `devtool selftest:summarize` | shard 出力を集計し、ネイティブ基準との対称性を報告する |
| `devtool selftest:compare` | ネイティブ基準結果とエミュレーション実行結果を比較し、件数・成否の対称性と中断由来の隠れた失敗を検出する |
| `devtool matrix:*` | ISA レベル（`v1`〜`v4`）×配置（`a`/`b`/`c`）の 12 セル・マトリクスを実行・比較・台帳更新する（`matrix:ref` / `build` / `run-host` / `run-emu` / `compare` / `cell` / `status`） |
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
- `BASELINE`：`test:emulated:report` が参照するネイティブ基準ファイル（未指定時：`.local/selftest/native-baseline-full.txt`）

基準ファイルはホスト上で `cargo test --workspace --no-fail-fast` を実行して取得する（`--no-fail-fast` を付けないと失敗バイナリで停止し、後続バイナリの件数が欠落する）。
