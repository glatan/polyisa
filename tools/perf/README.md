# perf — x86 エミュレータ性能ベンチマーク基盤

`tools/perf/bench` を統一入口として、x86-64 エミュレータ（インタプリタおよび JIT）の性能計測・A/B 比較・プロファイリングを行う。ベンチマーク定義の正本は [`bench.defs`](bench.defs) であり、実行は `Taskfile.yml` の `perf:*` タスク経由で行う。

## 主なコマンド（`Taskfile.yml` 経由）

```sh
task perf:quick                                      # 大幅な性能劣化を検出する簡易チェック（約 1 分・コミット前向け）
task perf:micro                                      # マイクロベンチマーク 5 種の host/JIT 交互計測
task perf:compile                                    # compile ベンチマークの host/JIT 交互計測
task perf:compare -- --arm base:<スナップショット> --arm new  # 複数条件の A/B 比較
task perf:record -- <tag>                            # 基準ベンチマーク一式を実行し results.tsv に記録
task perf:profile -- --bench cpubench                # 実行時間の内訳プロファイリング（合否判定用ではない）
task perf:seed                                       # compile ベンチマーク用の依存クレートを事前ビルド
task perf:snapshot -- <name>                         # リリース版 CLI バイナリをビルド情報付きで保存
task perf:calibrate                                  # 反復回数（iters）の再較正案を表示
```

詳細なオプションは `python3 tools/perf/bench --help` で確認できる。プロファイリングログの表形式集計には `tools/perf/analyze-log.py` を使用する。

## ベンチマークの選定と設計根拠

- **`cpubench`**：素数の試し割り。整数演算・除算・分岐のホットループで構成され、JIT が生成するブロック本体のコード品質を測る。`rustc` の実ワークロードとは命令ミックスが異なるが、計算成分を分離して評価するために用いる。
- **`memcpbench`**：大きなバッファの `memcpy` 反復。メモリの高速経路と 128 ビットストア経路の指標とする。
- **`scbench`**：`statx`/`openat`/`close`/`read`/`write` を `rustc` に近い比率で呼び出す。システムコール仲介コストの指標とする。データファイルは `TMPDIR` 配下に作成し、共有の `/tmp` は変更しない。
- **`mmapbench`**：`mmap`/`munmap` の高頻度な確保・解放。仮想メモリ操作パスの指標とする。エミュレータはゲストの `mmap` をホスト syscall ほど重く処理しないため、エミュレータの方が高速（倍率 < 1）になりうる。異常検出用のベンチマークであり、ホスト倍率の解釈には注意が必要である。
- **`forkexec`**：`fork` + `exec` + `wait`。プロセス生成とアドレス空間ごとの JIT ウォームアップ（再翻訳）の指標とする。`exec` ごとに新しいアドレス空間の翻訳が走ること自体が測定対象である。

## 反復回数の較正方針

1 反復（rep）あたりエミュレータ JIT 実行で 1〜3 秒となるように調整する。ホストとの倍率差が大きいベンチマークでは、起動コストが支配的にならないようホスト側も数百 ms 以上かかる引数を用いる（host と JIT で引数が異なる行の比率は参考値とする）。環境によって実行時間は変動するため、必要に応じて `task perf:calibrate` で再較正する。

## バイナリのビルド条件

マイクロベンチマークは `gcc -O2 -static -march=x86-64-v2` で統一する。`x86-64-v2` を採る理由は次の二点である。

- `x86-64-v4` 向けの EVEX 未実装命令で起動不能になる事故を構造的に防ぐ。
- RHEL 9 系などのディストリビューションの実運用ベースライン（v2）に近い。

**例外**：`spawnbench-dyn` と `truebench-dyn` は動的リンクでビルドする。静的リンク glibc の `posix_spawn` 経路に既知の未実装・不具合が残っているためである（マイクロベンチマーク対象の `forkbench` は静的リンクで問題なく動作する）。

ビルド条件変更前後の測定結果は命令ミックスが変わるため、過去の TSV 数値とは直接比較しない。

## compile ベンチマーク

`os-linux` クレートを `touch` して再ビルドするワークロードを `-j1`・`--offline` 固定で実行する。依存クレートは `task perf:seed` で `.testdata/selfhost-target` に事前ビルドし、Git コミットハッシュと日時を同ディレクトリの `SEED` ファイルへ記録する。

`Cargo.lock` や依存クレートが変わった場合は再ビルド（再 seed）し、TSV に記録される seed 識別子で測定系列の境界を区別する。各反復は同一の `target` ディレクトリを共有する（現行ワークロードでは対称で公平だが、固有状態を持つワークロードを追加する際は見直す必要がある）。
