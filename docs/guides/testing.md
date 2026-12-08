# テストガイド

エミュレータの不具合は、誤った値が多数の命令を経たあとに症状として現れるため、原因の特定に時間がかかります。polyisa では単体・命令単位のテストを厚くし、プログラム単位や差分テストでシステムコール・シグナル・命令の組合せを検証しています。テストの補助部品（擬似乱数、性質テスト、SHA-256、オラクル呼び出し、要件表）はすべて `crates/testkit` に自前実装しています。

## テストの層と重いテストの命名

テストは役割ごとに次の層へ分けています。外部ツールや `.testdata/` を必要とするテスト、または `default` プロファイルの時間上限を超えるテストは「重いテスト」として、テストバイナリ名を `heavy_<層名>_*`（単一ファイル `heavy_<層名>_*.rs` または `heavy_<層名>_*/main.rs`）にします。

| 層名（接頭辞） | 対象 | 主なテスト内容 |
|---|---|---|
| （接頭辞なし・単体） | 基礎・ISADL 往復・OS なし実行 | `bits`・`softfloat`・`decimal`・`isadl`・`mem`・`engine` の単体テスト、`ENCODE_ROUNDTRIP`、`bare_*` 命令単位テスト（分割時は `tests/bare_*/main.rs` 構成） |
| `oracle` | デコーダ差分 | `llvm-objdump`・`llvm-mc`・Intel XED との逆アセンブル差分テスト |
| `conformance` | 適合テストスイート | SingleStepTests（8088・80286・80386・68000）、WebAssembly 仕様テスト（`.wast`）、decTest、TestFloat、riscv-tests、riscv-arch-test（ACT4 の代表テスト） |
| `abi` | ABI 表照合 | Linux カーネル UAPI ヘッダおよび `syscall.tbl` と `os-linux` の番号・定数・構造体配置の突き合わせ |
| `program` | プログラム単位実行 | 静的・動的リンクの自前プログラム、BusyBox・Alpine・Unix V7・4.3BSD 配布物バイナリ、Semihosting・WASI・GDB 接続 |
| `diff` | 実行差分 | ホスト x86-64 CPU、Intel SDE、QEMU user-mode、wasmtime との実行状態差分テスト |
| `jit` | JIT 等価性 | インタプリタと JIT のブロック境界ごとの状態一致（`heavy_jit_diff`） |
| `timing` | タイミング検証 | `exact`（R3000・8088・80486・Pentium・68000）のサイクル一致と `approx`（`heavy_timing_ooo`）の誤差検証 |
| `host` | ホスト移植性 | wasmtime 上での `wasm32-wasip1` ビルド実行（`heavy_host_wasi`） |
| `determinism` | 決定性 | 同一入力 2 回実行でのトレース・仮想時間・出力一致（未着手：[GAP-0031](../known-issues.md)） |

各 ISA で整備されているテスト層の最新状況は [実装状況](../status.md) で確認できます。

## nextest とビルドプロファイル

テストは `cargo-nextest`（`.config/nextest.toml`）で実行します。全体の検証に素の `cargo test` は使いません（doctest のみ `task test` が `cargo test --doc --workspace` を実行します）。

- **`default` プロファイル（`task test`）**：`not binary(/^heavy_/)` で単体テストと軽量テストのみを実行します。最初の失敗で停止し、タイムアウトは短め（`30s` × 2）です。
- **`full` プロファイル（`task test:full` / `task test:layer`）**：`--cargo-profile heavy`（`release` 継承＋`debug-assertions = true`＋`overflow-checks = true`）でビルドして重いテストを実行します。失敗しても最後まで実行し、JUnit 出力を `target/nextest/full/junit.xml`（コミット対象外）へ書き出します。
- **再試行なし（`retries = 0`）**：実行は決定的であるべきため、再試行で通るテストは不具合として扱います。

## オラクルやテストデータがない場合の扱い

外部ツールや `.testdata/` が揃っていない環境でテストを暗黙に成功させると、検証漏れに気づけません。polyisa では実行前に `devtool test:plan` で不足分を検出し、次のように制御しています。

1. 重いテストバイナリが必要とするツール・テストデータは `crates/testkit` の要件表に台帳 ID で一箇所に記述します。
2. `task test:full` / `task test:layer` は事前に `devtool test:plan --filter` を呼び、要件を満たさないテストバイナリを nextest フィルタ式から除外します。
3. テスト終了後に `devtool test:plan` が、除外したバイナリと不足理由を「未実行」として一覧表示します。
4. テスト本体の中でツールやデータが見つからない場合は、成功にせず失敗させます。

`.testdata/` 配下のテストデータは `task testdata:fetch` で取得します。`tools/testdata/manifest.txt` が台帳 ID・取得元・版・配置先の正本で、SingleStepTests x86（8088・80286・80386）のような gzip 固まりのデータは `moo-gz` 形式の行が部分複製と解凍まで行います。手で配置したデータには版印 `.fetch-rev` がないため、fetcher は再取得を促す失敗を返します。

## 構造化された証拠出力

重いテストのうち検証の証拠として使うものは、実行の内訳を機械可読な JSONL（1 行 1 JSON オブジェクト、外部クレートを使わない手書き出力。`crates/testkit/src/report.rs`）で残します。出力先は環境変数で指定し、未設定なら出力しません。

- **`POLYISA_SST_REPORT`**: SingleStepTests のハーネス（`heavy_conformance_sst8088/80286/80386`）。レコードは三種類です。
  - `{"kind":"run",...}`: 実行の条件。`max_per_file`（`POLYISA_SST_MAX`、0 は全件）と `full` を持ちます。
  - `{"kind":"file",...}`: ファイルごとの内訳。`file`（ファイルステム）、`moo`（読んだ MOO 形式の版）、`total`（ヘッダのテスト総数）・`parsed`・`executed`・`skipped`・`diffs` のカウントを持ちます。
  - `{"kind":"case",...}`: 差分のあった case。安定 ID はファイルステム+序数の `<stem>#<ordinal>` です。
- **`POLYISA_DIFF_REPORT`**: オラクル差分のハーネス（`heavy_diff_sde*`、`heavy_oracle_xed`）。`{"kind":"tools",...}` レコードに使った外部ツールと版（`--version` 出力の先頭行、そのまま記録）を残します。オラクルの版で結果の意味が変わり得るため、版のない実行は証拠として弱いものと扱います。

### Intel SDE の最低版

`heavy_diff_sde*` が使う CPU knob ごとの最低版です（Intel 公開リリースノート、2026-07-28 時点の版 10.13.1 までの記載が根拠）。

- **`-future`**（`heavy_diff_sde`、`heavy_diff_sde_sse`、`heavy_diff_sde_amx*`）：SSE・AMX 系。AMX のエミュレーションは 9.x 系初期からあり、版の依存は弱いです。
- **`-dmr`**（`heavy_diff_sde_apx*`、`heavy_diff_sde_avx10`）：Diamond Rapids のエミュレーション（knob 自体）は 9.48（2024-11-25）で追加されました。ただし APX のエミュレーションは 10.8（2026-03-15）まで、AVX10.2 は 10.13.1（2026-07-28）まで更新が続いており、古い版は仕様の最新版とずれます。差分証拠はプロジェクトで検証済みの **10.13.1** で取ってください。
- **`-future-ag`**（`heavy_diff_sde_ace`）：ACE のエミュレーションは 10.13.1 で初めて追加されたため、最低版は厳密に **10.13.1** です。

古い SDE では knob の解釈自体に失敗してテストが失敗するため、静かに無検証になることはありません。

SST の既定（`POLYISA_SST_MAX` 未設定）はファイル先頭 100 件のスクリーニングです。**証拠として受理するのは全件実行（`POLYISA_SST_MAX=0`、レポートで `full=true`）だけ**とします。全件実行はファイルあたり 8088 で 10,000・80286 で 5,000・80386 で 2,500 件あるため、開発時の `task test:full` は既定のままにし、証拠を取る実行では明示的に `POLYISA_SST_MAX=0` と `POLYISA_SST_REPORT` を指定してください。この JSONL を仕様要件の検証状態へ連結する手順は「仕様要件台帳との連結」を参照してください。

MOO 形式は版で CYCL（バスサイクル記録）の解釈が変わります。ハーネスはヘッダの major/minor 版を判定し、扱える版以外は失敗にします。読んだ版は `moo` 欄に残るため、レポートから入力データの版をたどれます。

## 仕様要件台帳との連結

x86 の仕様要件台帳は、要件と test 関数・外部スイート case の静的連結を `docs/specreqs/x86/traceability.md` に持ち、実行結果から導いた検証状態は `target/specreqs/x86/` へ分離します。スキーマと語彙の正本は [仕様要件台帳](../specreqs/README.md) で、ここではテストを書く・回す側の運用を定めます。

### Covers 注記の書き方

リポジトリ内テストから要件へ連結するときの粒度は test 関数です。`#[test]` 属性の直上にある連続したコメントブロックへ、要件ごとに 1 行ずつ書きます。

```rust
// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn add_raxrbx_width64() {}
```

`in`・`out`・`obs`・`oracle` は必須で、語彙は次のとおりです。

- `in`: `point` / `partition` / `exhaustive` / `sample`（入力空間の覆い方）
- `out`: `full` / `partial`（要件の観測点をどこまで検査するか）
- `obs`: `direct` / `indirect`（観測点を直接読むか、振る舞いから推測するか）
- `oracle`: `spec` / `hardware` / `tool` / `implementation`（期待値の由来）

`ctx` は `ctx=key:value;key:value` の略記で、複数値はカンマで並べます（例: `ctx=modes:16,32;models:i8088`）。キーは要件の applicability と同じ予約語だけを使い、JSON オブジェクト構文は使いません。要件が applicability を持つとき `ctx` は必須です。`#[ignore]` のテストは証拠に数えません。Covers は要件との連結を示す注記であり、期待値の根拠を示す `Ref:` コメントや回帰ガードの説明を置き換えるものではありません。

### specreqs:report の実行

`cargo run -q -p polyisa-devtool -- specreqs:report` は、JUnit XML・SST JSONL・Covers 注記・suite-map を結合し、`target/specreqs/x86/report.md`（人向け）と `report.jsonl`・`failing-linked.jsonl`・`junit-cases.jsonl`（機械可読）を生成します。生成物はコミットしません。

JUnit の正しい入力は `task test:full` が書き出す `target/nextest/full/junit.xml` です。`default` プロファイルの `task test` では JUnit を書きません。`task test:full` で `test:plan` により除外された重いバイナリは JUnit に現れず、report では not-run として残ります。また `task test:layer` やフィルタ付きの full プロファイル実行も同じパスを上書きするため、層実行後の JUnit は全件の結果ではありません。SST の証拠実行を挟むときは、先に全件 JUnit を退避するか、最後に `task test:full` をやり直してください。24 時間以上古い入力や testcase 0 件の入力は report 生成時に警告されます。

SST を証拠化するには、開発時の先頭 100 件スクリーニングではなく全件実行が必要です。`POLYISA_SST_FILE` を外し、`POLYISA_SST_MAX=0` を指定するとレポートの `full` が true になります。x86 SST データがない環境ではこの実行は失敗するため、`task testdata:fetch` でデータをそろえてから証拠実行してください。JSONL は追記なので、新しい証拠を取るときは古い出力を消してから実行します。例えば次の順序で、全件 JUnit を保存してから SST 全件実行の証拠を作れます。

```sh
task test:full
mkdir -p target/specreqs/x86
cp target/nextest/full/junit.xml target/specreqs/x86/junit-full.xml
rm -f target/specreqs/x86/sst-report.jsonl
POLYISA_SST_MAX=0 POLYISA_SST_REPORT=target/specreqs/x86/sst-report.jsonl \
  cargo nextest run --profile full --config-file .config/nextest.toml --cargo-profile heavy \
  -E 'binary(/^heavy_conformance_sst80(88|286|386)$/)'
cargo run -q -p polyisa-devtool -- specreqs:report \
  --junit target/specreqs/x86/junit-full.xml \
  --sst target/specreqs/x86/sst-report.jsonl
```

`full=false` の SST 実行は証拠として受理されず、suite-map の連結は static only / not-run 側に留まります。SST JSONL を指定しない場合も report は生成できますが、外部スイートの実行状態は no-data として扱われます。

### 台帳の更新手順

1. 要件・実装状態・encoding 分母・suite-map を抽出し、`requirements.jsonl`・`implementation.jsonl`・`encodings.jsonl`・`suite-map.jsonl`・`scopes.md` を更新します。`traceability.md` は直接編集しません。
2. x86map 側の decode 状況または encoding 分母を変えたときは、`cargo run -q -p polyisa-devtool -- specreqs:census` で `encodings.jsonl` の `decode` 欄を更新し、センサス生出力を `target/specreqs/x86/` に書きます。
3. `cargo run -q -p polyisa-devtool -- specreqs` を実行し、JSONL と Covers 注記を検査しながら `traceability.md` を再生成します。
4. `task check` を実行します。`devtool check` は同じ台帳検査と `traceability.md` の鮮度確認を行うため、再生成忘れや Covers 文法の誤りはここで失敗します。
5. 実行時の検証状態まで更新するときは、上記の full nextest・SST 全件実行の証拠をそろえて `specreqs:report` を実行します。レポートは `target/` 側の診断出力なので、コミット対象は静的な台帳と `traceability.md` だけです。

## テスト設計と期待値の書き方

- **期待値の根拠をコメントに残す**：ピン留めした値が正しさの根拠を持つかは値だけでは判断できません。コメントに次のいずれかを明記してください。
  - **一次資料・実測値**：ISA 仕様書（`// Ref: SPEC-...`）、実機、SingleStepTests など。XED や LLVM などの二次実装はオラクル比較（用途 `X`）にのみ使い、事実の根拠（用途 `F`）にはしません（[参照資料の台帳](../references.md) の規則 9）。
  - **実装の規約**：polyisa が意図的に選んだ決定的挙動。
  - **回帰ガード**：外部検証なしのピン留め。
- **手書きバイト列の検証**：テストに機械語バイト列を直接書く前に、エンコーダまたはデコーダ・逆アセンブラで意図した命令になっているか確認します。複数テストで同じ命令列を使う場合は生成関数を共有してください。
- **回帰の切り分け**：複数テストがまとめて失敗したとき、「環境由来」と決めつけて `#[ignore]` で隠さず、実装側の欠落と仕様変更への追従漏れを切り分けて原因を特定します。
- **恒真テストの防止**：新しいテスト群を書く前に、入力同士を比較するだけの常に成功する検証（恒真テスト）や、パラメータ未参照のテストになっていないかを確認してください。
