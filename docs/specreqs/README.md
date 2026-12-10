# 仕様要件台帳（specreqs）

仕様要件台帳は、外部仕様の記述を「観測可能な遷移要件」に分解し、実装状態とテスト証拠への静的な連結を追跡する仕組みである。対象はまず x86 とする。このファイルがスキーマと運用規則の正本であり、スコープごとの抽出記録は `x86/scopes.md`、生成された静的対応は `x86/traceability.md` に置く。テスト実行側の手順は [テストガイド](../guides/testing.md)、出典 ID と用途記号の正本は [参照資料の台帳](../references.md)、x86 実装側の入口は [x86 ゲスト文書](../guests/x86.md) を参照する。

重要な境界として、コミット対象には静的な対応だけを書く。テストの合格・失敗、JUnit 由来の実行結果、実装側センサスの生出力は `target/specreqs/` に生成し、コミットしない。

## 配置

| ファイル | 役割 | 保守 |
|---|---|---|
| `x86/requirements.jsonl` | 外部仕様から抽出した要件 | 手動 |
| `x86/implementation.jsonl` | 要件ごとのプロジェクト射程と実装状態 | 手動 |
| `x86/encodings.jsonl` | encoding 抽出の分母 | 手動。`decode` 欄だけ `specreqs:census` が更新 |
| `x86/suite-map.jsonl` | 外部テストスイートの case と要件の対応 | 手動 |
| `x86/scopes.md` | スコープ宣言、資料確認、抽出監査 | 手動 |
| `x86/traceability.md` | 静的対応表 | `devtool specreqs` が生成 |
| `../../target/specreqs/x86/` | 実行結果とセンサス生出力 | 生成物。コミットしない |

各 JSONL の先頭行は schema 宣言だけを持つオブジェクトとする。

```json
{"schema":"specreqs.requirements/1"}
```

schema 名はファイルごとに `specreqs.requirements/1`、`specreqs.implementation/1`、`specreqs.encodings/1`、`specreqs.suite-map/1`。2 行目以降は 1 行 1 オブジェクトとし、スキーマにない追加キー、空文字列、重複キーを禁止する。

## requirements.jsonl

要件は「適用条件のもとで、事前状態から事象を起こすと、観測可能な事後状態が成り立つ」形に書ける単位だけを登録する。ID は `REQ-X86-` に数字を続けた形とし、欠番を許すが再利用しない。ファイルへは末尾に追加し、意味が変わる修正では新 ID を採番する。

必須キーは `id`、`kind`、`normativity`、`lifecycle`、`summary`、`event`、`given`、`then`、`observables`、`sources`。任意キーは `applicability` と、`lifecycle=superseded` のときだけ使う `superseded_by`。

- `kind`: `operation` / `flag` / `decode-form` / `addressing` / `prefix-mode` / `composition` / `feature-gate` / `exception` / `state` / `memory` / `abi` / `timing`
- `normativity`: `mandatory` / `optional` / `implementation-defined` / `unspecified`
- `lifecycle`: `provisional` / `active` / `superseded` / `withdrawn`

`provisional` は片側ベンダの確認だけが済んだ要件である。Intel/AMD の両側について `positive` または `silent` の確認記録が揃って初めて `active` にする。`implementation.jsonl` と `Covers:` は active だけを参照できる。`encodings.jsonl` と `suite-map.jsonl` は provisional も参照できるが、生成表では provisional と明示する。`superseded` / `withdrawn` への参照は禁止する。

`applicability` は構造化オブジェクトで、配列内は OR、キー間は AND と読む。予約キーは `modes`（16/32/64）、`widths`（8/16/32/64/80）、`privilege`（`cpl0`/`cpl3`/`hosted-user`）、`vendor`（`intel`/`amd`）、`models`、`extensions`、`abi`、`os`。省略したキーは無制限である。NOT が必要な条件は要件を分割する。

x86 の `observables` の初期語彙は `gpr`、`memory`、`pc`、`rflags.cf`、`rflags.of`、`rflags.sf`、`rflags.zf`、`rflags.af`、`rflags.pf`、`rflags.df`、`rflags.if`、`rflags.tf`、`rflags.nt`、`rflags.iopl`、`rflags.rf`、`rflags.ac`、`rflags.id`、`rflags.vm`、`rflags.vip`、`rflags.vif`、`x87.st`、`x87.top`、`x87.tag`、`x87.status`、`exception` とする。`x87.st` は x87 データレジスタの内容（80 ビット値）を示す。語彙を増やすときはこの README と検査器を同時に更新する。

`sources` は確認記録である。各要素は `spec`、`rev`、`confirmed` を持ち、`spec` は [../references.md](../references.md) 登録済みで用途 R/F を持つ ID、`rev` は台帳の版表記（巻別文書では対象巻の部分表記）と一致させる。`confirmed` は次のいずれかである。

- `positive`: 規範的な記述を見つけた。`loc` が必須で、`vol`・`page` と `section`/`table` の少なくとも一方を書く。必要なら `pdf-page` を併記できる。`pdf-page` は PDF ファイルの先頭ページを 0 とするページインデックスとする。
- `silent`: 開いて確認したが規範的な記述がなかった。位置を持たないので `loc` は書かず、確認手順を `scopes.md` に記録する。

## implementation.jsonl

各要素は要件 1 件への実装状態の主張である。`req` と `scope` は必須で、`req` は active 要件を 1 回だけ指す。

- `scope`: `in` / `out`。`out` では理由を `note` に書く。
- `status`: `implemented` / `partial` / `missing` / `unknown`。`scope=in` では必須。`partial` では内訳を `partial_scope` に書く。
- `refs`: 判定根拠となるコードパス。
- `note`: 経路や制限の補足。

x86 の実装状態は既定の map decode を先に試す実行経路について判定する。legacy 経路は診断用 fallback として `note` に記すにとどめる。推測で `implemented` にせず、不明なものは `unknown` にする。

## encodings.jsonl

encoding 分母は opcode 表の位置を構造化 key で列挙する。必須キーは `key`、`class`、`sources`。任意キーは `reqs`、`decode`、`decode-note`、`oracles`。

`key` は `space` と 2 桁 16 進文字列の `opcode` を必須とする。仕様上の分裂を区別する必要がある場合だけ `group`、`layer`、`mandatory-prefix`、`w`、`l`、`modrm`、`mode` を足す。`layer` は `legacy`/`vex`/`evex`/`xop`、`mandatory-prefix` は `np`/`66`/`f2`/`f3` とする。

`class` は次のいずれかである。

- `pending`: 転記済みで未分類。スコープ完了までに他の class へ移す一時状態。
- `requirementized`: 要件化済み。active/provisional の decode-form 要件を少なくとも 1 件 `reqs` に持つ。
- `out-of-scope`: プロジェクトがこの encoding を扱わないという判断。
- `vendor-specific`: ベンダ限定の encoding。
- `not-applicable`: 確認できた全モードで命令を encode しないと仕様に明記された位置。positive な `sources` が必須。

`decode` は `present` / `absent` / `conditional` で、手で書かず `devtool specreqs:census` が x86map モデルとの突合結果を転写する。これは decode の有無だけであり、意味論が実装済みであること、legacy fallback がないこと、no-op でないことは示さない。census の集計は宣言済み CPU モデル×モードの範囲であり、利用者が `--cpu` で機能を削除した場合まで展開しない。集計では見えない decode 条件は `decode-note` に記録する。実装状態は `implementation.jsonl` の `status` で別に管理する。

`oracles` は利用可能な外部オラクルを `kind` と `version` で記録する。`kind` は `xed`/`sde`/`sst`/`host`。工具版が証拠適格性に関わる `xed` と `sde` では `version` を必須とする。

## suite-map.jsonl

外部スイートの case と要件の対応を記録する。必須キーは `suite`、`case`、`covers`、`ctx`。`suite` は references.md で用途 T を持つ `TEST-` 接頭辞の ID、`case` はスイート固有のファイル stem または `<stem>#<ordinal>` とする。

`covers` の各要素は `req`、`in`、`out`、`obs`、`oracle` を持つ。証拠属性の語彙は次のとおりである。

- `in`: `point` / `partition` / `exhaustive` / `sample`
- `out`: `full` / `partial`
- `obs`: `direct` / `indirect`
- `oracle`: `spec` / `hardware` / `tool` / `implementation`

`oracle=implementation` は回帰固定化であって仕様適合の証拠ではない。`ctx` は applicability と同じ予約キーを持つオブジェクトで、証拠が成立する実行コンテキストを示す。

## Covers 注記

リポジトリ内テストから要件へ連結するときは、テスト関数の `#[test]` 属性直上の連続したコメントブロックに次の形で書く。

```rust
// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn add_raxrbx_width64() {}
```

`in`/`out`/`obs`/`oracle` は必須。要件が applicability を持つときは `ctx` も必須とする。複数要件を覆うときは Covers 行を重ねる。`ctx` は `key:value;key:value` の略記で、複数値はカンマで並べる。JSON オブジェクト構文は使わない。`#[ignore]` のテストは証拠に数えない。Covers はトレース用であり、期待値根拠を示す既存コメント規則を置き換えない。

## 検証状態

`specreqs:report` は実行結果を applicability のセルごとに集計し、次の状態を導出する。コミット済みの `traceability.md` は静的連結だけを示し、これらの状態は `target/specreqs/x86/report.*` にだけ書く。

- `no evidence`: 連結がない。
- `static only`: 連結はあるが実行データがない。
- `not-run`: 実行データはあるが、not-selected・missing-data・skipped などで実効ケースがない。
- `failing-linked`: 連結したテストのいずれかが失敗した。失敗は合格に優先し、他の合格で相殺しない。
- `verified`: 失敗がなく、`in=exhaustive`・`out=full`・`obs=direct`・`oracle` が `spec`/`hardware`/`tool` の合格証拠がある。
- `positive evidence`: 失敗がなく実効な合格証拠があるが、verified の条件を満たさない。

要件全体が verified なのは全セルが verified のときだけである。点入力の decode-form は verified に到達し得るが、入力空間の大きい演算要件は普通 positive evidence が上限となる。`implementation-defined` / `unspecified` の要件は仕様適合の分母に入れず、合格なら `choice-pinned`、失敗なら `choice-broken` とする。

## scopes.md

`scopes.md` はスコープ宣言の正本である。スコープを追加するときは `## scope:<id>` 見出しを使い、宣言・資料・チェックリスト・監査・レビューの五項目を記録する。devtool はファイルの存在とこの構造だけを検査し、内容の正しさは抽出レビューで確認する。

## 運用

台帳を更新するときの基本順序は次のとおりである。

1. 仕様本文から要件・encoding・suite 対応を抽出し、手動ファイル（`requirements.jsonl`・`implementation.jsonl`・`encodings.jsonl`・`suite-map.jsonl`）と `scopes.md` を更新する。`traceability.md` は直接編集しない。
2. x86map 側の decode 状況または encoding 分母に変更があれば `specreqs:census` を実行し、`encodings.jsonl` の `decode` 欄を先に更新する。
3. `devtool specreqs` を実行して JSONL と Covers 注記を検査し、`traceability.md` を再生成する。
4. `task check` を実行する。`devtool check` は台帳検査と `traceability.md` の鮮度確認を含むため、再生成忘れはコミット前に失敗する。
5. 実行時の検証状態を見るときは full nextest の JUnit と、必要なら SST 全件実行の JSONL をそろえて `specreqs:report` を実行する。証拠実行の手順と JUnit 上書きの扱いは [テストガイド](../guides/testing.md) に従う。

enum・予約キー・観測点の語彙を変えるときは、この README と検査器を同じ変更で更新する。語彙を先に台帳へ書いただけでは有効にならない。

## コマンド

- `cargo run -p polyisa-devtool -- specreqs`: JSONL と Covers 注記を検査し、`traceability.md` を再生成する。class 分布などの非致命警告は stderr に出す。
- `cargo run -p polyisa-devtool -- specreqs:census`: x86map のモデルを CPU モデル×モードで走査し、`target/specreqs/x86/census.jsonl` と未収録差分を出力し、`encodings.jsonl` の `decode` 欄を更新する。
- `cargo run -p polyisa-devtool -- specreqs:report [junit.xml] [--sst sst.jsonl]`: nextest の JUnit XML と SST の JSONL を読み、Covers 注記・suite-map 経由で要件へ連結し、セルごとの検証状態と failing-linked を `target/specreqs/x86/` に出力する。入力は `--junit` / `--sst` でも指定できる。引数を省略すると JUnit は `target/nextest/full/junit.xml`、SST は `POLYISA_SST_REPORT`・`target/specreqs/x86/sst-report.jsonl`・`target/sst-report.jsonl` の順に探す。SST は `full=true` の全件実行だけを証拠として受理する。生成物は人向けの `report.md`、機械可読な `report.jsonl`、失敗連結だけの `failing-linked.jsonl`、JUnit 正規化結果の `junit-cases.jsonl` である。
- `cargo run -p polyisa-devtool -- check`: 台帳 JSONL・Covers 注記・`scopes.md` を検査し、`traceability.md` が再生成結果と一致するかを確認する。`task check` から自動的に実行される。

現在の census は x86map に現れる項目をモデル宣言の機能閉包で評価する静的な近似であり、生成デコーダの個別バイト列受理をそのまま実行したものではない。特に接頭辞の相互作用は encoding key の判別子として出力し、適用ケースごとの decode 有無は `when` 述語と表への到達条件から計算する。
