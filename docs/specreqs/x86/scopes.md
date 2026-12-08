# x86 仕様要件台帳のスコープ宣言

このファイルは、encoding 抽出の対象範囲・対象外、確認に使った資料、
抽出監査、レビュー標本をスコープごとに記録する正本である。

スコープを追加するときは `## scope:<id>` 見出しを使い、宣言・資料・
チェックリスト・監査・レビューの五項目を記録する。実装側センサスの生出力は
`target/specreqs/x86/` に置き、このファイルにはコミット対象の監査結果だけを書く。

## scope:m1-alu-add-sub-cmp

- 宣言: x86-64 ユーザーモードの ADD/SUB/CMP legacy integer forms。対象は
オペコード 00-05・28-2D・38-3D と group1（80/81/83）の /0・/5・/7 の
27 形式で、幅は 8/16/32/64。LOCK・メモリアクセス例外・特権遷移は
対象外とする。抽出日は 2026-12-08。

- 資料: 両社併記の確認には次を使った。

- Intel: `.refs/x86/sdm-combined-093.pdf`（v093、5,364 頁）。
  SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`。
  Intel のアーキテクチャ確認に当たる。
- AMD: `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39、725 頁）。
  SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`、
  `.refs/x86/apm_24592_r325.pdf`（Vol.1 Rev 3.25。フラグ定義の参照）。
  SHA-256 `aed9236b718ae86cdb49f7d628f4ebb1a4bdce1a012df6cf6aad6735776c8a38`。
  AMD のアーキテクチャ確認に当たる。

確認箇所は Intel が Vol.2A の ADD（3-14）/CMP（3-161）/SUB（4-685）の
命令項、Vol.2D Appendix A の Table A-2（A-8 以降）と Table A-6（A-19）、
Vol.1 の 3.4.1.1・3.4.3.1・3.6.1・Appendix A、Vol.2A の 2.1.5・2.2.1。
AMD が v3 の ADD（89）/CMP（162）/SUB（356）の命令項、Appendix A の
opcode map（528 以降）と ModRM encoding extensions（537）、1.2.2・
1.2.7・1.4・1.7・1.8、Appendix B、Vol.1 の 3.1.4 である。テキスト抽出は
pymupdf で行い、opcode map と group 表はページ画像として直接読んだ。
両社で記述の食い違いは見つからず、この範囲の要件はすべて両社 positive
確認で active とした。silent の記録を持つ要件はない。

- チェックリスト: 非 encoding 領域の確認。

- LOCK の適用可否: 対象外宣言どおり要件化しない。CMP+LOCK が #UD
  である記述は両社にあるが、LOCK 全体がスコープ外なので行を作らない。
- メモリアクセス例外（#GP/#PF/#SS 等）: 対象外。
- CPUID 列挙・feature-gate: これらの形式は全モデルで存在し、ゲートはない。
- 割り込み・特権遷移: 対象外。
- タイミング: 抽出対象外の方針どおり行を作らない。

- 監査: 実装側センサス（`target/specreqs/x86/census.jsonl`）との突合では、転記した
27 形式すべてが x86map で decode=present となった。encodings にあって
ISADL にない形式はなく、inverse-diff でこのスコープの転記漏れリードは
出ていない。0x82（group1 の 8086 系エイリアス）は x86map が feature
`op82` つきで持つが、両社の現行 opcode map では 64 ビットモードで
命令を encode しない位置であり、このスコープの分母に入れなかった。
調査項目としてここに記録する。

- レビュー: composition の 3 要件（REQ-X86-0060/0061/0062）と state の 2 要件
（REQ-X86-0063/0064）は抽出時に両社の本文で全件確認済み。
operation/flag の標本確認（20% 以上・最低 3 件）は次を対象に行い、
本文との一致を確認した。

- REQ-X86-0001（SDM Vol.2A 3-14、APM v3 89）
- REQ-X86-0003（SDM Vol.2A 3-161、APM v3 162。書き戻さない記述）
- REQ-X86-0004（SDM Vol.1 3-16 と Appendix A、APM Vol.1 34-36）
- REQ-X86-0005（同上。SUB の CF が borrow であること）

発見なし。処置なし。
