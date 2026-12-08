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

確認箇所は Intel が Vol.2A の ADD（3-14）/CMP（3-161）と Vol.2B の
SUB（4-685）の命令項、Vol.2D Appendix A の Table A-2（A-7/A-8）と
Table A-6（A-18）、Vol.1 の 3.4.1.1・3.4.3.1・3.6.1・Appendix A、
Vol.2A の 2.1.5・2.2.1。AMD が v3 の ADD（89）/CMP（162）/SUB（356）の
命令項、Appendix A の opcode map（528/529）と ModRM encoding
extensions（536）、1.2.2・1.2.7・1.4・1.7・1.8、Appendix B、Vol.1 の
3.1.4 である。テキスト抽出は pymupdf で行い、opcode map と group 表は
ページ画像として直接読んだ。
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

- レビュー: 抽出時レビューでは composition の 3/3 件（100%。
REQ-X86-0060/0061/0062）と state の 2/2 件（100%。REQ-X86-0063/0064）を
両社の本文で確認した。operation/flag は 4/6 件（66.7%。20% 以上・
最低 3 件を満たす）を標本確認し、本文との一致を確認した。decode-form は
opcode 表から 27 形式を転記したが、抽出時レビューとしての標本再確認と
loc のページ精度確認は記録されていなかった。operation/flag の標本は次である。

- REQ-X86-0001（SDM Vol.2A 3-14、APM v3 89）
- REQ-X86-0003（SDM Vol.2A 3-161、APM v3 162。書き戻さない記述）
- REQ-X86-0004（SDM Vol.1 3-16 と Appendix A、APM Vol.1 34-36）
- REQ-X86-0005（同上。SUB の CF が borrow であること）

抽出時レビューでは発見なし。2026-12-09 の第一段レビューでは、
operation/flag 6/6、decode-form 27/27、addressing 3/3、prefix-mode 5/5、
composition 3/3、state 2/2（いずれも 100%）を確認した。decode-form は両社
opcode 表の全形式を照合し、AMD の one-byte map が low nibble 0-7h/8-Fh で
ページ分割されることを考慮して、各オペコードの掲載ページを個別にページ画像で
確認した。発見は中 6 件・低 5 件で、Intel Table A-2/A-6、AMD Table A-1/A-2/A-6、
Intel Vol.1 3.6.1/EFLAGS Cross-Reference、AMD Appendix B の loc、imm8 形式の
命令長表現、このファイルの SUB 巻表記を修正した。`pdf-page` が 0 始まり
であることは schema README に明記した。なおレビューでは CMP の EFLAGS loc は
A-2 で正しいとされたが、修正時のページ画像再確認では CMP 行も ADD と同じく
A-1（pdf-page 536）にあったため、REQ-X86-0006 も A-1 へ修正した。
いずれの発見も本スコープ内で修正済みである。

## scope:m2-x87-fadd-slice

- 宣言: x87 の FADD スライス。対象は FADD/FADDP/FIADD の命令項が持つ 8 形式
（D8 /0・DC /0・DA /0・DE /0 のメモリ形、D8 C0+i・DC C0+i・DE C0+i・DE C1 の
レジスタ形）と、正常系の加算、empty source の masked/unmasked 応答、TOP/tag の
遷移である。rounding/precision 制御、NaN/denormal/unsupported format の生成規則、
overflow/underflow の数値応答、x87 環境の保存/復元、他の x87 命令は対象外とする。
メモリアクセス例外・特権遷移・LOCK も対象外。抽出日は 2026-12-09。
DE C1 は DE C0+i の i=1 と同じバイト列で、両社の命令項が被演算子なし構文の
別行として挙げるものを、表の転記どおり別の encoding 行として写した。同じ
デコード結果に対応する重複であり、分母を水増ししないようここに断りを書く。

- 資料: 両社併記の確認には次を使った。

- Intel: `.refs/x86/sdm-combined-093.pdf`（v093、5,364 頁）。
  SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`。
  Intel のアーキテクチャ確認に当たる。
- AMD: `.refs/x86/apm_26569.pdf`（Vol.5 Rev 3.16）。
  SHA-256 `8c8c63c5e285c50faac2e7d474cf5046f5fcccb54673f464f57a8cb171ef0767`、
  `.refs/x86/apm_24592_r325.pdf`（Vol.1 Rev 3.25。FSW/FTW/TOP と例外応答の参照）。
  SHA-256 `aed9236b718ae86cdb49f7d628f4ebb1a4bdce1a012df6cf6aad6735776c8a38`、
  `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39。x87 opcode 表の参照）。
  SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`。
  AMD のアーキテクチャ確認に当たる。

確認箇所は Intel が Vol.2A の FADD/FADDP/FIADD 命令項（3-311〜3-313）、
Vol.1 の 8.1.2（8-2/8-3）・8.1.3（8-4〜8-6）・8.1.7（8-8）・8.5.1（8-26/8-27）、
Vol.2D Appendix A.5 の escape 表（Table A-7/A-8 が A-21/A-22、A-11/A-12 が A-23/A-24、
A-15/A-16 が A-25/A-26、A-19/A-20 が A-27/A-28）。AMD が Vol.5 の FADD 項（222/223）、
Vol.1 の 6.2.1（288）・6.2.2（289/291）・6.2.4（294/295）・6.3.4.3（308）・
6.8.4（330/332）・6.8.6（333〜337）、Vol.3 Appendix A.1.3 の Table A-15
（D8 は 547、DA は 549、DC は 551、DE は 553）である。テキスト抽出は pymupdf で
行い、opcode 表はページ画像として直接読んだ（Intel Table A-7/A-8/A-20 と
AMD Table A-15 の D8/DE 頁は画像で確認。D8/DE はいずれも 1 頁内に escape 全体が
収まることを確認した。DA/DC はテキスト層で行の配置を確認）。
両社で記述の食い違いは見つからず、この範囲の要件はすべて両社 positive 確認で
active とした。silent の記録を持つ要件はない。

- チェックリスト: 非 encoding 領域の確認。

- rounding/precision（RC/PC の効果）: 対象外宣言どおり要件化しない。FADD 項の
  C1 roundup 規則と precision-control の対象命令列は両社にあるが後続スコープに送る。
- NaN/denormal/unsupported format の生成・伝播規則: 対象外。FADD 項の結果表
  （Table 1-14 系）は無限大・NaN を含むが、正常系要件は有限入力に限定して書いた。
- masked #IS での pop の有無: FADDP が empty source の masked 応答で pop するかは
  両社の本文に明示がなく、要件化を保留する。調査項目としてここに記録する。
- CPUID 列挙・feature-gate: x87 は全モデルで存在しゲートはない。#NM（CR0.EM/TS）は
  特権状態依存でありユーザーモードスコープ外として行を作らない。
- メモリアクセス例外（#GP/#PF/#SS/#AC）・LOCK: 対象外。
- タイミング: 抽出対象外の方針どおり行を作らない。

- 監査: 実装側センサスでは x87 の D8-DF 項目が x86map の primary map に group 単位で
あり、メモリ形とレジスタ形を同一 MapInsn が兼ねる（mod の意味づけは意味論側が
見る）ため、census の key 突合は modrm 判別子を持たない粗い粒度だった。
encoding 行は仕様どおり modrm="mod!=3"/"mod=3" で分け、検査器の突合を
「model 側に判別子がない場合は ledger 側の細分化を無視してマッチする」方向に
最小修正した。これにより 8 形式すべて decode=present となった。inverse-diff では
このスコープ外の x87 形式（他の group や D9/DB/DD/DF）が unmatched lead として
残るが、これは後続スコープの分母であり転記漏れではない。

- レビュー: 抽出時レビューとして exception/state の全 5 件（100%。
REQ-X86-0082/0083/0084/0085/0086）と operation の 2/2 件（100%。REQ-X86-0080/0081）
を両社の本文で確認した。decode-form は 8 形式すべてを両社の opcode 表と命令項で
照合し、Intel Table A-7/A-8/A-20 と AMD Table A-15 の D8/DE 頁はページ画像で
確認した。発見と処置は次のとおり。

- Intel FADD 項の説明列は「Add ST(0) to ST(i) and store result in ST(0)」と
  語順が紛らわしいが、加算は可換であり AMD 項の「Replace ST(0) with ST(0)+ST(i)」と
  意味は一致する。食い違いではないと判断し、要件文は結果の書き先だけを示す形にした。
- AMD Vol.1 はタグの内部表現が 1 ビット empty/full であり得ると明記する（print 295）。
  建築上の観測可能な tag は 2 ビットであり、要件は建築側だけを対象とした。
