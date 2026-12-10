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

## scope:m1-alu-logic

- 宣言: x86-64 ユーザーモードの AND/OR/XOR/TEST/NOT/NEG legacy integer forms。
対象はオペコード 08-0D（OR）・20-25（AND）・30-35（XOR）・84/85/A8/A9（TEST）と
group1（80/81/83）の /1・/4・/6、group3（F6/F7）の /0・/2・/3 の 37 形式で、
幅は 8/16/32/64。LOCK・メモリアクセス例外・特権遷移は対象外とする。
抽出日は 2026-12-09。

- 資料: 両社併記の確認には次を使った。

- Intel: `.refs/x86/sdm-combined-093.pdf`（v093、5,364 頁）。
  SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`。
  Intel のアーキテクチャ確認に当たる。
- AMD: `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39、725 頁）。
  SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`、
  `.refs/x86/apm_24592_r325.pdf`（Vol.1 Rev 3.25。フラグ定義の参照）。
  SHA-256 `aed9236b718ae86cdb49f7d628f4ebb1a4bdce1a012df6cf6aad6735776c8a38`。
  AMD のアーキテクチャ確認に当たる。

作業指示では AMD の資料として `apm_24593_r346.pdf`（Vol.2 Rev 3.46）が挙げられ
ていたが、扉と目次を開いて確認したところ同書は System Programming 巻であり、
GP 命令項と Appendix A の opcode map を持たない。GP 命令の正本は Vol.3
（Pub 24594、Rev 3.39 が最新）であるため、第一段と同じ `apm_v3_r339.pdf` を
使った。Vol.2 Rev 3.46 はこのスコープの事実の根拠にしていない。

確認箇所は Intel が Vol.2A の AND（3-60/3-61）、Vol.2B の NEG（4-158）/
NOT（4-161）/OR（4-163/4-164）/TEST（4-721/4-722）、Vol.2D の XOR（6-40/6-41）
の各命令項、Vol.2D Appendix A の Table A-2（A-7/A-8）と Table A-6（A-18）、
Vol.1 の 3.4.3.1（3-16）と Appendix A EFLAGS Cross-Reference（AND は A-1、
NEG/NOT/OR は A-3、TEST/XOR は A-4）。AMD が v3 の AND（93/94）/NEG（270）/
NOT（273）/OR（274/275）/TEST（360/361）/XOR（373/374）の各命令項、
Appendix A の Table A-1（528）/Table A-2（529）と Table A-6（536/537）、
Appendix F の Table F-1（AND は 685、NEG/OR は 686、TEST/XOR は 688）、
Vol.1 の 3.1.4（34）である。テキスト抽出は pymupdf で行い、Intel Table A-2 の
A-7/A-8・Table A-6 と、AMD Table A-1/A-2・Table A-6（536/537 両頁）はページ
画像として直接読んだ。両社とも one-byte マップが low nibble 0-7h/8-Fh で
ページ分割されることを確認し、各オペコードの掲載頁を個別に確かめた
（OR 08-0D と TEST A8/A9 は 8-Fh 頁、AND 20-25・XOR 30-35・TEST 84/85・
F6/F7 は 0-7h 頁）。

両社の記述の食い違いが 1 件ある。group3（F6/F7）の reg=001 について、AMD の
Table A-6（537 頁の画像で確認）は /0-/1 の合并セルに TEST Eb,Ib / TEST Ev,Iz
を載せ、/1 でも TEST がエンコードされるように読める。Intel の Table A-6
（A-18 の画像で確認）は 000 にだけ TEST Ib/Iz を置き 001 は空欄である。
§15.5 の規律に従い実装で裁かず、F6/F7 /1 は要件化を保留して調査項目とする。
silent の記録を持つ要件はない。

- チェックリスト: 非 encoding 領域の確認。

- LOCK の適用可否: 対象外宣言どおり要件化しない。AND/OR/XOR/NOT/NEG は
  メモリに書く形式が LOCK を受け付け、TEST は LOCK で #UD となる記述が両社の
  命令項にあるが、LOCK 全体がスコープ外なので行を作らない。
- メモリアクセス例外（#GP/#PF/#SS/#AC）: 対象外。
- CPUID 列挙・feature-gate: これらの形式は全モデルで存在し、ゲートはない。
- 割り込み・特権遷移: 対象外。
- タイミング: 抽出対象外の方針どおり行を作らない。
- TEST の形式体系: TEST には方向ビットを持つ Gv,Ev 方向の形式がなく、84/85
  （Eb,Gb/Ev,Gv）と A8/A9（AL/rAX 即値）と group3 /0 のみであることを両社の
  命令項と opcode 表で確認した。group1（80/81/83）に TEST は存在しない。

- 監査: 実装側センサス（`target/specreqs/x86/census.jsonl`）との突合では、転記した
37 形式すべてが x86map で decode=present となった。encodings にあって ISADL に
ない形式はない。inverse-diff 側では F6/F7 /1（test_eb_i/test_ev_i として
x86map が持つ）が census 上 present であり、上記の食い違い調査項目と対応する。
0x82（group1 のエイリアス）は両社の現行 opcode 表で 64 ビットモードでは無効
（AMD は note 2、Intel は i64 上付き）であり、第一段と同じく分母に入れない。

- レビュー: 抽出時レビューとして operation/flag の全 11 件（100%）と
decode-form 37 形式のうち 8 件（21.6%。20% 以上・最低 3 件を満たす）を両社の
本文で確認した。decode-form の標本は 08h（OR Eb,Gb）・25h（AND eAX,Iz）・
33h（XOR Gv,Ev）・84h（TEST Eb,Gb）・A9h（TEST eAX,Iz）・80h /1・83h /6・
F7h /3 である。発見と処置は次のとおり。

- AMD Table A-6 の group1 は 82 の行も持ち、82 は全 8 パターンを載せるが注 2 で
  64 ビットモード無効と明示される。第一段の判断と一致するため分母に入れない。
- AMD Vol.3 Appendix F は NOT を表に載せない。表の注記に「表にない命令は
  RFLAGS に影響しない」とあり、NOT 命令項の「rFLAGS Affected: None」と併せて
  positive 確認とした。Intel 側も命令項の「Flags Affected: None」と Vol.1
  Appendix A の空欄で一致する。

## scope:m1-shift-rotate

- 宣言: x86-64 ユーザーモードの SHL/SAL・SHR・SAR・ROL・ROR・RCL・RCR・SHLD・SHRD legacy forms。対象は group2（C0/C1/D0/D1/D2/D3）の /0・/1・/2・/3・/4・/5・/7 の 42 形式と、0F A4/A5/AC/AD の 4 形式で、幅は group2 が 8/16/32/64、SHLD/SHRD が 16/32/64。LOCK・メモリアクセス例外・特権遷移は対象外とする。抽出日は 2026-12-09。

- 資料: 両社併記の確認には次を使った。

- Intel: `.refs/x86/sdm-combined-093.pdf`（v093、5,364 頁）。
  SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`。
  Intel のアーキテクチャ確認に当たる。
- AMD: `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39、725 頁）。
  SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`。
  AMD のアーキテクチャ確認に当たる。

作業指示どおり Vol.1（apm_24592_r325.pdf）ではなく GP 命令の正本である Vol.3 Rev 3.39 を使った。確認箇所は Intel が Vol.2B の RCL/RCR/ROL/ROR（4-533〜4-537）、SAL/SAR/SHL/SHR（4-603〜4-607）、SHLD（4-640〜4-642）、SHRD（4-643〜4-645）、Vol.2D の Table A-2（A-7）・Table A-3（A-11/A-12）・Table A-6（A-18）。AMD が v3 の RCL（302/303）・RCR（304/305）・ROL（318/319）・ROR（320/321）・SAL/SHL（325/326）・SAR（328/329）・SHR（344/345）・SHLD（340/341）・SHRD（346/347）、Table A-1（528）・Table A-3（531/532）・Table A-4（533/534）・Table A-6（536/537）である。テキスト抽出は pymupdf で行い、Intel Table A-2/A-3/A-6、AMD Table A-1/A-3/A-4/A-6 はページ画像として直接読んだ。AMD の one-byte map と secondary map が low nibble 0-7h/8-Fh で分割されることを確認し、C0-D3 は Table A-1、SHLD は Table A-3、SHRD は Table A-4 にあることを個別に確かめた。

両社の記述の食い違いが 1 件ある。group2 の reg=110 について、Intel Table A-6（A-18、画像確認）は空欄だが、AMD Table A-6（537、画像確認）は SHL/SAL を載せ、注 5 で「tools が一般に対応しない冗長エンコーディング」とする。§15.5 に従い実装で裁かず、/6 は要件化を保留して調査項目とする。SHLD/SHRD で count が被演算子幅を超える場合は両社とも結果・フラグが undefined とするため、mandatory 要件は count<=width の入力域に限定し、undefined 挙動は適合要件にしていない。

silent の記録を持つ要件は 4 件ある（2026-12-09 のレビュー修正で格下げ）。確認手順は末尾の保守記録を参照。

- REQ-X86-0149（SHL/SAL のフラグ）: AMD は CF が最後に追い出されたビットを保持すると一般に述べるが、count が被演算子幅以上のとき CF が undefined だという Intel 側の但し書きに対応する記述を持たない。
- REQ-X86-0150（SHR のフラグ）: 同様。
- REQ-X86-0156（SHLD のフラグ）: AMD は count 1 で符号が変わる場合に OF=1 とするが、符号が変わらない場合に OF をクリアするとは明示しない。
- REQ-X86-0157（SHRD のフラグ）: 同様。

- チェックリスト: 非 encoding 領域の確認。

- LOCK の適用可否: 対象外宣言どおり要件化しない。LOCK 使用時 #UD の記述は命令項にあるが、LOCK 全体がスコープ外なので行を作らない。
- メモリアクセス例外（#GP/#PF/#SS/#AC）: 対象外。
- CPUID 列挙・feature-gate: x86-64 ユーザーモードのこれらの形式は全モデルで存在し、ゲートはない。C0/C1 の即値形が 80186 以降であることは歴代互換の記述だが、64 ビットモードの適用条件を変えない。
- 割り込み・特権遷移: 対象外。
- タイミング: 抽出対象外の方針どおり行を作らない。
- SAL/SHL: 両社とも D0-D3/C0/C1 の /4 を同一 opcode の別名とする。/6 は上記の食い違いにより保留。
- カウント 0: group2 と SHLD/SHRD のいずれもフラグ無変更であることを両社の命令項で確認した。
- OF: シフト・回転とも 1 ビット操作でのみ定義される。SHR は元の最上位ビット、SAR は 0、SHL/SAL と左回転は結果最上位と CF の XOR、右回転は結果上位 2 ビットの XOR、SHLD/SHRD は符号変化であることを確認した。

- 監査: 実装側センサス（`target/specreqs/x86/census.jsonl`）との突合では、転記した 46 形式のうち D0-D3 系は decode=present、C0/C1 と 0F A4/A5/AC/AD はモデル・モード全域では conditional となった。conditional は i8088 系など x86-64 適用外ケースを含む全モデル集計によるもので、x86-64 ケースでは decode がある。encodings にあって ISADL にない形式はない。inverse-diff 側では group2 /6 が x86map に shl としてあるが、上記の食い違い調査項目であり、このスコープの分母には入れていない。implementation status は既定 map 経路を対象に判定した。legacy sem の SAR r/m32 imm8 は count=1 の OF を SHR 式で扱う簡略化が残るが、診断用 fallback であり既定経路の status には使わない。

- レビュー: 抽出時レビューとして operation/flag の全 21 件（100%。REQ-X86-0137〜0157）を両社の本文で確認した。decode-form は 46 形式すべてを opcode 表で照合し、少なくとも C0 /4・D1 /0・D3 /7・0F A4・0F AD の 5 件（10.9%）はページ画像で掲載位置を再確認した。重点確認は count mask、count 0、SAR/SHR の OF 差、RCL/RCR の CF 経由、SHLD/SHRD の二入力構造、SAL=SHL、AMD low nibble 分割である。発見と処置は次のとおり。

- AMD Table A-6 は /6 にも SHL/SAL を置くが Intel は空欄。要件化せず調査項目とした。
- Intel Table A-3 は low nibble 0-7h と 8-Fh で頁が分かれ、SHLD は A-11、SHRD は A-12。AMD も SHLD が print 532、SHRD が print 534 の続き頁にある。初稿のページ付けで混ぜないよう loc を個別に固定した。
- RCL/RCR は 8/16 ビット幅でマスク後カウントを環長 9/17 で正規化する。32/64 ではマスク後の上限が幅+1 未満なので同じ式で表せることを Intel operation で確認し、AMD の環回転記述と矛盾しないと判断した。

## scope:m1-muldiv

- 宣言: x86-64 ユーザーモードの MUL・IMUL・DIV・IDIV と符号拡張命令 CBW/CWDE/CDQE・CWD/CDQ/CQO の legacy forms。対象は group3（F6/F7）の /4・/5・/6・/7 の 8 形式、0F AF（IMUL Gv,Ev）、6B（IMUL Gv,Ev,Ib）・69（IMUL Gv,Ev,Iz）、98・99 の計 13 形式で、幅は group3 が 8/16/32/64、0F AF・6B・69 が 16/32/64、98/99 が 16/32/64。LOCK・メモリアクセス例外・特権遷移は対象外とする。抽出日は 2026-12-09。

- 資料: 両社併記の確認には次を使った。

- Intel: `.refs/x86/sdm-combined-093.pdf`（v093、5,364 頁）。
  SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`。
  Intel のアーキテクチャ確認に当たる。
- AMD: `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39、725 頁）。
  SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`。
  AMD のアーキテクチャ確認に当たる。

作業指示どおり Vol.2（apm_24593_r346.pdf）は System Programming 巻なので使わず、GP 命令の正本である Vol.3 Rev 3.39 を使った。確認箇所は Intel が Vol.2A の CBW/CWDE/CDQE（3-138）・CWD/CDQ/CQO（3-257）・DIV（3-264〜3-266）・IDIV（3-448〜3-450）・IMUL（3-451〜3-453）、Vol.2B の MUL（4-140/4-141）、Vol.2D の Table A-2（A-8）・Table A-3（A-12）・Table A-6（A-18）。AMD が v3 の CBW/CWDE/CDQE（146）・CWD/CDQ/CQO（147）・DIV（180/181）・IDIV（184/185）・IMUL（186/187）・MUL（264）、Table A-2（529）・Table A-4（534）・Table A-6（537）である。テキスト抽出は pymupdf で行い、Intel Table A-2 の A-8・Table A-3 の A-12・Table A-6、AMD Table A-2・Table A-4・Table A-6 と、AMD の MUL/IMUL/DIV の rFLAGS 表はページ画像として直接読んだ。両社とも one-byte マップが low nibble 0-7h/8-Fh でページ分割されることを確認し、6B/69/98/99 は low nibble 8-B なので Intel A-8・AMD 529 に、0F AF は secondary map の 8-Fh 頁（Intel A-12・AMD 534）にあることを個別に確かめた。AMD Appendix F Table F-1（print 686、pdf 720）は DIV/IDIV 全 U・IMUL CF/OF=Mod の裏付けとして参照したが、要件の loc は命令項に限った。

両社の記述に観測可能な食い違いは見つからなかった。表現の差が 2 件ある。第一に、あふれ時に立たないフラグについて Intel は DIV/IDIV の両方で CF と述べるが、AMD の IDIV 項は OF と述べる。DIV/IDIV は全フラグが undefined なので観測可能な差を生まず、食い違いではなく表現の揺れとしてここに記録する。第二に、AMD の IMUL 項の CF/OF 規則は「double-width の結果が half-width の destination に表現できないときセット」と一項/二項/三項を区別せずに述べる。一項形の destination は倍幅なので文言どおりでは適用できないが、結果の整数値が一つ分の幅に収まるかという読みでは Intel の基準（一項形は上位半分の有意ビット、二項/三項形は切り詰めで失われる値）と一致するため、この読みで positive とした。厳密には AMD の文言は一項形を明示しないので、異なる読みがあり得ることはここに記録する。

silent の記録を持つ要件は 1 件ある。REQ-X86-0220（#DE 時に商・剰余を書かない）は、Intel の operation 擬似コードが #DE 分岐と書き込みの ELSE 分岐を分ける形で明示するが、AMD は除算のフォールト時に結果レジスタを書かないという記述を DIV/IDIV 項に持たない。確認手順は DIV/IDIV 項（print 180/181・184/185）の全文と、PDF 全文の `not written`・`unchanged`・`fault` の検索で、該当記述が見つからなかったため silent とした。

- チェックリスト: 非 encoding 領域の確認。

- LOCK の適用可否: 対象外宣言どおり要件化しない。Intel の MUL/DIV/IDIV/CBW/CWD 項と AMD の各項には LOCK 使用時 #UD の記述があるが（AMD の CBW/CWD 項は Exceptions: None）、LOCK 全体がスコープ外なので行を作らない。なお Intel MUL 項の 64-Bit Mode Exceptions には #UD の行がなく protected/real 系にだけある点は表の揺れとして記録する。
- メモリアクセス例外（#GP/#PF/#SS/#AC）: 対象外。
- CPUID 列挙・feature-gate: これらの形式は全モデルで存在し、ゲートはない。二項/三項 IMUL と group2 同様に 80186 以降の歴代互換の記述はあるが、64 ビットモードの適用条件を変えない。CDQE/CQO は 64 ビットモードでのみ意味を持つことを両社の命令項で確認した。
- 割り込み・特権遷移: 対象外。#DE はユーザーモードでも観測可能なアーキテクチャ上の例外であり要件化した。
- タイミング: 抽出対象外の方針どおり行を作らない。
- group3 /1: scope:m1-alu-logic で記録した AMD/Intel の表の食い違い（AMD は /0-/1 合并セルに TEST、Intel は /1 空欄）はこのスライスの /4-/7 には関係しない。/4-/7 は両社の表で一致することを画像で確認した。
- 二項/三項 IMUL の符号なし利用: Intel は下半分が符号なしでも同じになるため二項/三項形は符号なしにも使えるが CF/OF では上位半分の非零を判定できないと述べる。利用上の注記であって観測可能な遷移要件ではないため行を作らない。
- 0F AF に 8 ビット形がないこと、6B/69 の imm 幅（ib/iw/id と REX.W 時の符号拡張）は両社の命令項と opcode 表で確認した。iz 形の imm32 符号拡張は直交要件 REQ-X86-0053 が再利用できる。

- 監査: 実装側センサス（`target/specreqs/x86/census.jsonl`）との突合では、転記した 13 形式のうち group3（F6/F7）の 8 形式と 98/99 は x86map で decode=present、0F AF・6B・69 の 3 形式は 80186 系のモデル条件（x86map の `i186` 指定）により decode=conditional となった。conditional は 64 ビットモードで常に利用可能というスコープの適用条件と矛盾しない（80186 以降の全モデルで存在）。encodings にあって ISADL にない形式はない。inverse-diff 側では F6/F7 /1（AMD/Intel 食い違いの保留位置）と APX の ctestscc 系が unmatched lead として残るが、いずれもこのスコープの分母外である。implementation status は既定 map 経路を対象に判定した。map 経路の MUL/IMUL/DIV/IDIV の意味論は 8088/286/386 の実機採取に合わせた近似を含むが、これらは仕様上 undefined またはモデル固有の領域であり、64 ビットモードの mandatory 要件の範囲では仕様どおりである。

- レビュー: 抽出時レビューとして operation/flag/exception の全 17 件（100%。REQ-X86-0204〜0220）を両社の本文で確認した。decode-form は 13 形式すべてを両社の opcode 表で照合し、F6 /4・F7 /6・0F AF・6B・98 の 5 件（38.5%）はページ画像で掲載位置を再確認した。重点確認は商/剰余の向き（商が AL/AX/EAX/RAX、剰余が AH/DX/EDX/RDX）、暗黙被演算子の構造（8 ビットは AX が被除数）、一項 IMUL と二項/三項 IMUL の CF/OF 規則の差、DIV/IDIV の全フラグ undefined、#DE の二条件、AMD の low nibble 分割と rFLAGS 表の列対応である。発見と処置は次のとおり。

- Intel DIV/IDIV 項の「remainder is always less than the divisor in magnitude」と 0 への切り詰めから、IDIV の剰余の符号は被除数に従う。AMD は剰余の符号が被除数と同じと明示する。剰余と商の対応を逆に書かないことを AMD の表（DIV print 180、IDIV print 184）で再確認した。
- AMD IMUL 項は CF/OF=Mod・SF/ZF/AF/PF=U を rFLAGS 表で示す（print 187、画像確認）。MUL も同じ配置（print 264、画像確認）。DIV/IDIV は 6 フラグすべて U（print 181、画像確認）。
- Intel の IMUL operation 擬似コードでは CF/OF の判定が SignExtend(切り詰め結果) と全幅積の比較であり、一項形では「上位半分の有意ビット」と同じ条件になることを確認した。二項/三項形は切り詰めで失われる値の有無になる。


## scope:m1-control-flow

- 宣言: x86-64 ユーザーモードの near 制御転送（JMP rel8/rel32・Jcc rel8/rel32・CALL rel32/r/m64・RET/RET imm16）、LOOP/LOOPE/LOOPNE・JrCXZ、および XCHG/NOP/XLAT。対象は Jcc 32 形式、JMP 3、CALL 2、RET 2、LOOP/JrCXZ 4、XCHG 9（86/87/91-97）、90、0F 1F /0、D7 の計 55 形式。far JMP/CALL/RET（9A/EA/CB/CA/FF /3/FF /5）、IRET、INT/INTO、LOCK、メモリ/スタック例外、特権遷移、タイミングは対象外。抽出日は 2026-12-09。

- 資料: Intel `.refs/x86/sdm-combined-093.pdf`（v093、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD `.refs/x86/apm_v3_r339.pdf`（Vol.3 Rev 3.39、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）。AMD Vol.2 は使わない。確認箇所は Intel Jcc 3-499〜3-503、JMP 3-504〜3-512、CALL 3-121〜3-127、RET 4-569〜4-580、LOOP 3-570/571、XCHG 6-32/33、NOP 4-160、XLAT 6-38、Tables A-2/A-3/A-6。AMD は Jcc 203-205、JMP 208、CALL 136-138、RET 311/312、LOOP 227/228、JrCXZ 207、XCHG 370/371、NOP 272、XLAT 372、Tables A-1/A-3/A-4/A-6/B-1/B-5/B-6。opcode/group 表と AMD rFLAGS 表はページ画像でも確認した。AMD/Intel とも one-byte・secondary map は low nibble で頁が分かれるため、70-7F と 0F 80-87/88-8F の loc を分けた。

- 判断: FF group では /2・/4 だけを near CALL/JMP とし、/3・/5 は far として分母に入れない。direct far 9A/EA と INTO は 64 ビットモード invalid だが本スコープ外なので encoding 行を作らない。Intel では 64 ビットモードの near branch は operand size が 64 ビットに固定され operand-size prefix は無視されるが、AMD では default 64-bit の near branch を 66h で 16 ビットへ縮められる。したがって Intel の Jcc rel16 行の not supported は AMD へそのまま適用できず、66h 付きは vendor-specific 差異として本スコープの共通要件から外す。共通要件は 66h なしを前提に、near branch は REX.W なしで 64 ビット動作を既定とし、FF /2・/4 の r/m 幅に REX.W は不要とした。REX.B/R/X の拡張は独立。66h 付きは別スライスで扱う。

- 67h: 既存台帳に一般要件がなかったため、64 ビットモードで address size を 32 にする直交要件を追加した。LOOP/JrCXZ のカウンタと XLAT/string の暗黙ポインタも 32 ビット幅になり、スタックアクセスは 64 ビットのままであることを Intel Vol.1/2A と AMD 1.2.3 で確認した。

- XCHG/NOP: 90 は REX.B なしでは accumulator 同士の XCHG encoding だが、AMD B.6 と Intel NOP 項に従い実行は真の NOP とした。REX.B 付き 90 は実効オペランドサイズ幅の r8 との XCHG に使える。デコード分母では 90 を 1 行だけ数え、91-97 を accumulator-register XCHG、0F 1F /0 を multibyte NOP とした。2 バイト ModRM 形 XCHG には 90 の NOP 特例を適用しない。

- チェックリスト: LOCK・例外・CPUID feature-gate・特権遷移・タイミングは対象外。セグメントオーバーライドは XLAT の既定 DS へ適用されるが、FS/GS 等の選択そのものは既存の直交領域に委ねる。0F 1F /0 には Intel 側で CPUID family 値に基づく model applicability の注記があるが、CPUID feature bit によるゲートではない。family 15 以上は base family 0FH に畳まれる。本スコープの x86-64 Intel 実装は family 6 または base family 0FH と読むためこの注記は追加ゲートにせず、それ以外の family 値を持つ実装を扱う場合は applicability を分ける。

- silent/食い違い: 66h 付き near branch では観測可能な AMD/Intel の食い違いがある。Intel は operand size を 64 ビットに固定して prefix を無視し、AMD は 16 ビットへの override と分岐先の operand-size 幅への切り詰めを記述する。共通要件は 66h 非存在に限定し、66h 付きの vendor-specific 要件は未抽出である。Intel は LOOP が REX.W を無視すると述べ、AMD Table B-1 は count register を address-sized とする。これは REX.W がカウンタ幅を 64 にする手段ではなく address size が選ぶという両立する記述と判断した。branch/call/ret の flags 欄は各項で None を確認した。

- 監査: 55 形式は x86map に decode 経路があり、implementation status は既定 map decode/dispatch で判定した。legacy 経路は診断 fallback とし status に使わない。0F 1F /0 はメモリを読まず、XCHG/NOP/XLAT は flags を変えない。relative control transfer の PC 内部表現が 32 ビットへ切り詰められる実装上の近似があるため、REQ-X86-0234/0235/0236/0238/0239 は partial とし、高位 canonical アドレスの検証は後続課題とする。

- レビュー: operation/prefix/flag の 14 件（REQ-X86-0234〜0247）を両社本文で確認した。decode-form 55 件を opcode/group 表で照合し、Jcc 70-7F・0F 80-8F、FF group、XCHG 90-97、0F 1F、D7 の掲載位置を画像確認した。重点確認は Jcc 条件式、LOOP の decrement-first と counter 幅、JrCXZ が decrement しないこと、RET imm16 のスタック加算、90/REX.B、XLAT が AL のみ更新すること。

### 既存スコープの保守記録（2026-12-09）

- scope:m1-alu-logic の REQ-X86-0094/0095 は、レビュー指摘どおり given の「AND 結果 r」をそれぞれ「OR 結果 r」「XOR 結果 r」に修正した。then 句と出典は変わらない。
- REQ-X86-0099 は group3（F6/F7）/1 TEST の AMD/Intel 食い違いを要件化するか検討した際の保留候補に充当され、結論が保留となったため欠番となった。append-only 規律に従い再利用しない。

### scope:m1-shift-rotate のレビュー指摘修正（2026-12-09）

`.local/review-m1s2.md` の指摘 6 件（high 1・medium 2・low 3）について、指摘を鵜呑みにせず仕様本文を開いて再確認し、次のとおり修正した。テキスト抽出は pymupdf で行い、pdf-page は PDF 先頭を 0 とするインデックスで、各ページのヘッダ/フッタの印刷ページ番号と突き合わせた。

- F1（REQ-X86-0144/0145）: Intel Vol.2B print 4-535（pdf 1823）の operation 式は、8 ビットで `(COUNT AND 1FH) MOD 9`、16 ビットで `MOD 17` と剰余を明示する。台帳の「割った回数」は商と読める誤りだったため、「割った余りを回転数とし」に修正した。REQ-X86-0137 の「環長による正規化」も「剰余正規化」と明確化した。c が環長の倍数のとき剰余 0 で回転列は空になり CF は元の値を保つが、正規化前の回転列で読んでも同じ値に収束するため、REQ-X86-0154/0155 の CF 要件とは矛盾しないことを確認した。
- F2（REQ-X86-0148/0152/0153/0154/0155）: 実物では pdf 1823 が print 4-535（OF 定義の散文と RCL operation）、pdf 1824 が print 4-536（RCR/ROL/ROR operation）、pdf 1825 が print 4-537（Flags Affected）であり、従来の `page: 4-535, pdf-page: 1825` は印刷ページと PDF ページを組み違えたハイブリッドだった。要件ごとに内容のある頁へ分けた。REQ-X86-0148 は Flags Affected の print 4-537/pdf 1825、REQ-X86-0152/0153（ROL/ROR）は operation の print 4-536/pdf 1824 と Flags Affected、REQ-X86-0154（RCL）は operation の print 4-535/pdf 1823 と Flags Affected、REQ-X86-0155（RCR）は OF 定義散文の print 4-535/pdf 1823・RCR operation の print 4-536/pdf 1824・Flags Affected の 3 件とした。なお RCR operation 擬似コードの OF 式は散文（上位 2 ビットの XOR）と食い違って見えるが、要件は散文側を採用しており、本修正では扱わない。
- F3（REQ-X86-0137/0144/0145）: 剰余式は print 4-534（pdf 1822）にはなく print 4-535（pdf 1823）にあることを確認し、print 4-535/pdf 1823 を併記した。print 4-534 はカウントマスクと回転構造の記述を持つので残した。
- F4（REQ-X86-0149/0150）: AMD Vol.3 Rev 3.39 の SAL/SHL（print 325/326、pdf 362/363）と SHR（print 344/345、pdf 381/382）を開き、さらに PDF 全文を `greater than or equal`・`greater than the operand size`・`last bit shifted`・`undefined for` で検索した。count が被演算子幅以上のとき CF が undefined だという記述は SAL/SHL/SHR 項に存在しない（同種の記述は SHLD/SHRD 項の「結果が undefined」のみで、CF への言及ではない）。Appendix F Table F-1（print 687、pdf 721）は SHL/SAL count・SHR count の CF を Mod（結果に応じて変更）とし、少なくとも count 全般で undefined とはしていないが、c>=w の境界についての明示でもない。Appendix B の shift/rotate count 規則（print 587、pdf 622）にも該当記述はない。よって AMD は silent に格下げした。実機で CF がどうなるかは本文だけでは判然としないため、実機観測の調査項目とする。
- F5（REQ-X86-0156/0157）: AMD SHLD（print 340/341、pdf 377/378）と SHRD（print 346/347、pdf 383/384）を再確認した。count 1 で符号が変わる場合に OF=1、count>1 で undefined とはあるが、符号が変わらない場合に OF をクリアする記述はない（Intel print 4-641/pdf 1929・print 4-644/pdf 1932 には明示がある）。よって AMD は silent に格下げした。実機観測の調査項目とする。
- F6（REQ-X86-0200/0202）: 両社の命令項で imm8 が第 3 被演算子（`0F A4 /r ib`・`0F AC /r ib`）であることを確認し、C0/C1 即値形と同じく「ModRM/SIB/変位の後の imm8 をカウントとして消費する」旨を追記した。

### scope:m1-control-flow のレビュー指摘修正（2026-12-10）

`.local/review-m1s4.md` の F1〜F9 について、指摘を鵜呑みにせず両社の本文と opcode map を開いて再確認した。テキスト抽出は pymupdf で行い、pdf-page は PDF 先頭を 0 とするインデックスで、各ページの印刷ページ番号と突き合わせた。修正は次のとおり。

- F1（REQ-X86-0238/0239）: Intel Vol.1 print 6-12（pdf 169）と print 7-17（pdf 198）は、64 ビットモードの near branch の operand size が 64 ビットに固定され、operand-size prefix が無視されることを示す。一方 AMD print 8（pdf 47）は default 64-bit の near branch が 16 ビットへだけ override できるとし、Jcc print 203（pdf 240）・JrCXZ print 207（pdf 244）・LOOP print 227（pdf 264）は分岐先加算結果が operand size に応じて切り詰められると述べる。Table B-1 注 6（print 588、pdf 623）と Jcc/JMP/LOOP/JrCXZ の行（print 596/597/599、pdf 631/632/634）もこの override 規則に係る。したがって 66h 付きの意味は vendor-specific に食い違う。REQ-X86-0238/0239 の given に 66h 非存在を追加し、既に条件を持っていた REQ-X86-0234〜0237/0247 と揃えた。66h 付きの分岐は共通要件の適用外とし、後続で vendor 別に扱う。
- F2（REQ-X86-0264〜0271）: Intel print A-11（pdf 2998）と print A-12（pdf 2999）、AMD print 532（pdf 568）と print 534（pdf 570）を開いた。row 8 columns 0-7 の JO〜JNBE は低ニブル 0-7 側、JS〜JNLE は 8-Fh 側にある。0F 80h-87h の 8 件について requirements と encodings の loc を Intel A-11/pdf 2998・AMD 532/pdf 568 へ修正し、0F 88h-8Fh は現行の A-12/pdf 2999・534/pdf 570 を維持した。
- F3（implementation status）: `sem_ea/stack_flow.rs` の `jcc_take`・`jmp_rel`・`call_rel`・`loopcc` を再読した。相対目標は u32 で組み立ててゼロ拡張し、CALL rel の戻り番地も u32 の次命令アドレスから作る。要件は高位 RIP を除外していないため、REQ-X86-0234/0235/0236/0238/0239 を partial にし、低位で成立する範囲と高位 RIP の未対応範囲を partial_scope に書いた。FF /2・/4 の間接目標は r/m64 を読むので partial_scope で区別した。RET はスタックから 64 ビットを読んで jump するため implemented のままとし、operand-width 選択そのものを規定する REQ-X86-0247 も implemented のままとした。PC 近似は操作要件側で追跡する。
- F4（REQ-X86-0242）: Intel XCHG print 6-32（pdf 2864）は `90+rd` と `REX.W + 90+rd` を分け、AMD preface print xxxvii（pdf 34）の `rAX`/`r8` は幅可変表記で AMD XCHG print 370（pdf 407）もその表記を使う。REX.B=1・REX.W=0 は 32 ビット幅なので、要件文を実効オペランドサイズ幅の XCHG とし、EAX/r8d と RAX/r8 の区別を明記した。既存実行テストを REX.B=1・REX.W=0 の上位ビット消失まで見る形へ強化した。
- F5（REQ-X86-0290）: E3 の副次 loc は LOOP 項ではなく JrCXZ を含む Intel Jcc print 3-499（pdf 1202）・print 3-502（pdf 1205）と AMD JrCXZ print 207（pdf 244）へ差し替えた。opcode map loc は既に正しい。
- F6（REQ-X86-0238）: Intel Vol.1 print 3-13（pdf 78）は 32 ビット結果の destination GPR が 64 ビットへゼロ拡張される一般規則を述べ、AMD Table B-1 注 5（print 588、pdf 623）は address-sized count register が 32 ビット幅のとき 64 ビットへゼロ拡張されると述べる。ECX 選択時に RCX[63:32]=0 になることを要件文へ明記した。map 実装は上位 32 ビットを保存していたためゼロ拡張へ修正し、67h 付き LOOP の実行テストを追加した。
- F7（REQ-X86-0243/0301）: Intel NOP print 4-160（pdf 1448）の multibyte NOP availability は CPUID family 値に基づく model applicability であって、CPUID feature bit の有無ではない。CPUID leaf 01H の family 構成は Intel Vol.1 print 21-8/21-9（pdf 447/448）で確認し、family 15 以上は base family 0FH に畳まれる。本スコープは family 6 または base family 0FH の Intel x86-64 実装を対象と読むので、この注記は宣言済み対象では空振りする。AMD NOP print 272（pdf 309）に対応する制限はない。将来 base family が 6/15 以外の x86-64 Intel 実装を対象に入れるなら applicability を分ける旨を scope に記録した。
- F8（REQ-X86-0240）: Intel CALL print 3-135（pdf 838）と JMP print 3-510（pdf 1213）が task switch のない場合 flags を変えないことを確認し loc に追加した。あわせて AMD CALL print 138（pdf 175）と JrCXZ print 207（pdf 244）の `rFLAGS Affected: None` も loc に追加した。
- F9（REQ-X86-0246）: Intel Vol.1 print 7-17（pdf 198）が address size による JCXZ/LOOP の CX/ECX/RCX 選択を直接述べ、Vol.2A print 3-9/3-10（pdf 694/695）が operation 擬似コードでの `(E)SI`/`(R)SI` 等の読み方を示し、XLAT print 6-38（pdf 2870）が AddressSize 16/32/64 で BX/EBX/RBX を分岐することを確認した。これらを loc に追加した。

## scope:x86-m1-slice5-stack

- 宣言: x86-64 ユーザモードで利用できる、RSP を暗黙に参照する基本スタック操作を対象とする。対象は 50-57 / 68 / 6A / FF /6 の PUSH、58-5F / 8F /0 の POP、9C PUSHF、9D POPF、C8 ENTER、C9 LEAVE。far branch、セグメントレジスタ PUSH/POP、PUSHA/POPA、APX/CEX 派生、LOCK、例外モデル、virtual-8086 は対象外。メモリは canonically valid でアクセス可能な場合だけを要求化し、canonical/page/segment/limit fault の優先順位と原子性は例外モデルのスライスへ残す。抽出日は 2026-12-10。
- 資料: Intel SDM Combined v093（`.refs/x86/sdm-combined-093.pdf`、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD APM Vol.3 Rev 3.39（`.refs/x86/apm_v3_r339.pdf`、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）。opcode map は Intel A-7/A-8/A-18、AMD A-1/A-2/A-6。命令項は Intel ENTER 3-295..3-297、LEAVE 3-550、POP 4-398..4-401、POPF 4-407..4-408、PUSH 4-522..4-524、PUSHF 4-528..4-529、AMD ENTER 182-183、LEAVE 220、POP 285-286、POPF 290-291、PUSH 297-298、PUSHF 300-301。既定 64 ビット operand size と 66h/REX.W/67h は Intel 2-8/2-12、AMD 8-9、Appendix B Table B-5。Vol.2 Rev 3.46 は GP 命令の一次根拠に使っていない。
- チェックリスト: 既定 64 ビット化を RSP 暗黙参照群として独立確認し、66h=16・32ビット形なし・REX.W優先を要件化した。PUSH memory は減算前、POP memory は加算後の RSP で基底 EA を決める。AMD はこの順序について silent と記録した。PUSH imm8 と 68 形の符号拡張、68/6A/C8 の即値順、POP rSP、PUSHF の VM/RF、POPF の CPL3/IOPL/RF/16ビット差、ENTER nesting level、LEAVE 等価性を要件化した。66h ENTER/LEAVE pairing 注意は動作要件ではなく注記。実装差（68 符号拡張、PUSHFQ VM/RF、POPF mask、POP [RSP] EA）は本スライスで修正した。POP rSP の向きはレビュー指摘修正で逆転し、本スライス時点の記述は誤りだった（後述の修正記録を参照）。
- 監査: 既定の x86map 経路 `crates/cli/src/run_x86/map_dispatch.rs`、`guests/x86/src/sem_ea/stack_flow.rs`、`guests/x86/spec/x86map.rs` を読んで判定した。census は手掛かりだけに使い、符号拡張・RSP ordering・flags privilege mask を確認した。legacy/fixed 経路は診断用 fallback。正準境界・ページ例外はスコープ外。幅16 ENTER の RBP 上位保持は partial。
- レビュー: 両社で異なる記述は見つからなかった。AMD silent は PUSH/POP memory operand の RSP 基底 EA 決定順と、POP rSP のエイリアス時最終値である。IOPL 値は実ユーザ環境では通常 0 だが CPL3 の両場合を残すため IF 条件を要件化した。VME/virtual-8086 の POPF 分岐はスコープ外。
- silent の確認手順: AMD Vol.3 Rev 3.39 の PUSH（print 297-298、pdf 334-335）と POP（print 285-286、pdf 322-323）の命令項を開いて通読し、memory operand が rSP を基底に使う場合の EA 決定順と、POP で宛先が rSP 自身になる場合の最終値についての記述がないことを確認した。あわせて PDF 全文を `old top of stack`・`increments the stack pointer`・`before data`・`base register for addressing` でテキスト検索し、該当する記述は POPA/POPAD 項（print 287、pdf 324）の無関係な一文だけだった。Appendix B（print 587 以降、pdf 622 以降）と Appendix F の rFLAGS 表にもこの順序を解決する記述はない。
- 標本確認（2026-12-10 の修正時に実施）: composition は REQ-X86-0306/0312/0322 の全 3 件（100%）を両社本文で再確認した。exception/feature-gate は本スコープにない。operation/flag は REQ-X86-0304/0305/0307/0308/0309/0310/0313/0314/0315/0316/0317/0318/0319/0320/0321 の 15 件のうち 0305・0309・0313・0319・0321 の 5 件（33%）を標本確認し、POP rSP 問題に絡む 0309・0310 と独立レビュー指摘のあった 0319 を重点的に開いた。確認は pymupdf/pypdf によるテキスト抽出で、pdf-page は PDF 先頭を 0 とするインデックスで印刷ページ番号と突き合わせた。発見と処置は次の修正記録のとおり。

### scope:x86-m1-slice5-stack のレビュー指摘修正（2026-12-10）

`.local/review-m1s5.md` の F1〜F8 について、指摘を鵜呑みにせず両社の本文を開いて再確認した。修正は次のとおり。

- F1（REQ-X86-0311 → REQ-X86-0347）: Intel POP print 4-399（pdf 1687）の散文は、memory destination の EA が increment 後に計算されることに続けて、POP ESP では stack pointer の increment が旧トップのデータの宛先書き込みより先に行われると明示する。宛先が rSP 自身なら後の書き込みが increment 結果を上書きするので、最終値は積まれていた値である。同頁の汎用 pseudocode は `DEST := SS:RSP` の後に `RSP := RSP + 8` と並ぶが、散文がエイリアス時の順序を個別に固定しており、pseudocode 順に読むのは誤りだった。AMD POP print 285-286（pdf 322-323）は非エイリアスの基本動作だけを述べ、rSP が宛先の場合を解決しないため silent とした。要件は誤りだった REQ-X86-0311 を superseded とし、正しい向きの REQ-X86-0347 を新規採番した。幅16（POP SP）では下位16ビットだけが積まれていた値になり上位は加算後の値を保つと派生的に読めるが、本文が直接解決するのは全域書き換えの幅64だけなので、適用は widths[64] に限定し、幅16のエイリアス動作は実機観測の調査項目とする。実装は診断用 legacy 経路（`guests/x86/src/sem/stack_string.rs` の `pop_reg`/`pop_reg64`）が当初から「取り出した値そのもの」と正しく、map 経路だけが逆だった。`map_dispatch.rs` の PopRv/PopEv で rSP 宛先への書き戻しを省いていた分岐を除去し、テスト `run_push_pop_rsp_ordering` の期待値を 0x2108 から積んだ値（0xdead）へ逆転し、8F /0 mod=11 形も追加した。
- F2（REQ-X86-0323〜0332・0343〜0346）: decode-form の長さを prefix（REX・66h 等）を含まない命令本体の長さに統一した。50-57/58-5F/9C/9D/C9 の「長さ1」は本体長として既に正しく、6A=2・C8=4 も本体長で一致する。REQ-X86-0331 は幅16で「長さ4」と prefix 込みで数えた値になっていたため、本体長では幅64で5・幅16で3に修正した。長さを operand 幅に結びつけたので、66h+REX.W（REX.W 優先で幅64）では本体長5となり矛盾は解消する。
- F3（22 件）: Intel print A-7（pdf 2994）と print A-8（pdf 2995）の見出しは Table A-2 One-byte Opcode Map であり、Table A-1 は print A-6（pdf 2993）の Superscripts Utilized in Opcode Tables であることを Appendix A で確認した。requirements と encodings の Intel loc 22 件ずつを Table A-2 へ修正した。AMD の Table A-1/A-2 Primary Opcode Map 呼称は正しいので触らない。
- F4（REQ-X86-0303）: print 2-7（pdf 622）の Table 2-3 は 32-Bit Addressing Forms with the SIB Byte であり、指摘どおり loc の表題は実在しなかった。REX.W+66h の優先関係は print 2-8（pdf 623）の section 2.2.1.2 More on REX Prefix Fields の bullet（「if a 66H prefix is used with prefix (REX.W = 1), 66H is ignored」系の記述）にあるので、table キーを外して section loc に修正した。
- F5（本スコープ宣言）: 抽出日・両 PDF の SHA-256 を宣言/資料へ追記し、silent 確認の検索語と確認範囲、標本確認の対象 ID・標本率・実施日をレビュー項へ記録した。
- F6（REQ-X86-0319）: level0 に共通する `CONTINUE` の最終代入（RBP/RSP への反映）は print 3-297（pdf 1000）にあるので loc に追加した。同頁の幅16 注記（RBP/EBP の bit16 以上を変えない旨）と AMD ENTER print 183（pdf 220）の `RBP.v = temp_RBP`（.v は operand 幅書き込み）に照らし、幅16では下位16ビットだけを写し RBP 上位を保つことを要件文へ明示した。implementation は既に partial であり一致する。
- F7（REQ-X86-0306/0312/0313/0315）: RSP 基底 EA の決定順と flags unaffected は operand 幅に依存しない規則なので、applicability の widths を [64] から [16,64] へ広げた。
- F8（REQ-X86-0322）: Intel print 2-12（pdf 627）は address-size prefix が computed effective address を 32 ビットへ切り詰めて zero-extend すると述べる。`guests/x86/src/decode.rs` の `ea_base`/`ea_sib` は個々のレジスタを下位32ビットで読むが、base+index*scale+disp の加算は64ビットのままで最終EAを32ビットへ畳んでいない。4GiB を跨ぐ加算でずれるため implementation を partial にし、wrap 域の未対応を partial_scope に書いた。POP memory operand の EA が加算後 RSP で計算される向きそのものは正しい。

## scope:x86-m1-slice6-string

- 宣言: x86-64 ユーザモードの文字列操作群。対象は MOVS/MOVSB/MOVSW/MOVSD/MOVSQ（A4/A5）、CMPS（A6/A7）、STOS（AA/AB）、LODS（AC/AD）、SCAS（AE/AF）の 10 encoding と、F3 REP・F2 REPNE 接頭辞の文字列動作。LOCK、例外モデル、特権遷移、I/O 文字列命令、マスク/ベクトル文字列命令、タイミングは対象外。メモリは canonically valid でアクセス可能な場合だけを要求化し、例外の優先順位は例外スライスへ残す。抽出日は 2026-12-10。
- 資料: Intel SDM Combined v093（`.refs/x86/sdm-combined-093.pdf`、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD APM Vol.3 Rev 3.39（`.refs/x86/apm_v3_r339.pdf`、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）を使う。AMD Vol.2 Rev 3.46 は System Programming 巻で GP 命令項と Appendix A opcode map を持たないため使わない。テキスト抽出は pymupdf、opcode 表はページ画像、silent の確認は命令項通読に加えて Vol.3 全文と Appendix B/F の該当節を `REP`・`repeat`・`string`・`count register`・`RFLAGS` 等の語で検索する手順とする。検索語は抽出中に該当箇所ごとへ具体化し、最終的な検索語と確認範囲を本節へ記録する。
- 確認箇所: opcode map は Intel Table A-2（A4-A7 が print A-7/pdf 2994、AA-AF が print A-8/pdf 2995）と AMD Table A-1/A-2（A4-A7 が print 528/pdf 564、AA-AF が print 529/pdf 565）をページ画像で確認した。命令項は Intel CMPS 3-181..3-183、LODS 3-567/568、MOVS 4-113..4-115、REP 4-563/564、REPE 4-565/566、REPNE 4-567/568、SCAS 4-616..4-618、STOS 4-677..4-679。AMD は CMPS 165/166、LODS 225/226、MOVS 259/260、SCAS 334/335、STOS 354/355、repeat prefixes 12-14。幅・アドレス幅・ゼロ拡張は Intel 3-13/3-19、AMD 7-10、Appendix B print 587/588 と Table B-1（CMPS print 592、LODS 599、MOVS 601、REP系 606/607、SCAS 608、STOS 610）で確認した。
- チェックリスト: 66h/REX.W の要素幅、byte 形式の非昇格、67h のポインタ/カウンタ選択、REX.W が count/address size に効かないこと、DF の方向と要素幅 stride、CMPS/SCAS の減算方向と 6 フラグ、MOVS/STOS/LODS の flags 無変更、REP/REPE/REPNE の count/ZF 終了条件、初期 count 0 を要件化した。LOCK・メモリ/セグメント例外・特権遷移・I/O 文字列命令・fast-string 最適化・タイミングは対象外。F2/F3 を表にない文字列組合せや非文字列命令へ使う場合は両社とも reserved/推奨外で、mandatory 要件にはしていない。
- 監査: 10 encoding は x86map で decode=present。inverse-diff はこのスコープに転記漏れリードを出さなかった。census は手掛かりだけに使い、implementation status は既定の `map_dispatch.rs`・`sem_ea/stack_flow.rs`・`x86map.rs` を読んで判定した。legacy 経路は診断用 fallback。抽出中に 67h 時の RSI/RDI/RCX 更新が上位 32 ビットを保持している食い違いを見つけたが、AMD Table B-1 注 5（print 588/pdf 623）は 32-bit address size の pointer/count register が 64 ビットへ zero-extend されると明示し、Intel Vol.1 print 3-13/pdf 78 も 32-bit destination GPR が 64 ビットへ zero-extend される一般規則を示す。変更方向はこの両記述に合わせて「上位保持→ゼロ拡張」であり逆ではないことを確認し、`sptr_put` と `rep_dec` を修正した。反復の途中例外での CX/SI/DI コミット順は実装に歴代実機近似があるが、本スコープは例外モデルを外しており implementation status の判定に使わなかった。
- silent/食い違い/保留: AMD は反復文字列操作の interrupt/exception による途中停止と再開状態について silent。Vol.3 Rev 3.39 の repeat prefixes（print 12-14/pdf 51-53）と各文字列命令項（CMPS print 165/166、MOVS 259/260、STOS 354/355、LODS 225/226、SCAS 334/335）を通読し、PDF 全文を `suspend`・`suspended`・`repeating string`・`pending interrupts`・`last successful iteration`・`interrupt`・`resume`・`repeat` で検索した。該当記述は RMPCHKD や cache flush に関する無関係なものだけだった。Intel positive/AMD silent の REQ-X86-0377 は、同期メモリ例外側を implementation scope=in・status=partial、外部割り込み側を system-mode として射程外と判定する（後述の修正記録を参照）。CMPS/SCAS の 32 ビット形について AMD Table B-1 は zero-extension の列を持つが、これらは accumulator を書かない命令なので観測可能な GPR 結果はなく要件化しなかった。MOVS/STOS の fast-string operation は性能上の内部処理であり本スコープでは意味要件にしない。両社間に観測可能な食い違いは見つからなかった。
- レビュー: composition は REQ-X86-0361/0362/0372/0373/0374/0375/0377 の全 7 件（7/7、100%）を両社本文で確認した。prefix-mode は REQ-X86-0358/0359/0360/0378 のうち 0360・0378 の 2 件（2/4、50%）を確認した。operation/flag は REQ-X86-0363/0364/0365/0366/0367/0368/0369/0370/0371/0376 の 10 件のうち 0363・0365・0366・0368・0370 の 5 件（50%）を標本確認し、減算方向・DF 方向・ accumulator 書き込み幅を重点的に開いた。decode-form は 10 件すべてを両社 opcode 表で照合し、A4-A7 と AA-AF の low nibble 分割をページ画像で確認した。発見は 67h 時の上位ビット更新方向で、上記のとおり実装側を仕様方向へ修正した。

### scope:x86-m1-slice6-string のレビュー指摘修正（2026-12-11）

`.local/review-m1s6.md` の F1〜F3 について、プロジェクト文書・例外経路・両社本文を再確認した。修正は次のとおり。

- F1（REQ-X86-0377）: architecture overview は割り込みコントローラ等の system-mode を対象外としつつ、CPU 例外が trap boundary 経由で OS personality へ渡る実行系を示す。memory 文書はページ保護違反が page fault を返すとし、execution 文書は反復命令を 1 要素ずつのステップにし例外時の途中状態を設計上の問題として扱う。実装でも `crates/engine/src/interp.rs` がメモリエラーを `GuestException::PageFault` に変換し、`crates/cli/src/run_x86/exec.rs` は例外時に EIP を次命令へ進めず OS personality へ渡し、`crates/os-linux/src/x86/sys.rs` と `sys/signal.rs` は PageFault を SIGSEGV 配送へ変換する。`crates/os-linux/src/x86/sys/tests/signal.rs` には faulting RIP を sigframe に残すテストと sigreturn 経路のテストがある。したがって「ユーザーモードには例外再開がない」という当初の scope=out 理由は誤りだった。一方で外部割り込みコントローラと割り込み配送は system-mode として射程外である。スコープ宣言の「例外モデル対象外」は、例外優先順位・特権遷移・外部割り込み配送をこのスライスで要件化しない意味に限定し、反復再開状態の観測可能部分まで implementation scope から外す意味ではないと整理した。`sem_ea/stack_flow.rs` の現行 map 経路はポインタを対象アクセス前に進め、REP カウントも反復完遂前に減らす経路があり、store 失敗では追加減算もありうるため、失敗した反復を含まないカウント/ポインタ状態という要件の中心は未実装である。以上から implementation を scope=in・status=partial に改め、外部割り込み側の境界と未実装範囲を partial_scope/note に記録した。要件文と Intel positive/AMD silent の確認は変更しない。
- F2（標本率）: composition は REQ-X86-0361/0362/0372/0373/0374/0375/0377 の 7 件であり、確認した 7 件は全件で 7/7・100%。prefix-mode は REQ-X86-0358/0359/0360/0378 の 4 件で、確認したのは 0360・0378 の 2/4・50%。レビュー項をこの分母に修正した。あわせて operation/flag の母集団を数え直すと 10 件で、確認 5 件は 50%なので、この表記も正した。
- F3（loc の橋渡し）: Intel Vol.2A print 3-9/3-10（pdf 694/695）は operation 擬似コードでの `(E)SI`/`(R)SI` 表記を説明し、MOVS print 4-114（pdf 1402）は 64 ビットモードの更新式が `(R|E)SI`/`(R|E)DI` への代入であることを示す。REQ-X86-0361 へこれらを追加し、アドレス幅 32 で ESI/EDI/ECX が選ばれる REP 側 loc と 32 ビット代入のゼロ拡張規則の間をつないだ。REQ-X86-0368 については Intel LODS print 3-568（pdf 1271）・SCAS print 4-617/618（pdf 1905/1906）、AMD LODS print 225（pdf 262）・SCAS print 334（pdf 371）を開き、いずれも DF と要素幅に従うポインタ更新を述べることを確認して loc に追加した。

## scope:x86-m1-slice7-flagops

- 宣言: x86-64 ユーザーモードのフラグ操作群。対象は CLC/STC/CMC（F8/F9/F5）、CLD/STD（FC/FD）、LAHF/SAHF（9F/9E）、CLI/STI（FA/FB）の 9 encoding と、LAHF/SAHF の 64 ビットモード feature-gate。CLI/STI は CPL3 かつ IOPL>=CPL の直接 IF 更新と、IOPL<CPL かつ PVI/VME 代替がない場合の #GP 条件だけを対象とし、PVI/VME/virtual-8086・外部割り込み配送・STI 後の割り込み認識遅延は system-mode 側の境界として外す。PUSHF/POPF は scope:x86-m1-slice5-stack で抽出済み、BT/BTS/BTR/BTC は CF へ写すがビット列操作を本体とするためビット操作スライスへ残す。HLT（F4）は特権系だがフラグ操作ではないので分母に入れない。LOCK・メモリ/セグメント例外・特権遷移・外部割り込み配送・タイミングは対象外。抽出日は 2026-12-11。
- 資料: Intel SDM Combined v093（`.refs/x86/sdm-combined-093.pdf`、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD APM Vol.3 Rev 3.39（`.refs/x86/apm_v3_r339.pdf`、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）を使う。AMD Vol.2 Rev 3.46 は System Programming 巻で GP 命令項と Appendix A opcode map の正本ではないため使わない。テキスト抽出は pymupdf、one-byte opcode map と AMD rFLAGS 表はページ画像で確認した。silent が必要な場合の手順は、抽出開始時に、該当命令項の全文を読み、Vol.3 全文と Appendix A/B/D/F を `LAHF`・`SAHF`・`LahfSahf`・`carry flag`・`direction flag`・`reserved bits`・`unaffected`・`#UD` で検索し、それでも規範記述がない場合だけ silent とする、と定めた。今回の要件は両社とも positive で、silent の記録を持つ要件はない。
- 確認箇所: opcode map は F5 だけ low nibble 0-7h 側（Intel Table A-2 print A-7/pdf 2994、AMD Table A-1 print 528/pdf 564）、9E/9F/F8/F9/FA/FB/FC/FD は low nibble 8-Fh 側（Intel Table A-2 print A-8/pdf 2995、AMD Table A-2 print 529/pdf 565）にあり、ページ画像で掲載位置を確認した。命令項は Intel CLC 3-140/pdf843・CLD 3-141/pdf844・CMC 3-156/pdf859・LAHF 3-532/pdf1235・SAHF 4-601/602/pdf1889/1890・STC 4-672/pdf1960・STD 4-673/pdf1961、境界確認の CLI 3-148/149/pdf851/852・STI 4-674/675/pdf1962/1963。AMD は CLC print148/pdf185・CLD 149/pdf186・CMC 157/pdf194・LAHF 215/pdf252・SAHF 324/pdf361・STC 352/pdf389・STD 353/pdf390、CLI print383/384/pdf419/420・STI print481/482/pdf517/518。LAHF/SAHF の AMD rFLAGS 表と例外表はページ画像で確認した。
- チェックリスト: F5/F8/F9/FA/FB/FC/FD/9E/9F はいずれも ModRM・immediate のない本体長 1。長さはスライス5で確定した「prefix を除く命令本体長」で統一した。CLC/STC/CMC の CF 更新と非対象フラグ保持、CLD/STD の DF 更新と非対象フラグ保持、LAHF の AH ビット 7/6/4/2/0 への SF/ZF/AF/PF/CF の転写と AH ビット 1/3/5 の 1/0/0、LAHF のフラグ無変更、SAHF の逆方向転写（AF を含む）と rFLAGS ビット 1/3/5 の 1/0/0、SAHF でビット 8 以上が保たれること、LAHF/SAHF の 64 ビットモード feature-gate、CLI/STI の CPL3/IOPL 条件つき IF 更新・他フラグ保持・IOPL 不足時 #GP を要件化した。LAHF/SAHF は「64 ビットでは常に有効」ではなく、両社とも CPUID.80000001H:ECX bit0（AMD 表記 Fn8000_0001_ECX[LahfSahf]）が 1 のときだけ有効で 0 なら #UD と明示する。台帳の applicability ではこのビットを `lahf-sahf-64` と表記する。CLI/STI の PVI/VME/virtual-8086 代替動作、外部割り込み配送、STI 後の割り込み認識遅延はスコープ外。LOCK はスコープ外。Intel はこれらの命令項で LOCK 時 #UD を示すが、AMD の対象項には LOCK 例外の明示がないままなので要件化していない。メモリアクセス例外・特権遷移・外部割り込み配送・タイミングは対象外。
- 監査: 実装側センサス（`target/specreqs/x86/census.jsonl`）との突合では、転記した 9 encoding はすべて decode=present。`census-unmatched.jsonl` にこのスコープの one-byte opcode の転記漏れリードはなかった。encodings にあって ISADL にない形式もない。implementation status は既定の map 経路を対象に `map_dispatch.rs`・`sem_ea/gpr_alu.rs`・`x86map.rs`・`exec.rs` を読んで判定し、legacy 経路は診断用 fallback とした。LAHF/SAHF の decode-form と意味要件は feature 列挙時の適用範囲で implemented。feature-gate 要件は x86map が `lahf_lm` で decode を絞る一方、feature なしの 9E/9F は map 不成立後に legacy fallback/Outcome::Unimplemented へ進み、64 ビットモードの #UD 配送に入らないため missing とした。CLI/STI は x86map で decode=present。IF 更新側と他フラグ保持は既定の map 経路が適用入力で要件を満たすが、CPL/IOPL を見ず IOPL 不足でも IF を書くため #GP 要件は missing とした。
- レビュー: feature-gate は REQ-X86-0394 の 1/1（100%）を両社本文で確認した。operation/flag は修正後の REQ-X86-0386〜0393・0397・0398・0400・0401 の 12/12（100%）を確認し、特に LAHF/SAHF の bit1/3/5、SAHF の AF、CLC/STC/CMC と CLD/STD の非対象フラグ、CLI/STI の IF 更新を開いた。exception は REQ-X86-0399 の 1/1（100%）を確認した。decode-form は修正後の 9/9（100%）を両社 opcode 表で照合し、F5 が low nibble 0-7h 頁、残りが 8-Fh 頁にあることをページ画像で再確認した。発見と処置は次のとおり。

- LAHF/SAHF は 64 ビットモードで常時有効ではなく、両社とも CPUID feature 条件つきだった。前提を本文どおり feature-gate 要件へ修正し、feature 列挙時だけを operation/decode-form の applicability にした。
- 実装の LAHF は rFLAGS 低 8 ビットをそのまま AH に写し、SAHF は rFLAGS ビット 3/5 を保持していた。Intel LAHF print 3-532/pdf1235 の operation は AH に SF/ZF/0/AF/0/PF/1/CF の並びを作り、AMD LAHF print215/pdf252 も AH 側の予約ビット 1/3/5 が 1/0/0 になると述べる。Intel SAHF print4-601/pdf1889 は AH のビット 1/3/5 を無視して rFLAGS 側を 1/0/0 とし、AMD SAHF print324/pdf361 も同じ固定値を述べる。変更方向はこの両記述に合わせて「LAHF は生の低 8 ビット複写から 5 フラグ選択＋固定値合成へ」「SAHF はビット 3/5 保持からビット 1=1・3/5=0 の強制へ」であり、逆ではないことを確認して `sem_ea/gpr_alu.rs` を修正した。
- Intel SAHF print4-601/pdf1889 の operation 見出し近くには IA-64 Mode という綴りがあるが、前後の description・encoding・64-Bit Mode Exceptions は 64 ビットモードの条件を示す。AMD も同じ条件なので、食い違いではなく Intel 側の編集上の揺れとして記録する。
- 両社間に観測可能な食い違いは見つからなかった。silent の要件はなく、保留項目は LOCK 例外の AMD 明示の有無だけである。LOCK は本スコープ外なので要件化せず、後続の LOCK 抽出時に一般規則も含めて再確認する。

### scope:x86-m1-slice7-flagops のレビュー指摘修正（2026-12-11）

`.local/review-m1s7.md` の F1〜F3 について、指摘を鵜呑みにせず両社本文・project の実行経路・census 生成規則を再確認した。修正は次のとおり。

- F1（CLI/STI の境界）: Intel CLI print 3-148/149（pdf 851/852）と STI print 4-674/675（pdf 1962/1963）は、protected mode（64 ビットを含む）で IOPL>=CPL なら IF を直接更新し、IOPL<CPL で PVI/VME 代替がなければ #GP とする。AMD CLI print 383/384（pdf 419/420）と STI print 481/482（pdf 517/518）も同じ条件構造だった。polyisa 側は `crates/os-linux/src/x86/sys/proc_exec.rs` が Linux x86 の初期 flags を 0x202（IOPL=0）とし、iopl syscall は未実装で、`crates/cli/src/run_x86/map_dispatch.rs` の POPF は CPL3 で IOPL を保ちつつ IOPL 条件で IF を更新する。さらに `crates/os-linux/src/x86/signal_frame.rs` の rt_sigreturn sigcontext 復元は現行実装で flags を生値として戻すため、「IOPL=0 に固定されたユーザー空間」という前提は正式には成立しない。slice5 も CPL3/IOPL 条件を REQ-X86-0317/0318 で要件化済みであり、IF は PUSHF で観測できる CPU 状態なので、外部割り込み配送を外すことと IF 更新を外すことは分けるべきと判断した。したがって CLI/STI を in-scope に改め、decode-form（REQ-X86-0395/0396）、IOPL>=CPL の IF 更新（REQ-X86-0397）、他フラグ保持（REQ-X86-0398）、IOPL<CPL の #GP（REQ-X86-0399）を追加した。PVI/VME/virtual-8086 代替、外部割り込み配送、STI 後の割り込み認識遅延は system-mode 境界として残す。現行 map 経路は CPL/IOPL を見ず IF を書くため、IOPL>=CPL が成立する適用入力の IF 更新と他フラグ保持は implemented、IOPL 不足時 #GP は missing とした。
- F2（9E/9F の decode 表示）: x86map の述語は `!m64 || lahf_lm` であり、両社本文も 64 ビットでは CPUID feature 非列挙なら無効とする。census の `decode=present` は宣言済み CPU モデル×モードだけを集計した値で、列挙済み long-mode モデルはいずれも `lahf_lm` を持つため feature 条件が見えない。`decode` は生成欄なので手で conditional に書き換えず、census が `--cpu` の機能削除ケースを展開しないことを README に明記し、encodings スキーマへ optional の `decode-note` を追加して 9E/9F 行へ conditional 相当の条件を記録した。検査器にも同じ語彙を登録した。
- F3（非対象フラグ保持）: Intel の CLC/STC/CMC/CLD/STD は operation が対象ビットだけへの代入で、Flags Affected も残りの状態フラグを unaffected とする。AMD の rFLAGS 表は対象外フラグを blank（unaffected）とする。既存の REQ-X86-0387/0389 は真だが状態フラグだけに限られていた。意味拡張は新 ID にする規則なので既存行は残し、DF/IF/TF/NT/IOPL/RF/AC/ID/VM/VIP/VIF を補う REQ-X86-0400/0401 を追加した。RF は成功した命令の後で processor が自動的に落とす一回性の flag なので（Intel System Flags print 2-10/2-11・pdf 3215/3216）、保持要件の適用条件は RF=0 に限る。bare test は flags 全体を比較するため、対象外ビットを含む初期値へ広げて Covers を追加した。

## scope:x86-m1-slice8-movcore

- 宣言: x86-64 ユーザーモードの MOV 中核・MOVZX/MOVSX/MOVSXD・LEA。分母は one-byte 63/88/89/8A/8B/8D/A0/A1/A2/A3/B0+rb/rd（B0-BF）、C6 /0、C7 /0、two-byte 0F B6/B7/BE/BF の 32 encoding。セグメントレジスタ MOV の 8C/8E は、セレクタ代入に伴う記述子検査・hidden part・SS 選択時の割り込み抑制など system/segmentation 状態を含むため本スライスから外し、ユーザーモードの汎用データ転送だけを対象とする。LOCK・メモリ/セグメント例外・特権遷移・割り込み配送・タイミングは対象外。抽出日は 2026-12-11。
- 資料: Intel SDM Combined v093（`.refs/x86/sdm-combined-093.pdf`、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD APM Vol.3 Rev 3.39（`.refs/x86/apm_v3_r339.pdf`、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）を使う。AMD Vol.2 Rev 3.46 は System Programming 巻なので使わない。テキスト抽出は pymupdf、opcode/group 表は必要箇所のページ画像で確認した。silent が必要な場合の手順は抽出開始時に、命令項全文を読み、Vol.3 全文と Appendix A/B/D/F を `MOV`、`MOVZX`、`MOVSX`、`MOVSXD`、`LEA`、`moffset`、`sign-extended`、`zero-extended`、`Flags Affected` で検索し、規範記述がない場合だけ silent とすると定めた。今回の要件は両社 positive で silent はない。
- 確認箇所: opcode map は 88-8D/A0-A3/B0-B7/C6 が low nibble 0-7h 側、B8-BF/C7 が 8-Fh 側。0F B6/B7 と 0F BE/BF は two-byte 表の 0-7h/8-Fh 側。C6/C7 /0 は group 表で確認した。命令項は Intel MOV print4-28〜4-31/pdf1316〜1319、LEA print3-547/548/pdf1250/1251、MOVSX/MOVSXD print4-120/121/pdf1408/1409、MOVZX print4-130/pdf1418。AMD は MOV print240〜242/pdf277〜279、LEA print218/219/pdf255/256、MOVSX print261/pdf298、MOVSXD print262/pdf299、MOVZX print263/pdf300。moffs と即値の一般規則は Intel print2-11/pdf626、AMD print587/588/pdf622/623 も確認した。
- チェックリスト: 32 encoding の decode-form、MOV の同幅転送、B8+rd の REX.W 時 imm64、REX.W+C7 /0 の imm32 符号拡張、A0-A3 の address-sized moffs、MOVZX/MOVSX/MOVSXD の拡張、LEA がメモリ値を読まず EA を置くこと、64 ビットモードの address/operand size 合成、LEA mod=11 の #UD、対象命令が rFLAGS を変えないことを抽出する。長さはこれまでのスライスと同じく prefix を除く命令本体長。16 ビットアドレスサイズは 64 ビットモードでエンコード不可なので分母に入れない。
- 監査: implementation status は既定の map 経路を対象に `x86map.rs`、`crates/isagen/src/map_decoder.rs`、`crates/cli/src/run_x86/map_dispatch.rs`、`guests/x86/src/sem_ea/gpr_alu.rs`、`guests/x86/src/decode.rs` を読んで判定し、legacy 経路は診断用 fallback とした。転記した 32 encoding は decode 直接テストで命令種・ModRM/SIB/displacement・imm/moffs 幅を確認した。A0-A3・B8+rd imm64・C7 sign-extension・拡張転送・LEA の address32 合成は bare 実行テストで確認した。LEA mod=11 は map decode が拒否し、run 経路でも未定義境界へ進むことを確認した。
- レビュー: decode-form は 32/32（100%）を両社 opcode/group 表で確認した。operation/flag/prefix-mode/composition/exception は REQ-X86-0434〜0448 の 15/15（100%）を両社命令項で確認した。両社間に観測可能な食い違いはなく、silent の要件はない。実装修正として、64 ビットモードの 67h で計算する 32 ビット EA が加算後に 2^32 で折り返されていなかったため、`decode.rs` で asize32 の EA を常に下位 32 ビットへ折り返すよう直した。保留はセグメント MOV 8C/8E の system/segmentation 側だけで、本スコープの分母には入れていない。

### scope:x86-m1-slice8-movcore の監査追記（2026-12-11）

`specreqs:census` との突合では、one-byte 88/89/8A/8B/8D/A0-A3/B0-BF と group C6/C7 /0 は `decode=present`。63 と 0F B6/B7/BE/BF は `decode=conditional` だった。census は宣言済み CPU モデル×モードを集計するが、encodings の key は mode 軸を持たないため、63 では 64 ビットの movsxd 行と legacy の arpl 行が同じ opcode key に畳まれる。畳まれた内訳を見ると、long-mode モデルの movsxd 行は全件 true で、legacy 側も i286 以降は ARPL として decode され、false を返すのは ARPL を持たない i186/i8088 だけである。したがって conditional を直接生じさせているのは古いモデルの false case であり、「64 ビットモード限定だから conditional」という因果ではない。0F B6/B7/BE/BF も同じ粒度で、long-mode モデルはすべて true、false は two-byte 表を持たない i186/i8088 に限られる。64 ビット long-mode モデルでは decode 直接テストがすべて成立し、census-unmatched に本スコープの転記漏れリードはなかった。implementation は 47 件とも scope=in・status=implemented とした。LEA mod=11 の #UD はユーザーモードの例外配送ではなく VM 境界の Unimplemented として観測する現行境界に従い、run 経路でその境界へ進むことを確認した。

### scope:x86-m1-slice8-movcore のレビュー指摘修正（2026-12-11）

`.local/review-m1s8.md` の F1〜F3 について、指摘を鵜呑みにせず両社本文と実装を再確認した。修正は次のとおり。

- F1（REQ-X86-0402 の `Gv,Ed`）: Intel MOVSXD print 4-120（pdf 1408）は 63 /r を `MOVSXD r16, r/m16`（16 ビット operand size）・`MOVSXD r32, r/m32`（既定）・`MOVSXD r64, r/m32`（REX.W）に分け、AMD primary opcode map print 528（pdf 564）は `MOVSXD Gv, Ez` とする。AMD MOVSXD print 262（pdf 299）も 16 ビット operand size では 16 ビットだけがコピーされ上位 48 ビットを変えないと述べる。したがって 66h 付きではソースは word であり、decode-form 全称としての `Ed` 表記は誤りだった。意味変更なので REQ-X86-0402 を superseded とし、`Gv,Ez` と幅条件を明示した REQ-X86-0449 を追加した。実装側も x86map が `Ea(D32)` で宣言し dispatch が常にソース幅 32 で読んでいたため、66h 付きの memory source で dword アクセスになり得た。変更方向は Intel の三形対応と AMD の Ez/16 ビット記述に合わせて「16 ビット形のソースを word へ落とす」であり、逆ではないことを確認して、x86map を `movsxd_gv_ez` / `Ea(Z)` に、dispatch を operand size 16 のときソース幅 16 に修正した。マップ済みページ末尾に word を置いた bare 実行テストを追加し、word アクセスでは完了し dword アクセスでは未マップページへ踏み出して失敗すること（アクセス幅の観測差）と、上位 48 ビットが保存されることを確認した。あわせて REQ-X86-0444 は given が 32 ビットソースを仮定し 16 ビット形のアクセス幅を捉えていなかったため superseded とし、word ソースと word アクセスを明示した REQ-X86-0451 を追加した。
- F2（REQ-X86-0438 の REX.W 説明）: Intel MOV print 4-28（pdf 1316）は `REX.W + A0` が `MOV AL, moffs8`、`REX.W + A2` が `MOV moffs8, AL` のままで、Intel print 2-8（pdf 623、§2.2.1.2）は 64 ビット operand-size override が byte-specific operations に効かないと述べる。AMD print 587（pdf 622、B.1）も promoted instructions の byte-operand opcodes は promoted されず byte のまま動くとする。したがって A0/A2 のバイト幅は REX.W でも変わらず、「REX.W はデータ幅を選ぶ」は A1/A3 にだけ適用できる。REQ-X86-0438 を superseded とし、A1/A3 と A0/A2 を分けた REQ-X86-0450 を追加し、§2.2.1.2 と B.1 の byte 規則を loc に加えた。現行実装は A0/A2 を幅 8 固定で呼んでおり実装側の修正は不要だった。
- F3（census conditional の因果）: census の生データを開き、63 では movsxd の mode64 行が全件 true、arpl の legacy 行は i286 以降で true、false は i186/i8088 のみであることを確認した。encodings の key は mode 軸を持たず両行が同じ opcode key に畳まれるため、conditional を直接生じさせているのは古いモデルの false case である。監査追記の因果説明をこの集計粒度に合わせて修正した。decode 値自体は生成規則どおりで変更しない。

## scope:x86-64-user-bitcond-20260305

- 宣言: x86-64 ユーザーモードの CMOVcc・SETcc・BT/BTS/BTR/BTC・BSF/BSR。encoding 分母は 0F 40-4F /r、0F 90-9F /r、0F A3/AB/B3/BB /r、0F BA /4-/7 ib、0F BC/BD /r の 42 位置。64ビットモードの decode-form とユーザーモードで観測可能なデータ・rFLAGS・メモリ bit string の意味論を対象とし、LOCK/#UD は本文に明示される範囲だけ抽出する。F3 付き TZCNT/LZCNT は別拡張なので分母に含めない。抽出日は 2026-03-05。
- 資料: Intel SDM Combined v093（`.refs/x86/sdm-combined-093.pdf`、SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`）と AMD APM Vol.3 Rev 3.39（`.refs/x86/apm_v3_r339.pdf`、SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`）を使う。Intel は Vol.2A 3-107〜3-119・3-157〜3-160、Vol.2B 4-623〜4-625、Vol.1 Table B-1、Vol.2D Table A-3/A-6。AMD は print 123〜133・158〜161・336〜338、Appendix A Table A-3/A-4/A-5/A-7。pdf-page は PDF 先頭 0 のインデックスで、print との対応は BSF print123=pdf160、CMOVcc print158=pdf195、SETcc print336=pdf373、Appendix A print531=pdf567 と確認した。テキスト抽出は pymupdf、opcode 表はページ画像で確認した。
- チェックリスト: 16 条件写像、CMOVcc の条件転送・偽時のメモリアクセス・32ビット形の上位ゼロ、SETcc の 0/1 byte、両者の flags unaffected、BT 系の CF/ビット更新、register base modulo、memory base の符号付き広域 bit string、imm8 modulo、operand-size 幅アクセス、BSF/BSR の scan index・zero source・ZF、その他旗の扱い、LOCK/#UD を確認した。REX 有無による byte register 4-7 の扱いは既存 REQ-X86-0051 に任せ、SETcc 専用要件へ複写しなかった。既存 REQ-X86-0234 は Jcc operation なので条件表の直交要件として転用せず、CMOVcc/SETcc の operation に同じ写像を書いた。
- 監査: silent 確認では AMD instruction entry print123〜133・158〜161・336〜338 と Appendix A/B を開き、`LOCK`・`Invalid Opcode`・`undefined`・`unaffected`・`bit string` を検索した。LOCK 付き CMOVcc/SETcc/BT/BSF/BSR と、LOCK 付き BTS/BTR/BTC の register base #UD には AMD 側の個別規範記述を見つけられず silent とした。inverse-diff 用の encoding 42 位置は x86map にあり、census で decode 欄を更新する。implementation status は既定の x86map/map_dispatch/sem_ea 経路で判定した。
- レビュー: Intel CMOVcc operation は条件判定前の一時読み込みを示し、AMD は条件が偽でも memory-related exception が起こり得ると述べる。両社を平均せず、偽でもメモリアクセス/例外が起こり得る要件に限定した。BT アクセス幅は Intel が「may access」、AMDが operand-size 幅で記述するため implementation-defined とした。BSF/BSR zero-source は Intel 本文と AMD が unmodified/unchanged とする一方、Intel は旧プロセッサで 32ビット形の上位32ビットが0になる脚注を持つ。台帳は現行本文の unmodified を要件化し、実装の W32 上位ゼロ化を partial とした。Intel v093 は CF/OF/SF/AF=0・PF parity とするが AMD は undefined なので、これらは Intel vendor 限定要件に分けた。AMD SETcc entry の `/0` 表示は reg unused の本文と opcode map に照らして group 拡張とはみなさなかった。重点確認は条件写像・CMOV memory access・BT signed bit string・BSF/BSR zero-source と flags で、全 composition/prefix/flag と operation の過半を本文へ戻って確認した。抽出レビュー記録は `.local` に残さず本節へ集約した。
