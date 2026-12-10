# x86 仕様要件の静的対応表

このファイルは `devtool specreqs` により自動生成されるため、直接編集しないこと。スキーマと運用規則は [../README.md](../README.md) を参照。

静的な連結だけを示す。テストの合格・失敗や実行時レポートは `target/specreqs/` 側に分離する。

## 集計

| 対象 | 件数 |
|---|---|
| requirements | 485 |
| implementation | 481 |
| encodings | 303 |
| suite-map cases | 130 |
| Covers 注記 | 816 |
| #[ignore] で除外 | 0 |


## 要件

| ID | lifecycle | kind | normativity | scope | status | 静的証拠 | summary |
|---|---|---|---|---|---|---|---|
| `REQ-X86-0001` | active | operation | mandatory | in | implemented | test 10 / encoding 0 / suite 27 | ADD は dst+src を演算幅で切り詰めて dst に書き戻す |
| `REQ-X86-0002` | active | operation | mandatory | in | implemented | test 10 / encoding 0 / suite 27 | SUB は dst-src を演算幅で切り詰めて dst に書き戻す |
| `REQ-X86-0003` | active | operation | mandatory | in | implemented | test 4 / encoding 0 / suite 27 | CMP は第一被演算子から第二被演算子を引くが、結果を書き戻さない |
| `REQ-X86-0004` | active | flag | mandatory | in | implemented | test 4 / encoding 0 / suite 27 | ADD は CF/OF/SF/ZF/AF/PF の六つを加算結果に応じて更新する |
| `REQ-X86-0005` | active | flag | mandatory | in | implemented | test 4 / encoding 0 / suite 27 | SUB は CF/OF/SF/ZF/AF/PF の六つを減算結果に応じて更新する |
| `REQ-X86-0006` | active | flag | mandatory | in | implemented | test 6 / encoding 0 / suite 27 | CMP は SUB と同じ規則で CF/OF/SF/ZF/AF/PF の六つを更新する |
| `REQ-X86-0010` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 00h /r は ADD Eb,Gb にデコードされる |
| `REQ-X86-0011` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 01h /r は ADD Ev,Gv にデコードされる |
| `REQ-X86-0012` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 02h /r は ADD Gb,Eb にデコードされる |
| `REQ-X86-0013` | active | decode-form | mandatory | in | implemented | test 4 / encoding 1 / suite 0 | 03h /r は ADD Gv,Ev にデコードされる |
| `REQ-X86-0014` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 04h は ADD AL,Ib にデコードされる |
| `REQ-X86-0015` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 05h は ADD eAX,Iz にデコードされる |
| `REQ-X86-0016` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 28h /r は SUB Eb,Gb にデコードされる |
| `REQ-X86-0017` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 29h /r は SUB Ev,Gv にデコードされる |
| `REQ-X86-0018` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 2Ah /r は SUB Gb,Eb にデコードされる |
| `REQ-X86-0019` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 2Bh /r は SUB Gv,Ev にデコードされる |
| `REQ-X86-0020` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 2Ch は SUB AL,Ib にデコードされる |
| `REQ-X86-0021` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 2Dh は SUB eAX,Iz にデコードされる |
| `REQ-X86-0022` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 38h /r は CMP Eb,Gb にデコードされる |
| `REQ-X86-0023` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 39h /r は CMP Ev,Gv にデコードされる |
| `REQ-X86-0024` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 3Ah /r は CMP Gb,Eb にデコードされる |
| `REQ-X86-0025` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 3Bh /r は CMP Gv,Ev にデコードされる |
| `REQ-X86-0026` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 3Ch は CMP AL,Ib にデコードされる |
| `REQ-X86-0027` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 3Dh は CMP eAX,Iz にデコードされる |
| `REQ-X86-0028` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 80h /0 は group1 の ADD 形式にデコードされる |
| `REQ-X86-0029` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 80h /5 は group1 の SUB 形式にデコードされる |
| `REQ-X86-0030` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 80h /7 は group1 の CMP 形式にデコードされる |
| `REQ-X86-0031` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 81h /0 は group1 の ADD 形式にデコードされる |
| `REQ-X86-0032` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 81h /5 は group1 の SUB 形式にデコードされる |
| `REQ-X86-0033` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 81h /7 は group1 の CMP 形式にデコードされる |
| `REQ-X86-0034` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 83h /0 は group1 の ADD 形式にデコードされる |
| `REQ-X86-0035` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 83h /5 は group1 の SUB 形式にデコードされる |
| `REQ-X86-0036` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 83h /7 は group1 の CMP 形式にデコードされる |
| `REQ-X86-0040` | active | addressing | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | ModRM の mod=11 は r/m 被演算子がメモリではなくレジスタであることを示す |
| `REQ-X86-0041` | active | addressing | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | 64 ビットモードの実効アドレスはベース・インデックス×スケール・変位で構成される |
| `REQ-X86-0042` | active | addressing | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | 64 ビットモードで mod=00 r/m=101 は RIP+disp32 の RIP 相対アドレスになる |
| `REQ-X86-0050` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64 ビットモードの実効オペランドサイズは既定 32 で、REX.W は 64 に、66h は 16 にする |
| `REQ-X86-0051` | active | prefix-mode | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | REX プレフィックスがあるとバイトレジスタ 4-7 は AH/CH/DH/BH ではなく SPL/BPL/SIL/DIL になる |
| `REQ-X86-0052` | active | prefix-mode | mandatory | in | implemented | test 5 / encoding 0 / suite 0 | REX.R/REX.X/REX.B は ModRM reg・SIB index・r/m（または SIB base）を拡張して r8-r15 を選べるようにする |
| `REQ-X86-0053` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64 ビットモードで被演算子幅 64 の即値は imm32 を 64 ビットに符号拡張した値になる |
| `REQ-X86-0060` | active | composition | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | REX.W と SIB+disp8 の合成では、64 ビット幅の演算がベース+インデックス×スケール+符号拡張 disp8 の実効アドレスに作用する |
| `REQ-X86-0061` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | group1 のメモリ形式でも mod=00 r/m=101 は RIP 相対アドレスになる |
| `REQ-X86-0062` | active | composition | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | 66h と SIB の合成では、16 ビット幅の演算が 64 ビットのアドレス計算に対して行われる |
| `REQ-X86-0063` | active | state | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64 ビットモードで 32 ビット幅の結果を GPR に書くと上位 32 ビットはゼロになる |
| `REQ-X86-0064` | active | state | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64 ビットモードで 8/16 ビット幅の結果を GPR に書くと上位ビットは変化しない |
| `REQ-X86-0054` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REX プレフィックスはオペコードの直前にあるときだけ効力を持つ |
| `REQ-X86-0070` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D8h mod!=3 /0 は FADD m32fp にデコードされる |
| `REQ-X86-0071` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | DCh mod!=3 /0 は FADD m64fp にデコードされる |
| `REQ-X86-0072` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | DAh mod!=3 /0 は FIADD m32int にデコードされる |
| `REQ-X86-0073` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | DEh mod!=3 /0 は FIADD m16int にデコードされる |
| `REQ-X86-0074` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | D8 C0+i は FADD ST(0),ST(i) にデコードされる |
| `REQ-X86-0075` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | DC C0+i は FADD ST(i),ST(0) にデコードされる |
| `REQ-X86-0076` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | DE C0+i は FADDP ST(i),ST(0) にデコードされる |
| `REQ-X86-0077` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | DE C1 は被演算子なしの FADDP にデコードされる |
| `REQ-X86-0080` | active | operation | mandatory | in | implemented | test 7 / encoding 0 / suite 0 | FADD/FADDP はソースとデスティネーションの和をデスティネーションの FPU レジスタに書く |
| `REQ-X86-0081` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | FIADD はメモリの整数を double extended precision に変換してから ST(0) に加算する |
| `REQ-X86-0082` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | empty な x87 レジスタをソースに参照すると IE と SF が立ち C1 は 0 になる（スタックアンダーフロー #IS） |
| `REQ-X86-0083` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | invalid-operation が masked のとき、empty source の FADD 系は floating-point indefinite をデスティネーションに書いて実行を続ける |
| `REQ-X86-0084` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | invalid-operation が unmasked のとき、empty source の FADD 系はデスティネーションと TOP を変えずに #MF ハンドラを呼ぶ |
| `REQ-X86-0085` | active | state | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | FADDP は結果を格納したあと ST(0) を empty にし TOP を 1 増やしてレジスタスタックを pop する |
| `REQ-X86-0086` | active | state | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | pop しない FADD/FIADD 形式は TOP とタグのスタック構造を変えない |
| `REQ-X86-0087` | active | operation | mandatory | in | implemented | test 23 / encoding 0 / suite 9 | AND は dst と src のビットごとの積を演算幅で dst に書き戻す |
| `REQ-X86-0088` | active | operation | mandatory | in | implemented | test 30 / encoding 0 / suite 9 | OR は dst と src のビットごとの和を演算幅で dst に書き戻す |
| `REQ-X86-0089` | active | operation | mandatory | in | implemented | test 13 / encoding 0 / suite 9 | XOR は dst と src のビットごとの排他的和を演算幅で dst に書き戻す |
| `REQ-X86-0090` | active | operation | mandatory | in | implemented | test 16 / encoding 0 / suite 6 | TEST は二つの被演算子のビットごとの積を計算するが、結果を書き戻さない |
| `REQ-X86-0091` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 2 | NOT は被演算子の各ビットを反転して同じ場所に書き戻す |
| `REQ-X86-0092` | active | operation | mandatory | in | implemented | test 3 / encoding 0 / suite 2 | NEG は被演算子を 0 から引いた値（2 の補数）で書き換える |
| `REQ-X86-0093` | active | flag | mandatory | in | implemented | test 8 / encoding 0 / suite 9 | AND は CF/OF をクリアし、SF/ZF/PF を結果に応じて更新する。AF は未定義 |
| `REQ-X86-0094` | active | flag | mandatory | in | implemented | test 15 / encoding 0 / suite 9 | OR は CF/OF をクリアし、SF/ZF/PF を結果に応じて更新する。AF は未定義 |
| `REQ-X86-0095` | active | flag | mandatory | in | implemented | test 12 / encoding 0 / suite 9 | XOR は CF/OF をクリアし、SF/ZF/PF を結果に応じて更新する。AF は未定義 |
| `REQ-X86-0096` | active | flag | mandatory | in | implemented | test 11 / encoding 0 / suite 6 | TEST は CF/OF をクリアし、SF/ZF/PF を結果に応じて更新する。AF は未定義 |
| `REQ-X86-0097` | active | flag | mandatory | in | implemented | test 3 / encoding 0 / suite 2 | NEG は被演算子が 0 のとき CF をクリアしそれ以外でセットし、OF/SF/ZF/AF/PF を結果に応じて更新する |
| `REQ-X86-0098` | active | flag | mandatory | in | implemented | test 2 / encoding 0 / suite 2 | NOT はどのフラグも変化させない |
| `REQ-X86-0100` | active | decode-form | mandatory | in | implemented | test 5 / encoding 1 / suite 0 | 08h /r は OR Eb,Gb にデコードされる |
| `REQ-X86-0101` | active | decode-form | mandatory | in | implemented | test 6 / encoding 1 / suite 0 | 09h /r は OR Ev,Gv にデコードされる |
| `REQ-X86-0102` | active | decode-form | mandatory | in | implemented | test 6 / encoding 1 / suite 0 | 0Ah /r は OR Gb,Eb にデコードされる |
| `REQ-X86-0103` | active | decode-form | mandatory | in | implemented | test 5 / encoding 1 / suite 0 | 0Bh /r は OR Gv,Ev にデコードされる |
| `REQ-X86-0104` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 20h /r は AND Eb,Gb にデコードされる |
| `REQ-X86-0105` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 21h /r は AND Ev,Gv にデコードされる |
| `REQ-X86-0106` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 22h /r は AND Gb,Eb にデコードされる |
| `REQ-X86-0107` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 23h /r は AND Gv,Ev にデコードされる |
| `REQ-X86-0108` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 30h /r は XOR Eb,Gb にデコードされる |
| `REQ-X86-0109` | active | decode-form | mandatory | in | implemented | test 6 / encoding 1 / suite 0 | 31h /r は XOR Ev,Gv にデコードされる |
| `REQ-X86-0110` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 32h /r は XOR Gb,Eb にデコードされる |
| `REQ-X86-0111` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 33h /r は XOR Gv,Ev にデコードされる |
| `REQ-X86-0112` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 0Ch は OR AL,Ib にデコードされる |
| `REQ-X86-0113` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 0Dh は OR eAX,Iz にデコードされる |
| `REQ-X86-0114` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 24h は AND AL,Ib にデコードされる |
| `REQ-X86-0115` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 25h は AND eAX,Iz にデコードされる |
| `REQ-X86-0116` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 34h は XOR AL,Ib にデコードされる |
| `REQ-X86-0117` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 35h は XOR eAX,Iz にデコードされる |
| `REQ-X86-0118` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 84h /r は TEST Eb,Gb にデコードされる |
| `REQ-X86-0119` | active | decode-form | mandatory | in | implemented | test 7 / encoding 1 / suite 0 | 85h /r は TEST Ev,Gv にデコードされる |
| `REQ-X86-0120` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | A8h は TEST AL,Ib にデコードされる |
| `REQ-X86-0121` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | A9h は TEST eAX,Iz にデコードされる |
| `REQ-X86-0122` | active | decode-form | mandatory | in | implemented | test 5 / encoding 1 / suite 0 | 80h /1 は group1 の OR 形式にデコードされる |
| `REQ-X86-0123` | active | decode-form | mandatory | in | implemented | test 4 / encoding 1 / suite 0 | 80h /4 は group1 の AND 形式にデコードされる |
| `REQ-X86-0124` | active | decode-form | mandatory | in | implemented | test 4 / encoding 1 / suite 0 | 80h /6 は group1 の XOR 形式にデコードされる |
| `REQ-X86-0125` | active | decode-form | mandatory | in | implemented | test 5 / encoding 1 / suite 0 | 81h /1 は group1 の OR 形式にデコードされる |
| `REQ-X86-0126` | active | decode-form | mandatory | in | implemented | test 6 / encoding 1 / suite 0 | 81h /4 は group1 の AND 形式にデコードされる |
| `REQ-X86-0127` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | 81h /6 は group1 の XOR 形式にデコードされる |
| `REQ-X86-0128` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | 83h /1 は group1 の OR 形式にデコードされる |
| `REQ-X86-0129` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 83h /4 は group1 の AND 形式にデコードされる |
| `REQ-X86-0130` | active | decode-form | mandatory | in | implemented | test 8 / encoding 1 / suite 0 | 83h /6 は group1 の XOR 形式にデコードされる |
| `REQ-X86-0131` | active | decode-form | mandatory | in | implemented | test 3 / encoding 1 / suite 0 | F6h /0 は group3 の TEST 形式にデコードされる |
| `REQ-X86-0132` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | F6h /2 は group3 の NOT 形式にデコードされる |
| `REQ-X86-0133` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | F6h /3 は group3 の NEG 形式にデコードされる |
| `REQ-X86-0134` | active | decode-form | mandatory | in | implemented | test 6 / encoding 1 / suite 0 | F7h /0 は group3 の TEST 形式にデコードされる |
| `REQ-X86-0135` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | F7h /2 は group3 の NOT 形式にデコードされる |
| `REQ-X86-0136` | active | decode-form | mandatory | in | implemented | test 2 / encoding 1 / suite 0 | F7h /3 は group3 の NEG 形式にデコードされる |
| `REQ-X86-0137` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | group2 のシフト・回転カウントは被演算子幅に応じて 5 または 6 ビットにマスクされる |
| `REQ-X86-0138` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHLD/SHRD のカウントは被演算子幅に応じて 5 または 6 ビットにマスクされる |
| `REQ-X86-0139` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | SHL と SAL は同じ左シフトで、空いた下位ビットに 0 を入れる |
| `REQ-X86-0140` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHR は論理右シフトで、空いた上位ビットに 0 を入れる |
| `REQ-X86-0141` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | SAR は算術右シフトで、元の符号ビットを上位へ複製する |
| `REQ-X86-0142` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | ROL は演算幅の中でビットを左へ巡回させる |
| `REQ-X86-0143` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | ROR は演算幅の中でビットを右へ巡回させる |
| `REQ-X86-0144` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | RCL は CF を含む w+1 ビットの環を左へ回転させる |
| `REQ-X86-0145` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | RCR は CF を含む w+1 ビットの環を右へ回転させる |
| `REQ-X86-0146` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | SHLD はデスティネーションを左へ移し、ソースの上位側からビットを下位へ入れる |
| `REQ-X86-0147` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHRD はデスティネーションを右へ移し、ソースの下位側からビットを上位へ入れる |
| `REQ-X86-0148` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 対象のシフト・回転命令は実効カウント 0 でフラグを変えない |
| `REQ-X86-0149` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHL/SAL は非ゼロカウントで CF/SF/ZF/PF を更新し、OF は 1 ビットシフトでだけ定義される |
| `REQ-X86-0150` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHR は非ゼロカウントで CF/SF/ZF/PF を更新し、1 ビットシフトの OF は元の最上位ビットである |
| `REQ-X86-0151` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SAR は非ゼロカウントで CF/SF/ZF/PF を更新し、1 ビットシフトの OF をクリアする |
| `REQ-X86-0152` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | ROL は非ゼロカウントで CF を結果の最下位ビットにし、SF/ZF/AF/PF を変えない |
| `REQ-X86-0153` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | ROR は非ゼロカウントで CF を結果の最上位ビットにし、SF/ZF/AF/PF を変えない |
| `REQ-X86-0154` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | RCL は非ゼロカウントで CF を環から出たビットにし、SF/ZF/AF/PF を変えない |
| `REQ-X86-0155` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | RCR は非ゼロカウントで CF を環から出たビットにし、SF/ZF/AF/PF を変えない |
| `REQ-X86-0156` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHLD は非ゼロカウントで CF/SF/ZF/PF を更新し、OF は 1 ビットシフトでだけ定義される |
| `REQ-X86-0157` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SHRD は非ゼロカウントで CF/SF/ZF/PF を更新し、OF は 1 ビットシフトでだけ定義される |
| `REQ-X86-0158` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /0 は ROL Eb,Ib にデコードされる |
| `REQ-X86-0159` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /1 は ROR Eb,Ib にデコードされる |
| `REQ-X86-0160` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /2 は RCL Eb,Ib にデコードされる |
| `REQ-X86-0161` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /3 は RCR Eb,Ib にデコードされる |
| `REQ-X86-0162` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /4 は SHL/SAL Eb,Ib にデコードされる |
| `REQ-X86-0163` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /5 は SHR Eb,Ib にデコードされる |
| `REQ-X86-0164` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C0h /7 は SAR Eb,Ib にデコードされる |
| `REQ-X86-0165` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /0 は ROL Ev,Ib にデコードされる |
| `REQ-X86-0166` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /1 は ROR Ev,Ib にデコードされる |
| `REQ-X86-0167` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /2 は RCL Ev,Ib にデコードされる |
| `REQ-X86-0168` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /3 は RCR Ev,Ib にデコードされる |
| `REQ-X86-0169` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /4 は SHL/SAL Ev,Ib にデコードされる |
| `REQ-X86-0170` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /5 は SHR Ev,Ib にデコードされる |
| `REQ-X86-0171` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C1h /7 は SAR Ev,Ib にデコードされる |
| `REQ-X86-0172` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /0 は ROL Eb,1 にデコードされる |
| `REQ-X86-0173` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /1 は ROR Eb,1 にデコードされる |
| `REQ-X86-0174` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /2 は RCL Eb,1 にデコードされる |
| `REQ-X86-0175` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /3 は RCR Eb,1 にデコードされる |
| `REQ-X86-0176` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /4 は SHL/SAL Eb,1 にデコードされる |
| `REQ-X86-0177` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /5 は SHR Eb,1 にデコードされる |
| `REQ-X86-0178` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D0h /7 は SAR Eb,1 にデコードされる |
| `REQ-X86-0179` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /0 は ROL Ev,1 にデコードされる |
| `REQ-X86-0180` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /1 は ROR Ev,1 にデコードされる |
| `REQ-X86-0181` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /2 は RCL Ev,1 にデコードされる |
| `REQ-X86-0182` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /3 は RCR Ev,1 にデコードされる |
| `REQ-X86-0183` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /4 は SHL/SAL Ev,1 にデコードされる |
| `REQ-X86-0184` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /5 は SHR Ev,1 にデコードされる |
| `REQ-X86-0185` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D1h /7 は SAR Ev,1 にデコードされる |
| `REQ-X86-0186` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /0 は ROL Eb,CL にデコードされる |
| `REQ-X86-0187` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /1 は ROR Eb,CL にデコードされる |
| `REQ-X86-0188` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /2 は RCL Eb,CL にデコードされる |
| `REQ-X86-0189` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /3 は RCR Eb,CL にデコードされる |
| `REQ-X86-0190` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /4 は SHL/SAL Eb,CL にデコードされる |
| `REQ-X86-0191` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /5 は SHR Eb,CL にデコードされる |
| `REQ-X86-0192` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D2h /7 は SAR Eb,CL にデコードされる |
| `REQ-X86-0193` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /0 は ROL Ev,CL にデコードされる |
| `REQ-X86-0194` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /1 は ROR Ev,CL にデコードされる |
| `REQ-X86-0195` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /2 は RCL Ev,CL にデコードされる |
| `REQ-X86-0196` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /3 は RCR Ev,CL にデコードされる |
| `REQ-X86-0197` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /4 は SHL/SAL Ev,CL にデコードされる |
| `REQ-X86-0198` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /5 は SHR Ev,CL にデコードされる |
| `REQ-X86-0199` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D3h /7 は SAR Ev,CL にデコードされる |
| `REQ-X86-0200` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F A4h /r は SHLD Ev,Gv,Ib にデコードされる |
| `REQ-X86-0201` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F A5h /r は SHLD Ev,Gv,CL にデコードされる |
| `REQ-X86-0202` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F ACh /r は SHRD Ev,Gv,Ib にデコードされる |
| `REQ-X86-0203` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F ADh /r は SHRD Ev,Gv,CL にデコードされる |
| `REQ-X86-0204` | active | operation | mandatory | in | implemented | test 3 / encoding 0 / suite 2 | MUL は AL/AX/EAX/RAX と r/m 被演算子の符号なし積を倍幅で AX/DX:AX/EDX:EAX/RDX:RAX に書く |
| `REQ-X86-0205` | active | operation | mandatory | in | implemented | test 3 / encoding 0 / suite 2 | 一項 IMUL は AL/AX/EAX/RAX と r/m 被演算子の符号付き積を倍幅で AX/DX:AX/EDX:EAX/RDX:RAX に書く |
| `REQ-X86-0206` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | 二項 IMUL はデスティネーションレジスタと r/m 被演算子の符号付き積を幅に切り詰めてデスティネーションに書く |
| `REQ-X86-0207` | active | operation | mandatory | in | implemented | test 4 / encoding 0 / suite 2 | 三項 IMUL は r/m 被演算子と幅に符号拡張した即値の符号付き積を幅に切り詰めてデスティネーションレジスタに書く |
| `REQ-X86-0208` | active | operation | mandatory | in | implemented | test 4 / encoding 0 / suite 2 | DIV は暗黙の被除数を r/m 被演算子で符号なし除算し、商を AL/AX/EAX/RAX、剰余を AH/DX/EDX/RDX に書く |
| `REQ-X86-0209` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 2 | IDIV は暗黙の被除数を r/m 被演算子で符号付き除算し、商を AL/AX/EAX/RAX、剰余を AH/DX/EDX/RDX に書く |
| `REQ-X86-0210` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 1 | CBW/CWDE/CDQE は AL/AX/EAX の符号を AX/EAX/RAX の上位へ拡張する |
| `REQ-X86-0211` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 1 | CWD/CDQ/CQO は AX/EAX/RAX の符号で DX/EDX/RDX の全ビットを埋める |
| `REQ-X86-0212` | active | flag | mandatory | in | implemented | test 3 / encoding 0 / suite 2 | MUL は積の上位半分が 0 なら CF/OF をクリアし、非零ならセットする。SF/ZF/AF/PF は未定義 |
| `REQ-X86-0213` | active | flag | mandatory | in | implemented | test 2 / encoding 0 / suite 2 | 一項 IMUL は積の上位半分が下位半分の符号拡張と一致しないとき CF/OF をセットし、一致するときクリアする。SF/ZF/AF/PF は未定義 |
| `REQ-X86-0214` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 2 | 二項/三項 IMUL は切り詰めた結果を符号拡張しても全幅の積に戻らないとき CF/OF をセットし、戻るときクリアする。SF/ZF/AF/PF は未定義 |
| `REQ-X86-0215` | active | flag | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | DIV/IDIV は CF/OF/SF/ZF/AF/PF のすべてを未定義にする |
| `REQ-X86-0216` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 1 | CBW/CWDE/CDQE はどのフラグも変化させない |
| `REQ-X86-0217` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 1 | CWD/CDQ/CQO はどのフラグも変化させない |
| `REQ-X86-0218` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | DIV は除数が 0 または商が幅の符号なし最大値を超えるとき #DE を起こす |
| `REQ-X86-0219` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | IDIV は除数が 0 または商が幅の符号付き表現範囲を外れるとき #DE を起こす |
| `REQ-X86-0220` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | DIV/IDIV が #DE を起こすとき、商と剰余は書き込まれない |
| `REQ-X86-0221` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F6h /4 は group3 の MUL 形式にデコードされる |
| `REQ-X86-0222` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F6h /5 は group3 の IMUL 形式にデコードされる |
| `REQ-X86-0223` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F6h /6 は group3 の DIV 形式にデコードされる |
| `REQ-X86-0224` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F6h /7 は group3 の IDIV 形式にデコードされる |
| `REQ-X86-0225` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F7h /4 は group3 の MUL 形式にデコードされる |
| `REQ-X86-0226` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F7h /5 は group3 の IMUL 形式にデコードされる |
| `REQ-X86-0227` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F7h /6 は group3 の DIV 形式にデコードされる |
| `REQ-X86-0228` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F7h /7 は group3 の IDIV 形式にデコードされる |
| `REQ-X86-0229` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F AFh は二項 IMUL の Gv,Ev 形式にデコードされる |
| `REQ-X86-0230` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 6Bh は三項 IMUL の Gv,Ev,Ib 形式にデコードされる |
| `REQ-X86-0231` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 69h は三項 IMUL の Gv,Ev,Iz 形式にデコードされる |
| `REQ-X86-0232` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 98h は CBW/CWDE/CDQE にデコードされる |
| `REQ-X86-0233` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 99h は CWD/CDQ/CQO にデコードされる |
| `REQ-X86-0234` | active | operation | mandatory | in | partial | test 1 / encoding 0 / suite 0 | Jcc は条件が真なら次の命令の RIP に符号拡張した変位を加えて分岐し、偽なら次の命令へ進む |
| `REQ-X86-0235` | active | operation | mandatory | in | partial | test 1 / encoding 0 / suite 0 | near JMP は戻り情報を保存せず、相対目標または r/m64 の絶対目標へ RIP を移す |
| `REQ-X86-0236` | active | operation | mandatory | in | partial | test 2 / encoding 0 / suite 0 | near CALL は次の命令の RIPをスタックにpushしてからnear目標へ移す |
| `REQ-X86-0237` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | near RET は64ビットの戻りアドレスをpopし、imm16形式ではさらにRSPへimm16を加える |
| `REQ-X86-0238` | active | operation | mandatory | in | partial | test 2 / encoding 0 / suite 0 | LOOP/LOOPE/LOOPNEはアドレスサイズで選んだカウンタを先に1減らし、カウンタとZF条件で短い相対分岐をする |
| `REQ-X86-0239` | active | operation | mandatory | in | partial | test 1 / encoding 0 / suite 0 | JRCXZ/JECXZ/JCXZはカウンタを減らさず、カウンタが0なら短い相対分岐をする |
| `REQ-X86-0240` | active | flag | mandatory | in | implemented | test 4 / encoding 0 / suite 0 | near JMP/Jcc/CALL/RET/LOOP/JrCXZはrFLAGSを変更しない |
| `REQ-X86-0241` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | XCHGは2つの被演算子の内容を入れ替える |
| `REQ-X86-0242` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64ビットモードで90hはrAX同士を交換する場合に限り真のNOPになり、REX.B付きでは実効幅のr8との交換に使える |
| `REQ-X86-0243` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | NOPは命令ポインタを次へ進める以外の建築状態を変更せず、複合バイトNOPはメモリを読まない |
| `REQ-X86-0244` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | XLATはALを符号なし索引としてrBXベースの表から読んだバイトでALだけを更新する |
| `REQ-X86-0245` | active | flag | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | XCHG・NOP・XLATはrFLAGSを変更しない |
| `REQ-X86-0246` | active | prefix-mode | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | 64ビットモードで67hは非スタックメモリの実効アドレスサイズを32にし、暗黙カウンタ/ポインタも32ビット幅にする |
| `REQ-X86-0247` | active | prefix-mode | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | 64ビットモードのnear branchはREX.Wなしで64ビット動作を既定とし、FF /2とFF /4ではREX.Wは不要である |
| `REQ-X86-0248` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 70hはJOの短い相対分岐にデコードされる |
| `REQ-X86-0249` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 71hはJNOの短い相対分岐にデコードされる |
| `REQ-X86-0250` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 72hはJBの短い相対分岐にデコードされる |
| `REQ-X86-0251` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 73hはJAEの短い相対分岐にデコードされる |
| `REQ-X86-0252` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 74hはJZの短い相対分岐にデコードされる |
| `REQ-X86-0253` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 75hはJNEの短い相対分岐にデコードされる |
| `REQ-X86-0254` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 76hはJBEの短い相対分岐にデコードされる |
| `REQ-X86-0255` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 77hはJAの短い相対分岐にデコードされる |
| `REQ-X86-0256` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 78hはJSの短い相対分岐にデコードされる |
| `REQ-X86-0257` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 79hはJNSの短い相対分岐にデコードされる |
| `REQ-X86-0258` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7ahはJPの短い相対分岐にデコードされる |
| `REQ-X86-0259` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7bhはJNPの短い相対分岐にデコードされる |
| `REQ-X86-0260` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7chはJLの短い相対分岐にデコードされる |
| `REQ-X86-0261` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7dhはJGEの短い相対分岐にデコードされる |
| `REQ-X86-0262` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7ehはJLEの短い相対分岐にデコードされる |
| `REQ-X86-0263` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 7fhはJGの短い相対分岐にデコードされる |
| `REQ-X86-0264` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 80hはJOのnear相対分岐にデコードされる |
| `REQ-X86-0265` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 81hはJNOのnear相対分岐にデコードされる |
| `REQ-X86-0266` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 82hはJBのnear相対分岐にデコードされる |
| `REQ-X86-0267` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 83hはJAEのnear相対分岐にデコードされる |
| `REQ-X86-0268` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 84hはJZのnear相対分岐にデコードされる |
| `REQ-X86-0269` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 85hはJNEのnear相対分岐にデコードされる |
| `REQ-X86-0270` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 86hはJBEのnear相対分岐にデコードされる |
| `REQ-X86-0271` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 87hはJAのnear相対分岐にデコードされる |
| `REQ-X86-0272` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 88hはJSのnear相対分岐にデコードされる |
| `REQ-X86-0273` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 89hはJNSのnear相対分岐にデコードされる |
| `REQ-X86-0274` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8AhはJPのnear相対分岐にデコードされる |
| `REQ-X86-0275` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8BhはJNPのnear相対分岐にデコードされる |
| `REQ-X86-0276` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8ChはJLのnear相対分岐にデコードされる |
| `REQ-X86-0277` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8DhはJGEのnear相対分岐にデコードされる |
| `REQ-X86-0278` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8EhはJLEのnear相対分岐にデコードされる |
| `REQ-X86-0279` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 8FhはJGのnear相対分岐にデコードされる |
| `REQ-X86-0280` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | EBhはJMP rel8にデコードされる |
| `REQ-X86-0281` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E9hはJMP rel32にデコードされる |
| `REQ-X86-0282` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FFh /4はnear JMP r/m64にデコードされる |
| `REQ-X86-0283` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E8hはCALL rel32にデコードされる |
| `REQ-X86-0284` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FFh /2はnear CALL r/m64にデコードされる |
| `REQ-X86-0285` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C2hはRET imm16にデコードされる |
| `REQ-X86-0286` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C3hはRETにデコードされる |
| `REQ-X86-0287` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E0hはLOOPNE/LOOPNZ rel8にデコードされる |
| `REQ-X86-0288` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E1hはLOOPE/LOOPZ rel8にデコードされる |
| `REQ-X86-0289` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E2hはLOOP rel8にデコードされる |
| `REQ-X86-0290` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | E3hはJrCXZ rel8にデコードされる |
| `REQ-X86-0291` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 86h /rはXCHG Eb,Gbにデコードされる |
| `REQ-X86-0292` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 87h /rはXCHG Ev,Gvにデコードされる |
| `REQ-X86-0293` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 91hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0294` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 92hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0295` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 93hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0296` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 94hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0297` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 95hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0298` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 96hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0299` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 97hはXCHG accumulator-register形式にデコードされる |
| `REQ-X86-0300` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 90hはREX.Bなしでaccumulator同士のXCHG形式としてデコードされ、実行は真のNOPになる |
| `REQ-X86-0301` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 1Fh /0は複合バイトNOPにデコードされる |
| `REQ-X86-0302` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | D7hはXLAT/XLATBにデコードされる |
| `REQ-X86-0303` | active | prefix-mode | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | RSP暗黙参照命令は64ビットモードで既定64ビットで32ビット形を持たない |
| `REQ-X86-0304` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | PUSHはRSP減算後にoperand幅の値をスタックへ書く |
| `REQ-X86-0305` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | PUSH rSPは減算前のスタックポインタ値を積む |
| `REQ-X86-0306` | active | composition | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | PUSH r/mのRSP基底EAはRSP減算前に決まる |
| `REQ-X86-0307` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | PUSH imm8はoperand幅へ符号拡張して積む |
| `REQ-X86-0308` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 68 PUSH immediateはoperand幅64でimm32を64ビットへ符号拡張する |
| `REQ-X86-0309` | active | operation | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | POPはスタック読み出し後にRSPを進める |
| `REQ-X86-0310` | active | operation | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | POP registerの幅64は全域を書き幅16は下位だけを書く |
| `REQ-X86-0311` | superseded | operation | mandatory | — | — | test 0 / encoding 0 / suite 0 | POP rSPの最終値は加算後のスタックポインタである |
| `REQ-X86-0312` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | POP r/mのRSP基底EAはRSP加算後に決まる |
| `REQ-X86-0313` | active | flag | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | PUSH/POP/ENTER/LEAVEはrFLAGSを変更しない |
| `REQ-X86-0314` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | PUSHFのイメージではVMとRFがクリアされる |
| `REQ-X86-0315` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | PUSHFはrFLAGSを変更しない |
| `REQ-X86-0316` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | POPFはスタックからflagsイメージを読みRSPを進める |
| `REQ-X86-0317` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CPL3の64ビットPOPFではIOPL/VIP/VIF/VM/reservedが保たれRFが落ちIFはIOPL次第 |
| `REQ-X86-0318` | active | flag | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | CPL3の16ビットPOPFは下位16ビット内だけを同じ特権規則で更新する |
| `REQ-X86-0319` | active | operation | mandatory | in | partial | test 1 / encoding 0 / suite 0 | ENTER level0はframe pointerを積みframe先頭をBP系へ写して局所領域を引く |
| `REQ-X86-0320` | active | operation | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | ENTERの非零nesting levelは外向きframe pointer列を積む |
| `REQ-X86-0321` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | LEAVEはRSPへRBPを写してからRBPへpopする |
| `REQ-X86-0322` | active | composition | mandatory | in | partial | test 0 / encoding 0 / suite 0 | 67h付きPUSH/POP r/mは被演算子EAだけ32ビットでスタックアクセスは64ビットのまま |
| `REQ-X86-0323` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 50 PUSH rax |
| `REQ-X86-0324` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 51 PUSH rcx |
| `REQ-X86-0325` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 52 PUSH rdx |
| `REQ-X86-0326` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 53 PUSH rbx |
| `REQ-X86-0327` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 54 PUSH rsp |
| `REQ-X86-0328` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 55 PUSH rbp |
| `REQ-X86-0329` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 56 PUSH rsi |
| `REQ-X86-0330` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 57 PUSH rdi |
| `REQ-X86-0331` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 68 PUSH imm16/imm32 |
| `REQ-X86-0332` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 6A PUSH imm8 |
| `REQ-X86-0333` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FF /6 PUSH r/m64/16 |
| `REQ-X86-0334` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 58 POP rax |
| `REQ-X86-0335` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 59 POP rcx |
| `REQ-X86-0336` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5A POP rdx |
| `REQ-X86-0337` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5B POP rbx |
| `REQ-X86-0338` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5C POP rsp |
| `REQ-X86-0339` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5D POP rbp |
| `REQ-X86-0340` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5E POP rsi |
| `REQ-X86-0341` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 5F POP rdi |
| `REQ-X86-0342` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 8F /0 POP r/m64/16 |
| `REQ-X86-0343` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 9C PUSHF/PUSHFQ |
| `REQ-X86-0344` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 9D POPF/POPFQ |
| `REQ-X86-0345` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C8 ENTER imm16,imm8 |
| `REQ-X86-0346` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | C9 LEAVE |
| `REQ-X86-0347` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | POP rSPの最終値は積まれていた値である |
| `REQ-X86-0348` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | A4 MOVS/MOVSB byte形式 |
| `REQ-X86-0349` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | A5 MOVS/MOVSW/MOVSD/MOVSQ形式 |
| `REQ-X86-0350` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | A6 CMPS/CMPSB byte形式 |
| `REQ-X86-0351` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | A7 CMPS/CMPSW/CMPSD/CMPSQ形式 |
| `REQ-X86-0352` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AA STOS/STOSB byte形式 |
| `REQ-X86-0353` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AB STOS/STOSW/STOSD/STOSQ形式 |
| `REQ-X86-0354` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AC LODS/LODSB byte形式 |
| `REQ-X86-0355` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AD LODS/LODSW/LODSD/LODSQ形式 |
| `REQ-X86-0356` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AE SCAS/SCASB byte形式 |
| `REQ-X86-0357` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | AF SCAS/SCASW/SCASD/SCASQ形式 |
| `REQ-X86-0358` | active | prefix-mode | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | A5/A7/AB/AD/AFの要素幅は既定32で66hは16・REX.Wは64にする |
| `REQ-X86-0359` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | A4/A6/AA/AC/AEのbyte形式はREX.Wや66hで幅が変わらない |
| `REQ-X86-0360` | active | prefix-mode | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | 文字列命令の暗黙ポインタとREPカウンタはアドレス幅で選ばれREX.Wは幅を変えない |
| `REQ-X86-0361` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 32ビットアドレス幅の文字列ポインタとカウンタ更新は64ビットレジスタへゼロ拡張される |
| `REQ-X86-0362` | active | composition | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | 文字列命令の暗黙メモリ位置はソースがDS:rSI・デスティネーションがES:rDIでES側は上書きできない |
| `REQ-X86-0363` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | MOVSはrSIが指す要素をrDIが指すメモリへ同じ幅で複写する |
| `REQ-X86-0364` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | STOSは要素幅に対応するaccumulatorの値をrDIが指すメモリへ書く |
| `REQ-X86-0365` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | LODSはrSIが指す要素を要素幅に対応するaccumulatorへ読み込む |
| `REQ-X86-0366` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | CMPSはrSI側の要素からrDI側の要素を引いて比較しメモリを書き換えない |
| `REQ-X86-0367` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SCASはaccumulatorからrDIが指す要素を引いて比較しaccumulatorとメモリを書き換えない |
| `REQ-X86-0368` | active | operation | mandatory | in | implemented | test 5 / encoding 0 / suite 0 | 文字列命令は完了した要素幅分だけ暗黙ポインタをDF=0で進めDF=1で戻す |
| `REQ-X86-0369` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | MOVS/STOS/LODSはrFLAGSを変更しない |
| `REQ-X86-0370` | active | flag | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | CMPSは減算の一時結果に応じてCF/OF/SF/ZF/AF/PFを更新する |
| `REQ-X86-0371` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SCASは減算の一時結果に応じてCF/OF/SF/ZF/AF/PFを更新する |
| `REQ-X86-0372` | active | composition | mandatory | in | implemented | test 3 / encoding 0 / suite 0 | REPはMOVS/STOS/LODSをカウント回だけ単純に繰り返す |
| `REQ-X86-0373` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REPE/REPZはCMPS/SCASをカウント未到達かつZF=1の間だけ繰り返す |
| `REQ-X86-0374` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REPNE/REPNZはCMPS/SCASをカウント未到達かつZF=0の間だけ繰り返す |
| `REQ-X86-0375` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REP/REPE/REPNEの初期カウント0では文字列本体を実行しない |
| `REQ-X86-0376` | active | flag | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | REP/REPE/REPNE接頭辞自体はフラグを変更しない |
| `REQ-X86-0377` | active | composition | mandatory | in | partial | test 0 / encoding 0 / suite 0 | 中断された反復文字列操作は次要素のポインタ・残りカウント・命令先頭への復帰で再開できる状態を残す |
| `REQ-X86-0378` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | F3はMOVS/STOS/LODSではREP・CMPS/SCASではREPE/REPZ、F2はCMPS/SCASではREPNE/REPNZとして意味を持つ |
| `REQ-X86-0379` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 9E SAHF |
| `REQ-X86-0380` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 9F LAHF |
| `REQ-X86-0381` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F5 CMC |
| `REQ-X86-0382` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F8 CLC |
| `REQ-X86-0383` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | F9 STC |
| `REQ-X86-0384` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FC CLD |
| `REQ-X86-0385` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FD STD |
| `REQ-X86-0386` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLC/STC/CMCはCFを0・1・反転にする |
| `REQ-X86-0387` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLC/STC/CMCはCF以外の状態フラグを変えない |
| `REQ-X86-0388` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLD/STDはDFを0または1にする |
| `REQ-X86-0389` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLD/STDは状態フラグを変えない |
| `REQ-X86-0390` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | LAHFはSF/ZF/AF/PF/CFと低8ビットの固定値をAHへ写す |
| `REQ-X86-0391` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | LAHFはフラグを変更しない |
| `REQ-X86-0392` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SAHFはAHの対応ビットをSF/ZF/AF/PF/CFへ写し低8ビットの予約値を固定する |
| `REQ-X86-0393` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | SAHFはSF/ZF/AF/PF/CFと予約低ビット以外のフラグを変えない |
| `REQ-X86-0394` | active | feature-gate | mandatory | in | missing | test 1 / encoding 0 / suite 0 | LAHF/SAHFは64ビットモードではLAHF/SAHF feature列挙時だけ有効で非列挙なら#UD |
| `REQ-X86-0395` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FA CLI |
| `REQ-X86-0396` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | FB STI |
| `REQ-X86-0397` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CPL3でIOPLが3のCLI/STIはIFを0または1にする |
| `REQ-X86-0398` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLI/STIのIF更新は他のフラグを変えない |
| `REQ-X86-0399` | active | exception | mandatory | in | missing | test 0 / encoding 0 / suite 0 | CPL3でIOPL不足のCLI/STIはvirtual interrupt代替がなければ#GP |
| `REQ-X86-0400` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLC/STC/CMCは非対象の制御・特権フラグを変えない |
| `REQ-X86-0401` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CLD/STDは非対象の制御・特権フラグを変えない |
| `REQ-X86-0402` | superseded | decode-form | mandatory | — | — | test 0 / encoding 0 / suite 0 | MOVSXD Gv,Ed にデコードされる |
| `REQ-X86-0403` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Eb,Gb にデコードされる |
| `REQ-X86-0404` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Ev,Gv にデコードされる |
| `REQ-X86-0405` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Gb,Eb にデコードされる |
| `REQ-X86-0406` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Gv,Ev にデコードされる |
| `REQ-X86-0407` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | LEA Gv,M にデコードされる |
| `REQ-X86-0408` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV AL,moffs8 にデコードされる |
| `REQ-X86-0409` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rAX,moffs にデコードされる |
| `REQ-X86-0410` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV moffs8,AL にデコードされる |
| `REQ-X86-0411` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV moffs,rAX にデコードされる |
| `REQ-X86-0412` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+0,imm8 にデコードされる |
| `REQ-X86-0413` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+1,imm8 にデコードされる |
| `REQ-X86-0414` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+2,imm8 にデコードされる |
| `REQ-X86-0415` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+3,imm8 にデコードされる |
| `REQ-X86-0416` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+4,imm8 にデコードされる |
| `REQ-X86-0417` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+5,imm8 にデコードされる |
| `REQ-X86-0418` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+6,imm8 にデコードされる |
| `REQ-X86-0419` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV r8+7,imm8 にデコードされる |
| `REQ-X86-0420` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+0,imm にデコードされる |
| `REQ-X86-0421` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+1,imm にデコードされる |
| `REQ-X86-0422` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+2,imm にデコードされる |
| `REQ-X86-0423` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+3,imm にデコードされる |
| `REQ-X86-0424` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+4,imm にデコードされる |
| `REQ-X86-0425` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+5,imm にデコードされる |
| `REQ-X86-0426` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+6,imm にデコードされる |
| `REQ-X86-0427` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV rv+7,imm にデコードされる |
| `REQ-X86-0428` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Eb,imm8 にデコードされる |
| `REQ-X86-0429` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOV Ev,Iz にデコードされる |
| `REQ-X86-0430` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOVZX Gv,Eb にデコードされる |
| `REQ-X86-0431` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOVZX Gv,Ew にデコードされる |
| `REQ-X86-0432` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOVSX Gv,Eb にデコードされる |
| `REQ-X86-0433` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOVSX Gv,Ew にデコードされる |
| `REQ-X86-0434` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | MOVはソース値を同幅の宛先へ転送する |
| `REQ-X86-0435` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REX.W+B8+rdはimm64をr64へ転送する |
| `REQ-X86-0436` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | B8+rdの即値幅はoperand-size選択に従う |
| `REQ-X86-0437` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REX.W+C7 /0はimm32を64ビットへ符号拡張する |
| `REQ-X86-0438` | superseded | prefix-mode | mandatory | — | — | test 0 / encoding 0 / suite 0 | A0-A3のmoffsはaddress-size幅である |
| `REQ-X86-0439` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | MOV moffs形は累算器と絶対オフセット間で転送する |
| `REQ-X86-0440` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | MOVZXはソースをゼロ拡張する |
| `REQ-X86-0441` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | MOVSXはソースを符号拡張する |
| `REQ-X86-0442` | active | prefix-mode | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | MOVZX/MOVSXの宛先幅はoperand-sizeに従う |
| `REQ-X86-0443` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | REX.W+63はdwordをqwordへ符号拡張する |
| `REQ-X86-0444` | superseded | operation | mandatory | — | — | test 0 / encoding 0 / suite 0 | REX.Wなしの63は64ビットへの符号拡張をしない |
| `REQ-X86-0445` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | LEAは実効アドレスを置きメモリを読まない |
| `REQ-X86-0446` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | LEAの幅はaddress sizeとoperand sizeで合成される |
| `REQ-X86-0447` | active | exception | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | LEAのレジスタ直接形は#UDである |
| `REQ-X86-0448` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 対象MOV/MOVZX/MOVSX/MOVSXD/LEAはrFLAGSを変更しない |
| `REQ-X86-0449` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | MOVSXD Gv,Ez にデコードされる |
| `REQ-X86-0450` | active | prefix-mode | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | A0-A3のmoffsはaddress-size幅である |
| `REQ-X86-0451` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | REX.Wなしの63は64ビットへの符号拡張をしない |
| `REQ-X86-0452` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 40 /r は CMOVO の Gv,Ev 形式にデコードされる |
| `REQ-X86-0453` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 41 /r は CMOVNO の Gv,Ev 形式にデコードされる |
| `REQ-X86-0454` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 42 /r は CMOVB の Gv,Ev 形式にデコードされる |
| `REQ-X86-0455` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 43 /r は CMOVAE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0456` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 44 /r は CMOVE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0457` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 45 /r は CMOVNE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0458` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 46 /r は CMOVBE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0459` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 47 /r は CMOVA の Gv,Ev 形式にデコードされる |
| `REQ-X86-0460` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 48 /r は CMOVS の Gv,Ev 形式にデコードされる |
| `REQ-X86-0461` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 49 /r は CMOVNS の Gv,Ev 形式にデコードされる |
| `REQ-X86-0462` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4a /r は CMOVP の Gv,Ev 形式にデコードされる |
| `REQ-X86-0463` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4b /r は CMOVNP の Gv,Ev 形式にデコードされる |
| `REQ-X86-0464` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4c /r は CMOVL の Gv,Ev 形式にデコードされる |
| `REQ-X86-0465` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4d /r は CMOVGE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0466` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4e /r は CMOVLE の Gv,Ev 形式にデコードされる |
| `REQ-X86-0467` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 4f /r は CMOVG の Gv,Ev 形式にデコードされる |
| `REQ-X86-0468` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 90 /r は SETO の Eb 形式にデコードされる |
| `REQ-X86-0469` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 91 /r は SETNO の Eb 形式にデコードされる |
| `REQ-X86-0470` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 92 /r は SETB の Eb 形式にデコードされる |
| `REQ-X86-0471` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 93 /r は SETAE の Eb 形式にデコードされる |
| `REQ-X86-0472` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 94 /r は SETE の Eb 形式にデコードされる |
| `REQ-X86-0473` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 95 /r は SETNE の Eb 形式にデコードされる |
| `REQ-X86-0474` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 96 /r は SETBE の Eb 形式にデコードされる |
| `REQ-X86-0475` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 97 /r は SETA の Eb 形式にデコードされる |
| `REQ-X86-0476` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 98 /r は SETS の Eb 形式にデコードされる |
| `REQ-X86-0477` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 99 /r は SETNS の Eb 形式にデコードされる |
| `REQ-X86-0478` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9a /r は SETP の Eb 形式にデコードされる |
| `REQ-X86-0479` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9b /r は SETNP の Eb 形式にデコードされる |
| `REQ-X86-0480` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9c /r は SETL の Eb 形式にデコードされる |
| `REQ-X86-0481` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9d /r は SETGE の Eb 形式にデコードされる |
| `REQ-X86-0482` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9e /r は SETLE の Eb 形式にデコードされる |
| `REQ-X86-0483` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F 9f /r は SETG の Eb 形式にデコードされる |
| `REQ-X86-0484` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F A3 /r は BT Ev,Gv 形式にデコードされる |
| `REQ-X86-0485` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F AB /r は BTS Ev,Gv 形式にデコードされる |
| `REQ-X86-0486` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F B3 /r は BTR Ev,Gv 形式にデコードされる |
| `REQ-X86-0487` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BB /r は BTC Ev,Gv 形式にデコードされる |
| `REQ-X86-0488` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BA /4 ib は BT Ev,Ib 形式にデコードされる |
| `REQ-X86-0489` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BA /5 ib は BTS Ev,Ib 形式にデコードされる |
| `REQ-X86-0490` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BA /6 ib は BTR Ev,Ib 形式にデコードされる |
| `REQ-X86-0491` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BA /7 ib は BTC Ev,Ib 形式にデコードされる |
| `REQ-X86-0492` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BC /r は BSF Gv,Ev 形式にデコードされる |
| `REQ-X86-0493` | active | decode-form | mandatory | in | implemented | test 1 / encoding 1 / suite 0 | 0F BD /r は BSR Gv,Ev 形式にデコードされる |
| `REQ-X86-0494` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | CMOVccは下位ニブルの条件が真ならソースを宛先へ写し偽なら写さない |
| `REQ-X86-0495` | active | memory | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | CMOVccは条件が偽でもメモリソースを読み得る |
| `REQ-X86-0496` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | 64ビットモードで32ビット operand のCMOVccは条件に関係なく宛先上位32ビットをゼロにする |
| `REQ-X86-0497` | active | operation | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | SETccは下位ニブルの条件が真なら1・偽なら0をバイト宛先へ書く |
| `REQ-X86-0498` | active | flag | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | CMOVccとSETccはrFLAGSを変更しない |
| `REQ-X86-0499` | active | operation | mandatory | in | implemented | test 0 / encoding 0 / suite 0 | BTは選択ビットをCFへ写すだけでビット列を変えない |
| `REQ-X86-0500` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | BTS/BTR/BTCは選択ビットの旧値をCFへ入れてset/clear/complementする |
| `REQ-X86-0501` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | レジスタビット列基底ではビットオフセットをoperand-sizeで法として選ぶ |
| `REQ-X86-0502` | active | composition | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | メモリビット列基底ではレジスタオフセットを符号付きの広域ビット番号として選ぶ |
| `REQ-X86-0503` | active | composition | mandatory | in | implemented | test 2 / encoding 0 / suite 0 | 即値ビットオフセットはoperand-sizeを法として使う |
| `REQ-X86-0504` | active | flag | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | BT系はCFを選択前ビットにしZFは保ちOF/SF/AF/PFは未定義にできる |
| `REQ-X86-0505` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | BSFは非ゼロソースの最下位セットビット番号を宛先へ書きZFを0にする |
| `REQ-X86-0506` | active | operation | mandatory | in | implemented | test 1 / encoding 0 / suite 0 | BSRは非ゼロソースの最上位セットビット番号を宛先へ書きZFを0にする |
| `REQ-X86-0507` | active | operation | mandatory | in | partial | test 1 / encoding 0 / suite 0 | BSF/BSRはソースが0ならZFを1にしスキャン結果を宛先へ書かない |
| `REQ-X86-0508` | active | flag | mandatory | in | missing | test 0 / encoding 0 / suite 0 | IntelのBSF/BSRはCF/OF/SF/AFを0にしPFをソースの偶奇パリティにする |
| `REQ-X86-0509` | active | memory | implementation-defined | in | implemented | test 1 / encoding 0 / suite 0 | BT系のメモリアクセスはoperand-size幅の要素単位で行われ得る |
| `REQ-X86-0510` | active | exception | mandatory | in | missing | test 0 / encoding 0 / suite 0 | LOCK付きのCMOVcc/SETcc/BT/BSF/BSRは#UDになる |
| `REQ-X86-0511` | active | exception | mandatory | in | missing | test 0 / encoding 0 / suite 0 | LOCK付きBTS/BTR/BTCはメモリ宛先でのみ有効でレジスタ宛先なら#UDになる |


## encoding 分母

| encoding key | class | decode | requirements |
|---|---|---|---|
| `{"opcode":"00","space":"one-byte"}` | requirementized | present | `REQ-X86-0010` |
| `{"opcode":"01","space":"one-byte"}` | requirementized | present | `REQ-X86-0011` |
| `{"opcode":"02","space":"one-byte"}` | requirementized | present | `REQ-X86-0012` |
| `{"opcode":"03","space":"one-byte"}` | requirementized | present | `REQ-X86-0013` |
| `{"opcode":"04","space":"one-byte"}` | requirementized | present | `REQ-X86-0014` |
| `{"opcode":"05","space":"one-byte"}` | requirementized | present | `REQ-X86-0015` |
| `{"opcode":"28","space":"one-byte"}` | requirementized | present | `REQ-X86-0016` |
| `{"opcode":"29","space":"one-byte"}` | requirementized | present | `REQ-X86-0017` |
| `{"opcode":"2a","space":"one-byte"}` | requirementized | present | `REQ-X86-0018` |
| `{"opcode":"2b","space":"one-byte"}` | requirementized | present | `REQ-X86-0019` |
| `{"opcode":"2c","space":"one-byte"}` | requirementized | present | `REQ-X86-0020` |
| `{"opcode":"2d","space":"one-byte"}` | requirementized | present | `REQ-X86-0021` |
| `{"opcode":"38","space":"one-byte"}` | requirementized | present | `REQ-X86-0022` |
| `{"opcode":"39","space":"one-byte"}` | requirementized | present | `REQ-X86-0023` |
| `{"opcode":"3a","space":"one-byte"}` | requirementized | present | `REQ-X86-0024` |
| `{"opcode":"3b","space":"one-byte"}` | requirementized | present | `REQ-X86-0025` |
| `{"opcode":"3c","space":"one-byte"}` | requirementized | present | `REQ-X86-0026` |
| `{"opcode":"3d","space":"one-byte"}` | requirementized | present | `REQ-X86-0027` |
| `{"group":0,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0028` |
| `{"group":5,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0029` |
| `{"group":7,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0030` |
| `{"group":0,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0031` |
| `{"group":5,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0032` |
| `{"group":7,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0033` |
| `{"group":0,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0034` |
| `{"group":5,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0035` |
| `{"group":7,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0036` |
| `{"group":0,"modrm":"mod!=3","opcode":"d8","space":"one-byte"}` | requirementized | present | `REQ-X86-0070` |
| `{"group":0,"modrm":"mod!=3","opcode":"dc","space":"one-byte"}` | requirementized | present | `REQ-X86-0071` |
| `{"group":0,"modrm":"mod!=3","opcode":"da","space":"one-byte"}` | requirementized | present | `REQ-X86-0072` |
| `{"group":0,"modrm":"mod!=3","opcode":"de","space":"one-byte"}` | requirementized | present | `REQ-X86-0073` |
| `{"group":0,"modrm":"mod=3","opcode":"d8","space":"one-byte"}` | requirementized | present | `REQ-X86-0074` |
| `{"group":0,"modrm":"mod=3","opcode":"dc","space":"one-byte"}` | requirementized | present | `REQ-X86-0075` |
| `{"group":0,"modrm":"mod=3","opcode":"de","space":"one-byte"}` | requirementized | present | `REQ-X86-0076` |
| `{"group":0,"modrm":"mod=3;rm=1","opcode":"de","space":"one-byte"}` | requirementized | present | `REQ-X86-0077` |
| `{"opcode":"08","space":"one-byte"}` | requirementized | present | `REQ-X86-0100` |
| `{"opcode":"09","space":"one-byte"}` | requirementized | present | `REQ-X86-0101` |
| `{"opcode":"0a","space":"one-byte"}` | requirementized | present | `REQ-X86-0102` |
| `{"opcode":"0b","space":"one-byte"}` | requirementized | present | `REQ-X86-0103` |
| `{"opcode":"20","space":"one-byte"}` | requirementized | present | `REQ-X86-0104` |
| `{"opcode":"21","space":"one-byte"}` | requirementized | present | `REQ-X86-0105` |
| `{"opcode":"22","space":"one-byte"}` | requirementized | present | `REQ-X86-0106` |
| `{"opcode":"23","space":"one-byte"}` | requirementized | present | `REQ-X86-0107` |
| `{"opcode":"30","space":"one-byte"}` | requirementized | present | `REQ-X86-0108` |
| `{"opcode":"31","space":"one-byte"}` | requirementized | present | `REQ-X86-0109` |
| `{"opcode":"32","space":"one-byte"}` | requirementized | present | `REQ-X86-0110` |
| `{"opcode":"33","space":"one-byte"}` | requirementized | present | `REQ-X86-0111` |
| `{"opcode":"0c","space":"one-byte"}` | requirementized | present | `REQ-X86-0112` |
| `{"opcode":"0d","space":"one-byte"}` | requirementized | present | `REQ-X86-0113` |
| `{"opcode":"24","space":"one-byte"}` | requirementized | present | `REQ-X86-0114` |
| `{"opcode":"25","space":"one-byte"}` | requirementized | present | `REQ-X86-0115` |
| `{"opcode":"34","space":"one-byte"}` | requirementized | present | `REQ-X86-0116` |
| `{"opcode":"35","space":"one-byte"}` | requirementized | present | `REQ-X86-0117` |
| `{"opcode":"84","space":"one-byte"}` | requirementized | present | `REQ-X86-0118` |
| `{"opcode":"85","space":"one-byte"}` | requirementized | present | `REQ-X86-0119` |
| `{"opcode":"a8","space":"one-byte"}` | requirementized | present | `REQ-X86-0120` |
| `{"opcode":"a9","space":"one-byte"}` | requirementized | present | `REQ-X86-0121` |
| `{"group":1,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0122` |
| `{"group":4,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0123` |
| `{"group":6,"opcode":"80","space":"one-byte"}` | requirementized | present | `REQ-X86-0124` |
| `{"group":1,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0125` |
| `{"group":4,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0126` |
| `{"group":6,"opcode":"81","space":"one-byte"}` | requirementized | present | `REQ-X86-0127` |
| `{"group":1,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0128` |
| `{"group":4,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0129` |
| `{"group":6,"opcode":"83","space":"one-byte"}` | requirementized | present | `REQ-X86-0130` |
| `{"group":0,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0131` |
| `{"group":2,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0132` |
| `{"group":3,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0133` |
| `{"group":0,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0134` |
| `{"group":2,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0135` |
| `{"group":3,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0136` |
| `{"group":0,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0158` |
| `{"group":1,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0159` |
| `{"group":2,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0160` |
| `{"group":3,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0161` |
| `{"group":4,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0162` |
| `{"group":5,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0163` |
| `{"group":7,"opcode":"c0","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0164` |
| `{"group":0,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0165` |
| `{"group":1,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0166` |
| `{"group":2,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0167` |
| `{"group":3,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0168` |
| `{"group":4,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0169` |
| `{"group":5,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0170` |
| `{"group":7,"opcode":"c1","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0171` |
| `{"group":0,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0172` |
| `{"group":1,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0173` |
| `{"group":2,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0174` |
| `{"group":3,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0175` |
| `{"group":4,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0176` |
| `{"group":5,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0177` |
| `{"group":7,"opcode":"d0","space":"one-byte"}` | requirementized | present | `REQ-X86-0178` |
| `{"group":0,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0179` |
| `{"group":1,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0180` |
| `{"group":2,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0181` |
| `{"group":3,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0182` |
| `{"group":4,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0183` |
| `{"group":5,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0184` |
| `{"group":7,"opcode":"d1","space":"one-byte"}` | requirementized | present | `REQ-X86-0185` |
| `{"group":0,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0186` |
| `{"group":1,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0187` |
| `{"group":2,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0188` |
| `{"group":3,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0189` |
| `{"group":4,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0190` |
| `{"group":5,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0191` |
| `{"group":7,"opcode":"d2","space":"one-byte"}` | requirementized | present | `REQ-X86-0192` |
| `{"group":0,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0193` |
| `{"group":1,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0194` |
| `{"group":2,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0195` |
| `{"group":3,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0196` |
| `{"group":4,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0197` |
| `{"group":5,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0198` |
| `{"group":7,"opcode":"d3","space":"one-byte"}` | requirementized | present | `REQ-X86-0199` |
| `{"opcode":"a4","space":"0f"}` | requirementized | conditional | `REQ-X86-0200` |
| `{"opcode":"a5","space":"0f"}` | requirementized | conditional | `REQ-X86-0201` |
| `{"opcode":"ac","space":"0f"}` | requirementized | conditional | `REQ-X86-0202` |
| `{"opcode":"ad","space":"0f"}` | requirementized | conditional | `REQ-X86-0203` |
| `{"group":4,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0221` |
| `{"group":5,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0222` |
| `{"group":6,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0223` |
| `{"group":7,"opcode":"f6","space":"one-byte"}` | requirementized | present | `REQ-X86-0224` |
| `{"group":4,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0225` |
| `{"group":5,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0226` |
| `{"group":6,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0227` |
| `{"group":7,"opcode":"f7","space":"one-byte"}` | requirementized | present | `REQ-X86-0228` |
| `{"opcode":"af","space":"0f"}` | requirementized | conditional | `REQ-X86-0229` |
| `{"opcode":"6b","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0230` |
| `{"opcode":"69","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0231` |
| `{"opcode":"98","space":"one-byte"}` | requirementized | present | `REQ-X86-0232` |
| `{"opcode":"99","space":"one-byte"}` | requirementized | present | `REQ-X86-0233` |
| `{"opcode":"70","space":"one-byte"}` | requirementized | present | `REQ-X86-0248` |
| `{"opcode":"71","space":"one-byte"}` | requirementized | present | `REQ-X86-0249` |
| `{"opcode":"72","space":"one-byte"}` | requirementized | present | `REQ-X86-0250` |
| `{"opcode":"73","space":"one-byte"}` | requirementized | present | `REQ-X86-0251` |
| `{"opcode":"74","space":"one-byte"}` | requirementized | present | `REQ-X86-0252` |
| `{"opcode":"75","space":"one-byte"}` | requirementized | present | `REQ-X86-0253` |
| `{"opcode":"76","space":"one-byte"}` | requirementized | present | `REQ-X86-0254` |
| `{"opcode":"77","space":"one-byte"}` | requirementized | present | `REQ-X86-0255` |
| `{"opcode":"78","space":"one-byte"}` | requirementized | present | `REQ-X86-0256` |
| `{"opcode":"79","space":"one-byte"}` | requirementized | present | `REQ-X86-0257` |
| `{"opcode":"7a","space":"one-byte"}` | requirementized | present | `REQ-X86-0258` |
| `{"opcode":"7b","space":"one-byte"}` | requirementized | present | `REQ-X86-0259` |
| `{"opcode":"7c","space":"one-byte"}` | requirementized | present | `REQ-X86-0260` |
| `{"opcode":"7d","space":"one-byte"}` | requirementized | present | `REQ-X86-0261` |
| `{"opcode":"7e","space":"one-byte"}` | requirementized | present | `REQ-X86-0262` |
| `{"opcode":"7f","space":"one-byte"}` | requirementized | present | `REQ-X86-0263` |
| `{"opcode":"80","space":"0f"}` | requirementized | conditional | `REQ-X86-0264` |
| `{"opcode":"81","space":"0f"}` | requirementized | conditional | `REQ-X86-0265` |
| `{"opcode":"82","space":"0f"}` | requirementized | conditional | `REQ-X86-0266` |
| `{"opcode":"83","space":"0f"}` | requirementized | conditional | `REQ-X86-0267` |
| `{"opcode":"84","space":"0f"}` | requirementized | conditional | `REQ-X86-0268` |
| `{"opcode":"85","space":"0f"}` | requirementized | conditional | `REQ-X86-0269` |
| `{"opcode":"86","space":"0f"}` | requirementized | conditional | `REQ-X86-0270` |
| `{"opcode":"87","space":"0f"}` | requirementized | conditional | `REQ-X86-0271` |
| `{"opcode":"88","space":"0f"}` | requirementized | conditional | `REQ-X86-0272` |
| `{"opcode":"89","space":"0f"}` | requirementized | conditional | `REQ-X86-0273` |
| `{"opcode":"8a","space":"0f"}` | requirementized | conditional | `REQ-X86-0274` |
| `{"opcode":"8b","space":"0f"}` | requirementized | conditional | `REQ-X86-0275` |
| `{"opcode":"8c","space":"0f"}` | requirementized | conditional | `REQ-X86-0276` |
| `{"opcode":"8d","space":"0f"}` | requirementized | conditional | `REQ-X86-0277` |
| `{"opcode":"8e","space":"0f"}` | requirementized | conditional | `REQ-X86-0278` |
| `{"opcode":"8f","space":"0f"}` | requirementized | conditional | `REQ-X86-0279` |
| `{"opcode":"eb","space":"one-byte"}` | requirementized | present | `REQ-X86-0280` |
| `{"opcode":"e9","space":"one-byte"}` | requirementized | present | `REQ-X86-0281` |
| `{"group":4,"opcode":"ff","space":"one-byte"}` | requirementized | present | `REQ-X86-0282` |
| `{"opcode":"e8","space":"one-byte"}` | requirementized | present | `REQ-X86-0283` |
| `{"group":2,"opcode":"ff","space":"one-byte"}` | requirementized | present | `REQ-X86-0284` |
| `{"opcode":"c2","space":"one-byte"}` | requirementized | present | `REQ-X86-0285` |
| `{"opcode":"c3","space":"one-byte"}` | requirementized | present | `REQ-X86-0286` |
| `{"opcode":"e0","space":"one-byte"}` | requirementized | present | `REQ-X86-0287` |
| `{"opcode":"e1","space":"one-byte"}` | requirementized | present | `REQ-X86-0288` |
| `{"opcode":"e2","space":"one-byte"}` | requirementized | present | `REQ-X86-0289` |
| `{"opcode":"e3","space":"one-byte"}` | requirementized | present | `REQ-X86-0290` |
| `{"opcode":"86","space":"one-byte"}` | requirementized | present | `REQ-X86-0291` |
| `{"opcode":"87","space":"one-byte"}` | requirementized | present | `REQ-X86-0292` |
| `{"opcode":"91","space":"one-byte"}` | requirementized | present | `REQ-X86-0293` |
| `{"opcode":"92","space":"one-byte"}` | requirementized | present | `REQ-X86-0294` |
| `{"opcode":"93","space":"one-byte"}` | requirementized | present | `REQ-X86-0295` |
| `{"opcode":"94","space":"one-byte"}` | requirementized | present | `REQ-X86-0296` |
| `{"opcode":"95","space":"one-byte"}` | requirementized | present | `REQ-X86-0297` |
| `{"opcode":"96","space":"one-byte"}` | requirementized | present | `REQ-X86-0298` |
| `{"opcode":"97","space":"one-byte"}` | requirementized | present | `REQ-X86-0299` |
| `{"opcode":"90","space":"one-byte"}` | requirementized | present | `REQ-X86-0300` |
| `{"group":0,"opcode":"1f","space":"0f"}` | requirementized | conditional | `REQ-X86-0301` |
| `{"opcode":"d7","space":"one-byte"}` | requirementized | present | `REQ-X86-0302` |
| `{"opcode":"50","space":"one-byte"}` | requirementized | present | `REQ-X86-0323` |
| `{"opcode":"51","space":"one-byte"}` | requirementized | present | `REQ-X86-0324` |
| `{"opcode":"52","space":"one-byte"}` | requirementized | present | `REQ-X86-0325` |
| `{"opcode":"53","space":"one-byte"}` | requirementized | present | `REQ-X86-0326` |
| `{"opcode":"54","space":"one-byte"}` | requirementized | present | `REQ-X86-0327` |
| `{"opcode":"55","space":"one-byte"}` | requirementized | present | `REQ-X86-0328` |
| `{"opcode":"56","space":"one-byte"}` | requirementized | present | `REQ-X86-0329` |
| `{"opcode":"57","space":"one-byte"}` | requirementized | present | `REQ-X86-0330` |
| `{"opcode":"58","space":"one-byte"}` | requirementized | present | `REQ-X86-0334` |
| `{"opcode":"59","space":"one-byte"}` | requirementized | present | `REQ-X86-0335` |
| `{"opcode":"5a","space":"one-byte"}` | requirementized | present | `REQ-X86-0336` |
| `{"opcode":"5b","space":"one-byte"}` | requirementized | present | `REQ-X86-0337` |
| `{"opcode":"5c","space":"one-byte"}` | requirementized | present | `REQ-X86-0338` |
| `{"opcode":"5d","space":"one-byte"}` | requirementized | present | `REQ-X86-0339` |
| `{"opcode":"5e","space":"one-byte"}` | requirementized | present | `REQ-X86-0340` |
| `{"opcode":"5f","space":"one-byte"}` | requirementized | present | `REQ-X86-0341` |
| `{"opcode":"68","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0331` |
| `{"opcode":"6a","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0332` |
| `{"group":6,"opcode":"ff","space":"one-byte"}` | requirementized | present | `REQ-X86-0333` |
| `{"group":0,"opcode":"8f","space":"one-byte"}` | requirementized | present | `REQ-X86-0342` |
| `{"opcode":"9c","space":"one-byte"}` | requirementized | present | `REQ-X86-0343` |
| `{"opcode":"9d","space":"one-byte"}` | requirementized | present | `REQ-X86-0344` |
| `{"opcode":"c8","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0345` |
| `{"opcode":"c9","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0346` |
| `{"opcode":"a4","space":"one-byte"}` | requirementized | present | `REQ-X86-0348` |
| `{"opcode":"a5","space":"one-byte"}` | requirementized | present | `REQ-X86-0349` |
| `{"opcode":"a6","space":"one-byte"}` | requirementized | present | `REQ-X86-0350` |
| `{"opcode":"a7","space":"one-byte"}` | requirementized | present | `REQ-X86-0351` |
| `{"opcode":"aa","space":"one-byte"}` | requirementized | present | `REQ-X86-0352` |
| `{"opcode":"ab","space":"one-byte"}` | requirementized | present | `REQ-X86-0353` |
| `{"opcode":"ac","space":"one-byte"}` | requirementized | present | `REQ-X86-0354` |
| `{"opcode":"ad","space":"one-byte"}` | requirementized | present | `REQ-X86-0355` |
| `{"opcode":"ae","space":"one-byte"}` | requirementized | present | `REQ-X86-0356` |
| `{"opcode":"af","space":"one-byte"}` | requirementized | present | `REQ-X86-0357` |
| `{"opcode":"9e","space":"one-byte"}` | requirementized | present | `REQ-X86-0379` |
| `{"opcode":"9f","space":"one-byte"}` | requirementized | present | `REQ-X86-0380` |
| `{"opcode":"f5","space":"one-byte"}` | requirementized | present | `REQ-X86-0381` |
| `{"opcode":"f8","space":"one-byte"}` | requirementized | present | `REQ-X86-0382` |
| `{"opcode":"f9","space":"one-byte"}` | requirementized | present | `REQ-X86-0383` |
| `{"opcode":"fc","space":"one-byte"}` | requirementized | present | `REQ-X86-0384` |
| `{"opcode":"fd","space":"one-byte"}` | requirementized | present | `REQ-X86-0385` |
| `{"opcode":"fa","space":"one-byte"}` | requirementized | present | `REQ-X86-0395` |
| `{"opcode":"fb","space":"one-byte"}` | requirementized | present | `REQ-X86-0396` |
| `{"opcode":"63","space":"one-byte"}` | requirementized | conditional | `REQ-X86-0449` |
| `{"opcode":"88","space":"one-byte"}` | requirementized | present | `REQ-X86-0403` |
| `{"opcode":"89","space":"one-byte"}` | requirementized | present | `REQ-X86-0404` |
| `{"opcode":"8a","space":"one-byte"}` | requirementized | present | `REQ-X86-0405` |
| `{"opcode":"8b","space":"one-byte"}` | requirementized | present | `REQ-X86-0406` |
| `{"opcode":"8d","space":"one-byte"}` | requirementized | present | `REQ-X86-0407` |
| `{"opcode":"a0","space":"one-byte"}` | requirementized | present | `REQ-X86-0408` |
| `{"opcode":"a1","space":"one-byte"}` | requirementized | present | `REQ-X86-0409` |
| `{"opcode":"a2","space":"one-byte"}` | requirementized | present | `REQ-X86-0410` |
| `{"opcode":"a3","space":"one-byte"}` | requirementized | present | `REQ-X86-0411` |
| `{"opcode":"b0","space":"one-byte"}` | requirementized | present | `REQ-X86-0412` |
| `{"opcode":"b1","space":"one-byte"}` | requirementized | present | `REQ-X86-0413` |
| `{"opcode":"b2","space":"one-byte"}` | requirementized | present | `REQ-X86-0414` |
| `{"opcode":"b3","space":"one-byte"}` | requirementized | present | `REQ-X86-0415` |
| `{"opcode":"b4","space":"one-byte"}` | requirementized | present | `REQ-X86-0416` |
| `{"opcode":"b5","space":"one-byte"}` | requirementized | present | `REQ-X86-0417` |
| `{"opcode":"b6","space":"one-byte"}` | requirementized | present | `REQ-X86-0418` |
| `{"opcode":"b7","space":"one-byte"}` | requirementized | present | `REQ-X86-0419` |
| `{"opcode":"b8","space":"one-byte"}` | requirementized | present | `REQ-X86-0420` |
| `{"opcode":"b9","space":"one-byte"}` | requirementized | present | `REQ-X86-0421` |
| `{"opcode":"ba","space":"one-byte"}` | requirementized | present | `REQ-X86-0422` |
| `{"opcode":"bb","space":"one-byte"}` | requirementized | present | `REQ-X86-0423` |
| `{"opcode":"bc","space":"one-byte"}` | requirementized | present | `REQ-X86-0424` |
| `{"opcode":"bd","space":"one-byte"}` | requirementized | present | `REQ-X86-0425` |
| `{"opcode":"be","space":"one-byte"}` | requirementized | present | `REQ-X86-0426` |
| `{"opcode":"bf","space":"one-byte"}` | requirementized | present | `REQ-X86-0427` |
| `{"group":0,"opcode":"c6","space":"one-byte"}` | requirementized | present | `REQ-X86-0428` |
| `{"group":0,"opcode":"c7","space":"one-byte"}` | requirementized | present | `REQ-X86-0429` |
| `{"opcode":"b6","space":"0f"}` | requirementized | conditional | `REQ-X86-0430` |
| `{"opcode":"b7","space":"0f"}` | requirementized | conditional | `REQ-X86-0431` |
| `{"opcode":"be","space":"0f"}` | requirementized | conditional | `REQ-X86-0432` |
| `{"opcode":"bf","space":"0f"}` | requirementized | conditional | `REQ-X86-0433` |
| `{"opcode":"40","space":"0f"}` | requirementized | conditional | `REQ-X86-0452` |
| `{"opcode":"41","space":"0f"}` | requirementized | conditional | `REQ-X86-0453` |
| `{"opcode":"42","space":"0f"}` | requirementized | conditional | `REQ-X86-0454` |
| `{"opcode":"43","space":"0f"}` | requirementized | conditional | `REQ-X86-0455` |
| `{"opcode":"44","space":"0f"}` | requirementized | conditional | `REQ-X86-0456` |
| `{"opcode":"45","space":"0f"}` | requirementized | conditional | `REQ-X86-0457` |
| `{"opcode":"46","space":"0f"}` | requirementized | conditional | `REQ-X86-0458` |
| `{"opcode":"47","space":"0f"}` | requirementized | conditional | `REQ-X86-0459` |
| `{"opcode":"48","space":"0f"}` | requirementized | conditional | `REQ-X86-0460` |
| `{"opcode":"49","space":"0f"}` | requirementized | conditional | `REQ-X86-0461` |
| `{"opcode":"4a","space":"0f"}` | requirementized | conditional | `REQ-X86-0462` |
| `{"opcode":"4b","space":"0f"}` | requirementized | conditional | `REQ-X86-0463` |
| `{"opcode":"4c","space":"0f"}` | requirementized | conditional | `REQ-X86-0464` |
| `{"opcode":"4d","space":"0f"}` | requirementized | conditional | `REQ-X86-0465` |
| `{"opcode":"4e","space":"0f"}` | requirementized | conditional | `REQ-X86-0466` |
| `{"opcode":"4f","space":"0f"}` | requirementized | conditional | `REQ-X86-0467` |
| `{"opcode":"90","space":"0f"}` | requirementized | conditional | `REQ-X86-0468` |
| `{"opcode":"91","space":"0f"}` | requirementized | conditional | `REQ-X86-0469` |
| `{"opcode":"92","space":"0f"}` | requirementized | conditional | `REQ-X86-0470` |
| `{"opcode":"93","space":"0f"}` | requirementized | conditional | `REQ-X86-0471` |
| `{"opcode":"94","space":"0f"}` | requirementized | conditional | `REQ-X86-0472` |
| `{"opcode":"95","space":"0f"}` | requirementized | conditional | `REQ-X86-0473` |
| `{"opcode":"96","space":"0f"}` | requirementized | conditional | `REQ-X86-0474` |
| `{"opcode":"97","space":"0f"}` | requirementized | conditional | `REQ-X86-0475` |
| `{"opcode":"98","space":"0f"}` | requirementized | conditional | `REQ-X86-0476` |
| `{"opcode":"99","space":"0f"}` | requirementized | conditional | `REQ-X86-0477` |
| `{"opcode":"9a","space":"0f"}` | requirementized | conditional | `REQ-X86-0478` |
| `{"opcode":"9b","space":"0f"}` | requirementized | conditional | `REQ-X86-0479` |
| `{"opcode":"9c","space":"0f"}` | requirementized | conditional | `REQ-X86-0480` |
| `{"opcode":"9d","space":"0f"}` | requirementized | conditional | `REQ-X86-0481` |
| `{"opcode":"9e","space":"0f"}` | requirementized | conditional | `REQ-X86-0482` |
| `{"opcode":"9f","space":"0f"}` | requirementized | conditional | `REQ-X86-0483` |
| `{"opcode":"a3","space":"0f"}` | requirementized | conditional | `REQ-X86-0484` |
| `{"opcode":"ab","space":"0f"}` | requirementized | conditional | `REQ-X86-0485` |
| `{"opcode":"b3","space":"0f"}` | requirementized | conditional | `REQ-X86-0486` |
| `{"opcode":"bb","space":"0f"}` | requirementized | conditional | `REQ-X86-0487` |
| `{"group":4,"opcode":"ba","space":"0f"}` | requirementized | conditional | `REQ-X86-0488` |
| `{"group":5,"opcode":"ba","space":"0f"}` | requirementized | conditional | `REQ-X86-0489` |
| `{"group":6,"opcode":"ba","space":"0f"}` | requirementized | conditional | `REQ-X86-0490` |
| `{"group":7,"opcode":"ba","space":"0f"}` | requirementized | conditional | `REQ-X86-0491` |
| `{"opcode":"bc","space":"0f"}` | requirementized | conditional | `REQ-X86-0492` |
| `{"opcode":"bd","space":"0f"}` | requirementized | conditional | `REQ-X86-0493` |


`decode` は x86map の実装側センサスからの転写で、命令意味論の実装状態ではない。

## 外部スイート

| suite | case | requirements |
|---|---|---|
| `TEST-SINGLESTEP-8088` | `00` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `01` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `02` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `03` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `04` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `05` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `28` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `29` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `2A` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `2B` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `2C` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `2D` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `38` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `39` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `3A` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `3B` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `3C` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `3D` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `80.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `80.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `80.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `81.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `81.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `81.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `83.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-8088` | `83.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-8088` | `83.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `00` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `01` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `02` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `03` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `04` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `05` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `28` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `29` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `2A` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `2B` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `2C` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `2D` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `38` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `39` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `3A` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `3B` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `3C` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `3D` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `80.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `80.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `80.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `81.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `81.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `81.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80286` | `83.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80286` | `83.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80286` | `83.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `00` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `01` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `02` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `03` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `04` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `05` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `28` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `29` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `2A` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `2B` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `2C` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `2D` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `38` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `39` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `3A` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `3B` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `3C` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `3D` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `80.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `80.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `80.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `81.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `81.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `81.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-80386` | `83.0` | `REQ-X86-0001`<br>`REQ-X86-0004` |
| `TEST-SINGLESTEP-80386` | `83.5` | `REQ-X86-0002`<br>`REQ-X86-0005` |
| `TEST-SINGLESTEP-80386` | `83.7` | `REQ-X86-0003`<br>`REQ-X86-0006` |
| `TEST-SINGLESTEP-8088` | `08` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `09` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `0A` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `0B` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `0C` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `0D` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `20` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `21` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `22` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `23` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `24` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `25` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `30` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `31` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `32` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `33` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `34` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `35` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `84` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `85` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `A8` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `A9` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `80.1` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `80.4` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `80.6` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `81.1` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `81.4` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `81.6` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `83.1` | `REQ-X86-0088`<br>`REQ-X86-0094` |
| `TEST-SINGLESTEP-8088` | `83.4` | `REQ-X86-0087`<br>`REQ-X86-0093` |
| `TEST-SINGLESTEP-8088` | `83.6` | `REQ-X86-0089`<br>`REQ-X86-0095` |
| `TEST-SINGLESTEP-8088` | `F6.0` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `F6.2` | `REQ-X86-0091`<br>`REQ-X86-0098` |
| `TEST-SINGLESTEP-8088` | `F6.3` | `REQ-X86-0092`<br>`REQ-X86-0097` |
| `TEST-SINGLESTEP-8088` | `F7.0` | `REQ-X86-0090`<br>`REQ-X86-0096` |
| `TEST-SINGLESTEP-8088` | `F7.2` | `REQ-X86-0091`<br>`REQ-X86-0098` |
| `TEST-SINGLESTEP-8088` | `F7.3` | `REQ-X86-0092`<br>`REQ-X86-0097` |
| `TEST-SINGLESTEP-8088` | `F6.4` | `REQ-X86-0204`<br>`REQ-X86-0212` |
| `TEST-SINGLESTEP-8088` | `F6.5` | `REQ-X86-0205`<br>`REQ-X86-0213` |
| `TEST-SINGLESTEP-8088` | `F6.6` | `REQ-X86-0208` |
| `TEST-SINGLESTEP-8088` | `F6.7` | `REQ-X86-0209` |
| `TEST-SINGLESTEP-8088` | `F7.4` | `REQ-X86-0204`<br>`REQ-X86-0212` |
| `TEST-SINGLESTEP-8088` | `F7.5` | `REQ-X86-0205`<br>`REQ-X86-0213` |
| `TEST-SINGLESTEP-8088` | `F7.6` | `REQ-X86-0208` |
| `TEST-SINGLESTEP-8088` | `F7.7` | `REQ-X86-0209` |
| `TEST-SINGLESTEP-8088` | `69` | `REQ-X86-0207`<br>`REQ-X86-0214` |
| `TEST-SINGLESTEP-8088` | `6B` | `REQ-X86-0207`<br>`REQ-X86-0214` |
| `TEST-SINGLESTEP-8088` | `98` | `REQ-X86-0210`<br>`REQ-X86-0216` |
| `TEST-SINGLESTEP-8088` | `99` | `REQ-X86-0211`<br>`REQ-X86-0217` |


## テスト関数の Covers 注記

| requirement | test | 位置 | 証拠属性 | ctx |
|---|---|---|---|---|
| `REQ-X86-0010` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0011` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0012` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0013` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0014` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0015` | `decode_add_forms` | `guests/x86/src/decode_alu_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0016` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:64` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0017` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:65` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0018` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:66` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0019` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:67` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0020` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:68` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0021` | `decode_sub_forms` | `guests/x86/src/decode_alu_tests.rs:69` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0022` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:96` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0023` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:97` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0024` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:98` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0025` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:99` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0026` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:100` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0027` | `decode_cmp_forms` | `guests/x86/src/decode_alu_tests.rs:101` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0028` | `decode_group1_80` | `guests/x86/src/decode_alu_tests.rs:128` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0029` | `decode_group1_80` | `guests/x86/src/decode_alu_tests.rs:129` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0030` | `decode_group1_80` | `guests/x86/src/decode_alu_tests.rs:130` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0031` | `decode_group1_81` | `guests/x86/src/decode_alu_tests.rs:151` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0032` | `decode_group1_81` | `guests/x86/src/decode_alu_tests.rs:152` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0033` | `decode_group1_81` | `guests/x86/src/decode_alu_tests.rs:153` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0034` | `decode_group1_83` | `guests/x86/src/decode_alu_tests.rs:180` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0035` | `decode_group1_83` | `guests/x86/src/decode_alu_tests.rs:181` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0036` | `decode_group1_83` | `guests/x86/src/decode_alu_tests.rs:182` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0050` | `decode_opsize_resolution` | `guests/x86/src/decode_alu_tests.rs:204` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0054` | `decode_opsize_resolution` | `guests/x86/src/decode_alu_tests.rs:205` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0053` | `decode_imm32_stays_32_in_width64` | `guests/x86/src/decode_alu_tests.rs:221` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0052` | `decode_rex_register_extension` | `guests/x86/src/decode_alu_tests.rs:236` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0051` | `decode_rex_byte_register_decode` | `guests/x86/src/decode_alu_tests.rs:254` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0100` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:265` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0101` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:266` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0102` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:267` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0103` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:268` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0112` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:269` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0113` | `decode_or_forms` | `guests/x86/src/decode_alu_tests.rs:270` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0104` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:298` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0105` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:299` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0106` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:300` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0107` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:301` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0114` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:302` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0115` | `decode_and_forms` | `guests/x86/src/decode_alu_tests.rs:303` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0108` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:331` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0109` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:332` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0110` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:333` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0111` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:334` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0116` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:335` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0117` | `decode_xor_forms` | `guests/x86/src/decode_alu_tests.rs:336` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0118` | `decode_test_forms` | `guests/x86/src/decode_alu_tests.rs:364` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0119` | `decode_test_forms` | `guests/x86/src/decode_alu_tests.rs:365` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0120` | `decode_test_forms` | `guests/x86/src/decode_alu_tests.rs:366` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0121` | `decode_test_forms` | `guests/x86/src/decode_alu_tests.rs:367` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0122` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:390` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0123` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:391` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0124` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:392` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0125` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:393` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0126` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:394` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0127` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:395` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0128` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:396` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0129` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:397` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0130` | `decode_group1_logic_forms` | `guests/x86/src/decode_alu_tests.rs:398` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0131` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:436` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0132` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:437` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0133` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:438` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0134` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:439` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0135` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:440` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0136` | `decode_group3_forms` | `guests/x86/src/decode_alu_tests.rs:441` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0452` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:13` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0453` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:14` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0454` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0455` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0456` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0457` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0458` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0459` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0460` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0461` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0462` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:23` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0463` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:24` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0464` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:25` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0465` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:26` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0466` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:27` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0467` | `decode_cmovcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:28` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0468` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:59` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0469` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:60` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0470` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:61` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0471` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:62` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0472` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:63` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0473` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:64` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0474` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:65` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0475` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:66` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0476` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:67` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0477` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:68` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0478` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:69` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0479` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:70` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0480` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:71` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0481` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:72` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0482` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:73` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0483` | `decode_setcc_forms` | `guests/x86/src/decode_bitcond_tests.rs:74` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0484` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:104` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0485` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:105` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0486` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:106` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0487` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:107` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0488` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:108` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0489` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:109` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0490` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:110` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0491` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:111` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0492` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:112` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0493` | `decode_bit_test_and_scan_forms` | `guests/x86/src/decode_bitcond_tests.rs:113` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0248` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0249` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0250` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0251` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0252` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0253` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0254` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0255` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0256` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:23` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0257` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:24` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0258` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:25` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0259` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:26` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0260` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:27` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0261` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:28` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0262` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:29` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0263` | `decode_jcc_rel8_forms` | `guests/x86/src/decode_control_tests.rs:30` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0264` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:60` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0265` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:61` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0266` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:62` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0267` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:63` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0268` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:64` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0269` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:65` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0270` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:66` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0271` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:67` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0272` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:68` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0273` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:69` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0274` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:70` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0275` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:71` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0276` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:72` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0277` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:73` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0278` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:74` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0279` | `decode_jcc_rel32_forms` | `guests/x86/src/decode_control_tests.rs:75` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0280` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:105` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0281` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:106` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0282` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:107` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0283` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:108` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0284` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:109` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0285` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:110` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0286` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:111` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0287` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:112` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0288` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:113` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0289` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:114` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0290` | `decode_control_flow_fixed_forms` | `guests/x86/src/decode_control_tests.rs:115` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0291` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:146` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0292` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:147` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0293` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:148` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0294` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:149` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0295` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:150` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0296` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:151` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0297` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:152` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0298` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:153` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0299` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:154` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0300` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:155` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0301` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:156` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0302` | `decode_xchg_nop_xlat_forms` | `guests/x86/src/decode_control_tests.rs:157` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0323` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:183` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0324` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:184` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0325` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:185` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0326` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:186` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0327` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:187` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0328` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:188` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0329` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:189` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0330` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:190` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0331` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:191` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0332` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:192` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0333` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:193` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0334` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:194` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0335` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:195` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0336` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:196` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0337` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:197` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0338` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:198` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0339` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:199` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0340` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:200` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0341` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:201` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0342` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:202` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0343` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:203` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0344` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:204` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0345` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:205` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0346` | `decode_stack_operation_forms` | `guests/x86/src/decode_control_tests.rs:206` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0379` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0380` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0381` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0382` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0383` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0384` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0385` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0395` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0396` | `decode_flag_operation_forms` | `guests/x86/src/decode_flag_tests.rs:23` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0394` | `decode_lahf_sahf_feature_gate` | `guests/x86/src/decode_flag_tests.rs:45` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0403` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:13` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0404` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:14` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0405` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0406` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0428` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0429` | `decode_mov_modrm_forms` | `guests/x86/src/decode_mov_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0408` | `decode_mov_moffs_forms` | `guests/x86/src/decode_mov_tests.rs:44` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0409` | `decode_mov_moffs_forms` | `guests/x86/src/decode_mov_tests.rs:45` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0410` | `decode_mov_moffs_forms` | `guests/x86/src/decode_mov_tests.rs:46` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0411` | `decode_mov_moffs_forms` | `guests/x86/src/decode_mov_tests.rs:47` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0450` | `decode_mov_moffs_forms` | `guests/x86/src/decode_mov_tests.rs:48` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0412` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:73` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0413` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:74` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0414` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:75` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0415` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:76` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0416` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:77` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0417` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:78` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0418` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:79` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0419` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:80` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0420` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:81` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0421` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:82` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0422` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:83` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0423` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:84` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0424` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:85` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0425` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:86` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0426` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:87` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0427` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:88` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0436` | `decode_mov_opreg_immediate_forms` | `guests/x86/src/decode_mov_tests.rs:89` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0449` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:112` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0430` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:113` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0431` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:114` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0432` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:115` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0433` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:116` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0442` | `decode_extension_forms` | `guests/x86/src/decode_mov_tests.rs:117` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0407` | `decode_lea_memory_only` | `guests/x86/src/decode_mov_tests.rs:146` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0447` | `decode_lea_memory_only` | `guests/x86/src/decode_mov_tests.rs:147` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0221` | `decode_group3_f6_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0222` | `decode_group3_f6_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0223` | `decode_group3_f6_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0224` | `decode_group3_f6_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0225` | `decode_group3_f7_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:45` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0226` | `decode_group3_f7_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:46` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0227` | `decode_group3_f7_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:47` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0228` | `decode_group3_f7_muldiv_forms` | `guests/x86/src/decode_muldiv_tests.rs:48` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0229` | `decode_imul_gv_ev_form` | `guests/x86/src/decode_muldiv_tests.rs:75` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0230` | `decode_imul_gv_ev_ib_form` | `guests/x86/src/decode_muldiv_tests.rs:92` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0231` | `decode_imul_gv_ev_iz_form` | `guests/x86/src/decode_muldiv_tests.rs:109` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0232` | `decode_cbw_cwde_cdqe_form` | `guests/x86/src/decode_muldiv_tests.rs:132` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0233` | `decode_cwd_cdq_cqo_form` | `guests/x86/src/decode_muldiv_tests.rs:152` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0158` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0159` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0160` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0161` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0162` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0163` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0164` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0165` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0166` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:23` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0167` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:24` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0168` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:25` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0169` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:26` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0170` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:27` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0171` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:28` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0172` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:29` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0173` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:30` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0174` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:31` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0175` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:32` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0176` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:33` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0177` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:34` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0178` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:35` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0179` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:36` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0180` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:37` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0181` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:38` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0182` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:39` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0183` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:40` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0184` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:41` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0185` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:42` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0186` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:43` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0187` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:44` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0188` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:45` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0189` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:46` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0190` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:47` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0191` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:48` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0192` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:49` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0193` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:50` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0194` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:51` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0195` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:52` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0196` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:53` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0197` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:54` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0198` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:55` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0199` | `decode_group2_shift_rotate_forms` | `guests/x86/src/decode_shift_tests.rs:56` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0200` | `decode_shld_shrd_forms` | `guests/x86/src/decode_shift_tests.rs:261` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0201` | `decode_shld_shrd_forms` | `guests/x86/src/decode_shift_tests.rs:262` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0202` | `decode_shld_shrd_forms` | `guests/x86/src/decode_shift_tests.rs:263` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0203` | `decode_shld_shrd_forms` | `guests/x86/src/decode_shift_tests.rs:264` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0348` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:14` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0349` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:15` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0350` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:16` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0351` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:17` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0352` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:18` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0353` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:19` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0354` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:20` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0355` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:21` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0356` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:22` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0357` | `decode_string_operation_forms` | `guests/x86/src/decode_string_tests.rs:23` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0358` | `decode_string_prefix_widths` | `guests/x86/src/decode_string_tests.rs:47` | in=point out=full obs=direct oracle=spec | modes:64;widths:16,32,64 |
| `REQ-X86-0359` | `decode_string_prefix_widths` | `guests/x86/src/decode_string_tests.rs:48` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0378` | `decode_string_prefix_widths` | `guests/x86/src/decode_string_tests.rs:49` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0360` | `decode_string_address_size_prefix` | `guests/x86/src/decode_string_tests.rs:78` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0139` | `flags_shift` | `guests/x86/tests/bare_x86min/shift_bit.rs:10` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0140` | `flags_shift` | `guests/x86/tests/bare_x86min/shift_bit.rs:11` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0148` | `flags_shift` | `guests/x86/tests/bare_x86min/shift_bit.rs:12` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0149` | `flags_shift` | `guests/x86/tests/bare_x86min/shift_bit.rs:13` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0150` | `flags_shift` | `guests/x86/tests/bare_x86min/shift_bit.rs:14` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0146` | `shld_r64_cl_shifts` | `guests/x86/tests/bare_x86min/shift_bit.rs:139` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0147` | `shrd_r64_cl_shifts` | `guests/x86/tests/bare_x86min/shift_bit.rs:156` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0137` | `sar_rm_cl_basic_and_mask` | `guests/x86/tests/bare_x86min/shift_bit.rs:219` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0141` | `sar_rm_cl_basic_and_mask` | `guests/x86/tests/bare_x86min/shift_bit.rs:220` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0137` | `sar_rm64_cl_basic_and_mask` | `guests/x86/tests/bare_x86min/shift_bit.rs:236` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0141` | `sar_rm64_cl_basic_and_mask` | `guests/x86/tests/bare_x86min/shift_bit.rs:237` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0143` | `ror_rm32_basic` | `guests/x86/tests/bare_x86min/shift_bit.rs:269` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0153` | `ror_rm32_basic` | `guests/x86/tests/bare_x86min/shift_bit.rs:270` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0142` | `rol_rm32_by1_basic` | `guests/x86/tests/bare_x86min/shift_bit.rs:281` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0152` | `rol_rm32_by1_basic` | `guests/x86/tests/bare_x86min/shift_bit.rs:282` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0139` | `shl_rm32_cl_basic` | `guests/x86/tests/bare_x86min/shift_bit.rs:335` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0138` | `shld_count_mask_32_and_64` | `guests/x86/tests/bare_x86min/shift_bit.rs:474` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32,64 |
| `REQ-X86-0146` | `shld_count_mask_32_and_64` | `guests/x86/tests/bare_x86min/shift_bit.rs:475` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32,64 |
| `REQ-X86-0501` | `run_bt_r32_rm_rexr` | `guests/x86/tests/bare_x86run/bit_atomic.rs:443` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0500` | `run_bts_r64_imm` | `guests/x86/tests/bare_x86run/bit_atomic.rs:496` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0503` | `run_bts_r64_imm` | `guests/x86/tests/bare_x86run/bit_atomic.rs:497` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0241` | `run_xchg_r8_swaps_bytes` | `guests/x86/tests/bare_x86run/bit_atomic.rs:732` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0245` | `run_xchg_r8_swaps_bytes` | `guests/x86/tests/bare_x86run/bit_atomic.rs:733` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0144` | `run_rcl_rm32_by1_through_cf` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1277` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0154` | `run_rcl_rm32_by1_through_cf` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1278` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0145` | `run_rcr_rm32_by1_through_cf` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1299` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0155` | `run_rcr_rm32_by1_through_cf` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1300` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0151` | `run_sar_rm32_by1_flags` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1321` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0156` | `run_shxd_one_bit_flags_sign_change` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1345` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0157` | `run_shxd_one_bit_flags_sign_change` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1346` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0502` | `run_bt_memory_negative_register_offset` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1377` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0504` | `run_bt_memory_negative_register_offset` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1378` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0509` | `run_bt_memory_negative_register_offset` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1379` | in=point out=full obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0503` | `run_bt_imm_modulo_width` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1405` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0505` | `run_bsf_bsr_nonzero_64mode` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1424` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0506` | `run_bsf_bsr_nonzero_64mode` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1425` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0507` | `run_bsf_zero_keeps_low_destination_64mode` | `guests/x86/tests/bare_x86run/bit_atomic.rs:1453` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0234` | `run_signed_branch` | `guests/x86/tests/bare_x86run/control_flow.rs:61` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0240` | `run_signed_branch` | `guests/x86/tests/bare_x86run/control_flow.rs:62` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0247` | `run_signed_branch` | `guests/x86/tests/bare_x86run/control_flow.rs:63` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0494` | `run_cmovne_r64_sibd` | `guests/x86/tests/bare_x86run/control_flow.rs:213` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0243` | `run_nopl_mem8` | `guests/x86/tests/bare_x86run/control_flow.rs:239` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0245` | `run_nopl_mem8` | `guests/x86/tests/bare_x86run/control_flow.rs:240` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0497` | `run_sete_m8_mem32` | `guests/x86/tests/bare_x86run/control_flow.rs:262` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0236` | `run_call_r_sibabs` | `guests/x86/tests/bare_x86run/control_flow.rs:466` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0240` | `run_call_r_sibabs` | `guests/x86/tests/bare_x86run/control_flow.rs:467` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0247` | `run_call_r_sibabs` | `guests/x86/tests/bare_x86run/control_flow.rs:468` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0235` | `run_jmp_r_sib` | `guests/x86/tests/bare_x86run/control_flow.rs:499` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0240` | `run_jmp_r_sib` | `guests/x86/tests/bare_x86run/control_flow.rs:500` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0247` | `run_jmp_r_sib` | `guests/x86/tests/bare_x86run/control_flow.rs:501` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0238` | `run_loop_and_jcxz` | `guests/x86/tests/bare_x86run/control_flow.rs:1090` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0239` | `run_loop_and_jcxz` | `guests/x86/tests/bare_x86run/control_flow.rs:1091` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0240` | `run_loop_and_jcxz` | `guests/x86/tests/bare_x86run/control_flow.rs:1092` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0246` | `run_loop_and_jcxz` | `guests/x86/tests/bare_x86run/control_flow.rs:1093` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0238` | `run_loop_asize32_zero_extends_count64` | `guests/x86/tests/bare_x86run/control_flow.rs:1167` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0246` | `run_loop_asize32_zero_extends_count64` | `guests/x86/tests/bare_x86run/control_flow.rs:1168` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0236` | `run_call_rel_and_ret_iw64` | `guests/x86/tests/bare_x86run/control_flow.rs:1190` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0237` | `run_call_rel_and_ret_iw64` | `guests/x86/tests/bare_x86run/control_flow.rs:1191` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0241` | `run_nop90_and_xchg_accumulator_rexb` | `guests/x86/tests/bare_x86run/control_flow.rs:1228` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0242` | `run_nop90_and_xchg_accumulator_rexb` | `guests/x86/tests/bare_x86run/control_flow.rs:1229` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0243` | `run_nop90_and_xchg_accumulator_rexb` | `guests/x86/tests/bare_x86run/control_flow.rs:1230` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0494` | `run_cmov_false_upper32_zero_flags_unchanged` | `guests/x86/tests/bare_x86run/control_flow.rs:1256` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0496` | `run_cmov_false_upper32_zero_flags_unchanged` | `guests/x86/tests/bare_x86run/control_flow.rs:1257` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0498` | `run_cmov_false_upper32_zero_flags_unchanged` | `guests/x86/tests/bare_x86run/control_flow.rs:1258` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0495` | `run_cmov_false_memory_source_is_read` | `guests/x86/tests/bare_x86run/control_flow.rs:1283` | in=point out=full obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0497` | `run_setcc_byte_and_flags_unchanged` | `guests/x86/tests/bare_x86run/control_flow.rs:1305` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0498` | `run_setcc_byte_and_flags_unchanged` | `guests/x86/tests/bare_x86run/control_flow.rs:1306` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0386` | `run_carry_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:40` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0387` | `run_carry_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:41` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0400` | `run_carry_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:42` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0388` | `run_direction_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:61` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0389` | `run_direction_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:62` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0401` | `run_direction_flag_operations` | `guests/x86/tests/bare_x86run/flag_ops.rs:63` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0397` | `run_cli_sti_update_if_when_iopl_allows` | `guests/x86/tests/bare_x86run/flag_ops.rs:72` | in=point out=full obs=direct oracle=spec | modes:64;privilege:cpl3 |
| `REQ-X86-0398` | `run_cli_sti_update_if_when_iopl_allows` | `guests/x86/tests/bare_x86run/flag_ops.rs:73` | in=point out=full obs=direct oracle=spec | modes:64;privilege:cpl3 |
| `REQ-X86-0390` | `run_lahf_loads_status_byte_with_fixed_bits` | `guests/x86/tests/bare_x86run/flag_ops.rs:82` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0391` | `run_lahf_loads_status_byte_with_fixed_bits` | `guests/x86/tests/bare_x86run/flag_ops.rs:83` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0392` | `run_sahf_restores_af_and_forces_reserved_low_bits` | `guests/x86/tests/bare_x86run/flag_ops.rs:93` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0393` | `run_sahf_restores_af_and_forces_reserved_low_bits` | `guests/x86/tests/bare_x86run/flag_ops.rs:94` | in=point out=full obs=direct oracle=spec | modes:64;extensions:lahf-sahf-64 |
| `REQ-X86-0001` | `run_add_and_exit` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:11` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0002` | `run_sub_r_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:38` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0001` | `run_add_r_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:65` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0060` | `run_add_r_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:66` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0013` | `run_add_r_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:67` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:93` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0060` | `run_add_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:94` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0013` | `run_add_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:95` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0041` | `run_add_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:96` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_m32_r32_mem8` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:123` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0017` | `run_sub_m32_r32_mem8` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:124` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_m16_imm_sib` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:206` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0062` | `run_add_m16_imm_sib` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:207` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0034` | `run_add_m16_imm_sib` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:208` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_rm_imm8_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:250` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0060` | `run_add_rm_imm8_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:251` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0034` | `run_add_rm_imm8_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:252` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0041` | `run_sub_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:292` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_r_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:293` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0002` | `run_sub_byte_rdi_rax_cl` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:351` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0005` | `run_sub_byte_rdi_rax_cl` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:352` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0016` | `run_sub_byte_rdi_rax_cl` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:353` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:407` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0040` | `run_sub_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:408` | in=point out=full obs=direct oracle=spec | — |
| `REQ-X86-0016` | `run_sub_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:409` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_r16_memnd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:434` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0004` | `run_add_r16_memnd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:435` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0064` | `run_add_r16_memnd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:436` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0013` | `run_add_r16_memnd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:437` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_m16_r16_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:520` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0004` | `run_add_m16_r16_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:521` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0062` | `run_add_m16_r16_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:522` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0052` | `run_add_m16_r16_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:523` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0011` | `run_add_m16_r16_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:524` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_addq_rbx_disp8_imm32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:575` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0004` | `run_addq_rbx_disp8_imm32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:576` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0031` | `run_addq_rbx_disp8_imm32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:577` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_rm64_imm_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:627` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0004` | `run_add_rm64_imm_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:628` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0031` | `run_add_rm64_imm_sibd` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:629` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:750` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0005` | `run_sub_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:751` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0019` | `run_sub_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:752` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_rm_imm8_rip` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:846` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0061` | `run_sub_rm_imm8_rip` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:847` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0042` | `run_sub_rm_imm8_rip` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:848` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0035` | `run_sub_rm_imm8_rip` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:849` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_rm_imm8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1057` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0035` | `run_sub_rm_imm8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1058` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0041` | `run_add_m64_r64_sib_scaled` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1097` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0001` | `run_add_m64_r64_sib_scaled` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1098` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0002` | `run_sub_rm8_imm80_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1153` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0005` | `run_sub_rm8_imm80_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1154` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0029` | `run_sub_rm8_imm80_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1155` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0002` | `run_sub_rm32_imm81_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1195` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0005` | `run_sub_rm32_imm81_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1196` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0032` | `run_sub_rm32_imm81_mem` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1197` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0063` | `run_add_eax_zero_extends` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1240` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0051` | `run_rex_byte_register_spl` | `guests/x86/tests/bare_x86run/integer_add_sub.rs:1265` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0087` | `run_and_imm8_rip` | `guests/x86/tests/bare_x86run/integer_and.rs:11` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0130` | `run_and_imm8_rip` | `guests/x86/tests/bare_x86run/integer_and.rs:12` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_imm32_rip` | `guests/x86/tests/bare_x86run/integer_and.rs:53` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0126` | `run_and_imm32_rip` | `guests/x86/tests/bare_x86run/integer_and.rs:54` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_r8_m8_mem32` | `guests/x86/tests/bare_x86run/integer_and.rs:95` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0106` | `run_and_r8_m8_mem32` | `guests/x86/tests/bare_x86run/integer_and.rs:96` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm8_imm_mem8` | `guests/x86/tests/bare_x86run/integer_and.rs:122` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0123` | `run_and_rm8_imm_mem8` | `guests/x86/tests/bare_x86run/integer_and.rs:123` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm8_imm_sibd` | `guests/x86/tests/bare_x86run/integer_and.rs:160` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0123` | `run_and_rm8_imm_sibd` | `guests/x86/tests/bare_x86run/integer_and.rs:161` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_m8_r8_rex` | `guests/x86/tests/bare_x86run/integer_and.rs:199` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0104` | `run_and_m8_r8_rex` | `guests/x86/tests/bare_x86run/integer_and.rs:200` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm_imm8_sibd` | `guests/x86/tests/bare_x86run/integer_and.rs:224` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0130` | `run_and_rm_imm8_sibd` | `guests/x86/tests/bare_x86run/integer_and.rs:225` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm_imm8_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_and.rs:265` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0130` | `run_and_rm_imm8_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_and.rs:266` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm_imm8_sib` | `guests/x86/tests/bare_x86run/integer_and.rs:307` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0130` | `run_and_rm_imm8_sib` | `guests/x86/tests/bare_x86run/integer_and.rs:308` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm_imm8_sib_indexed_rexx` | `guests/x86/tests/bare_x86run/integer_and.rs:348` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0130` | `run_and_rm_imm8_sib_indexed_rexx` | `guests/x86/tests/bare_x86run/integer_and.rs:349` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm8_imm_sibd32_rsp` | `guests/x86/tests/bare_x86run/integer_and.rs:394` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0123` | `run_and_rm8_imm_sibd32_rsp` | `guests/x86/tests/bare_x86run/integer_and.rs:395` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_m8_r8_mem8` | `guests/x86/tests/bare_x86run/integer_and.rs:432` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0104` | `run_and_m8_r8_mem8` | `guests/x86/tests/bare_x86run/integer_and.rs:433` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_m64_r64_memnd` | `guests/x86/tests/bare_x86run/integer_and.rs:471` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0093` | `run_and_m64_r64_memnd` | `guests/x86/tests/bare_x86run/integer_and.rs:472` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0105` | `run_and_m64_r64_memnd` | `guests/x86/tests/bare_x86run/integer_and.rs:473` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_m32_r32_sib` | `guests/x86/tests/bare_x86run/integer_and.rs:519` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0093` | `run_and_m32_r32_sib` | `guests/x86/tests/bare_x86run/integer_and.rs:520` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0105` | `run_and_m32_r32_sib` | `guests/x86/tests/bare_x86run/integer_and.rs:521` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_ax_r12_scale_disp32` | `guests/x86/tests/bare_x86run/integer_and.rs:567` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0093` | `run_and_ax_r12_scale_disp32` | `guests/x86/tests/bare_x86run/integer_and.rs:568` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0107` | `run_and_ax_r12_scale_disp32` | `guests/x86/tests/bare_x86run/integer_and.rs:569` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm32_imm_rbx` | `guests/x86/tests/bare_x86run/integer_and.rs:615` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0093` | `run_and_rm32_imm_rbx` | `guests/x86/tests/bare_x86run/integer_and.rs:616` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0126` | `run_and_rm32_imm_rbx` | `guests/x86/tests/bare_x86run/integer_and.rs:617` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_and.rs:660` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0093` | `run_and_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_and.rs:661` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0126` | `run_and_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_and.rs:662` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm16_imm_memnd` | `guests/x86/tests/bare_x86run/integer_and.rs:704` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0126` | `run_and_rm16_imm_memnd` | `guests/x86/tests/bare_x86run/integer_and.rs:705` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_rm16_imm` | `guests/x86/tests/bare_x86run/integer_and.rs:745` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0126` | `run_and_rm16_imm` | `guests/x86/tests/bare_x86run/integer_and.rs:746` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_ax_imm16` | `guests/x86/tests/bare_x86run/integer_and.rs:769` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0115` | `run_and_ax_imm16` | `guests/x86/tests/bare_x86run/integer_and.rs:770` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_r13b_mem32_rexr` | `guests/x86/tests/bare_x86run/integer_and.rs:807` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0093` | `run_and_r13b_mem32_rexr` | `guests/x86/tests/bare_x86run/integer_and.rs:808` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0106` | `run_and_r13b_mem32_rexr` | `guests/x86/tests/bare_x86run/integer_and.rs:809` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_andw_sibd_zeroes` | `guests/x86/tests/bare_x86run/integer_and.rs:843` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0130` | `run_andw_sibd_zeroes` | `guests/x86/tests/bare_x86run/integer_and.rs:844` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0087` | `run_and_r_sibd_edi` | `guests/x86/tests/bare_x86run/integer_and.rs:885` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0093` | `run_and_r_sibd_edi` | `guests/x86/tests/bare_x86run/integer_and.rs:886` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0107` | `run_and_r_sibd_edi` | `guests/x86/tests/bare_x86run/integer_and.rs:887` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_m16_imm_rip` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:39` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0134` | `run_test_m16_imm_rip` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:40` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_r_mem8` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:174` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0119` | `run_test_r_mem8` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:175` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_rm32_memnd` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:203` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_rm32_memnd` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:204` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0119` | `run_test_rm32_memnd` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:205` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_m8_r8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:236` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0096` | `run_test_m8_r8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:237` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0118` | `run_test_m8_r8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:238` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_m8_imm_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:277` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0096` | `run_test_m8_imm_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:278` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0131` | `run_test_m8_imm_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:279` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_r_sibd_no_index` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:601` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_r_sibd_no_index` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:602` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0119` | `run_test_r_sibd_no_index` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:603` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_r_sibd32_rex` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:634` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0096` | `run_test_r_sibd32_rex` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:635` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0119` | `run_test_r_sibd32_rex` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:636` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_dword_rbx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:833` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_dword_rbx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:834` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0119` | `run_test_dword_rbx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:835` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:887` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:888` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0062` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:889` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0036` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:890` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_r14w_imm` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1034` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0096` | `run_test_r14w_imm` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1035` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0134` | `run_test_r14w_imm` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1036` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_m8_imm_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1099` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0096` | `run_test_m8_imm_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1100` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0131` | `run_test_m8_imm_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1101` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1271` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1272` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0036` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1273` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_ax_imm16` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1298` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0027` | `run_cmp_ax_imm16` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1299` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_testw_memnd` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1354` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0134` | `run_testw_memnd` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1355` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0042` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1382` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1383` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0052` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1384` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0022` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1385` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1478` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0052` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1479` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0025` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1480` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_m16_imm_mem8` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1520` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0134` | `run_test_m16_imm_mem8` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1521` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_rax_imm32_sign_extends` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1547` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0121` | `run_test_rax_imm32_sign_extends` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1548` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_rm32_imm_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1598` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_rm32_imm_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1599` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0134` | `run_test_rm32_imm_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1600` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0090` | `run_test_r32_sib_r14` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1650` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_r32_sib_r14` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1651` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0119` | `run_test_r32_sib_r14` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1652` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1677` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0052` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1678` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0033` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1679` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1728` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1729` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0023` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1730` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0093` | `run_and_clears_cf_of` | `guests/x86/tests/bare_x86run/integer_logic_flags.rs:20` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0094` | `run_or_clears_cf_of` | `guests/x86/tests/bare_x86run/integer_logic_flags.rs:46` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0095` | `run_xor_clears_cf_of` | `guests/x86/tests/bare_x86run/integer_logic_flags.rs:72` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0090` | `run_test_non_destructive_and_flags` | `guests/x86/tests/bare_x86run/integer_logic_flags.rs:96` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0096` | `run_test_non_destructive_and_flags` | `guests/x86/tests/bare_x86run/integer_logic_flags.rs:97` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0434` | `run_mov_imm64_and_c7_signext64` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1763` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0435` | `run_mov_imm64_and_c7_signext64` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1764` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0437` | `run_mov_imm64_and_c7_signext64` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1765` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0439` | `run_mov_moffs64_load_store` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1794` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0440` | `run_mov_extension_kernels` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1822` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0441` | `run_mov_extension_kernels` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1823` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0442` | `run_mov_extension_kernels` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1824` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0443` | `run_mov_extension_kernels` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1825` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0451` | `run_mov_extension_kernels` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1826` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0451` | `run_movsxd_o16_memory_source_reads_word` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1866` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0445` | `run_lea_address_size32_zero_extension` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1902` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0446` | `run_lea_address_size32_zero_extension` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1903` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0448` | `run_mov_extension_lea_flags_unchanged` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1935` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0447` | `run_lea_register_direct_is_invalid` | `guests/x86/tests/bare_x86run/integer_mov_ea.rs:1963` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0208` | `run_div_exit_quotient` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:11` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0205` | `run_imul_rm64` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:41` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0207` | `run_imul_r64_imm_sib` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:76` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0214` | `run_imul_r64_imm_sib` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:77` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0208` | `run_div_dl` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:108` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0207` | `run_imul_eax_rip_imm32` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:133` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0207` | `run_imul_r64_imm_sibd` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:310` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0210` | `run_cdqe_sign_extend` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:366` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0211` | `run_cdq_sign_extend` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:391` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0211` | `run_cqo_sign_extend` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:415` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0208` | `run_div_rm32_mem8_quotient_remainder` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:443` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0206` | `run_imul_r_sibd` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:522` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0206` | `run_imul_three_and_two` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:553` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0207` | `run_imul_three_and_two` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:554` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0204` | `run_mul_cl_r8` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:571` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0212` | `run_mul_cl_r8` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:572` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0205` | `run_imul_cl_r8` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:600` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0213` | `run_imul_cl_r8` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:601` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0204` | `run_mul_ecx_map` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:628` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0212` | `run_mul_ecx_map` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:629` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0204` | `run_mul_rcx_map` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:657` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0212` | `run_mul_rcx_map` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:658` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0205` | `run_imul_rcx_neg` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:686` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0213` | `run_imul_rcx_neg` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:687` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0208` | `run_div_cl_map` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:725` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0218` | `run_div_cl_zero` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:748` | in=point out=full obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0209` | `run_idiv_ecx_neg` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:776` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0219` | `run_idiv_ecx_overflow` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:801` | in=point out=full obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0218` | `run_div_zero_leaves_dividend_unwritten` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:830` | in=point out=full obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0220` | `run_div_zero_leaves_dividend_unwritten` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:831` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0219` | `run_idiv64_overflow_leaves_dividend_unwritten` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:863` | in=point out=full obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0220` | `run_idiv64_overflow_leaves_dividend_unwritten` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:864` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0216` | `run_cwde_cdq_preserve_flags` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:906` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0217` | `run_cwde_cdq_preserve_flags` | `guests/x86/tests/bare_x86run/integer_mul_div_ext.rs:907` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0091` | `run_not_rm32_flags_untouched` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:13` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0098` | `run_not_rm32_flags_untouched` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:14` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0135` | `run_not_rm32_flags_untouched` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:15` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0091` | `run_not_rm8_mem` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:44` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0098` | `run_not_rm8_mem` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:45` | in=point out=full obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0132` | `run_not_rm8_mem` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:46` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0092` | `run_neg_nonzero_sets_cf` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:88` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0097` | `run_neg_nonzero_sets_cf` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:89` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0136` | `run_neg_nonzero_sets_cf` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:90` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0092` | `run_neg_zero_clears_cf` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:119` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0097` | `run_neg_zero_clears_cf` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:120` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0092` | `run_neg_rm8_min` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:147` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0097` | `run_neg_rm8_min` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:148` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0133` | `run_neg_rm8_min` | `guests/x86/tests/bare_x86run/integer_not_neg.rs:149` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m32_r32_sibd32` | `guests/x86/tests/bare_x86run/integer_or.rs:11` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0101` | `run_or_m32_r32_sibd32` | `guests/x86/tests/bare_x86run/integer_or.rs:12` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm32_imm_memnd` | `guests/x86/tests/bare_x86run/integer_or.rs:55` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0125` | `run_or_rm32_imm_memnd` | `guests/x86/tests/bare_x86run/integer_or.rs:56` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_al_imm` | `guests/x86/tests/bare_x86run/integer_or.rs:97` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0112` | `run_or_al_imm` | `guests/x86/tests/bare_x86run/integer_or.rs:98` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_or.rs:121` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0100` | `run_or_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_or.rs:122` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm8_imm_mem8` | `guests/x86/tests/bare_x86run/integer_or.rs:146` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0122` | `run_or_rm8_imm_mem8` | `guests/x86/tests/bare_x86run/integer_or.rs:147` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r_sib_no_index` | `guests/x86/tests/bare_x86run/integer_or.rs:184` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0103` | `run_or_r_sib_no_index` | `guests/x86/tests/bare_x86run/integer_or.rs:185` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm_imm8_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_or.rs:227` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0128` | `run_or_rm_imm8_sibd_indexed` | `guests/x86/tests/bare_x86run/integer_or.rs:228` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m32_r32_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:269` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0101` | `run_or_m32_r32_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:270` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm8_imm_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:316` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_rm8_imm_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:317` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0122` | `run_or_rm8_imm_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:318` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r8_m8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:358` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_r8_m8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:359` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0102` | `run_or_r8_m8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:360` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r8_m8_rip` | `guests/x86/tests/bare_x86run/integer_or.rs:389` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_r8_m8_rip` | `guests/x86/tests/bare_x86run/integer_or.rs:390` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0102` | `run_or_r8_m8_rip` | `guests/x86/tests/bare_x86run/integer_or.rs:391` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r8_r8` | `guests/x86/tests/bare_x86run/integer_or.rs:419` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0102` | `run_or_r8_r8` | `guests/x86/tests/bare_x86run/integer_or.rs:420` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_byte_rip_al` | `guests/x86/tests/bare_x86run/integer_or.rs:458` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_byte_rip_al` | `guests/x86/tests/bare_x86run/integer_or.rs:459` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0100` | `run_or_byte_rip_al` | `guests/x86/tests/bare_x86run/integer_or.rs:460` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m64_r64_sibabs` | `guests/x86/tests/bare_x86run/integer_or.rs:508` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0094` | `run_or_m64_r64_sibabs` | `guests/x86/tests/bare_x86run/integer_or.rs:509` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0101` | `run_or_m64_r64_sibabs` | `guests/x86/tests/bare_x86run/integer_or.rs:510` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_or.rs:553` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0094` | `run_or_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_or.rs:554` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0103` | `run_or_r64_sibd32` | `guests/x86/tests/bare_x86run/integer_or.rs:555` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_al_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:588` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_al_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:589` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0102` | `run_or_al_rsp_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:590` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_sil_rcx_disp8` | `guests/x86/tests/bare_x86run/integer_or.rs:642` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_sil_rcx_disp8` | `guests/x86/tests/bare_x86run/integer_or.rs:643` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0102` | `run_or_sil_rcx_disp8` | `guests/x86/tests/bare_x86run/integer_or.rs:644` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r11d_rdx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:686` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0094` | `run_or_r11d_rdx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:687` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0103` | `run_or_r11d_rdx_scale_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:688` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m8_al_rbx` | `guests/x86/tests/bare_x86run/integer_or.rs:736` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_m8_al_rbx` | `guests/x86/tests/bare_x86run/integer_or.rs:737` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0100` | `run_or_m8_al_rbx` | `guests/x86/tests/bare_x86run/integer_or.rs:738` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_or.rs:779` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0094` | `run_or_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_or.rs:780` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0125` | `run_or_rm32_imm_rsp` | `guests/x86/tests/bare_x86run/integer_or.rs:781` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_orb_mem32_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:823` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0122` | `run_orb_mem32_disp32` | `guests/x86/tests/bare_x86run/integer_or.rs:824` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm8_imm_reg_direct` | `guests/x86/tests/bare_x86run/integer_or.rs:864` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0122` | `run_or_rm8_imm_reg_direct` | `guests/x86/tests/bare_x86run/integer_or.rs:865` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm32_imm_mem8_ors` | `guests/x86/tests/bare_x86run/integer_or.rs:889` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0125` | `run_or_rm32_imm_mem8_ors` | `guests/x86/tests/bare_x86run/integer_or.rs:890` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m64_r64_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:934` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0101` | `run_or_m64_r64_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:935` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_r32_sibd_r12` | `guests/x86/tests/bare_x86run/integer_or.rs:974` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0103` | `run_or_r32_sibd_r12` | `guests/x86/tests/bare_x86run/integer_or.rs:975` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m8_r8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:1000` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0094` | `run_or_m8_r8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:1001` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0100` | `run_or_m8_r8_sibd` | `guests/x86/tests/bare_x86run/integer_or.rs:1002` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm32_imm_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1039` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0094` | `run_or_rm32_imm_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1040` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0125` | `run_or_rm32_imm_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1041` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_rm32_imm8_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1083` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0094` | `run_or_rm32_imm8_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1084` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0128` | `run_or_rm32_imm8_sib` | `guests/x86/tests/bare_x86run/integer_or.rs:1085` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_m32_r32_sib_no_index_r12` | `guests/x86/tests/bare_x86run/integer_or.rs:1124` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0101` | `run_or_m32_r32_sib_no_index_r12` | `guests/x86/tests/bare_x86run/integer_or.rs:1125` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0088` | `run_or_ax_imm16_keeps_high` | `guests/x86/tests/bare_x86run/integer_or.rs:1167` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0113` | `run_or_ax_imm16_keeps_high` | `guests/x86/tests/bare_x86run/integer_or.rs:1168` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_r8_m8_memnd` | `guests/x86/tests/bare_x86run/integer_xor.rs:11` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0095` | `run_xor_r8_m8_memnd` | `guests/x86/tests/bare_x86run/integer_xor.rs:12` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0110` | `run_xor_r8_m8_memnd` | `guests/x86/tests/bare_x86run/integer_xor.rs:13` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_xor.rs:41` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0108` | `run_xor_m8_r8_reg_direct` | `guests/x86/tests/bare_x86run/integer_xor.rs:42` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rsp_disp8_ecx` | `guests/x86/tests/bare_x86run/integer_xor.rs:65` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0095` | `run_xor_rsp_disp8_ecx` | `guests/x86/tests/bare_x86run/integer_xor.rs:66` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0109` | `run_xor_rsp_disp8_ecx` | `guests/x86/tests/bare_x86run/integer_xor.rs:67` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rm8_imm_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:112` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0095` | `run_xor_rm8_imm_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:113` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0124` | `run_xor_rm8_imm_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:114` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_m64_rcx_rdx_disp32` | `guests/x86/tests/bare_x86run/integer_xor.rs:155` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0095` | `run_xor_m64_rcx_rdx_disp32` | `guests/x86/tests/bare_x86run/integer_xor.rs:156` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0109` | `run_xor_m64_rcx_rdx_disp32` | `guests/x86/tests/bare_x86run/integer_xor.rs:157` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_m64_rcx_rdx_disp8` | `guests/x86/tests/bare_x86run/integer_xor.rs:207` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0095` | `run_xor_m64_rcx_rdx_disp8` | `guests/x86/tests/bare_x86run/integer_xor.rs:208` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0109` | `run_xor_m64_rcx_rdx_disp8` | `guests/x86/tests/bare_x86run/integer_xor.rs:209` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_m64_rcx_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:256` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0095` | `run_xor_m64_rcx_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:257` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0109` | `run_xor_m64_rcx_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:258` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_m8_r9_rdi_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:305` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0095` | `run_xor_m8_r9_rdi_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:306` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0108` | `run_xor_m8_r9_rdi_rdx` | `guests/x86/tests/bare_x86run/integer_xor.rs:307` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rm8_imm_rdi_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:352` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0095` | `run_xor_rm8_imm_rdi_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:353` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0124` | `run_xor_rm8_imm_rdi_rax` | `guests/x86/tests/bare_x86run/integer_xor.rs:354` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_r13w_self` | `guests/x86/tests/bare_x86run/integer_xor.rs:394` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0095` | `run_xor_r13w_self` | `guests/x86/tests/bare_x86run/integer_xor.rs:395` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:16 |
| `REQ-X86-0109` | `run_xor_r13w_self` | `guests/x86/tests/bare_x86run/integer_xor.rs:396` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rm8_imm_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:420` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0095` | `run_xor_rm8_imm_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:421` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:8 |
| `REQ-X86-0124` | `run_xor_rm8_imm_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:422` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rm32_imm_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:461` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:32 |
| `REQ-X86-0127` | `run_xor_rm32_imm_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:462` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0089` | `run_xor_rm_imm8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:502` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0095` | `run_xor_rm_imm8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:503` | in=point out=partial obs=indirect oracle=spec | modes:64;widths:64 |
| `REQ-X86-0130` | `run_xor_rm_imm8_sibd_rsp` | `guests/x86/tests/bare_x86run/integer_xor.rs:504` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0375` | `run_rep_stosb_zero_count` | `guests/x86/tests/bare_x86run/string_stack.rs:83` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0244` | `run_xlat` | `guests/x86/tests/bare_x86run/string_stack.rs:381` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0245` | `run_xlat` | `guests/x86/tests/bare_x86run/string_stack.rs:382` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0246` | `run_xlat` | `guests/x86/tests/bare_x86run/string_stack.rs:383` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0363` | `run_rep_movsb64` | `guests/x86/tests/bare_x86run/string_stack.rs:406` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0368` | `run_rep_movsb64` | `guests/x86/tests/bare_x86run/string_stack.rs:407` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0369` | `run_rep_movsb64` | `guests/x86/tests/bare_x86run/string_stack.rs:408` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0372` | `run_rep_movsb64` | `guests/x86/tests/bare_x86run/string_stack.rs:409` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0376` | `run_rep_movsb64` | `guests/x86/tests/bare_x86run/string_stack.rs:410` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0364` | `run_rep_stosb64` | `guests/x86/tests/bare_x86run/string_stack.rs:449` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0368` | `run_rep_stosb64` | `guests/x86/tests/bare_x86run/string_stack.rs:450` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0372` | `run_rep_stosb64` | `guests/x86/tests/bare_x86run/string_stack.rs:451` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0366` | `run_repe_cmpsb` | `guests/x86/tests/bare_x86run/string_stack.rs:476` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0370` | `run_repe_cmpsb` | `guests/x86/tests/bare_x86run/string_stack.rs:477` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0373` | `run_repe_cmpsb` | `guests/x86/tests/bare_x86run/string_stack.rs:478` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0376` | `run_repe_cmpsb` | `guests/x86/tests/bare_x86run/string_stack.rs:479` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0367` | `run_repne_scasb` | `guests/x86/tests/bare_x86run/string_stack.rs:511` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0371` | `run_repne_scasb` | `guests/x86/tests/bare_x86run/string_stack.rs:512` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0374` | `run_repne_scasb` | `guests/x86/tests/bare_x86run/string_stack.rs:513` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0363` | `run_movs_lods_scas_single` | `guests/x86/tests/bare_x86run/string_stack.rs:539` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0365` | `run_movs_lods_scas_single` | `guests/x86/tests/bare_x86run/string_stack.rs:540` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0368` | `run_movs_lods_scas_single` | `guests/x86/tests/bare_x86run/string_stack.rs:541` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0360` | `run_rep_movsb_a32_zero_extends_pointers_and_count` | `guests/x86/tests/bare_x86run/string_stack.rs:576` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0361` | `run_rep_movsb_a32_zero_extends_pointers_and_count` | `guests/x86/tests/bare_x86run/string_stack.rs:577` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0372` | `run_rep_movsb_a32_zero_extends_pointers_and_count` | `guests/x86/tests/bare_x86run/string_stack.rs:578` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0358` | `run_stosq_rexw` | `guests/x86/tests/bare_x86run/string_stack.rs:608` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0364` | `run_stosq_rexw` | `guests/x86/tests/bare_x86run/string_stack.rs:609` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0368` | `run_stosq_rexw` | `guests/x86/tests/bare_x86run/string_stack.rs:610` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0365` | `run_lodsd_zero_extends_rax` | `guests/x86/tests/bare_x86run/string_stack.rs:634` | in=point out=partial obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0366` | `run_cmpsb_direction_and_df_down` | `guests/x86/tests/bare_x86run/string_stack.rs:658` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0368` | `run_cmpsb_direction_and_df_down` | `guests/x86/tests/bare_x86run/string_stack.rs:659` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0370` | `run_cmpsb_direction_and_df_down` | `guests/x86/tests/bare_x86run/string_stack.rs:660` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0303` | `run_push_imm32_sign_extends64` | `guests/x86/tests/bare_x86run/string_stack.rs:709` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0304` | `run_push_imm32_sign_extends64` | `guests/x86/tests/bare_x86run/string_stack.rs:710` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0308` | `run_push_imm32_sign_extends64` | `guests/x86/tests/bare_x86run/string_stack.rs:711` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0307` | `run_push_imm8_sign_extends64` | `guests/x86/tests/bare_x86run/string_stack.rs:725` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0303` | `run_push_66_and_rexw_widths` | `guests/x86/tests/bare_x86run/string_stack.rs:735` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0303` | `run_push_66_and_rexw_widths` | `guests/x86/tests/bare_x86run/string_stack.rs:736` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0305` | `run_push_pop_rsp_ordering` | `guests/x86/tests/bare_x86run/string_stack.rs:756` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0347` | `run_push_pop_rsp_ordering` | `guests/x86/tests/bare_x86run/string_stack.rs:757` | in=point out=full obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0312` | `run_pop_mem_rsp_base_uses_postincrement_rsp` | `guests/x86/tests/bare_x86run/string_stack.rs:795` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0314` | `run_pushfq_clears_vm_rf_and_keeps_flags` | `guests/x86/tests/bare_x86run/string_stack.rs:810` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0315` | `run_pushfq_clears_vm_rf_and_keeps_flags` | `guests/x86/tests/bare_x86run/string_stack.rs:811` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0316` | `run_popfq_user_mode_flag_boundaries` | `guests/x86/tests/bare_x86run/string_stack.rs:824` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0317` | `run_popfq_user_mode_flag_boundaries` | `guests/x86/tests/bare_x86run/string_stack.rs:825` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0319` | `run_enter_leave_level0_64` | `guests/x86/tests/bare_x86run/string_stack.rs:847` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0321` | `run_enter_leave_level0_64` | `guests/x86/tests/bare_x86run/string_stack.rs:848` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_fadd_st0_doubles_three` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:90` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0074` | `run_fadd_st0_doubles_three` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:91` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0086` | `run_fadd_st0_doubles_three` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:92` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_fadd_st1_one_plus_three` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:126` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0074` | `run_fadd_st1_one_plus_three` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:127` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_fadd_st1_three_minus_one` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:170` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_x87_fld_fadd_fstp` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:290` | in=point out=partial obs=indirect oracle=spec | modes:32 |
| `REQ-X86-0070` | `run_x87_fld_fadd_fstp` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:291` | in=point out=partial obs=indirect oracle=spec | modes:32 |
| `REQ-X86-0085` | `run_x87_fadd_st_pop` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:340` | in=point out=partial obs=indirect oracle=spec | modes:32 |
| `REQ-X86-0077` | `run_x87_fadd_st_pop` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:341` | in=point out=partial obs=indirect oracle=spec | modes:32 |
| `REQ-X86-0080` | `run_x87_fadd_st_pop` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:342` | in=point out=partial obs=indirect oracle=spec | modes:32 |
| `REQ-X86-0071` | `run_fadd_m64_rip_adds_double` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:692` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_fadd_m64_rip_adds_double` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:693` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0075` | `run_fadd_sti_st0_dc_form` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:726` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0080` | `run_fadd_sti_st0_dc_form` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:727` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0086` | `run_fadd_sti_st0_dc_form` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:728` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0072` | `run_fiadd_m32_converts_and_adds` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:766` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0081` | `run_fiadd_m32_converts_and_adds` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:767` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0073` | `run_fiadd_m16_converts_and_adds` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:799` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0081` | `run_fiadd_m16_converts_and_adds` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:800` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0085` | `run_faddp_pop_marks_empty_and_increments_top` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:832` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0076` | `run_faddp_pop_marks_empty_and_increments_top` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:833` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0077` | `run_faddp_pop_marks_empty_and_increments_top` | `guests/x86/tests/bare_x86run/x87_basic_transcendental.rs:834` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0082` | `x87_legacy_fadd_empty_source_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:11` | in=point out=full obs=direct oracle=spec | — |
| `REQ-X86-0083` | `x87_legacy_fadd_empty_source_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:12` | in=point out=full obs=direct oracle=spec | — |
| `REQ-X86-0084` | `x87_legacy_fadd_empty_source_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:13` | in=point out=partial obs=direct oracle=spec | — |
| `REQ-X86-0082` | `run_x87_fadd_empty_source_underflow_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:393` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0083` | `run_x87_fadd_empty_source_underflow_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:394` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0084` | `run_x87_fadd_empty_source_underflow_masked_and_unmasked` | `guests/x86/tests/bare_x86run/x87_exceptions_pending.rs:395` | in=point out=partial obs=direct oracle=spec | modes:64 |

