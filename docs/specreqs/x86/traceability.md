# x86 仕様要件の静的対応表

このファイルは `devtool specreqs` により自動生成されるため、直接編集しないこと。スキーマと運用規則は [../README.md](../README.md) を参照。

静的な連結だけを示す。テストの合格・失敗や実行時レポートは `target/specreqs/` 側に分離する。

## 集計

| 対象 | 件数 |
|---|---|
| requirements | 61 |
| implementation | 61 |
| encodings | 35 |
| suite-map cases | 81 |
| Covers 注記 | 142 |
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
| `REQ-X86-0003` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:865` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:866` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0062` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:867` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0036` | `run_cmp_m16_imm8_sib` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:868` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1243` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1244` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0036` | `run_cmp_ax_imm8_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1245` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_ax_imm16` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1270` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0027` | `run_cmp_ax_imm16` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1271` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0042` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1352` | in=point out=full obs=direct oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1353` | in=point out=partial obs=direct oracle=spec | modes:64;widths:8 |
| `REQ-X86-0052` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1354` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0022` | `run_cmp_m8_r8_rip_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1355` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0006` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1448` | in=point out=partial obs=direct oracle=spec | modes:64;widths:64 |
| `REQ-X86-0052` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1449` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0025` | `run_cmp_r64_sibd32_sets_zf` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1450` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1637` | in=point out=full obs=direct oracle=spec | modes:64;widths:32 |
| `REQ-X86-0052` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1638` | in=point out=partial obs=direct oracle=spec | modes:64 |
| `REQ-X86-0033` | `run_cmp_r12_imm32` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1639` | in=point out=partial obs=indirect oracle=spec | modes:64 |
| `REQ-X86-0003` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1688` | in=point out=full obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0006` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1689` | in=point out=partial obs=direct oracle=spec | modes:64;widths:16 |
| `REQ-X86-0023` | `run_cmp_si_dx_sets_flags` | `guests/x86/tests/bare_x86run/integer_cmp_test.rs:1690` | in=point out=partial obs=indirect oracle=spec | modes:64 |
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

