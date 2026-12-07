# 横断的な未実装・暫定課題

この文書は、複数の ISA やクレートにまたがる未実装機能と暫定実装を一箇所で管理する。各 ISA 固有の簡略化や未対応命令は、ここには置かず [対応 ISA 一覧](guests/README.md) 配下の各 ISA 文書に記録する。

## 区分と検査規則

- **未着手**：実装がまだない横断機能。コード注記は任意。
- **暫定**：設計上の暫定実装・部分実装で動いている箇所。コード中に 1 箇所以上の `// Gap: GAP-NNNN`（`Taskfile.yml`・`.config/*.toml` は `# Gap: GAP-NNNN`）注記を必須とする。
- 解消した項目は行を削除し、ID は再利用しない。

`task check`（`tools/devtool`）は、ID の書式と一意性、区分の妥当性、関連文書リンクの実在、参照資料 ID の実在、コード注記との一致、および「暫定」行にコード注記が存在することを機械的に検査する。

## 課題一覧

| ID | 関連文書 | 内容 | 区分 | 解消の条件 |
|---|---|---|---|---|
| GAP-0002 | [OS 層](architecture/os-layer.md) | 仮想ファイルシステムの完全な名前空間閉じ込めが全 ABI に揃っていない。x86 等の `openat` はホストパスへ直接アクセスし、`/proc/self/maps`・`/proc/cpuinfo`・`/dev` の統一合成もない | 暫定 | 仮想カーネル側でゲストルートと `/proc`・`/dev` の合成を統一実装し、全 Linux ABI から利用する |
| GAP-0009 | [浮動小数点と十進演算](architecture/arithmetic.md) | Berkeley TestFloat のベクタを生成しておらず、`heavy_conformance_testfloat` は `.testdata/testfloat` がなければ成功で戻る。現状の検証はホスト演算との差分（`heavy_diff_host`）による | 暫定 | SRC-SOFTFLOAT3 から TestFloat ベクタを生成し、`heavy_conformance_testfloat` で比較する（TEST-TESTFLOAT） |
| GAP-0010 | [テストガイド](guides/testing.md) | `heavy_conformance_riscv_tests` は ACT4 の RV64I/M/F/D・圧縮（Zca/Zcb/Zcd/Zcmop）・原子（Zaamo/Zalrsc/Zabha/Zacas）・ビット操作/暗号（Zba/Zbb/Zbc/Zbs/Zbkb/Zbkc/Zbkx/Zknd/Zkne/Zknh/Zksed/Zksh）・半精度/BF16（Zfh/Zfhmin/Zfbfmin）・その他（Zicsr/Zifencei/Zicclsm/Zmmul/Zicond/Zimop/Zihintntl/Zihintpause/Zicntr/Zicbom/Zicbop/Zicboz/Zihpm/Zibi）の計 686 件について、Sail による signature 生成から自己検査 ELF の実行までを通す。ただし Zfa・特権拡張・ベクトル拡張などは未実行で、riscv-arch-test 全体の網羅ではない | 暫定 | ACT4 のユーザーモード対象を拡張ごとに広げ、実行できる範囲を網羅する |
| GAP-0021 | [テストガイド](guides/testing.md) | `devtool coverage` は ISADL 命令記述ごとの高精度な静的証拠を `target/status/coverage*.md` へ生成する。ただし実行時コーパス・バイト列だけのテスト・テスト成否はまだ集計せず、下限の静的レポートにとどまる | 暫定 | 実行時の命令トレースまたはテスト結果との結合で、命令×テスト層の合格 coverage を生成できるようにする |
| GAP-0023 | [ISA 記述とコード生成](architecture/isadl.md) | `isagen` の生成物が一部未完。デコーダは線形比較（決定木・バイト表なし）、意味論ディスパッチは手書き `match`、`map` 経路で `disasm_word` が命令を返さず、属性表・レジスタ記述表・実行モード表を生成していない | 暫定 | 決定木／バイト表デコーダ、意味論ディスパッチ、`map` 経路逆アセンブル、属性・レジスタ・実行モード表の生成を実装する |
| GAP-0024 | [命令意味論・実行エンジン・JIT](architecture/execution.md) | OS パーソナリティへのトラップ境界が二系統に分かれている（他 ISA は `engine::run::TrapHandler`、RISC-V は `cli` 独自の `EcallHandler` 変換層） | 暫定 | RISC-V の `EcallHandler` を廃止し、トラップ境界を `TrapHandler`（または統一的な退出表現）へ一本化する |
| GAP-0026 | [OS 層](architecture/os-layer.md) | シグナルの保留・マスク・配送が `os-linux::x86` に閉じている。x86-64/i386/x32 の自分宛て rt フレーム配送、CPU 例外からの同期シグナル変換、i386/x86-64 の fpstate/xstate、`sigaltstack`、既定動作終了はあるが、他スレッド配送とタイマー由来シグナルは未実装 | 暫定 | シグナルの汎用機構を `kernel` へ移管し、他スレッド配送・`sigaltstack`・各 ABI の正確なフレームを実装する |
| GAP-0027 | [CPU モデルとバージョン](architecture/cpu-models.md) | 挙動パラメータとバックエンドの一部が未接続。`Backend::call<Helper>` が `Unimplemented`、`Backend::timing_hint` が空実装、`--cpu` の `param=値` 上書き構文、`sem match param.X` のデコード時切替、`guest::FeatureSet`/`CpuModel` と `CpuSel` の接続が残る | 暫定 | `call`・`timing_hint` の配線、`--cpu param=値`、`sem match` のデコード時切替、`guest` 共通型との接続を実装する |
| GAP-0028 | [命令意味論・実行エンジン・JIT](architecture/execution.md) | `mem::AddressSpace` 内部のソフトウェア TLB と JIT の世代ベース無効化は実装済みだが、`engine` のブロック・ジャンプキャッシュと `Vcpu.tlb` はインタプリタの実行ループに未接続で、インタプリタ経路は 1 命令ごとの線形デコードを繰り返している | 暫定 | ブロックキャッシュと `Vcpu.tlb` をインタプリタ実行経路に接続し、`task bench` で効果を確認する |
| GAP-0030 | [テストガイド](guides/testing.md) | 実行差分テストの残件。x86 は APX map4 の reg-direct/メモリ NDD/NF/NCI 形、CFCMOV 条件付きストア、PUSH2/POP2、AMX-INT8 基本列を SDE 差分へ追加済みで、RV64I/M/A/C・幅違いロード・分岐/JAL を使うプログラムを QEMU user-mode と比較する経路もある。ただし、APX の disp32 ベースや例外系、AMX の広い形状・他拡張、QEMU 差分は F/D/CSR や他 ISA をカバーしていない | 暫定 | APX の例外系、AMX の形状バリエーションを SDE 差分コーパスへ追加し、QEMU 差分コーパスを F/D/CSR と他 ISA へ広げる |
| GAP-0031 | [テストガイド](guides/testing.md) | 同一入力の 2 回実行で命令トレース・仮想時間・出力の一致を確認する決定性テスト（複数ゲストスレッドを含む）がない | 未着手 | 複数ゲストスレッドを含むプログラムで `heavy_determinism_*` テストを実装する |
| GAP-0032 | [OS 層](architecture/os-layer.md) | `os-linux` の ABI 引数抽出・戻り値書き戻しと状態構造体が ABI ごとに重複している（例：`x86::SysCtx` と `x86::sys::Linux` が x86_32/x86_64 固有） | 暫定 | ABI ごとの引数・戻り値変換を共通トレイト化し、システムコール状態を ABI 非依存に整理する |
| GAP-0033 | [ゲストメモリ](architecture/memory.md) | ファイル裏付け `mmap` の遅延読み込みは `mem` の lazy ページと x86 の `sys_mmap` で実装済み。残件：`MAP_SHARED` の写像間ページフレーム共有（`fork` 親子や別 `mmap` で同じ実体を共有しない）、`msync` とプロセス終了時の書き戻し、遅延読み込み失敗時の SIGBUS 配送（現状はアクセス時の PageFault 近似）、x86 以外の ABI の遅延読み込み化 | 暫定 | `MAP_SHARED` の写像間共有・`msync`/終了時書き戻しを `mem` と `kernel` に実装し、lazy 写像を全 Linux ABI に揃える |
| GAP-0034 | [OS 層](architecture/os-layer.md) | 一部 Linux ABI で `munmap` が写像を解除せず 0 を返し、`brk` が要求値ではなくページ整列値を保持する。aarch64 の `do_brk` は既存写像を確認せず上書きしうる | 暫定 | `munmap` による写像解除と `brk` の正確なブレーク追跡および衝突検査を全 Linux ABI に揃える |
| GAP-0091 | [タイミングモデル](architecture/timing.md) | `timing::cache` に追い出し対象ラインのダーティ状態とライトバック時間がなく、`timing::branch` の BTB/IJTP は飛び先を保持せず、RAS の戻りアドレスは `pc + 4` 固定の近似 | 暫定 | 較正誤差として問題になった時点で、キャッシュのライトバック時間と BTB/IJTP の飛び先保持・可変長 RAS を追加する |
| GAP-0092 | [タイミングモデル](architecture/timing.md) | `timing::ooo` が再帰式近似であり、サイクル単位の資源仲裁、レジスタリネーム（WAW/WAR 偽依存）、発行順キャッシュ状態変化、誤予測経路の実行効果を持たない | 暫定 | `heavy_timing_ooo` 等の較正で宣言誤差を超える対象が現れた時点で、該当資源のモデルを詳細化する |
| GAP-0099 | [ホスト抽象化](architecture/host.md) | wasm32（WASI）ホストでは Unix ソケット FFI が使えずホストソケット系 syscall がエラーになる。ホスト fd 待ちもスリープ近似で、`wasi:sockets` への接続は未着手 | 未着手 | wasm ホストでネットワーク syscall を要するテストが現れた時点で、`wasi:sockets`（wasip2/p3）を接続する |
| GAP-0100 | [ツール層](architecture/tooling.md) | `gdbstub` が RISC-V Linux ELF の最小集合に限られる。ウォッチポイント、複数スレッド一覧・切替、シグナル停止報告、他 ISA レジスタ表、detach 継続、NAK 再送、非同期割込み（`0x03`）、および `trace::format_syscall` 配線が未実装 | 未着手 | ウォッチポイント用のメモリアクセス観測点、複数スレッド・シグナル報告、他 ISA のレジスタ表を追加する |
| GAP-0101 | [CPU モデルとバージョン](architecture/cpu-models.md) | aarch64（lse）・arm（v7）・power（isa2_05–isa3_1）・s390（zarch/long-disp/ext-imm/dfp/hfp）・hexagon（v5–v79）で世代・拡張の機能フラグが命令の `when` 条件に接続されておらず、CPU モデル間で命令の利用可否が変わらない。ISA ごとの具体的な状態は各ゲスト文書を参照 | 暫定 | 各 ISA の機能フラグを命令の `when` 条件に接続し、モデル間で命令の利用可否が変わることを bare テストで検証する |
| GAP-0102 | [命令意味論・実行エンジン・JIT](architecture/execution.md) | JIT の二次キャッシュ（`POLYISA_JIT_SECCAP`）は上限到達時に未 hit の古いエントリを定数個（64 件）走査して退避し、対象がなければ登録を見送る（実行可能メモリ量や再利用済みエントリ間の LRU は考慮しない）。高速キャッシュ上限（`POLYISA_JIT_BLOCKCAP`）も超過時は全破棄で追い出しを持たず、記録できない入口の負の結果は二次キャッシュに残さない（世代ごとに再記録する）。また verify をコンパイル後に有効化した場合、二次キャッシュ経由で再利用されるブロックは記録を保持しないため照合を飛ばす | 暫定 | 実行可能メモリの使用量を考慮した追い出し（LRU 等）、負の結果のキャッシュ、verify 有効化時の二次キャッシュ取り扱いを実装する |
| GAP-0103 | [命令意味論・実行エンジン・JIT](architecture/execution.md) | 機械連結（既定有効、`POLYISA_JIT_NOMC` で無効化、verify 中は無効）の遅延パッチサイトはエポック 1 つ・ターゲット 1 つにしか束縛できず、fs/gs が交互に変わるコンテキストや多形態サイトの未束縛側は毎回フック経由になる。張り替えはサイトごと 16 回で打ち切り、以後は束縛側のみ直接ジャンプする | 暫定 | 複数束縛サイトまたは文脈別サイトで多形態・多文脈の直接ジャンプを実現し、epilogue 省略を計測のうえ判断する |

## 設計判断が未確定の事項

以下は実装上の致命的な欠陥ではないが、将来の方針整理が残っている事項である。

- `--root` 指定時の実行ファイルパス解釈（現行のゲスト名前空間解決を全 ISA の正式規約とするか）
- 重いオラクルテストの命名統一（`heavy_oracle_llvm` の共通名か `heavy_oracle_<isa>` の個別名か）
- `polyisa-host` への OS 依存 API 集約範囲（`os-linux` の `#[cfg(unix)]` 経路をどこまで `host` へ寄せるか）
- MIPS Release 6 コンパクト分岐（2R 形式 `rs > rt`）と `lui` の `rs` フィールドの厳格化可否
- ACT4 の対象拡大で必要になる特権モード・トラップ・coverage の支援範囲
- `cli` の `polyisa cpus` への `m68k`・`pdp11`・`wasm` の追加
