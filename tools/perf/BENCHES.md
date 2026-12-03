# ベンチマーク定義の rationale

機械可読な正本は `bench.defs`。ここには「なぜ」を書く。
運用方法は `tools/perf/bench --help` を参照。

## ベンチの選定と性格

- **cpubench**: 素数試し割り。整数演算+除算+分岐のホットループ。
  生成コード品質(ブロック本体)の指標。rustc 実態とは命令ミックスが
  違うが、成分分離のベンチとして使う。
- **memcpbench**: 大きなバッファの memcpy 反復。メモリ fast path と
  W128 store 経路の指標。
- **scbench**: statx/openat/close/read/write を rustc 的な分布で。
  syscall 仲介コストの指標。TMPDIR 配下にデータファイルを作る
  (共有 /tmp を触らない規律)。
- **mmapbench**: mmap/munmap の churn。仮想メモリ操作パスの指標。
  emu はゲスト mmap をホスト syscall ほど重く処理しないため
  emu 勝ち(倍率 <1)になりうる — 異常検出用で host 倍率の解釈注意。
- **forkexec**: fork+exec+wait。プロセス生成と per-space JIT 再暖機
  の指標。exec するたび新しいアドレス空間の翻訳が走るのは
  測定対象そのもの。

## 較正の考え方

rep あたり emu jit で 1-3 秒を目標にする。倍率が大きいベンチでは
host/jit で引数を変え、host 側も数百 ms 以上を確保する
(起動コスト支配を避ける)。host/jit で引数が違う行の比率比較は
参考値である。環境で drift するので `bench calibrate` で再較正する。

## バイナリのビルド

`gcc -O2 -static -march=x86-64-v2` で統一。v2 の根拠:
- x86-64-v4 でビルドされたバイナリが emu の EVEX 未実装に
  引っかかって起動不能になった事故の構造的防止
- ディストロ実位相(RHEL9 系は v2)に近い

**例外**: spawnbench-dyn/truebench-dyn は dynamic ビルド。
static glibc の posix_spawn 経路が emu を落とす既知の隙間があるため
(micro 対象の forkbench は静的で問題ない)。

新旧系列は命令ミックスが変わるため非互換。過去の TSV 数値とは
直接比較しない。

## compile bench

os-linux クレートの touch リビルド。-j1・offline 固定。
`.testdata/selfhost-target` に seed した依存ビルドを使う。
seed は `bench seed` で行い git hash+日時を SEED ファイルに記録。
seed 後に依存 crate(Cargo.lock)が変わったら再 seed し、
系列が変わることを意識する(TSV に seed 識別子が入る)。
rep 列は同一 target dir を共有する — 現行ワークロードでは
対称なので公平だが、private state を持つワークロードを増やす際は
再検討すること。
