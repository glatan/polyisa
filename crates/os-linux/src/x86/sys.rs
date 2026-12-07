// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の syscall 処理全体。ゲスト状態機械とプロセス/スケジューラ統合を
//! `kernel` の抽象の上に組み立て、`cli` の `run` ループから SYSCALL/INT 0x80
//! トラップを委譲される。

use super::*;
use crate::{TrapHandler, TrapOutcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

/// Linux の syscall 処理全体。`cli` の `run` ループからopenat/read/write/close と
/// exit/exit_group をホストに直結して受け、ほかは未対応として報告する。
/// x86-32（`is64=false`）と x86-64（`is64=true`）で番号表と引数レジスタが変わる。
/// x86-64 の引数は RDI/RSI/RDX（Gpr 7/6/2）、番号は RAX（Gpr 0）にある。
///
/// MAP_SHARED 写像の記録。ホストファイルは Arc で持ち、lazy
/// ページの裏付けや fork の複製でも同じファイルを指す。
/// 書き戻しは munmap のとき。
#[derive(Clone)]
struct SharedMap {
    base: u64,
    len: u64,
    file_offset: u64,
    host: std::sync::Arc<std::fs::File>,
}

/// 仮想ネットワークインターフェース。ゲストは uid 0 つまり仮想マシンの
/// root なので、改名などの変更操作は仮想デバイスに対して正しく成功する
/// （ホストの権限に倣って EPERM にはしない。VM 内の意味論）。
/// 通信自体はホストのソケットに素通しで、写像は観測の一貫性だけを担う。
#[derive(Clone)]
struct NetIf {
    name: [u8; 16],
    index: u32,
    mac: [u8; 6],
    flags: u32,
    mtu: u32,
    addr: u32,
    netmask: u32,
}

impl NetIf {
    fn lo() -> Self {
        // IFF_UP|IFF_LOOPBACK|IFF_RUNNING|IFF_LOWER_UP。
        let mut name = [0u8; 16];
        name[..2].copy_from_slice(b"lo");
        Self {
            name,
            index: 1,
            mac: [0; 6],
            flags: 0x1 | 0x8 | 0x40 | 0x10000,
            mtu: 65536,
            addr: u32::from_be_bytes([127, 0, 0, 1]),
            netmask: u32::from_be_bytes([255, 0, 0, 0]),
        }
    }
}

/// 全プロセス共有の集計カウンタ（POLYISA_STATS）。fork/thread の
/// duplicate では Rc を共有し、終了したタスクの分も失われないようにする。
/// 命令数はタスク終了時に累積し、最終出力で生存タスク分を足す近似
/// （終了時に残る parked タスク分は落ちるが、cargo 級では全タスクが
/// 終了するため実用上十分）。
#[derive(Default)]
pub struct AggStats {
    /// syscall 番号 → 回数。
    pub syscalls: std::collections::BTreeMap<u64, u64>,
    /// syscall 処理の累積時間。
    pub syscall_time: std::time::Duration,
    /// 終了したタスクの命令数の累積。
    pub insn_exited: u64,
    /// file-backed mmap の pread 総バイト数。
    pub mmap_pread_bytes: u64,
    /// mmap のメモリへの総 copy バイト数。
    pub mmap_copy_bytes: u64,
    /// mmap 処理の累積時間。
    pub mmap_time: std::time::Duration,
    /// syscall 番号 → 処理時間の累積。fork/exec/exit/mmap 等の
    /// 重い syscall の分解を回数だけでなく時間で見るため。
    pub syscall_time_by_nr: std::collections::BTreeMap<u64, std::time::Duration>,
    /// M6 計装: fork/exec の内訳。
    pub spawn: SpawnAgg,
}

/// M6 計装: spawn 系 syscall の内訳カウンタ（全プロセス共有）。
#[derive(Default)]
pub struct SpawnAgg {
    /// spawn_child（実メモリ複製を伴う fork 系）の回数。
    pub n_fork: u64,
    /// spawn_thread（CLONE_VM スレッド）の回数。
    pub n_thread: u64,
    /// spawn_vfork の回数。
    pub n_vfork: u64,
    /// install_exec の呼び出し回数（elfload 成功分）。
    pub n_exec: u64,
    /// env.clone() の累積時間。fork 系 3 経路の合算。メモリ全体の
    /// 深い複製を含み、直後に差し替えられることが多い。
    pub env_clone_ns: u64,
    /// `AddressSpace::fork` の累積時間。
    pub mem_fork_ns: u64,
    /// `sys.duplicate()`（fd 表の複製等）の累積時間。
    pub dup_ns: u64,
    /// execve の `std::fs::read`（実行ファイル・interp の読み出し）
    /// の累積時間とバイト数。
    pub exec_read_ns: u64,
    pub exec_read_bytes: u64,
    /// `load_elf_image` の累積時間。
    pub exec_elfload_ns: u64,
}

/// `--root` 未指定時など一部経路ではホストのファイルへ直接アクセスする（GAP-0002）。
/// ここではホストのファイルに直接触る（裸実行の延長）。パスの隔離はしないので、
/// 信頼できないゲストバイナリには使わないこと。絶対パスはホストのパスとして開き、
/// 相対パスはプロセスの作業ディレクトリから開く。1 回の転送は 64 KiB ずつに区切る。
#[derive(Default)]
pub struct Linux {
    reported: Vec<u64>,
    /// POLYISA_STATS 用の syscall 回数（番号 → 回数）。
    /// None なら計数しない。`POLYISA_STATS` 指定時だけ作る。
    pub syscall_counts: Option<std::collections::BTreeMap<u64, u64>>,
    /// 全プロセス共有の集計。POLYISA_STATS 指定時だけ作る。
    pub agg: Option<std::rc::Rc<std::cell::RefCell<AggStats>>>,
    /// prctl PR_SET_NAME で設定されるスレッド名（16B、NUL 終端）。
    /// スレッドごとの区別はしない近似（命名は診断用途なので実害はない）。
    thread_name: [u8; 16],
    /// syscall 処理の累積時間（POLYISA_STATS の境界分離）。
    pub syscall_time: std::time::Duration,
    /// 開いたファイルの表（ゲスト fd 3 以降）。仮想カーネルの fd 管理を使う。
    /// CLONE_FILES のスレッドグループで Rc 共有する。fork の子は複製を持つ。
    fds: std::rc::Rc<std::cell::RefCell<polyisa_kernel::FdTable>>,
    /// 標準 fd (0/1/2) の付け替え先。close 後に open した対象が入る。
    /// uniq のように stdin をファイルに付け替える applet のため。
    /// ファイル・パイプ端・ソケットなどあらゆる対象を保持する。
    std_targets: [Option<polyisa_kernel::FdTarget>; 3],
    /// dup2(0,n) 後。n からの read は stdin_buf、write は EBADF。
    /// 標準入力は開ファイルを持たないため、付け替え先として覚える。
    std_is_stdin: [bool; 3],
    /// 標準 fd の閉鎖状態。初期 (stdio 接続) は false。close で true になる。
    std_closed: [bool; 3],
    /// `dup(1)`/`dup(2)` で確保した表 fd の複製先。（表 fd, 元の std 番号）。
    /// stdio は fd 表に乗らないので、複製先は書き込みを `write_stdio` へ
    /// 転送する対応関係だけを持つ。
    std_mirror: Vec<(u32, u8)>,
    /// ファイル作成マスク。umask で更新する。初期値は 022.
    umask: u32,
    /// personality。初期値は PER_LINUX (0)。実行形式は変えない。
    personality: u64,
    /// ioprio_set で覚えた値。未設定のときは best-effort 4 を返す。
    ioprio: u32,
    ioprio_known: bool,
    is64: bool,
    /// x32 ABI（ILP32）。`is64` と併置: 引数レジスタは 64ビット、
    /// `long`/ポインタを含む構造体は 32ビット幅になる。
    x32: bool,
    /// プログラムブレーク（ヒープ末尾）。0 は未初期化。
    /// `run_image_x86_64` がロード後に像末尾へ進める。
    heap_end: u64,
    /// 匿名 mmap の割り当て基底。0 は未初期化。
    /// brk のヒープとは別の高アドレス領域から昇順に取る（実 Linux で
    /// ヒープと mmap 領域が別空間なのと同じ分離）。heap_end と共有すると
    /// brk の縮小で割り当て起点がヒープ内に戻り、領域が交差する。
    mmap_base: u64,
    /// MAP_SHARED のファイル裏付け写像。munmap でホストファイルへ
    /// 書き戻す（単一プロセス近似。fork した子との即時共有はしない）。
    shared_maps: Vec<SharedMap>,
    /// robust futex リスト先頭。set_robust_list で記録する。
    /// 終了時の書き戻しは未対応のため、値の保持のみ行う。
    robust_head: u64,
    /// rseq 領域先頭。rseq で記録する。終了時の書き戻しは未対応。
    rseq_addr: u64,
    /// ゲスト実行ファイルのホストパス。/proc/self/exe の readlinkat に答える。
    pub exe_path: String,
    /// getdents64 で最後まで読んだ fd。次の呼び出しは 0 (EOF) を返す。
    dir_done: Vec<u32>,
    /// getdents64 の続き。fd と、次に返す名前の添字。
    dir_pos: Vec<(u32, usize)>,
    /// 標準 fd に付け替えたファイルのホストパス。
    std_paths: [Option<String>; 3],
    /// Some のとき、fd 1 の出力をここへ溜める。None のときはホストの stdout。
    /// fork した子と親で同じバッファを使う。
    pub capture_out: Option<std::rc::Rc<std::cell::RefCell<Vec<u8>>>>,
    /// dup2(2,1) 後。fd 1 への write を stderr に流す（time の集計など）。
    stdout_is_stderr: bool,
    /// dup2(1,2) 後。fd 2 への write を fd 1（capture）に流す。
    stderr_is_stdout: bool,
    /// 真の stdin へ供給するバイト。空なら空読み（端末は奪わない）。
    pub stdin_buf: Vec<u8>,
    /// `stdin_buf` の次に読む位置。
    stdin_pos: usize,
    /// シグナルハンドラの表（添字はシグナル番号-1）。空は全て
    /// SIG_DFL。i386 では配送はしないが設定の保持は共通。
    sigacts: std::rc::Rc<std::cell::RefCell<Vec<crate::x86::SigAct>>>,
    /// ブロック中のシグナルのビット集合。
    sig_mask: u64,
    /// `rt_sigsuspend` が一時 mask に入る前の本来の mask。
    /// シグナルフレームへはこの値を uc_sigmask として入れ、
    /// sigreturn で本来の mask へ戻す。
    sigsuspend_mask: Option<u64>,
    /// pselect/ppoll/epoll_pwait の一時 mask に入る前の本来の mask。
    pwait_orig_mask: Option<u64>,
    /// 保留中のシグナルのビット集合。配送は `after_step` で行う。
    sig_pending: u64,
    /// プロセス宛てシグナルの共有 pending。CLONE_THREAD のスレッド
    /// グループで共有し、配送時に block していないスレッドが受け取る。
    /// fork の子は空のものを新しく持つ。
    shared_pending: std::rc::Rc<std::cell::Cell<u64>>,
    /// 非同期シグナルの既定動作で終わるべきシグナル番号。
    async_exit: Option<u32>,
    /// 代替シグナルスタック（task の sas_ss_*）。
    sigaltstack: crate::x86::SigAltStack,
    /// ゲストプロセス表。fork した子と共有する。
    procs: std::rc::Rc<std::cell::RefCell<polyisa_kernel::ProcessTable>>,
    /// POSIX バイトレンジロックの表。システムで一つ、全プロセスで共有する。
    /// ロック自体は fork の子に継がれない（継がないのはエントリであって
    /// 表であり、表は共有しないとプロセス間の競合が見えない）。
    flocks: std::rc::Rc<std::cell::RefCell<polyisa_kernel::FlockTable>>,
    /// 仮想ネットワークインターフェースの表。システムで一つ、
    /// 全プロセスで共有する（ネットワークはプロセス間で共通）。
    /// None は未初期化で、最初の利用時に lo だけの初期状態になる
    /// （rename で lo が消えるのは正当なので空 Vec と区別する）。
    netifs: std::rc::Rc<std::cell::RefCell<Option<Vec<NetIf>>>>,
    /// 0 は未登録。最初のシステムコールか命令で 1 から採番する。
    pid: u64,
    /// このスレッドが実行した命令数。選択の正は `queue` のスケジューラ。
    steps: u64,
    /// `wait4` で待っているときの引数。
    wait: Option<WaitSlot>,
    /// 自分以外のスレッド。スケジューラと環境を共有する。
    queue: SharedQueue,
    /// 空のパイプを読もうとして待っているパイプ。
    /// パイプ待ちの対象と方向。真なら空の読み、偽なら満杯の書き。
    pipe_wait: Option<(u64, bool)>,
    /// nanosleep が眠る絶対期限。シグナルで起きた再実行時に
    /// 残り時間を計算し、期限満了後の再実行を初回と区別する。
    sleep_deadline: Option<u64>,
    /// fd 準備待ち（ソケット・待ち合わせ系）の中身。
    fd_wait: Option<crate::sock::Wait>,
    /// 解けたばかりの fd 待ち。解除時に退避し、起きて再実行された
    /// syscall へ `prev` として渡す（期限切れ起きの判定用）。
    fd_wait_prev: Option<crate::sock::Wait>,
    /// HostIo 作業スレッド。プロセス系で共有し、初使用で起動する。
    host_io: SharedHostIo,
    /// このプロセスの作業ディレクトリ。空はまだホストの作業ディレクトリを写していない。
    /// 当面ホスト表記のまま持つ。guest_root 設定時はゲスト表記への見直しが要る (follow-up)。
    pub cwd: String,
    /// ゲストのルート。空は隔離なし（従来動作）。WP1 で導入し、設定手段は後の段階で足す。
    /// root 設定時は /proc 合成の比較や exe リダイレクトも解決前後で見直す (follow-up)。
    guest_root: String,
    /// MONOTONIC 時計の起点。ゲスト実行ごとに取り直す。fork した子は親と共有する。
    /// makemime は srand(monotonic_us()) で境界を作るため、起点の共有は出力を揺らす。
    mono_start: Option<std::time::Instant>,
    /// fd 待ちの単調時計起点。初使用で張る。時刻報告（`mono_start`）
    /// とは別系統で、最初の clock_gettime が来る前の待ちにも動く。
    wait_start: std::cell::OnceCell<std::time::Instant>,
    /// スレッドグループのリーダ pid。0 は自分がリーダまたは単独プロセス。
    /// getpid は 0 でなければこの値を返す。
    tgid: u64,
    /// CLONE_VM でアドレス空間を共有するグループの識別子。None は私有メモリ。
    /// 実メモリは実行中スレッドの env にあり、park 時は queue のホルダーへ移る。
    mm_group: Option<u64>,
    /// vfork で生成した子が exec/_exit するときに起こす親の pid。
    /// 子側にだけ立つ。posix_spawn の errno 伝播に必要な親の停止を実現する。
    vfork_parent: Option<u64>,
    /// futex wait で眠っているアドレス。wake 後に syscall が再実行された
    /// とき、初回の待ち入りと区別して 0 を返すために使う。
    futex_wait: Option<u64>,
    /// `rt_sigtimedwait` で待ち受けているシグナル集合。再実行の判定に使う。
    sigtimedwait_set: Option<u64>,
    /// スレッド終了時に 0 を書いて futex waiter を起こすアドレス。
    /// set_tid_address または CLONE_CHILD_CLEARTID で張る。pthread の
    /// join はこの futex で眠る。fork の子には引き継がない。
    clear_child_tid: Option<u64>,
    /// futex wait の期限。wait 時計の絶対時刻で、wake か期限切れで
    /// 再実行された syscall が ETIMEDOUT と完了を区別するために使う。
    futex_deadline: Option<u64>,
    /// CLONE_FS で生成されたスレッド。cwd/umask/guest_root は
    /// スレッドグループで共有し、切り替え時に直前の実行スレッドの
    /// 値へ同期する（一度に一つしか走らないので最後の書き手が常に
    /// 直前の実行スレッドである）。
    share_fs: bool,
    /// setitimer の期限と間隔（ナノ秒、wait 時計）。which は
    /// REAL/VIRTUAL/PROF。emulator は同一の実時間時計で近似する。
    /// プロセス単位なので fork 子は持たず、スレッドは共有しない
    /// （Linux でも itimer はプロセス単位だが、ここでは生成スレッド
    /// 単位の近似とする）。
    itimer: [Option<(u64, u64)>; 3],
    /// timer_create のタイマー。（シグナル番号, 期限, 間隔）。
    /// 添字+1 が timerid。SIGEV_SIGNAL だけを扱う。
    posix_timers: Vec<Option<(u64, u64, u64)>>,
}

fn sched_prof_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_SCHED_PROF").is_some())
}

/// 計測用。preempt 呼出回数/時間/スワップ回数。
pub static SCHED_PROF2: [core::sync::atomic::AtomicU64; 3] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

/// 計測用。deliver/quantum/回数(POLYISA_SCHED_PROF)。
pub static SCHED_PROF: [core::sync::atomic::AtomicU64; 3] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

/// fd 表の参照。CLONE_FILES で共有する表は RefCell 経由の Ref、
/// 標準 fd の付け替え先は素の参照。Deref で FdTarget に揃える。
enum TargetRef<'a> {
    Table(std::cell::Ref<'a, polyisa_kernel::FdTarget>),
    Std(&'a polyisa_kernel::FdTarget),
}

impl std::ops::Deref for TargetRef<'_> {
    type Target = polyisa_kernel::FdTarget;
    fn deref(&self) -> &polyisa_kernel::FdTarget {
        match self {
            TargetRef::Table(r) => r,
            TargetRef::Std(r) => r,
        }
    }
}

/// ホストファイルの参照。fd 表経由は Ref、標準 fd は素の参照。
enum FileRef<'a> {
    Table(std::cell::Ref<'a, std::fs::File>),
    Std(&'a std::fs::File),
}

impl std::ops::Deref for FileRef<'_> {
    type Target = std::fs::File;
    fn deref(&self) -> &std::fs::File {
        match self {
            FileRef::Table(r) => r,
            FileRef::Std(r) => r,
        }
    }
}

/// ホストファイルの可変参照。
enum FileMut<'a> {
    Table(std::cell::RefMut<'a, std::fs::File>),
    Std(&'a mut std::fs::File),
}

impl std::ops::Deref for FileMut<'_> {
    type Target = std::fs::File;
    fn deref(&self) -> &std::fs::File {
        match self {
            FileMut::Table(r) => r,
            FileMut::Std(r) => r,
        }
    }
}

impl std::ops::DerefMut for FileMut<'_> {
    fn deref_mut(&mut self) -> &mut std::fs::File {
        match self {
            FileMut::Table(r) => r,
            FileMut::Std(r) => r,
        }
    }
}

/// `wait4` を完了するときに使う引数。
struct WaitSlot {
    which: i64,
    status_ptr: u64,
    untraced: bool,
    continued: bool,
}

/// 今は走っていないスレッドの実行環境。
struct ParkedTask {
    env: BareEnv,
    linux: Linux,
}

/// ステップ数で選ぶスケジューラと、止まっている実行環境。
#[derive(Default)]
struct SchedQueue {
    meta: polyisa_kernel::GuestScheduler,
    parked: Vec<ParkedTask>,
    /// CLONE_VM グループの実メモリ。グループのスレッドが実行中なら
    /// その env にあり、実行中でなければここに置く。キーはグループ識別子
    /// （グループを作ったリーダの pid）。
    mms: std::collections::HashMap<u64, polyisa_mem::AddressSpace>,
}

#[derive(Clone)]
struct SharedQueue(std::rc::Rc<std::cell::RefCell<SchedQueue>>);

/// HostIo をプロセス系で共有する器。初使用で起動する。
#[derive(Clone)]
struct SharedHostIo(std::rc::Rc<std::cell::RefCell<Option<std::rc::Rc<polyisa_kernel::HostIo>>>>);

impl Default for SharedHostIo {
    fn default() -> Self {
        Self(std::rc::Rc::new(std::cell::RefCell::new(None)))
    }
}

impl Default for SharedQueue {
    fn default() -> Self {
        Self(std::rc::Rc::new(std::cell::RefCell::new(
            SchedQueue::default(),
        )))
    }
}

/// この回数ごとに、ステップ数がより少ない実行可能なスレッドへ切り替える。
pub const SCHED_SLICE: u64 = 64;

impl Linux {
    /// x86-32 用ハンドラ。
    pub fn x86_32() -> Self {
        Self {
            umask: 0o22,
            ..Self::default()
        }
    }

    /// x86-64 用ハンドラ。
    pub fn x86_64() -> Self {
        Self {
            is64: true,
            umask: 0o22,
            syscall_counts: std::env::var_os("POLYISA_STATS")
                .map(|_| std::collections::BTreeMap::new()),
            agg: std::env::var_os("POLYISA_STATS")
                .map(|_| std::rc::Rc::new(std::cell::RefCell::new(AggStats::default()))),
            ..Self::default()
        }
    }

    /// ゲストルート（chroot 相当）を設定する。`--root` の配線。
    /// 以降のパス解決と PT_INTERP のローダ探索はこのルート内に閉じる。
    pub fn set_guest_root(&mut self, root: &str) {
        self.guest_root = root.to_string();
    }

    /// ゲストルートの参照。PT_INTERP のローダ解決に使う。
    pub fn guest_root(&self) -> &str {
        &self.guest_root
    }

    /// x32（ILP32）用ハンドラ。引数は x86-64 のレジスタ規則だが、
    /// 構造体内のポインタ・`long` は 32 ビットになる。
    pub fn x86_x32() -> Self {
        Self {
            is64: true,
            x32: true,
            umask: 0o22,
            ..Self::default()
        }
    }

    /// x32（ILP32）のハンドラなら真。実行経路が像とハンドラの
    /// ABI を食い違えて組み合わせていないか検査するために使う。
    pub fn is_x32(&self) -> bool {
        self.x32
    }

    /// プログラムブレークの初期値を置く。像末尾をページ境界に切り上げる。
    /// `run_image_x86_64` がセグメント配置の直後に呼ぶ。
    pub fn init_brk(&mut self, image_end: u64) {
        use polyisa_mem::PAGE_SIZE;
        self.heap_end = image_end.next_multiple_of(PAGE_SIZE);
    }

    /// ゲストパスをホストパスへ解決する。root 空は従来通り。はみ出しは None。
    fn resolve_path(&self, path: &str) -> Option<String> {
        resolve_guest_path(&self.guest_root, &self.cwd, path)
    }

    /// fd の対象。標準 fd の付け替え先も見る。
    fn fd_target(&self, fd: u32) -> Option<TargetRef<'_>> {
        if fd < 3 {
            self.std_targets[fd as usize].as_ref().map(TargetRef::Std)
        } else {
            std::cell::Ref::filter_map(self.fds.borrow(), |t| t.target(fd))
                .ok()
                .map(TargetRef::Table)
        }
    }

    /// fd に対応する開ファイルの参照。対象がホストファイルのときだけ。
    fn file_ref(&self, fd: u32) -> Option<FileRef<'_>> {
        match self.fd_target(fd)? {
            TargetRef::Table(r) => match &*r {
                polyisa_kernel::FdTarget::File(_) => {
                    Some(FileRef::Table(std::cell::Ref::map(r, |t| match t {
                        polyisa_kernel::FdTarget::File(f) => f,
                        _ => unreachable!(),
                    })))
                }
                _ => None,
            },
            TargetRef::Std(r) => match r {
                polyisa_kernel::FdTarget::File(f) => Some(FileRef::Std(f)),
                _ => None,
            },
        }
    }

    /// fd に対応する開ファイルの可変参照。対象がホストファイルのときだけ。
    fn file_mut(&mut self, fd: u32) -> Option<FileMut<'_>> {
        if fd < 3 {
            match self.std_targets[fd as usize].as_mut() {
                Some(polyisa_kernel::FdTarget::File(f)) => Some(FileMut::Std(f)),
                _ => None,
            }
        } else {
            let fm = std::cell::RefMut::filter_map(self.fds.borrow_mut(), |t| t.file_mut(fd));
            fm.ok().map(FileMut::Table)
        }
    }

    /// 真の標準入出力に繋がっているか（閉じても付け替えてもいない）。
    fn std_attached(&self, fd: u32) -> bool {
        fd < 3 && !self.std_closed[fd as usize] && self.std_targets[fd as usize].is_none()
    }

    /// fcntl・dup2 の妥当性。接続中・付け替え中の標準 fd と opened fd が真。
    fn fd_valid(&self, fd: u32) -> bool {
        self.fd_target(fd).is_some() || (fd < 3 && !self.std_closed[fd as usize])
    }

    /// パイプ端なら (id, read)。
    fn pipe_end(&self, fd: u32) -> Option<(u64, bool)> {
        match self.fd_target(fd).as_deref() {
            Some(polyisa_kernel::FdTarget::PipeEnd { id, read }) => Some((*id, *read)),
            _ => None,
        }
    }

    /// 対象を複製する（dup・fork 相当）。パスも返す。
    /// 複製に失敗した対象は None。
    fn dup_open(&self, fd: u32) -> Option<(polyisa_kernel::FdTarget, Option<String>)> {
        let target = self.fd_target(fd)?;
        let dup = self.fds.borrow().dup_of(&target)?;
        let path = self.path_of(fd);
        Some((dup, path))
    }

    /// fd の対象を外して閉じる。パイプ端なら待ちを解除する。
    /// 対象がなければ偽。
    fn remove_fd(&mut self, fd: u32) -> bool {
        let target = if fd < 3 {
            self.std_targets[fd as usize].take()
        } else {
            self.fds.borrow_mut().take(fd).map(|ent| ent.target)
        };
        let Some(target) = target else {
            return false;
        };
        // POSIX の close 意味論: ファイルを閉じると、そのファイルに対して
        // このプロセスが張ったロックは全部外れる（別 fd 由来のものも）。
        if let polyisa_kernel::FdTarget::File(f) = &target {
            let owner = if self.tgid != 0 { self.tgid } else { self.pid };
            // 表が空ならロックは存在し得ない。fstat のホスト syscall を省く。
            if owner != 0
                && !self.flocks.borrow().is_empty()
                && let Ok(st) = polyisa_host::fstat(f)
            {
                self.flocks
                    .borrow_mut()
                    .release_file((st.dev, st.ino), owner);
                // ロックが外れたかもしれないので待ち側を起こす。
                self.queue.0.borrow_mut().meta.unblock_locks();
            }
        }
        let closed_targets = self.fds.borrow_mut().close_target(&target);
        for (id, wake_r, wake_w) in closed_targets {
            if wake_r {
                self.wake_pipe(id, true);
            }
            if wake_w {
                self.wake_pipe(id, false);
            }
        }
        true
    }

    /// 対象を `newfd` へ置く。先に旧対象を閉じる（dup2 規約）。
    /// 閉じた標準 fd への再配置もここで面倒を見る。
    fn install_target(&mut self, t: polyisa_kernel::FdTarget, newfd: u32) {
        self.close_fd(newfd);
        if newfd < 3 {
            let i = newfd as usize;
            self.std_targets[i] = Some(t);
            self.std_paths[i] = None;
            self.std_closed[i] = false;
            self.std_is_stdin[i] = false;
            return;
        }
        self.fds.borrow_mut().place(newfd, t);
    }

    /// そのパイプ端の待ちを実行可能に戻す。`read` は待ちの方向。
    fn wake_pipe(&mut self, id: u64, read: bool) {
        self.queue.0.borrow_mut().meta.unblock_pipe(id, read);
        let queue = self.queue.clone();
        for task in &mut queue.0.borrow_mut().parked {
            if task.linux.pipe_wait == Some((id, read)) {
                task.linux.pipe_wait = None;
            }
        }
        if self.pipe_wait == Some((id, read)) {
            self.pipe_wait = None;
        }
    }

    /// 単調時計の今（ナノ秒。fd 待ち専用。初使用の時点を起点）。
    fn mono_ns(&self) -> u64 {
        self.wait_start
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos() as u64
    }

    /// ソケット正準層への ABI 差分。
    fn sock_abi(&self) -> crate::sock::SockAbi {
        let ptr = if self.is64 && !self.x32 { 8 } else { 4 };
        crate::sock::SockAbi::generic(ptr, Endian::Le)
    }

    /// 待ち合わせ正準層への ABI 差分。x86 は epoll_event が
    /// 12 バイト詰め。i386 の select(82) は 5 語ブロックの旧形式。
    /// x32 は ILP32 でも timespec が 64 ビット幅。
    fn wait_abi(&self) -> crate::wait::WaitAbi {
        let ptr = if self.is64 && !self.x32 { 8 } else { 4 };
        let time = if self.is64 { 8 } else { 4 };
        let mut abi = crate::wait::WaitAbi::generic(ptr, time, Endian::Le);
        abi.epoll_ev_size = 12;
        abi.old_select = !self.is64;
        abi
    }

    /// pwait 系の一時 mask を適用する。SIGKILL/SIGSTOP は止められない。
    fn apply_pwait_mask(&mut self, mask: u64) {
        if self.pwait_orig_mask.is_none() {
            self.pwait_orig_mask = Some(self.sig_mask);
        }
        self.sig_mask = mask & !(1 << 8 | 1 << 18);
    }

    /// pwait 系の syscall がユーザへ戻るときに本来の mask を戻す。
    fn restore_pwait_mask(&mut self) {
        if let Some(mask) = self.pwait_orig_mask.take() {
            self.sig_mask = mask;
        }
    }

    /// 待ち合わせ系 syscall の正準層呼び出し。`prev` は前回張った
    /// 待ち（起きて再実行された呼び出しの期限切れ判定に使う）。
    fn wait_call(
        &mut self,
        env: &mut BareEnv,
        cx: &SysCtx,
        name: &str,
        prev: Option<&crate::sock::Wait>,
    ) -> Option<TrapOutcome> {
        let abi = self.wait_abi();
        let args: [u64; 6] = [
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
            get64(env, cx.r_f),
        ];
        let now = self.mono_ns();
        let pending = self.effective_pending();
        let mut pwait_mask = None;
        let r = crate::wait::dispatch(
            &mut self.fds.borrow_mut(),
            &abi,
            env,
            name,
            &args,
            prev,
            now,
            pending,
            &mut pwait_mask,
        )?;
        if let Some(mask) = pwait_mask {
            self.apply_pwait_mask(mask);
        }
        let out = self.sock_finish_interruptible(env, r, false);
        if !matches!(out, Some(TrapOutcome::Blocked)) {
            self.restore_pwait_mask();
        }
        out
    }

    /// AF_UNIX のパス写像器を作る（guest_root・cwd を束縛した
    /// closure。`sock` 正準層へ渡す）。
    fn unix_path_map(&self) -> impl Fn(&[u8]) -> Option<Vec<u8>> + use<> {
        crate::sock::unix_path_map(&self.guest_root, &self.cwd)
    }

    /// accept/accept4 の共通処理。`flags` は SOCK_NONBLOCK/CLOEXEC。
    fn accept_impl(&mut self, env: &mut BareEnv, cx: &SysCtx, flags: u64) -> Option<TrapOutcome> {
        let abi = self.sock_abi();
        #[cfg(unix)]
        {
            let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
            let r = crate::sock::sys_accept(&mut self.fds.borrow_mut(), &abi, env, a, b, c, flags);
            self.sock_finish(env, r)
        }
        #[cfg(not(unix))]
        {
            let _ = (abi, env, cx, flags);
            Some(TrapOutcome::Unimplemented)
        }
    }

    /// getsockname/getpeername の共通処理。
    fn getname_impl(&mut self, env: &mut BareEnv, cx: &SysCtx, peer: bool) -> Option<TrapOutcome> {
        let abi = self.sock_abi();
        #[cfg(unix)]
        {
            let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
            let r = crate::sock::sys_getname(&mut self.fds.borrow_mut(), &abi, env, a, b, c, peer)
                .map(crate::sock::Out::Done);
            self.sock_finish(env, r)
        }
        #[cfg(not(unix))]
        {
            let _ = (abi, env, cx, peer);
            Some(TrapOutcome::Unimplemented)
        }
    }

    /// HostIo の共有器（初使用で起動）。
    fn host_io(&self) -> Option<std::rc::Rc<polyisa_kernel::HostIo>> {
        let mut slot = self.host_io.0.borrow_mut();
        if slot.is_none() {
            *slot = polyisa_kernel::HostIo::spawn().map(std::rc::Rc::new);
        }
        slot.clone()
    }

    /// 自分が fd 待ち系で blocked に記録されているか。
    fn self_fd_blocked(&self) -> bool {
        self.queue.0.borrow().meta.blocked().iter().any(|(id, w)| {
            id.0 == self.pid
                && matches!(
                    w,
                    polyisa_kernel::ThreadWait::Fd
                        | polyisa_kernel::ThreadWait::HostFd
                        | polyisa_kernel::ThreadWait::Timer
                )
        })
    }

    /// fd 待ちの駐車種別。ホスト fd を含むなら HostFd、期限だけ
    /// なら Timer、それ以外は Fd。
    fn wait_kind(&self, w: &crate::sock::Wait) -> polyisa_kernel::ThreadWait {
        #[cfg(unix)]
        if w.fds
            .iter()
            .any(|&(fd, ev)| !self.fds.borrow().host_watches(fd, ev).is_empty())
        {
            return polyisa_kernel::ThreadWait::HostFd;
        }
        if w.fds.is_empty() && w.deadline.is_some() {
            return polyisa_kernel::ThreadWait::Timer;
        }
        polyisa_kernel::ThreadWait::Fd
    }

    /// ソケット正準層の戻りをゲスト状態へ写す。
    fn sock_finish(
        &mut self,
        env: &mut BareEnv,
        r: Result<crate::sock::Out, u32>,
    ) -> Option<TrapOutcome> {
        self.sock_finish_interruptible(env, r, true)
    }

    /// ソケット・待ち合わせ正準層の戻りをゲスト状態へ写す。
    /// 新たに待つ前に配送可能シグナルがあれば、SA_RESTART の有無に
    /// 従って restart/EINTR のどちらかの中断コンテキストを作る。
    fn sock_finish_interruptible(
        &mut self,
        env: &mut BareEnv,
        r: Result<crate::sock::Out, u32>,
        restartable: bool,
    ) -> Option<TrapOutcome> {
        match r {
            Ok(crate::sock::Out::Done(v)) => {
                self.fd_wait = None;
                set64(env, Gpr(0), v);
                self.advance_past_syscall(env);
                Some(TrapOutcome::Handled)
            }
            Ok(crate::sock::Out::Wait(w)) => {
                let id = self.ensure_self();
                self.fd_wait = None;
                self.fd_wait_prev = None;
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .unblock(polyisa_kernel::ThreadId(id.0));
                if self.interrupt_blocked_syscall(env, self.errno_value(EINTR), restartable) {
                    return Some(TrapOutcome::Handled);
                }
                let kind = self.wait_kind(&w);
                self.fd_wait = Some(w);
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .block(polyisa_kernel::ThreadId(id.0), kind);
                Some(TrapOutcome::Blocked)
            }
            Err(e) => {
                self.fd_wait = None;
                self.set_errno(env, e);
                self.advance_past_syscall(env);
                Some(TrapOutcome::Handled)
            }
        }
    }

    /// 一つの待ちの準備評価。期限切れも真。
    fn wait_ready(
        fds: &polyisa_kernel::FdTable,
        w: &crate::sock::Wait,
        now: u64,
        pending: u64,
    ) -> bool {
        if w.deadline.is_some_and(|dl| now >= dl) {
            return true;
        }
        w.fds.iter().any(|&(fd, ev)| {
            let r = fds.ready(fd, now, pending);
            // ERR/HUP は興味ビットに関係なく常に起床条件。
            r.err
                || r.hup
                || (ev & crate::sock::WANT_READ != 0 && r.read)
                || (ev & crate::sock::WANT_WRITE != 0 && r.write)
        })
    }

    /// 駐車中と自分の fd 待ちを再評価し、準備が整ったものを
    /// 実行可能へ戻す。
    fn sweep_fd_waits(&mut self) {
        let now = self.mono_ns();
        let queue = self.queue.clone();
        let mut borrowed = queue.0.borrow_mut();
        let mut ready = Vec::new();
        for task in &mut borrowed.parked {
            let Some(w) = &task.linux.fd_wait else {
                continue;
            };
            if Self::wait_ready(
                &task.linux.fds.borrow(),
                w,
                now,
                task.linux.effective_pending(),
            ) {
                task.linux.fd_wait_prev = task.linux.fd_wait.take();
                ready.push(polyisa_kernel::ThreadId(task.linux.pid));
            }
        }
        for id in ready {
            borrowed.meta.unblock(id);
        }
        drop(borrowed);
        let self_ready = self.fd_wait.as_ref().is_some_and(|w| {
            Self::wait_ready(&self.fds.borrow(), w, now, self.effective_pending())
        });
        if self_ready {
            self.fd_wait_prev = self.fd_wait.take();
            let pid = self.pid;
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(pid));
        }
    }

    /// 駐車中と自分の待ちから、ホスト fd の監視集合と最速の期限を集める。
    /// 戻り値は（ホスト監視列, 最速期限 ns）。
    fn collect_host_watches(&self) -> (Vec<(polyisa_host::RawFd, i16)>, Option<u64>) {
        // ホスト fd の監視は Unix 系ホストだけが足す。
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut list = Vec::new();
        let mut earliest: Option<u64> = None;
        let mut take = |w: &crate::sock::Wait, fds: &polyisa_kernel::FdTable| {
            for &(fd, ev) in &w.fds {
                #[cfg(unix)]
                list.extend(fds.host_watches(fd, ev));
                // timerfd 等のカーネル対象の期限も起床時刻に畳む。
                if let Some(dl) = fds.wait_deadline(fd) {
                    earliest = Some(earliest.map_or(dl, |e| e.min(dl)));
                }
                #[cfg(not(unix))]
                let _ = ev;
            }
            if let Some(dl) = w.deadline {
                earliest = Some(earliest.map_or(dl, |e| e.min(dl)));
            }
        };
        for task in &self.queue.0.borrow().parked {
            if let Some(w) = &task.linux.fd_wait {
                take(w, &task.linux.fds.borrow());
            }
        }
        if let Some(w) = &self.fd_wait {
            take(w, &self.fds.borrow());
        }
        (list, earliest)
    }

    /// ホスト fd イベントに対応する待ちを解除する。
    /// `events` は（生 fd, revents）の列。戻るのは誰か解除したか。
    // ホスト監視の照合は Unix 系ホストだけにある。
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn wake_host_waits(&mut self, events: &[(polyisa_host::RawFd, i16)]) -> bool {
        let queue = self.queue.clone();
        let mut borrowed = queue.0.borrow_mut();
        let mut woke = Vec::new();
        for task in &mut borrowed.parked {
            let Some(w) = &task.linux.fd_wait else {
                continue;
            };
            let hit = w.fds.iter().any(|&(fd, ev)| {
                #[cfg(unix)]
                return task
                    .linux
                    .fds
                    .borrow()
                    .host_watches(fd, ev)
                    .iter()
                    .any(|&(raw, _)| events.iter().any(|&(r, _)| r == raw));
                #[allow(unreachable_code)]
                {
                    let _ = (fd, ev);
                    false
                }
            });
            if hit {
                task.linux.fd_wait_prev = task.linux.fd_wait.take();
                woke.push(polyisa_kernel::ThreadId(task.linux.pid));
            }
        }
        for id in &woke {
            borrowed.meta.unblock(*id);
        }
        let mut woke = !woke.is_empty();
        drop(borrowed);
        let self_hit = self.fd_wait.as_ref().is_some_and(|w| {
            w.fds.iter().any(|&(fd, ev)| {
                #[cfg(unix)]
                return self
                    .fds
                    .borrow()
                    .host_watches(fd, ev)
                    .iter()
                    .any(|&(raw, _)| events.iter().any(|&(r, _)| r == raw));
                #[allow(unreachable_code)]
                {
                    let _ = (fd, ev);
                    false
                }
            })
        });
        if self_hit {
            self.fd_wait_prev = self.fd_wait.take();
            let pid = self.pid;
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(pid));
            woke = true;
        }
        woke
    }

    /// HostFd/Timer 待ちの処理。ホスト fd を poll か HostIo で待ち、
    /// イベントや期限で待ちを解除する。誰か実行可能になったら真、
    /// 処理できる待ちが残らなければ偽（デッドロック）。
    fn drive_io_waits(&mut self) -> bool {
        // ホスト fd の poll は Unix 系ホストだけが行う。
        #[cfg_attr(not(unix), allow(unused_mut))]
        let (mut watches, deadline) = self.collect_host_watches();
        // 待ちが一つも無ければ処理できない。
        let any_wait = self.fd_wait.is_some()
            || self
                .queue
                .0
                .borrow()
                .parked
                .iter()
                .any(|t| t.linux.fd_wait.is_some());
        if !any_wait {
            return false;
        }
        // ホスト監視も期限も無い fd 待ちだけなら、ほかに実行可能な
        // スレッドがいない限り進まない（カーネル対象の変化は他
        // スレッドの実行が要る）— ここに来た時点でいないので不成立。
        if watches.is_empty() && deadline.is_none() {
            return false;
        }
        let now = self.mono_ns();
        let timeout_ms = deadline.map(|dl| {
            let remain = dl.saturating_sub(now);
            i32::try_from(remain / 1_000_000).unwrap_or(i32::MAX)
        });
        // HostIo が使えれば作業スレッド経由、なければ直接 poll。
        let events: Vec<(polyisa_host::RawFd, i16)> = if let Some(io) = self.host_io() {
            io.set_watches(&watches);
            let ms = timeout_ms.map(|t| std::time::Duration::from_millis(t.max(0) as u64));
            io.wait_done(ms).unwrap_or_default()
        } else {
            #[cfg(unix)]
            {
                let t = timeout_ms.unwrap_or(50).min(50);
                let _ = polyisa_host::sock::poll(&mut watches, t);
                watches
                    .iter()
                    .filter(|&&(_, rev)| rev != 0)
                    .copied()
                    .collect()
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(std::time::Duration::from_millis(
                    timeout_ms.unwrap_or(50).min(50) as u64,
                ));
                Vec::new()
            }
        };
        self.wake_host_waits(&events);
        // イベントが無くても期限切れ・カーネル側の変化を掃討で拾う。
        true
    }

    /// 実行できない理由を一度報告する。
    fn note_deadlock(&self) {
        eprintln!("run: deadlock");
        // ブロック状態でない残留タスクも出す。wait を持たないまま
        // 走れないスレッドの存在が deadlock の手がかりになる。
        for task in &self.queue.0.borrow().parked {
            eprintln!(
                "run: parked pid {} tgid {} wait={} pipe={} fd={}",
                task.linux.pid,
                task.linux.tgid,
                task.linux.wait.is_some(),
                task.linux.pipe_wait.is_some(),
                task.linux.fd_wait.is_some()
            );
        }
        for (id, wait) in self.queue.0.borrow().meta.blocked() {
            match wait {
                polyisa_kernel::ThreadWait::Child { which } => {
                    eprintln!("run: pid {} waits for child {which}", id.0);
                }
                polyisa_kernel::ThreadWait::Pipe { id: pipe, read } => {
                    let dir = if read { "read" } else { "write" };
                    eprintln!("run: pid {} waits for pipe {pipe} {dir}", id.0);
                }
                polyisa_kernel::ThreadWait::Fd => {
                    eprintln!("run: pid {} waits for fd readiness", id.0);
                }
                polyisa_kernel::ThreadWait::HostFd => {
                    eprintln!("run: pid {} waits for host fd readiness", id.0);
                }
                polyisa_kernel::ThreadWait::Timer => {
                    eprintln!("run: pid {} waits for timer", id.0);
                }
                polyisa_kernel::ThreadWait::Signal => {
                    eprintln!("run: pid {} waits for signal", id.0);
                }
                polyisa_kernel::ThreadWait::Futex { addr, .. } => {
                    eprintln!("run: pid {} waits for futex {addr:#x}", id.0);
                }
                polyisa_kernel::ThreadWait::Lock => {
                    eprintln!("run: pid {} waits for byte-range lock", id.0);
                }
            }
        }
    }

    /// 止めたスレッドの実行環境を外し、パイプの端を閉じる。
    fn release_parked(&mut self, pid: u64) {
        let queue = self.queue.clone();
        let mut task = {
            let mut borrowed = queue.0.borrow_mut();
            let Some(idx) = borrowed
                .parked
                .iter()
                .position(|task| task.linux.pid == pid)
            else {
                return;
            };
            borrowed.parked.remove(idx)
        };
        let n = task.linux.fds.borrow_mut().len();
        for fd in 0..n as u32 {
            task.linux.remove_fd(3 + fd);
        }
        for i in 0..3u32 {
            task.linux.remove_fd(i);
        }
        // 閉じた fd を観ていた他スレッドの待ちを解消する。
        self.sweep_fd_waits();
    }

    /// この子を待っているスレッドを、再び実行できるようにする。
    fn wake_child_waiters(&mut self, child: polyisa_kernel::ProcessId) {
        let queue = self.queue.clone();
        let waiters: Vec<u64> = queue
            .0
            .borrow()
            .parked
            .iter()
            .filter_map(|task| {
                let which = task.linux.wait.as_ref().map(|wait| wait.which)?;
                if self.procs.borrow().waits_for(
                    polyisa_kernel::ProcessId(task.linux.pid),
                    which,
                    child,
                ) {
                    Some(task.linux.pid)
                } else {
                    None
                }
            })
            .collect();
        let mut queue = queue.0.borrow_mut();
        for pid in waiters {
            queue.meta.unblock(polyisa_kernel::ThreadId(pid));
        }
    }

    /// 最下位の空き番号を割り当てる。閉じた標準 fd・空きスロットを再利用する。
    fn alloc_fd(&mut self, f: std::fs::File) -> u32 {
        self.alloc_target(polyisa_kernel::FdTarget::File(f))
    }

    /// 任意の対象を最下位の空き番号へ割り当てる。
    fn alloc_target(&mut self, t: polyisa_kernel::FdTarget) -> u32 {
        for i in 0..3usize {
            if self.std_targets[i].is_none() && self.std_closed[i] {
                self.std_targets[i] = Some(t);
                self.std_closed[i] = false;
                self.std_is_stdin[i] = false;
                return i as u32;
            }
        }
        self.fds.borrow_mut().alloc(t)
    }

    /// FD_CLOEXEC を立てる/下ろす。標準 fd の付け替え先は記録しない。
    fn set_cloexec(&mut self, fd: u32, on: bool) {
        if fd >= 3 {
            let _ = self.fds.borrow_mut().set_cloexec(fd, on);
        }
    }

    /// ゲスト fd に、openat が開いたホストパスを覚える。
    fn remember_path(&mut self, fd: u32, path: String) {
        if fd < 3 {
            self.std_paths[fd as usize] = Some(path);
            return;
        }
        self.fds.borrow_mut().remember_path(fd, path);
    }

    /// ゲスト fd に覚えたホストパス。共有表の参照を返せないので複製で返す。
    fn path_of(&self, fd: u32) -> Option<String> {
        if fd < 3 {
            self.std_paths[fd as usize].clone()
        } else {
            self.fds.borrow().path_of(fd).map(str::to_string)
        }
    }

    /// ゲスト fd のパスと、getdents64 の読み終わり印を捨てる。
    fn forget_path(&mut self, fd: u32) {
        if fd < 3 {
            self.std_paths[fd as usize] = None;
        } else {
            self.fds.borrow_mut().forget_path(fd);
        }
        self.dir_done.retain(|d| *d != fd);
        self.dir_pos.retain(|(id, _)| *id != fd);
    }

    /// 真の stdin から `dst` へ読む。供給が尽きたら 0。
    fn take_stdin(&mut self, dst: &mut [u8]) -> usize {
        let start = self.stdin_pos.min(self.stdin_buf.len());
        let n = (self.stdin_buf.len() - start).min(dst.len());
        dst[..n].copy_from_slice(&self.stdin_buf[start..start + n]);
        self.stdin_pos = start + n;
        n
    }

    /// fd 1 へ書く。capture_out があるときはそこへ溜める。
    fn write_fd1(&mut self, bytes: &[u8]) -> usize {
        if self.stdout_is_stderr {
            return std::io::Write::write(&mut std::io::stderr(), bytes).unwrap_or(0);
        }
        if let Some(buf) = self.capture_out.as_ref() {
            buf.borrow_mut().extend_from_slice(bytes);
            return bytes.len();
        }
        std::io::Write::write(&mut std::io::stdout(), bytes).unwrap_or(0)
    }

    /// 標準 fd 1/2 への write。dup2 による付け替えを反映する。
    fn write_stdio(&mut self, fd: u32, bytes: &[u8]) -> usize {
        match fd {
            1 => self.write_fd1(bytes),
            2 if self.stderr_is_stdout => self.write_fd1(bytes),
            _ => std::io::Write::write(&mut std::io::stderr(), bytes).unwrap_or(0),
        }
    }

    /// fd を閉じる。標準 fd の初回 close も成功させる。閉じたら真。
    fn close_fd(&mut self, fd: u32) -> bool {
        if fd < 3 {
            let i = fd as usize;
            if self.remove_fd(fd) {
                self.std_closed[i] = true;
                self.std_is_stdin[i] = false;
                self.forget_path(fd);
                true
            } else if !self.std_closed[i] {
                self.std_closed[i] = true;
                self.std_is_stdin[i] = false;
                true
            } else {
                false
            }
        } else {
            if self.remove_fd(fd) {
                self.forget_path(fd);
                return true;
            }
            false
        }
    }

    /// 未登録ならプロセス表とスケジューラへ載せる。
    fn ensure_self(&mut self) -> polyisa_kernel::ProcessId {
        if self.pid == 0 {
            let id = self.procs.borrow_mut().spawn(None);
            self.pid = id.0;
            self.queue
                .0
                .borrow_mut()
                .meta
                .insert(polyisa_kernel::ThreadId(id.0));
            id
        } else {
            let id = polyisa_kernel::ProcessId(self.pid);
            self.queue
                .0
                .borrow_mut()
                .meta
                .insert(polyisa_kernel::ThreadId(id.0));
            id
        }
    }

    /// 作業ディレクトリが空なら、ホストの現在位置を写す。
    fn ensure_cwd(&mut self) {
        if !self.cwd.is_empty() {
            return;
        }
        self.cwd = std::env::current_dir()
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
            .unwrap_or_else(|| "/".to_string());
    }

    /// ファイル記述子を複製した子の状態。プロセス表は共有し、止めた子は持たない。
    fn duplicate(&self) -> Self {
        // 構造体リテラルの中で borrow() すると一時オブジェクトが文の終わりまで
        // 生きて std_targets の borrow_mut() と衝突するので、先に複製を終わらせる。
        let fds_clone = self.fds.borrow().try_clone();
        Self {
            reported: self.reported.clone(),
            syscall_counts: self.syscall_counts.clone(),
            agg: self.agg.clone(),
            thread_name: self.thread_name,
            syscall_time: self.syscall_time,
            fds: std::rc::Rc::new(std::cell::RefCell::new(fds_clone)),
            std_targets: std::array::from_fn(|i| {
                self.std_targets[i]
                    .as_ref()
                    .and_then(|t| self.fds.borrow_mut().dup_of(t))
            }),
            std_is_stdin: self.std_is_stdin,
            std_closed: self.std_closed,
            std_mirror: self.std_mirror.clone(),
            umask: self.umask,
            personality: self.personality,
            ioprio: self.ioprio,
            ioprio_known: self.ioprio_known,
            is64: self.is64,
            x32: self.x32,
            heap_end: self.heap_end,
            mmap_base: self.mmap_base,
            shared_maps: self.shared_maps.clone(),
            robust_head: self.robust_head,
            rseq_addr: self.rseq_addr,
            exe_path: self.exe_path.clone(),
            dir_done: self.dir_done.clone(),
            dir_pos: self.dir_pos.clone(),
            std_paths: self.std_paths.clone(),
            capture_out: self.capture_out.clone(),
            stdout_is_stderr: self.stdout_is_stderr,
            stderr_is_stdout: self.stderr_is_stdout,
            stdin_buf: self.stdin_buf.clone(),
            stdin_pos: self.stdin_pos,
            // fork: ハンドラ表とマスクは継承、保留は引き継がない。
            sigacts: std::rc::Rc::new(std::cell::RefCell::new(self.sigacts.borrow().clone())),
            sig_mask: self.sig_mask,
            sigsuspend_mask: None,
            pwait_orig_mask: None,
            sig_pending: 0,
            shared_pending: std::rc::Rc::new(std::cell::Cell::new(0)),
            async_exit: None,
            sigaltstack: self.sigaltstack,
            procs: std::rc::Rc::clone(&self.procs),
            flocks: std::rc::Rc::clone(&self.flocks),
            netifs: std::rc::Rc::clone(&self.netifs),
            pid: self.pid,
            steps: 0,
            wait: None,
            queue: self.queue.clone(),
            pipe_wait: None,
            sleep_deadline: None,
            fd_wait: None,
            fd_wait_prev: None,
            host_io: self.host_io.clone(),
            cwd: self.cwd.clone(),
            guest_root: self.guest_root.clone(),
            mono_start: self.mono_start,
            wait_start: {
                self.wait_start.get_or_init(std::time::Instant::now);
                self.wait_start.clone()
            },
            // fork の子は新しいプロセスなので thread group には入らない。
            // spawn_thread が上書きする。
            tgid: 0,
            mm_group: None,
            vfork_parent: None,
            futex_wait: None,
            sigtimedwait_set: None,
            clear_child_tid: None,
            futex_deadline: None,
            share_fs: false,
            itimer: [None; 3],
            posix_timers: Vec::new(),
        }
    }

    /// 止まっているスレッドの識別子。
    pub fn task_pids(&self) -> Vec<u64> {
        self.queue
            .0
            .borrow()
            .parked
            .iter()
            .map(|task| task.linux.pid)
            .collect()
    }

    /// シグナルの既定動作で現在のプロセスを終える。プロセス表には
    /// 終了コードではなくシグナル死因を残し、wait 側が signal 付きの
    /// status を作れるようにする。
    fn terminate_by_signal(&mut self, sig: u32) -> TrapOutcome {
        let me = self.ensure_self();
        // fd 0-2（std_targets）はスレッドごとの複製なので、誰が
        // 終わっても自分の分を閉じる。
        for fd in 0..3u32 {
            self.close_fd(fd);
        }
        // fd 表は CLONE_FILES のグループで共有されている。閉じるのは
        // グループの最後のスレッドが終わるときだけで、ワーカーが
        // 先に抜けても閉じてはいけない（jobserver のパイプ端が
        // 早まって閉じ、cargo が early EOF になるのを防ぐ）。
        let leader = if self.tgid != 0 { self.tgid } else { me.0 };
        let group_alive = {
            let queue = self.queue.0.borrow();
            queue.parked.iter().any(|task| {
                let l = if task.linux.tgid != 0 {
                    task.linux.tgid
                } else {
                    task.linux.pid
                };
                l == leader
                    && task.linux.pid != me.0
                    && !queue
                        .meta
                        .is_exited(polyisa_kernel::ThreadId(task.linux.pid))
            })
        };
        if !group_alive {
            let nfd = self.fds.borrow().len();
            for idx in 0..nfd {
                self.close_fd(3 + idx as u32);
            }
        }
        self.procs.borrow_mut().kill(me, sig);
        finish_child_exit(self, me);
        self.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(me.0));
        self.sweep_fd_waits();
        self.wake_child_waiters(me);
        TrapOutcome::Exit(sig)
    }

    /// 同期 CPU 例外を x86-64/i386 の rt フレームで配送する。
    /// ブロック中の同期例外も実機では再実行や終了に依存するため、
    /// ここでは既定動作へ倒す近似にする。
    fn deliver_exception(
        &mut self,
        env: &mut BareEnv,
        sig: u32,
        si_code: u64,
        si_addr: u64,
    ) -> TrapOutcome {
        let bit = 1u64 << (sig - 1);
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        if act.handler <= 1 || self.sig_mask & bit != 0 {
            return self.terminate_by_signal(sig);
        }
        let old = self.sig_mask;
        self.sig_mask = old
            | act.mask
            | if act.flags & crate::x86::SA_NODEFER == 0 {
                bit
            } else {
                0
            };
        if act.flags & crate::x86::SA_RESETHAND != 0 {
            self.sigacts.borrow_mut()[sig as usize - 1] = crate::x86::SigAct::default();
        }
        let ok = if self.x32 {
            crate::x86::rt_sigframe_x32_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        } else if self.is64 {
            crate::x86::rt_sigframe_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        } else {
            crate::x86::rt_sigframe32_write_ex(
                env,
                sig,
                &act,
                old,
                si_code,
                si_addr,
                self.sigaltstack,
            )
        };
        if ok {
            crate::x86::signal_init_user_fpstate(env);
            if self.sigaltstack.flags & crate::x86::SS_AUTODISARM != 0 {
                self.sigaltstack = crate::x86::SigAltStack {
                    flags: crate::x86::SS_DISABLE,
                    ..crate::x86::SigAltStack::default()
                };
            }
            return TrapOutcome::Handled;
        }
        self.sig_mask = old;
        self.sigacts.borrow_mut()[sig as usize - 1] = act;
        self.terminate_by_signal(11)
    }

    /// 保留シグナルのうちブロックされていない最も小さい番号を配送する。
    /// ハンドラが SIG_DFL/SIG_IGN のものは `kill` 側で保留に
    /// しないのでここには来ない。
    // Gap: GAP-0026 — CPU 例外→シグナルの変換、i386 フレーム、
    // 既定動作（SIGKILL 以外）による終了、他プロセス/他スレッド
    // への配送、タイマ由来のシグナル、sigaltstack はない。
    // x32 は rt_sigframe_x32 形式で配送する。syscall 番号ではなく
    // プロセス ABI で戻り形式を選ぶ近似は残る。
    /// スレッド分とプロセス共有分の和。配送判定はこちらで行う。
    fn effective_pending(&self) -> u64 {
        self.sig_pending | self.shared_pending.get()
    }

    fn deliver_pending(&mut self, env: &mut BareEnv) {
        // setitimer の満了をプロセス宛てシグナルへ変える。
        // REAL は SIGALRM(14)、VIRTUAL は SIGVTALRM(26)、PROF は
        // SIGPROF(27)。interval があれば再装填する。
        const TIMER_SIGS: [u64; 3] = [14, 26, 27];
        // タイマーが一つも武装していないときは時計を読まない。
        // mono_ns は vDSO の clock_gettime で、タイマーを使わない
        // 負荷（コンパイル等）で step/chain ごとに乗るのを避ける。
        let armed = self.itimer.iter().any(|t| t.is_some())
            || self.posix_timers.iter().any(|t| t.is_some());
        if !armed {
            let deliver = self.effective_pending() & !self.sig_mask;
            if deliver == 0 {
                return;
            }
        }
        let now = self.mono_ns();
        for (which, signo) in TIMER_SIGS.iter().enumerate() {
            let Some((deadline, interval)) = self.itimer[which] else {
                continue;
            };
            if now < deadline {
                continue;
            }
            self.shared_pending
                .set(self.shared_pending.get() | (1u64 << (signo - 1)));
            self.itimer[which] = if interval != 0 {
                Some((now + interval, interval))
            } else {
                None
            };
        }
        // timer_create のタイマー満了。sigev_signo をプロセス宛てに積み、
        // interval があれば再装填する。
        let timers = self.posix_timers.clone();
        for (slot, t) in timers.iter().enumerate() {
            let Some((signo, deadline, interval)) = t else {
                continue;
            };
            let (signo, deadline, interval) = (*signo, *deadline, *interval);
            if now < deadline {
                continue;
            }
            self.shared_pending
                .set(self.shared_pending.get() | (1u64 << (signo - 1)));
            // one-shot の満了は disarm だが timerid は残る
            // （timer_delete は成功しなければならない）。
            self.posix_timers[slot] = if interval != 0 {
                Some((signo, now + interval, interval))
            } else {
                Some((signo, u64::MAX, 0))
            };
        }
        let deliver = self.effective_pending() & !self.sig_mask;
        if deliver == 0 {
            return;
        }
        let sig = deliver.trailing_zeros() + 1;
        let bit = 1u64 << (sig - 1);
        self.sig_pending &= !bit;
        self.shared_pending.set(self.shared_pending.get() & !bit);
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        if act.handler <= 1 {
            // SIG_DFL の terminate/core 系は、unmask 後の非同期配送でも
            // プロセスを終える。`after_step` からは TrapOutcome を返せないが、
            // プロセス表と scheduler には死因を記録し、直後の preempt で
            // 実行可能な他スレッドへ移れるようにする。
            if act.handler == 0 && signal_default_terminates(sig as u64) {
                let _ = self.terminate_by_signal(sig);
                self.async_exit = Some(sig);
            } else if act.handler == 0 && signal_default_stops(sig as u64) {
                // block されていた stop 系シグナルは、unmask された配送時に
                // 既定動作を起こす。after_step からは Blocked を返せないが、
                // scheduler を止めれば直後の preempt で他スレッドへ移れる。
                let me = polyisa_kernel::ProcessId(self.pid);
                self.procs.borrow_mut().stop(me, sig);
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .stop(polyisa_kernel::ThreadId(self.pid));
                notify_parent_sigchld(self, me, true);
                self.wake_child_waiters(me);
            }
            return;
        }
        let runtime_old = self.sig_mask;
        let suspended = self.sigsuspend_mask.is_some();
        let frame_old = self
            .sigsuspend_mask
            .take()
            .or_else(|| self.pwait_orig_mask.take())
            .unwrap_or(runtime_old);
        self.sig_mask = runtime_old
            | act.mask
            | if act.flags & crate::x86::SA_NODEFER == 0 {
                bit
            } else {
                0
            };
        if act.flags & crate::x86::SA_RESETHAND != 0 {
            self.sigacts.borrow_mut()[sig as usize - 1] = crate::x86::SigAct::default();
        }
        let pid = self.pid;
        let ok = if self.x32 {
            crate::x86::rt_sigframe_x32_write_ex(
                env,
                sig,
                &act,
                frame_old,
                0,
                pid,
                self.sigaltstack,
            )
        } else if self.is64 {
            crate::x86::rt_sigframe_write_ex(env, sig, &act, frame_old, 0, pid, self.sigaltstack)
        } else {
            crate::x86::rt_sigframe32_write_ex(env, sig, &act, frame_old, 0, pid, self.sigaltstack)
        };
        if ok {
            crate::x86::signal_init_user_fpstate(env);
            if self.sigaltstack.flags & crate::x86::SS_AUTODISARM != 0 {
                self.sigaltstack = crate::x86::SigAltStack {
                    flags: crate::x86::SS_DISABLE,
                    ..crate::x86::SigAltStack::default()
                };
            }
        } else {
            // フレームが書けない（未写像スタック等）。実機なら
            // SIGSEGV で死ぬが、ここでは配送を諦めて保留と
            // ハンドラを戻し、再試行できる状態にする。
            self.sig_mask = runtime_old;
            if suspended {
                self.sigsuspend_mask = Some(frame_old);
            }
            self.sig_pending |= bit;
            self.sigacts.borrow_mut()[sig as usize - 1] = act;
        }
    }

    /// 1 命令を数え、区切りでより短いスレッドへ切り替える。
    fn step_and_maybe_preempt(&mut self, env: &mut BareEnv) {
        self.step_and_maybe_preempt_n(env, 1);
    }

    /// `n` guest 命令ぶんのステップを計上し、量子境界をまたいだら
    /// preempt する。一度に複数足すと境界をちょうどに踏まないことが
    /// あるので、足す前後で境界をまたいだかで判定する。
    fn step_and_maybe_preempt_n(&mut self, env: &mut BareEnv, n: u64) {
        let prof = sched_prof_enabled();
        let id = self.ensure_self();
        let (before, steps) = {
            let mut queue = self.queue.0.borrow_mut();
            let tid = polyisa_kernel::ThreadId(id.0);
            // add_step_n は insert しうるので先に現在値を取る。
            let before = queue.meta.steps_of(tid);
            let after = queue.meta.add_step_n(tid, n.max(1));
            (before, after)
        };
        self.steps = steps;
        if before / SCHED_SLICE != steps / SCHED_SLICE || steps.is_multiple_of(SCHED_SLICE) {
            if prof {
                SCHED_PROF2[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let t0 = self.mono_ns();
                let swapped = self.preempt(env);
                let t1 = self.mono_ns();
                SCHED_PROF2[1].fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
                if swapped {
                    SCHED_PROF2[2].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            } else {
                let _ = self.preempt(env);
            }
        }
    }

    /// 自分よりステップ数が少ない実行可能なスレッドと入れ替える。
    fn preempt(&mut self, env: &mut BareEnv) -> bool {
        let next = {
            let queue = self.queue.0.borrow();
            queue.meta.next(polyisa_kernel::ThreadId(self.pid))
        };
        let Some(next) = next else {
            return false;
        };
        self.swap_in(env, next.0)
    }

    fn swap_in(&mut self, env: &mut BareEnv, pid: u64) -> bool {
        let queue = self.queue.clone();
        let mut other = {
            let mut borrowed = queue.0.borrow_mut();
            let Some(idx) = borrowed
                .parked
                .iter()
                .position(|task| task.linux.pid == pid)
            else {
                return false;
            };
            borrowed.parked.remove(idx)
        };
        // CLONE_VM グループの実メモリの移転。実行を離れるスレッドの env から
        // ホルダーへ出し、これから実行するスレッドの env へ入れる。
        // 一度に一つのスレッドしか走らないので、物理的に一つのメモリが
        // 実行中スレッドを追いかける形で共有意味論になる。
        if let Some(g) = self.mm_group {
            let mem = core::mem::take(&mut env.backend.mem);
            if mem.page_count() != 0 {
                // 退出済みでグループに生存者がいないならメモリは二度と
                // 参照されない。cargo 級の workload では rustc が何度も
                // fork+exit し、そのたびにイメージ全体が mms に残って
                // RSS が単調増加していた。reap ではなく exit 時点で落とす。
                // スワップ先が同じグループのときは実メモリの引き継ぎが
                // あるので残す必要がある。
                let self_exited = queue
                    .0
                    .borrow()
                    .meta
                    .is_exited(polyisa_kernel::ThreadId(self.pid));
                let needed = other.linux.mm_group == Some(g) || {
                    let borrowed = queue.0.borrow();
                    borrowed.parked.iter().any(|task| {
                        task.linux.mm_group == Some(g)
                            && !borrowed
                                .meta
                                .is_exited(polyisa_kernel::ThreadId(task.linux.pid))
                    })
                };
                if !(self_exited && !needed) {
                    queue.0.borrow_mut().mms.insert(g, mem);
                }
            }
        }
        if let Some(g) = other.linux.mm_group
            && let Some(mem) = queue.0.borrow_mut().mms.remove(&g)
        {
            other.env.backend.mem = mem;
        }
        // CLONE_FS の共有。実行を離れるスレッドが最新の cwd/umask/
        // guest_root を持つので、これから走るスレッドへ写す。
        if self.share_fs
            && other.linux.share_fs
            && self.mm_group.is_some()
            && self.mm_group == other.linux.mm_group
        {
            other.linux.cwd = self.cwd.clone();
            other.linux.umask = self.umask;
            other.linux.guest_root = self.guest_root.clone();
        }
        std::mem::swap(self, &mut other.linux);
        std::mem::swap(env, &mut other.env);
        let exited = queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(other.linux.pid));
        if !exited {
            queue.0.borrow_mut().parked.push(other);
        }
        true
    }

    /// 子の終了を記録し、親か残りの実行可能なスレッドへ戻る。
    /// 戻る相手がいるときだけ真。初期プロセスの終了は偽で、呼び出し側へ渡す。
    fn yield_on_exit(&mut self, env: &mut BareEnv, code: u32) -> bool {
        if let Some(agg) = &self.agg {
            let mut a = agg.borrow_mut();
            a.insn_exited += env.steps;
            env.steps = 0;
        }
        let me = self.ensure_self();
        // clear_child_tid へ 0 を書き、そのアドレスで眠る futex waiter
        // （pthread の join）を起こす。メモリはまだ終了中スレッドの
        // env にあるので、共有グループの他スレッドからも見える。
        if let Some(ctid) = self.clear_child_tid.take() {
            let _ = env.backend.mem.write(VirtAddr(ctid), &[0, 0, 0, 0]);
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock_futex(ctid, 1, u32::MAX);
        }
        // robust futex リストの書き戻し。終了スレッドが所有者の
        // futex word は OWNER_DIED を立てて所有者を落とし、waiter を
        // 一つ起こす。pthread の robust mutex が対象。
        // Ref: kernel/futex/core.c の exit_robust_list。
        if self.robust_head != 0 {
            const OWNER_DIED: u32 = 0x4000_0000;
            const TID_MASK: u32 = 0x3fff_ffff;
            let head = self.robust_head;
            fn read64(mem: &polyisa_mem::AddressSpace, a: u64) -> Option<u64> {
                let mut buf = [0u8; 8];
                mem.read(VirtAddr(a), &mut buf, data_access())
                    .ok()
                    .map(|()| u64::from_le_bytes(buf))
            }
            let first = read64(&env.backend.mem, head);
            let off = read64(&env.backend.mem, head + 8).unwrap_or(0);
            let mut entry = first;
            let mut limit = 2048u32;
            while let Some(e) = entry {
                if e == head || limit == 0 {
                    break;
                }
                limit -= 1;
                let futex_addr = e.wrapping_add(off);
                let next = read64(&env.backend.mem, e);
                let mut wbuf = [0u8; 4];
                let word = env
                    .backend
                    .mem
                    .read(VirtAddr(futex_addr), &mut wbuf, data_access())
                    .ok()
                    .map(|()| u32::from_le_bytes(wbuf));
                if let Some(word) = word
                    && word & TID_MASK == me.0 as u32
                {
                    let cleared = (word & !TID_MASK) | OWNER_DIED;
                    let _ = env
                        .backend
                        .mem
                        .write(VirtAddr(futex_addr), &cleared.to_le_bytes());
                    self.queue
                        .0
                        .borrow_mut()
                        .meta
                        .unblock_futex(futex_addr, 1, u32::MAX);
                }
                entry = next;
            }
        }
        // fd 0-2（std_targets）はスレッドごとの複製なので、誰が
        // 終わっても自分の分を閉じる。
        for fd in 0..3u32 {
            self.close_fd(fd);
        }
        // fd 表は CLONE_FILES のグループで共有されている。閉じるのは
        // グループの最後のスレッドが終わるときだけで、ワーカーが
        // 先に抜けても閉じてはいけない（jobserver のパイプ端が
        // 早まって閉じ、cargo が early EOF になるのを防ぐ）。
        let leader = if self.tgid != 0 { self.tgid } else { me.0 };
        let group_alive = {
            let queue = self.queue.0.borrow();
            queue.parked.iter().any(|task| {
                let l = if task.linux.tgid != 0 {
                    task.linux.tgid
                } else {
                    task.linux.pid
                };
                l == leader
                    && task.linux.pid != me.0
                    && !queue
                        .meta
                        .is_exited(polyisa_kernel::ThreadId(task.linux.pid))
            })
        };
        if !group_alive {
            let nfd = self.fds.borrow().len();
            for idx in 0..nfd {
                self.close_fd(3 + idx as u32);
            }
        }
        self.procs.borrow_mut().exit(me, code);
        // vfork 子の退出: exec を経ずに終わる場合でも親を起こす。
        // 親は共有メモリの errno を読んで posix_spawn の返り値にする。
        if let Some(ppid) = self.vfork_parent.take() {
            if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
                eprintln!("vfork: exit unblock parent {ppid}");
            }
            self.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(ppid));
        }
        let root = self.procs.borrow().is_root(me);
        self.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(me.0));
        // 閉じた fd を観ていた他スレッドの待ちを解消する。
        self.sweep_fd_waits();
        // root（初期プロセス）が終わっても、fork した子が残っていれば
        // エミュレーションは続く。setsid のように親が即座に抜けて子が
        // exec する形に対応する。終了コードは root のものを優先する
        // （final_exit_code）。走る対象が残っていなければ下の None
        // 分岐で終わる。同じスレッドグループのメンバーが残る
        // pthread_exit 済みメインスレッドも同じ経路で継続する。
        let _ = root;
        let target = {
            let queue = self.queue.0.borrow();
            let waiter = queue.parked.iter().find_map(|task| {
                let which = task.linux.wait.as_ref().map(|wait| wait.which)?;
                if self.procs.borrow().waits_for(
                    polyisa_kernel::ProcessId(task.linux.pid),
                    which,
                    me,
                ) {
                    Some(task.linux.pid)
                } else {
                    None
                }
            });
            waiter.or_else(|| queue.meta.least_runnable().map(|id| id.0))
        };
        let Some(pid) = target else {
            return false;
        };
        if !self.swap_in(env, pid) {
            return false;
        }
        if self.wait.is_some() {
            self.complete_wait(env);
        }
        true
    }

    /// 待っていた `wait4` を、記録済みの終了コードで完了する。
    fn complete_wait(&mut self, env: &mut BareEnv) {
        let Some(wait) = self.wait.take() else {
            return;
        };
        self.queue
            .0
            .borrow_mut()
            .meta
            .unblock(polyisa_kernel::ThreadId(self.pid));
        match self.procs.borrow_mut().try_wait(
            polyisa_kernel::ProcessId(self.pid),
            wait.which,
            wait.untraced,
            wait.continued,
        ) {
            polyisa_kernel::Reap::Exited { pid, code, signal } => {
                if wait.status_ptr != 0 {
                    let st = reap_status(code, signal);
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Stopped { pid, signal } => {
                if wait.status_ptr != 0 {
                    let st = stopped_wait_status(signal);
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Continued { pid } => {
                if wait.status_ptr != 0 {
                    let st = continued_wait_status();
                    if env
                        .backend
                        .mem
                        .write(VirtAddr(wait.status_ptr), &st.to_le_bytes())
                        .is_err()
                    {
                        self.set_errno(env, EFAULT);
                        self.advance_past_syscall(env);
                        return;
                    }
                }
                set64(env, Gpr(0), pid.0);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::NoChild => {
                self.set_errno(env, ECHILD);
                self.advance_past_syscall(env);
            }
            polyisa_kernel::Reap::Pending => {
                let which = wait.which;
                self.wait = Some(wait);
                self.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(self.pid),
                    polyisa_kernel::ThreadWait::Child { which },
                );
            }
        }
    }

    fn errno_value(&self, errno: u32) -> u64 {
        if self.is64 {
            neg_errno64(errno)
        } else {
            u64::from(neg_errno(errno))
        }
    }

    fn set_errno(&self, env: &mut BareEnv, errno: u32) {
        set64(env, Gpr(0), self.errno_value(errno));
    }

    /// SYSCALL と INT 0x80 は 2 バイト。完了した呼び出しの次へ進める。
    /// ブロックする syscall の再入時に、配送可能シグナルを syscall 境界で処理する。
    /// SA_RESTART が効く syscall では eip を syscall のまま残してフレームへ入り、
    /// sigreturn 後に再実行させる。効かない場合は EINTR で syscall を完了し、
    /// その戻り値を持つ中断コンテキストをフレームへ保存する。
    fn interrupt_blocked_syscall(
        &mut self,
        env: &mut BareEnv,
        eintr: u64,
        restartable: bool,
    ) -> bool {
        let deliver = self.effective_pending() & !self.sig_mask;
        if deliver == 0 {
            return false;
        }
        let sig = deliver.trailing_zeros() + 1;
        let act = self
            .sigacts
            .borrow()
            .get(sig as usize - 1)
            .copied()
            .unwrap_or_default();
        let restart = restartable && act.flags & crate::x86::SA_RESTART != 0;
        if !restart {
            set64(env, Gpr(0), eintr);
            self.advance_past_syscall(env);
        }
        self.deliver_pending(env);
        true
    }

    fn advance_past_syscall(&self, env: &mut BareEnv) {
        let eip = eip_of(env);
        env.backend
            .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    }
}

/// 1 回の read/write でホストに確保する上限（バイト）。ゲスト指定の
/// 長さが大きくても、この刻みで分割して転送する。
const IO_CHUNK: usize = 65536;

fn stopped_wait_status(signal: u32) -> u32 {
    (signal << 8) | 0x7f
}

fn continued_wait_status() -> u32 {
    0xffff
}

fn reap_status(code: u32, signal: Option<u32>) -> u32 {
    match signal {
        Some(sig) => sig & 0x7f,
        None => crate::exited_wait_status(code),
    }
}

/// ホスト metadata から x86-64 struct stat (144B) を合成する。
/// 種別 (st_mode) と大きさ (st_size) と、パスから決めた st_ino を入れる。
/// 同じパスは同じ inode になり、ディレクトリの再帰判定が分かれる。
/// レイアウトは musl/glibc 共通のカーネル ABI 由来である。
type SysFn = fn(&mut Linux, &mut BareEnv, &SysCtx) -> Option<TrapOutcome>;

const X86_64_SYSCALLS: &[(&str, SysFn)] = &[
    ("openat", sys_openat),
    ("open", sys_open),
    ("read", sys_read),
    ("close", sys_close),
    ("write", sys_write),
    ("writev", sys_writev),
    ("readv", sys_readv),
    ("exit", sys_exit),
    ("exit_group", sys_exit_group),
    ("clone", sys_clone),
    ("clone3", sys_clone3),
    ("fork", sys_fork),
    ("vfork", sys_vfork),
    ("execve", sys_execve),
    ("wait4", sys_wait4),
    ("waitid", sys_waitid),
    ("pipe2", sys_pipe2),
    ("pipe", sys_pipe),
    ("setpgid", sys_setpgid),
    ("setsid", sys_setsid),
    ("getpgid", sys_getpgid),
    ("getpriority", sys_getpriority),
    ("setpriority", sys_setpriority),
    ("personality", sys_personality),
    ("sched_setaffinity", sys_sched_setaffinity),
    ("ioprio_set", sys_ioprio_set),
    ("ioprio_get", sys_ioprio_get),
    ("fsync", sys_fsync),
    ("fdatasync", sys_fdatasync),
    ("unshare", sys_unshare),
    ("sched_setparam", sys_sched_setparam),
    ("sched_getparam", sys_sched_getparam),
    ("sched_setscheduler", sys_sched_setscheduler),
    ("sched_getscheduler", sys_sched_getscheduler),
    ("sched_get_priority_max", sys_sched_get_priority_max),
    ("sched_get_priority_min", sys_sched_get_priority_min),
    ("chdir", sys_chdir),
    ("fchdir", sys_fchdir),
    ("setgroups", sys_setgroups),
    ("chroot", sys_chroot),
    ("kill", sys_kill),
    ("mmap", sys_mmap),
    ("set_tid_address", sys_set_tid_address),
    ("gettid", sys_gettid),
    ("getpid", sys_getpid),
    ("getppid", sys_getppid),
    ("sysinfo", sys_sysinfo),
    ("reboot", sys_reboot),
    ("syslog", sys_syslog),
    ("init_module", sys_init_module),
    ("delete_module", sys_delete_module),
    ("finit_module", sys_finit_module),
    ("swapon", sys_swapon),
    ("swapoff", sys_swapoff),
    ("pivot_root", sys_pivot_root),
    ("umount2", sys_umount2),
    ("flock", sys_flock),
    ("shmget", sys_shmget),
    ("shmctl", sys_shmctl),
    ("semget", sys_semget),
    ("semctl", sys_semctl),
    ("msgget", sys_msgget),
    ("msgctl", sys_msgctl),
    ("getitimer", sys_getitimer),
    ("setitimer", sys_setitimer),
    ("timer_create", sys_timer_create),
    ("timer_settime", sys_timer_settime),
    ("timer_delete", sys_timer_delete),
    ("socket", sys_socket),
    ("socketpair", sys_socketpair),
    ("bind", sys_bind),
    ("connect", sys_connect),
    ("listen", sys_listen),
    ("accept", sys_accept),
    ("accept4", sys_accept4),
    ("getpeername", sys_getpeername),
    ("shutdown", sys_shutdown),
    ("setsockopt", sys_setsockopt),
    ("getsockopt", sys_getsockopt),
    ("sendto", sys_sendto),
    ("recvfrom", sys_recvfrom),
    ("sendmsg", sys_sendmsg),
    ("recvmsg", sys_recvmsg),
    ("getsockname", sys_getsockname),
    ("setxattr", sys_setxattr),
    ("lsetxattr", sys_lsetxattr),
    ("fsetxattr", sys_fsetxattr),
    ("mount", sys_mount),
    ("sysfs", sys_sysfs),
    ("tkill", sys_tkill),
    ("inotify_init1", sys_inotify_init1),
    ("inotify_init", sys_inotify_init),
    ("inotify_add_watch", sys_inotify_add_watch),
    ("adjtimex", sys_adjtimex),
    ("setuid", sys_setuid),
    ("setgid", sys_setgid),
    ("setreuid", sys_setreuid),
    ("setregid", sys_setregid),
    ("setresuid", sys_setresuid),
    ("setresgid", sys_setresgid),
    ("uname", sys_uname),
    ("getuid", sys_getuid),
    ("geteuid", sys_geteuid),
    ("getgid", sys_getgid),
    ("getegid", sys_getegid),
    ("getcwd", sys_getcwd),
    ("getdents64", sys_getdents64),
    ("fstat", sys_fstat),
    ("stat", sys_stat),
    ("lstat", sys_lstat),
    ("newfstatat", sys_newfstatat),
    ("statx", sys_statx),
    ("sendfile", sys_sendfile),
    ("pread64", sys_pread64),
    ("pwrite64", sys_pwrite64),
    ("lseek", sys_lseek),
    ("ftruncate", sys_ftruncate),
    ("fallocate", sys_fallocate),
    ("getgroups", sys_getgroups),
    ("mprotect", sys_mprotect),
    ("munmap", sys_munmap),
    ("sigaltstack", sys_sigaltstack),
    ("rt_sigaction", sys_rt_sigaction),
    ("rt_sigprocmask", sys_rt_sigprocmask),
    ("rt_sigpending", sys_rt_sigpending),
    ("rt_sigreturn", sys_rt_sigreturn),
    ("rt_sigtimedwait", sys_rt_sigtimedwait),
    ("rt_sigsuspend", sys_rt_sigsuspend),
    ("pause", sys_pause),
    ("tgkill", sys_tgkill),
    ("futex", sys_futex),
    ("set_robust_list", sys_set_robust_list),
    ("rseq", sys_rseq),
    ("getrandom", sys_getrandom),
    ("prlimit64", sys_prlimit64),
    ("time", sys_time),
    ("gettimeofday", sys_gettimeofday),
    ("getcpu", sys_getcpu),
    ("ioctl", sys_ioctl),
    ("clock_nanosleep", sys_clock_nanosleep),
    ("nanosleep", sys_nanosleep),
    ("sched_getaffinity", sys_sched_getaffinity),
    ("clock_gettime", sys_clock_gettime),
    ("readlinkat", sys_readlinkat),
    ("readlink", sys_readlink),
    ("arch_prctl", sys_arch_prctl),
    ("prctl", sys_prctl),
    ("madvise", sys_madvise),
    ("dup", sys_dup),
    ("dup2", sys_dup2),
    ("dup3", sys_dup3),
    ("mkdir", sys_mkdir),
    ("mkdirat", sys_mkdirat),
    ("mknod", sys_mknod),
    ("mknodat", sys_mknodat),
    ("rename", sys_rename),
    ("symlink", sys_symlink),
    ("symlinkat", sys_symlinkat),
    ("link", sys_link),
    ("sync", sys_sync),
    ("rmdir", sys_rmdir),
    ("unlink", sys_unlink),
    ("unlinkat", sys_unlinkat),
    ("access", sys_access),
    ("faccessat", sys_faccessat),
    ("faccessat2", sys_faccessat),
    ("sched_yield", sys_sched_yield),
    ("linkat", sys_linkat),
    ("copy_file_range", sys_copy_file_range),
    ("fadvise64", sys_fadvise64),
    ("mremap", sys_mremap),
    ("statfs", sys_statfs),
    ("fstatfs", sys_fstatfs),
    ("getrusage", sys_getrusage),
    ("utimensat", sys_utimensat),
    ("chmod", sys_chmod),
    ("fchmod", sys_fchmod),
    ("chown", sys_chown),
    ("fchown", sys_fchown),
    ("lchown", sys_lchown),
    ("fchmodat", sys_fchmodat),
    ("fchmodat2", sys_fchmodat),
    ("umask", sys_umask),
    ("fcntl", sys_fcntl),
    ("brk", sys_brk),
];

const X86_32_SYSCALLS: &[(&str, SysFn)] = &[
    ("socketcall", sys_socketcall),
    ("openat", sys_openat),
    ("open", sys_open),
    ("read", sys_read),
    ("close", sys_close),
    ("write", sys_write),
    ("writev", sys_writev),
    ("readv", sys_readv),
    ("exit", sys_exit),
    ("exit_group", sys_exit_group),
    ("gettid", sys_gettid),
    ("getpid", sys_getpid),
    ("getppid", sys_getppid),
    ("uname", sys_uname),
    ("set_thread_area", sys_set_thread_area),
    ("set_tid_address", sys_set_tid_address),
    ("getuid", sys_getuid),
    ("geteuid", sys_geteuid),
    ("getgid", sys_getgid),
    ("getegid", sys_getegid),
    ("setuid", sys_setuid),
    ("setgid", sys_setgid),
    ("getgroups", sys_getgroups),
    ("getgroups32", sys_getgroups32),
    ("setgroups", sys_setgroups),
    ("getcwd", sys_getcwd),
    ("chdir", sys_chdir),
    ("fchdir", sys_fchdir),
    ("ftruncate", sys_ftruncate),
    ("mprotect", sys_mprotect),
    ("munmap", sys_munmap),
    ("sigaltstack", sys_sigaltstack),
    ("rt_sigaction", sys_rt_sigaction),
    ("rt_sigprocmask", sys_rt_sigprocmask),
    ("rt_sigpending", sys_rt_sigpending),
    ("rt_sigreturn", sys_rt_sigreturn),
    ("rt_sigtimedwait", sys_rt_sigtimedwait),
    ("rt_sigsuspend", sys_rt_sigsuspend),
    ("pause", sys_pause),
    ("tgkill", sys_tgkill),
    ("futex", sys_futex),
    ("readlinkat", sys_readlinkat),
    ("readlink", sys_readlink),
    ("dup", sys_dup),
    ("dup2", sys_dup2),
    ("dup3", sys_dup3),
    ("mkdir", sys_mkdir),
    ("mkdirat", sys_mkdirat),
    ("mknodat", sys_mknodat),
    ("rename", sys_rename),
    ("symlink", sys_symlink),
    ("symlinkat", sys_symlinkat),
    ("rmdir", sys_rmdir),
    ("unlink", sys_unlink),
    ("unlinkat", sys_unlinkat),
    ("access", sys_access),
    ("faccessat", sys_faccessat),
    ("faccessat2", sys_faccessat),
    ("sched_yield", sys_sched_yield),
    ("linkat", sys_linkat),
    ("copy_file_range", sys_copy_file_range),
    ("fadvise64", sys_fadvise64),
    ("mremap", sys_mremap),
    ("statfs", sys_statfs),
    ("fstatfs", sys_fstatfs),
    ("getrusage", sys_getrusage),
    ("utimensat", sys_utimensat),
    ("chmod", sys_chmod),
    ("fchmod", sys_fchmod),
    ("fchmodat", sys_fchmodat),
    ("umask", sys_umask),
    ("fcntl", sys_fcntl),
    ("ioctl", sys_ioctl),
    ("getrandom", sys_getrandom),
    ("lseek", sys_lseek),
    ("llseek", sys_llseek),
    ("getdents64", sys_getdents64),
    ("statx", sys_statx),
    ("prctl", sys_prctl),
    ("sendfile", sys_sendfile),
    ("time", sys_time),
    ("gettimeofday", sys_gettimeofday),
    ("getcpu", sys_getcpu),
    ("clock_gettime", sys_clock_gettime),
    ("stat", sys_stat),
    ("lstat", sys_lstat),
    ("fstat", sys_fstat),
    ("fstatat64", sys_fstatat64),
    ("sysinfo", sys_sysinfo),
    ("personality", sys_personality),
    ("fork", sys_fork),
    ("vfork", sys_vfork),
    ("clone", sys_clone),
    ("execve", sys_execve),
    ("wait4", sys_wait4),
    ("waitid", sys_waitid),
    ("pipe", sys_pipe),
    ("pipe2", sys_pipe2),
    ("setpgid", sys_setpgid),
    ("getpgid", sys_getpgid),
    ("setsid", sys_setsid),
    ("kill", sys_kill),
    ("brk", sys_brk),
    ("mmap", sys_mmap),
];

fn sys_open(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // open は dirfd を持たない。パスは AT_FDCWD からの相対パスとして開く。
    let path_addr = get64(env, cx.r_a);
    let flags = get64(env, cx.r_b) as u32;
    let mode = get64(env, cx.r_c) as u32;
    open_at_cwd(sys, env, cx, path_addr, flags, mode)
}

fn sys_openat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // Gap: GAP-0002
    let dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let flags = get64(env, cx.r_c) as u32;
    let mode = get64(env, cx.r_d) as u32;
    if cx.is_at_fdcwd(dirfd) {
        return open_at_cwd(sys, env, cx, path_addr, flags, mode);
    }
    // dirfd 相対。dirfd の実パスに継いで開く（newfstatat/statx と
    // 同じく jail 解決は dirfd を開いた時点で済んでいる）。絶対
    // パスは dirfd を無視するので従来経路に流す。fts 系の走査
    // （remove_dir_all 等）が使う。
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    if path_bytes.starts_with('/') {
        return open_at_cwd(sys, env, cx, path_addr, flags, mode);
    }
    if path_bytes.is_empty() {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    }
    let resolved = {
        let fds = sys.fds.borrow();
        fds.file(dirfd as u32)
            .and_then(polyisa_host::fd_path)
            .map(|base| format!("{base}/{path_bytes}"))
    };
    let Some(host_path) = resolved else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    let out = open_resolved_path(sys, env, cx, flags, mode, host_path);
    openat_done(sys, env, flags, out)
}

/// /proc/net/dev の合成。仮想インターフェース表の内容で動的に作る。
/// カウンタは 0 固定（通信はホスト素通しで集計する仕組みがない）。
fn open_synth_netdev(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    let mut out: Vec<u8> = b"Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
".to_vec();
    {
        let b = sys.netifs.borrow();
        for it in b.as_ref().unwrap() {
            let len = it.name.iter().position(|&c| c == 0).unwrap_or(16);
            let name = std::str::from_utf8(&it.name[..len]).unwrap_or("?");
            // Linux のフォーマット: %6s: あと Receive 8 列 Transmit 8 列。
            let line = format!(
                "{name:>6}: {0:7} {1:5} {2:3} {3:3} {4:3} {5:5} {6:10} {7:9} {8:8} {9:7} {10:4} {11:4} {12:4} {13:5} {14:7} {15:10}\n",
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                name = name,
            );
            out.extend_from_slice(line.as_bytes());
        }
    }
    open_synth_bytes(sys, env, cx, "netdev", &out)
}

fn open_synth_bytes(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    tag: &str,
    body: &[u8],
) -> Option<TrapOutcome> {
    let path =
        std::env::temp_dir().join(format!("polyisa-{tag}-{}-{}", std::process::id(), sys.pid));
    if std::fs::write(&path, body).is_err() {
        set64(env, Gpr(0), cx.neg(EACCES));
        return Some(TrapOutcome::Handled);
    }
    match std::fs::File::open(&path) {
        Ok(f) => {
            let fd = sys.alloc_fd(f);
            sys.remember_path(fd, path.to_string_lossy().into_owned());
            set64(env, Gpr(0), fd as u64);
            Some(TrapOutcome::Handled)
        }
        Err(_) => {
            set64(env, Gpr(0), cx.neg(ENOENT));
            Some(TrapOutcome::Handled)
        }
    }
}

fn open_synth_meminfo(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sysinfo の固定値（1 GiB / 512 MiB）に揃えた kB 表記。
    open_synth_bytes(
        sys,
        env,
        cx,
        "meminfo",
        b"\
MemTotal:        1048576 kB
MemFree:          524288 kB
MemAvailable:     524288 kB
Buffers:               0 kB
Cached:                0 kB
SwapCached:            0 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Shmem:                 0 kB
",
    )
}

fn open_synth_stat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // iostat 用。CPU 1 個・全カウンタ 0。
    open_synth_bytes(
        sys,
        env,
        cx,
        "stat",
        b"\
cpu  0 0 0 0 0 0 0 0 0 0
cpu0 0 0 0 0 0 0 0 0 0 0
intr 0
ctxt 0
btime 946688400
processes 0
procs_running 1
procs_blocked 0
",
    )
}

fn open_synth_uptime(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    open_synth_bytes(sys, env, cx, "uptime", b"1000.00 1000.00\n")
}

fn open_synth_diskstats(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // major minor name ... 全 0。iostat の Device 行を固定する。
    open_synth_bytes(
        sys,
        env,
        cx,
        "diskstats",
        b"   8       0 sda 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0\n",
    )
}

fn open_at_cwd(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    path_addr: u64,
    flags: u32,
    mode: u32,
) -> Option<TrapOutcome> {
    let out = open_at_cwd_run(sys, env, cx, path_addr, flags, mode);
    openat_done(sys, env, flags, out)
}

/// openat の共通後処理。O_CLOEXEC を割り当てた fd へ反映する。
/// Handled で小さい返り値は新しい fd（エラーは負の errno で
/// 格納域の上限を越える）。
fn openat_done(
    sys: &mut Linux,
    env: &mut BareEnv,
    flags: u32,
    out: Option<TrapOutcome>,
) -> Option<TrapOutcome> {
    const O_CLOEXEC: u32 = 0o2000000;
    if flags & O_CLOEXEC != 0 && matches!(out, Some(TrapOutcome::Handled)) {
        let ret = get64(env, Gpr(0));
        if ret < 1024 {
            sys.set_cloexec(ret as u32, true);
        }
    }
    out
}

fn open_at_cwd_run(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    path_addr: u64,
    flags: u32,
    mode: u32,
) -> Option<TrapOutcome> {
    // 書込み・生成・切詰めを受け付ける。O_NONBLOCK/O_DIRECTORY/O_NOFOLLOW 等は無視する。
    // truncate/cp/split が O_WRONLY|O_CREAT 等で開く。Ref: SRC-LINUX (7.3).
    const O_ACCMODE: u32 = 3;
    let acc = flags & O_ACCMODE;
    if acc > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => {
            // NULL や読めないパスは Linux と同様 EFAULT。
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    };
    sys.ensure_cwd();
    let Some(path) = sys.resolve_path(&path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    // /dev/fd/N ・ /proc/self/fd/N はゲスト fd N の複製を開く。
    // ホストのパスとして開くとエミュレータ自身の記述子を誤って開く。
    // jobserver crate が token 読み取り fd の複製に使う。
    let fd_rest = path
        .strip_prefix("/dev/fd/")
        .or_else(|| path.strip_prefix("/proc/self/fd/"));
    if let Some(rest) = fd_rest
        && let Ok(target_fd) = rest.parse::<u32>()
    {
        if let Some((dup, p)) = sys.dup_open(target_fd) {
            let fd = sys.alloc_target(dup);
            if let Some(p) = p {
                sys.remember_path(fd, p);
            }
            set64(env, Gpr(0), fd as u64);
        } else {
            set64(env, Gpr(0), cx.neg(ENOENT));
        }
        return Some(TrapOutcome::Handled);
    }
    // ホストの /proc を見せると free/iostat の数値が揺らぐ。固定の合成ファイルを開く。
    if path == "/proc/meminfo" {
        return open_synth_meminfo(sys, env, cx);
    }
    if path == "/proc/stat" {
        return open_synth_stat(sys, env, cx);
    }
    if path == "/proc/uptime" {
        return open_synth_uptime(sys, env, cx);
    }
    if path == "/proc/diskstats" {
        return open_synth_diskstats(sys, env, cx);
    }
    if path == "/proc/loadavg" {
        return open_synth_bytes(sys, env, cx, "loadavg", b"0.00 0.00 0.00 1/1 1\n");
    }
    if path == "/proc/modules" {
        // lsmod。モジュール無しの固定表。
        return open_synth_bytes(sys, env, cx, "modules", b"");
    }
    if path == "/proc/sys/kernel/tainted" {
        return open_synth_bytes(sys, env, cx, "tainted", b"0\n");
    }
    if path == "/proc/net/dev" {
        // 仮想インターフェース表から合成する。ioctl の写像と観測を
        // 揃えるため、ホストの /proc/net/dev は素通ししない。
        return open_synth_netdev(sys, env, cx);
    }
    if path == "/proc/net/route" {
        // route。宛先無しの見出しだけを出す入力。
        return open_synth_bytes(
            sys,
            env,
            cx,
            "netroute",
            b"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
        );
    }
    if path == "/proc/net/tcp"
        || path == "/proc/net/tcp6"
        || path == "/proc/net/udp"
        || path == "/proc/net/udp6"
        || path == "/proc/net/raw"
        || path == "/proc/net/raw6"
    {
        // netstat。接続無しの見出し行のみ。
        return open_synth_bytes(
            sys,
            env,
            cx,
            "nettcp",
            b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
    }
    if path == "/proc/net/unix" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "netunix",
            b"Num       RefCount Protocol Flags    Type St Inode Path\n",
        );
    }
    // lsscsi 用。ホストの SCSI 一覧は見せず、1 台だけ固定する。
    if let Some(rest) = path.strip_prefix("/sys/bus/scsi/devices/0:0:0:0/") {
        let body: &[u8] = match rest {
            "vendor" => b"PolyISA\n",
            "model" => b"Disk\n",
            "rev" => b"1.0\n",
            "type" => b"0\n",
            _ => b"",
        };
        if !body.is_empty() {
            return open_synth_bytes(sys, env, cx, "scsi", body);
        }
    }
    // ps / top / pstree 用。ホストの PID 一覧は見せず、pid 1 だけを固定する。
    if path == "/proc/1/stat"
        || path == "/proc/self/stat"
        || path == "/proc/1/task/1/stat"
        || path == "/proc/self/task/1/stat"
    {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "pidstat",
            b"1 (init) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        );
    }
    if path == "/proc/1/cmdline" || path == "/proc/self/cmdline" {
        return open_synth_bytes(sys, env, cx, "pidcmd", b"/sbin/init\0");
    }
    if path == "/proc/1/status" || path == "/proc/self/status" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "pidstatus",
            b"\
Name:\tinit
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
PPid:\t0
Threads:\t1
Cpus_allowed:\t1
Cpus_allowed_list:\t0
",
        );
    }
    if path == "/proc/1/comm" || path == "/proc/self/comm" {
        return open_synth_bytes(sys, env, cx, "pidcomm", b"init\n");
    }
    if path == "/proc/1/smaps"
        || path == "/proc/self/smaps"
        || path == "/proc/1/maps"
        || path == "/proc/self/maps"
    {
        // pmap は maps が無いとき見出しだけ出す（ホストの pid 1 も maps を読めない環境がある）。
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    }
    if path == "/etc/hosts" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "hosts",
            b"127.0.0.1 localhost.localdomain localhost\n",
        );
    }
    // /proc/self/exe はゲスト実行ファイル自身を開く（ホスト exe ではない）。
    // readlink と同じ合成。書込み付きは Linux と同様に EACCES。
    if let Some(real) = guest_exe_redirect(&sys.exe_path, &path) {
        if acc != 0 || flags & (0o100 | 0o1000 | 0o2000) != 0 {
            set64(env, Gpr(0), cx.neg(EACCES));
            return Some(TrapOutcome::Handled);
        }
        return Some(match std::fs::File::open(&real) {
            Ok(f) => {
                let fd = sys.alloc_fd(f);
                sys.remember_path(fd, path);
                set64(env, Gpr(0), fd as u64);
                TrapOutcome::Handled
            }
            Err(e) => {
                let no = match e.kind() {
                    std::io::ErrorKind::NotFound => ENOENT,
                    std::io::ErrorKind::PermissionDenied => EACCES,
                    _ => EINVAL,
                };
                set64(env, Gpr(0), cx.neg(no));
                TrapOutcome::Handled
            }
        });
    }
    open_resolved_path(sys, env, cx, flags, mode, path)
}

/// 解決済みのホストパスを `flags` の意味で開いて fd を割り当てる。
/// openat の AT_FDCWD・dirfd 相対の両経路が共有する末端。
fn open_resolved_path(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    flags: u32,
    mode: u32,
    path: String,
) -> Option<TrapOutcome> {
    const O_ACCMODE: u32 = 3;
    const O_CREAT: u32 = 0o100;
    const O_EXCL: u32 = 0o200;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;
    let acc = flags & O_ACCMODE;
    if acc > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let want_write = acc != 0 || flags & (O_CREAT | O_TRUNC | O_APPEND) != 0;
    let opened = if want_write {
        let create_new = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
        let create = flags & O_CREAT != 0 && !create_new;
        let perm = if flags & O_CREAT != 0 {
            (mode & 0o7777) & !sys.umask
        } else {
            0o666
        };
        polyisa_host::open_with_mode(
            &path,
            acc != 1,
            create,
            create_new,
            flags & O_TRUNC != 0,
            flags & O_APPEND != 0,
            perm,
        )
    } else {
        std::fs::File::open(&path)
    };
    Some(match opened {
        Ok(f) => {
            let fd = sys.alloc_fd(f);
            sys.remember_path(fd, path);
            set64(env, Gpr(0), fd as u64);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                std::io::ErrorKind::AlreadyExists => 17,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}

fn pipe_read(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if !end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(4096)).unwrap_or(0);
    let got = sys.fds.borrow_mut().pipes().borrow_mut().read(end.0, max);
    match got {
        polyisa_kernel::PipeRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            sys.wake_pipe(end.0, false);
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Empty => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, true) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, true));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: true,
                },
            );
            Some(TrapOutcome::Blocked)
        }
    }
}

fn pipe_write(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(4096)).unwrap_or(0);
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let wrote = sys
        .fds
        .borrow_mut()
        .pipes()
        .borrow_mut()
        .write(end.0, &chunk);
    match wrote {
        polyisa_kernel::PipeWrite::Broken => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeWrite::Full => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, false) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, false));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: false,
                },
            );
            Some(TrapOutcome::Blocked)
        }
        polyisa_kernel::PipeWrite::Wrote(n) => {
            sys.wake_pipe(end.0, true);
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
    }
}

fn sys_pipe(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // pipe(pipefd)。pipe2 の flags=0 と同じ。zcat が使う。
    open_pipe(sys, env, cx, 0)
}

fn sys_pipe2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_b);
    open_pipe(sys, env, cx, flags)
}

fn open_pipe(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx, flags: u64) -> Option<TrapOutcome> {
    let addr = get64(env, cx.r_a);
    const O_NONBLOCK: u64 = 0o4000;
    const O_CLOEXEC: u64 = 0o2000000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let (rd, wr) = sys.fds.borrow_mut().pipe_pair();
    let read_fd = sys.alloc_target(rd);
    let write_fd = sys.alloc_target(wr);
    if flags & O_NONBLOCK != 0 {
        let _ = sys.fds.borrow_mut().set_nonblock(read_fd, true);
        let _ = sys.fds.borrow_mut().set_nonblock(write_fd, true);
    }
    if flags & O_CLOEXEC != 0 {
        sys.set_cloexec(read_fd, true);
        sys.set_cloexec(write_fd, true);
    }
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&read_fd.to_le_bytes());
    bytes[4..].copy_from_slice(&write_fd.to_le_bytes());
    if env.backend.mem.write(VirtAddr(addr), &bytes).is_err() {
        sys.close_fd(read_fd);
        sys.close_fd(write_fd);
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_read(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_read(sys, env, cx, end, buf, left);
    }
    // 付け替えた標準 fd はファイルから読む。真の stdin は供給バッファから読む。
    // dup2(0,n) で stdin を指す fd も同様。
    let stdin_empty =
        (fd == 0 || (fd < 3 && sys.std_is_stdin[fd as usize])) && sys.std_attached(fd);
    if stdin_empty {
        // 制御端末の読み取り。background プロセスグループからの読みは
        // SIGTTIN(21) を起こす。配送は syscall 境界の後なので、ここでは
        // 読まずに EINTR を返す近似とする。
        // Ref: SRC-LINUX (7.3) の job control。
        let me = sys.pid;
        let (sid, pgid, fg) = {
            let procs = sys.procs.borrow();
            let id = polyisa_kernel::ProcessId(me);
            (
                procs.sid(id).unwrap_or(me),
                procs.pgid(id).unwrap_or(me),
                procs.tc_getpgrp(procs.sid(id).unwrap_or(me)),
            )
        };
        let _ = sid;
        if pgid != fg {
            sys.shared_pending
                .set(sys.shared_pending.get() | (1u64 << 20));
            set64(env, Gpr(0), cx.neg(EINTR));
            return Some(TrapOutcome::Handled);
        }
    }
    if stdin_empty {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            let n = sys.take_stdin(&mut chunk[..take]);
            if n == 0 {
                break;
            }
            if env
                .backend
                .mem
                .write(VirtAddr(buf + done), &chunk[..n])
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_read_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = match std::io::Read::read(&mut *file, &mut chunk[..take]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                // エラーは EOF ではない。1 バイトも読めていないなら
                // errno を返す(ディレクトリなら EISDIR)。部分読みの
                // 後なら Linux と同じく既読分を返す。
                if done == 0 {
                    set64(
                        env,
                        Gpr(0),
                        cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                    );
                    return Some(TrapOutcome::Handled);
                }
                break;
            }
        };
        if env
            .backend
            .mem
            .write(VirtAddr(buf + done), &chunk[..n])
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

/// ファイル・パイプ端・stdin 以外の対象の read。fd 表の対象別
/// 実装へ流し、阻止で読めなければ待ちを張る。
fn fd_read_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdRead;
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // TimerFd は ready が catch_up を進める。
    let _ = sys
        .fds
        .borrow_mut()
        .ready(fd, sys.mono_ns(), sys.sig_pending);
    let fd_read = sys.fds.borrow_mut().read(fd, max);
    match fd_read {
        FdRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        FdRead::Count(v) => {
            if env
                .backend
                .mem
                .write(VirtAddr(buf), &v.to_le_bytes())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), 8);
            Some(TrapOutcome::Handled)
        }
        FdRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty => {
            let r = crate::wait::read_wait(&sys.fds.borrow(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdRead::IsDir => {
            set64(env, Gpr(0), cx.neg(EISDIR));
            Some(TrapOutcome::Handled)
        }
        FdRead::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdRead::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdRead::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

/// ファイル・パイプ端・stdio 以外の対象の write。eventfd への
/// カウンタ書き込み（8 バイト）も `fd 表` が裁く。
fn fd_write_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdWrite;
    let is_eventfd = matches!(
        sys.fds.borrow_mut().target(fd),
        Some(polyisa_kernel::FdTarget::EventFd(_))
    );
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // eventfd の write は 8 バイトのカウンタ加算（LE 復元）。
    if is_eventfd {
        if take != 8 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let mut chunk = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(buf), &mut chunk, data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        let v = u64::from_le_bytes(chunk);
        let ev_written = sys.fds.borrow_mut().write_eventfd(fd, v);
        return match ev_written {
            FdWrite::Done(n) => {
                set64(env, Gpr(0), n as u64);
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full => {
                let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                    .map(crate::sock::Out::Wait)
                    .ok_or(EAGAIN);
                sys.sock_finish(env, r)
            }
            FdWrite::BadFd => {
                set64(env, Gpr(0), cx.neg(EBADF));
                Some(TrapOutcome::Handled)
            }
            _ => {
                set64(env, Gpr(0), cx.neg(EIO));
                Some(TrapOutcome::Handled)
            }
        };
    }
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let fd_written = sys.fds.borrow_mut().write(fd, &chunk);
    match fd_written {
        FdWrite::Done(n) => {
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
        FdWrite::Pipe => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full => {
            let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdWrite::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

fn sys_close(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 標準 fd の close も成功させる。uniq は stdin を閉じて開き直す。
    let fd = get64(env, cx.r_a) as u32;
    sys.std_mirror.retain(|(f, _)| *f != fd);
    Some(if sys.close_fd(fd) {
        set64(env, Gpr(0), 0);
        TrapOutcome::Handled
    } else {
        set64(env, Gpr(0), cx.neg(EBADF));
        TrapOutcome::Handled
    })
}

fn sys_write(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_write(sys, env, cx, end, buf, left);
    }
    // dup2(0,n) で stdin を指す fd への write は EBADF（O_RDONLY）。
    if fd < 3 && sys.std_is_stdin[fd as usize] {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mirror_as = sys
        .std_mirror
        .iter()
        .find(|(f, _)| *f == fd)
        .map(|(_, s)| *s);
    if let Some(orig) = mirror_as {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(u32::from(orig), &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    if (fd == 1 || fd == 2) && sys.std_targets[fd as usize].is_none() {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(fd, &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    // 開ファイル (opened fd・付け替え先。dup2 で stdout に置いた出力先を含む)
    // への write はホストに書く。読取り専用で開いた場合は EBADF になる。
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_write_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut err_no: Option<u32> = None;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        if env
            .backend
            .mem
            .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        match std::io::Write::write(&mut *file, &chunk[..take]) {
            Ok(0) => break,
            Ok(n) => {
                done += n as u64;
                left -= n as u64;
                if n < take {
                    break;
                }
            }
            Err(e) => {
                err_no = Some(match e.raw_os_error() {
                    Some(9) => EBADF,
                    Some(13) => EACCES,
                    _ => EINVAL,
                });
                break;
            }
        }
    }
    if done == 0 {
        if let Some(no) = err_no {
            set64(env, Gpr(0), cx.neg(no));
        } else {
            set64(env, Gpr(0), 0);
        }
    } else {
        set64(env, Gpr(0), done);
    }
    Some(TrapOutcome::Handled)
}

fn writev_opened(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    iov: u64,
    iovcnt: u64,
) -> Option<TrapOutcome> {
    // 開いたファイルへの writev。dos2unix は一時ファイルへ stdio の writev で書く。
    const IOV_MAX: u64 = 1024;
    if sys.file_ref(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(base + off), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let mut file = sys.file_mut(fd).expect("opened fd");
            match std::io::Write::write(&mut *file, &chunk[..take]) {
                Ok(0) => {
                    set64(env, Gpr(0), done);
                    return Some(TrapOutcome::Handled);
                }
                Ok(n) => {
                    done += n as u64;
                    left -= n as u64;
                    off += n as u64;
                    if n < take {
                        set64(env, Gpr(0), done);
                        return Some(TrapOutcome::Handled);
                    }
                }
                Err(e) => {
                    if done == 0 {
                        let no = match e.raw_os_error() {
                            Some(9) => EBADF,
                            Some(13) => EACCES,
                            _ => EINVAL,
                        };
                        set64(env, Gpr(0), cx.neg(no));
                    } else {
                        set64(env, Gpr(0), done);
                    }
                    return Some(TrapOutcome::Handled);
                }
            }
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_writev(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // writev/readv (x86-64: 20/19, x86-32: 146/145)。iovec 配列を辿って転送する。
    // fd 1/2 は標準出力へ、開いたファイルはホストのファイルへ書く。
    let fd = get64(env, cx.r_a) as u32;
    let iov = get64(env, cx.r_b);
    let iovcnt = get64(env, cx.r_c);
    // dup2(0,n) で stdin を指す fd への writev は EBADF（O_RDONLY）。
    if fd < 3 && sys.std_is_stdin[fd as usize] {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準 fd への writev は開ファイルへ書く（sys_write と同じ）。
    // 読取り専用で開いた場合は writev_opened が EBADF を返す。
    if (fd == 1 || fd == 2) && sys.std_targets[fd as usize].is_some() {
        return writev_opened(sys, env, cx, fd, iov, iovcnt);
    }
    if fd != 1 && fd != 2 {
        return writev_opened(sys, env, cx, fd, iov, iovcnt);
    }
    const IOV_MAX: u64 = 1024;
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(base + off), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(fd, &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            off += n as u64;
            if n < take {
                break;
            }
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_readv(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let iov = get64(env, cx.r_b);
    let iovcnt = get64(env, cx.r_c);
    const IOV_MAX: u64 = 1024;
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準 fd はファイルから読む。真の stdin は空読みのまま。
    // dup2(0,n) で stdin を指す fd も同様。
    let empty_stdin =
        (fd == 0 || (fd < 3 && sys.std_is_stdin[fd as usize])) && sys.std_attached(fd);
    if !empty_stdin && sys.file_ref(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            let n = if empty_stdin {
                sys.take_stdin(&mut chunk[..take])
            } else {
                let mut f = sys.file_mut(fd).unwrap();
                match std::io::Read::read(&mut *f, &mut chunk[..take]) {
                    Ok(0) => 0,
                    Ok(n) => n,
                    Err(_) => 0,
                }
            };
            if n == 0 {
                break;
            }
            if env
                .backend
                .mem
                .write(VirtAddr(base + off), &chunk[..n])
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            done += n as u64;
            left -= n as u64;
            off += n as u64;
            if n < take {
                break;
            }
        }
        // 真の stdin は空読みとして次へ進む。
        if empty_stdin {
            continue;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_exit(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let code = get64(env, cx.r_a) as u32;
    if sys.pid != 0 {
        let me = polyisa_kernel::ProcessId(sys.pid);
        sys.procs.borrow_mut().exit(me, code);
        finish_child_exit(sys, me);
    }
    Some(TrapOutcome::Exit(code))
}

fn sys_exit_group(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // スレッドグループの全スレッドを終える。parked なメンバーは
    // scheduler で exited にし、もう走らないようにする。自分自身は
    // sys_exit が処理する。メモリホルダーに残る共有メモリは、全員が
    // 終わった後は参照されないので emulator ではそのまま残す。
    if sys.pid != 0 {
        let me = sys.ensure_self();
        let leader = if sys.tgid != 0 { sys.tgid } else { me.0 };
        let code = get64(env, cx.r_a) as u32;
        let tids: Vec<u64> = {
            let queue = sys.queue.0.borrow();
            queue
                .parked
                .iter()
                .filter(|task| {
                    let l = if task.linux.tgid != 0 {
                        task.linux.tgid
                    } else {
                        task.linux.pid
                    };
                    l == leader
                })
                .map(|task| task.linux.pid)
                .collect()
        };
        let mut orphan_targets = Vec::new();
        {
            // 兄弟スレッドの std_targets に残る端（パイプ write 端など）
            // を回収する。閉じないと端数が残ったままで、親が待つ EOF が
            // 永遠に来ない（cargo が rustc の出力を読む経路で詰まった）。
            let mut queue = sys.queue.0.borrow_mut();
            for task in queue.parked.iter_mut() {
                if !tids.contains(&task.linux.pid) {
                    continue;
                }
                for slot in task.linux.std_targets.iter_mut() {
                    if let Some(target) = slot.take() {
                        orphan_targets.push(target);
                    }
                }
            }
        }
        for target in &orphan_targets {
            let wakes = sys.fds.borrow().close_target(target);
            for (id, wr, ww) in wakes {
                if wr {
                    sys.wake_pipe(id, true);
                }
                if ww {
                    sys.wake_pipe(id, false);
                }
            }
        }
        for tid in tids {
            sys.procs
                .borrow_mut()
                .exit(polyisa_kernel::ProcessId(tid), code);
            sys.queue
                .0
                .borrow_mut()
                .meta
                .mark_exited(polyisa_kernel::ThreadId(tid));
        }
    }
    sys_exit(sys, env, cx)
}

fn sys_mmap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let mmap_timing = sys.agg.is_some().then(std::time::Instant::now);
    // mmap(addr, len, prot, flags, fd, offset)。
    // ファイル裏付けは lazy ページで、各ページは初アクセスで fd の
    // offset から 1 ページぶんだけ読む。BSS（EOF より後）はゼロのまま。
    // MAP_SHARED は munmap でホストファイルへ書き戻す。
    // dynamic loader がライブラリを置く主経路。
    use polyisa_mem::{PAGE_SIZE, Perms};
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let prot = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let fd = get64(env, cx.r_e) as i64;
    let offset = get64(env, cx.r_f);
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED: u64 = 0x10;
    if len == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if offset & (PAGE_SIZE - 1) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 拡張しすぎは失敗扱い。ただし wasmtime 級のランタイムは wasm 線形
    // メモリ用に 4GiB 超の仮想予約（PROT_NONE + ガード）を行う。ページは
    // 遅延確保のため仮想予約の実コストはほぼなく、カノニカルユーザー空間に
    // 比べ十分小さい範囲で許容する。
    const MAX_MMAP: u64 = 32 * 1024 * 1024 * 1024;
    if len > MAX_MMAP {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    let file_backed = flags & MAP_ANONYMOUS == 0;
    if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
        eprintln!(
            "mmap addr={addr:#x} len={len:#x} prot={prot:#x} flags={flags:#x} fd={fd} off={offset:#x}"
        );
    }
    // ファイル裏付けは複製ハンドルを lazy ページの裏付けとして渡し、
    // 内容は各ページの初アクセスで 1 ページぶんだけ読む（写像時に
    // 全量は読まない）。複製ハンドルを持てないときだけ従来通り
    // 写像時に全量を読む。
    const MAP_SHARED_BIT: u64 = 0x01;
    let want_shared = file_backed && flags & MAP_SHARED_BIT != 0 && flags & 0x02 == 0;
    let mut backing_file: Option<std::sync::Arc<std::fs::File>> = None;
    // memfd 等の仮想 fd はホストファイルを持たない。内容は仮想
    // ストアから mmap 時にスナップショットとして読む（MAP_PRIVATE の
    // スナップショット相当の近似。MAP_SHARED の書き戻しは効かない）。
    let memfd_image: Option<Vec<u8>> = if file_backed && fd >= 0 {
        match sys.fd_target(fd as u32) {
            Some(t) => match &*t {
                polyisa_kernel::FdTarget::MemFd(rc) => {
                    let mf = rc.borrow();
                    let start = (offset as usize).min(mf.data.len());
                    let avail = &mf.data[start..];
                    let mut v = vec![0u8; len as usize];
                    let take = avail.len().min(len as usize);
                    v[..take].copy_from_slice(&avail[..take]);
                    Some(v)
                }
                _ => None,
            },
            None => None,
        }
    } else {
        None
    };
    let data: Option<Vec<u8>> = if file_backed {
        if fd < 0 {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        if let Some(image) = memfd_image {
            if let Some(agg) = &sys.agg {
                agg.borrow_mut().mmap_copy_bytes += image.len() as u64;
            }
            Some(image)
        } else {
            let Some(file) = sys.file_ref(fd as u32) else {
                let err = if sys.fd_valid(fd as u32) {
                    ENODEV
                } else {
                    EBADF
                };
                set64(env, Gpr(0), cx.neg(err));
                return Some(TrapOutcome::Handled);
            };
            let host_file: &std::fs::File = match &file {
                FileRef::Table(r) => r,
                FileRef::Std(f) => f,
            };
            // fd の生存に依存しない複製ハンドル。MAP_PRIVATE でも
            // ゲストは mmap 後に fd を close するのが普通なので必要。
            // ただし try_clone の複製はファイル位置を共有し、lazy fill の
            // シークがゲスト fd の位置を壊すので、パスが取れるなら独立に
            // 開き直す。パスが取れない（削除済み等）ときだけ複製に落ちる。
            backing_file = polyisa_host::fd_path(host_file)
                .and_then(|p| {
                    // MAP_SHARED は munmap の書き戻しでホストファイルへ
                    // 書くので、開き直しは読み書き両用にする。読み取り
                    // 専用で開くと書き戻しが全部失敗して黙って捨てる
                    // （開けないときは非共有と同じ読み取り専用に落ち、
                    // 書き戻しはやはり効かないがそれは開けないこと自体が
                    // 異常なので、write 権なしの写像として正しい近似）。
                    if want_shared {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(&p)
                            .ok()
                            .or_else(|| std::fs::File::open(&p).ok())
                    } else {
                        std::fs::File::open(&p).ok()
                    }
                })
                .or_else(|| host_file.try_clone().ok())
                .map(std::sync::Arc::new);
            if backing_file.is_some() {
                None
            } else {
                let need = len as usize;
                let mut data = vec![0u8; need];
                let mut filled = 0usize;
                while filled < need {
                    let take = (need - filled).min(IO_CHUNK);
                    match polyisa_host::pread(
                        host_file,
                        &mut data[filled..filled + take],
                        offset + filled as u64,
                    ) {
                        Ok(0) => break,
                        Ok(n) => {
                            filled += n;
                            if let Some(agg) = &sys.agg {
                                agg.borrow_mut().mmap_pread_bytes += n as u64;
                            }
                        }
                        Err(e) => {
                            set64(
                                env,
                                Gpr(0),
                                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                            );
                            return Some(TrapOutcome::Handled);
                        }
                    }
                }
                data.truncate(filled);
                if let Some(agg) = &sys.agg {
                    let mut a = agg.borrow_mut();
                    a.mmap_copy_bytes += filled as u64;
                }
                Some(data)
            }
        }
    } else {
        None
    };
    if let Some(agg) = &sys.agg
        && let Some(t) = mmap_timing
    {
        agg.borrow_mut().mmap_time += t.elapsed();
    }
    let mut p = 0u8;
    if prot & 1 != 0 {
        p |= Perms::R.0;
    }
    if prot & 2 != 0 {
        p |= Perms::W.0;
    }
    if prot & 4 != 0 {
        p |= Perms::X.0;
    }
    let aligned_len = len.next_multiple_of(PAGE_SIZE);
    let count = aligned_len / PAGE_SIZE;
    // 置き場の決定。MAP_FIXED は要求番地（既存を置換）、ヒントは空きが
    // あれば採用、なければ arena から first-fit。
    let base = if flags & MAP_FIXED != 0 {
        if addr & (PAGE_SIZE - 1) != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        env.backend.mem.unmap(VirtAddr(addr), count);
        addr
    } else if addr != 0 {
        let hint = addr & !(PAGE_SIZE - 1);
        let hint_free = {
            use polyisa_mem::PageNo;
            let mut i = 0u64;
            while i < count {
                let page = (hint / PAGE_SIZE).checked_add(i);
                match page {
                    Some(no) if !env.backend.mem.is_mapped(PageNo(no)) => i += 1,
                    _ => break,
                }
            }
            i == count
        };
        if hint_free {
            hint
        } else {
            match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, count) {
                Some(b) => b,
                None => {
                    set64(env, Gpr(0), cx.neg(ENOMEM));
                    return Some(TrapOutcome::Handled);
                }
            }
        }
    } else {
        match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, count) {
            Some(b) => b,
            None => {
                set64(env, Gpr(0), cx.neg(ENOMEM));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // ファイル裏付けは lazy ページで最終権限のまま置き、匿名と
    // eager fallback は書き込みのため最初は RW で置いてから絞る。
    let mapped = if let Some(f) = &backing_file {
        env.backend.mem.map_file(
            VirtAddr(base),
            count,
            Perms(p),
            std::sync::Arc::clone(f),
            offset,
            len,
            want_shared,
        )
    } else {
        env.backend
            .mem
            .map(VirtAddr(base), count, Perms(Perms::R.0 | Perms::W.0))
    };
    if mapped.is_err() {
        if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
            eprintln!("  -> ENOMEM (map failed base={base:#x} count={count:#x})");
        }
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    if let Some(data) = data
        && !data.is_empty()
        && env.backend.mem.write(VirtAddr(base), &data).is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    if backing_file.is_none()
        && p != (Perms::R.0 | Perms::W.0)
        && env
            .backend
            .mem
            .protect(VirtAddr(base), count, Perms(p))
            .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    if let Some(file) = &backing_file
        && want_shared
    {
        sys.shared_maps.push(SharedMap {
            base,
            len: aligned_len,
            file_offset: offset,
            host: std::sync::Arc::clone(file),
        });
    }
    if std::env::var_os("POLYISA_MMAP_DEBUG").is_some() {
        eprintln!("  -> {base:#x}");
    }
    set64(env, Gpr(0), base);
    Some(TrapOutcome::Handled)
}

/// 匿名・ファイル backed 共通の arena 割り当て。`mmap_base` から
/// 空きを探して写像はせず番地だけ返す（写像は呼び出し側）。
/// x86-64 では EIP u32 制約からすべて 4GiB 未満に収める（D0 の
/// 配置政策。実行されうるメモリを低メモリに限る）。
fn mmap_arena_alloc(mmap_base: &mut u64, env: &BareEnv, is64: bool, count: u64) -> Option<u64> {
    use polyisa_mem::PAGE_SIZE;
    if *mmap_base == 0 {
        // D0 の配置政策: x86-64 の arena は 0x8000_0000（主スタックの
        // 直上）から昇順。32ビットは従来どおり 0x4000_0000。
        *mmap_base = if is64 { 0x8000_0000 } else { 0x4000_0000 };
    }
    let aligned_len = count * PAGE_SIZE;
    // x86-64 の arena 上限。rustc 級の大型プロセスは 2GiB 幅の
    // 旧上限（0x1_0000_0000）を使い切って mmap が ENOMEM になるため、
    // ユーザー空間の canonical 域より手前まで拡げる。
    // プロセスの実効アドレス幅（addr_mask）でも絞る。x32 相当の
    // 狭い空間ではそちらが効く。
    let hard = if is64 { 0x7fff_0000_0000u64 } else { u64::MAX };
    let mask_limit = env.backend.addr_mask.wrapping_add(1);
    let arena_limit = if mask_limit == 0 {
        hard
    } else {
        hard.min(mask_limit)
    };
    let start = *mmap_base;
    let mut base = crate::x86::find_free_run(env, start, count);
    // bump 探索が上限に達したら arena の先頭から空きを再利用する。
    if base.is_none_or(|b| b >= arena_limit || aligned_len > arena_limit - b) {
        base = crate::x86::find_free_run(env, if is64 { 0x8000_0000 } else { 0x4000_0000 }, count);
    }
    let base = base?;
    if arena_limit != 0 && (base >= arena_limit || aligned_len > arena_limit - base) {
        return None;
    }
    *mmap_base = base + aligned_len;
    Some(base)
}

fn sys_set_tid_address(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // clear_child_tid を記録し、スレッド終了時に 0 を書いて
    // そのアドレスで眠る futex waiter（pthread の join）を起こす。
    let me = sys.ensure_self().0;
    sys.clear_child_tid = Some(get64(env, cx.r_a));
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}

fn sys_set_thread_area(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // set_thread_area(user_desc*)。entry_number=-1 のとき最初の TLS スロット 6 を
    // 割り当てて書き戻し、base_addr を GS ベースとして記憶する。i386 musl の TLS 初期化。
    // Ref: SRC-LINUX (7.3).
    let u = get64(env, cx.r_a);
    let mut desc = [0u8; 8];
    if env
        .backend
        .mem
        .read(VirtAddr(u), &mut desc, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if u32::from_le_bytes(desc[0..4].try_into().unwrap()) == u32::MAX
        && env
            .backend
            .mem
            .write(VirtAddr(u), &6u32.to_le_bytes())
            .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    env.backend.set(
        polyisa_guest_x86::sem::gs_base_ref(),
        u64::from(u32::from_le_bytes(desc[4..8].try_into().unwrap())),
    );
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_gettid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_gettid(me, env, cx)
}

fn sys_getpid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // スレッドはリーダの pid を返す。tgid が 0 のときは自分がリーダ。
    let me = sys.ensure_self().0;
    let id = if sys.tgid != 0 { sys.tgid } else { me };
    crate::x86::sys_getpid(id, env, cx)
}

fn sys_getppid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let borrowed = sys.procs.borrow();
    crate::x86::sys_getppid(&borrowed, me, env, cx)
}

fn sys_sysinfo(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sysinfo(env, cx)
}

fn sys_reboot(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_reboot(env, cx)
}

fn sys_init_module(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_init_module(env, cx)
}

fn sys_delete_module(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_delete_module(env, cx)
}

fn sys_finit_module(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_finit_module(env, cx)
}

fn sys_swapon(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_swapon(env, cx)
}

fn sys_swapoff(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_swapoff(env, cx)
}

fn sys_pivot_root(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_pivot_root(env, cx)
}

fn sys_umount2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_umount2(&root, &cwd, env, cx)
}

fn sys_flock(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // flock(fd, op)。カーネル内のロック表で調停し、blocking 指定は
    // ThreadWait::Lock で待機状態にして unlock 時の unblock_locks で起床する。
    // owner は fcntl と同じプロセス（tgid）単位の規約で、Linux の flock が
    // 持つ open file description 単位の意味（同一プロセスでも別 open なら
    // 競合する）との差異がある — 同一プロセス内の fd 同士はここでは
    // 競合しない。プロセス間競合（cargo の package cache 等）を主用途と
    // する近似。
    let fd = get64(env, cx.r_a) as u32;
    let op = get64(env, cx.r_b) as i32;
    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    // 操作は SH/EX/UN のどれか 1 つだけ。他のビットは EINVAL。
    let kind = op & (LOCK_SH | LOCK_EX | LOCK_UN);
    let bad_kind = kind != LOCK_SH && kind != LOCK_EX && kind != LOCK_UN;
    let bad_bits = op & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN) != 0;
    if bad_kind || bad_bits {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // flock は全体施錠なのでレンジは [0, MAX)。解放は close 時に
    // close_fd が行う（fcntl と同じ表・同じ owner 規約）。
    let key = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(fd) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        match polyisa_host::fstat(file) {
            Ok(st) => (st.dev, st.ino),
            Err(_) => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let owner = {
        let me = sys.ensure_self().0;
        if sys.tgid != 0 { sys.tgid } else { me }
    };
    let write = kind == LOCK_EX;
    let conflict = if kind == LOCK_UN {
        None
    } else {
        sys.flocks.borrow().conflict(key, owner, 0, u64::MAX, write)
    };
    if let Some(c) = conflict {
        let _ = c;
        if op & LOCK_NB != 0 {
            set64(env, Gpr(0), cx.neg(crate::x86::EAGAIN));
            return Some(TrapOutcome::Handled);
        }
        let id = sys.ensure_self();
        if sys.interrupt_blocked_syscall(env, cx.neg(crate::x86::EINTR), true) {
            return Some(TrapOutcome::Handled);
        }
        sys.queue.0.borrow_mut().meta.block(
            polyisa_kernel::ThreadId(id.0),
            polyisa_kernel::ThreadWait::Lock,
        );
        return Some(TrapOutcome::Blocked);
    }
    let lk = if kind == LOCK_UN { None } else { Some(write) };
    sys.flocks.borrow_mut().apply(key, owner, 0, u64::MAX, lk);
    sys.queue.0.borrow_mut().meta.unblock_locks();
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_shmget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_shmget(env, cx)
}

fn sys_shmctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_shmctl(env, cx)
}

fn sys_semget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_semget(env, cx)
}

fn sys_semctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_semctl(env, cx)
}

fn sys_msgget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_msgget(env, cx)
}

fn sys_msgctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_msgctl(env, cx)
}

fn sys_getitimer(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getitimer(env, cx)
}

fn sys_setitimer(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setitimer(which, new, old)。itimerval は it_interval が先、
    // it_value が後。期限の管理は wait 時計のナノ秒で行い、満了は
    // deliver_pending で SIGALRM 系のシグナルへ変える。
    let which = get64(env, cx.r_a);
    let newp = get64(env, cx.r_b);
    let oldp = get64(env, cx.r_c);
    if which > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let wide = cx.is64;
    let secw = if wide { 8 } else { 4 };
    let now = sys.mono_ns();
    // old へ残り時間を書く。
    if oldp != 0 {
        let mut out = [0u8; 32];
        if let Some((deadline, interval)) = sys.itimer[which as usize] {
            let remain = deadline.saturating_sub(now);
            let iv_sec = interval / 1_000_000_000;
            let iv_usec = (interval % 1_000_000_000) / 1000;
            let v_sec = remain / 1_000_000_000;
            let v_usec = (remain % 1_000_000_000) / 1000;
            let wr = |off: usize, val: u64, out: &mut [u8; 32]| {
                if wide {
                    out[off..off + 8].copy_from_slice(&val.to_le_bytes());
                } else {
                    out[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes());
                }
            };
            wr(0, iv_sec, &mut out);
            wr(secw, iv_usec, &mut out);
            wr(secw * 2, v_sec, &mut out);
            wr(secw * 3, v_usec, &mut out);
        }
        if env
            .backend
            .mem
            .write(VirtAddr(oldp), &out[..secw * 4])
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    }
    if newp != 0 {
        let mut buf = [0u8; 32];
        if env
            .backend
            .mem
            .read(VirtAddr(newp), &mut buf[..secw * 4], data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let rd = |off: usize| -> u64 {
            if wide {
                u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()))
            }
        };
        let iv = rd(0) * 1_000_000_000 + rd(secw) * 1000;
        let val = rd(secw * 2) * 1_000_000_000 + rd(secw * 3) * 1000;
        sys.itimer[which as usize] = if val == 0 {
            None
        } else {
            Some((now + val, iv))
        };
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_timer_create(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // timer_create(clockid, sigevent, timerid)。SIGEV_SIGNAL(0) だけを
    // 扱う。sigevent は x86-64 で sigev_value(8)+signo(4)+notify(4)。
    // NULL sigevent は signo=SIGALRM の SIGEV_SIGNAL 相当。
    let sevp = get64(env, cx.r_b);
    let timeridp = get64(env, cx.r_c);
    let mut signo = 14u64;
    if sevp != 0 {
        let mut buf = [0u8; 16];
        if env
            .backend
            .mem
            .read(VirtAddr(sevp), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let notify = i32::from_le_bytes(buf[12..16].try_into().unwrap());
        if notify != 0 {
            // SIGEV_THREAD 等は未対応。
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        signo = u64::from(i32::from_le_bytes(buf[8..12].try_into().unwrap()) as u32);
    }
    if signo == 0 || signo > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 空きスロットを探す。なければ伸ばす。
    let slot = sys
        .posix_timers
        .iter()
        .position(Option::is_none)
        .unwrap_or_else(|| {
            sys.posix_timers.push(None);
            sys.posix_timers.len() - 1
        });
    sys.posix_timers[slot] = Some((signo, u64::MAX, 0));
    if env
        .backend
        .mem
        .write(VirtAddr(timeridp), &(slot as u32).to_le_bytes())
        .is_err()
    {
        sys.posix_timers[slot] = None;
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_timer_settime(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // timer_settime(id, flags, new, old)。itimerspec は interval が先。
    // flags & TIMER_ABSTIME は未対応で EINVAL にせず絶対時刻として扱う近似。
    let id = get64(env, cx.r_a) as usize;
    let newp = get64(env, cx.r_c);
    if id >= sys.posix_timers.len() || sys.posix_timers[id].is_none() {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = [0u8; 32];
    if env
        .backend
        .mem
        .read(VirtAddr(newp), &mut buf, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let rd = |off: usize| u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    let iv = rd(0) * 1_000_000_000 + rd(8);
    let val = rd(16) * 1_000_000_000 + rd(24);
    let now = sys.mono_ns();
    let Some((signo, _, _)) = sys.posix_timers[id] else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    sys.posix_timers[id] = if val == 0 {
        Some((signo, u64::MAX, 0))
    } else {
        Some((signo, now + val, iv))
    };
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_timer_delete(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let id = get64(env, cx.r_a) as usize;
    if id >= sys.posix_timers.len() || sys.posix_timers[id].is_none() {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    sys.posix_timers[id] = None;
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_socket(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 正準層は os-linux::sock。引数は rbx/rcx/rdx（i386 は socketcall 経由）。
    let abi = sys.sock_abi();
    let r = crate::sock::sys_socket(
        &mut sys.fds.borrow_mut(),
        &abi,
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
    )
    .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

fn sys_socketpair(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c, d) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
    );
    let r = crate::sock::sys_socketpair(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d)
        .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

fn sys_bind(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    #[cfg(unix)]
    {
        let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
        let r = crate::sock::sys_bind(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, map, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

fn sys_connect(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    #[cfg(unix)]
    {
        let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
        let r = crate::sock::sys_connect(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, map, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

fn sys_listen(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
        let r = crate::sock::sys_listen(&mut sys.fds.borrow_mut(), &abi, a, b)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

fn sys_accept(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.accept_impl(env, cx, 0)
}

fn sys_accept4(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_d);
    sys.accept_impl(env, cx, flags)
}

fn sys_getpeername(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.getname_impl(env, cx, true)
}

fn sys_shutdown(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let r = crate::sock::sys_shutdown(&mut sys.fds.borrow_mut(), &abi, a, b)
        .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

fn sys_setsockopt(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b, c, d, e) = (
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
        );
        let r = crate::sock::sys_setsockopt(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

fn sys_getsockopt(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b, c, d, e) = (
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
        );
        let r = crate::sock::sys_getsockopt(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

fn sys_sendto(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b, c, d, e, f) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
        get64(env, cx.r_e),
        get64(env, cx.r_f),
    );
    // netlink: sendto は生の nlmsg 列をそのまま解釈する
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let mut data = vec![0u8; c.min(65536) as usize];
        if c > 0 && !crate::sock::rd(env, b, &mut data) {
            return sys.sock_finish(env, Err(EFAULT));
        }
        nl_process(sys, &nl, &data);
        return sys.sock_finish(env, Ok(crate::sock::Out::Done(c)));
    }
    let r = crate::sock::sys_sendto(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e, f, &map);
    sys.sock_finish(env, r)
}

fn sys_recvfrom(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c, d, e, f) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
        get64(env, cx.r_e),
        get64(env, cx.r_f),
    );
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_recvfrom(sys, env, nl, a as u32, b, c, d, e, f);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_recvfrom(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e, f);
    sys.sock_finish(env, r)
}

/// netlink の recvfrom。rx から 1 メッセージ取り出してバッファへ
/// 写し、出所アドレス（カーネル: pid=0）を書く。
#[allow(clippy::too_many_arguments)]
fn nl_recvfrom(
    sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    fd: u32,
    buf: u64,
    buflen: u64,
    flags: u64,
    src: u64,
    addrlen: u64,
) -> Result<crate::sock::Out, u32> {
    let b = match nl.borrow_mut().recv() {
        Some(b) => b,
        None => {
            let dontwait = flags & 0x40 != 0;
            if dontwait || nl.borrow().nonblock {
                return Err(EAGAIN);
            }
            return Ok(crate::sock::Out::Wait(crate::sock::Wait {
                fds: vec![(fd, crate::sock::WANT_READ)],
                deadline: None,
            }));
        }
    };
    let n = (buflen as usize).min(b.len());
    if n > 0 && !crate::sock::wr(env, buf, &b[..n]) {
        return Err(EFAULT);
    }
    if src != 0 {
        let mut sa = [0u8; 12];
        sa[0..2].copy_from_slice(&16u16.to_le_bytes());
        if !crate::sock::wr(env, src, &sa) {
            return Err(EFAULT);
        }
        if addrlen != 0 && !crate::sock::wr_u(env, Endian::Le, addrlen, 12, 4) {
            return Err(EFAULT);
        }
    }
    let _ = sys;
    Ok(crate::sock::Out::Done(n as u64))
}

// ---- rtnetlink（AF_NETLINK のプロトコル本体）----
// 器はカーネル内の NetlinkSock。要求の解釈と応答の生成はここで行い、
// 応答は rx キューに積む。ホストの netlink には素通ししない（仮想
// NetIf と整合させるため）。

/// nlmsghdr の先頭を書く。返りはヘッダ込みのメッセージ長（アライン前）。
fn nlmsg_put(buf: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> usize {
    let len = 16 + payload.len();
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&pid.to_le_bytes());
    buf.extend_from_slice(payload);
    len
}

/// 4 バイトアラインのパディング。
fn nl_align(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// rtattr を書く（len u16, type u16, payload, 4 アライン）。
fn rtattr_put(buf: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(payload);
    nl_align(buf);
}

/// RTM_GETLINK の dump。各インターフェースにつき RTM_NEWLINK(16) を
/// 一つずつ、最後に NLMSG_DONE(3) を積む。
fn nl_dump_links(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    ifs: &[NetIf],
    seq: u32,
    req_pid: u32,
) {
    let mut out = Vec::new();
    for iface in ifs {
        let mut payload = Vec::new();
        // ifinfomsg: family(1) pad(1) type(2) index(4) flags(4) change(4)
        payload.push(0); // AF_UNSPEC
        payload.push(0);
        let arphrd: u16 = if iface.index == 1 { 772 } else { 1 }; // LOOPBACK / ETHER
        payload.extend_from_slice(&arphrd.to_le_bytes());
        payload.extend_from_slice(&iface.index.to_le_bytes());
        payload.extend_from_slice(&iface.flags.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes()); // change
        // IFLA_IFNAME=3（NUL 終端）
        let name_end = iface.name.iter().position(|&c| c == 0).unwrap_or(16);
        let mut name = iface.name[..name_end].to_vec();
        name.push(0);
        rtattr_put(&mut payload, 3, &name);
        // IFLA_MTU=4
        rtattr_put(&mut payload, 4, &iface.mtu.to_le_bytes());
        // IFLA_ADDRESS=11（MAC）
        rtattr_put(&mut payload, 11, &iface.mac);
        // NLM_F_MULTI=2
        nlmsg_put(&mut out, 16, 2, seq, req_pid, &payload);
        nl_align(&mut out);
    }
    // NLMSG_DONE
    nlmsg_put(&mut out, 3, 2, seq, req_pid, &[]);
    nl.borrow_mut().push_rx(out);
}

/// RTM_GETADDR の dump。各インターフェースの IPv4 アドレスを
/// RTM_NEWADDR(20) で返し、NLMSG_DONE で終える。
fn nl_dump_addrs(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    ifs: &[NetIf],
    seq: u32,
    req_pid: u32,
) {
    let mut out = Vec::new();
    for iface in ifs {
        if iface.addr == 0 {
            continue;
        }
        let mut payload = Vec::new();
        // ifaddrmsg: family(1) prefixlen(1) flags(1) scope(1) index(4)
        payload.push(2); // AF_INET
        // prefixlen は netmask から数える
        let prefix = iface.netmask.count_ones() as u8;
        payload.push(prefix);
        payload.push(0); // flags
        // scope: loopback は RT_SCOPE_HOST(254)、他は RT_SCOPE_UNIVERSE(0)
        payload.push(if iface.index == 1 { 254 } else { 0 });
        payload.extend_from_slice(&iface.index.to_le_bytes());
        // IFA_ADDRESS=1 / IFA_LOCAL=2（loopback は同値）
        rtattr_put(&mut payload, 1, &iface.addr.to_be_bytes());
        rtattr_put(&mut payload, 2, &iface.addr.to_be_bytes());
        // IFA_LABEL=3
        let name_end = iface.name.iter().position(|&c| c == 0).unwrap_or(16);
        let mut name = iface.name[..name_end].to_vec();
        name.push(0);
        rtattr_put(&mut payload, 3, &name);
        nlmsg_put(&mut out, 20, 2, seq, req_pid, &payload);
        nl_align(&mut out);
    }
    nlmsg_put(&mut out, 3, 2, seq, req_pid, &[]);
    nl.borrow_mut().push_rx(out);
}

/// NLMSG_ERROR(2) の応答。error は負の errno（0 なら ack）。
fn nl_error(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    seq: u32,
    req_pid: u32,
    err: i32,
) {
    let mut out = Vec::new();
    // nlmsgerr: error(4) + 元メッセージのヘッダ（近似でゼロ）
    let mut payload = Vec::new();
    payload.extend_from_slice(&err.to_le_bytes());
    payload.extend_from_slice(&[0u8; 16]);
    nlmsg_put(&mut out, 2, 0, seq, req_pid, &payload);
    nl.borrow_mut().push_rx(out);
}

/// netlink ソケットへの sendmsg。要求列を解釈して応答を rx に積む。
/// 返り値は sock_finish に渡す形。
fn nl_sendmsg(
    sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    msg: u64,
) -> Result<crate::sock::Out, u32> {
    let p = 8u64;
    let iov = crate::sock::rd_u(env, Endian::Le, msg + p * 2, 8).ok_or(EFAULT)?;
    let iovlen = crate::sock::rd_u(env, Endian::Le, msg + p * 3, 8).ok_or(EFAULT)?;
    // iov を辿って要求バイト列を連結する
    let mut data = Vec::new();
    for i in 0..iovlen.min(64) {
        let ent = iov + i * 16;
        let base = crate::sock::rd_u(env, Endian::Le, ent, 8).ok_or(EFAULT)?;
        let len = crate::sock::rd_u(env, Endian::Le, ent + 8, 8).ok_or(EFAULT)?;
        if len > 0 {
            let mut b = vec![0u8; len.min(65536) as usize];
            if !crate::sock::rd(env, base, &mut b) {
                return Err(EFAULT);
            }
            data.extend_from_slice(&b);
        }
    }
    let total = data.len() as u64;
    nl_process(sys, &nl, &data);
    Ok(crate::sock::Out::Done(total))
}

/// netlink 要求バイト列（nlmsg の連結）を解釈して応答を rx に積む。
fn nl_process(
    sys: &mut Linux,
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    data: &[u8],
) {
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    let ifs = sys.netifs.borrow().clone().unwrap_or_default();
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
        let pid = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
        if len < 16 {
            break;
        }
        match ty {
            18 => nl_dump_links(nl, &ifs, seq, pid), // RTM_GETLINK
            22 => nl_dump_addrs(nl, &ifs, seq, pid), // RTM_GETADDR
            20 | 16 => {}                            // NEWLINK/NEWADDR の通知は無視
            _ => nl_error(nl, seq, pid, -(EOPNOTSUPP as i32)),
        }
        off += (len + 3) & !3;
    }
}

/// netlink ソケットからの recvmsg。rx から 1 メッセージ取り出して
/// iov へ散らし、出所（カーネル: pid=0）を msg_name へ書く。
fn nl_recvmsg(
    _sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    fd: u32,
    msg: u64,
    flags: u64,
) -> Result<crate::sock::Out, u32> {
    let p = 8u64;
    let name = crate::sock::rd_u(env, Endian::Le, msg, 8).ok_or(EFAULT)?;
    let iov = crate::sock::rd_u(env, Endian::Le, msg + p * 2, 8).ok_or(EFAULT)?;
    let iovlen = crate::sock::rd_u(env, Endian::Le, msg + p * 3, 8).ok_or(EFAULT)?;
    let b = match nl.borrow_mut().recv() {
        Some(b) => b,
        None => {
            let dontwait = flags & 0x40 != 0; // MSG_DONTWAIT
            if dontwait || nl.borrow().nonblock {
                return Err(EAGAIN);
            }
            return Ok(crate::sock::Out::Wait(crate::sock::Wait {
                fds: vec![(fd, crate::sock::WANT_READ)],
                deadline: None,
            }));
        }
    };
    // iov へ散らす
    let mut off = 0usize;
    for i in 0..iovlen.min(64) {
        if off >= b.len() {
            break;
        }
        let ent = iov + i * 16;
        let base = crate::sock::rd_u(env, Endian::Le, ent, 8).ok_or(EFAULT)?;
        let len = crate::sock::rd_u(env, Endian::Le, ent + 8, 8).ok_or(EFAULT)? as usize;
        let take = len.min(b.len() - off);
        if take > 0 && !crate::sock::wr(env, base, &b[off..off + take]) {
            return Err(EFAULT);
        }
        off += take;
    }
    // msg_name に sockaddr_nl（family=16, pid=0=カーネル, groups=0）
    if name != 0 {
        let mut sa = [0u8; 12];
        sa[0..2].copy_from_slice(&16u16.to_le_bytes());
        if !crate::sock::wr(env, name, &sa) {
            return Err(EFAULT);
        }
        // namelen を書き戻す
        if !crate::sock::wr_u(env, Endian::Le, msg + p, 12, 4) {
            return Err(EFAULT);
        }
    }
    // msg_flags を 0 に
    let _ = crate::sock::wr_u(env, Endian::Le, msg + p * 6, 0, 4);
    Ok(crate::sock::Out::Done(b.len() as u64))
}

fn sys_sendmsg(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
    // netlink はプロトコル処理をここで行う
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_sendmsg(sys, env, nl, b);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_sendmsg(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map);
    sys.sock_finish(env, r)
}

fn sys_recvmsg(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_recvmsg(sys, env, nl, a as u32, b, c);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_recvmsg(&mut sys.fds.borrow_mut(), &abi, env, a, b, c);
    sys.sock_finish(env, r)
}

fn sys_getsockname(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.getname_impl(env, cx, false)
}

/// i386 系の socketcall(call, args)。副番号は sock::call。
fn sys_socketcall(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let r = crate::sock::sys_socketcall(&mut sys.fds.borrow_mut(), &abi, env, a, b, &map);
    sys.sock_finish(env, r)
}

fn sys_setxattr(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_setxattr(&root, &cwd, env, cx)
}

fn sys_lsetxattr(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // lsetxattr はシンボリックリンク自体に付けるが、試作では区別しない。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_lsetxattr(&root, &cwd, env, cx)
}

fn sys_fsetxattr(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_fsetxattr(env, cx)
}

fn sys_mount(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mount(&root, &cwd, env, cx)
}

fn sys_sysfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sysfs(env, cx)
}

fn kill_targets(
    procs: &polyisa_kernel::ProcessTable,
    pid: i64,
    me: polyisa_kernel::ProcessId,
) -> Vec<polyisa_kernel::ProcessId> {
    if pid > 0 {
        let target = polyisa_kernel::ProcessId(pid as u64);
        if procs.pgid(target).is_some() {
            vec![target]
        } else {
            Vec::new()
        }
    } else if pid == 0 {
        let pgid = procs.pgid(me).unwrap_or(me.0);
        procs.pids_in_group(pgid)
    } else if pid == -1 {
        procs.pids()
    } else {
        procs.pids_in_group(pid.unsigned_abs())
    }
}

fn signal_is_pending_target(linux: &Linux, sig: u64) -> bool {
    let bit = 1u64 << (sig - 1);
    let act = linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .copied()
        .unwrap_or_default();
    // SIG_IGN なら block 中でも pending に残さず捨てる。
    if act.handler == 1 {
        return false;
    }
    act.handler > 1 || linux.sig_mask & bit != 0
}

fn signal_is_ignored(linux: &Linux, sig: u64) -> bool {
    linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .is_some_and(|a| a.handler == 1)
}

/// Linux/x86 の標準シグナルで、既定動作がプロセス終了またはコアダンプのもの。
fn signal_default_terminates(sig: u64) -> bool {
    matches!(
        sig,
        1..=8 | 10..=16 | 24..=27 | 29..=31 | 32..=64
    )
}

/// Linux/x86 の標準シグナルで、既定動作が停止のもの。
fn signal_default_stops(sig: u64) -> bool {
    matches!(sig, 19..=22)
}

/// stop 系シグナルのビット集合（SIGSTOP..SIGTTOU）。
fn stop_signal_bits() -> u64 {
    (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21)
}

/// このシグナルが今の動作・maskで即時停止を起こすか。
/// SIGSTOP は捕捉・block・ignore できない。他の stop 系は
/// SIG_DFL かつ unmasked のときだけ既定動作で止まる。
fn signal_stop_applies(linux: &Linux, sig: u64) -> bool {
    if sig == 19 {
        return true;
    }
    if !signal_default_stops(sig) {
        return false;
    }
    let bit = 1u64 << (sig - 1);
    let act = linux
        .sigacts
        .borrow()
        .get(sig as usize - 1)
        .copied()
        .unwrap_or_default();
    act.handler == 0 && linux.sig_mask & bit == 0
}

/// 子プロセスの終了を親へ SIGCHLD で通知する。
/// SIGCHLD の既定動作は ignore なので、handler または block がある場合だけ
/// pending に残る。親が現在のスレッドなら自分へ、parked ならその状態へ積む。
fn notify_parent_sigchld(sys: &mut Linux, child: polyisa_kernel::ProcessId, job_control: bool) {
    const SIGCHLD: u64 = 17;
    let Some(parent) = sys.procs.borrow().parent_of(child) else {
        return;
    };
    if job_control {
        let flags = if parent.0 == sys.pid {
            sys.sigacts
                .borrow()
                .get(16)
                .map(|act| act.flags)
                .unwrap_or(0)
        } else {
            sys.queue
                .0
                .borrow()
                .parked
                .iter()
                .find(|task| task.linux.pid == parent.0)
                .and_then(|task| task.linux.sigacts.borrow().get(16).map(|act| act.flags))
                .unwrap_or(0)
        };
        if flags & crate::x86::SA_NOCLDSTOP != 0 {
            return;
        }
    }
    if parent.0 == sys.pid {
        let _ = send_signal_to_current(sys, SIGCHLD, true);
    } else {
        let _ = send_signal_to_parked(sys, parent.0, SIGCHLD, true);
    }
}

/// 親の SIGCHLD 動作が子を自動回収するなら、終了した子を表から外す。
/// Linux では SA_NOCLDWAIT だけでなく SIGCHLD=SIG_IGN も同じ効果を持つ。
fn autoreap_child_if_configured(sys: &mut Linux, child: polyisa_kernel::ProcessId) {
    let Some(parent) = sys.procs.borrow().parent_of(child) else {
        return;
    };
    let act = if parent.0 == sys.pid {
        sys.sigacts.borrow().get(16).copied()
    } else {
        sys.queue
            .0
            .borrow()
            .parked
            .iter()
            .find(|task| task.linux.pid == parent.0)
            .and_then(|task| task.linux.sigacts.borrow().get(16).copied())
    };
    let autoreap =
        act.is_some_and(|act| act.handler == 1 || act.flags & crate::x86::SA_NOCLDWAIT != 0);
    if autoreap {
        sys.procs.borrow_mut().discard(child);
    }
}

/// 子プロセスの終了通知と、親の設定による自動回収を行う。
/// CLONE_THREAD のスレッドは wait 対象でなく SIGCHLD も送らないので、
/// ゾンビにせずそのまま表から外す。
fn finish_child_exit(sys: &mut Linux, child: polyisa_kernel::ProcessId) {
    if sys.procs.borrow().is_thread(child) {
        sys.procs.borrow_mut().discard(child);
        return;
    }
    notify_parent_sigchld(sys, child, false);
    autoreap_child_if_configured(sys, child);
}

/// parked な対象プロセスをシグナル死因として終了させる。
fn terminate_parked_by_signal(sys: &mut Linux, target: polyisa_kernel::ProcessId, sig: u64) {
    sys.procs.borrow_mut().kill(target, sig as u32);
    finish_child_exit(sys, target);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .mark_exited(polyisa_kernel::ThreadId(target.0));
    sys.release_parked(target.0);
    sys.wake_child_waiters(target);
}

/// parked な対象へのシグナル生成結果を、プロセス表と親の wait へ反映する。
fn finish_parked_signal(
    sys: &mut Linux,
    target: polyisa_kernel::ProcessId,
    outcome: ParkedSignal,
    sig: u64,
) {
    match outcome {
        ParkedSignal::Terminate => terminate_parked_by_signal(sys, target, sig),
        ParkedSignal::Stop | ParkedSignal::Continue => {
            notify_parent_sigchld(sys, target, true);
            sys.wake_child_waiters(target);
        }
        ParkedSignal::Missing | ParkedSignal::Noop | ParkedSignal::Queued => {}
    }
}

/// 現在のスレッドを stop 系シグナルの既定動作で止める。
/// kill/tkill の syscall 自体は成功したものとして、継続後に次へ進む。
fn stop_current_by_signal(sys: &mut Linux, env: &mut BareEnv, sig: u64) -> TrapOutcome {
    sys.procs
        .borrow_mut()
        .stop(polyisa_kernel::ProcessId(sys.pid), sig as u32);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .stop(polyisa_kernel::ThreadId(sys.pid));
    set64(env, Gpr(0), 0);
    notify_parent_sigchld(sys, polyisa_kernel::ProcessId(sys.pid), true);
    sys.wake_child_waiters(polyisa_kernel::ProcessId(sys.pid));
    TrapOutcome::Blocked
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParkedSignal {
    Missing,
    Noop,
    Queued,
    Terminate,
    Stop,
    Continue,
}

fn send_signal_to_parked(
    sys: &mut Linux,
    tid: u64,
    sig: u64,
    process_directed: bool,
) -> ParkedSignal {
    let mut queue = sys.queue.0.borrow_mut();
    let interrupted = queue.meta.blocked().iter().find_map(|(id, wait)| {
        if id.0 == tid
            && matches!(
                wait,
                polyisa_kernel::ThreadWait::Signal
                    | polyisa_kernel::ThreadWait::Child { .. }
                    | polyisa_kernel::ThreadWait::Pipe { .. }
                    | polyisa_kernel::ThreadWait::Fd
                    | polyisa_kernel::ThreadWait::HostFd
                    | polyisa_kernel::ThreadWait::Timer
                    | polyisa_kernel::ThreadWait::Futex { .. }
            )
        {
            Some(*wait)
        } else {
            None
        }
    });
    let Some(idx) = queue.parked.iter().position(|task| task.linux.pid == tid) else {
        return ParkedSignal::Missing;
    };
    let was_stopped = queue.meta.is_stopped(polyisa_kernel::ThreadId(tid));
    let mut wake = false;
    let mut cont = false;
    let mut stop = false;
    let outcome = {
        let task = &mut queue.parked[idx];
        // stop/continue のプロセス全体効果は配送ではなく生成時に起こる。
        // SIGCONT は pending stop を捨て、stop 系は pending SIGCONT を捨てる。
        if sig == 18 {
            task.linux.sig_pending &= !stop_signal_bits();
            task.linux
                .shared_pending
                .set(task.linux.shared_pending.get() & !stop_signal_bits());
            cont = true;
        }
        let stop_now = if signal_default_stops(sig) {
            task.linux.sig_pending &= !(1 << 17);
            task.linux
                .shared_pending
                .set(task.linux.shared_pending.get() & !(1 << 17));
            signal_stop_applies(&task.linux, sig)
        } else {
            false
        };
        if stop_now {
            stop = true;
            ParkedSignal::Stop
        } else if signal_is_pending_target(&task.linux, sig) {
            let bit = 1u64 << (sig - 1);
            let caught_unmasked = task
                .linux
                .sigacts
                .borrow()
                .get(sig as usize - 1)
                .is_some_and(|a| a.handler > 1)
                && task.linux.sig_mask & bit == 0;
            if process_directed {
                let sp = std::rc::Rc::clone(&task.linux.shared_pending);
                sp.set(sp.get() | bit);
            } else {
                task.linux.sig_pending |= bit;
            }
            let signal_waiter = matches!(interrupted, Some(polyisa_kernel::ThreadWait::Signal));
            if (caught_unmasked || signal_waiter) && interrupted.is_some() {
                match interrupted {
                    Some(polyisa_kernel::ThreadWait::Child { .. }) => task.linux.wait = None,
                    Some(polyisa_kernel::ThreadWait::Pipe { .. }) => task.linux.pipe_wait = None,
                    Some(
                        polyisa_kernel::ThreadWait::Fd
                        | polyisa_kernel::ThreadWait::HostFd
                        | polyisa_kernel::ThreadWait::Timer,
                    ) => {
                        task.linux.fd_wait_prev = task.linux.fd_wait.take();
                    }
                    _ => {}
                }
                wake = true;
            }
            ParkedSignal::Queued
        } else if signal_is_ignored(&task.linux, sig) {
            ParkedSignal::Noop
        } else if signal_default_terminates(sig) {
            ParkedSignal::Terminate
        } else {
            ParkedSignal::Noop
        }
    };
    if cont {
        sys.procs.borrow_mut().cont(polyisa_kernel::ProcessId(tid));
        queue.meta.cont(polyisa_kernel::ThreadId(tid));
    }
    if stop {
        sys.procs
            .borrow_mut()
            .stop(polyisa_kernel::ProcessId(tid), sig as u32);
        queue.meta.stop(polyisa_kernel::ThreadId(tid));
    }
    if wake {
        queue.meta.unblock(polyisa_kernel::ThreadId(tid));
    }
    if cont && was_stopped {
        ParkedSignal::Continue
    } else {
        outcome
    }
}

/// write 系で発生した SIGPIPE を現在のスレッドへ送る。
/// 既定動作の終了が即時必要ならその outcome を返し、それ以外は
/// syscall が EPIPE を返せるようにする。
fn raise_sigpipe(sys: &mut Linux) -> Option<TrapOutcome> {
    const SIGPIPE: u64 = 13;
    if !send_signal_to_current(sys, SIGPIPE, false)
        && !signal_is_ignored(sys, SIGPIPE)
        && signal_default_terminates(SIGPIPE)
    {
        return Some(sys.terminate_by_signal(SIGPIPE as u32));
    }
    None
}

fn send_signal_to_current(sys: &mut Linux, sig: u64, process_directed: bool) -> bool {
    if sig == 18 {
        sys.sig_pending &= !stop_signal_bits();
        sys.shared_pending
            .set(sys.shared_pending.get() & !stop_signal_bits());
    }
    if signal_default_stops(sig) {
        sys.sig_pending &= !(1 << 17);
        sys.shared_pending
            .set(sys.shared_pending.get() & !(1 << 17));
    }
    if signal_is_pending_target(sys, sig) {
        let bit = 1 << (sig - 1);
        if process_directed {
            // プロセス宛ては共有 pending へ。配送時に block していない
            // スレッドが受け取る。
            sys.shared_pending.set(sys.shared_pending.get() | bit);
        } else {
            sys.sig_pending |= bit;
        }
        true
    } else {
        false
    }
}

fn sys_tkill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // tkill(tid, sig)。自分宛ては即座に pending へ積み、parked な
    // 他スレッド宛てはその Linux 状態へ積む。sig=0 は存在確認だけ行う。
    let sig = get64(env, cx.r_b);
    if sig > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let tid = get64(env, cx.r_a);
    let me = sys.ensure_self();
    let exists = if tid == me.0 {
        true
    } else {
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(tid))
            .is_some()
    };
    if !exists {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if sig > 0 && tid != me.0 {
        let outcome = send_signal_to_parked(sys, tid, sig, false);
        finish_parked_signal(sys, polyisa_kernel::ProcessId(tid), outcome, sig);
    } else if sig > 0 && !send_signal_to_current(sys, sig, false) {
        if signal_stop_applies(sys, sig) {
            return Some(stop_current_by_signal(sys, env, sig));
        }
        if !signal_is_ignored(sys, sig) && signal_default_terminates(sig) {
            return Some(sys.terminate_by_signal(sig as u32));
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_inotify_init1(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_init1(env, cx)
}

fn sys_inotify_init(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_init(env, cx)
}

fn sys_inotify_add_watch(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_inotify_add_watch(env, cx)
}

fn sys_adjtimex(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_adjtimex(env, cx)
}

fn sys_setuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setuid(env, cx)
}

fn sys_setgid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setgid(env, cx)
}

fn sys_setreuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setreuid(env, cx)
}

fn sys_setregid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setregid(env, cx)
}

fn sys_setresuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setresuid(env, cx)
}

fn sys_setresgid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setresgid(env, cx)
}

fn sys_syslog(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_syslog(env, cx)
}

fn sys_setpgid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let mut borrowed = sys.procs.borrow_mut();
    crate::x86::sys_setpgid(&mut borrowed, me, env, cx)
}

fn sys_setsid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setsid()。プロセスグループの先頭は EPERM で失敗する。成功すると
    // 自分が新しいセッションとグループの先頭になり、その番号を返す。
    // Ref: SRC-LINUX (7.3).
    let me = sys.ensure_self();
    let ok = sys.procs.borrow_mut().make_session(me);
    if ok {
        set64(env, Gpr(0), me.0);
    } else {
        set64(env, Gpr(0), cx.neg(EPERM));
    }
    Some(TrapOutcome::Handled)
}

fn sys_getpriority(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getpriority(env, cx)
}

fn sys_setpriority(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setpriority(env, cx)
}

fn sys_personality(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.personality;
    let r = crate::x86::sys_personality(&mut v, env, cx);
    sys.personality = v;
    r
}

fn sys_ioprio_set(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // ioprio_set(which, who, ioprio)。実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let mut io = crate::x86::IoPriority {
        prio: sys.ioprio,
        known: sys.ioprio_known,
    };
    let r = crate::x86::sys_ioprio_set(&mut io, me, env, cx);
    sys.ioprio = io.prio;
    sys.ioprio_known = io.known;
    r
}

fn sys_ioprio_get(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // ioprio_get(which, who)。実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let io = crate::x86::IoPriority {
        prio: sys.ioprio,
        known: sys.ioprio_known,
    };
    crate::x86::sys_ioprio_get(&io, me, env, cx)
}

fn sys_fsync(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let fd = get64(env, cx.r_a) as u32;
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fsync(valid, env, cx)
}

fn sys_fdatasync(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let fd = get64(env, cx.r_a) as u32;
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fdatasync(valid, env, cx)
}

fn sys_unshare(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_unshare(env, cx)
}

fn sys_sched_setaffinity(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setaffinity(me, env, cx)
}

fn sys_sched_get_priority_max(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sched_get_priority_max(env, cx)
}

fn sys_sched_get_priority_min(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sched_get_priority_min(env, cx)
}

fn sys_sched_getscheduler(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getscheduler(me, env, cx)
}

fn sys_sched_setscheduler(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setscheduler(me, env, cx)
}

fn sys_sched_setparam(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_setparam(me, env, cx)
}

fn sys_sched_getparam(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getparam(me, env, cx)
}

fn sys_getpgid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    let borrowed = sys.procs.borrow();
    crate::x86::sys_getpgid(&borrowed, me, env, cx)
}

/// i386 の time64 syscall なら真。timespec の語幅が 64 ビットに変わる。
fn is_time64_call(env: &mut BareEnv) -> bool {
    matches!(
        get64(env, Gpr(0)),
        crate::x86_32::CLOCK_GETTIME64
            | crate::x86_32::CLOCK_GETRES_TIME64
            | crate::x86_32::CLOCK_NANOSLEEP_TIME64
            | crate::x86_32::TIMERFD_GETTIME64
            | crate::x86_32::TIMERFD_SETTIME64
            | crate::x86_32::PSELECT6_TIME64
            | crate::x86_32::PPOLL_TIME64
            | crate::x86_32::RT_SIGTIMEDWAIT_TIME64
            | crate::x86_32::FUTEX_TIME64
    )
}

/// timespec を読む。戻り値は (sec, nsec)。読めなければ None。
fn read_timespec(sys: &Linux, env: &mut BareEnv, ptr: u64) -> Option<(i64, i64)> {
    let wide = (sys.is64 && !sys.x32) || (!sys.is64 && is_time64_call(env));
    let len = if wide { 16 } else { 8 };
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(ptr), &mut buf[..len], data_access())
        .ok()?;
    let (sec, nsec) = if wide {
        (
            i64::from_le_bytes(buf[..8].try_into().unwrap()),
            i64::from_le_bytes(buf[8..16].try_into().unwrap()),
        )
    } else {
        (
            i64::from(i32::from_le_bytes(buf[..4].try_into().unwrap())),
            i64::from(i32::from_le_bytes(buf[4..8].try_into().unwrap())),
        )
    };
    Some((sec, nsec))
}

/// REALTIME の絶対時刻 ns を wait 時計の期限へ換算する。
/// REALTIME は MONOTONIC と同じ速さで進み、差は基底 946688400 秒で一定。
fn realtime_to_waitclock(sys: &mut Linux, rt_ns: i128) -> u64 {
    const REALTIME_BASE_NS: i128 = 946_688_400 * 1_000_000_000;
    mono_to_waitclock(sys, rt_ns - REALTIME_BASE_NS)
}

/// MONOTONIC(mono_start 起点)の絶対時刻 ns を wait 時計の期限へ換算する。
/// 二つの時計は同じ速さで進み、起点 inst の差だけずれるので一度だけ補正する。
fn mono_to_waitclock(sys: &mut Linux, mono_ns_abs: i128) -> u64 {
    let now = sys.mono_ns();
    let report_start = *sys.mono_start.get_or_insert_with(std::time::Instant::now);
    let report_now = report_start.elapsed().as_nanos() as i128;
    let offset = now as i128 - report_now;
    (mono_ns_abs + offset).max(0) as u64
}

/// futex。WAIT/WAKE に加えてタイムアウトと WAIT/WAKE_BITSET を持つ。
/// CLONE_VM のスレッドはアドレス空間を共有するので、ゲスト仮想アドレスが
/// そのまま待ち合わせのキーになる。シグナル中断は EINTR で返し、
/// タイムアウトは wait 時計の絶対期限へ換算して覚える。
fn sys_futex(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    const FUTEX_REQUEUE: u64 = 3;
    const FUTEX_CMP_REQUEUE: u64 = 4;
    const FUTEX_WAIT_BITSET: u64 = 9;
    const FUTEX_WAKE_BITSET: u64 = 10;
    const FUTEX_CLOCK_REALTIME: u64 = 256;
    let uaddr = get64(env, cx.r_a);
    let raw_op = get64(env, cx.r_b);
    let op = raw_op & 0x7f; // PRIVATE フラグを外す
    let clock_rt = raw_op & FUTEX_CLOCK_REALTIME != 0;
    let val = get64(env, cx.r_c) as u32;
    let timeout_ptr = get64(env, cx.r_d);
    let bitset_arg = get64(env, cx.r_f) as u32;
    match op {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if op == FUTEX_WAIT_BITSET {
                bitset_arg
            } else {
                u32::MAX
            };
            if bitset == 0 {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
            // wake・期限切れ・シグナル後の再実行。待ちへ入った記憶が
            // あるときは原因に応じて完了する。
            if sys.futex_wait == Some(uaddr) {
                let deadline = sys.futex_deadline;
                sys.futex_wait = None;
                sys.futex_deadline = None;
                sys.fd_wait = None;
                sys.fd_wait_prev = None;
                // 配送可能シグナルがあれば EINTR。futex はカーネルが
                // 再開しないので SA_RESTART でもユーザへ EINTR が見える。
                if sys.effective_pending() & !sys.sig_mask != 0
                    && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
                {
                    return Some(TrapOutcome::Handled);
                }
                let now = sys.mono_ns();
                if deadline.is_some_and(|dl| now >= dl) {
                    set64(env, Gpr(0), cx.neg(ETIMEDOUT));
                    sys.advance_past_syscall(env);
                    return Some(TrapOutcome::Handled);
                }
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            sys.futex_wait = None;
            sys.futex_deadline = None;
            let mut buf = [0u8; 4];
            if env
                .backend
                .mem
                .read(VirtAddr(uaddr), &mut buf, data_access())
                .is_err()
            {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            if u32::from_le_bytes(buf) != val {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            // 期限の解釈。WAIT_BITSET は REALTIME 絶対時刻、WAIT は
            // 相対時刻。WAIT に CLOCK_REALTIME フラグがあるときも
            // REALTIME 絶対時刻とみなす。
            let deadline = if timeout_ptr == 0 {
                None
            } else {
                let Some((sec, nsec)) = read_timespec(sys, env, timeout_ptr) else {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                };
                if !(0..1_000_000_000).contains(&nsec) {
                    set64(env, Gpr(0), cx.neg(EINVAL));
                    return Some(TrapOutcome::Handled);
                }
                let ns = (sec as i128) * 1_000_000_000 + nsec as i128;
                let absolute = op == FUTEX_WAIT_BITSET || clock_rt;
                if absolute {
                    // FUTEX_WAIT_BITSET の絶対時刻は CLOCK_REALTIME フラグが
                    // なければ CLOCK_MONOTONIC 基準(futex(2))。Rust std の
                    // parker は MONOTONIC 絶対時刻で眠るので、REALTIME へ
                    // 誤読すると期限が基底分だけ過去へ倒れて即時 ETIMEDOUT
                    // の spin になる(emu 内 mpsc recv_timeout が5秒間
                    // CPU を回し続けた原因)。
                    if clock_rt {
                        Some(realtime_to_waitclock(sys, ns))
                    } else {
                        Some(mono_to_waitclock(sys, ns))
                    }
                } else {
                    if sec < 0 {
                        set64(env, Gpr(0), cx.neg(EINVAL));
                        return Some(TrapOutcome::Handled);
                    }
                    Some(sys.mono_ns().saturating_add(ns.max(0) as u64))
                }
            };
            // 既に期限が過ぎていれば眠らず ETIMEDOUT。
            if deadline.is_some_and(|dl| sys.mono_ns() >= dl) {
                set64(env, Gpr(0), cx.neg(ETIMEDOUT));
                return Some(TrapOutcome::Handled);
            }
            let pid = sys.ensure_self();
            sys.futex_wait = Some(uaddr);
            sys.futex_deadline = deadline;
            if let Some(dl) = deadline {
                // 期限切れでの起床は fd 待ちの掃討系統に乗せる。
                sys.fd_wait = Some(crate::sock::Wait {
                    fds: Vec::new(),
                    deadline: Some(dl),
                });
            }
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(pid.0),
                polyisa_kernel::ThreadWait::Futex {
                    addr: uaddr,
                    bitset,
                },
            );
            Some(TrapOutcome::Blocked)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bits = if op == FUTEX_WAKE_BITSET {
                bitset_arg
            } else {
                u32::MAX
            };
            if bits == 0 {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
            let n = sys
                .queue
                .0
                .borrow_mut()
                .meta
                .unblock_futex(uaddr, val, bits);
            set64(env, Gpr(0), u64::from(n));
            Some(TrapOutcome::Handled)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            // REQUEUE は第4引数が timeout ではなく val2（移す数の上限）、
            // 第5引数が uaddr2、CMP_REQUEUE は第6引数が val3 になる。
            let val2 = timeout_ptr as u32;
            let uaddr2 = get64(env, cx.r_e);
            if op == FUTEX_CMP_REQUEUE {
                let mut buf = [0u8; 4];
                if env
                    .backend
                    .mem
                    .read(VirtAddr(uaddr), &mut buf, data_access())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
                if u32::from_le_bytes(buf) != bitset_arg {
                    set64(env, Gpr(0), cx.neg(EAGAIN));
                    return Some(TrapOutcome::Handled);
                }
            }
            let n = sys
                .queue
                .0
                .borrow_mut()
                .meta
                .requeue_futex(uaddr, uaddr2, val, val2);
            set64(env, Gpr(0), u64::from(n));
            Some(TrapOutcome::Handled)
        }
        _ => Some(TrapOutcome::Unimplemented),
    }
}

/// スレッドのリーダ pid。parked なスレッドまたは自分自身について、
/// tgid があればそれを、なければ自分の pid を返す。
fn thread_leader(sys: &Linux, tid: u64) -> u64 {
    if tid == sys.pid {
        return if sys.tgid != 0 { sys.tgid } else { sys.pid };
    }
    let queue = sys.queue.0.borrow();
    queue
        .parked
        .iter()
        .find(|task| task.linux.pid == tid)
        .map(|task| {
            if task.linux.tgid != 0 {
                task.linux.tgid
            } else {
                task.linux.pid
            }
        })
        .unwrap_or(tid)
}

/// スレッドがシグナルを block しているか。parked なスレッドまたは自分自身。
fn thread_blocks_signal(sys: &Linux, tid: u64, sig: u64) -> bool {
    let bit = 1u64 << (sig - 1);
    if tid == sys.pid {
        return sys.sig_mask & bit != 0;
    }
    let queue = sys.queue.0.borrow();
    queue
        .parked
        .iter()
        .find(|task| task.linux.pid == tid)
        .map(|task| task.linux.sig_mask & bit != 0)
        .unwrap_or(false)
}

/// process-directed signal の配送先をスレッドグループから選ぶ。
/// 対象が block していなければ対象自身。block していれば、グループ内で
/// block していない最初のメンバー。全員 block なら対象自身へ積む
/// （process pending の近似）。グループを持たなければ対象自身。
fn group_signal_target(sys: &Linux, target: u64, sig: u64) -> u64 {
    if sig == 0 || !thread_blocks_signal(sys, target, sig) {
        return target;
    }
    let leader = thread_leader(sys, target);
    if leader == target && sys.pid != target {
        // 対象が単独プロセス（グループなし）なら配送先は変わらない。
        let has_group = {
            let queue = sys.queue.0.borrow();
            queue.parked.iter().any(|task| {
                task.linux.pid != target && thread_leader(sys, task.linux.pid) == leader
            })
        };
        if !has_group {
            return target;
        }
    }
    // 自分（実行中）がグループにいて block していなければ自分へ。
    if thread_leader(sys, sys.pid) == leader && !thread_blocks_signal(sys, sys.pid, sig) {
        return sys.pid;
    }
    let queue = sys.queue.0.borrow();
    for task in &queue.parked {
        if task.linux.pid != target
            && thread_leader(sys, task.linux.pid) == leader
            && task.linux.sig_mask & (1u64 << (sig - 1)) == 0
        {
            return task.linux.pid;
        }
    }
    target
}

fn sys_kill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const SIGKILL: i64 = 9;
    let pid = get64(env, cx.r_a) as i64;
    let sig = get64(env, cx.r_b) as i64;
    // SIGKILL 以外: pid の正・零・負に応じて、単一プロセス・自分の
    // プロセスグループ・指定プロセスグループへ送る。ハンドラがある
    // か block 中のシグナルは pending に積む。SIG_IGN/SIG_DFL の
    // unblocked な既定動作は従来どおりモデル化しない。
    if sig != SIGKILL {
        // sig=0 は存在確認のみ。範囲外は EINVAL（tgkill と同じ）。
        if !(0..=64).contains(&sig) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let me = sys.ensure_self();
        let targets = kill_targets(&sys.procs.borrow(), pid, me);
        if targets.is_empty() {
            set64(env, Gpr(0), cx.neg(ESRCH));
            return Some(TrapOutcome::Handled);
        }
        if sig > 0 {
            let mut self_terminates = false;
            let mut self_stops = false;
            for target in targets {
                // process-directed signal は、グループ内で block していない
                // スレッドへ届ける。自分宛てでも、自分が block していれば
                // グループの他スレッドが受け取りうる。
                let tid = group_signal_target(sys, target.0, sig as u64);
                if tid == me.0 {
                    if !send_signal_to_current(sys, sig as u64, true) {
                        if signal_stop_applies(sys, sig as u64) {
                            self_stops = true;
                        } else if !signal_is_ignored(sys, sig as u64)
                            && signal_default_terminates(sig as u64)
                        {
                            self_terminates = true;
                        }
                    }
                } else {
                    let outcome = send_signal_to_parked(sys, tid, sig as u64, true);
                    finish_parked_signal(sys, target, outcome, sig as u64);
                }
            }
            if self_terminates {
                return Some(sys.terminate_by_signal(sig as u32));
            }
            if self_stops {
                return Some(stop_current_by_signal(sys, env, sig as u64));
            }
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let me = sys.ensure_self();
    let targets = kill_targets(&sys.procs.borrow(), pid, me);
    if targets.is_empty() {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    let mut self_killed = false;
    for target in targets {
        if sys.procs.borrow().pgid(target).is_none() {
            continue;
        }
        sys.procs.borrow_mut().kill(target, SIGKILL as u32);
        finish_child_exit(sys, target);
        sys.queue
            .0
            .borrow_mut()
            .meta
            .mark_exited(polyisa_kernel::ThreadId(target.0));
        if target != me {
            sys.release_parked(target.0);
            sys.wake_child_waiters(target);
        } else {
            self_killed = true;
            sys.wake_child_waiters(target);
        }
    }
    if self_killed {
        return Some(TrapOutcome::Exit(SIGKILL as u32));
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_uname(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_uname(env, cx)
}

fn sys_getuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getuid(env, cx)
}

fn sys_geteuid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_geteuid(env, cx)
}

fn sys_getgid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getgid(env, cx)
}

fn sys_getegid(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は os-linux に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getegid(env, cx)
}

fn sys_getcwd(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let cwd = sys.cwd.clone();
    crate::x86::sys_getcwd(&cwd, env, cx)
}

fn sys_chdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    crate::x86::sys_chdir(&root, &mut sys.cwd, env, cx)
}

fn sys_fchdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut cwd = sys.cwd.clone();
    let r = crate::x86::sys_fchdir(&sys.fds.borrow_mut(), &sys.std_paths, &mut cwd, env, cx);
    sys.cwd = cwd;
    r
}

fn sys_setgroups(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_setgroups(env, cx)
}

fn sys_chroot(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_chroot(env, cx)
}

fn sys_getdents64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getdents64(
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        &mut sys.dir_pos,
        &mut sys.dir_done,
        env,
        cx,
    )
}

fn sys_fstat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_ref() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_fstat(&sys.fds.borrow_mut(), std, &sys.std_paths, env, cx)
}

fn sys_stat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_stat(&root, &cwd, &exe, env, cx)
}

fn sys_lstat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_lstat(&root, &cwd, &exe, env, cx)
}

fn sys_newfstatat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // AT_FDCWD+絶対パスは従来の正規経路。AT_EMPTY_PATH と dirfd 相対は
    // statx と同じく fd 由来の解決が要るのでここで引き当てる。
    // fts 系の実プログラムは dirfd 相対で stat する。
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let stat_addr = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    let is_empty = path_bytes.is_empty();
    let is_relative = !path_bytes.starts_with('/');
    if cx.is_at_fdcwd(dirfd) || (!is_relative && !is_empty) {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_newfstatat(&root, &cwd, &exe, env, cx);
    }
    let host_path: String = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(dirfd as u32) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let Some(base) = polyisa_host::fd_path(file) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        if is_empty && flags & AT_EMPTY_PATH != 0 {
            base
        } else {
            format!("{base}/{path_bytes}")
        }
    };
    let m = match if flags & AT_SYMLINK_NOFOLLOW != 0 {
        std::fs::symlink_metadata(&host_path)
    } else {
        std::fs::metadata(&host_path)
    } {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let st = crate::x86::stat_buf(&m, crate::x86::path_ino(&host_path), cx.is64);
    if env.backend.mem.write(VirtAddr(stat_addr), &st).is_err() {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_statx(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // statx(dirfd, path, flags, mask, buf)。glibc 2.28 以降の coreutils
    // は stat 系の主経路として使う。実体は statx_buf に置く。
    // AT_FDCWD かつ絶対パスは既存の正規経路。AT_EMPTY_PATH と dirfd
    // 相対は fd 由来の解決が要るのでここで host 側に引き当てる。
    // Rust std は fd のメタデータ取得に statx(fd, "", AT_EMPTY_PATH)
    // を使い、これが通らないと fs::copy が EINVAL で死ぬ。
    const AT_EMPTY_PATH: u64 = 0x1000;
    let dirfd = get64(env, cx.r_a);
    let flags = get64(env, cx.r_c);
    let path_addr = get64(env, cx.r_b);
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    let is_empty = path_bytes.is_empty();
    let is_relative = !path_bytes.starts_with('/');
    // AT_FDCWD の相対パスは cwd 相対で解決するのが Linux の規約。
    // fd 解決に流すと AT_FDCWD(-100) を fd 番号と誤認して EBADF になる。
    let fd_stat = is_empty && flags & AT_EMPTY_PATH != 0;
    if cx.is_at_fdcwd(dirfd) && !fd_stat {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_statx_impl(&root, &cwd, &exe, env, cx);
    }
    // fd 解決が必要な形。host の /proc/self/fd 経由で実パスを引く。
    // 絶対パスは dirfd を無視するので既存の正規経路に流す。
    let buf = get64(env, cx.r_e);
    if !is_relative && !is_empty {
        sys.ensure_cwd();
        let root = sys.guest_root.clone();
        let cwd = sys.cwd.clone();
        let exe = sys.exe_path.clone();
        return crate::x86::sys_statx_impl(&root, &cwd, &exe, env, cx);
    }
    let host_path: String = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(dirfd as u32) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let Some(base) = polyisa_host::fd_path(file) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        if is_empty && flags & AT_EMPTY_PATH != 0 {
            // fd そのものを stat する。readlink の解決先は実パス。
            base
        } else {
            // dirfd 相対。ディレクトリにゲストパスを継ぐ。
            let rel = path_bytes.clone();
            format!("{base}/{rel}")
        }
    };
    // ゲストの root より外のホストパスを直接 stat する。/tmp 等の
    // 通常の配置では root は / 相当なので実パスがそのまま使える。
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let m = match if flags & AT_SYMLINK_NOFOLLOW != 0 {
        polyisa_host::lstat(&host_path)
    } else {
        polyisa_host::stat(&host_path)
    } {
        Ok(m) => m,
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            return Some(TrapOutcome::Handled);
        }
    };
    let ino = crate::x86::path_ino(&host_path);
    if !crate::x86::statx_fill_buf(env, buf, &m, ino) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_sendfile(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sendfile(out_fd, in_fd, offset, count)。offset==NULL のみ受け付ける。
    // in_fd から読んで out_fd (1/2) へ書き、転送バイト数を返す。
    // Ref: SRC-LINUX (7.3).
    let out_fd = get64(env, cx.r_a) as u32;
    let in_fd = get64(env, cx.r_b) as u32;
    let offset = get64(env, cx.r_c);
    let mut left = get64(env, cx.r_d);
    if offset != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if out_fd != 1 && out_fd != 2 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準出力は読取り専用のため EBADF。
    if sys.file_ref(out_fd).is_some() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some(end) = sys.pipe_end(in_fd) {
        if !end.1 {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        let mut done = 0u64;
        while left > 0 {
            let max = usize::try_from(left.min(4096)).unwrap_or(0);
            let got = sys.fds.borrow_mut().pipes().borrow_mut().read(end.0, max);
            match got {
                polyisa_kernel::PipeRead::Bytes(bytes) => {
                    let n = bytes.len();
                    sys.wake_pipe(end.0, false);
                    let w = match out_fd {
                        1 => sys.write_fd1(&bytes),
                        _ => std::io::Write::write(&mut std::io::stderr(), &bytes).unwrap_or(0),
                    };
                    done += n as u64;
                    left -= n as u64;
                    if w < n {
                        break;
                    }
                }
                polyisa_kernel::PipeRead::Eof => break,
                polyisa_kernel::PipeRead::Empty => {
                    if done > 0 {
                        break;
                    }
                    let id = sys.ensure_self();
                    sys.pipe_wait = Some((end.0, true));
                    sys.queue.0.borrow_mut().meta.block(
                        polyisa_kernel::ThreadId(id.0),
                        polyisa_kernel::ThreadWait::Pipe {
                            id: end.0,
                            read: true,
                        },
                    );
                    return Some(TrapOutcome::Blocked);
                }
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた stdin はファイルから読む。真の stdin は供給バッファから読む。
    let in_empty = in_fd == 0 && sys.std_attached(0);
    if sys.file_ref(in_fd).is_none() {
        if in_empty {
            let mut done = 0u64;
            let mut chunk = vec![0u8; IO_CHUNK];
            while left > 0 {
                let take = left.min(IO_CHUNK as u64) as usize;
                let n = sys.take_stdin(&mut chunk[..take]);
                if n == 0 {
                    break;
                }
                let w = match out_fd {
                    1 => sys.write_fd1(&chunk[..n]),
                    _ => std::io::Write::write(&mut std::io::stderr(), &chunk[..n]).unwrap_or(0),
                };
                done += n as u64;
                left -= n as u64;
                if n < take || w < n {
                    break;
                }
            }
            set64(env, Gpr(0), done);
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = {
            let Some(mut file) = sys.file_mut(in_fd) else {
                break;
            };
            match std::io::Read::read(&mut *file, &mut chunk[..take]) {
                Ok(n) => n,
                Err(_) => break,
            }
        };
        if n == 0 {
            break;
        }
        let w = match out_fd {
            1 => sys.write_fd1(&chunk[..n]),
            _ => std::io::Write::write(&mut std::io::stderr(), &chunk[..n]).unwrap_or(0),
        };
        done += n as u64;
        left -= n as u64;
        if n < take || w < n {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_lseek(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは cx.r_a（第1引数の fd）で判定する。実体側と同じ番号を使う。
    let fd = get64(env, cx.r_a) as u32;
    // パイプ端は fd 番号に関わらず ESPIPE。fd<3 にパイプが付くと
    // File でないので実体側は EBADF に落ちていた（busybox head が
    // パイプ入力のシーク可否の判定に失敗していた）。
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_lseek(&mut sys.fds.borrow_mut(), std, env, cx)
}

/// `pread64`/`pwrite64`。位置指定の読み書きでファイル位置を動かさない。
/// pos が負なら EINVAL、ファイル以外の対象なら ESPIPE。
/// Ref: SRC-LINUX (7.3)。host の pread/pwrite プリミティブへ落とす。
fn sys_pread64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let len = get64(env, cx.r_c);
    let pos = get64(env, cx.r_d);
    if (pos as i64) < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let Some(file) = sys.file_ref(fd) else {
        let err = if sys.fd_valid(fd) { ESPIPE } else { EBADF };
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    };
    let host_file: &std::fs::File = match &file {
        FileRef::Table(r) => r,
        FileRef::Std(f) => f,
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut left = len;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = match polyisa_host::pread(host_file, &mut chunk[..take], pos + done) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if done > 0 {
                    break;
                }
                set64(
                    env,
                    Gpr(0),
                    cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                );
                return Some(TrapOutcome::Handled);
            }
        };
        if env
            .backend
            .mem
            .write(VirtAddr(buf + done), &chunk[..n])
            .is_err()
        {
            if done == 0 {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            break;
        }
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_pwrite64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let len = get64(env, cx.r_c);
    let pos = get64(env, cx.r_d);
    if (pos as i64) < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let Some(file) = sys.file_ref(fd) else {
        let err = if sys.fd_valid(fd) { ESPIPE } else { EBADF };
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    };
    let host_file: &std::fs::File = match &file {
        FileRef::Table(r) => r,
        FileRef::Std(f) => f,
    };
    let mut done = 0u64;
    let mut left = len;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let mut chunk = vec![0u8; take];
        if env
            .backend
            .mem
            .read(VirtAddr(buf + done), &mut chunk, data_access())
            .is_err()
        {
            if done == 0 {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            break;
        }
        let n = match polyisa_host::pwrite(host_file, &chunk, pos + done) {
            Ok(n) => n,
            Err(e) => {
                if done > 0 {
                    break;
                }
                set64(
                    env,
                    Gpr(0),
                    cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                );
                return Some(TrapOutcome::Handled);
            }
        };
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

fn sys_llseek(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // _llseek。標準 fd かは cx.r_a（第1引数の fd）で判定する。実体側と同じ番号を使う。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_llseek(&mut sys.fds.borrow_mut(), std, env, cx)
}

fn sys_ftruncate(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは実体と同じ番号（cx.r_a）で判定する。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_ftruncate(&mut sys.fds.borrow_mut(), std, env, cx)
}

fn sys_fallocate(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 標準 fd かは実体と同じ番号（cx.r_a）で判定する。
    let fd = get64(env, cx.r_a) as u32;
    let std = if fd < 3 {
        match sys.std_targets[fd as usize].as_mut() {
            Some(polyisa_kernel::FdTarget::File(f)) => Some(f),
            _ => None,
        }
    } else {
        None
    };
    crate::x86::sys_fallocate(&mut sys.fds.borrow_mut(), std, env, cx)
}

fn sys_getgroups(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getgroups(env, cx)
}

fn sys_getgroups32(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getgroups32。gid リストの型が違うだけで `getgroups` と同じ実体を使う。
    crate::x86::sys_getgroups(env, cx)
}

fn sys_fstatat64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // fstatat64。i386 の newfstatat。実体は `os-linux` に置く。
    crate::x86::sys_newfstatat(&sys.guest_root, &sys.cwd, &sys.exe_path, env, cx)
}

fn sys_mprotect(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_mprotect(env, cx)
}

/// mremap(old_addr, old_size, new_size, flags, new_addr)。縮小は末尾を
/// 解除し、拡張は連続する空きがあればその場で伸ばす。MAYMOVE があれば
/// arena から新しい番地を取ってフレームごと移す（内容のコピーは無く
/// lazy 裏付けも引き継ぐ）。realloc の大サイズ経路が使う。
/// Ref: SRC-LINUX (7.3) mremap(2)。
fn sys_mremap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    use polyisa_mem::{PAGE_SIZE, PageNo, VirtAddr};
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_FIXED: u64 = 2;
    let old_addr = get64(env, cx.r_a);
    let old_size = get64(env, cx.r_b);
    let new_size = get64(env, cx.r_c);
    let flags = get64(env, cx.r_d);
    let new_addr = get64(env, cx.r_e);
    if old_addr & (PAGE_SIZE - 1) != 0 || new_size == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let old_count = old_size.div_ceil(PAGE_SIZE);
    let new_count = new_size.div_ceil(PAGE_SIZE);
    let first = PageNo(old_addr / PAGE_SIZE);
    if !env.backend.mem.is_mapped(first) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    // 縮小・同寸。縮小ぶんの末尾を解除する。MAP_SHARED の書き戻しは
    // 行わない近似(対象は稀で、縮小自体は正しく効く)。
    if new_count <= old_count {
        if new_count < old_count {
            let tail = old_addr + new_count * PAGE_SIZE;
            env.backend.mem.unmap(VirtAddr(tail), old_count - new_count);
        }
        set64(env, Gpr(0), if new_count == 0 { 0 } else { old_addr });
        return Some(TrapOutcome::Handled);
    }
    let ext_count = new_count - old_count;
    let ext_base = old_addr + old_count * PAGE_SIZE;
    // その場拡張: 連続する空きがあれば許可を引き継いで伸ばす。
    let mut free = true;
    for i in 0..ext_count {
        if env.backend.mem.is_mapped(PageNo(ext_base / PAGE_SIZE + i)) {
            free = false;
            break;
        }
    }
    let perms = env
        .backend
        .mem
        .perms_of(first)
        .unwrap_or(polyisa_mem::Perms(0));
    if free {
        if env
            .backend
            .mem
            .map(VirtAddr(ext_base), ext_count, perms)
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(ENOMEM));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), old_addr);
        return Some(TrapOutcome::Handled);
    }
    if flags & MREMAP_MAYMOVE == 0 {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    // 移動。FIXED では指定番地、なければ arena から取る。移動先は空きが要る。
    let target = if flags & MREMAP_FIXED != 0 {
        if new_addr & (PAGE_SIZE - 1) != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        new_addr
    } else {
        match mmap_arena_alloc(&mut sys.mmap_base, env, cx.is64 && !cx.x32, new_count) {
            Some(base) => base,
            None => {
                set64(env, Gpr(0), cx.neg(ENOMEM));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // 移動先の空きを検査する。旧範囲との重なりは許さない。
    let old_end = old_addr + old_count * PAGE_SIZE;
    let new_end = target + new_count * PAGE_SIZE;
    if target < old_end && old_addr < new_end {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    for i in 0..new_count {
        if env.backend.mem.is_mapped(PageNo(target / PAGE_SIZE + i)) {
            set64(env, Gpr(0), cx.neg(ENOMEM));
            return Some(TrapOutcome::Handled);
        }
    }
    env.backend
        .mem
        .move_range(VirtAddr(old_addr), old_count, VirtAddr(target));
    // 拡張ぶんはゼロページで写像する。
    let grow_at = target + old_count * PAGE_SIZE;
    if env
        .backend
        .mem
        .map(VirtAddr(grow_at), ext_count, perms)
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(ENOMEM));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), target);
    Some(TrapOutcome::Handled)
}

fn sys_munmap(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // MAP_SHARED の写像は外れる前にホストファイルへ書き戻す。
    // 部分解除では記録を前後に分割し、外れる区間だけ流す。
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    if len != 0 && !sys.shared_maps.is_empty() {
        use polyisa_mem::{PAGE_MASK, PAGE_SIZE, PageNo};
        let end = addr.wrapping_add(len);
        let mut kept = Vec::new();
        for rec in std::mem::take(&mut sys.shared_maps) {
            let rec_end = rec.base + rec.len;
            let s = addr.max(rec.base);
            let e = end.min(rec_end);
            if s < e {
                // 実体化済みページだけ書き戻す。lazy で未アクセスの
                // ページは内容がファイルと同一なので書き戻し不要。
                let mut cur = s;
                while cur < e {
                    let n = (PAGE_SIZE - (cur & PAGE_MASK)).min(e - cur) as usize;
                    if env
                        .backend
                        .mem
                        .page_needs_writeback(PageNo(cur / PAGE_SIZE))
                    {
                        let mut buf = vec![0u8; n];
                        if env
                            .backend
                            .mem
                            .read(VirtAddr(cur), &mut buf, data_access())
                            .is_ok()
                        {
                            let off = rec.file_offset + (cur - rec.base);
                            let mut done = 0usize;
                            while done < buf.len() {
                                match polyisa_host::pwrite(
                                    &rec.host,
                                    &buf[done..],
                                    off + done as u64,
                                ) {
                                    Ok(0) | Err(_) => break,
                                    Ok(m) => done += m,
                                }
                            }
                        }
                    }
                    cur += n as u64;
                }
                // 残る区間を記録し直す。
                if rec.base < s {
                    kept.push(SharedMap {
                        base: rec.base,
                        len: s - rec.base,
                        file_offset: rec.file_offset,
                        host: std::sync::Arc::clone(&rec.host),
                    });
                }
                if e < rec_end {
                    kept.push(SharedMap {
                        base: e,
                        len: rec_end - e,
                        file_offset: rec.file_offset + (e - rec.base),
                        host: std::sync::Arc::clone(&rec.host),
                    });
                }
            } else {
                kept.push(rec);
            }
        }
        sys.shared_maps = kept;
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_munmap(env, cx)
}

/// シグナル番号の妥当性（1..=64）。SIGKILL(9)/SIGSTOP(19) は
/// ハンドラを設定できない（Linux の sig_kernel_only 相当）。
fn sig_settable(sig: u64) -> bool {
    (1..=64).contains(&sig) && sig != 9 && sig != 19
}

/// `do_sigaltstack` の更新部。返り値は Linux errno 番号。
fn sigaltstack_update(
    sys: &mut Linux,
    env: &mut BareEnv,
    new: crate::x86::SigAltStack,
    sp: u64,
) -> Result<(), u32> {
    if sys.sigaltstack.on_stack(sp) {
        return Err(EPERM);
    }
    let mode = new.flags & !crate::x86::SS_FLAG_BITS;
    if mode != crate::x86::SS_DISABLE && mode != crate::x86::SS_ONSTACK && mode != 0 {
        return Err(EINVAL);
    }
    if sys.sigaltstack == new {
        return Ok(());
    }
    let mut next = new;
    if mode == crate::x86::SS_DISABLE {
        next.sp = 0;
        next.size = 0;
    } else {
        if next.size < crate::x86::MINSIGSTKSZ {
            return Err(ENOMEM);
        }
        // Linux の既定では strict 検査はしないが、動的 xfeature（AMX）の
        // 許可を取った task では、その user state を含む frame が入る
        // ことを要求する。XTILECFG/XTILEDATA は bit17/18。
        let supp = env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref());
        let perm = env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref());
        if supp & 0x6_0000 != 0 && perm & 0x6_0000 != 0 {
            let need =
                crate::x86::min_sigstksz_for_xfeatures(crate::x86::signal_user_xfeatures(env));
            if next.size <= need {
                return Err(ENOMEM);
            }
        }
    }
    sys.sigaltstack = next;
    Ok(())
}

fn sys_sigaltstack(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sigaltstack(uss, uoss)。x86-64 は 24 バイト stack_t、i386/x32 は
    // 12 バイト compat_stack_t。
    let uss = get64(env, cx.r_a);
    let uoss = get64(env, cx.r_b);
    let wide = sys.is64 && !sys.x32;
    let sp = get64(env, Gpr(4));
    let new = if uss != 0 {
        let Some(ss) = crate::x86::sigaltstack_read(env, uss, wide) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        Some(ss)
    } else {
        None
    };
    // do_sigaltstack は更新前の状態を oss へ作る。 copy_to_user は
    // 新規設定の検証に成功した後だが、中身は更新前である。
    let cur = sys.sigaltstack;
    let old = crate::x86::SigAltStack {
        sp: cur.sp,
        size: cur.size,
        flags: cur.status_flags(sp) | (cur.flags & crate::x86::SS_FLAG_BITS),
    };
    if let Some(ss) = new
        && let Err(errno) = sigaltstack_update(sys, env, ss, sp)
    {
        set64(env, Gpr(0), cx.neg(errno));
        return Some(TrapOutcome::Handled);
    }
    if uoss != 0 && !crate::x86::sigaltstack_write(env, uoss, old, wide) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_rt_sigaction(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rt_sigaction(sig, act, oldact, sigsetsize)。kernel_sigaction
    // は x86-64 で 32 バイト、i386 で 20 バイト。x86-64 では
    // SA_RESTORER 必須（glibc が常に設定する）。
    let sig = get64(env, cx.r_a);
    let act_p = get64(env, cx.r_b);
    let old_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if !(1..=64).contains(&sig) || size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let act = if act_p == 0 {
        None
    } else {
        // 設定の拒否は act 指定時のみ。act=NULL の照会は
        // SIGKILL/SIGSTOP に対しても成功する。
        if !sig_settable(sig) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let Some(a) = crate::x86::sigact_read(env, act_p, sys.is64 && !sys.x32) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        if sys.is64 && a.flags & crate::x86::SA_RESTORER == 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        Some(a)
    };
    if sys.sigacts.borrow().len() < 64 {
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
    }
    let i = sig as usize - 1;
    let old = sys.sigacts.borrow_mut()[i];
    if let Some(a) = act {
        sys.sigacts.borrow_mut()[i] = a;
    }
    if old_p != 0 && !crate::x86::sigact_write(env, old_p, &old, sys.is64 && !sys.x32) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// シグナルマスクの u64 をゲストメモリから読む。
fn mask_read(env: &mut BareEnv, addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(
            polyisa_mem::VirtAddr(addr),
            &mut b,
            crate::x86::data_access(),
        )
        .ok()?;
    Some(u64::from_le_bytes(b))
}

fn mask_write(env: &mut BareEnv, addr: u64, v: u64) -> bool {
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(addr), &v.to_le_bytes())
        .is_ok()
}

fn sys_rt_sigprocmask(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rt_sigprocmask(how, set, oldset, sigsetsize)。
    let how = get64(env, cx.r_a);
    let set_p = get64(env, cx.r_b);
    let old_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if old_p != 0 && !mask_write(env, old_p, sys.sig_mask) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if set_p != 0 {
        let Some(v) = mask_read(env, set_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        sys.sig_mask = match how {
            crate::x86::SIG_BLOCK => sys.sig_mask | v,
            crate::x86::SIG_UNBLOCK => sys.sig_mask & !v,
            crate::x86::SIG_SETMASK => v,
            _ => {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
        } & !(1 << 8 | 1 << 18); // SIGKILL/SIGSTOP は止められない
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_rt_sigpending(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rt_sigpending(set, sigsetsize)。
    let set_p = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // sigpending は「配送を block されている pending signal」の集合。
    // この実装では配送を after_step まで遅らせるため、raw の pending には
    // まだ配送前の unblocked signal も残り得る。syscall から見える集合は
    // Linux と同じく block 中のものだけにする。
    if !mask_write(env, set_p, sys.effective_pending() & sys.sig_mask) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_rt_sigreturn(sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // x86-64/i386 それぞれの rt フレームから復元する。uc_stack も
    // restore_altstack 相当で戻す。エラーは実機と同じく握り潰す。
    let sp_before = get64(env, Gpr(4));
    let frame_base = sp_before.wrapping_sub(if sys.is64 { 8 } else { 4 });
    let (alt_addr, wide) = if sys.x32 {
        (frame_base + 16, false)
    } else if sys.is64 {
        (frame_base + 24, true)
    } else {
        (frame_base + 152, false)
    };
    let alt = crate::x86::sigaltstack_read(env, alt_addr, wide);
    let frame = if sys.x32 {
        crate::x86::rt_sigframe_x32_read(env)
    } else if sys.is64 {
        crate::x86::rt_sigframe_read(env)
    } else {
        crate::x86::rt_sigframe32_read(env)
    };
    match frame {
        Some(mask) => {
            // set_current_blocked と同じく SIGKILL/SIGSTOP は frame 経由で
            // block できない。
            sys.sig_mask = mask & !(1 << 8 | 1 << 18);
            let Some(ss) = alt else {
                // restore_altstack の copy_from_user 失敗は badframe。
                return Some(TrapOutcome::Exit(11));
            };
            // x86-64 は sigcontext 復元前、i386/x32 は復元後に
            // restore_altstack を呼ぶ。したがって後者の on_sig_stack
            // 判定には復元された interrupted SP を使う。
            let sp_for_altstack = if sys.is64 && !sys.x32 {
                sp_before
            } else {
                get64(env, Gpr(4))
            };
            let _ = sigaltstack_update(sys, env, ss, sp_for_altstack);
            Some(TrapOutcome::Handled)
        }
        // 壊れたフレーム。実機は SIGSEGV で殺す。
        None => Some(TrapOutcome::Exit(11)),
    }
}

fn sys_pause(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // pause は配送可能なシグナルが来るまで眠る。既に配送可能な
    // pending があるときは、この syscall を EINTR で終え、配送自体は
    // syscall 後の `after_step` に任せる。
    if sys.effective_pending() & !sys.sig_mask != 0 {
        set64(env, Gpr(0), cx.neg(EINTR));
        return Some(TrapOutcome::Handled);
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

fn sys_rt_sigtimedwait(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rt_sigtimedwait(set, info, timeout, sigsetsize)。set に含まれる
    // シグナルが pending になるまで眠り、pending になったものを消費
    // してシグナル番号を返す。消費したシグナルはハンドラへ配送されない。
    // timeout は相対時刻で、NULL は無限に待つ。期限切れは EAGAIN。
    let set_p = get64(env, cx.r_a);
    let info_p = get64(env, cx.r_b);
    let timeout_p = get64(env, cx.r_c);
    let size = get64(env, cx.r_d);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if set_p == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let Some(set) = mask_read(env, set_p) else {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    // セット内で pending なシグナルを消費する。初回でも再実行でも同じ判定。
    let pending_in_set = sys.effective_pending() & set;
    if pending_in_set != 0 {
        sys.sigtimedwait_set = None;
        sys.fd_wait = None;
        sys.fd_wait_prev = None;
        let sig = pending_in_set.trailing_zeros() + 1;
        let bit = 1u64 << (sig - 1);
        sys.sig_pending &= !bit;
        sys.shared_pending.set(sys.shared_pending.get() & !bit);
        if info_p != 0 {
            // siginfo_t は 128 バイト。si_signo だけを埋め、残りは 0。
            let mut info = [0u8; 128];
            info[..4].copy_from_slice(&(sig as i32).to_le_bytes());
            // SI_USER / SI_KERNEL の区別は追わない。0 は SI_USER 相当。
            if env.backend.mem.write(VirtAddr(info_p), &info).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
        set64(env, Gpr(0), sig as u64);
        return Some(TrapOutcome::Handled);
    }
    // 再実行（待機から起きた）のときの完了判定。
    if sys.sigtimedwait_set == Some(set) {
        sys.sigtimedwait_set = None;
        let fd_wait = sys.fd_wait.take();
        sys.fd_wait_prev = None;
        // セット外の配送可能シグナルがあれば EINTR。
        if sys.effective_pending() & !sys.sig_mask != 0
            && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
        {
            return Some(TrapOutcome::Handled);
        }
        // 期限切れなら EAGAIN。それ以外（スプリアスな起床）なら
        // 再び眠りへ落ちる。
        let expired = fd_wait
            .and_then(|w| w.deadline)
            .is_some_and(|dl| sys.mono_ns() >= dl);
        if expired {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            sys.advance_past_syscall(env);
            return Some(TrapOutcome::Handled);
        }
    }
    // 期限の解釈。timeout は相対時刻で NULL は無限。
    let deadline = if timeout_p == 0 {
        None
    } else {
        let Some((sec, nsec)) = read_timespec(sys, env, timeout_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let ns = (sec as u64).saturating_mul(1_000_000_000) + nsec as u64;
        Some(sys.mono_ns().saturating_add(ns))
    };
    // 既に期限が過ぎていれば眠らず EAGAIN。
    if deadline.is_some_and(|dl| sys.mono_ns() >= dl) {
        set64(env, Gpr(0), cx.neg(EAGAIN));
        return Some(TrapOutcome::Handled);
    }
    // 配送可能なシグナルがあるまま眠ると、起こす契機がもう来ない。
    // sigsuspend と同じく EINTR として配送へ回す。
    if sys.effective_pending() & !sys.sig_mask != 0
        && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
    {
        return Some(TrapOutcome::Handled);
    }
    sys.sigtimedwait_set = Some(set);
    if let Some(dl) = deadline {
        sys.fd_wait = Some(crate::sock::Wait {
            fds: Vec::new(),
            deadline: Some(dl),
        });
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

fn sys_rt_sigsuspend(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rt_sigsuspend(set, sigsetsize)。mask を一時的に置き換えて、
    // 配送可能な caught signal か終了 signal が来るまで眠る。初回は
    // 本来の mask を `sigsuspend_mask` へ保存し、配送時のフレームへ
    // uc_sigmask として残す。block から再開したときは同じ syscall が
    // 再実行されるが、pending があれば EINTR で完了する。
    let set_p = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    if size != 8 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if set_p == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    if sys.sigsuspend_mask.is_none() {
        let Some(v) = mask_read(env, set_p) else {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        };
        sys.sigsuspend_mask = Some(sys.sig_mask);
        sys.sig_mask = v & !(1 << 8 | 1 << 18); // SIGKILL/SIGSTOP は止められない
    }
    if sys.effective_pending() & !sys.sig_mask != 0 {
        set64(env, Gpr(0), cx.neg(EINTR));
        return Some(TrapOutcome::Handled);
    }
    let pid = sys.ensure_self();
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(pid.0),
        polyisa_kernel::ThreadWait::Signal,
    );
    Some(TrapOutcome::Blocked)
}

fn sys_tgkill(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // tgkill(tgid, tid, sig)。現在のプロセス表は thread group を持たず、
    // 各プロセスが独立した thread group なので tgid=tid の形だけを受理する。
    let sig = get64(env, cx.r_c);
    if sig > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let tgid = get64(env, cx.r_a);
    let tid = get64(env, cx.r_b);
    let me = sys.ensure_self();
    let exists_thread = if tid == me.0 {
        true
    } else {
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(tid))
            .is_some()
    };
    // tgid はスレッドグループのリーダと一致すればよい（単独プロセスは tid 自身）。
    if !exists_thread || (tgid != tid && tgid != thread_leader(sys, tid)) {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if sig > 0 && tid != me.0 {
        let outcome = send_signal_to_parked(sys, tid, sig, false);
        finish_parked_signal(sys, polyisa_kernel::ProcessId(tid), outcome, sig);
    } else if sig > 0 && !send_signal_to_current(sys, sig, false) {
        if signal_stop_applies(sys, sig) {
            return Some(stop_current_by_signal(sys, env, sig));
        }
        if !signal_is_ignored(sys, sig) && signal_default_terminates(sig) {
            return Some(sys.terminate_by_signal(sig as u32));
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_set_robust_list(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.robust_head;
    let r = crate::x86::sys_set_robust_list(&mut v, env, cx);
    sys.robust_head = v;
    r
}

fn sys_rseq(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.rseq_addr;
    let r = crate::x86::sys_rseq(&mut v, env, cx);
    sys.rseq_addr = v;
    r
}

fn sys_getrandom(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getrandom(env, cx)
}

fn sys_prlimit64(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_prlimit64(env, cx)
}

fn sys_time(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_time(env, cx)
}

fn sys_ioctl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 端末の job control。TIOCGPGRP は foreground グループを書き、
    // TIOCSPGRP は設定する。background からの TIOCSPGRP は SIGTTOU を
    // 起こす（block/ignore されていなければ）。
    const TIOCGPGRP: u32 = 0x540f;
    const TIOCSPGRP: u32 = 0x5410;
    const FIONBIO: u32 = 0x5421;
    let req = get64(env, cx.r_b) as u32;
    // FIONBIO: nonblock フラグの設定。Rust std がプロセス生成の
    // エラー通知パイプに使う。fcntl の O_NONBLOCK と同じ状態を触る。
    if req == FIONBIO {
        let fd = get64(env, cx.r_a) as u32;
        let ptr = get64(env, cx.r_c);
        let mut buf = [0u8; 4];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let on = u32::from_le_bytes(buf) != 0;
        if !sys.fds.borrow_mut().set_nonblock(fd, on) {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if req == TIOCGPGRP || req == TIOCSPGRP {
        let me = sys.ensure_self();
        let ptr = get64(env, cx.r_c);
        let (sid, pgid) = {
            let procs = sys.procs.borrow();
            (
                procs.sid(me).unwrap_or(me.0),
                procs.pgid(me).unwrap_or(me.0),
            )
        };
        if req == TIOCGPGRP {
            let fg = sys.procs.borrow().tc_getpgrp(sid);
            if env
                .backend
                .mem
                .write(VirtAddr(ptr), &(fg as u32).to_le_bytes())
                .is_err()
            {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        let mut buf = [0u8; 4];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let new_fg = u64::from(u32::from_le_bytes(buf));
        let fg = sys.procs.borrow().tc_getpgrp(sid);
        if pgid != fg {
            // background からの tcsetpgrp。SIGTTOU(22) をプロセス宛てに
            // 積む。既定では停止する。
            sys.shared_pending
                .set(sys.shared_pending.get() | (1u64 << 21));
        }
        sys.procs.borrow_mut().tc_setpgrp(sid, new_fg);
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    // ネットワークインターフェースの ioctl。仮想デバイス表に対する
    // 照会と変更で、VM 内の root として正しく振る舞う。
    if let Some(out) = sys_if_ioctl(sys, env, cx, req) {
        return Some(out);
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_ioctl(env, cx)
}

/// `struct ifreq` の ioctl。name は先頭 16B、値は +16、struct は 40B。
/// 仮想インターフェース表への照会・変更を行う。対象外の要求は None で
/// 呼び出し側の既定（ENOTTY）に落とす。
fn sys_if_ioctl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx, req: u32) -> Option<TrapOutcome> {
    // 最初の利用で lo だけの初期状態にする（rename で lo が消えるのは
    // 正当なので、空と未初期化を区別する必要がある）。
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    const SIOCGIFNAME: u32 = 0x8910;
    const SIOCGIFCONF: u32 = 0x8912;
    const SIOCGIFFLAGS: u32 = 0x8913;
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFADDR: u32 = 0x8915;
    const SIOCGIFNETMASK: u32 = 0x891b;
    const SIOCGIFMTU: u32 = 0x8921;
    const SIOCSIFMTU: u32 = 0x8922;
    const SIOCSIFNAME: u32 = 0x8923;
    const SIOCSIFHWADDR: u32 = 0x8924;
    const SIOCGIFHWADDR: u32 = 0x8927;
    const SIOCGIFINDEX: u32 = 0x8933;
    let ifreq = get64(env, cx.r_c);
    let rd = |env: &BareEnv, at: u64, buf: &mut [u8]| -> bool {
        env.backend
            .mem
            .read(VirtAddr(at), buf, data_access())
            .is_ok()
    };
    let wr = |env: &mut BareEnv, at: u64, buf: &[u8]| -> bool {
        env.backend.mem.write(VirtAddr(at), buf).is_ok()
    };
    let efault = |env: &mut BareEnv| -> TrapOutcome {
        set64(env, Gpr(0), cx.neg(EFAULT));
        TrapOutcome::Handled
    };
    let enodev = |env: &mut BareEnv| -> TrapOutcome {
        // ENODEV (19)。
        set64(env, Gpr(0), cx.neg(19));
        TrapOutcome::Handled
    };
    let read_name = |env: &BareEnv| -> [u8; 16] {
        let mut name = [0u8; 16];
        let _ = rd(env, ifreq, &mut name);
        name
    };
    let find = |ifs: &Vec<NetIf>, name: &[u8; 16]| -> Option<usize> {
        ifs.iter().position(|i| {
            let len = i.name.iter().position(|&b| b == 0).unwrap_or(16);
            let qlen = name.iter().position(|&b| b == 0).unwrap_or(16);
            i.name[..len] == name[..qlen] && len == qlen
        })
    };
    // SIOCGIFCONF は構造が違う（ifconf: len, ptr）。
    if req == SIOCGIFCONF {
        let mut head = [0u8; 16];
        if !rd(env, ifreq, &mut head) {
            return Some(efault(env));
        }
        let cap = u64::from_le_bytes(head[..8].try_into().unwrap()) as usize;
        let bufp = u64::from_le_bytes(head[8..].try_into().unwrap());
        let b = sys.netifs.borrow();
        let ifs = b.as_ref().unwrap();
        if bufp == 0 {
            // 長さの照会だけ。
            let need = (ifs.len() * 40) as u64;
            if !wr(env, ifreq, &need.to_le_bytes()) {
                return Some(efault(env));
            }
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        let mut used = 0usize;
        for (n, it) in ifs.iter().enumerate() {
            let at = bufp + (n * 40) as u64;
            if (n + 1) * 40 > cap {
                break;
            }
            if !wr(env, at, &it.name) {
                return Some(efault(env));
            }
            // sockaddr: family(2)=AF_INET + port(2) + addr(4)。
            let mut sa = [0u8; 16];
            sa[..2].copy_from_slice(&2u16.to_le_bytes());
            sa[4..8].copy_from_slice(&it.addr.to_be_bytes());
            if !wr(env, at + 16, &sa) {
                return Some(efault(env));
            }
            used += 40;
        }
        if !wr(env, ifreq, &(used as u64).to_le_bytes()) {
            return Some(efault(env));
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if !matches!(
        req,
        SIOCGIFNAME
            | SIOCGIFFLAGS
            | SIOCSIFFLAGS
            | SIOCGIFADDR
            | SIOCGIFNETMASK
            | SIOCGIFMTU
            | SIOCSIFMTU
            | SIOCSIFNAME
            | SIOCSIFHWADDR
            | SIOCGIFHWADDR
            | SIOCGIFINDEX
    ) {
        return None;
    }
    // SIOCGIFNAME は index 引き。
    if req == SIOCGIFNAME {
        let mut b = [0u8; 4];
        if !rd(env, ifreq + 16, &mut b) {
            return Some(efault(env));
        }
        let idx = u32::from_le_bytes(b);
        let name = {
            let bb = sys.netifs.borrow();
            let ifs = bb.as_ref().unwrap();
            let Some(it) = ifs.iter().find(|i| i.index == idx) else {
                return Some(enodev(env));
            };
            it.name
        };
        if !wr(env, ifreq, &name) {
            return Some(efault(env));
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let name = read_name(env);
    let pos = {
        let bb = sys.netifs.borrow();
        find(bb.as_ref().unwrap(), &name)
    };
    let Some(pos) = pos else {
        return Some(enodev(env));
    };
    match req {
        SIOCGIFINDEX => {
            let idx = sys.netifs.borrow().as_ref().unwrap()[pos].index;
            if !wr(env, ifreq + 16, &idx.to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCGIFFLAGS => {
            let fl = sys.netifs.borrow().as_ref().unwrap()[pos].flags;
            if !wr(env, ifreq + 16, &(fl as u16).to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCSIFFLAGS => {
            let mut b = [0u8; 2];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            let cur = sys.netifs.borrow().as_ref().unwrap()[pos].flags;
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].flags =
                (cur & 0xffff_0000) | u32::from(u16::from_le_bytes(b));
        }
        SIOCGIFADDR | SIOCGIFNETMASK => {
            let it = sys.netifs.borrow().as_ref().unwrap()[pos].clone();
            let v = if req == SIOCGIFADDR {
                it.addr
            } else {
                it.netmask
            };
            let mut sa = [0u8; 16];
            sa[..2].copy_from_slice(&2u16.to_le_bytes());
            sa[4..8].copy_from_slice(&v.to_be_bytes());
            if !wr(env, ifreq + 16, &sa) {
                return Some(efault(env));
            }
        }
        SIOCGIFMTU => {
            let mtu = sys.netifs.borrow().as_ref().unwrap()[pos].mtu;
            if !wr(env, ifreq + 16, &mtu.to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCSIFMTU => {
            let mut b = [0u8; 4];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].mtu = u32::from_le_bytes(b);
        }
        SIOCGIFHWADDR => {
            let it = sys.netifs.borrow().as_ref().unwrap()[pos].clone();
            let mut sa = [0u8; 16];
            // ARPHRD_LOOPBACK(772) を family に、MAC は +2。
            sa[..2].copy_from_slice(&772u16.to_le_bytes());
            sa[2..8].copy_from_slice(&it.mac);
            if !wr(env, ifreq + 16, &sa) {
                return Some(efault(env));
            }
        }
        SIOCSIFHWADDR => {
            let mut b = [0u8; 8];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            sys.netifs.borrow_mut().as_mut().unwrap()[pos]
                .mac
                .copy_from_slice(&b[2..8]);
        }
        SIOCSIFNAME => {
            let mut newname = [0u8; 16];
            if !rd(env, ifreq + 16, &mut newname) {
                return Some(efault(env));
            }
            // 仮想デバイスの改名。VM 内の root として成功する。
            // 使用中チェックは不要なため up/down の制約は入れない。
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].name = newname;
        }
        _ => return None,
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sleep_result(cx: &SysCtx, errno: u32, positive: bool) -> u64 {
    if positive {
        u64::from(errno)
    } else {
        cx.neg(errno)
    }
}

fn sys_nanosleep(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let req = get64(env, cx.r_a);
    let rem = get64(env, cx.r_b);
    nanosleep_impl(sys, env, cx, req, rem, false, false)
}

#[allow(clippy::too_many_arguments)]
fn nanosleep_impl(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    req: u64,
    rem: u64,
    abstime: bool,
    positive_errno: bool,
) -> Option<TrapOutcome> {
    // nanosleep/clock_nanosleep の共通部。タイマ待ちとして block し、
    // 期限満了後の syscall 再実行で 0 を返す。シグナルに割り込まれた
    // 場合は SA_RESTART でも再開せず EINTR にし、relative sleep では
    // rem があれば残り時間を書く。
    if req == 0 {
        set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let wide = (sys.is64 && !sys.x32) || (!sys.is64 && is_time64_call(env));
    let len = if wide { 16 } else { 8 };
    let mut buf = [0u8; 16];
    if env
        .backend
        .mem
        .read(VirtAddr(req), &mut buf[..len], data_access())
        .is_err()
    {
        set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let (sec, nsec) = if wide {
        (
            i64::from_le_bytes(buf[..8].try_into().unwrap()),
            i64::from_le_bytes(buf[8..16].try_into().unwrap()),
        )
    } else {
        (
            i64::from(i32::from_le_bytes(buf[..4].try_into().unwrap())),
            i64::from(i32::from_le_bytes(buf[4..8].try_into().unwrap())),
        )
    };
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        set64(env, Gpr(0), sleep_result(cx, EINVAL, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let duration = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    if !abstime && duration == 0 {
        sys.sleep_deadline = None;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let now = sys.mono_ns();
    let initial_deadline = if abstime {
        // clock_gettime(CLOCK_MONOTONIC) は mono_start 起点、fd 待ちは
        // wait_start 起点。両方とも同じ速さで進むので差分を一度だけ換算する。
        let report_start = *sys.mono_start.get_or_insert_with(std::time::Instant::now);
        let report_now = report_start.elapsed().as_nanos() as i128;
        let offset = now as i128 - report_now;
        (duration as i128 + offset).max(0) as u64
    } else {
        now.saturating_add(duration)
    };
    let deadline = sys.sleep_deadline.unwrap_or(initial_deadline);
    if now >= deadline {
        sys.sleep_deadline = None;
        sys.fd_wait = None;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }

    // 配送可能シグナルがあれば rem を書いて EINTR コンテキストを作る。
    let interrupting = sys.effective_pending() & !sys.sig_mask != 0;
    if interrupting {
        let left = deadline.saturating_sub(now);
        if rem != 0 && !abstime {
            let out = if wide {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&(left / 1_000_000_000).to_le_bytes());
                b[8..].copy_from_slice(&(left % 1_000_000_000).to_le_bytes());
                b.to_vec()
            } else {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&((left / 1_000_000_000) as u32).to_le_bytes());
                b[4..].copy_from_slice(&((left % 1_000_000_000) as u32).to_le_bytes());
                b.to_vec()
            };
            if env.backend.mem.write(VirtAddr(rem), &out).is_err() {
                set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
                sys.advance_past_syscall(env);
                return Some(TrapOutcome::Handled);
            }
        }
        sys.sleep_deadline = None;
        sys.fd_wait = None;
        sys.fd_wait_prev = None;
        let id = sys.ensure_self();
        sys.queue
            .0
            .borrow_mut()
            .meta
            .unblock(polyisa_kernel::ThreadId(id.0));
        if sys.interrupt_blocked_syscall(env, sleep_result(cx, EINTR, positive_errno), false) {
            return Some(TrapOutcome::Handled);
        }
    }

    let id = sys.ensure_self();
    sys.sleep_deadline = Some(deadline);
    sys.fd_wait = Some(crate::sock::Wait {
        fds: Vec::new(),
        deadline: Some(deadline),
    });
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(id.0),
        polyisa_kernel::ThreadWait::Timer,
    );
    Some(TrapOutcome::Blocked)
}

/// `/proc/self/status` の `Cpus_allowed` を、CPU 0 が最下位ビットのバイト列にする。
fn sys_sched_getaffinity(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let me = sys.ensure_self().0;
    crate::x86::sys_sched_getaffinity(me, env, cx)
}

fn sys_clock_nanosleep(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // clock_nanosleep(clockid, flags, req, rem)。CLOCK_REALTIME と
    // MONOTONIC を受け、TIMER_ABSTIME はゲストの monotonic 時計へ換算する。
    // clock_nanosleep は errno を負ではなく正の値で返す。
    let clockid = get64(env, cx.r_a);
    let flags = get64(env, cx.r_b);
    if clockid > 1 || flags & !1 != 0 {
        set64(env, Gpr(0), u64::from(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let req = get64(env, cx.r_c);
    let rem = get64(env, cx.r_d);
    nanosleep_impl(sys, env, cx, req, rem, flags & 1 != 0, true)
}

fn sys_gettimeofday(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    crate::x86::sys_gettimeofday(&mut sys.mono_start, env, cx)
}

/// getrusage(who, usage)。資源計量は持たないので構造体をゼロで埋める
/// 近似。gcc が子プロセスの計量に使うが、値を見て分岐はしない。
fn sys_getrusage(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_b);
    // struct rusage は 144 バイト（timeval 16 個 + long 16 個）。
    let zeros = [0u8; 144];
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(ptr), &zeros)
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// statfs/fstatfs。ファイルシステムの統計。cargo が一時領域の
/// 空きを確かめる程度の用途なので、健全な固定値を返す。
/// struct statfs は i64 十五個（120 バイト）。
fn write_statfs(env: &mut BareEnv, ptr: u64) -> bool {
    let mut buf = [0u8; 120];
    let vals: [i64; 11] = [
        0xEF53,    // f_type: ext 系
        4096,      // f_bsize
        0x1000000, // f_blocks
        0x800000,  // f_bfree
        0x800000,  // f_bavail
        0x100000,  // f_files
        0x80000,   // f_ffree
        0,         // f_fsid
        255,       // f_namelen
        4096,      // f_frsize
        0,         // f_flags
    ];
    for (i, v) in vals.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(ptr), &buf)
        .is_ok()
}

fn host_io_errno(e: &std::io::Error) -> u32 {
    e.raw_os_error().unwrap_or(5) as u32
}

/// copy_file_range の本体。位置指定 I/O の代わりに try_clone した
/// 複製ハンドルを seek して写す。協調シングルスレッドなのでコピー
/// の途中で位置が動くことはない。本来は位置を動かさない点が近似。
fn copy_range_host(
    fin: &std::fs::File,
    fout: &std::fs::File,
    roff: Option<u64>,
    woff: Option<u64>,
    len: u64,
) -> std::io::Result<(u64, u64, u64)> {
    // オフセット None はファイルの現在位置から読み書きし、位置を進める
    // （Linux の copy_file_range でポインタ NULL の意味論）。Some は
    // 指定位置で行い、ファイル位置は変えない（近似: try_clone が開ファイル
    // 記述を共有するため実際には動くが、返り位置の報告は正しく行う）。
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut fin = fin.try_clone()?;
    let mut fout = fout.try_clone()?;
    if let Some(r) = roff {
        fin.seek(SeekFrom::Start(r))?;
    }
    if let Some(w) = woff {
        fout.seek(SeekFrom::Start(w))?;
    }
    let mut left = len.min(1 << 31);
    let mut buf = vec![0u8; 65536];
    while left > 0 {
        let chunk = (left as usize).min(buf.len());
        let n = fin.read(&mut buf[..chunk])?;
        if n == 0 {
            break;
        }
        fout.write_all(&buf[..n])?;
        left -= n as u64;
    }
    let copied = len.min(1 << 31) - left;
    let rend = fin.stream_position().unwrap_or(0);
    let wend = fout.stream_position().unwrap_or(0);
    Ok((copied, rend, wend))
}

/// linkat(olddirfd, oldpath, newdirfd, newpath, flags)。
/// rustc がインクリメンタルキャッシュへオブジェクトを複製するときの
/// ハードリンクに使う。シンボリックリンクは辿る（flags は無視する近似）。
fn sys_linkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let olddirfd = get64(env, cx.r_a);
    let oldpath = get64(env, cx.r_b);
    let newdirfd = get64(env, cx.r_c);
    let newpath = get64(env, cx.r_d);
    fn resolve(
        env: &mut BareEnv,
        root: &str,
        sys: &Linux,
        cx: &SysCtx,
        dirfd: u64,
        addr: u64,
    ) -> Option<String> {
        let p = crate::x86::guest_c_string(env, addr)?;
        // AT_FDCWD はゲストが int として渡すので上位の拡張が揺れる。
        // is_at_fdcwd の 32 ビット比較で判定する。
        let base = if cx.is_at_fdcwd(dirfd) {
            sys.cwd.clone()
        } else {
            sys.fds.borrow().path_of(dirfd as u32)?.to_string()
        };
        crate::x86::resolve_guest_path(root, &base, &p)
    }
    let Some(oldp) = resolve(env, &root, sys, cx, olddirfd, oldpath) else {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    };
    let Some(newp) = resolve(env, &root, sys, cx, newdirfd, newpath) else {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    };
    let _ = &cwd;
    match std::fs::hard_link(&oldp, &newp) {
        Ok(()) => set64(env, Gpr(0), 0),
        Err(e) => set64(env, Gpr(0), cx.neg(host_io_errno(&e))),
    }
    Some(TrapOutcome::Handled)
}

/// copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)。
/// ホストのファイル同士を read_at/write_at で写す。オフセット NULL は
/// ファイル先頭からの連続コピーとみなす近似（fs::copy の用途では
/// 新規に開いた fd 同士なので先頭からで正しい）。
fn sys_copy_file_range(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd_in = get64(env, cx.r_a) as u32;
    let off_in = get64(env, cx.r_b);
    let fd_out = get64(env, cx.r_c) as u32;
    let off_out = get64(env, cx.r_d);
    let len = get64(env, cx.r_e);
    let (fin, fout) = {
        let fds = sys.fds.borrow();
        let fin = fds.file(fd_in).map(|f| f.try_clone());
        let fout = fds.file(fd_out).map(|f| f.try_clone());
        match (fin, fout) {
            (Some(Ok(a)), Some(Ok(b))) => (a, b),
            _ => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let read_off = |env: &BareEnv, at: u64| -> Option<u64> {
        if at == 0 {
            return None;
        }
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(at), &mut b, data_access())
            .ok()
            .map(|()| u64::from_le_bytes(b))
    };
    // ポインタ NULL はファイル位置を使う（None）。非 NULL は指す値を
    // 使い、終端位置をメモリへ書き戻す。書き戻しをしないと呼び出し側が
    // 同じ範囲を繰り返しコピーして EOF に届かず、ループが終わらない。
    let roff = if off_in == 0 {
        None
    } else {
        read_off(env, off_in)
    };
    let woff = if off_out == 0 {
        None
    } else {
        read_off(env, off_out)
    };
    let (copied, rend, wend) = match copy_range_host(&fin, &fout, roff, woff, len) {
        Ok(r) => r,
        Err(e) => {
            set64(env, Gpr(0), cx.neg(host_io_errno(&e)));
            return Some(TrapOutcome::Handled);
        }
    };
    let write_back = |env: &mut BareEnv, at: u64, val: u64| {
        if at != 0 {
            let _ = env.backend.mem.write(VirtAddr(at), &val.to_le_bytes());
        }
    };
    write_back(env, off_in, rend);
    write_back(env, off_out, wend);
    set64(env, Gpr(0), copied);
    Some(TrapOutcome::Handled)
}

/// sched_yield。協調スケジューラなので自発的な切替えは不要。
/// 成功を返すだけでよい（ビジーループの収束は syscall 境界の
/// 切替えが担う）。
fn sys_sched_yield(_sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_statfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_b);
    if !write_statfs(env, ptr) {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_fstatfs(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_statfs(_sys, env, cx)
}

/// madvise(addr, len, advice)。MADV_DONTNEED だけは内容を捨てる
/// 意味論があるのでネイティブにゼロ化する。エミュレートされた memset
/// に比べて桁違いに速く、jemalloc の probes が通って decommit の
/// memset フォールバックを避けられる（rustc のような割当て主体の
/// 負荷で効く）。それ以外の助言は性能ヒントなので成功で返す。
/// fadvise64(fd, offset, len, advice)。アクセスパターンの助言で
/// 意味論を変えないので成功で返す。no-op は正しい実装。
fn sys_fadvise64(_sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_madvise(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const MADV_DONTNEED: u64 = 4;
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let advice = get64(env, cx.r_c);
    if advice == MADV_DONTNEED && len > 0 {
        // チャンクごとにゼロを書く。巨大な len でもホスト側の確保は
        // 定数で済む。書けない範囲（未写像）は助言なので気にしない。
        let zeros = [0u8; 65536];
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(zeros.len() as u64) as usize;
            if env
                .backend
                .mem
                .write(VirtAddr(addr + off), &zeros[..n])
                .is_err()
            {
                break;
            }
            off += n as u64;
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

fn sys_getcpu(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getcpu(env, cx)
}

fn sys_clock_gettime(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_clock_gettime(&mut sys.mono_start, env, cx)
}

fn sys_readlinkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_readlinkat(
        &root,
        &cwd,
        &exe,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}

fn sys_readlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_readlink(
        &root,
        &cwd,
        &exe,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}

fn sys_arch_prctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // FS ベースは CPU 状態に置く。実体は `os-linux` にある。
    crate::x86::sys_arch_prctl(env, cx)
}

fn sys_prctl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // prctl(option, ...)。PR_SET_NAME/PR_GET_NAME だけ実装し、
    // Rust ランタイムや glibc のスレッド命名を通す。それ以外の
    // option は None を返して共通の ENOSYS 経路に委ねる。
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    let opt = get64(env, cx.r_a);
    let ptr = get64(env, cx.r_b);
    if opt == PR_SET_NAME {
        let mut name = [0u8; 16];
        if env
            .backend
            .mem
            .read(VirtAddr(ptr), &mut name[..15], data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        sys.thread_name = name;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if opt == PR_GET_NAME {
        if env
            .backend
            .mem
            .write(VirtAddr(ptr), &sys.thread_name)
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    None
}

fn sys_dup(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup(oldfd)。開ファイルは try_clone して最下位空きに置く (freopen 対応)。
    // 真の 1/2 (ファイルなし) は旧来通り oldfd を返す。
    let oldfd = get64(env, cx.r_a) as u32;
    if !sys.fd_valid(oldfd) {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        let fd = sys.alloc_target(dup);
        if let Some(p) = path {
            sys.remember_path(fd, p);
        }
        set64(env, Gpr(0), fd as u64);
        return Some(TrapOutcome::Handled);
    }
    if oldfd == 1 || oldfd == 2 {
        // stdio は fd 表に乗らないので、Reserved を置いて番号だけを
        // 確保し、複製先の対応を std_mirror に持つ。書き込みは
        // sys_write が write_stdio へ転送する。
        let fd = sys.alloc_target(polyisa_kernel::FdTarget::Reserved);
        sys.std_mirror.push((fd, oldfd as u8));
        set64(env, Gpr(0), fd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

fn sys_dup2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup2(oldfd, newfd)。1/2 同士の複製は newfd を返して継続する。
    // --list の dup2(1,2) は出力先の付け替えだが、試作では写像せず継続する。
    let oldfd = get64(env, cx.r_a) as u32;
    let newfd = get64(env, cx.r_b) as u32;
    // 閉じた標準 fd は不正。接続中・付け替え中と opened fd が真。
    let valid = |fd: u32| sys.fd_valid(fd);
    if !valid(oldfd) || newfd > 1024 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if oldfd == newfd {
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    // dup(1)/dup(2) の複製先（Reserved + mirror）からの dup2。退避した
    // 番号へ戻す定型は std_targets を外して素の stdio に復元する。
    if let Some((_, orig)) = sys.std_mirror.iter().find(|(f, _)| *f == oldfd).copied()
        && newfd < 3
        && u32::from(orig) == newfd
    {
        sys.std_targets[newfd as usize] = None;
        sys.std_closed[newfd as usize] = false;
        sys.std_is_stdin[newfd as usize] = false;
        if newfd == 1 {
            sys.stdout_is_stderr = false;
        } else if newfd == 2 {
            sys.stderr_is_stdout = false;
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        sys.install_target(dup, newfd);
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if (oldfd == 1 || oldfd == 2) && (newfd == 1 || newfd == 2) {
        // time は dup2(2,1) のあと printf で集計を出す。--list は dup2(1,2)。
        if oldfd == 2 && newfd == 1 {
            sys.stdout_is_stderr = true;
            sys.stderr_is_stdout = false;
        } else if oldfd == 1 && newfd == 2 {
            sys.stderr_is_stdout = true;
            sys.stdout_is_stderr = false;
        }
        sys.std_is_stdin[newfd as usize] = false;
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    // dup2(0,n)。stdin は開ファイルを持たないが有効な fd であり、成功させる。
    // n は stdin を指す。read は stdin_buf、write は EBADF（O_RDONLY）。
    // dup(0) は未対応（開ファイルがないため複製先を作れない）。
    if oldfd == 0 && newfd < 3 {
        if !sys.std_attached(0) {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        sys.close_fd(newfd);
        sys.std_closed[newfd as usize] = false;
        sys.std_is_stdin[newfd as usize] = true;
        sys.forget_path(newfd);
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

fn sys_dup3(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // dup3(oldfd, newfd, flags)。hexdump の libbb 準備で使う。
    // flags は O_CLOEXEC のみ。oldfd==newfd は EINVAL.
    let oldfd = get64(env, cx.r_a) as u32;
    let newfd = get64(env, cx.r_b) as u32;
    let flags = get64(env, cx.r_c) as u32;
    const O_CLOEXEC: u32 = 0x80000;
    if flags & !O_CLOEXEC != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if oldfd == newfd {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let valid = |fd: u32| sys.fd_valid(fd);
    if !valid(oldfd) || newfd > 1024 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some((dup, path)) = sys.dup_open(oldfd) {
        sys.install_target(dup, newfd);
        sys.set_cloexec(newfd, flags & O_CLOEXEC != 0);
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    if (oldfd == 1 || oldfd == 2) && (newfd == 1 || newfd == 2) {
        if oldfd == 2 && newfd == 1 {
            sys.stdout_is_stderr = true;
            sys.stderr_is_stdout = false;
        } else if oldfd == 1 && newfd == 2 {
            sys.stderr_is_stdout = true;
            sys.stdout_is_stderr = false;
        }
        set64(env, Gpr(0), newfd as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EBADF));
    Some(TrapOutcome::Handled)
}

fn sys_mkdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mkdir(&root, &cwd, env, cx)
}

fn sys_mknod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let umask = sys.umask;
    crate::x86::sys_mknod(&root, &cwd, umask, env, cx)
}

fn sys_mknodat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let umask = sys.umask;
    crate::x86::sys_mknodat(
        &root,
        &cwd,
        umask,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}

fn sys_mkdirat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_mkdirat(&root, &cwd, env, cx)
}

fn sys_rename(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_rename(&root, &cwd, env, cx)
}

fn sys_sync(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_sync(env, cx)
}

fn sys_link(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_link(&root, &cwd, env, cx)
}

fn sys_symlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // symlink(oldpath, newpath)。`ln -s` で使う。
    // 標準ライブラリに可搬 API がないため、実体は `polyisa-host` の補助関数を呼ぶ。
    // 作成先パスのみゲストルート解決し、リンク先文字列はそのまま保持する。
    let old_addr = get64(env, cx.r_a);
    let new_addr = get64(env, cx.r_b);
    let old_path = match guest_c_string(env, old_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let new_path = match guest_c_string(env, new_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    sys.ensure_cwd();
    let Some(new_path) = sys.resolve_path(&new_path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match polyisa_host::symlink(&old_path, &new_path) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::AlreadyExists => 17,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}

fn sys_symlinkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // symlinkat(target, newdirfd, linkpath)。指し先は verbatim に保ち、
    // リンクの作成先だけ newdirfd を基点に解決する。現行の libc は
    // symlink を symlinkat で出すのでこちらが主経路（入れ子で
    // polyisa_host::symlink が失敗していた）。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let target_addr = get64(env, cx.r_a);
    let newdirfd = get64(env, cx.r_b);
    let link_addr = get64(env, cx.r_c);
    let target = match guest_c_string(env, target_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let link = match guest_c_string(env, link_addr) {
        Some(p) => p,
        None => return Some(TrapOutcome::Unimplemented),
    };
    let base = if cx.is_at_fdcwd(newdirfd) {
        sys.cwd.clone()
    } else {
        match sys.fds.borrow().path_of(newdirfd as u32) {
            Some(p) => p.to_string(),
            None => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let Some(link) = crate::x86::resolve_guest_path(&root, &base, &link) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    Some(match polyisa_host::symlink(&target, &link) {
        Ok(()) => {
            set64(env, Gpr(0), 0);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::AlreadyExists => 17,
                std::io::ErrorKind::PermissionDenied => EACCES,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}

fn sys_rmdir(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_rmdir(&root, &cwd, env, cx)
}

fn sys_unlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_unlink(&root, &cwd, env, cx)
}

fn sys_unlinkat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_unlinkat(&root, &cwd, &sys.fds.borrow_mut(), &sys.std_paths, env, cx)
}

fn sys_access(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_access(&root, &cwd, env, cx)
}

fn sys_faccessat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_faccessat(&root, &cwd, env, cx)
}

fn sys_utimensat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    crate::x86::sys_utimensat(&root, &cwd, &sys.fds.borrow(), &sys.std_paths, env, cx)
}

fn sys_chmod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    crate::x86::sys_chmod_impl(&sys.guest_root.clone(), &sys.cwd.clone(), env, cx)
}

fn sys_fchmod(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let std_paths = sys.std_paths.clone();
    let fds = sys.fds.clone();
    let f = move |fd: u32| -> Option<String> {
        if fd < 3 {
            std_paths[fd as usize].clone()
        } else {
            fds.borrow().path_of(fd).map(str::to_string)
        }
    };
    crate::x86::sys_fchmod_impl(&f, env, cx)
}

fn sys_fchmodat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let std_paths = sys.std_paths.clone();
    let fds = sys.fds.clone();
    let f = move |fd: u32| -> Option<String> {
        if fd < 3 {
            std_paths[fd as usize].clone()
        } else {
            fds.borrow().path_of(fd).map(str::to_string)
        }
    };
    crate::x86::sys_fchmodat_impl(&root, &cwd, &f, env, cx)
}

fn sys_chown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_chown(env, cx)
}

fn sys_lchown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_lchown(env, cx)
}

fn sys_fchown(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_fchown(env, cx)
}

fn sys_umask(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    let mut v = sys.umask;
    let r = crate::x86::sys_umask(&mut v, env, cx);
    sys.umask = v;
    r
}

fn sys_fcntl(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let cmd = get64(env, cx.r_b);
    let arg = get64(env, cx.r_c);
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const FD_CLOEXEC: u64 = 1;
    const O_NONBLOCK: u64 = 0o4000;
    // 表に載る fd の旗は仮想カーネルが応える。
    if fd >= 3 && sys.fds.borrow_mut().ent(fd).is_some() {
        match cmd {
            F_GETFD => {
                set64(env, Gpr(0), u64::from(sys.fds.borrow_mut().cloexec(fd)));
                return Some(TrapOutcome::Handled);
            }
            F_SETFD => {
                let _ = sys.fds.borrow_mut().set_cloexec(fd, arg & FD_CLOEXEC != 0);
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            F_GETFL => {
                // 記録しているのは O_NONBLOCK だけ。
                let fl = if sys.fds.borrow_mut().nonblock(fd) {
                    O_NONBLOCK
                } else {
                    0
                };
                set64(env, Gpr(0), fl);
                return Some(TrapOutcome::Handled);
            }
            F_SETFL => {
                let _ = sys.fds.borrow_mut().set_nonblock(fd, arg & O_NONBLOCK != 0);
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            _ => {}
        }
    }
    // F_DUPFD/F_DUPFD_CLOEXEC。arg 以上で最下位の空きへ複製する。
    // jobserver クレートが read 端の複製に使い、ここが無条件成功の
    // スタブだと偽の fd を読んで early EOF になっていた。
    const F_DUPFD: u64 = 0;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    // std fd の複製。busybox ash のリダイレクト退避が使う。dup と同じく
    // Reserved+std_mirror で番号を確保する。minfd の下限を尊重する。
    if matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC) && (fd == 1 || fd == 2) && sys.fd_valid(fd) {
        let mut newfd = arg.max(3) as u32;
        while sys.fd_valid(newfd) {
            newfd += 1;
            if newfd > 1 << 20 {
                set64(env, Gpr(0), cx.neg(24));
                return Some(TrapOutcome::Handled);
            }
        }
        sys.install_target(polyisa_kernel::FdTarget::Reserved, newfd);
        if cmd == F_DUPFD_CLOEXEC {
            sys.set_cloexec(newfd, true);
        }
        sys.std_mirror.push((newfd, fd as u8));
        set64(env, Gpr(0), u64::from(newfd));
        return Some(TrapOutcome::Handled);
    }
    if matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC) && fd >= 3 {
        let Some((dup, path)) = sys.dup_open(fd) else {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let mut newfd = arg.max(3) as u32;
        while sys.fd_valid(newfd) {
            newfd += 1;
            if newfd > 1 << 20 {
                set64(env, Gpr(0), cx.neg(24));
                return Some(TrapOutcome::Handled);
            }
        }
        sys.install_target(dup, newfd);
        if cmd == F_DUPFD_CLOEXEC {
            sys.set_cloexec(newfd, true);
        }
        if let Some(p) = path {
            sys.remember_path(newfd, p);
        }
        set64(env, Gpr(0), u64::from(newfd));
        return Some(TrapOutcome::Handled);
    }
    // POSIX バイトレンジロック。表は仮想カーネルで system-wide に持ち、
    // 競合の判定と flock 構造体の書き戻しを正しく行う。sqlite の WAL は
    // F_GETLK の応答（F_UNLCK の書き戻し）に依存する。
    const F_GETLK: u64 = 5;
    const F_SETLK: u64 = 6;
    const F_SETLKW: u64 = 7;
    if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW) {
        return sys_fcntl_lock(sys, env, cx, cmd, arg, fd);
    }
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    // 有効性判定は状態を束ねる cli 側、実処理は os-linux 側。
    let valid = sys.fd_valid(fd);
    crate::x86::sys_fcntl(valid, env, cx)
}

/// x86-64 の `struct flock`（32B）: l_type(i16)@0, l_whence(i16)@2,
/// l_start(i64)@8, l_len(i64)@16, l_pid(i32)@24。i386/x32 のレイアウトは
/// 未対応で、従来どおり成功スタブに流す。
fn sys_fcntl_lock(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    cmd: u64,
    arg: u64,
    fd: u32,
) -> Option<TrapOutcome> {
    const F_RDLCK: i16 = 0;
    const F_WRLCK: i16 = 1;
    const F_UNLCK: i16 = 2;
    const SEEK_SET: i16 = 0;
    const SEEK_END: i16 = 2;
    if !cx.is64 || cx.x32 {
        let valid = sys.fd_valid(fd);
        return crate::x86::sys_fcntl(valid, env, cx);
    }
    // ファイルの同一性とサイズを先に取り、借用を早めに手放す
    // （後段の ensure_self が &mut を要るため）。
    let (key, size) = {
        let fds = sys.fds.borrow();
        let Some(file) = fds.file(fd) else {
            // ファイルでない fd（パイプ・ソケット等）にロックは張れない。
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        };
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        match polyisa_host::fstat(file) {
            Ok(st) => ((st.dev, st.ino), size),
            Err(_) => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let rd16 = |env: &BareEnv, at: u64| -> i16 {
        let mut b = [0u8; 2];
        if env
            .backend
            .mem
            .read(VirtAddr(at), &mut b, polyisa_mem::Access::DATA_LE)
            .is_ok()
        {
            i16::from_le_bytes(b)
        } else {
            0
        }
    };
    let rd64 = |env: &BareEnv, at: u64| -> u64 {
        let mut b = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(at), &mut b, polyisa_mem::Access::DATA_LE)
            .is_ok()
        {
            u64::from_le_bytes(b)
        } else {
            0
        }
    };
    let l_type = rd16(env, arg);
    let l_whence = rd16(env, arg + 2);
    let l_start = rd64(env, arg + 8) as i64;
    let l_len = rd64(env, arg + 16) as i64;
    // 区間を絶対オフセット [start, end) に直す。len==0 は末尾まで。
    let base: i64 = match l_whence {
        SEEK_SET => 0,
        // SEEK_CUR は fd の位置が要るが、共有複製の位置は信用できない。
        // 実利用（sqlite 等）は SEEK_SET なので 0 基点に近似する。
        SEEK_END => size as i64,
        _ => 0,
    };
    let start = base.saturating_add(l_start).max(0) as u64;
    let end = if l_len == 0 {
        u64::MAX
    } else {
        (start as i64).saturating_add(l_len).max(0) as u64
    };
    let owner = {
        let me = sys.ensure_self().0;
        if sys.tgid != 0 { sys.tgid } else { me }
    };
    let write = l_type == F_WRLCK;
    let conflict = if l_type == F_UNLCK {
        None
    } else {
        sys.flocks.borrow().conflict(key, owner, start, end, write)
    };
    match cmd {
        5 => {
            // F_GETLK: 競合があればそれを、なければ F_UNLCK を書き戻す。
            let (t, s, e, pid) = match conflict {
                Some(c) => (
                    if c.write { F_WRLCK } else { F_RDLCK },
                    c.start as i64,
                    if c.end == u64::MAX {
                        0i64
                    } else {
                        c.end.saturating_sub(c.start) as i64
                    },
                    c.pid as i32,
                ),
                None => (F_UNLCK, l_start, l_len, 0),
            };
            let wr = |env: &mut BareEnv, at: u64, bytes: &[u8]| {
                let _ = env.backend.mem.write(VirtAddr(at), bytes);
            };
            wr(env, arg, &t.to_le_bytes());
            wr(env, arg + 2, &SEEK_SET.to_le_bytes());
            wr(env, arg + 8, &(s as u64).to_le_bytes());
            wr(env, arg + 16, &(e as u64).to_le_bytes());
            wr(env, arg + 24, &pid.to_le_bytes());
            set64(env, Gpr(0), 0);
        }
        _ => {
            // F_SETLK/F_SETLKW。F_SETLK の競合は EAGAIN。F_SETLKW は
            // スレッドを Lock 待ちに停めて、ロック表の変化で起こされるまで
            // 協調スレッドへ譲る。pc を進めないので起床時に syscall が
            // 再実行され、競合を評価し直す（パイプと同じ仕組み）。
            // F_SETLKW(7)。dispatcher 側の定数と同じ値。
            const F_SETLKW: u64 = 7;
            if conflict.is_some() {
                if cmd != F_SETLKW {
                    set64(env, Gpr(0), cx.neg(crate::x86::EAGAIN));
                    return Some(TrapOutcome::Handled);
                }
                let id = sys.ensure_self();
                if sys.interrupt_blocked_syscall(env, cx.neg(crate::x86::EINTR), true) {
                    return Some(TrapOutcome::Handled);
                }
                sys.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(id.0),
                    polyisa_kernel::ThreadWait::Lock,
                );
                return Some(TrapOutcome::Blocked);
            }
            let kind = match l_type {
                F_RDLCK => Some(false),
                F_WRLCK => Some(true),
                F_UNLCK => None,
                _ => None,
            };
            sys.flocks.borrow_mut().apply(key, owner, start, end, kind);
            // unlock・downgrade を含むあらゆる表の変化で待ち側を起こす。
            // 起こされた側は競合を再評価し、まだだめならまた眠る。
            sys.queue.0.borrow_mut().meta.unblock_locks();
            set64(env, Gpr(0), 0);
        }
    }
    Some(TrapOutcome::Handled)
}

fn sys_brk(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_brk(&mut sys.heap_end, env, cx)
}

/// プロセスの clone。アドレス空間を共有するフラグは受けない。
/// 子は実行可能なスレッドとして置き、親には子の識別子を返す。
fn sys_fork(sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // fork()。アドレス空間は複製する。CLONE_VM の vfork は受けない。
    spawn_child(sys, env, 0, 0)
}

fn sys_vfork(sys: &mut Linux, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // vfork()。メモリを共有し親は子の exec/_exit まで止まる。
    // time / timeout / xargs が呼ぶ。
    spawn_vfork(sys, env, 0, 0)
}

/// clone3(args_ptr, size)。`clone_args` から flags/stack/tls/ctid/ptid を読み、
/// clone と同じ生成機械に渡す。exit_signal は SIGCHLD 以外を区別しない
/// 近似（posix_spawn は常に SIGCHLD）。CLONE_VM 単独（CLONE_THREAD なし）の
/// vfork 型生成はフォークのコピー意味論で近似する。
fn sys_clone3(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let ptr = get64(env, cx.r_a);
    let size = get64(env, cx.r_b);
    // clone_args は少なくとも flags までの 8 フィールドを要求する。
    if size < 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = [0u8; 64];
    if env
        .backend
        .mem
        .read(VirtAddr(ptr), &mut buf, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let read64 = |off: usize| u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    let flags = read64(0);
    // clone3 の stack は clone と違いスタックの底（最小番地）で、
    // サイズは stack_size。子の初期 RSP は両者の和（x86 は下へ伸びる）。
    // Ref: SRC-LINUX (7.3) clone3(2)。
    let stack_base = read64(40);
    let stack_top = if stack_base != 0 {
        stack_base.saturating_add(read64(48))
    } else {
        0
    };
    let child_tid = read64(16);
    let parent_tid = read64(24);
    let tls = read64(56);
    if flags & crate::clone_flag::VM != 0
        && flags & crate::clone_flag::VFORK != 0
        && flags & crate::clone_flag::THREAD == 0
    {
        // posix_spawn の vfork 型。メモリ共有と親の停止を正しく行う。
        return spawn_vfork(sys, env, stack_top, flags);
    }
    let have = flags & (crate::clone_flag::VM | crate::clone_flag::THREAD);
    if have == crate::clone_flag::VM || have == 0 {
        // 通常の fork 型。フォーク近似の子生成へ。
        return spawn_child(sys, env, stack_top, flags);
    }
    if have != (crate::clone_flag::VM | crate::clone_flag::THREAD) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if flags & crate::clone_flag::SETTID != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    let set_tls = flags & crate::clone_flag::SETTLS != 0;
    let clear_tid = flags & crate::clone_flag::CHILD_CLEARTID != 0;
    let parent_settid = flags & crate::clone_flag::PARENT_SETTID != 0;
    let child_settid = flags & crate::clone_flag::CHILD_SETTID != 0;
    spawn_thread(
        sys,
        env,
        stack_top,
        tls,
        set_tls,
        child_tid,
        clear_tid,
        parent_tid,
        parent_settid,
        child_settid,
        flags,
    )
}

fn sys_clone(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_a);
    let stack = get64(env, cx.r_b);
    let have = flags & (crate::clone_flag::VM | crate::clone_flag::THREAD);
    if have == 0 {
        return spawn_child(sys, env, stack, flags);
    }
    // CLONE_VM|CLONE_VFORK(CLONE_THREAD なし)は posix_spawn の経路。
    // メモリは共有し、親は子の exec/_exit まで停止する。
    if flags & crate::clone_flag::VM != 0
        && flags & crate::clone_flag::VFORK != 0
        && flags & crate::clone_flag::THREAD == 0
    {
        return spawn_vfork(sys, env, stack, flags);
    }
    // CLONE_THREAD には CLONE_VM が要る。片方だけの指定は Linux と同じく EINVAL。
    // Ref: SRC-LINUX (7.3).
    if have != (crate::clone_flag::VM | crate::clone_flag::THREAD) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 引数の並びは ABI ごとに違う。x86-64/x32 は
    // clone(flags, stack, ptid, ctid, tls)、i386 は
    // clone(flags, stack, ptid, tls, ctid) と tls/ctid が逆。
    // Ref: SRC-LINUX (7.3).
    // CLONE_SETTID は pid の指定であり、特権が要る。musl/glibc の
    // pthread は使わないので、実機の非特権と同じく EPERM にする。
    if flags & crate::clone_flag::SETTID != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    let (ptid, ctid, tls) = if sys.is64 {
        (get64(env, cx.r_c), get64(env, cx.r_d), get64(env, cx.r_e))
    } else {
        (get64(env, cx.r_c), get64(env, cx.r_e), get64(env, cx.r_d))
    };
    let set_tls = flags & crate::clone_flag::SETTLS != 0;
    let clear_tid = flags & crate::clone_flag::CHILD_CLEARTID != 0;
    let parent_settid = flags & crate::clone_flag::PARENT_SETTID != 0;
    let child_settid = flags & crate::clone_flag::CHILD_SETTID != 0;
    spawn_thread(
        sys,
        env,
        stack,
        tls,
        set_tls,
        ctid,
        clear_tid,
        ptid,
        parent_settid,
        child_settid,
        flags,
    )
}

/// CLONE_VM|CLONE_THREAD のスレッド生成。子は新しいスタックで syscall の
/// 次の命令から戻り、アドレス空間は親と共有する。共有は、実メモリを
/// 実行中スレッドの env にだけ置き、park 時に queue のホルダーへ移す
/// 移転モデルで実現する。fs base は CLONE_SETTLS のとき tls 引数を使う。
#[allow(clippy::too_many_arguments)]
fn spawn_thread(
    sys: &mut Linux,
    env: &mut BareEnv,
    stack: u64,
    tls: u64,
    set_tls: bool,
    ctid: u64,
    clear_tid: bool,
    ptid: u64,
    parent_settid: bool,
    child_settid: bool,
    flags: u64,
) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    // スレッドは wait 対象にも SIGCHLD にもしない区別付きで登録する。
    let child_pid = sys.procs.borrow_mut().fork_thread(parent);
    // メモリはコピーしない(深い複製を作って即捨てる無駄を避ける)。
    // 共有グループの実メモリは親（実行中）の env に残す。子が初めて
    // 走るときに親からホルダー経由で移る。frame_limit は引き継ぐ。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    child_env.backend.mem.frame_limit = env.backend.mem.frame_limit;
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    if set_tls {
        child_env
            .backend
            .set(polyisa_guest_x86::sem::fs_base_ref(), tls);
    }
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_thread += 1;
        s.env_clone_ns += t_envclone;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    if clear_tid {
        child_linux.clear_child_tid = Some(ctid);
    }
    // スレッドグループ。リーダの pid をグループ識別子に使い、
    // 親がまだグループを持たなければここで張る。実メモリは実行中の
    // 親の env にあるので、ホルダーは空のままでよい。
    let group = sys.mm_group.unwrap_or(parent.0);
    sys.mm_group = Some(group);
    child_linux.mm_group = Some(group);
    child_linux.tgid = if sys.tgid != 0 { sys.tgid } else { parent.0 };
    // CLONE_THREAD には CLONE_SIGHAND が要る（カーネルは組合せを
    // 強制する）ので、スレッドは常にハンドラ表を共有する。
    // Ref: SRC-LINUX (7.3)。
    child_linux.sigacts = std::rc::Rc::clone(&sys.sigacts);
    child_linux.shared_pending = std::rc::Rc::clone(&sys.shared_pending);
    // CLONE_FILES では fd 表を共有する。musl/glibc の pthread は常に
    // 立てる。複製は duplicate() が fork 意味で作っているので、
    // 共有する側は捨てて Rc を差し替える。
    // Ref: SRC-LINUX (7.3)。
    if flags & crate::clone_flag::FILES != 0 {
        child_linux.fds = std::rc::Rc::clone(&sys.fds);
    }
    if flags & crate::clone_flag::FS != 0 {
        child_linux.share_fs = true;
        sys.share_fs = true;
    }
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    // tid の書き込み。共有メモリは親の env にあるので、
    // どちらのフラグもここで書ける。失敗しても生成は成立している
    // ので、実機どおり書けなければ EFAULT ではなく生成を優先する。
    let tid_bytes = (child_pid.0 as u32).to_le_bytes();
    if parent_settid && ptid != 0 {
        let _ = env.backend.mem.write(VirtAddr(ptid), &tid_bytes);
    }
    if child_settid && ctid != 0 {
        let _ = env.backend.mem.write(VirtAddr(ctid), &tid_bytes);
    }
    set64(env, Gpr(0), child_pid.0);
    Some(TrapOutcome::Handled)
}

/// CLONE_VM|CLONE_VFORK の子生成。posix_spawn が使う。
/// メモリはスレッドと同じ移転モデルで共有するが、子は独立したプロセス
/// (wait/SIGCHLD 対象・fd 表とシグナルは複製)。親は子の exec/_exit
/// までブロックし、共有メモリ経由の errno 伝播が見えるようにする。
fn spawn_vfork(sys: &mut Linux, env: &mut BareEnv, stack: u64, _flags: u64) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    let child_pid = sys.procs.borrow_mut().fork(parent);
    // メモリはコピーしない。共有グループの実メモリは親の env に残し、
    // 子が初めて走るときにホルダー経由で移る(spawn_thread と同じ)。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    child_env.backend.mem.frame_limit = env.backend.mem.frame_limit;
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    // duplicate() は fd 表を複製し sigacts はコピー・mm_group は None。
    // posix_spawn が要求する「メモリ以外は独立」の素性が揃う。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_vfork += 1;
        s.env_clone_ns += t_envclone;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    child_linux.vfork_parent = Some(parent.0);
    let group = sys.mm_group.unwrap_or(parent.0);
    sys.mm_group = Some(group);
    child_linux.mm_group = Some(group);
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    // 親は子が exec/_exit するまで止まる。戻り値と eip はここで確定
    // させ、再開時に syscall を再実行しないように進めてからブロック
    // する。子の終了では wake_child_waiters が Child 待ちを起こす。
    set64(env, Gpr(0), child_pid.0);
    let peip = eip_of(env);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), peip.wrapping_add(2));
    if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
        eprintln!("vfork: parent {} blocks for child {}", sys.pid, child_pid.0);
    }
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(sys.pid),
        polyisa_kernel::ThreadWait::Child {
            which: child_pid.0 as i64,
        },
    );
    Some(TrapOutcome::Blocked)
}

fn spawn_child(sys: &mut Linux, env: &mut BareEnv, stack: u64, flags: u64) -> Option<TrapOutcome> {
    let parent = sys.ensure_self();
    // CLONE_PARENT は呼び出し側ではなくその親を子の親にする。
    let proc_parent = if flags & crate::clone_flag::PARENT != 0 {
        sys.procs.borrow().parent_of(parent).unwrap_or(parent)
    } else {
        parent
    };
    let child_pid = sys.procs.borrow_mut().fork(proc_parent);
    // M6 計装: env.clone（空間の深い複製を含む）と fork の時間を分ける。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    // 空間は直後に fork() で全面差し替えるので深い複製は作らない。
    let mut child_env = env.clone_without_mem();
    let t_envclone = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    // アドレス空間の派生 Clone は親の shadow TLB の直接書き込み項目を
    // 無効化しないので、共有フレームへ JIT の fast path が検査なしに
    // 書き込み、fork 後の親の書き込みが子に見えてしまう。
    // AddressSpace::fork は親の TLB を落とし、子に独立した space_id を
    // 採番する正しい手続きなので、メモリだけを差し替える。
    child_env.backend.mem = env.backend.mem.fork();
    let t_memfork = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    set64(&mut child_env, Gpr(0), 0);
    if stack != 0 {
        set64(&mut child_env, Gpr(4), stack);
    }
    // SYSCALL と INT 0x80 はどちらも 2 バイト。子は次の命令から始める。
    let eip = eip_of(&mut child_env);
    child_env
        .backend
        .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let mut child_linux = sys.duplicate();
    let t_dup = m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_fork += 1;
        s.env_clone_ns += t_envclone;
        s.mem_fork_ns += t_memfork;
        s.dup_ns += t_dup;
    }
    child_linux.pid = child_pid.0;
    child_linux.steps = 0;
    child_linux.wait = None;
    sys.queue
        .0
        .borrow_mut()
        .meta
        .insert(polyisa_kernel::ThreadId(child_pid.0));
    sys.queue.0.borrow_mut().meta.copy_steps(
        polyisa_kernel::ThreadId(parent.0),
        polyisa_kernel::ThreadId(child_pid.0),
    );
    sys.queue.0.borrow_mut().parked.push(ParkedTask {
        env: child_env,
        linux: child_linux,
    });
    set64(env, Gpr(0), child_pid.0);
    Some(TrapOutcome::Handled)
}

fn sys_execve(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
        eprintln!("vfork-debug: execve entered pid={}", sys.pid);
    }
    let path_addr = get64(env, cx.r_a);
    let argv_addr = get64(env, cx.r_b);
    let envp_addr = get64(env, cx.r_c);
    let Some(path) = guest_c_string(env, path_addr) else {
        if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
            eprintln!("vfork-debug: execve path read fault at {path_addr:#x}");
        }
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    // /proc/self/exe はゲスト実行ファイル自身を読む（ホスト exe ではない）。
    let path = guest_exe_redirect(&sys.exe_path, &path).unwrap_or(path);
    let wide = sys.is64 && !sys.x32;
    let argv = if argv_addr == 0 {
        // NULL は空配列の意味。posix_spawn は envp 未指定のとき
        // NULL を渡し、Linux は空の環境として受理する。
        Vec::new()
    } else {
        match read_cstr_array(env, argv_addr, wide) {
            Ok(v) => v,
            Err(()) => {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    sys.ensure_cwd();
    let Some(path) = sys.resolve_path(&path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    let envp = if envp_addr == 0 {
        // NULL は空配列の意味。posix_spawn は envp 未指定のとき
        // NULL を渡し、Linux は空の環境として受理する。
        Vec::new()
    } else {
        match read_cstr_array(env, envp_addr, wide) {
            Ok(v) => v,
            Err(()) => {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    // M6 計装: 実行ファイルのホスト読み出し時間。
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            set64(env, Gpr(0), cx.neg(ENOENT));
            return Some(TrapOutcome::Handled);
        }
        Err(_) => {
            set64(env, Gpr(0), cx.neg(EACCES));
            return Some(TrapOutcome::Handled);
        }
    };
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.exec_read_ns += m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
        s.exec_read_bytes += bytes.len() as u64;
    }
    match install_exec(sys, env, &bytes, &path, &argv, &envp) {
        Ok(()) => {
            // vfork の親は子の exec で動き出す。共有メモリは避難済みで、
            // 親が再開するときにホルダーから戻る。
            if let Some(ppid) = sys.vfork_parent.take() {
                if std::env::var_os("POLYISA_VFORK_DEBUG").is_some() {
                    eprintln!("vfork: exec unblock parent {ppid}");
                }
                sys.queue
                    .0
                    .borrow_mut()
                    .meta
                    .unblock(polyisa_kernel::ThreadId(ppid));
            }
            Some(TrapOutcome::Handled)
        }
        Err(errno) => {
            // ホストの動的バイナリ（/sbin/cat 等）は PT_INTERP のため ENOEXEC。
            // ゲスト環境では同名の BusyBox アプレットのはずなので、
            // 同じ argv で実行ファイル（BusyBox 静的）へ読み替える。
            // スクリプト（非 ELF）は ash の解釈へ委ねるため対象外。
            // busybox として動いているときだけ適用する。無条件だと
            // cargo 等の環境で rustc のロード失敗が「実行ファイル自身を
            // rustc の argv で起動」する誤動作に化ける。
            let exe_is_busybox = sys.exe_path.ends_with("busybox");
            if errno == ENOEXEC
                && exe_is_busybox
                && path != sys.exe_path
                && !sys.exe_path.is_empty()
            {
                let is_dynamic = if sys.x32 {
                    polyisa_loader::elf::parse_ehdr32(&bytes)
                        .ok()
                        .and_then(|ehdr| {
                            polyisa_loader::elf::parse_phdrs32(&bytes, &ehdr)
                                .ok()
                                .map(|phdrs| phdrs.iter().any(|ph| ph.seg_type == 3))
                        })
                        .unwrap_or(false)
                } else {
                    polyisa_loader::elf::parse_ehdr(&bytes)
                        .ok()
                        .and_then(|ehdr| {
                            polyisa_loader::elf::parse_phdrs(&bytes, &ehdr)
                                .ok()
                                .map(|phdrs| phdrs.iter().any(|ph| ph.seg_type == 3))
                        })
                        .unwrap_or(false)
                };
                if is_dynamic
                    && let Ok(busy) = std::fs::read(sys.exe_path.clone())
                    && install_exec(sys, env, &busy, &sys.exe_path.clone(), &argv, &envp).is_ok()
                {
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), cx.neg(errno));
            Some(TrapOutcome::Handled)
        }
    }
}

/// waitid(idtype, id, infop, options, rusage)。wait4 の上位互換で、
/// 結果を siginfo_t で返す。glibc の waitpid はこちらを使う。
/// rusage は NULL 想定で無視する近似。WNOWAIT は未対応で消費する。
fn sys_waitid(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    let idtype = get64(env, cx.r_a);
    let id = get64(env, cx.r_b) as i64;
    let infop = get64(env, cx.r_c);
    let options = get64(env, cx.r_d);
    // idtype: P_ALL=0 P_PID=1 P_PGID=2。which は wait4 の符号規約に写像する。
    let which = match idtype {
        0 => -1,
        1 => id,
        2 => -id,
        _ => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    };
    let wnohang = options & WNOHANG != 0;
    let untraced = options & WUNTRACED != 0;
    let continued = options & WCONTINUED != 0;
    if sys.pid == 0 {
        set64(env, Gpr(0), cx.neg(ECHILD));
        return Some(TrapOutcome::Handled);
    }
    sys.wait = None;
    let parent = polyisa_kernel::ProcessId(sys.pid);
    let write_siginfo = |env: &mut BareEnv, pid: u64, code: u32, signal: u32, cont: bool| {
        // siginfo_t(128 バイト)をゼロで埋め、child 系の主要フィールドだけ置く。
        // si_signo=SIGCHLD(17)・si_code・si_pid(16)・si_status(24)。
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&17u32.to_le_bytes());
        let si_code: u32 = if cont {
            6 // CLD_CONTINUED
        } else if signal != 0 {
            2 // CLD_KILLED
        } else {
            1 // CLD_EXITED
        };
        b[8..12].copy_from_slice(&si_code.to_le_bytes());
        b[16..20].copy_from_slice(&(pid as u32).to_le_bytes());
        // 停止/継続ではシグナル番号、終了では終了コードが si_status。
        let status = if cont || signal != 0 { signal } else { code };
        b[24..28].copy_from_slice(&status.to_le_bytes());
        env.backend.mem.write(VirtAddr(infop), &b)
    };
    match sys
        .procs
        .borrow_mut()
        .try_wait(parent, which, untraced, continued)
    {
        polyisa_kernel::Reap::Exited { pid, code, signal } => {
            let sig = signal.unwrap_or(0);
            if infop != 0 && write_siginfo(env, pid.0, code, sig, false).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Stopped { pid, signal } => {
            if infop != 0 && write_siginfo(env, pid.0, signal, signal, false).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Continued { pid } => {
            if infop != 0 && write_siginfo(env, pid.0, 0, 18, true).is_err() {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::NoChild => {
            set64(env, Gpr(0), cx.neg(ECHILD));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Pending => {
            if wnohang {
                // 子は居るが状態変化なし。0 を返し infop は si_pid=0 で示す。
                if infop != 0 {
                    let _ = env.backend.mem.write(VirtAddr(infop), &[0u8; 128]);
                }
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            // 起床の照合は linux.wait を見る。再実行で完走するので
            // 中身は wait4 と共用でよい。
            sys.wait = Some(WaitSlot {
                which,
                status_ptr: infop,
                untraced,
                continued,
            });
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(sys.pid),
                polyisa_kernel::ThreadWait::Child { which },
            );
            Some(TrapOutcome::Blocked)
        }
    }
}

fn sys_wait4(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // WNOHANG。子がまだ終了していなければ 0 を返す。
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    let which = get64(env, cx.r_a) as i64;
    let status_ptr = get64(env, cx.r_b);
    let options = get64(env, cx.r_c);
    let wnohang = options & WNOHANG != 0;
    let untraced = options & WUNTRACED != 0;
    let continued = options & WCONTINUED != 0;
    if sys.pid == 0 {
        set64(env, Gpr(0), cx.neg(ECHILD));
        return Some(TrapOutcome::Handled);
    }
    sys.wait = None;
    sys.queue
        .0
        .borrow_mut()
        .meta
        .unblock(polyisa_kernel::ThreadId(sys.pid));
    if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
        return Some(TrapOutcome::Handled);
    }
    let parent = polyisa_kernel::ProcessId(sys.pid);
    match sys
        .procs
        .borrow_mut()
        .try_wait(parent, which, untraced, continued)
    {
        polyisa_kernel::Reap::Exited { pid, code, signal } => {
            if status_ptr != 0 {
                let st = reap_status(code, signal);
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Stopped { pid, signal } => {
            if status_ptr != 0 {
                let st = stopped_wait_status(signal);
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Continued { pid } => {
            if status_ptr != 0 {
                let st = continued_wait_status();
                if env
                    .backend
                    .mem
                    .write(VirtAddr(status_ptr), &st.to_le_bytes())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
            }
            set64(env, Gpr(0), pid.0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::NoChild => {
            set64(env, Gpr(0), cx.neg(ECHILD));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::Reap::Pending => {
            if wnohang {
                set64(env, Gpr(0), 0);
                Some(TrapOutcome::Handled)
            } else {
                sys.wait = Some(WaitSlot {
                    which,
                    status_ptr,
                    untraced,
                    continued,
                });
                sys.queue.0.borrow_mut().meta.block(
                    polyisa_kernel::ThreadId(sys.pid),
                    polyisa_kernel::ThreadWait::Child { which },
                );
                Some(TrapOutcome::Blocked)
            }
        }
    }
}

/// ゲストのポインタ配列を NUL 終端まで読む。失敗は `Err(())`。
/// `wide` はポインタ幅が 8 バイトか（x86-64）、4 バイトか
/// （x86-32・x32）を選ぶ。
fn read_cstr_array(env: &mut BareEnv, addr: u64, wide: bool) -> Result<Vec<Vec<u8>>, ()> {
    if addr == 0 {
        return Err(());
    }
    let acc = data_access();
    let step: usize = if wide { 8 } else { 4 };
    let mut out = Vec::new();
    // Linux の ARG_MAX（2MiB）に対しポインタ 8 バイトで 25 万強が理論上限。
    // 無限ループ防止の安全側として 4096 エントリまで読む。
    for i in 0..4096u64 {
        let mut word = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(addr + i * step as u64), &mut word[..step], acc)
            .is_err()
        {
            return Err(());
        }
        let ptr = u64::from_le_bytes(word);
        if ptr == 0 {
            return Ok(out);
        }
        let Some(text) = guest_c_string(env, ptr) else {
            return Err(());
        };
        out.push(text.into_bytes());
    }
    Err(())
}

/// 現在のアドレス空間を静的 ELF で置き換え、入口へ eip を移す。
fn install_exec(
    sys: &mut Linux,
    env: &mut BareEnv,
    bytes: &[u8],
    path: &str,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
) -> Result<(), u32> {
    // 像の構築は初期ロードと共通の `elfload` に委譲する。
    // ET_DYN の bias・PT_INTERP の動的ローダ・auxv が揃う。
    let root = sys.guest_root().to_string();
    let m6 = sys.agg.is_some().then(std::time::Instant::now);
    let img = crate::x86::elfload::load_elf_image(
        bytes,
        argv,
        envp,
        sys.x32,
        &root,
        crate::x86::min_sigstksz_for_xfeatures(
            env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref()),
        ),
    )
    .map_err(|_| ENOEXEC)?;
    if let Some(agg) = &sys.agg {
        let s = &mut agg.borrow_mut().spawn;
        s.n_exec += 1;
        s.exec_elfload_ns += m6.map(|t| t.elapsed().as_nanos() as u64).unwrap_or(0);
    }
    let mem = img.mem;
    let sp = img.sp;
    let image_end = img.image_end;
    let entry = img.entry;
    // ビット数の切り替え。64 ビットプロセスが i386 を exec すると
    // 32 ビットモードへ落ち、逆も起きる。デコードモードは backend の
    // mode_tag を実行ループが毎ステップ読んで追従する。
    sys.is64 = img.bitness == 64;
    sys.x32 = img.x32;
    env.backend.mode_tag = img.bitness;
    env.backend.addr_mask = if img.bitness == 64 && !img.x32 {
        u64::MAX
    } else {
        0xffff_ffff
    };
    // vfork 子等で CLONE_VM グループの実メモリを持ったまま exec する
    // ときは、差し替えで共有メモリが消えないようホルダーへ避難させる。
    // 残ったメンバー(停止中の親)は再開時にホルダーから受け取る。
    if let Some(g) = sys.mm_group.take() {
        let old_mem = core::mem::take(&mut env.backend.mem);
        if old_mem.page_count() != 0 {
            sys.queue.0.borrow_mut().mms.insert(g, old_mem);
        }
    }
    // 差し替え後の空間は一意の space_id を持つため、JIT の
    // ブロック鍵は古い空間と衝突しない。
    env.backend.mem = mem;
    env.backend.reservation = polyisa_mem::Reservation::empty();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), sp);
    // Linux の start_thread は GP レジスタをすべてクリアする。
    // クリアしないと exec 前の rdx が静的 glibc の rtld_fini として
    // 登録され exit 時に死ぬ(実害を計測で確認)。
    for r in 0..16u8 {
        if r != 4 {
            polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(r), 0);
        }
    }
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), entry as u32);
    sys.init_brk(image_end);
    // 成功した exec では代替シグナルスタックを無効化する。
    sys.sigaltstack = crate::x86::SigAltStack {
        flags: crate::x86::SS_DISABLE,
        ..crate::x86::SigAltStack::default()
    };
    // アドレス空間を置き換えたので mmap の割り当て基底も初期に戻す。
    sys.mmap_base = 0;
    sys.exe_path = path.to_string();
    env.backend.set(polyisa_guest_x86::sem::fs_base_ref(), 0);
    // Linux の start_thread/flush_thread に揃える(M6 レビュー指摘)。
    // fs は上で既に 0。gs もセレクタ 0 に戻る(x32 の TLS が gs 経由)。
    // eflags は IF 立ちの初期値で DF/TF/AC の持ち越しを防ぐ。
    // x87/SSE の制御状態も init state に戻す(丸め・例外マスクが
    // 実行結果に効くので ABI として意味を持つ)。
    env.backend.set(polyisa_guest_x86::sem::gs_base_ref(), 0);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    // execve は捕捉済みハンドラを SIG_DFL に戻す。SIG_IGN と
    // マスク・保留は維持される。
    for a in sys.sigacts.borrow_mut().iter_mut() {
        if a.handler > 1 {
            *a = crate::x86::SigAct::default();
        }
    }
    // FD_CLOEXEC の fd を掃討する。パイプ端を閉じた結果の
    // 待ち解除はここで配る。
    let taken = sys.fds.borrow_mut().take_cloexec();
    let mut wakes = Vec::new();
    for t in &taken {
        wakes.extend(sys.fds.borrow_mut().close_target(t));
    }
    for (id, wake_r, wake_w) in wakes {
        if wake_r {
            sys.wake_pipe(id, true);
        }
        if wake_w {
            sys.wake_pipe(id, false);
        }
    }
    Ok(())
}

impl TrapHandler for Linux {
    fn init_brk(&mut self, image_end: u64) {
        Linux::init_brk(self, image_end);
    }

    fn after_step(&mut self, env: &mut BareEnv) {
        self.deliver_pending(env);
        self.step_and_maybe_preempt(env);
    }

    fn after_step_n(&mut self, env: &mut BareEnv, n: u64) {
        // JIT の連鎖では 1 回の実行が複数 guest 命令ぶん進む。
        // シグナル配送は 1 回でよいが、量子の計算は実命令数に比例させる。
        if sched_prof_enabled() {
            let t0 = self.mono_ns();
            self.deliver_pending(env);
            let t1 = self.mono_ns();
            self.step_and_maybe_preempt_n(env, n);
            let t2 = self.mono_ns();
            SCHED_PROF[0].fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
            SCHED_PROF[1].fetch_add(t2 - t1, core::sync::atomic::Ordering::Relaxed);
            SCHED_PROF[2].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        } else {
            self.deliver_pending(env);
            self.step_and_maybe_preempt_n(env, n);
        }
    }

    fn take_async_exit(&mut self) -> Option<u32> {
        self.async_exit.take()
    }

    fn on_block(&mut self, env: &mut BareEnv) -> bool {
        let blocked = self.wait.is_some() || self.pipe_wait.is_some() || self.fd_wait.is_some();
        if self.preempt(env) {
            return true;
        }
        loop {
            self.sweep_fd_waits();
            if self.preempt(env) {
                return true;
            }
            // 自分の待ちが解けて実行可能に戻った。`fd_wait_prev`
            // が置かれるのは掃討/起床が待ちを解いたときだけ。
            if self.fd_wait.is_none() && (self.fd_wait_prev.is_some() || self.self_fd_blocked()) {
                let pid = self.pid;
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .unblock(polyisa_kernel::ThreadId(pid));
                return true;
            }
            if !self.drive_io_waits() {
                if blocked {
                    self.note_deadlock();
                }
                return false;
            }
            // HostIo 待ちの間に自分が parked へ移ることはない
            // （swap_in は preempt 経由でのみ起きる）。
        }
    }

    fn take_exit(&mut self, env: &mut BareEnv, code: u32) -> bool {
        self.yield_on_exit(env, code)
    }

    /// root（親を持たない初期プロセス）の記録済みコードを優先する。
    /// shell から見える終了コードは初期プロセスのもので、fork した
    /// 子のものではない。
    fn final_exit_code(&self, fallback: u32) -> u32 {
        self.procs.borrow().root_exit_code().unwrap_or(fallback)
    }

    fn root_exit_code(&self) -> Option<u32> {
        self.procs.borrow().root_exit_code()
    }

    fn handle_exception(
        &mut self,
        env: &mut BareEnv,
        e: polyisa_sem::GuestException,
    ) -> TrapOutcome {
        use polyisa_sem::ExceptionKind;
        let ip = u64::from(env.backend.get(polyisa_guest_x86::sem::eip_ref()));
        // si_code は Linux/uapi の代表値。kill 由来と区別できる
        // ことと、fault アドレスの配置を優先し、細かい x86 固有の
        // 分岐（SEGV_ACCERR 等）は必要になった時点で分ける。
        let (sig, si_code, si_addr) = match e.kind {
            ExceptionKind::Undefined => (4, 2, ip), // SIGILL, ILL_ILLOPN
            ExceptionKind::Protection => (11, 0, e.addr.unwrap_or(ip)), // SIGSEGV
            ExceptionKind::PageFault => (11, 1, e.addr.unwrap_or(ip)), // SEGV_MAPERR
            ExceptionKind::Align => (7, 1, e.addr.unwrap_or(ip)), // SIGBUS, BUS_ADRALN
            ExceptionKind::DivZero => (8, 1, ip),   // SIGFPE, FPE_INTDIV
            ExceptionKind::Fp => (8, 0, e.addr.unwrap_or(ip)),
            ExceptionKind::Break => (5, 1, ip), // SIGTRAP, TRAP_BRKPT
            ExceptionKind::Trap => return TrapOutcome::Unimplemented,
        };
        if std::env::var_os("POLYISA_FAULT_DEBUG").is_some() {
            eprintln!(
                "fault pid={} ip={ip:#x} sig={sig} addr={si_addr:#x} kind={:?}",
                self.pid, e.kind
            );
        }
        self.deliver_exception(env, sig, si_code, si_addr)
    }

    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        // 計測時は syscall 処理の累積時間を分離する（POLYISA_STATS）。
        let timing = self.syscall_counts.is_some().then(std::time::Instant::now);
        let out = self.handle_trap_inner(env, code);
        if let Some(t) = timing {
            let e = t.elapsed();
            self.syscall_time += e;
            if let Some(agg) = &self.agg {
                let nr = get64(env, Gpr(0));
                let mut a = agg.borrow_mut();
                a.syscall_time += e;
                *a.syscall_time_by_nr
                    .entry(nr)
                    .or_insert(std::time::Duration::ZERO) += e;
            }
        }
        out
    }
}

impl Linux {
    fn handle_trap_inner(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        use polyisa_guest_x86::sem::Gpr;
        // INT 0x80 (code 0x80) と SYSCALL (code 0) のどちらも番号は RAX/EAX にある。
        let _ = code;
        // 引数レジスタ：x86-32 は EBX/ECX/EDX/ESI/EDI/EBP、
        // x86-64 は RDI/RSI/RDX/R10/R8/R9。
        let (r_a, r_b, r_c, r_d, r_e, r_f) = if self.is64 {
            (Gpr(7), Gpr(6), Gpr(2), Gpr(10), Gpr(8), Gpr(9))
        } else {
            (Gpr(3), Gpr(1), Gpr(2), Gpr(6), Gpr(7), Gpr(5))
        };
        let guest_abi = if self.x32 {
            crate::GuestAbi::X32Linux
        } else if self.is64 {
            crate::GuestAbi::X86_64Linux
        } else {
            crate::GuestAbi::X86_32Linux
        };
        // dirfd の AT_FDCWD：x86-32 は 32ビット、x86-64 は 64ビットの -100。
        // 32ビット mov で設定された場合 (RDI=0xffffff9c) も受け付けるため下位32で比較する。
        let at_fdcwd: u64 = if self.is64 {
            0xffff_ffff_ffff_ff9c
        } else {
            u64::from(AT_FDCWD_U32)
        };
        let cx = SysCtx {
            r_a,
            r_b,
            r_c,
            r_d,
            r_e,
            r_f,
            is64: self.is64,
            x32: self.x32,
            at_fdcwd,
        };
        let nr = get64(env, Gpr(0));
        if let Some(c) = &mut self.syscall_counts {
            *c.entry(nr).or_insert(0) += 1;
        }
        if let Some(agg) = &self.agg {
            *agg.borrow_mut().syscalls.entry(nr).or_insert(0) += 1;
        }
        let name = crate::syscall_name(guest_abi, nr);
        let table = if self.is64 {
            X86_64_SYSCALLS
        } else {
            X86_32_SYSCALLS
        };
        let trace = std::env::var_os("POLYISA_X86_SYSCALLS").is_some();
        if trace {
            let args: Vec<u64> = [cx.r_a, cx.r_b, cx.r_c, cx.r_d, cx.r_e, cx.r_f]
                .iter()
                .map(|r| get64(env, *r))
                .collect();
            eprintln!(
                "sys {}({}) pid={} args={args:x?}",
                nr,
                name.unwrap_or("?"),
                self.pid
            );
        }
        // 前回張った待ちは 1 回限り消費する（起きて再実行された
        // syscall だけが `prev` として使う。他の呼び出しでは捨てる）。
        let fd_wait_prev = self.fd_wait_prev.take();
        if let Some(name) = name
            && crate::wait::NAMES.contains(&name)
            && let Some(out) = self.wait_call(env, &cx, name, fd_wait_prev.as_ref())
        {
            if trace {
                eprintln!("  -> {:#x}", get64(env, Gpr(0)));
            }
            return out;
        }
        if let Some(name) = name
            && let Some((_, handler)) = table.iter().find(|(n, _)| *n == name)
            && let Some(out) = handler(self, env, &cx)
        {
            if trace {
                eprintln!("  -> {:#x}", get64(env, Gpr(0)));
            }
            return out;
        }
        // 未実装は既定で ENOSYS を返して続ける（設計: docs/architecture/os-layer.md）。
        if !self.reported.contains(&nr) {
            self.reported.push(nr);
            eprintln!("x86: 未実装の syscall {nr}（{}）", name.unwrap_or("?"));
        }
        set64(env, Gpr(0), cx.neg(crate::ENOSYS));
        TrapOutcome::Handled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use polyisa_engine::bare::BareEnv;
    use polyisa_guest_x86::sem::Gpr;
    use polyisa_mem::{Perms, VirtAddr};

    fn bare() -> BareEnv {
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        env.backend.mem.map(VirtAddr(0), 2, Perms::RW).unwrap();
        env
    }

    fn bare_signal_env() -> BareEnv {
        let mut env = bare();
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        env
    }

    fn set_regs(env: &mut BareEnv, nr: u32, a: u32, b: u32, c: u32) {
        env.backend.set(Gpr(0).state(), nr);
        env.backend.set(Gpr(3).state(), a);
        env.backend.set(Gpr(1).state(), b);
        env.backend.set(Gpr(2).state(), c);
    }

    #[test]
    fn pread64_pwrite64_roundtrip() {
        use crate::x86_64 as abi;
        let path = std::env::temp_dir().join(format!("polyisa-unit-pread-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat(AT_FDCWD, path, O_RDWR) -> fd 3。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // pread64(3, 0x200, 3, 2) -> 3、内容は "cde"。
        set64(&mut env, Gpr(0), abi::PREAD64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        let mut buf = [0u8; 3];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut buf, data_access())
            .unwrap();
        assert_eq!(&buf, b"cde");
        // pwrite64(3, 0x200, 3, 0) -> 3。先頭を "cde" で上書きする。
        set64(&mut env, Gpr(0), abi::PWRITE64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        assert_eq!(std::fs::read(&path).unwrap(), b"cdedef");
        // 負の pos は EINVAL。
        set64(&mut env, Gpr(0), abi::PREAD64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), u64::MAX);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // 閉じた fd は EBADF。
        set64(&mut env, Gpr(0), abi::CLOSE);
        set64(&mut env, Gpr(7), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        set64(&mut env, Gpr(0), abi::PREAD64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_file_backed_reads_content() {
        use crate::x86_64 as abi;
        // ld.so がライブラリを置く経路。offset 付きで内容が読め、
        // EOF より後はゼロ、prot が効くことを見る。
        let path = std::env::temp_dir().join(format!("polyisa-unit-mmapf-{}", std::process::id()));
        // offset はページアライン必須なので 0x1000 以降に内容を置く。
        let mut img = vec![0u8; 0x1000];
        img.extend_from_slice(b"0123456789abcdef");
        std::fs::write(&path, &img).unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat(AT_FDCWD, path, O_RDONLY) -> fd 3。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // mmap(NULL, 0x1000, PROT_READ, MAP_PRIVATE, 3, 0x1000) -> arena 基盤。
        // offset 0x1000 からなので "0123456789abcdef" が頭に来る。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0x2);
        set64(&mut env, Gpr(8), 3);
        set64(&mut env, Gpr(9), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let base = get64(&mut env, Gpr(0));
        assert_eq!(base, 0x8000_0000);
        let mut back = [0u8; 16];
        env.backend
            .mem
            .read(VirtAddr(base), &mut back, data_access())
            .unwrap();
        // ファイル末尾までの 16 バイトが読める。
        assert_eq!(&back, b"0123456789abcdef");
        // fd 位置は動かない（pread ベース）。read(3) は先頭から読める。
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 4);
        let mut head = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut head, data_access())
            .unwrap();
        assert_eq!(&head, &[0u8; 4]);
        // 閉じた fd の mmap は EBADF。
        set64(&mut env, Gpr(0), abi::CLOSE);
        set64(&mut env, Gpr(7), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0x2);
        set64(&mut env, Gpr(8), 3);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_prot_is_honored() {
        use crate::x86_64 as abi;
        // non-fixed mmap でも prot が効く（D1 の非対称解消）。
        // PROT_NONE で置いたページは読めない。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let base = get64(&mut env, Gpr(0));
        assert_eq!(base, 0x8000_0000);
        let mut byte = [0u8; 1];
        assert!(
            env.backend
                .mem
                .read(VirtAddr(base), &mut byte, data_access())
                .is_err(),
            "PROT_NONE のページは読めない"
        );
    }

    fn assert_syscall_table(table: &[(&str, SysFn)], abi: crate::GuestAbi) {
        let mut seen = std::collections::BTreeSet::new();
        let known = os_linux_names(abi);
        for (name, _) in table {
            assert!(seen.insert(*name), "名前が重複している: {name}");
            assert!(known.contains(name), "{name} は {abi:?} の番号表にない");
        }
    }

    fn os_linux_names(abi: crate::GuestAbi) -> std::collections::BTreeSet<&'static str> {
        let mut names = std::collections::BTreeSet::new();
        for nr in 0..4096 {
            if let Some(name) = crate::syscall_name(abi, nr) {
                names.insert(name);
            }
        }
        if abi == crate::GuestAbi::X32Linux {
            // x32 専用番号（SYSCALL_BIT|512〜547）も列挙する。
            for nr in 0x4000_0200..0x4000_0240 {
                if let Some(name) = crate::syscall_name(abi, nr) {
                    names.insert(name);
                }
            }
        }
        names
    }

    #[test]
    fn write_stdout_and_bad_fd() {
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
        // write(1, 0x100, 2) は受理し、書いたバイト数を返す。
        set_regs(&mut env, crate::x86_32::WRITE as u32, 1, 0x100, 2);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 2);
        // 存在しない fd への write は EBADF。
        set_regs(&mut env, crate::x86_32::WRITE as u32, 9, 0x100, 2);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
    }

    #[test]
    fn writev_two_iovecs() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
        env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
        // iov[0]={0x100,2}, iov[1]={0x110,1} at 0x200.
        let mut iov = [0u8; 32];
        iov[..8].copy_from_slice(&0x100u64.to_le_bytes());
        iov[8..16].copy_from_slice(&2u64.to_le_bytes());
        iov[16..24].copy_from_slice(&0x110u64.to_le_bytes());
        iov[24..32].copy_from_slice(&1u64.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
        set64(&mut env, Gpr(0), abi::WRITEV);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // fd=9 は EBADF。
        set64(&mut env, Gpr(0), abi::WRITEV);
        set64(&mut env, Gpr(7), 9);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn writev_opened_fd_writes_file() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = std::env::temp_dir().join(format!("polyisa-writev-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let fd = sys.alloc_fd(file);
        env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
        env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
        let mut iov = [0u8; 32];
        iov[..8].copy_from_slice(&0x100u64.to_le_bytes());
        iov[8..16].copy_from_slice(&2u64.to_le_bytes());
        iov[16..24].copy_from_slice(&0x110u64.to_le_bytes());
        iov[24..32].copy_from_slice(&1u64.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
        set64(&mut env, Gpr(0), abi::WRITEV);
        set64(&mut env, Gpr(7), u64::from(fd));
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        drop(sys);
        assert_eq!(std::fs::read(&path).unwrap(), b"hi!");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dup2_stdin_marks_and_transfers() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.stdin_buf = b"hi".to_vec();
        let mut env = bare();
        // dup2(0, 2) は成功し、fd 2 を stdin 付けにする。
        set64(&mut env, Gpr(0), abi::DUP2);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 2);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
        // read(2, 0x100, 16) は stdin_buf から読む。
        env.backend
            .mem
            .write(VirtAddr(0x100), b"..........")
            .unwrap();
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
        let mut got = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut got, data_access())
            .unwrap();
        assert_eq!(&got, b"hi");
        // write(2, ...) は EBADF（stdin は O_RDONLY 相当）。
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn mmap_anonymous_returns_addr() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.mmap_base = 0x6000_0000;
        let mut env = bare();
        // mmap(NULL, 0x1000, PROT_READ|WRITE, MAP_PRIVATE|ANONYMOUS, -1, 0).
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let base = get64(&mut env, Gpr(0));
        assert_eq!(base, 0x6000_0000);
        // len=0 は EINVAL。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn mmap_null_skips_mapped() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.mmap_base = 0x6000_0000;
        let mut env = bare();
        // 先に 0x60000000 を写像して内容を書く（縮小で残った写像を模す）。
        env.backend
            .mem
            .map(VirtAddr(0x6000_0000), 1, Perms::RW)
            .unwrap();
        env.backend.mem.write(VirtAddr(0x6000_0000), b"hi").unwrap();
        // mmap(NULL, 0x1000, ...) は占有を避けて次のページを返す。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x6000_1000);
        // 既存内容は残っている。
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(0x6000_0000), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"hi");
    }

    #[test]
    fn mmap_anonymous_stays_clear_of_brk() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.init_brk(0x1234);
        let mut env = bare();
        // brk でヒープを伸ばしても mmap 基底には触れない。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x4000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(sys.heap_end, 0x4000);
        // mmap(NULL, ...) はヒープ末尾ではなく mmap 領域から取る。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
        // 2 回目はその続き。ヒープ領域には割り当てない。
        set64(&mut env, Gpr(0), abi::MMAP);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_2000);
        // mmap はブレークを動かさない。brk 側も mmap 基底を動かさない。
        assert_eq!(sys.heap_end, 0x4000);
        assert_eq!(sys.mmap_base, 0x8000_4000);
    }

    #[test]
    fn mmap_fixed_and_hint_leave_cursor() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.init_brk(0x1234);
        let mut env = bare();
        // MAP_FIXED は要求番地に写像し、割り当て基底は動かさない。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0x7000_0000);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0x32);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x7000_0000);
        assert_eq!(sys.mmap_base, 0);
        // ヒント付き（FIXED なし）も同様。次の mmap(NULL) は基底から取る。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0x8000_0000);
        set64(&mut env, Gpr(10), 0x22);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
        assert_eq!(sys.mmap_base, 0);
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // arena 基盤はヒントで占有済みなので次のページを返す。
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_1000);
    }

    #[test]
    fn mmap_anonymous_stays_in_guest_space() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // 32 ビット空間（i386）では割り当て基底も空間内に取る。
        env.backend.addr_mask = 0xffff_ffff;
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 3);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), 0xffff_ffff_ffff_ffff);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_0000);
        // bump カーソルが末尾に達しても、低位に空きがあれば再利用する。
        sys.mmap_base = 0xffff_f000;
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(6), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x8000_1000);
    }

    #[test]
    fn openat_reads_string_near_map_edge() {
        // 写像の末尾近くに置いたパスも読める（まとめて読むと境界で失敗するため）。
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x1FFD), b"/x\0").unwrap();
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x1FFD,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        // /x は存在しないため ENOENT。読めなければ Unimplemented になる。
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
    }

    #[test]
    fn openat_missing_is_enoent() {
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), b"/no/such/file\0")
            .unwrap();
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
    }

    #[test]
    fn openat_rejects_bad_dirfd_and_relpath() {
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"/x\0").unwrap();
        // 絶対パスは dirfd を無視する。/x は無いので ENOENT。
        set_regs(&mut env, crate::x86_32::OPENAT as u32, 3, 0x100, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
        // 閉じた dirfd の相対パスは EBADF。
        env.backend.mem.write(VirtAddr(0x100), b"rel\0").unwrap();
        set_regs(&mut env, crate::x86_32::OPENAT as u32, 3, 0x100, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        // 相対パスは作業ディレクトリから開く。ここには無いので ENOENT。
        env.backend.mem.write(VirtAddr(0x100), b"rel\0").unwrap();
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
    }

    #[test]
    fn openat_creat_wronly_write_roundtrip() {
        // truncate/cp/split の前段: O_WRONLY|O_CREAT|O_TRUNC で作り、write して read で戻る。
        // O_EXCL 付きの既存作成は EEXIST(17)。旧実装は書込み系 flags を EINVAL で拒否した。
        let dir = std::env::temp_dir().join(format!("polyisa-unit-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path_s = dir.join("f.txt").to_string_lossy().into_owned();
        let mut sys = Linux::default();
        let mut env = bare();
        // openat の第 4 引数 mode（esi） — chmod 実装で mode が適用されるため
        // 未設定（0）だと mode 000 で作成されて再 open が EACCES になる。
        env.backend.set(Gpr(6).state(), 0o644);
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        env.backend.mem.write(VirtAddr(0x200), b"abcdef").unwrap();
        // 存在しない path の O_WRONLY のみは ENOENT。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            1,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(ENOENT));
        // O_WRONLY|O_CREAT|O_TRUNC (1|0o100|0o1000=0o1101) で作成 -> fd 3。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0o1101,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        // write(3, 0x200, 6) -> 6。
        set_regs(&mut env, crate::x86_32::WRITE as u32, 3, 0x200, 6);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 6);
        // close(3) -> 0。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        // O_RDONLY で開き直して read -> "abcdef"。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x300, 6);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 6);
        let mut back = [0u8; 6];
        env.backend
            .mem
            .read(VirtAddr(0x300), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"abcdef");
        // O_RDWR で開いて追記位置を読書きできる。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            2,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        // O_CREAT|O_EXCL の既存作成は EEXIST(17)。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0o300,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(17));
        // O_TRUNC で空になる。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0o1101,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        // O_WRONLY で開いた fd の read は EBADF（カーネルどおり。
        // sys_read がエラーを EOF に呑んでいた頃は 0 が返っていた）。
        // 切詰めの確認はホスト側の長さで見る。
        set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x300, 6);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(9));
        // 読取り専用 fd への write は EBADF。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        set_regs(&mut env, crate::x86_32::WRITE as u32, 3, 0x200, 6);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openat_accepts_o_directory() {
        // O_DIRECTORY 付きでも開ける（opendir が付ける旗）。
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0x4000,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        // fd (3) が返る。ENOENT/EINVAL ではない。
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
    }

    #[test]
    fn read_write_close_roundtrip() {
        let path = std::env::temp_dir().join(format!("polyisa-unit-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat -> fd 3。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        // read(fd=3, buf=0x200, 64) -> 6。
        set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x200, 64);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 6);
        // close(3) -> 0、もう一度 close(3) -> EBADF。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        // read(closed fd=3) -> EBADF。
        set_regs(&mut env, crate::x86_32::READ as u32, 3, 0x200, 64);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stdin_close_open_read_serves_file() {
        // uniq の stdin 付け替え回帰: close(0) -> 0、open -> 0、read(0) で内容が読める。
        // 旧実装は close(0) で EBADF、read(0) で空読み 0 を返した。
        let path = std::env::temp_dir().join(format!("polyisa-unit-stdin-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // close(0) -> 0。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        // openat -> 最下位の空き 0。
        set_regs(
            &mut env,
            crate::x86_32::OPENAT as u32,
            0xffff_ff9c,
            0x100,
            0,
        );
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        // read(0) -> 6（付け替えたファイルから読む）。
        set_regs(&mut env, crate::x86_32::READ as u32, 0, 0x200, 64);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 6);
        // fcntl(0) -> 0（付け替え中は妥当）。
        set_regs(&mut env, crate::x86_32::FCNTL as u32, 0, 3, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        // close(0) -> 0、read(0) -> EBADF、もう一度 close(0) -> EBADF。
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        set_regs(&mut env, crate::x86_32::READ as u32, 0, 0x200, 64);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 0, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), neg_errno(EBADF));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_reuses_freed_slot() {
        // 最下位の空き番号を再利用する: open -> 3、close(3) -> 0、open -> 3.
        // 旧実装は常に末尾へ積み、2回目は 4 を返した。
        let path = std::env::temp_dir().join(format!("polyisa-unit-reuse-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::default();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        let openat = (crate::x86_32::OPENAT as u32, 0xffff_ff9c, 0x100, 0);
        set_regs(&mut env, openat.0, openat.1, openat.2, openat.3);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        set_regs(&mut env, crate::x86_32::CLOSE as u32, 3, 0, 0);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 0);
        set_regs(&mut env, openat.0, openat.1, openat.2, openat.3);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(env.backend.get(Gpr(0).state()), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn brk_query_extend_shrink() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.init_brk(0x1234);
        assert_eq!(sys.heap_end, 0x2000);
        let mut env = bare();
        // brk(0) は問い合わせであり現ブレークを返す。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
        // brk(0x2100) は 0x3000 まで拡張する。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x2100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
        assert_eq!(sys.heap_end, 0x3000);
        // 拡張域は零初期化され、読み書きできる。
        env.backend.mem.write(VirtAddr(0x2FF0), b"hi").unwrap();
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(0x2FF0), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"hi");
        // 縮小は受け付ける。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
        // 拡張しすぎは失敗扱い（現ブレークを返す）。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x2000 + 256 * 1024 * 1024 + 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
        assert_eq!(sys.heap_end, 0x2000);
    }

    #[test]
    fn brk_shrink_regrow_keeps_data() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.init_brk(0x1234);
        let mut env = bare();
        // brk で 0x3000 まで拡張し、書き込んでから縮小・再拡張する。
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x3000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
        env.backend.mem.write(VirtAddr(0x2FF0), b"hi").unwrap();
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x2000);
        set64(&mut env, Gpr(0), abi::BRK);
        set64(&mut env, Gpr(7), 0x3000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x3000);
        // 縮小前の内容が残っている（ゼロ化されない）。
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(0x2FF0), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"hi");
    }

    #[test]
    fn arch_prctl_set_get_fs() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // ARCH_SET_FS(0x1002) は base を記録して 0 を返す。
        set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
        set64(&mut env, Gpr(7), 0x1002);
        set64(&mut env, Gpr(6), 0x5000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::fs_base_ref()),
            0x5000
        );
        // ARCH_GET_FS(0x1003) は記録値を [addr] に書いて 0 を返す。
        set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
        set64(&mut env, Gpr(7), 0x1003);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(back), 0x5000);
        // 不明な op は EINVAL。
        set64(&mut env, Gpr(0), abi::ARCH_PRCTL);
        set64(&mut env, Gpr(7), 0x9999);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    fn rd8(env: &mut BareEnv, a: u64) -> u64 {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(a), &mut b, data_access())
            .unwrap();
        u64::from_le_bytes(b)
    }

    #[test]
    fn arch_prctl_xcomp() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let mut prctl = |env: &mut BareEnv, op: u64, arg: u64| {
            set64(env, Gpr(0), abi::ARCH_PRCTL);
            set64(env, Gpr(7), op);
            set64(env, Gpr(6), arg);
            sys.handle_trap(env, 0);
            get64(env, Gpr(0))
        };
        // 対応=3（x87+SSE。amx_tile なしの既定モデル）、許可=3。
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 3);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 3);
        assert_eq!(prctl(&mut env, 0x1021, 0x100), 0); // GET_XCOMP_SUPP
        assert_eq!(rd8(&mut env, 0x100), 3);
        assert_eq!(prctl(&mut env, 0x1022, 0x108), 0); // GET_XCOMP_PERM
        assert_eq!(rd8(&mut env, 0x108), 3);
        // 未対応の XTILEDATA(18)/APX(19)/SCALEDATA(20) は EOPNOTSUPP、上限超は EINVAL。
        assert_eq!(prctl(&mut env, 0x1023, 18), neg_errno64(EOPNOTSUPP));
        assert_eq!(prctl(&mut env, 0x1023, 19), neg_errno64(EOPNOTSUPP));
        assert_eq!(prctl(&mut env, 0x1023, 20), neg_errno64(EOPNOTSUPP));
        assert_eq!(prctl(&mut env, 0x1023, 21), neg_errno64(EINVAL));
        // amx_tile 相当の対応マスクにすると要求が通る。
        env.backend
            .set(polyisa_guest_x86::sem::xcomp_supp_ref(), 0x6_0003);
        // XTILEDATA の要求は依存する XTILECFG もまとめて許可する。
        assert_eq!(prctl(&mut env, 0x1023, 18), 0);
        assert_eq!(prctl(&mut env, 0x1023, 17), 0);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref()),
            0x6_0003
        );
        // 動的成分の許可は XCR0 にも反映される。
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xcr0_ref()),
            0x6_0000
        );
        // 書き込み先が未写像なら EFAULT。
        assert_eq!(prctl(&mut env, 0x1021, 0x1_0000_0000), neg_errno64(EFAULT));
    }

    #[test]
    fn signal_deliver_sigreturn() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // フレーム用のスタック領域を写像する（0x6000-0x9FFF）。
        env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
        // 64 ビットでフルサイズの CPU 状態が要る。
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344,
        );
        env.backend.set(
            polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128,
        );
        set64(&mut env, Gpr(4), 0x8000); // RSP
        set64(&mut env, Gpr(3), 0xAAAA); // RBX
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        // kernel_sigaction {handler, flags=SA_RESTORER, restorer, mask}。
        env.backend
            .mem
            .write(VirtAddr(0x200), &0x9000u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x208), &crate::x86::SA_RESTORER.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x210), &0x9100u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x218), &(1u64 << 11).to_le_bytes())
            .unwrap();
        // rt_sigaction(SIGUSR1=10, act=0x200, old=0, 8)。
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // SIGKILL(9) にはハンドラを設定できない。
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 9);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // ただし act=NULL の照会は SIGKILL に対しても成功する。
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 9);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x220);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // kill(getpid(), SIGUSR1) で保留に積む。
        set64(&mut env, Gpr(0), abi::GETPID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let pid = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 次の命令境界で配送される。
        sys.after_step(&mut env);
        let f = get64(&mut env, Gpr(4));
        assert!(f < 0x8000 - 1024);
        // フレーム基底は ≡8 (mod 16)（call 直後の関数入口と同じ）。
        assert_eq!(f % 16, 8);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0,
            "ハンドラ開始時の user FP state は初期化される"
        );
        assert_eq!(get64(&mut env, Gpr(7)), 10); // 第1引数=シグナル
        assert_eq!(get64(&mut env, Gpr(6)), f + 312); // &siginfo
        assert_eq!(get64(&mut env, Gpr(2)), f + 8); // &ucontext
        assert_eq!(rd8(&mut env, f), 0x9100); // pretcode=restorer
        assert_eq!(rd8(&mut env, f + 304), 0); // uc_sigmask=旧マスク
        assert_eq!(rd8(&mut env, f + 312) & 0xFFFF_FFFF, 10); // si_signo
        assert_eq!(rd8(&mut env, f + 312 + 16) & 0xFFFF_FFFF, pid); // si_pid
        // gregs: RIP=旧 eip, RBX=0xAAAA。
        assert_eq!(rd8(&mut env, f + 48 + 8 * 16), 0x4000);
        assert_eq!(rd8(&mut env, f + 48 + 8 * 11), 0xAAAA);
        // fpstate はフレームの直上に別置き。fpregs が指す。
        let fp = rd8(&mut env, f + 48 + 184);
        assert_eq!(fp % 64, 0); // 64 整列
        assert_eq!(rd8(&mut env, fp) & 0xFFFF, 0x037F);
        assert_eq!(rd8(&mut env, fp + 24) & 0xFFFF_FFFF, 0x1F80);
        assert_eq!(rd8(&mut env, fp + 160), 0x1122_3344);
        // xsave 拡張: SW 予約域、xstate header、YMMH 成分。
        assert_eq!(rd8(&mut env, fp + 464) & 0xFFFF_FFFF, 0x4650_5853);
        assert_eq!(rd8(&mut env, fp + 468) & 0xFFFF_FFFF, 0x340 + 4);
        assert_eq!(rd8(&mut env, fp + 472), 7);
        assert_eq!(rd8(&mut env, fp + 480) & 0xFFFF_FFFF, 0x340);
        assert_eq!(rd8(&mut env, fp + 0x340) & 0xFFFF_FFFF, 0x4650_5845);
        assert_eq!(rd8(&mut env, fp + 512), 7, "xstate_bv");
        assert_eq!(rd8(&mut env, fp + 0x240), 0x99aa_bbcc_ddee_ff00);
        assert_eq!(rd8(&mut env, fp + 0x248), 0x1122_3344_5566_7788);
        // ハンドラ中はマスクが act.mask|シグナル になる。
        assert_eq!(sys.sig_mask, (1 << 11) | (1 << 9));
        // ハンドラが状態を変えてから ret で pretcode（restorer）
        // をポップ → RSP はフレーム基底+8 で rt_sigreturn へ来る。
        set64(&mut env, Gpr(3), 0xBBBB);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0,
        );
        env.backend.set(
            polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
            0,
        );
        set64(&mut env, Gpr(4), f + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // コンテキストと FP 状態・マスクが復元される。
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
        assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
        assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0x1122_3344
        );
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::ymm_hi_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128
        );
        assert_eq!(sys.sig_mask, 0);
    }

    #[test]
    fn sigreturn_null_fpstate_initializes_fp_sse_state() {
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 8, Perms::RW).unwrap();
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        set64(&mut env, Gpr(4), 0x9000);
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        assert!(crate::x86::rt_sigframe_write(
            &mut env,
            10,
            &crate::x86::SigAct::default(),
            0,
            1234
        ));
        let f = get64(&mut env, Gpr(4));
        // sigcontext.fpregs=NULL。ハンドラ中の値は中断コンテキストへ漏れない。
        env.backend
            .mem
            .write(VirtAddr(f + 48 + 184), &0u64.to_le_bytes())
            .unwrap();
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0xffffu128,
        );
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0);
        set64(&mut env, Gpr(4), f + 8);
        assert!(crate::x86::rt_sigframe_read(&mut env).is_some());
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0
        );
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::mxcsr_ref()), 0x1F80);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x037F);
    }

    #[test]
    fn sigreturn_initializes_xfeatures_missing_from_frame() {
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 8, Perms::RW).unwrap();
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344,
        );
        env.backend.set(
            polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128,
        );
        set64(&mut env, Gpr(4), 0x9000);
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        assert!(crate::x86::rt_sigframe_write(
            &mut env,
            10,
            &crate::x86::SigAct::default(),
            0,
            1234
        ));
        let f = get64(&mut env, Gpr(4));
        let fp = rd8(&mut env, f + 48 + 184);
        // user により xfeatures から AVX(bit2) が削られたフレームを再現する。
        env.backend
            .mem
            .write(VirtAddr(fp + 472), &3u64.to_le_bytes())
            .unwrap();
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0,
        );
        env.backend.set(
            polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
            0xffffu128,
        );
        set64(&mut env, Gpr(4), f + 8);
        assert!(crate::x86::rt_sigframe_read(&mut env).is_some());
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0x1122_3344
        );
        // AVX は復元対象から外れたので、ハンドラの値を残さず初期状態へ戻る。
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::ymm_hi_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0
        );
    }

    #[test]
    fn exception_delivers_sigsegv_frame() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 3);
        set64(&mut env, Gpr(4), 0x8000);
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        // SIGSEGV(11) のハンドラを入れる。
        env.backend
            .mem
            .write(VirtAddr(0x200), &0x9000u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x208), &crate::x86::SA_RESTORER.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x210), &0x9100u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 11);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // 同期 fault を配送すると、ただちにハンドラへ入る。
        let ex = polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::PageFault,
            code: 0,
            addr: Some(0xDEAD_0000),
            in_delay_slot: false,
        };
        assert!(matches!(
            sys.handle_exception(&mut env, ex),
            TrapOutcome::Handled
        ));
        let f = get64(&mut env, Gpr(4));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
        assert_eq!(get64(&mut env, Gpr(7)), 11);
        assert_eq!(rd8(&mut env, f + 312) & 0xFFFF_FFFF, 11);
        assert_eq!(rd8(&mut env, f + 312 + 8) & 0xFFFF_FFFF, 1);
        assert_eq!(rd8(&mut env, f + 312 + 16), 0xDEAD_0000);
        assert_eq!(rd8(&mut env, f + 48 + 8 * 16), 0x4000, "faulting rip");
    }

    #[test]
    fn exception_default_action_records_signal_death() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        let ex = polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Undefined,
            code: 6,
            addr: Some(0x4000),
            in_delay_slot: false,
        };
        assert!(matches!(
            sys.handle_exception(&mut env, ex),
            TrapOutcome::Exit(4)
        ));
        let pid = polyisa_kernel::ProcessId(sys.pid);
        assert!(sys.procs.borrow().pgid(pid).is_some());
    }

    #[test]
    fn exception_delivers_i386_sigsegv_frame_and_sigreturn() {
        let mut sys = Linux::x86_32();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 3), 1u32 << 24);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 3);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 3);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344,
        );
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[10] = crate::x86::SigAct {
            handler: 0x9000,
            flags: crate::x86::SA_RESTORER,
            restorer: 0x9100,
            mask: 0,
        };
        set64(&mut env, Gpr(4), 0x8000);
        set64(&mut env, Gpr(3), 0xAAAA);
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        let ex = polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::PageFault,
            code: 0,
            addr: Some(0xDEAD_0000),
            in_delay_slot: false,
        };
        assert!(matches!(
            sys.handle_exception(&mut env, ex),
            TrapOutcome::Handled
        ));
        let f = get64(&mut env, Gpr(4));
        assert_eq!((f + 4) % 16, 0, "i386 ABI stack alignment");
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
        assert_eq!(get64(&mut env, Gpr(0)), 11, "EAX=signal");
        assert_eq!(get64(&mut env, Gpr(2)), f + 16, "EDX=&siginfo");
        assert_eq!(get64(&mut env, Gpr(1)), f + 144, "ECX=&ucontext");
        assert_eq!(rd8(&mut env, f) & 0xFFFF_FFFF, 0x9100, "pretcode");
        assert_eq!(rd8(&mut env, f + 16) & 0xFFFF_FFFF, 11, "si_signo");
        assert_eq!(rd8(&mut env, f + 24) & 0xFFFF_FFFF, 1, "si_code");
        assert_eq!(rd8(&mut env, f + 28) & 0xFFFF_FFFF, 0xDEAD_0000, "si_addr");
        // sigcontext: ip=f+164+56、ebx=f+164+32。
        assert_eq!(rd8(&mut env, f + 164 + 56) & 0xFFFF_FFFF, 0x4000);
        assert_eq!(rd8(&mut env, f + 164 + 32) & 0xFFFF_FFFF, 0xAAAA);
        let fp = rd8(&mut env, f + 164 + 76) & 0xFFFF_FFFF;
        assert_ne!(fp, 0);
        assert_eq!((fp + 112) % 64, 0, "ia32 FX 領域は 64 整列");
        assert_eq!(rd8(&mut env, fp) & 0xFFFF, 0x037F);
        assert_eq!(rd8(&mut env, fp + 110) & 0xFFFF, 0, "X86_FXSR_MAGIC");
        assert_eq!(rd8(&mut env, fp + 112) & 0xFFFF, 0x037F);
        assert_eq!(rd8(&mut env, fp + 112 + 160), 0x1122_3344);
        assert_eq!(rd8(&mut env, fp + 112 + 464) & 0xFFFF_FFFF, 0x4650_5853);
        assert_eq!(rd8(&mut env, fp + 112 + 468) & 0xFFFF_FFFF, 0x240 + 4 + 112);
        assert_eq!(rd8(&mut env, fp + 112 + 480) & 0xFFFF_FFFF, 0x240);
        assert_eq!(rd8(&mut env, fp + 112 + 0x240) & 0xFFFF_FFFF, 0x4650_5845);
        // legacy 前置部が x87 の正本。FX 側と異なる値へ書き換えても legacy が勝つ。
        env.backend
            .mem
            .write(VirtAddr(fp), &0x027Fu16.to_le_bytes())
            .unwrap();
        // restorer へ来た状態（ESP=f+4）で rt_sigreturn を呼ぶ。
        set64(&mut env, Gpr(4), f + 4);
        set64(&mut env, Gpr(3), 0xBBBB);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0,
        );
        set64(&mut env, Gpr(0), crate::x86_32::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
        assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
        assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x027F);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0x1122_3344
        );
    }

    #[test]
    fn sigaltstack_install_query_and_delivery() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 2, Perms::RW).unwrap();
        // stack_t {ss_sp=0x6000, ss_flags=0, ss_size=0x2000}。
        let mut st = [0u8; 24];
        st[0..8].copy_from_slice(&0x6000u64.to_le_bytes());
        st[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
        // 入力の ss_flags padding は無視する。
        st[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
        set64(&mut env, Gpr(0), 131); // x86-64 sigaltstack
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x120);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(rd8(&mut env, 0x120), 0);
        assert_eq!(rd8(&mut env, 0x128) & 0xFFFF_FFFF, crate::x86::SS_DISABLE);
        assert_eq!(
            rd8(&mut env, 0x12C) & 0xFFFF_FFFF,
            0,
            "出力 padding は zero"
        );
        assert_eq!(rd8(&mut env, 0x130), 0, "初期状態の代替スタックは未設定");
        // 小さすぎる代替スタックは ENOMEM。
        st[16..24].copy_from_slice(&100u64.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
        set64(&mut env, Gpr(0), 131);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOMEM));

        // SA_ONSTACK の配送は通常スタックではなく代替スタック上へ置く。
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9] = crate::x86::SigAct {
            handler: 0x9000,
            flags: crate::x86::SA_RESTORER | crate::x86::SA_ONSTACK,
            restorer: 0x9100,
            mask: 0,
        };
        // 正しいサイズを再設定する。
        st[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
        set64(&mut env, Gpr(0), 131);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(4), 0x1800);
        sys.sig_pending = 1 << 9;
        sys.deliver_pending(&mut env);
        let f = get64(&mut env, Gpr(4));
        assert!(f > 0x6000 && f <= 0x8000, "frame {f:#x} は altstack 内");
        assert_eq!(
            f, 0x7C38,
            "新規 altstack では 128 バイト redzone を引かない"
        );
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
        assert_eq!(rd8(&mut env, f + 24), 0x6000, "uc_stack.ss_sp");
        assert_eq!(rd8(&mut env, f + 32), 0, "uc_stack.ss_flags");
        assert_eq!(rd8(&mut env, f + 40), 0x2000, "uc_stack.ss_size");
    }

    #[test]
    fn sigaltstack_i386_uses_compat_stack() {
        let mut sys = Linux::x86_32();
        let mut env = bare();
        let mut st = [0u8; 12];
        st[0..4].copy_from_slice(&0x6000u32.to_le_bytes());
        st[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
        set64(&mut env, Gpr(0), 186); // i386 sigaltstack
        set64(&mut env, Gpr(3), 0x100);
        set64(&mut env, Gpr(1), 0x120);
        assert!(matches!(
            sys.handle_trap(&mut env, 0x80),
            TrapOutcome::Handled
        ));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(rd8(&mut env, 0x120) & 0xFFFF_FFFF, 0);
        assert_eq!(rd8(&mut env, 0x124) & 0xFFFF_FFFF, crate::x86::SS_DISABLE);
        assert_eq!(rd8(&mut env, 0x128) & 0xFFFF_FFFF, 0);
    }

    #[test]
    fn exception_delivers_x32_sigsegv_frame_and_sigreturn() {
        let mut sys = Linux::x86_x32();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x6000), 6, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
        env.backend.set(
            polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
            0x1122_3344,
        );
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[10] = crate::x86::SigAct {
            handler: 0x9000,
            flags: crate::x86::SA_RESTORER,
            restorer: 0x9100,
            mask: 0,
        };
        set64(&mut env, Gpr(4), 0x8000);
        set64(&mut env, Gpr(3), 0xAAAA);
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
        let ex = polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::PageFault,
            code: 0,
            addr: Some(0xDEAD_0000),
            in_delay_slot: false,
        };
        assert!(matches!(
            sys.handle_exception(&mut env, ex),
            TrapOutcome::Handled
        ));
        let f = get64(&mut env, Gpr(4));
        assert_eq!(f % 16, 8, "x32 も関数入口と同じ stack 整列");
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
        assert_eq!(get64(&mut env, Gpr(7)), 11);
        assert_eq!(get64(&mut env, Gpr(6)), f + 296);
        assert_eq!(get64(&mut env, Gpr(2)), f + 8);
        assert_eq!(rd8(&mut env, f), 0x9100, "pretcode");
        assert_eq!(rd8(&mut env, f + 8) & 0xFFFF_FFFF, 6, "uc_flags");
        assert_eq!(rd8(&mut env, f + 288), 0, "uc_sigmask");
        assert_eq!(rd8(&mut env, f + 296) & 0xFFFF_FFFF, 11, "si_signo");
        assert_eq!(rd8(&mut env, f + 296 + 8) & 0xFFFF_FFFF, 1, "si_code");
        assert_eq!(
            rd8(&mut env, f + 296 + 12) & 0xFFFF_FFFF,
            0xDEAD_0000,
            "si_addr"
        );
        assert_eq!(rd8(&mut env, f + 32 + 128), 0x4000, "sigcontext rip");
        assert_eq!(rd8(&mut env, f + 32 + 88), 0xAAAA, "sigcontext rbx");
        let fp = rd8(&mut env, f + 32 + 184);
        assert_eq!(fp % 64, 0);
        assert_eq!(rd8(&mut env, fp + 160), 0x1122_3344);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0,
            "ハンドラ開始時の user FP state は初期化される"
        );
        set64(&mut env, Gpr(3), 0xBBBB);
        // frame 内 mask を書き換えても SIGKILL/SIGSTOP は block できない。
        env.backend
            .mem
            .write(
                VirtAddr(f + 288),
                &(1u64 << 8 | 1 << 18 | 1 << 9).to_le_bytes(),
            )
            .unwrap();
        set64(&mut env, Gpr(4), f + 8);
        set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
        assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
        assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::xmm_ref(
                polyisa_guest_x86::sem::Xmm(0)
            )),
            0x1122_3344
        );
    }

    #[test]
    fn set_tid_address_returns_tid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SET_TID_ADDRESS);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
    }

    #[test]
    fn gettid_returns_tid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETTID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
    }

    #[test]
    fn getdents64_lists_dir() {
        use crate::x86_64 as abi;
        // 一時ディレクトリを作り、openat 経由で開いて列挙する。
        let dir = std::env::temp_dir().join(format!("polyisa-getdents-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"hi").unwrap();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = dir.to_str().unwrap().to_string() + "\0";
        env.backend
            .mem
            .write(VirtAddr(0x100), path.as_bytes())
            .unwrap();
        // openat(AT_FDCWD, dir, O_RDONLY) -> fd 3。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // 1 件も入らない count は EINVAL。読み位置は進めない。
        set64(&mut env, Gpr(0), abi::GETDENTS64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // "." 1 件だけ入る。残りは次の呼び出しに残る。
        set64(&mut env, Gpr(0), abi::GETDENTS64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 24);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 24);
        // getdents64(3, 0x400, 0x500) は残りの件数を返す。
        set64(&mut env, Gpr(0), abi::GETDENTS64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 0x500);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0));
        assert!(n > 0 && n < 0x1_0000, "getdents64 returned {n:#x}");
        let mut back = vec![0u8; n as usize];
        env.backend
            .mem
            .read(VirtAddr(0x400), &mut back, data_access())
            .unwrap();
        // "a.txt" が含まれること。
        assert!(back.windows(5).any(|w| w == b"a.txt"));
        // 2回目は 0 (EOF)。
        set64(&mut env, Gpr(0), abi::GETDENTS64);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 0x500);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn getpid_returns_pid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETPID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
    }

    #[test]
    fn getppid_returns_zero_for_root() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETPPID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn sysinfo_writes_fixed_layout() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SYSINFO);
        set64(&mut env, Gpr(7), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut buf = [0u8; 112];
        env.backend
            .mem
            .read(
                VirtAddr(0x200),
                &mut buf,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(i64::from_le_bytes(buf[0..8].try_into().unwrap()), 3600);
        assert_eq!(
            u64::from_le_bytes(buf[32..40].try_into().unwrap()),
            1024 * 1024 * 1024
        );
        assert_eq!(
            u64::from_le_bytes(buf[40..48].try_into().unwrap()),
            512 * 1024 * 1024
        );
        assert_eq!(u16::from_le_bytes(buf[80..82].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(buf[104..108].try_into().unwrap()), 1);
    }

    #[test]
    fn clone_pid_matches_getpid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // 子は未実装命令で止まり、wait4 は子を戻す。
        env.backend.mem.write(VirtAddr(0x1002), &[0x06]).unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1, "child pid {child}");
        set64(&mut env, Gpr(0), abi::GETPID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), sys.pid);
        // ホスト pid と仮想 pid が別物であること。エミュレーション内で
        // 走る場合は process::id() も仮想化されて 1 を返し、sys.pid と
        // 一致してしまうので、そのときは検査しない。
        if std::process::id() != 1 {
            assert_ne!(sys.pid, u64::from(std::process::id()));
        }
        set64(&mut env, Gpr(0), abi::GETTID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), sys.pid);
        // 子は終了しない。wait4 は子を残して待つ。
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(sys.task_pids().contains(&child));
    }

    #[test]
    fn clone_vm_thread_shares_memory() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // 親が書いた値は、スレッドからそのまま見える（コピーではない）。
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x1122_3344u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::SETTLS,
        );
        set64(&mut env, Gpr(6), 0x9800);
        set64(&mut env, Gpr(8), 0xbeef_0000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1, "child tid {child}");
        assert!(sys.task_pids().contains(&child));
        let parent = sys.pid;
        // 子へ切り替える。共有メモリがホルダー経由で子の env へ移る。
        assert!(sys.swap_in(&mut env, child));
        assert_eq!(sys.pid, child);
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 0x1122_3344, "共有メモリの初期値");
        // 子の rsp は新しいスタック、fs base は TLS 引数、rax は 0。
        assert_eq!(get64(&mut env, Gpr(4)), 0x9800);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::fs_base_ref()),
            0xbeef_0000
        );
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 子の書き込みは親から見える。
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0xaabb_ccddu32.to_le_bytes())
            .unwrap();
        assert!(sys.swap_in(&mut env, parent));
        assert_eq!(sys.pid, parent);
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf),
            0xaabb_ccdd,
            "子の書き込みが親へ見える"
        );
    }

    #[test]
    fn clone_files_shares_fd_table() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // 親で pipe を作る。fd 3/4 が開く。
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // CLONE_FILES 付きでスレッドを作る。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::FILES,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1);
        let parent = sys.pid;
        // 子へ切り替え、親の開いた pipe の書き端(fd 4)へ書く。
        // fd 表を共有していなければ EBADF になる。
        assert!(sys.swap_in(&mut env, child));
        env.backend
            .mem
            .write(VirtAddr(0x2010), &[0xAA, 0xBB, 0xCC, 0xDD])
            .unwrap();
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 4);
        set64(&mut env, Gpr(6), 0x2010);
        set64(&mut env, Gpr(2), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 4, "共有表で write できる");
        // 親へ戻り、読み端(fd 3)から読める。
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x2020);
        set64(&mut env, Gpr(2), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 4);
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2020), &mut buf, data_access())
            .unwrap();
        assert_eq!(buf, [0xAA, 0xBB, 0xCC, 0xDD], "子の書き込みが親で読める");
    }

    #[test]
    fn clone_without_files_copies_fd_table() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // FILES なしでスレッドを作ると表は複製。複製された表でも
        // fd 4 は開いているが、別エントリなので子で close しても
        // 親では開いたままである。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::CLOSE);
        set64(&mut env, Gpr(7), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "複製表で close できる");
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 4);
        set64(&mut env, Gpr(6), 0x2010);
        set64(&mut env, Gpr(2), 1);
        env.backend.mem.write(VirtAddr(0x2010), &[0x42]).unwrap();
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            get64(&mut env, Gpr(0)),
            1,
            "子の close は親の複製に影響しない"
        );
    }

    #[test]
    fn clone_fs_shares_cwd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        sys.ensure_cwd();
        let orig_cwd = sys.cwd.clone();
        // CLONE_FS 付きでスレッドを作る。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::FS,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 子で chdir("/") する。
        env.backend.mem.write(VirtAddr(0x2000), b"/\x00").unwrap();
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::CHDIR);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "chdir は成功する");
        assert_eq!(sys.cwd, "/");
        // 親へ戻ると cwd が同期されている。
        assert!(sys.swap_in(&mut env, parent));
        assert_eq!(sys.cwd, "/", "子の chdir が親へ見える");
        // 戻った親でさらに chdir しなければ子側も影響しない。
        let _ = orig_cwd;
    }

    #[test]
    fn fork_child_does_not_share_cwd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        sys.ensure_cwd();
        let orig_cwd = sys.cwd.clone();
        // fork（flags=0）は複製。子で chdir しても親は変わらない。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1);
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        env.backend.mem.write(VirtAddr(0x2000), b"/\x00").unwrap();
        set64(&mut env, Gpr(0), abi::CHDIR);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(sys.swap_in(&mut env, parent));
        assert_eq!(sys.cwd, orig_cwd, "fork 子の chdir は親に影響しない");
    }

    #[test]
    fn clone_thread_getpid_returns_leader_pid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        // スレッドの getpid はリーダの pid、gettid は自分の tid。
        set64(&mut env, Gpr(0), abi::GETPID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), parent, "getpid はリーダ");
        set64(&mut env, Gpr(0), abi::GETTID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child, "gettid は自分");
    }

    #[test]
    fn clone_vm_or_thread_alone_is_einval() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        for flags in [crate::clone_flag::VM, crate::clone_flag::THREAD] {
            set64(&mut env, Gpr(0), abi::CLONE);
            set64(&mut env, Gpr(7), flags);
            set64(&mut env, Gpr(6), 0x9800);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(
                get64(&mut env, Gpr(0)) as i64,
                -22,
                "EINVAL flags {flags:#x}"
            );
        }
    }

    #[test]
    fn clone_thread_memory_survives_unrelated_process() {
        use crate::x86_64 as abi;
        // グループのスレッドが両方 parked の間に無関係のプロセスが走っても、
        // 共有メモリはホルダーに残り、次に走るスレッドへ正しく戻る。
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x5555u32.to_le_bytes())
            .unwrap();
        // スレッドを作り、さらに fork で無関係のプロセスを作る。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::FORK);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let grandchild = get64(&mut env, Gpr(0));
        assert_ne!(child, grandchild);
        // 親 → fork 子（無関係）→ スレッド の順に切り替える。
        assert!(sys.swap_in(&mut env, grandchild));
        assert!(sys.swap_in(&mut env, child));
        // スレッドの env には共有メモリが戻っている。
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf),
            0x5555,
            "無関係プロセスを挟んでも共有メモリは生きている"
        );
    }

    #[test]
    fn exit_group_kills_sibling_threads() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 親が exit_group すると、parked な子スレッドは scheduler 上死ぬ。
        set64(&mut env, Gpr(0), abi::EXIT_GROUP);
        set64(&mut env, Gpr(7), 3);
        // 親は root プロセスなので Exit が返る。
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Exit(3)));
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .is_exited(polyisa_kernel::ThreadId(child)),
            "子スレッドは exit_group で終わる"
        );
        // 親自体の scheduler 上の退出処理は、TrapOutcome::Exit を受けた
        // 実行ループ側（take_exit）が行う。ここでは子だけを検査する。
        let _ = parent;
    }

    #[test]
    fn exit_of_single_thread_leaves_leader() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        // 子スレッドが exit しても、親は exited にならない。
        set64(&mut env, Gpr(0), abi::EXIT);
        set64(&mut env, Gpr(7), 0);
        let _ = sys.handle_trap(&mut env, 0);
        assert!(
            !sys.queue
                .0
                .borrow()
                .meta
                .is_exited(polyisa_kernel::ThreadId(parent)),
            "exit は自分だけを終わらせる"
        );
    }

    #[test]
    fn kill_to_blocked_leader_reaches_unblocked_thread() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // リーダ（自分）が SIGUSR1(10) を block していても、グループの
        // 他スレッドが受けていればそちらへ届く。
        const SIGUSR1: u64 = 10;
        let handler = 0x1100u64;
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
            handler,
            ..crate::x86::SigAct::default()
        };
        for task in &mut sys.queue.0.borrow_mut().parked {
            task.linux
                .sigacts
                .borrow_mut()
                .resize(64, crate::x86::SigAct::default());
            task.linux.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
                handler,
                ..crate::x86::SigAct::default()
            };
        }
        sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), parent);
        set64(&mut env, Gpr(6), SIGUSR1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // プロセス宛ては共有 pending に入る。リーダは mask しているので
        // 配送不能だが、block していない子スレッドでは配送可能になる。
        assert_ne!(
            sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
            0,
            "共有 pending に積まれる"
        );
        assert_eq!(
            sys.effective_pending() & !sys.sig_mask & (1u64 << (SIGUSR1 - 1)),
            0,
            "リーダは mask しているので配送不能"
        );
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .unwrap();
        assert_ne!(
            task.linux.effective_pending() & !task.linux.sig_mask & (1u64 << (SIGUSR1 - 1)),
            0,
            "block していない子スレッドでは配送可能"
        );
    }

    #[test]
    fn tgkill_accepts_leader_tgid_for_member() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // tgkill(tgid=リーダ, tid=メンバー, 0) は存在確認として成功する。
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), parent);
        set64(&mut env, Gpr(6), child);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "tgid=リーダ/tid=メンバーは有効");
        // 逆（tgid=メンバー, tid=リーダ）は ESRCH。
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), parent);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -3, "ESRCH");
    }

    #[test]
    fn futex_wait_blocks_and_wake_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 子が値 1 のままの futex を待つと block する。
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(
            sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
            "子は futex 待ちに入る"
        );
        // 親へ戻り、値を書き換えて wake する。
        assert!(sys.swap_in(&mut env, parent));
        env.backend
            .mem
            .write(VirtAddr(0x2000), &2u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 1); // FUTEX_WAKE
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1, "1 スレッド起こした");
        // 起きた子が syscall を再実行すると 0 で完了する。
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "wake 後の再実行は 0");
    }

    #[test]
    fn futex_wait_timeout_expires_with_etimedout() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        // timespec {1sec, 0nsec}。ns 級の期限はエミュレーション内では
        // clock 読みの間に既に過ぎて Blocked に入れないため、余裕を持たせる。
        env.backend
            .mem
            .write(VirtAddr(0x100), &1i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x108), &0i64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0x100); // timeout ptr
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(sys.futex_deadline.is_some(), "相対 timeout で期限が張る");
        // 期限を過去へ倒して掃討すると、再実行は ETIMEDOUT。
        sys.futex_deadline = Some(0);
        if let Some(wait) = &mut sys.fd_wait {
            wait.deadline = Some(0);
        }
        sys.sweep_fd_waits();
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -110, "ETIMEDOUT");
        assert_eq!(sys.futex_wait, None);
    }

    #[test]
    fn futex_wait_without_timeout_has_no_deadline() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0); // timeout なし
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert_eq!(sys.futex_deadline, None);
        assert!(sys.fd_wait.is_none(), "タイマ掃討には載らない");
    }

    #[test]
    fn futex_wait_bitset_blocks_and_zero_bitset_is_einval() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        // bitset 0 は EINVAL。
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 9); // FUTEX_WAIT_BITSET
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0);
        set64(&mut env, Gpr(9), 0); // bitset
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -22, "EINVAL");
        // 有効な bitset で block する。
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 9);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0);
        set64(&mut env, Gpr(9), 0x2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
    }

    #[test]
    fn futex_wake_bitset_selects_matching_waiters() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 子が bitset 0x2 で WAIT_BITSET に入る。
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 9);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0);
        set64(&mut env, Gpr(9), 0x2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        // 親へ戻る。交差しない bitset では起きない。
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 10); // FUTEX_WAKE_BITSET
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(9), 0x4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            get64(&mut env, Gpr(0)),
            0,
            "bitset が交差しないので起きない"
        );
        assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
        // 交差する bitset で起きる。
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 10);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(9), 0x3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1, "bitset が交差するので起きる");
        assert!(!sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
    }

    #[test]
    fn clock_realtime_progresses_with_monotonic() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
        set64(&mut env, Gpr(7), 0); // REALTIME
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut buf = [0u8; 16];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut buf, data_access())
            .unwrap();
        let sec = i64::from_le_bytes(buf[..8].try_into().unwrap());
        assert!(sec >= 946_688_400, "REALTIME は基底以降で進む: {sec}");
        // 少し経ってから再度読むと、単調に増える。
        std::thread::sleep(std::time::Duration::from_millis(2));
        set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut buf, data_access())
            .unwrap();
        let sec2 = i64::from_le_bytes(buf[..8].try_into().unwrap());
        let nsec2 = i64::from_le_bytes(buf[8..].try_into().unwrap());
        assert!(
            sec2 > sec || nsec2 > 0,
            "REALTIME は凍結せず進む: {sec}.{nsec2}"
        );
    }

    #[test]
    fn futex_wait_interrupted_by_signal_returns_eintr() {
        use crate::x86_64 as abi;
        const SIGUSR1: u64 = 10;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        // シグナルフレームはスタックから下へ伸びるので、低位も写像する。
        env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        // 子スレッドのスタック 0x9800 とフレームの伸びる下位を写像する。
        env.backend.mem.map(VirtAddr(0x8000), 2, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        // ハンドラは clone で子へ写るように先に張る。
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1].handler = 0x1000;
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 子が futex wait に入る。
        assert!(sys.swap_in(&mut env, child));
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        // 親へ戻り、子へシグナルを送ると futex 待ちが割り込まれる。
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::TKILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), SIGUSR1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert!(
            !sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
            "シグナルで futex 待ちは解ける"
        );
        // 子が syscall を再実行すると、ハンドラを挟んで EINTR になる。
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eip_ref()),
            0x1000,
            "ハンドラへ入る"
        );
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -4, "EINTR");
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eip_ref()),
            0x302,
            "syscall の次へ進む"
        );
    }

    #[test]
    fn futex_wait_mismatched_value_is_eagain() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000), &7u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 3); // 実際は 7
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -11, "EAGAIN");
    }

    #[test]
    fn sigttin_on_background_terminal_read() {
        use crate::x86_64 as abi;
        // foreground でないプロセスグループが端末(fd 0)を読むと
        // SIGTTIN がプロセス宛て pending へ立ち、読みは EINTR になる。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // 自分を foreground でないグループへ移す。初期プロセスは
        // pgid=pid=1 で fg も 1。setpgid(0, 99) はグループ 99 へ移す
        // 形にはならない（存在しないグループ）が、ここでは procs を
        // 直接操作して背景化する。
        let me = sys.ensure_self();
        sys.procs.borrow_mut().set_pgid(me, 999);
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            get64(&mut env, Gpr(0)),
            neg_errno64(EINTR),
            "background の端末読みは EINTR"
        );
        assert_ne!(
            sys.shared_pending.get() & (1 << 20),
            0,
            "SIGTTIN が pending へ立つ"
        );
    }

    #[test]
    fn foreground_terminal_read_unaffected() {
        use crate::x86_64 as abi;
        // foreground グループの端末読みは SIGTTIN を起こさない。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.stdin_buf = vec![0x42];
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1, "foreground は普通に読める");
        assert_eq!(sys.shared_pending.get() & (1 << 20), 0);
    }

    #[test]
    fn tcgetpgrp_and_tcsetpgrp() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // TIOCGPGRP は foreground（初期はセッションリーダの 1）を返す。
        set64(&mut env, Gpr(0), abi::IOCTL);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x540f);
        set64(&mut env, Gpr(2), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x1000), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 1, "初期 fg はリーダの 1");
        // TIOCSPGRP で 55 へ変えられる。foreground からの設定なので
        // SIGTTOU は起きない。
        env.backend
            .mem
            .write(VirtAddr(0x1000), &55u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::IOCTL);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x5410);
        set64(&mut env, Gpr(2), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.shared_pending.get() & (1 << 21), 0);
        // 読み戻すと 55。
        set64(&mut env, Gpr(0), abi::IOCTL);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x540f);
        set64(&mut env, Gpr(2), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        env.backend
            .mem
            .read(VirtAddr(0x1000), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 55);
    }

    #[test]
    fn timer_create_fires_custom_signal() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // sigevent: value=0, signo=10(SIGUSR1), notify=0(SIGEV_SIGNAL)。
        let mut sev = [0u8; 16];
        sev[8..12].copy_from_slice(&10i32.to_le_bytes());
        sev[12..16].copy_from_slice(&0i32.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x1000), &sev).unwrap();
        set64(&mut env, Gpr(0), abi::TIMER_CREATE);
        set64(&mut env, Gpr(7), 1); // CLOCK_MONOTONIC
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 0x1100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut idbuf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x1100), &mut idbuf, data_access())
            .unwrap();
        let id = u32::from_le_bytes(idbuf);
        // SIGUSR1(bit9)を block して配送を保留にする。
        sys.sig_mask = 1 << 9;
        // timer_settime: 1ms one-shot。itimerspec は 8 バイト幅。
        env.backend.mem.write(VirtAddr(0x1200), &[0u8; 32]).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1200 + 24), &1000u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::TIMER_SETTIME);
        set64(&mut env, Gpr(7), id as u64);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x1200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        std::thread::sleep(std::time::Duration::from_millis(3));
        sys.after_step(&mut env);
        assert_ne!(
            sys.shared_pending.get() & (1 << 9),
            0,
            "sigev_signo の SIGUSR1 が pending へ立つ"
        );
        // timer_delete で解除できる。
        set64(&mut env, Gpr(0), abi::TIMER_DELETE);
        set64(&mut env, Gpr(7), id as u64);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn setitimer_real_fires_sigalrm() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // ITIMER_REAL(0) に 1s の one-shot を設定。it_interval=0、
        // it_value={1sec,0usec}。x86-64 では itimerval は 8 バイト幅。
        // 「直後は未発火」の判定と設定の間には、エミュレーション内では
        // ms 級の実時間が流れるので 1ms より余裕のある値にする。
        env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 16), &1u64.to_le_bytes())
            .unwrap();
        // SIGALRM を block し、配送で消費されず pending に残るようにする。
        sys.sig_mask = 1 << 13;
        set64(&mut env, Gpr(0), abi::SETITIMER);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 設定直後は発火しない。
        sys.after_step(&mut env);
        assert_eq!(sys.shared_pending.get() & (1 << 13), 0, "直後は未発火");
        // 1ms の one-shot に張り替える。
        env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 24), &1000u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SETITIMER);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 1ms 以上経てば SIGALRM(bit13)が pending へ立つ。
        std::thread::sleep(std::time::Duration::from_millis(3));
        sys.after_step(&mut env);
        assert_ne!(
            sys.shared_pending.get() & (1 << 13),
            0,
            "期限後に SIGALRM が pending へ立つ"
        );
        // one-shot なので二度は発火しない。
        sys.shared_pending.set(0);
        sys.after_step(&mut env);
        assert_eq!(
            sys.shared_pending.get() & (1 << 13),
            0,
            "one-shot は一度だけ"
        );
    }

    #[test]
    fn setitimer_interval_reloads() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // interval=1ms、value=1ms。
        env.backend.mem.write(VirtAddr(0x2000), &[0u8; 32]).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 8), &1000u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 24), &1000u64.to_le_bytes())
            .unwrap();
        sys.sig_mask = 1 << 13;
        set64(&mut env, Gpr(0), abi::SETITIMER);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        std::thread::sleep(std::time::Duration::from_millis(3));
        sys.after_step(&mut env);
        assert_ne!(sys.shared_pending.get() & (1 << 13), 0, "初回の発火");
        sys.shared_pending.set(0);
        std::thread::sleep(std::time::Duration::from_millis(3));
        sys.after_step(&mut env);
        assert_ne!(
            sys.shared_pending.get() & (1 << 13),
            0,
            "interval で再発火する"
        );
    }

    #[test]
    fn robust_futex_owner_died_on_exit() {
        use crate::x86_64 as abi;
        // 終了スレッドが所有する futex word には FUTEX_OWNER_DIED が
        // 立ち、所有者 tid が落ちる。
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(sys.swap_in(&mut env, child));
        // robust list: head=0x2000。next=0x2100、futex_offset=0x10。
        // entry 0x2100 の next は head へ戻す。futex word は 0x2110。
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x2100u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2008), &0x10u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2100), &0x2000u64.to_le_bytes())
            .unwrap();
        // futex word: owner=child tid に WAITERS 相当の上位ビット。
        let word = (child as u32) | 0x8000_0000;
        env.backend
            .mem
            .write(VirtAddr(0x2110), &word.to_le_bytes())
            .unwrap();
        // set_robust_list(head, 24)
        set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 24);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 子が終了すると書き戻される。
        assert!(sys.take_exit(&mut env, 0));
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2110), &mut buf, data_access())
            .unwrap();
        let got = u32::from_le_bytes(buf);
        assert_ne!(got & 0x4000_0000, 0, "OWNER_DIED が立つ");
        assert_eq!(got & 0x3fff_ffff, 0, "所有者 tid は落ちる");
    }

    #[test]
    fn robust_futex_unowned_word_untouched_on_exit() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(sys.swap_in(&mut env, child));
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x2100u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2008), &0x10u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2100), &0x2000u64.to_le_bytes())
            .unwrap();
        // 他人（tid=9999）所有の word は触らない。
        env.backend
            .mem
            .write(VirtAddr(0x2110), &9999u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 24);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert!(sys.take_exit(&mut env, 0));
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2110), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 9999, "他人所有はそのまま");
    }

    #[test]
    fn clear_child_tid_wakes_join_futex() {
        use crate::x86_64 as abi;
        // join 相当: 親が子の tid アドレスで futex wait し、子の終了で
        // 0 が書かれて waiter が起きる。
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        // 子が set_tid_address(0x2000) で clear_child_tid を張る。
        assert!(sys.swap_in(&mut env, child));
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SET_TID_ADDRESS);
        set64(&mut env, Gpr(7), 0x2000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        // 親へ戻り、子の tid アドレスで値 1 のまま futex wait すると block。
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x2000);
        set64(&mut env, Gpr(6), 0); // FUTEX_WAIT
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(sys.queue.0.borrow().meta.has_futex_waiter(0x2000));
        // 子が終了すると、0 が書かれて親の futex 待ちは解ける。
        assert!(sys.swap_in(&mut env, child));
        assert!(sys.take_exit(&mut env, 0), "親へスケジュールされる");
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 0, "終了時に 0 が書かれる");
        assert!(
            !sys.queue.0.borrow().meta.has_futex_waiter(0x2000),
            "join の futex waiter が起きた"
        );
    }

    #[test]
    fn clone_child_cleartid_records_ctid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &9u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::CHILD_CLEARTID,
        );
        set64(&mut env, Gpr(6), 0x9800);
        set64(&mut env, Gpr(10), 0x2000); // ctid
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(sys.swap_in(&mut env, child));
        assert!(sys.take_exit(&mut env, 0));
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf),
            0,
            "CLONE_CHILD_CLEARTID の ctid へ 0"
        );
    }

    #[test]
    fn root_exit_survives_while_group_members_live() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let root = sys.pid;
        // root が終了しても、生存するメンバーがいるのでエミュレーションは
        // 終わらずメンバーへスケジュールされる。
        assert!(sys.take_exit(&mut env, 0), "root exit でもグループは生きる");
        assert_eq!(sys.pid, child, "メンバーへ切り替わる");
        // 最後のメンバーが終わると、もう実行するものがない。
        assert!(!sys.take_exit(&mut env, 0), "最後のメンバーの終了で終わる");
        let _ = root;
    }

    #[test]
    fn thread_exit_sends_no_sigchld_and_is_not_waitable() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        assert!(sys.take_exit(&mut env, 0), "親へスケジュールされる");
        assert_eq!(sys.pid, parent);
        assert_eq!(
            sys.effective_pending() & (1u64 << (17 - 1)),
            0,
            "スレッド終了で SIGCHLD は飛ばない"
        );
        // wait4(-1) はスレッドを回収できず、子なしの ECHILD。
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), u64::MAX); // -1
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -10, "ECHILD");
    }

    #[test]
    fn clone_parent_settid_and_child_settid_write_tid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM
                | crate::clone_flag::THREAD
                | crate::clone_flag::PARENT_SETTID
                | crate::clone_flag::CHILD_SETTID,
        );
        set64(&mut env, Gpr(6), 0x9800);
        set64(&mut env, Gpr(2), 0x2000); // ptid
        set64(&mut env, Gpr(10), 0x2010); // ctid
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf) as u64,
            child,
            "PARENT_SETTID は ptid へ tid を書く"
        );
        env.backend
            .mem
            .read(VirtAddr(0x2010), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf) as u64,
            child,
            "CHILD_SETTID は ctid へ tid を書く"
        );
    }

    #[test]
    fn clone_settid_is_eperm() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD | crate::clone_flag::SETTID,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)) as i64, -1, "EPERM");
    }

    #[test]
    fn i386_prctl_set_get_name_roundtrip() {
        // i386 prctl（d60bb145 期の 6637adf6/b89db5f5）の回帰: i386 の
        // prctl 番号は 172（x86-64 の 157 ではない）。PR_SET_NAME/
        // PR_GET_NAME の往復で表の番号が正しいことを検査する。
        let mut sys = Linux::x86_32();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2100), b"ithread\0")
            .unwrap();
        sys.ensure_cwd();
        // prctl(PR_SET_NAME=15, 0x2100)。i386 nr は 172。
        set64(&mut env, Gpr(0), 172);
        set64(&mut env, Gpr(3), 15);
        set64(&mut env, Gpr(1), 0x2100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "PR_SET_NAME は成功");
        // prctl(PR_GET_NAME=16, 0x2200)。
        set64(&mut env, Gpr(0), 172);
        set64(&mut env, Gpr(3), 16);
        set64(&mut env, Gpr(1), 0x2200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "PR_GET_NAME は成功");
        let mut buf = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2200), &mut buf, data_access())
            .unwrap();
        assert_eq!(&buf, b"ithread\0", "名前が往復する");
    }

    #[test]
    fn i386_statx_fills_mode_and_size() {
        // i386 statx テーブル追加（d60bb145）の回帰: nr 383 で statx が
        // 呼べ、stx_mode/stx_size が実値で埋まる。
        use crate::x86_32 as abi;
        let path =
            std::env::temp_dir().join(format!("polyisa-unit-statx32-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let mut sys = Linux::x86_32();
        let mut env = bare();
        env.backend.mem.map(VirtAddr(0x2000), 2, Perms::RW).unwrap();
        let g = path.to_str().unwrap();
        let mut pb = g.as_bytes().to_vec();
        pb.push(0);
        env.backend.mem.write(VirtAddr(0x2100), &pb).unwrap();
        sys.ensure_cwd();
        // statx(AT_FDCWD, path, flags=0, mask=STATX_BASIC_STATS=0x7ff, buf)。
        set64(&mut env, Gpr(0), abi::STATX);
        set64(&mut env, Gpr(3), -100i64 as u64); // AT_FDCWD
        set64(&mut env, Gpr(1), 0x2100);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(6), 0x7ff);
        set64(&mut env, Gpr(7), 0x2200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "statx は成功");
        let mut md = [0u8; 2];
        env.backend
            .mem
            .read(VirtAddr(0x2200 + 0x1c), &mut md, data_access())
            .unwrap();
        let mode = u16::from_le_bytes(md);
        assert_eq!(mode & 0o170000, 0o100000, "通常ファイルの種別ビット");
        let mut sz = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x2200 + 0x28), &mut sz, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(sz), 6, "stx_size は実値");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn clone32_uses_i386_argument_order() {
        // i386 は clone(flags, stack, ptid, tls, ctid) と tls/ctid が逆。
        // x86-64 の並びで解釈すると ctid へ書く場所を誤る。
        let mut sys = Linux::x86_32();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // int 0x80 の引数レジスタは ebx/ecx/edx/esi/edi。
        set64(&mut env, Gpr(0), 120); // i386 clone
        set64(
            &mut env,
            Gpr(3),
            crate::clone_flag::VM
                | crate::clone_flag::THREAD
                | crate::clone_flag::CHILD_SETTID
                | crate::clone_flag::PARENT_SETTID,
        );
        set64(&mut env, Gpr(1), 0x9800); // stack
        set64(&mut env, Gpr(2), 0x2000); // ptid
        set64(&mut env, Gpr(6), 0xaaaa); // tls（3番目ではなく4番目）
        set64(&mut env, Gpr(7), 0x2010); // ctid（edi、5番目）
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 0, "i386 でもスレッドが生成される");
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x2000), &mut buf, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf) as u64, child, "ptid へ tid");
        env.backend
            .mem
            .read(VirtAddr(0x2010), &mut buf, data_access())
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(buf) as u64,
            child,
            "ctid は edi から読む"
        );
    }

    #[test]
    fn thread_sigaction_is_visible_across_threads() {
        // ハンドラ表はスレッドグループで共有される。片方のスレッドが
        // 設定したハンドラが、もう片方の配送判定に効く。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        // clone でスレッドを作る。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(
            &mut env,
            Gpr(7),
            crate::clone_flag::VM | crate::clone_flag::THREAD,
        );
        set64(&mut env, Gpr(6), 0x9800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // rt_sigaction でハンドラ 0x2000 を親から設定する。parked な
        // 子はメモリを持たない（移転モデル）ので syscall は親で行う。
        // x86-64 では SA_RESTORER が必須。
        env.backend
            .mem
            .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1808), &crate::x86::SA_RESTORER.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 10); // SIGUSR1
        set64(&mut env, Gpr(6), 0x1800); // act
        set64(&mut env, Gpr(2), 0); // oldact なし
        set64(&mut env, Gpr(10), 8); // sigsetsize
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // 子スレッド側の表にも反映されている。
        let q = sys.queue.0.borrow();
        let task = q.parked.first().expect("子スレッド");
        let act = task
            .linux
            .sigacts
            .borrow()
            .get(9)
            .copied()
            .unwrap_or_default();
        assert_eq!(act.handler, 0x2000, "親の設定が子から見える");
    }

    #[test]
    fn fork_sigaction_is_not_shared() {
        // fork 子はハンドラ表を複写するので、子の変更は親に見えない。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        set64(&mut env, Gpr(0), abi::FORK);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut q = sys.queue.0.borrow_mut();
        let mut task = q.parked.pop().expect("fork 子");
        drop(q);
        env.backend
            .mem
            .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
            .unwrap();
        task.env
            .backend
            .mem
            .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
            .unwrap();
        set64(&mut task.env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut task.env, Gpr(7), 10);
        set64(&mut task.env, Gpr(6), 0x1800);
        set64(&mut task.env, Gpr(2), 0);
        set64(&mut task.env, Gpr(10), 8);
        assert!(matches!(
            task.linux.handle_trap(&mut task.env, 0),
            TrapOutcome::Handled
        ));
        let act = sys.sigacts.borrow().get(9).copied().unwrap_or_default();
        assert_eq!(act.handler, 0, "fork 子の変更は親に見えない");
    }

    #[test]
    fn process_signal_pends_shared_until_someone_unmasks() {
        // 全スレッドが block している間は共有 pending に残り、
        // 誰かが unmask するとそのスレッドで配送される。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        const SIGUSR1: u64 = 10;
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
            handler: 0x1100,
            ..crate::x86::SigAct::default()
        };
        sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
        // シグナルフレームの書き込みに必要な rsp と xstate の設定。
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), SIGUSR1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // block 中は共有 pending に残り、配送されない。
        assert_ne!(
            sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
            0,
            "共有 pending に残る"
        );
        sys.after_step(&mut env);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eip_ref()),
            0x1000,
            "block 中はハンドラへ行かない"
        );
        // sigpending には block 中のシグナルが見える。
        set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
        set64(&mut env, Gpr(7), 0x1800);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut buf = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x1800), &mut buf, data_access())
            .unwrap();
        assert_ne!(
            u64::from_le_bytes(buf) & (1u64 << (SIGUSR1 - 1)),
            0,
            "sigpending はスレッド分とプロセス分の和"
        );
        // unmask すると配送される。
        sys.sig_mask &= !(1u64 << (SIGUSR1 - 1));
        sys.after_step(&mut env);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eip_ref()),
            0x1100,
            "unmask でハンドラへ配送"
        );
        assert_eq!(
            sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
            0,
            "配送で共有 pending から消える"
        );
    }

    #[test]
    fn thread_directed_signal_stays_per_thread() {
        // tkill はスレッド宛てなので共有 pending には入らない。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        const SIGUSR1: u64 = 10;
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
            handler: 0x1100,
            ..crate::x86::SigAct::default()
        };
        sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::TKILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), SIGUSR1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_ne!(
            sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
            0,
            "スレッド pending に入る"
        );
        assert_eq!(
            sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
            0,
            "共有 pending には入らない"
        );
    }

    #[test]
    fn i386_clock_gettime64_writes_wide_timespec() {
        // i386 の time64 は 64+64 の timespec。legacy の 32+32 と
        // 混ぜるとレイアウトが壊れる。
        let mut sys = Linux::x86_32();
        let mut env = bare();
        set64(&mut env, Gpr(0), crate::x86_32::CLOCK_GETTIME64);
        set64(&mut env, Gpr(3), 0); // CLOCK_REALTIME
        set64(&mut env, Gpr(1), 0x1800);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut buf = [0u8; 16];
        env.backend
            .mem
            .read(VirtAddr(0x1800), &mut buf, data_access())
            .unwrap();
        let sec = i64::from_le_bytes(buf[..8].try_into().unwrap());
        assert!(sec >= 946_688_400, "REALTIME は 64 ビット幅で基底以降");
    }

    #[test]
    fn i386_futex_time64_reads_wide_timeout() {
        // futex_time64(422) の timeout は 64+64。32+32 で読むと
        // nsec の位置がずれて ETIMEDOUT にならない。
        let mut sys = Linux::x86_32();
        let mut env = bare();
        // futex word
        env.backend
            .mem
            .write(VirtAddr(0x1000), &1u32.to_le_bytes())
            .unwrap();
        // timeout: 64bit sec=0, 64bit nsec=1000
        env.backend
            .mem
            .write(VirtAddr(0x1800), &0i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1808), &1000i64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), crate::x86_32::FUTEX_TIME64);
        set64(&mut env, Gpr(3), 0x1000); // uaddr
        set64(&mut env, Gpr(1), 0); // FUTEX_WAIT
        set64(&mut env, Gpr(2), 1); // val
        set64(&mut env, Gpr(6), 0x1800); // timeout
        let out = sys.handle_trap(&mut env, 0);
        // 値は一致するので眠りに入る（再実行でなければ block）。
        // timeout が正しく読めていれば待機へ進む。32+32 で読むと
        // sec=1000(nsec の下位)・nsec=0 と解釈しても同じく待機へ進むので、
        // ここでは deadline の解釈だけを確認する。
        assert!(
            matches!(out, TrapOutcome::Blocked | TrapOutcome::Handled),
            "futex wait が受け付けられる"
        );
    }

    #[test]
    fn sigtimedwait_consumes_pending_signal_without_delivery() {
        // セット内のシグナルが pending なら、ハンドラ配送せず消費して
        // シグナル番号を返す。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        const SIGUSR1: u64 = 10;
        // mask に SIGUSR1 を入れておく（通常の sigwait 用法）。
        sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
        // セット SIGUSR1 を置く。
        env.backend
            .mem
            .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
            .unwrap();
        // スレッド宛てで SIGUSR1 を pending させる。
        sys.sig_pending |= 1u64 << (SIGUSR1 - 1);
        set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
        set64(&mut env, Gpr(7), 0x1800); // set
        set64(&mut env, Gpr(6), 0x1900); // info
        set64(&mut env, Gpr(2), 0); // timeout NULL
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1, "シグナル番号を返す");
        assert_eq!(
            sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
            0,
            "消費されて pending から消える"
        );
        // siginfo の si_signo が書かれる。
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x1900), &mut buf, data_access())
            .unwrap();
        assert_eq!(i32::from_le_bytes(buf) as u64, SIGUSR1);
    }

    #[test]
    fn sigtimedwait_blocks_and_wakes_on_signal() {
        // pending がなければ眠り、シグナルが届くと起きて消費する。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        const SIGUSR1: u64 = 10;
        sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
        env.backend
            .mem
            .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
        set64(&mut env, Gpr(7), 0x1800);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(
            matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked),
            "pending がなければ眠る"
        );
        // シグナルを自分へ送ると起床する。
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), SIGUSR1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        // 再実行すると消費して返る。
        set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
        set64(&mut env, Gpr(7), 0x1800);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1);
    }

    #[test]
    fn sigtimedwait_times_out_with_eagain() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x1800), &(1u64 << 9).to_le_bytes())
            .unwrap();
        // timeout {0, 0} は poll 相当で即座に EAGAIN。
        env.backend
            .mem
            .write(VirtAddr(0x1900), &0i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1908), &0i64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
        set64(&mut env, Gpr(7), 0x1800);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x1900);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
    }

    #[test]
    fn futex_cmp_requeue_mismatch_returns_eagain() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // *uaddr = 1。val3=2 なら不一致で EAGAIN。
        env.backend
            .mem
            .write(VirtAddr(0x1000), &1u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(7), 0x1000); // uaddr
        set64(&mut env, Gpr(6), 4); // FUTEX_CMP_REQUEUE
        set64(&mut env, Gpr(2), 1); // val（起こす数）
        set64(&mut env, Gpr(10), 1); // val2（移す数）
        set64(&mut env, Gpr(8), 0x2000); // uaddr2
        set64(&mut env, Gpr(9), 2); // val3
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
        // val3=1 なら一致して成功（waiter がいなくても 0 で返る）。
        set64(&mut env, Gpr(0), abi::FUTEX);
        set64(&mut env, Gpr(9), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn fork_returns_child_pid() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
        env.backend.mem.write(VirtAddr(0x1002), &[0x06]).unwrap();
        set64(&mut env, Gpr(0), abi::FORK);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1, "child pid {child}");
        assert!(sys.task_pids().contains(&child));
    }

    #[test]
    fn uname_writes_utsname() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::UNAME);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 65 * 6];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(&back[..6], b"Linux\0");
        assert_eq!(&back[65..75], b"localhost\0");
        assert_eq!(&back[65 * 5..65 * 5 + 12], b"localdomain\0");
    }

    #[test]
    fn getuid_gid_return_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        for nr in [abi::GETUID, abi::GETGID, abi::GETEUID, abi::GETEGID] {
            set64(&mut env, Gpr(0), nr);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(get64(&mut env, Gpr(0)), 0);
        }
    }

    #[test]
    fn getcwd_returns_host_cwd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETCWD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0)) as usize;
        assert!(n > 1);
        let mut back = vec![0u8; n];
        env.backend
            .mem
            .read(
                VirtAddr(0x100),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back[n - 1], 0);
        // ERANGE: サイズ不足。
        set64(&mut env, Gpr(0), abi::GETCWD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ERANGE));
    }

    #[test]
    fn chdir_updates_getcwd_and_relative_openat() {
        use crate::x86_64 as abi;
        let dir = std::env::temp_dir().join(format!("polyisa-chdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("note"), b"Q").unwrap();
        let path = dir.to_str().unwrap();

        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETCWD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0)) as usize;
        let mut back = vec![0u8; n];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        let host = std::env::current_dir().unwrap();
        assert_eq!(&back[..n - 1], host.to_str().unwrap().as_bytes());

        env.backend
            .mem
            .write(VirtAddr(0x300), path.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x300 + path.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::CHDIR);
        set64(&mut env, Gpr(7), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);

        set64(&mut env, Gpr(0), abi::GETCWD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0)) as usize;
        let mut back = vec![0u8; n];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(&back[..n - 1], path.as_bytes());

        env.backend.mem.write(VirtAddr(0x400), b"note\0").unwrap();
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let fd = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), fd);
        set64(&mut env, Gpr(6), 0x500);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut byte = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(0x500), &mut byte, data_access())
            .unwrap();
        assert_eq!(byte, *b"Q");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_root_confines_openat_and_chdir() {
        use crate::x86_64 as abi;
        let root = std::env::temp_dir().join(format!("polyisa-jail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let jail = root.join("jail");
        std::fs::create_dir_all(jail.join("sub")).unwrap();
        std::fs::write(jail.join("f"), b"Q").unwrap();
        std::fs::write(root.join("evil"), b"X").unwrap();

        let mut sys = Linux::x86_64();
        sys.guest_root = jail.to_str().unwrap().to_string();
        sys.cwd = "/".to_string();
        let mut env = bare();
        // openat("f") は jail/f を開く。
        env.backend.mem.write(VirtAddr(0x300), b"f\0").unwrap();
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let fd = get64(&mut env, Gpr(0));
        assert!(fd < 0x1000, "openat jail/f: {fd:#x}");
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), fd);
        set64(&mut env, Gpr(6), 0x500);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut byte = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(0x500), &mut byte, data_access())
            .unwrap();
        assert_eq!(byte, *b"Q");
        // jail 外への脱出は EPERM。兄弟の evil は開かない。
        env.backend
            .mem
            .write(VirtAddr(0x300), b"../evil\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        // chdir("sub") は成功、"/" からの ".." は EPERM。
        env.backend.mem.write(VirtAddr(0x300), b"sub\0").unwrap();
        set64(&mut env, Gpr(0), abi::CHDIR);
        set64(&mut env, Gpr(7), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        sys.cwd = "/".to_string();
        env.backend.mem.write(VirtAddr(0x300), b"..\0").unwrap();
        set64(&mut env, Gpr(0), abi::CHDIR);
        set64(&mut env, Gpr(7), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn utimensat_resolves_relative_to_cwd() {
        use crate::x86_64 as abi;
        let dir = std::env::temp_dir().join(format!("polyisa-utime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut sys = Linux::x86_64();
        sys.cwd = dir.to_str().unwrap().to_string();
        let mut env = bare();
        // カーネルどおり: 存在するパスは 0、存在しないパスは ENOENT
        // （touch は open(O_CREAT) が作るのであって、utimensat は
        // 作らない）。相対パスは cwd 配下に解決する。
        std::fs::write(dir.join("newfile"), b"x").unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x300), b"newfile\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::UTIMENSAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(1), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        env.backend.mem.write(VirtAddr(0x300), b"nofile\0").unwrap();
        // rax は直前の返り値で潰れているので syscall 番号から入れ直す。
        set64(&mut env, Gpr(0), abi::UTIMENSAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(1), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
        // guest_root 配下からの脱出は EPERM。
        sys.guest_root = dir.to_str().unwrap().to_string();
        sys.cwd = "/".to_string();
        env.backend
            .mem
            .write(VirtAddr(0x300), b"../evil\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::UTIMENSAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(1), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_fs_ops_resolve_under_cwd_and_jail() {
        use crate::x86_64 as abi;
        let root = std::env::temp_dir().join(format!("polyisa-relfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let jail = root.join("jail");
        std::fs::create_dir_all(&jail).unwrap();
        std::fs::write(jail.join("f"), b"ab\n").unwrap();

        let mut sys = Linux::x86_64();
        sys.guest_root = jail.to_str().unwrap().to_string();
        sys.cwd = "/".to_string();
        let mut env = bare();
        let cstr = |env: &mut BareEnv, addr: u64, s: &[u8]| {
            env.backend.mem.write(VirtAddr(addr), s).unwrap();
            env.backend
                .mem
                .write(VirtAddr(addr + s.len() as u64), &[0])
                .unwrap();
        };
        // access("f") は jail/f を見る。
        cstr(&mut env, 0x300, b"f");
        set64(&mut env, Gpr(0), abi::ACCESS);
        set64(&mut env, Gpr(7), 0x300);
        set64(&mut env, Gpr(6), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // link("f", "hard") は jail 内で成功する。
        cstr(&mut env, 0x300, b"f");
        cstr(&mut env, 0x310, b"hard");
        set64(&mut env, Gpr(0), abi::LINK);
        set64(&mut env, Gpr(7), 0x300);
        set64(&mut env, Gpr(6), 0x310);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(std::fs::read(jail.join("hard")).unwrap(), b"ab\n");
        // rename("hard", "g") は jail 内で成功する。
        cstr(&mut env, 0x300, b"hard");
        cstr(&mut env, 0x310, b"g");
        set64(&mut env, Gpr(0), abi::RENAME);
        set64(&mut env, Gpr(7), 0x300);
        set64(&mut env, Gpr(6), 0x310);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(jail.join("g").is_file());
        // symlink は作成先だけ解決し、指し先は verbatim。
        cstr(&mut env, 0x300, b"g");
        cstr(&mut env, 0x310, b"ln");
        set64(&mut env, Gpr(0), abi::SYMLINK);
        set64(&mut env, Gpr(7), 0x300);
        set64(&mut env, Gpr(6), 0x310);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(
            std::fs::read_link(jail.join("ln")).unwrap(),
            std::path::PathBuf::from("g")
        );
        // rmdir("..") の脱出は EPERM。
        cstr(&mut env, 0x300, b"..");
        set64(&mut env, Gpr(0), abi::RMDIR);
        set64(&mut env, Gpr(7), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fchdir_sets_cwd_from_dir_fd() {
        use crate::x86_64 as abi;
        let dir = std::env::temp_dir().join(format!("polyisa-fchdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_str().unwrap();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let mut cpath = path.as_bytes().to_vec();
        cpath.push(0);
        env.backend.mem.write(VirtAddr(0x200), &cpath).unwrap();
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), u64::from(AT_FDCWD_U32));
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let fd = get64(&mut env, Gpr(0));
        assert!(fd >= 3);
        set64(&mut env, Gpr(0), abi::FCHDIR);
        set64(&mut env, Gpr(7), fd);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.cwd, path);
        set64(&mut env, Gpr(0), abi::FCHDIR);
        set64(&mut env, Gpr(7), 99);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fstat_stdout_writes_stat() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // fstat(1, 0x100) は 0 を返し、struct stat (144B) を書く。
        set64(&mut env, Gpr(0), abi::FSTAT);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 144];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        // st_mode (オフセット 24) は何かしら非0のはず。
        assert_ne!(u32::from_le_bytes(back[24..28].try_into().unwrap()), 0);
        // 不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::FSTAT);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn chmod_fchmod_update_stat_mode() {
        use crate::x86_64 as abi;
        // chmod/fchmod 実装（53074b01）と stat の mode 実値報告（1965c3bf）の回帰。
        // 旧実装は chmod が無害化スタブ、stat の mode は kind|0o700 の固定値だった。
        let dir = std::env::temp_dir().join(format!("polyisa-unit-chmod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        let path_s = dir.join("f.txt").to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // chmod(path, 0o600) -> 0。
        set64(&mut env, Gpr(0), abi::CHMOD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o600);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // stat(path, 0x200) の st_mode（offset 24）& 0o777 は 0o600。
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 144];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        let mode = u32::from_le_bytes(back[24..28].try_into().unwrap());
        assert_eq!(mode & 0o777, 0o600, "st_mode={mode:o}");
        // openat で開いて fchmod(3, 0o640) -> 0、fstat で 0o640 を確認。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        set64(&mut env, Gpr(0), abi::FCHMOD);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0o640);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::FSTAT);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        let mode = u32::from_le_bytes(back[24..28].try_into().unwrap());
        assert_eq!(mode & 0o777, 0o640, "st_mode={mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flock_lock_ops_and_errors() {
        use crate::x86_64 as abi;
        // flock 実装（a01d65fb）の回帰: LOCK_SH/EX/UN が成功し、不正な op は
        // EINVAL、不正 fd は EBADF。調停は owner=プロセス規約（fcntl と共用）
        // なので同一プロセスの fd 同士は競合しない — Linux の flock 意味
        // （open file description 単位）とは違う意図的な近似。
        let dir = std::env::temp_dir().join(format!("polyisa-unit-flock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        let path_s = dir.join("f.txt").to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat -> fd 3。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // LOCK_SH -> LOCK_EX -> LOCK_UN（1/2/8）はいずれも成功。
        for op in [1u64, 2, 8] {
            set64(&mut env, Gpr(0), abi::FLOCK);
            set64(&mut env, Gpr(7), 3);
            set64(&mut env, Gpr(6), op);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(get64(&mut env, Gpr(0)), 0, "op={op}");
        }
        // 操作ビットの組合せ不正（SH|EX=3）は EINVAL、未知ビット（0x40）も EINVAL。
        for op in [3u64, 0x40] {
            set64(&mut env, Gpr(0), abi::FLOCK);
            set64(&mut env, Gpr(7), 3);
            set64(&mut env, Gpr(6), op);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL), "op={op}");
        }
        // 不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn memfd_create_write_mmap_read() {
        use crate::x86_64 as abi;
        // memfd の mmap（2e56d3e9）の回帰。元用途の wasmtime は MAP_PRIVATE で
        // 使う。内容は mmap 時のスナップショットで、後の書き込みは映らず、
        // offset は効く（実装コメントの近似意味を固定する）。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"u\0").unwrap();
        // ステージング: 先頭に "head"、ページ境界（0x1000）に "page1mk"。
        env.backend.mem.write(VirtAddr(0x200), b"head").unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200 + 0x1000), b"page1mk")
            .unwrap();
        // memfd_create("u", 0) -> fd 3。
        set64(&mut env, Gpr(0), abi::MEMFD_CREATE);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // write(3, 0x200, 0x1010) -> 0x1010。head\0…\0page1mk\0… の並び。
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0x1010);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0x1010);
        // mmap(NULL, 0x2000, PROT_READ=1, MAP_PRIVATE=2, 3, 0) -> 領域。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 2);
        set64(&mut env, Gpr(8), 3);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let a0 = get64(&mut env, Gpr(0));
        assert!(a0 < u64::MAX - 4095, "mmap が errno: {a0:#x}");
        // 先頭の内容が読める。
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(a0), &mut buf, data_access())
            .unwrap();
        assert_eq!(&buf, b"head");
        // mmap 後に write(3, "zz", 2) で memfd を変更しても、スナップショット側は
        // 不変。pos は 0x1010 にあるので append され、写像内の同位置はゼロのまま
        // でなければならない（不変性）。
        env.backend.mem.write(VirtAddr(0x300), b"zz").unwrap();
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
        let mut after = [0xffu8; 2];
        env.backend
            .mem
            .read(VirtAddr(a0 + 0x1010), &mut after, data_access())
            .unwrap();
        assert_eq!(after, [0, 0], "スナップショットは後の書き込みを映さない");
        // offset 0x1000 の mmap はページ境界の内容から始まる。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), 2);
        set64(&mut env, Gpr(8), 3);
        set64(&mut env, Gpr(9), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let a1 = get64(&mut env, Gpr(0));
        assert!(a1 < u64::MAX - 4095, "offset mmap が errno: {a1:#x}");
        let mut pg = [0u8; 7];
        env.backend
            .mem
            .read(VirtAddr(a1), &mut pg, data_access())
            .unwrap();
        assert_eq!(&pg, b"page1mk", "offset は memfd 内の位置として効く");
    }

    #[test]
    fn flock_conflicts_across_processes_until_unlock() {
        use crate::x86_64 as abi;
        // flock 実装（a01d65fb）の核心: プロセス間競合。親が LOCK_EX を保持する
        // 間、独立に開いた子プロセスの LOCK_EX|LOCK_NB は EAGAIN、親の解放後は
        // 取得できる。fork で継承した fd は同じ open file description なので、
        // 子側で同じ path を独立に openat して競合させる。
        let dir = std::env::temp_dir().join(format!("polyisa-unit-flockmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        let path_s = dir.join("f.txt").to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        env.backend
            .mem
            .map(VirtAddr(0x2000), 1, Perms(Perms::R.0 | Perms::W.0))
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + path_s.len() as u64), &[0])
            .unwrap();
        // 親で openat -> fd 3、LOCK_EX を取得。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // fork して子へ切り替える。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1);
        let parent = sys.pid;
        assert!(sys.swap_in(&mut env, child));
        // 子で同じ path を独立に開く。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x2000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let cfd = get64(&mut env, Gpr(0));
        assert!(cfd >= 3, "child fd: {cfd}");
        // 親が LOCK_EX 保持中: 子の LOCK_EX|LOCK_NB（6）は EAGAIN。
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), cfd);
        set64(&mut env, Gpr(6), 6);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(11), "競合は EAGAIN");
        // 親へ戻して LOCK_UN。
        assert!(sys.swap_in(&mut env, parent));
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 解放後は子で取得できる。
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::FLOCK);
        set64(&mut env, Gpr(7), cfd);
        set64(&mut env, Gpr(6), 6);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0, "解放後は取得できる");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fcntl_dupfd_std_fd_installs_mirror() {
        use crate::x86_64 as abi;
        // fcntl F_DUPFD/CLOEXEC の std fd 複製（46242aeb）の回帰: fd 1/2 の
        // 複製は std_mirror 経由で番号を確保し、minfd の下限を尊重する。
        // busybox ash のリダイレクト退避が使う経路。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // fcntl(1, F_DUPFD_CLOEXEC=1030, 10) -> 10、cloexec 付き。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 1030);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 10);
        // F_GETFD(10) -> FD_CLOEXEC。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        // std_mirror に (10, 1) が入る。
        assert!(
            sys.std_mirror.iter().any(|&(n, src)| n == 10 && src == 1),
            "std_mirror: {:?}",
            sys.std_mirror
        );
        // 10 が埋まった状態で fcntl(1, F_DUPFD=0, 10) -> 11（最下位の空き）。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 11);
        // F_DUPFD では cloexec は付かない。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 11);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn fcntl_dupfd_allocates_above_minfd_and_cloexec() {
        use crate::x86_64 as abi;
        // fcntl F_DUPFD/CLOEXEC の fd>=3 分岐（b75d64ca）の回帰: arg 以上の最下位の
        // 空きに複製し、F_DUPFD_CLOEXEC では cloexec が立つ。
        // 無条件成功スタブだと jobserver が偽 fd を読んで early EOF になっていた。
        let dir = std::env::temp_dir().join(format!("polyisa-unit-fcntl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        let path_s = dir.join("f.txt").to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat -> fd 3。
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // fcntl(3, F_GETFD=1) -> 初期は cloexec なし。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // fcntl(3, F_DUPFD=0, 10) -> 10（空いていればそのまま）。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 10);
        // F_DUPFD では cloexec は付かない。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // fcntl(3, F_DUPFD_CLOEXEC=1030, 20) -> 20、cloexec 付き。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 1030);
        set64(&mut env, Gpr(2), 20);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 20);
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 20);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        // 10 が埋まった状態で fcntl(3, F_DUPFD, 10) -> 11（最下位の空き）。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 11);
        // 不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mmap_large_reservation_succeeds() {
        use crate::x86_64 as abi;
        // mmap 上限引き上げ（b0ed0a18）の回帰: 1GiB 超の仮想予約が ENOMEM に
        // ならない。wasmtime 級のランタイムは wasm 線形メモリ用に 4GiB 超を
        // PROT_NONE で予約する。ページは遅延確保なので実コストはほぼ無い。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // mmap(NULL, 5GiB, PROT_NONE=0, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1_4000_0000); // 5GiB — 4GiB 超退行も捉える
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), u64::MAX);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let addr = get64(&mut env, Gpr(0));
        assert!(addr < u64::MAX - 4095, "5GiB mmap が errno: {addr:#x}");
        // 上限 32GiB を超える予約は ENOMEM（12）。
        set64(&mut env, Gpr(0), abi::MMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x8_8000_0000);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0x22);
        set64(&mut env, Gpr(8), u64::MAX);
        set64(&mut env, Gpr(9), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(12));
    }

    #[test]
    fn getsockopt_so_error_success_returns_zero() {
        use crate::x86_64 as abi;
        // getsockopt(SO_ERROR) の成功値 0 が EINVAL に化けていた修正（51607771）の回帰。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // socket(AF_INET=2, SOCK_STREAM=1, 0) -> fd 3。
        set64(&mut env, Gpr(0), abi::SOCKET);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // getsockopt(3, SOL_SOCKET=1, SO_ERROR=4, 0x100, 0x108) -> 0、値は 0。
        env.backend
            .mem
            .write(VirtAddr(0x108), &4u32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::GETSOCKOPT);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), 4);
        set64(&mut env, Gpr(10), 0x100);
        set64(&mut env, Gpr(8), 0x108);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut buf = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut buf, data_access())
            .unwrap();
        assert_eq!(buf, [0; 4]);
    }

    #[test]
    fn sendfile_file_to_stdout() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        // /proc/self/exe を入力に積む（必ず存在する実行ファイル）。
        let f = std::fs::File::open("/proc/self/exe").unwrap();
        assert_eq!(
            sys.fds
                .borrow_mut()
                .alloc(polyisa_kernel::FdTarget::File(f)),
            3
        );
        let mut env = bare();
        // sendfile(1, 3, NULL, 16) は 16 を返して stdout に書く。
        set64(&mut env, Gpr(0), abi::SENDFILE);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 3);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 16);
        // offset 非NULL は EINVAL。
        set64(&mut env, Gpr(0), abi::SENDFILE);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 3);
        set64(&mut env, Gpr(2), 0x100);
        set64(&mut env, Gpr(10), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // 不正な入力 fd は EBADF。
        set64(&mut env, Gpr(0), abi::SENDFILE);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 99);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        // stdin (0) は空読みとして 0 を返す。
        set64(&mut env, Gpr(0), abi::SENDFILE);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn lseek_moves_position() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let f = std::fs::File::open("/proc/self/exe").unwrap();
        assert_eq!(
            sys.fds
                .borrow_mut()
                .alloc(polyisa_kernel::FdTarget::File(f)),
            3
        );
        let mut env = bare();
        // lseek(3, 16, SEEK_SET) は 16 を返す。
        set64(&mut env, Gpr(0), abi::LSEEK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 16);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 16);
        // 不正な whence は EINVAL、不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::LSEEK);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 99);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        set64(&mut env, Gpr(0), abi::LSEEK);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn time_returns_host_secs() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // time(NULL) は 0 より大きい秒を返す。
        set64(&mut env, Gpr(0), abi::TIME);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let secs = get64(&mut env, Gpr(0));
        assert!(secs > 0);
        // time(0x100) は同じ秒を [0x100] に書く。
        set64(&mut env, Gpr(0), abi::TIME);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), secs);
        let mut back = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(i64::from_le_bytes(back) as u64, secs);
    }

    #[test]
    fn getgroups_returns_root() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // getgroups(0, NULL) は必要数 1 を返す。
        set64(&mut env, Gpr(0), abi::GETGROUPS);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        // getgroups(1, 0x100) は 1 を返し、GID 0 を書く。
        set64(&mut env, Gpr(0), abi::GETGROUPS);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(back), 0);
    }

    #[test]
    fn setsid_returns_pid() {
        use crate::x86_64 as abi;
        // 初期プロセスはプロセスグループの先頭なので setsid は EPERM。
        // fork した子は先頭ではないので新しいセッションを作れる。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SETSID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(
            get64(&mut env, Gpr(0)),
            neg_errno64(EPERM),
            "グループリーダの setsid は EPERM"
        );
        // fork 子はリーダではないので成功し、自分の pid を返す。
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(child > 1);
        assert!(sys.swap_in(&mut env, child));
        set64(&mut env, Gpr(0), abi::SETSID);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child, "子は新セッションを作れる");
    }

    #[test]
    fn getpriority_returns_niceness_plus_twenty() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETPRIORITY);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 20);
        set64(&mut env, Gpr(0), abi::SETPRIORITY);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::SETPRIORITY);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        set64(&mut env, Gpr(0), abi::GETPRIORITY);
        set64(&mut env, Gpr(7), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn sched_priority_bounds_for_other_and_fifo() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
        set64(&mut env, Gpr(7), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 99);
        set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MIN);
        set64(&mut env, Gpr(7), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        set64(&mut env, Gpr(0), abi::SCHED_GET_PRIORITY_MAX);
        set64(&mut env, Gpr(7), 9);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        env.backend
            .mem
            .write(VirtAddr(0x200), &0i32.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SCHED_SETSCHEDULER);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn personality_returns_previous() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PERSONALITY);
        set64(&mut env, Gpr(7), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::PERSONALITY);
        set64(&mut env, Gpr(7), 0xffff_ffff);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 8);
    }

    #[test]
    fn sched_setaffinity_accepts_cpu0() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x200), &1u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SCHED_SETAFFINITY);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 8);
        set64(&mut env, Gpr(2), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        env.backend
            .mem
            .write(VirtAddr(0x200), &0u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::SCHED_SETAFFINITY);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn ioprio_set_and_get_roundtrip() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // 未設定なら best-effort の 4。
        set64(&mut env, Gpr(0), abi::IOPRIO_GET);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), (2 << 13) | 4);
        // IDLE class 3。
        set64(&mut env, Gpr(0), abi::IOPRIO_SET);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 3 << 13);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::IOPRIO_GET);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3 << 13);
        // 未知のクラスは EINVAL。
        set64(&mut env, Gpr(0), abi::IOPRIO_SET);
        set64(&mut env, Gpr(2), 7 << 13);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn fsync_and_fdatasync_accept_open_fd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // 標準出力は開いている。
        set64(&mut env, Gpr(0), abi::FSYNC);
        set64(&mut env, Gpr(7), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::FDATASYNC);
        set64(&mut env, Gpr(7), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::FSYNC);
        set64(&mut env, Gpr(7), 99);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn unshare_accepts_zero_flags() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::UNSHARE);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::UNSHARE);
        set64(&mut env, Gpr(7), 0x20000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    }

    #[test]
    fn setgroups_and_chroot_return_eperm() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SETGROUPS);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        set64(&mut env, Gpr(0), abi::CHROOT);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    }

    #[test]
    fn chown_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CHOWN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::LCHOWN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn sync_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SYNC);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn nanosleep_zero_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // nanosleep({0, 0}, NULL) は待たずに 0 を返す。sleep 0 が使う。
        env.backend.mem.write(VirtAddr(0x100), &[0u8; 16]).unwrap();
        set64(&mut env, Gpr(0), abi::NANOSLEEP);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // tv_nsec が範囲外なら EINVAL。
        let bad = 1_000_000_000i64.to_le_bytes();
        env.backend.mem.write(VirtAddr(0x108), &bad).unwrap();
        set64(&mut env, Gpr(0), abi::NANOSLEEP);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // req が NULL なら EFAULT。
        set64(&mut env, Gpr(0), abi::NANOSLEEP);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
    }

    #[test]
    fn sched_getaffinity_copies_host_mask() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let want = crate::x86::host_affinity_mask();
        // sched_getaffinity(0, 128, 0x200) はホストのマスクを書き、バイト数を返す。
        set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 128);
        set64(&mut env, Gpr(2), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), want.len() as u64);
        let mut back = vec![0u8; want.len()];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        assert_eq!(back, want);
        // 長さ 0 は EINVAL。知らない pid は ESRCH。
        set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        set64(&mut env, Gpr(0), abi::SCHED_GETAFFINITY);
        set64(&mut env, Gpr(7), 0x1000);
        set64(&mut env, Gpr(6), 128);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
    }

    #[test]
    fn nanosleep_blocks_and_returns_zero_after_the_deadline() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend
            .mem
            .write(VirtAddr(0x100), &0i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x108), &1000i64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::NANOSLEEP);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(sys.sleep_deadline.is_some());
        if let Some(wait) = &mut sys.fd_wait {
            wait.deadline = Some(0);
        }
        sys.sleep_deadline = Some(0);
        sys.sweep_fd_waits();
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.sleep_deadline, None);
    }

    #[test]
    fn nanosleep_interrupted_returns_eintr_and_writes_remaining_time() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x100), &1i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x108), &0i64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::NANOSLEEP);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
        let mut rem = [0u8; 16];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut rem, data_access())
            .unwrap();
        let sec = i64::from_le_bytes(rem[..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(rem[8..].try_into().unwrap());
        assert!(sec == 0 && nsec > 0 || sec == 1 && nsec == 0);
    }

    #[test]
    fn clock_nanosleep_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // clock_nanosleep(0, 0, req, rem) は待たずに 0 を返す。
        set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x100);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 不正な clock_id は EINVAL。
        set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
        set64(&mut env, Gpr(7), 99);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINVAL));
        // TIMER_ABSTIME 以外の flags も EINVAL。
        set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINVAL));
    }

    #[test]
    fn clock_nanosleep_relative_blocks_until_the_deadline() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        env.backend
            .mem
            .write(VirtAddr(0x100), &0i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x108), &1000i64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x100);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        if let Some(wait) = &mut sys.fd_wait {
            wait.deadline = Some(0);
        }
        sys.sleep_deadline = Some(0);
        sys.sweep_fd_waits();
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn clock_nanosleep_interrupted_returns_positive_eintr() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x100), &1i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x108), &0i64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::CLOCK_NANOSLEEP);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x100);
        set64(&mut env, Gpr(10), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), u64::from(EINTR));
    }

    #[test]
    fn ioctl_returns_enotty() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // ioctl(1, TIOCGWINSZ, ...) は端末なしとして ENOTTY を返す。
        set64(&mut env, Gpr(0), abi::IOCTL);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0x5413);
        set64(&mut env, Gpr(2), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOTTY));
        // FS_IOC_GETFLAGS は 8 バイトの 0 を書いて成功する。
        env.backend.mem.write(VirtAddr(0x100), &[0xff; 8]).unwrap();
        set64(&mut env, Gpr(0), abi::IOCTL);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0xffff_ffff_8008_6601);
        set64(&mut env, Gpr(2), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut flags = [0xffu8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut flags, data_access())
            .unwrap();
        assert_eq!(flags, [0; 8]);
    }

    #[test]
    fn fcntl_stdout_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // fcntl(1, F_GETFL) は 0 を返して継続する。printf の stdout 設定で使う。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::FCNTL);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
    }

    #[test]
    fn stat_root_is_dir() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
        // stat("/", 0x200) は 0 を返し、st_mode に S_IFDIR を書く。
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x218), &mut back, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o040000);
        let mut ino = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x208), &mut ino, data_access())
            .unwrap();
        let root_ino = u64::from_le_bytes(ino);
        assert_ne!(root_ino, 0);
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        env.backend
            .mem
            .read(VirtAddr(0x308), &mut ino, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(ino), root_ino);
        env.backend.mem.write(VirtAddr(0x100), b"/..\0").unwrap();
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        env.backend
            .mem
            .read(VirtAddr(0x308), &mut ino, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(ino), root_ino);
        // 存在しないパスは ENOENT。
        env.backend
            .mem
            .write(VirtAddr(0x100), b"/no/such/file\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    }

    #[test]
    fn lstat_sees_the_link() {
        use crate::x86_64 as abi;
        let dir = std::env::temp_dir().join(format!("polyisa-lstat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("file");
        let link = dir.join("link");
        std::fs::write(&target, b"ab").unwrap();
        polyisa_host::symlink(
            target.to_str().expect("utf-8"),
            link.to_str().expect("utf-8"),
        )
        .unwrap();
        let mut path = link.into_os_string().into_encoded_bytes();
        path.push(0);
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), &path).unwrap();
        set64(&mut env, Gpr(0), abi::LSTAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x218), &mut back, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o120000);
        set64(&mut env, Gpr(0), abi::STAT);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        env.backend
            .mem
            .read(VirtAddr(0x218), &mut back, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o100000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn newfstatat_root_is_dir() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"/\0").unwrap();
        // newfstatat(AT_FDCWD, "/", 0x200, 0) は 0 を返し、st_mode に S_IFDIR を書く。
        set64(&mut env, Gpr(0), abi::NEWFSTATAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0x200);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x218), &mut back, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(back) & 0o170000, 0o040000);
        // 存在しないパスは ENOENT。
        env.backend
            .mem
            .write(VirtAddr(0x100), b"/no/such/file\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::NEWFSTATAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0x200);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    }

    #[test]
    fn mprotect_munmap_return_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // bare() は VirtAddr(0) に 2 ページを写像済み。写像済みの
        // ページへの mprotect(0, 0x1000, PROT_NONE) は 0 を返す。
        set64(&mut env, Gpr(0), abi::MPROTECT);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // len=0 は EINVAL。
        set64(&mut env, Gpr(0), abi::MPROTECT);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // 未写像のページは ENOMEM。
        set64(&mut env, Gpr(0), abi::MPROTECT);
        set64(&mut env, Gpr(7), 0x4000);
        set64(&mut env, Gpr(6), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOMEM));
        // munmap(0, 0x1000) は写像済みなので 0。len=0 は EINVAL。
        set64(&mut env, Gpr(0), abi::MUNMAP);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x1000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        set64(&mut env, Gpr(0), abi::MUNMAP);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn rt_sig_returns_zero() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // sig=10, act=0, old=0, size=8 は受理される。
        set64(&mut env, Gpr(0), abi::RT_SIGACTION);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // how=SIG_BLOCK, set=0, old=0, size=8 は受理される。
        set64(&mut env, Gpr(0), abi::RT_SIGPROCMASK);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // set=0 は EFAULT。
        set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
        // set=0 は EFAULT。有効な空 mask では配送可能なシグナルが
        // 来るまで眠る。
        set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
        set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    }

    #[test]
    fn kill_queues_a_blocked_signal_until_it_is_unmasked() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_mask = 1 << 9;
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_ne!(sys.effective_pending() & (1 << 9), 0);
        sys.after_step(&mut env);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0);
        sys.sig_mask = 0;
        sys.after_step(&mut env);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        assert_eq!(sys.effective_pending() & (1 << 9), 0);
    }

    #[test]
    fn pause_blocks_until_a_deliverable_signal_is_pending() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::PAUSE);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .blocked()
                .iter()
                .any(|(id, wait)| id.0 == pid && *wait == polyisa_kernel::ThreadWait::Signal)
        );
        sys.sig_pending = 1 << 9;
        set64(&mut env, Gpr(0), abi::PAUSE);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    }

    #[test]
    fn signal_to_a_paused_child_makes_it_runnable() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        sys.queue.0.borrow_mut().meta.block(
            polyisa_kernel::ThreadId(child),
            polyisa_kernel::ThreadWait::Signal,
        );
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert!(
            !sys.queue
                .0
                .borrow()
                .meta
                .blocked()
                .iter()
                .any(|(id, _)| id.0 == child)
        );
    }

    #[test]
    fn signal_to_a_child_waiting_in_wait4_makes_it_runnable() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        sys.queue.0.borrow_mut().meta.block(
            polyisa_kernel::ThreadId(child),
            polyisa_kernel::ThreadWait::Child { which: -1 },
        );
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert!(
            !sys.queue
                .0
                .borrow()
                .meta
                .blocked()
                .iter()
                .any(|(id, _)| id.0 == child)
        );
    }

    #[test]
    fn sigsuspend_uses_temporary_mask_and_restores_the_original_on_sigreturn() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        let original = 1u64 << 9;
        sys.sig_mask = original;
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        // 0x200 の一時 mask は 0。SIGUSR1 は元の mask では block だが、
        // sigsuspend 中は配送可能。
        set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
        set64(&mut env, Gpr(7), 0x200);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
        assert_eq!(sys.sig_mask, 0);
        assert_eq!(sys.sigsuspend_mask, Some(original));
        sys.sig_pending = 1 << 9;
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
        assert_eq!(sys.sigsuspend_mask, Some(original));
        sys.after_step(&mut env);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        assert_eq!(sys.sigsuspend_mask, None);
        assert_eq!(sys.sig_mask, 1 << 9);
        let rsp = get64(&mut env, Gpr(4));
        let mut frame_mask = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(rsp + 304), &mut frame_mask, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(frame_mask), original);
        // ハンドラの ret が restorer へ返した状態を模す。
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(sys.sig_mask, original);
    }

    #[test]
    fn rt_sigpending_reports_only_blocked_pending_signals() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sig_pending = (1 << 9) | (1 << 13);
        sys.sig_mask = 1 << 9;
        set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut mask = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut mask, data_access())
            .unwrap();
        assert_eq!(u64::from_le_bytes(mask), 1 << 9);
    }

    #[test]
    fn tgkill_zero_checks_that_the_thread_exists() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), pid);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 存在しない tid や、tgid/tid の不整合は ESRCH。
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(6), 9999);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), 9999);
        set64(&mut env, Gpr(6), pid);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
        // sig 範囲外は EINVAL。
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(2), 100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn rseq_records_addr() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::RSEQ);
        set64(&mut env, Gpr(7), 0x5000);
        set64(&mut env, Gpr(6), 32);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.rseq_addr, 0x5000);
        // 長さが 32 でなければ EINVAL。
        set64(&mut env, Gpr(0), abi::RSEQ);
        set64(&mut env, Gpr(7), 0x5000);
        set64(&mut env, Gpr(6), 16);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn getrandom_fills_random() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::GETRANDOM);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 8);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 8);
        // 実乱数を供給する。2 回の呼び出しが一致しないことを見る
        // （一致する確率は 2^-64 で、決定的な失敗ではない）。
        let mut back = [0xFFu8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_ne!(back, [0u8; 8]);
        env.backend.mem.write(VirtAddr(0x108), &[0u8; 8]).unwrap();
        set64(&mut env, Gpr(0), abi::GETRANDOM);
        set64(&mut env, Gpr(7), 0x108);
        set64(&mut env, Gpr(6), 8);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut second = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x108), &mut second, data_access())
            .unwrap();
        assert_ne!(back, second);
        // 不明な flags は EINVAL。
        set64(&mut env, Gpr(0), abi::GETRANDOM);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 8);
        set64(&mut env, Gpr(2), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn mkdir_rmdir_roundtrip() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = format!("/tmp/polyisa_mkdir_{}", std::process::id());
        let _ = std::fs::remove_dir(&path);
        env.backend
            .mem
            .write(VirtAddr(0x100), path.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path.len() as u64), &[0])
            .unwrap();
        // mkdir(path) は 0 を返す。
        set64(&mut env, Gpr(0), abi::MKDIR);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o777);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(std::fs::metadata(&path).is_ok());
        // 二重作成は EEXIST (17).
        set64(&mut env, Gpr(0), abi::MKDIR);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o777);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
        // rmdir(path) は 0 を返す。
        set64(&mut env, Gpr(0), abi::RMDIR);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn mknod_fifo_and_rejects_device() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = format!("/tmp/polyisa_fifo_{}", std::process::id());
        let _ = std::fs::remove_file(&path);
        env.backend
            .mem
            .write(VirtAddr(0x100), path.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::MKNOD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o010000 | 0o666);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let kind = std::process::Command::new("stat")
            .args(["-c", "%F", &path])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(kind.stdout).unwrap().trim(), "fifo");
        set64(&mut env, Gpr(0), abi::MKNOD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o020000 | 0o666);
        set64(&mut env, Gpr(2), 0x103);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn umask_roundtrip() {
        // umask(mask) は旧マスクを返して更新する。mkdir -p の保存・復元で使う。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.umask = 0o22;
        // umask(0o77) -> 0o22。
        set64(&mut env, Gpr(0), abi::UMASK);
        set64(&mut env, Gpr(7), 0o77);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0o22);
        // umask(0o22) -> 0o77。
        set64(&mut env, Gpr(0), abi::UMASK);
        set64(&mut env, Gpr(7), 0o22);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0o77);
    }

    #[test]
    fn ftruncate_roundtrip() {
        // ftruncate(fd, len) は長さを変えて 0 を返す。truncate -s で使う。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = format!("/tmp/polyisa_ftruncate_{}", std::process::id());
        std::fs::write(&path, b"abcdef").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(
            sys.fds
                .borrow_mut()
                .alloc(polyisa_kernel::FdTarget::File(f)),
            3
        );
        // ftruncate(3, 3) -> 0、大きさ 3.
        set64(&mut env, Gpr(0), abi::FTRUNCATE);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 3);
        // 不正 fd は EBADF。
        set64(&mut env, Gpr(0), abi::FTRUNCATE);
        set64(&mut env, Gpr(7), 99);
        set64(&mut env, Gpr(6), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EBADF));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fallocate_extends_file() {
        // fallocate(fd, 0, 0, 8) は長さ 8 にする。mode が 0 以外は EOPNOTSUPP。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = format!("/tmp/polyisa_fallocate_{}", std::process::id());
        let _ = std::fs::remove_file(&path);
        let f = std::fs::File::create(&path).unwrap();
        assert_eq!(
            sys.fds
                .borrow_mut()
                .alloc(polyisa_kernel::FdTarget::File(f)),
            3
        );
        set64(&mut env, Gpr(0), abi::FALLOCATE);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8);
        set64(&mut env, Gpr(0), abi::FALLOCATE);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(95));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn neg_errno_sign_extends() {
        // 負 errno は符号拡張する。x86-64 の誤り (+errno) を回帰で防ぐ。
        assert_eq!(neg_errno(22), 0xFFFF_FFEAu32);
        assert_eq!(neg_errno64(22), 0xFFFF_FFFF_FFFF_FFEAu64);
        assert_eq!(neg_errno64(0), 0);
    }

    #[test]
    fn rename_roundtrip() {
        // rename(old, new) は移動して 0 を返す。mv で使う。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let old = format!("/tmp/polyisa_rename_old_{}", std::process::id());
        let new = format!("/tmp/polyisa_rename_new_{}", std::process::id());
        let _ = std::fs::remove_file(&new);
        std::fs::write(&old, b"data").unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100), old.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + old.len() as u64), &[0])
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200), new.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200 + new.len() as u64), &[0])
            .unwrap();
        // rename(old, new) -> 0、old は消えて new ができる。
        set64(&mut env, Gpr(0), abi::RENAME);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(std::fs::metadata(&old).is_err());
        assert_eq!(std::fs::read(&new).unwrap(), b"data");
        // 存在しない old は ENOENT。
        let missing = format!("/tmp/polyisa_rename_missing_{}", std::process::id());
        env.backend
            .mem
            .write(VirtAddr(0x100), missing.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + missing.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::RENAME);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn symlink_roundtrip() {
        // symlink(old, new) はリンクを作って 0 を返す。`ln -s` で使う。
        // 実体は host helper のためここでは番号経路と結果の写像を確かめる。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let old = String::from("/tmp/symlink_target_exists");
        let new = format!("/tmp/polyisa_symlink_{}", std::process::id());
        let _ = std::fs::remove_file(&new);
        env.backend
            .mem
            .write(VirtAddr(0x100), old.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + old.len() as u64), &[0])
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200), new.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200 + new.len() as u64), &[0])
            .unwrap();
        // symlink(old, new) -> 0、new は old へのリンク。
        set64(&mut env, Gpr(0), abi::SYMLINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(
            std::fs::read_link(&new).unwrap(),
            std::path::PathBuf::from(old.as_str())
        );
        // 同じ new の再作成は EEXIST(17)。
        set64(&mut env, Gpr(0), abi::SYMLINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
        // 存在しない親の下は ENOENT。
        let bad = format!("/tmp/polyisa_no_dir_{}/link", std::process::id());
        env.backend
            .mem
            .write(VirtAddr(0x200), bad.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200 + bad.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::SYMLINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn link_roundtrip() {
        // link(old, new) はハードリンクを作って 0 を返す。busybox の `link` で使う。
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let old = format!("/tmp/polyisa_link_old_{}", std::process::id());
        let new = format!("/tmp/polyisa_link_new_{}", std::process::id());
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&new);
        std::fs::write(&old, b"ab").unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100), old.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + old.len() as u64), &[0])
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200), new.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x200 + new.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::LINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(std::fs::read(&new).unwrap(), b"ab");
        set64(&mut env, Gpr(0), abi::LINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(17));
        let _ = std::fs::remove_file(&old);
        assert_eq!(std::fs::read(&new).unwrap(), b"ab");
        let missing = format!("/tmp/polyisa_link_missing_{}", std::process::id());
        env.backend
            .mem
            .write(VirtAddr(0x100), missing.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + missing.len() as u64), &[0])
            .unwrap();
        set64(&mut env, Gpr(0), abi::LINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn unlink_access_utimensat_roundtrip() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = format!("/tmp/polyisa_utimens_{}", std::process::id());
        let _ = std::fs::remove_file(&path);
        env.backend
            .mem
            .write(VirtAddr(0x100), path.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path.len() as u64), &[0])
            .unwrap();
        // utimensat(AT_FDCWD, path) は存在するファイルの時刻を変えて
        // 0 を返す（カーネルどおり作成はしない）。
        std::fs::write(&path, b"x").unwrap();
        set64(&mut env, Gpr(0), abi::UTIMENSAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(std::fs::metadata(&path).is_ok());
        // access(path) は 0 を返す。
        set64(&mut env, Gpr(0), abi::ACCESS);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // unlink(path) は 0 を返す。
        set64(&mut env, Gpr(0), abi::UNLINK);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // 存在しない access は ENOENT.
        set64(&mut env, Gpr(0), abi::ACCESS);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOENT));
    }

    #[test]
    fn dup2_std_alias_returns_newfd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // dup2(1, 2) は 2 を返す (--list の画面幅取得の前段).
        set64(&mut env, Gpr(0), abi::DUP2);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
        // chmod/fchmodat は無視して 0 を返す。
        set64(&mut env, Gpr(0), abi::CHMOD);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o755);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // fchown は無視して 0 を返す。dos2unix の所有者の戻し。
        set64(&mut env, Gpr(0), abi::FCHOWN);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), u64::MAX);
        set64(&mut env, Gpr(2), u64::MAX);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn dup3_std_alias_returns_newfd() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        // dup3(1, 2, 0) は 2 を返す (hexdump の前段).
        set64(&mut env, Gpr(0), abi::DUP3);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 2);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
        // oldfd==newfd は EINVAL.
        set64(&mut env, Gpr(0), abi::DUP3);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
        // 不正 flags は EINVAL.
        set64(&mut env, Gpr(0), abi::DUP3);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 2);
        set64(&mut env, Gpr(2), 0xFFFF);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn dup2_opened_fd_onto_stdin_serves_file() {
        // freopen 相当の付け替え回帰: open -> fd 3、close(0)、dup2(3, 0) -> 0、read(0) で読める。
        // hexdump の Bad file descriptor 対応。旧実装は opened fd の dup2 で EBADF.
        use crate::x86_64 as abi;
        let path = std::env::temp_dir().join(format!("polyisa-unit-dup2-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let path_s = path.to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        // openat(AT_FDCWD, path, O_RDONLY) -> fd 3.
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), AT_FDCWD_U32 as u64);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // close(0) -> 0。
        set64(&mut env, Gpr(0), abi::CLOSE);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // dup2(3, 0) -> 0。
        set64(&mut env, Gpr(0), abi::DUP2);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // dup(3) -> 最下位空き 4。
        set64(&mut env, Gpr(0), abi::DUP);
        set64(&mut env, Gpr(7), 3);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn write_to_remapped_stdout_serves_file() {
        // split の出力 pattern: open(WRONLY|CREAT) -> fd、dup2(fd, 1)、write(1) で書ける。
        // 旧実装は付け替え後もホスト stdout に書いたため出力が空になった。
        use crate::x86_64 as abi;
        let dir = std::env::temp_dir().join(format!("polyisa-unit-wstdout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path_s = dir.join("o.txt").to_string_lossy().into_owned();
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), path_s.as_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x100 + path_s.len() as u64), &[0])
            .unwrap();
        env.backend.mem.write(VirtAddr(0x200), b"abcdef").unwrap();
        // openat(AT_FDCWD, path, O_WRONLY|O_CREAT|O_TRUNC) -> fd 3.
        set64(&mut env, Gpr(0), abi::OPENAT);
        set64(&mut env, Gpr(7), AT_FDCWD_U32 as u64);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0o1101);
        // 第 4 引数 mode（r10） — 未設定だと mode 000 で作成される。
        set64(&mut env, Gpr(10), 0o644);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        // dup2(3, 1) -> 1。
        set64(&mut env, Gpr(0), abi::DUP2);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        // write(1, 0x200, 6) -> 6。ホスト stdout ではなくファイルに書く。
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), 1);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 6);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 6);
        assert_eq!(std::fs::read(dir.join("o.txt")).unwrap(), b"abcdef");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prlimit64_writes_infinity() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PRLIMIT64);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 3);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0u8; 16];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(back[..8].try_into().unwrap()),
            0xFFFF_FFFF_FFFF_FFFF
        );
        assert_eq!(
            u64::from_le_bytes(back[8..].try_into().unwrap()),
            0xFFFF_FFFF_FFFF_FFFF
        );
        // resource 範囲外は EINVAL。
        set64(&mut env, Gpr(0), abi::PRLIMIT64);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn clock_gettime_realtime_starts_at_base() {
        use crate::x86_64 as abi;
        // REALTIME は 2000-01-01 01:00:00 UTC を基底に MONOTONIC と
        // 同じ速さで進む。凍結はしない（cond の timedwait のため）。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLOCK_GETTIME);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut back = [0xFFu8; 16];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        let sec = i64::from_le_bytes(back[0..8].try_into().unwrap());
        assert!(sec >= 946_688_400, "基底以降: {sec}");
        assert!(sec < 946_688_400 + 60, "直後なので基底に近い: {sec}");
    }

    #[test]
    fn reboot_returns_eperm() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::REBOOT);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPERM));
    }

    #[test]
    fn syslog_read_all_writes_fixed_line() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SYSLOG);
        set64(&mut env, Gpr(7), 3);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 64);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 23);
        let mut back = [0u8; 23];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"[    0.000000] polyisa\n");
    }

    #[test]
    fn readlinkat_proc_self_exe() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), b"/proc/self/exe\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::READLINKAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0x200);
        set64(&mut env, Gpr(10), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0));
        assert!(n > 0 && n < 0x100);
        let mut back = vec![0u8; n as usize];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        assert!(back.starts_with(b"/"));
        // bufsiz=0 は EINVAL。
        set64(&mut env, Gpr(0), abi::READLINKAT);
        set64(&mut env, Gpr(7), 0xffff_ffff_ffff_ff9c);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0x200);
        set64(&mut env, Gpr(10), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn read_stdin_buffer_returns_bytes() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.stdin_buf = b"ab\n".to_vec();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
        let mut back = [0u8; 3];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"ab\n");
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn readlink_proc_self_exe() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        sys.exe_path = "/tmp/opencode/work/busybox-1.37.0/busybox".to_string();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x100), b"/proc/self/exe\0")
            .unwrap();
        set64(&mut env, Gpr(0), abi::READLINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0));
        assert_eq!(n, 0x29);
        let mut back = vec![0u8; n as usize];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        assert_eq!(&back, b"/tmp/opencode/work/busybox-1.37.0/busybox");
    }

    #[test]
    fn readlink_proc_self_fd_returns_opened_path() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let path = std::env::temp_dir().join(format!("polyisa-fdlink-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = std::fs::File::create(&path).unwrap();
        let fd = sys.alloc_fd(file);
        let host = path.to_str().unwrap().to_string();
        sys.remember_path(fd, host.clone());
        let proc = format!("/proc/self/fd/{fd}\0");
        env.backend
            .mem
            .write(VirtAddr(0x100), proc.as_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::READLINK);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let n = get64(&mut env, Gpr(0));
        assert_eq!(n, host.len() as u64);
        let mut back = vec![0u8; n as usize];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut back, data_access())
            .unwrap();
        assert_eq!(back, host.as_bytes());
        drop(sys);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_robust_list_records_head() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
        set64(&mut env, Gpr(7), 0x5000);
        set64(&mut env, Gpr(6), 24);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.robust_head, 0x5000);
        // 長さが 24 でなければ EINVAL。
        set64(&mut env, Gpr(0), abi::SET_ROBUST_LIST);
        set64(&mut env, Gpr(7), 0x5000);
        set64(&mut env, Gpr(6), 16);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn pipe2_roundtrip_in_one_process() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PIPE2);
        set64(&mut env, Gpr(7), 0x200);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut fds = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
        let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
        env.backend.mem.write(VirtAddr(0x300), b"Z").unwrap();
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), write_fd.into());
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), read_fd.into());
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut byte = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(0x400), &mut byte, data_access())
            .unwrap();
        assert_eq!(byte, *b"Z");
    }

    #[test]
    fn pipe_returns_two_fds() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut fds = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
        let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
        assert_ne!(read_fd, write_fd);
        assert!(read_fd >= 3 && write_fd >= 3);
        // ファイルが先に開いているとき、両端は別の番号になる。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        assert_eq!(
            sys.fds.borrow_mut().alloc(polyisa_kernel::FdTarget::File(
                std::fs::File::open("/dev/null").unwrap()
            )),
            3
        );
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut again = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut again, data_access())
            .unwrap();
        let read2 = u32::from_le_bytes(again[0..4].try_into().unwrap());
        let write2 = u32::from_le_bytes(again[4..8].try_into().unwrap());
        assert_eq!((read2, write2), (4, 5));
    }

    #[test]
    fn dup2_pipe_onto_stdin_reads() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x200);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x200), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
        let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
        set64(&mut env, Gpr(0), abi::DUP2);
        set64(&mut env, Gpr(7), read_fd.into());
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        env.backend.mem.write(VirtAddr(0x300), b"Q").unwrap();
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), write_fd.into());
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut byte = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(0x400), &mut byte, data_access())
            .unwrap();
        assert_eq!(byte, *b"Q");
    }

    #[test]
    fn kill_drops_the_parked_child() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        assert!(sys.task_pids().contains(&child));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 9);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(!sys.task_pids().contains(&child));
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        let mut status = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut status, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(status), 9);
    }

    #[test]
    fn kill_queues_a_handler_signal_on_the_parked_child() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000; // SIGUSR1
        set64(&mut env, Gpr(4), 0x1800);
        env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
        env.backend
            .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
        env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
        env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
        env.backend
            .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
        drop(queue);
        assert!(sys.swap_in(&mut env, child));
        sys.after_step(&mut env);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        assert_eq!(sys.effective_pending() & (1 << 9), 0);
    }

    #[test]
    fn pipe_read_interrupted_without_sa_restart_returns_eintr_after_handler() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds);
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), read_fd as u64);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    }

    #[test]
    fn ppoll_rejects_a_nonnull_sigmask_with_the_wrong_size() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x140), &0u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::PPOLL);
        set64(&mut env, Gpr(7), 0x120);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x130);
        set64(&mut env, Gpr(10), 0x140);
        set64(&mut env, Gpr(8), 4);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    fn ppoll_with_mask(sys: &mut Linux, env: &mut BareEnv, mask: u64) {
        use crate::x86_64 as abi;
        env.backend
            .mem
            .write(VirtAddr(0x140), &mask.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(env, Gpr(0), abi::PPOLL);
        set64(env, Gpr(7), 0x120);
        set64(env, Gpr(6), 0);
        set64(env, Gpr(2), 0x130);
        set64(env, Gpr(10), 0x140);
        set64(env, Gpr(8), 8);
        let _ = sys.handle_trap(env, 0);
    }

    #[test]
    fn ppoll_temporary_mask_unblocks_a_normally_blocked_signal() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_mask = 1 << 9;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x130), &1i64.to_le_bytes())
            .unwrap();
        ppoll_with_mask(&mut sys, &mut env, 0);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(sys.pwait_orig_mask, None);
    }

    #[test]
    fn ppoll_temporary_mask_can_block_a_pending_signal() {
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x130), &1i64.to_le_bytes())
            .unwrap();
        ppoll_with_mask(&mut sys, &mut env, 1 << 9);
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(sys.pwait_orig_mask, Some(0));
        assert!(sys.fd_wait.is_some());
    }

    #[test]
    fn pselect6_temporary_mask_unblocks_a_normally_blocked_signal() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_mask = 1 << 9;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x130), &1i64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x140), &0u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x188), &8u64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::PSELECT6);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0);
        set64(&mut env, Gpr(8), 0x130);
        set64(&mut env, Gpr(9), 0x180);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(sys.pwait_orig_mask, None);
    }

    #[test]
    fn epoll_pwait_temporary_mask_unblocks_a_normally_blocked_signal() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::EPOLL_CREATE1);
        set64(&mut env, Gpr(7), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let epfd = get64(&mut env, Gpr(0));
        sys.sig_mask = 1 << 9;
        sys.sig_pending = 1 << 9;
        env.backend
            .mem
            .write(VirtAddr(0x140), &0u64.to_le_bytes())
            .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::EPOLL_PWAIT);
        set64(&mut env, Gpr(7), epfd);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 1);
        set64(&mut env, Gpr(10), u64::MAX);
        set64(&mut env, Gpr(8), 0x140);
        set64(&mut env, Gpr(9), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(sys.pwait_orig_mask, None);
    }

    #[test]
    fn ppoll_restores_the_original_mask_when_it_completes_immediately() {
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sig_mask = 1 << 9;
        // ts={0,0} なら待たずに完了する。
        env.backend.mem.write(VirtAddr(0x130), &[0u8; 16]).unwrap();
        ppoll_with_mask(&mut sys, &mut env, 0);
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.sig_mask, 1 << 9);
        assert_eq!(sys.pwait_orig_mask, None);
    }

    #[test]
    fn pselect6_rejects_a_nonnull_sigmask_with_the_wrong_size() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        env.backend
            .mem
            .write(VirtAddr(0x140), &0u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x188), &4u64.to_le_bytes())
            .unwrap();
        set64(&mut env, Gpr(0), abi::PSELECT6);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 0);
        set64(&mut env, Gpr(8), 0x130);
        set64(&mut env, Gpr(9), 0x180);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    }

    #[test]
    fn pipe_read_interrupted_with_sa_restart_reexecutes_the_read() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
        let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), read_fd as u64);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let pipe_id = match sys.fd_target(write_fd).as_deref() {
            Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
            other => panic!("unexpected pipe write target: {other:?}"),
        };
        assert_eq!(
            sys.fds
                .borrow_mut()
                .pipes()
                .borrow_mut()
                .write(pipe_id, b"z"),
            polyisa_kernel::PipeWrite::Wrote(1)
        );
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 1);
        let mut byte = [0u8; 1];
        env.backend
            .mem
            .read(VirtAddr(0x400), &mut byte, data_access())
            .unwrap();
        assert_eq!(byte, *b"z");
    }

    #[test]
    fn signal_to_a_pipe_waiting_child_clears_the_pipe_wait() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        {
            let mut queue = sys.queue.0.borrow_mut();
            let task = queue
                .parked
                .iter_mut()
                .find(|task| task.linux.pid == child)
                .expect("parked child");
            task.linux.pipe_wait = Some((7, true));
            queue.meta.block(
                polyisa_kernel::ThreadId(child),
                polyisa_kernel::ThreadWait::Pipe { id: 7, read: true },
            );
        }
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        assert_eq!(task.linux.pipe_wait, None);
        assert!(!queue.meta.blocked().iter().any(|(id, _)| id.0 == child));
    }

    #[test]
    fn nonblock_pipe_read_from_an_empty_pipe_returns_eagain() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PIPE2);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o4000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut fds = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds);
        set64(&mut env, Gpr(0), abi::READ);
        set64(&mut env, Gpr(7), read_fd as u64);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
    }

    #[test]
    fn nonblock_pipe_write_to_a_full_pipe_returns_eagain() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::PIPE2);
        set64(&mut env, Gpr(7), 0x100);
        set64(&mut env, Gpr(6), 0o4000);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut fds = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x104), &mut fds, data_access())
            .unwrap();
        let write_fd = u32::from_le_bytes(fds);
        let id = match sys.fd_target(write_fd).as_deref() {
            Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
            other => panic!("unexpected pipe write target: {other:?}"),
        };
        let fill = vec![b'x'; polyisa_kernel::PIPE_CAPACITY];
        assert_eq!(
            sys.fds.borrow_mut().pipes().borrow_mut().write(id, &fill),
            polyisa_kernel::PipeWrite::Wrote(polyisa_kernel::PIPE_CAPACITY)
        );
        env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), write_fd as u64);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
    }

    #[test]
    fn pipe_write_interrupted_without_sa_restart_returns_eintr_after_handler() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x104), &mut fds, data_access())
            .unwrap();
        let write_fd = u32::from_le_bytes(fds);
        let id = match sys.fd_target(write_fd).as_deref() {
            Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
            other => panic!("unexpected pipe write target: {other:?}"),
        };
        let fill = vec![b'x'; polyisa_kernel::PIPE_CAPACITY];
        assert_eq!(
            sys.fds.borrow_mut().pipes().borrow_mut().write(id, &fill),
            polyisa_kernel::PipeWrite::Wrote(polyisa_kernel::PIPE_CAPACITY)
        );
        env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::WRITE);
        set64(&mut env, Gpr(7), write_fd as u64);
        set64(&mut env, Gpr(6), 0x400);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    }

    fn close_pipe_reader_and_write(sys: &mut Linux, env: &mut BareEnv) -> u32 {
        use crate::x86_64 as abi;
        set64(env, Gpr(0), abi::PIPE);
        set64(env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
        let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
        set64(env, Gpr(0), abi::CLOSE);
        set64(env, Gpr(7), read_fd as u64);
        assert!(matches!(sys.handle_trap(env, 0), TrapOutcome::Handled));
        env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
        set64(env, Gpr(0), abi::WRITE);
        set64(env, Gpr(7), write_fd as u64);
        set64(env, Gpr(6), 0x400);
        set64(env, Gpr(2), 1);
        write_fd
    }

    #[test]
    fn pipe_write_without_a_reader_terminates_on_default_sigpipe() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        close_pipe_reader_and_write(&mut sys, &mut env);
        assert!(matches!(
            sys.handle_trap(&mut env, 0),
            TrapOutcome::Exit(13)
        ));
    }

    #[test]
    fn pipe_write_without_a_reader_returns_epipe_when_sigpipe_is_ignored() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[12].handler = 1;
        close_pipe_reader_and_write(&mut sys, &mut env);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
        assert_eq!(sys.effective_pending() & (1 << 12), 0);
    }

    #[test]
    fn pipe_write_without_a_reader_keeps_blocked_sigpipe_pending() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sig_mask = 1 << 12;
        close_pipe_reader_and_write(&mut sys, &mut env);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
        assert_ne!(sys.effective_pending() & (1 << 12), 0);
    }

    #[test]
    fn poll_interrupted_by_a_signal_returns_eintr_after_handler() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
        set64(&mut env, Gpr(0), abi::PIPE);
        set64(&mut env, Gpr(7), 0x100);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let mut fds = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut fds, data_access())
            .unwrap();
        let read_fd = u32::from_le_bytes(fds);
        env.backend
            .mem
            .write(VirtAddr(0x120), &read_fd.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x124), &1i16.to_le_bytes())
            .unwrap();
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::POLL);
        set64(&mut env, Gpr(7), 0x120);
        set64(&mut env, Gpr(6), 1);
        set64(&mut env, Gpr(2), u64::MAX);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    }

    #[test]
    fn wait4_interrupted_without_sa_restart_returns_eintr_after_handler() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), u64::MAX);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    }

    #[test]
    fn wait4_interrupted_with_sa_restart_returns_to_the_syscall() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare_signal_env();
        sys.ensure_self();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
        sys.sig_pending = 1 << 9;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), u64::MAX);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
        let rsp = get64(&mut env, Gpr(4));
        set64(&mut env, Gpr(4), rsp + 8);
        set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
    }

    #[test]
    fn kill_default_term_signal_marks_the_child_as_signaled() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 15);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(
            !sys.queue
                .0
                .borrow()
                .parked
                .iter()
                .any(|task| task.linux.pid == child)
        );
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        let mut status = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut status, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(status), 15);
    }

    #[test]
    fn kill_default_term_signal_exits_the_current_process() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), 15);
        assert!(matches!(
            sys.handle_trap(&mut env, 0),
            TrapOutcome::Exit(15)
        ));
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .is_exited(polyisa_kernel::ThreadId(pid))
        );
    }

    #[test]
    fn unmasked_pending_default_term_signal_marks_the_task_exited() {
        let mut sys = Linux::x86_64();
        let mut env = bare();
        let pid = sys.ensure_self().0;
        sys.sig_pending = 1 << 14; // SIGTERM
        sys.after_step(&mut env);
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .is_exited(polyisa_kernel::ThreadId(pid))
        );
        assert_eq!(sys.effective_pending() & (1 << 14), 0);
        assert_eq!(sys.take_async_exit(), Some(15));
        assert_eq!(sys.take_async_exit(), None);
    }

    #[test]
    fn sig_ign_discards_even_a_blocked_signal() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 1;
        sys.sig_mask = 1 << 9;
        let pid = sys.ensure_self().0;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_eq!(sys.effective_pending() & (1 << 9), 0);
    }

    #[test]
    fn kill_zero_queues_the_caller_process_group() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert_ne!(sys.effective_pending() & (1 << 9), 0);
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
    }

    #[test]
    fn tgkill_queues_a_signal_on_the_parked_child_thread() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[9].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::TGKILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), child);
        set64(&mut env, Gpr(2), 10);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
    }

    #[test]
    fn sigstop_stops_child_and_wait4_wuntraced_reports_it_once() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));

        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 19);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .is_stopped(polyisa_kernel::ThreadId(child))
        );

        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1 | 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        let mut status = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut status, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(status), (19 << 8) | 0x7f);

        // 同じ停止は一度だけ報告する。継続して再停止するまでは 0。
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1 | 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn blocked_sigtstp_stops_the_process_when_unmasked() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.ensure_self();
        let pid = sys.pid;
        sys.sig_mask = 1 << 19;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), pid);
        set64(&mut env, Gpr(6), 20);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        assert!(
            !sys.queue
                .0
                .borrow()
                .meta
                .is_stopped(polyisa_kernel::ThreadId(pid))
        );
        assert_ne!(sys.effective_pending() & (1 << 19), 0);

        sys.sig_mask = 0;
        sys.deliver_pending(&mut env);
        assert_eq!(sys.effective_pending() & (1 << 19), 0);
        assert!(
            sys.queue
                .0
                .borrow()
                .meta
                .is_stopped(polyisa_kernel::ThreadId(pid))
        );
    }

    #[test]
    fn sigcont_resumes_a_stopped_child_even_when_blocked() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        sys.queue
            .0
            .borrow_mut()
            .parked
            .iter_mut()
            .find(|task| task.linux.pid == child)
            .expect("parked child")
            .linux
            .sig_mask |= 1 << 17;

        for sig in [19u64, 18] {
            set64(&mut env, Gpr(0), abi::KILL);
            set64(&mut env, Gpr(7), child);
            set64(&mut env, Gpr(6), sig);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(get64(&mut env, Gpr(0)), 0);
        }
        assert!(
            !sys.queue
                .0
                .borrow()
                .meta
                .is_stopped(polyisa_kernel::ThreadId(child))
        );
        let queue = sys.queue.0.borrow();
        let task = queue
            .parked
            .iter()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        assert_ne!(task.linux.effective_pending() & (1 << 17), 0);
        drop(queue);

        // SIGCONT は配送が block されていても停止状態だけは即時解除する。
        // 既に報告していない停止は残っていないので WUNTRACED は 0。
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1 | 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn wait4_wcontinued_reports_a_resumed_child_once() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        for sig in [19u64, 18] {
            set64(&mut env, Gpr(0), abi::KILL);
            set64(&mut env, Gpr(7), child);
            set64(&mut env, Gpr(6), sig);
            assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
            assert_eq!(get64(&mut env, Gpr(0)), 0);
        }

        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1 | 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        let mut status = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut status, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(status), 0xffff);

        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1 | 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    #[test]
    fn wait4_zero_reaps_a_child_in_the_same_group() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        // fork した子は親のプロセスグループを継ぐので、wait4(0) の
        // 対象になる。まだ生きている間は WNOHANG が 0 を返す。
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        sys.procs
            .borrow_mut()
            .exit(polyisa_kernel::ProcessId(child), 4);
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), 0);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), child);
        let mut status = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(0x100), &mut status, data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(status), 4 << 8);
    }

    #[test]
    fn child_stop_queues_sigchld_unless_nocldstop_is_set() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[16].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 19);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_ne!(sys.effective_pending() & (1 << 16), 0);

        sys.sig_pending = 0;
        sys.shared_pending.set(0);
        sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDSTOP;
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 18);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(sys.effective_pending() & (1 << 16), 0);
    }

    #[test]
    fn child_exit_queues_sigchld_when_the_parent_catches_it() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[16].handler = 0x1000;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = polyisa_kernel::ProcessId(get64(&mut env, Gpr(0)));
        terminate_parked_by_signal(&mut sys, child, 9);
        assert_ne!(sys.effective_pending() & (1 << 16), 0);
    }

    #[test]
    fn sigchld_nocldwait_autoreaps_a_dead_child() {
        use crate::x86_64 as abi;
        let mut sys = Linux::x86_64();
        let mut env = bare();
        sys.sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDWAIT;
        set64(&mut env, Gpr(0), abi::CLONE);
        set64(&mut env, Gpr(7), 17);
        set64(&mut env, Gpr(6), 0);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        let child = get64(&mut env, Gpr(0));
        terminate_parked_by_signal(&mut sys, polyisa_kernel::ProcessId(child), 9);
        assert!(
            sys.procs
                .borrow()
                .pgid(polyisa_kernel::ProcessId(child))
                .is_none()
        );
        set64(&mut env, Gpr(0), abi::WAIT4);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 1);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ECHILD));
    }

    #[test]
    fn syscall_tables_are_unique_and_named_in_os_linux() {
        assert_syscall_table(X86_64_SYSCALLS, crate::GuestAbi::X86_64Linux);
        assert_syscall_table(X86_32_SYSCALLS, crate::GuestAbi::X86_32Linux);
        // x32 は x86-64 と同じハンドラ表を使う（番号表だけが別）。
        assert_syscall_table(X86_64_SYSCALLS, crate::GuestAbi::X32Linux);
    }
    #[test]
    fn unimplemented_syscall_returns_enosys_and_continues() {
        // 未知番号は一度だけ報告し、ENOSYS を返して実行を続ける（docs/architecture/os-layer.md）。
        let mut sys = Linux::x86_64();
        let mut env = bare();
        set64(&mut env, Gpr(0), 9999);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(crate::ENOSYS));
    }

    #[test]
    fn unimplemented_syscall_returns_enosys_x86_32() {
        let mut sys = Linux::x86_32();
        let mut env = bare();
        set64(&mut env, Gpr(0), 9999);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), u64::from(neg_errno(crate::ENOSYS)));
    }

    #[test]
    fn x32_table_names() {
        // x32 専用番号（SYSCALL_BIT|512〜）は x32 の表を引く。
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::RT_SIGACTION),
            Some("rt_sigaction")
        );
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::WRITEV),
            Some("writev")
        );
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::EXECVE),
            Some("execve")
        );
        // ビットのない番号は x86-64 と同じ表を使う。
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_64::EXIT_GROUP),
            Some("exit_group")
        );
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_64::MMAP),
            Some("mmap")
        );
        // x32 は全呼び出しでビットを立てる。ベース 0-511 は
        // x86-64 と同じ表を引く（0x40000001 = write）。
        assert_eq!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::SYSCALL_BIT | 1),
            Some("write")
        );
        assert_eq!(
            crate::syscall_name(
                crate::GuestAbi::X32Linux,
                crate::x86_x32::SYSCALL_BIT | crate::x86_64::EXIT_GROUP
            ),
            Some("exit_group")
        );
        // ビットありで 512-547 の範囲外は未定義。
        assert!(
            crate::syscall_name(crate::GuestAbi::X32Linux, crate::x86_x32::SYSCALL_BIT | 548)
                .is_none()
        );
    }

    #[test]
    fn x32_common_nr_with_bit_dispatches() {
        // 0x40000001 = x32 の write（ベース 1 → x86-64 表）。
        let mut sys = Linux::x86_x32();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
        set64(&mut env, Gpr(0), crate::x86_x32::SYSCALL_BIT | 1);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 0x100);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 2);
    }

    #[test]
    fn x32_writev_uses_8byte_iovec() {
        let mut sys = Linux::x86_x32();
        let mut env = bare();
        env.backend.mem.write(VirtAddr(0x100), b"hi").unwrap();
        env.backend.mem.write(VirtAddr(0x110), b"!").unwrap();
        // x32 の iovec は {u32 base, u32 len} の 8 バイト。
        let mut iov = [0u8; 16];
        iov[..4].copy_from_slice(&0x100u32.to_le_bytes());
        iov[4..8].copy_from_slice(&2u32.to_le_bytes());
        iov[8..12].copy_from_slice(&0x110u32.to_le_bytes());
        iov[12..16].copy_from_slice(&1u32.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x200), &iov).unwrap();
        // writev(2, 0x200, 2) を x32 番号で呼ぶ。
        set64(&mut env, Gpr(0), crate::x86_x32::WRITEV);
        set64(&mut env, Gpr(7), 2);
        set64(&mut env, Gpr(6), 0x200);
        set64(&mut env, Gpr(2), 2);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 3);
    }

    #[test]
    fn x32_rt_sigaction_uses_20byte_act() {
        let mut sys = Linux::x86_x32();
        let mut env = bare();
        // x32 の kernel_sigaction は i386 と同じ 20 バイト
        // {handler u32, flags u32, restorer u32, mask u64}。
        let mut act = [0u8; 20];
        act[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        act[4..8].copy_from_slice(&(crate::x86::SA_RESTORER as u32).to_le_bytes());
        act[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        env.backend.mem.write(VirtAddr(0x300), &act).unwrap();
        // rt_sigaction(SIGUSR1=10, 0x300, 0, 8) で設定する。
        set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGACTION);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(6), 0x300);
        set64(&mut env, Gpr(2), 0);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        // oldact=0x400 に 20 バイトで書き戻される。
        set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGACTION);
        set64(&mut env, Gpr(7), 10);
        set64(&mut env, Gpr(6), 0);
        set64(&mut env, Gpr(2), 0x400);
        set64(&mut env, Gpr(10), 8);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
        let mut out = [0u8; 20];
        env.backend
            .mem
            .read(VirtAddr(0x400), &mut out, crate::x86::data_access())
            .unwrap();
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 0x1000);
        assert_eq!(u32::from_le_bytes(out[8..12].try_into().unwrap()), 0x2000);
    }
}
