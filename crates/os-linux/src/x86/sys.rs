// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の syscall 処理全体。ゲスト状態機械とプロセス/スケジューラ統合を
//! `kernel` の抽象の上に組み立て、`cli` の `run` ループから SYSCALL/INT 0x80
//! トラップを委譲される。

use super::{
    AT_FDCWD_U32, SysCtx, eip_of, get64, neg_errno, neg_errno64, resolve_guest_path, set64,
};
use crate::{TrapHandler, TrapOutcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_sem::Backend;

mod fd_cntl;
mod fd_io;
mod fs;
mod ipc_futex_time;
mod mmap_mem;
mod net;
mod proc_exec;
mod sched_wait;
mod signal;

use fd_cntl::*;
use fd_io::*;
use fs::*;
use ipc_futex_time::*;
use mmap_mem::*;
use net::*;
use proc_exec::*;
use signal::*;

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

    /// 単調時計の今（ナノ秒。fd 待ち専用。初使用の時点を起点）。
    fn mono_ns(&self) -> u64 {
        self.wait_start
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos() as u64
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

    fn advance_past_syscall(&self, env: &mut BareEnv) {
        let eip = eip_of(env);
        env.backend
            .set(polyisa_guest_x86::sem::eip_ref(), eip.wrapping_add(2));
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
mod tests;
