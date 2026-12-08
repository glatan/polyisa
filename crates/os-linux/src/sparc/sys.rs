// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC Linux の syscall 処理とウィンドウの退避・復元。
//!
//! 番号は %g1、引数は %o0–%o5、戻り値は %o0。失敗は
//! キャリー flag を立て %o0 に正の errno を入れる。発行点は
//! sparc32 が `ta 0x10`（tt=0x90）、sparc64 が `ta 0x6d`
//! （tt=0x16d）。`ta 3`（tt=0x83 / V9 0x103）は flushw。
//! sem が上げるウィンドウトラップ（V8 の 0x05/0x06、V9 の
//! spill 0x80–0x9f・fill 0xc0–0xdf）は、カーネルと同じく
//! 窓の l0–i7 をその窓の %o6（%sp）が指す退避域（V9 は +2047
//! の BIAS 付き）へ書き出す・読み戻すことで再現し、PC は
//! 進めずに save/restore を再実行させる。
//! 見える %o0–%o5・%g1 の物理位置は CWP と `nwindows`・
//! `word64` パラメータから sem と同じ式で求める。
//!
//! `--root` 未指定時はホストのファイルへ直接アクセスする。
//! ここではホストのファイルに直接触る。信頼できないゲストバイナリには
//! 使わないこと。fork/clone/execve/パイプは未対応（ENOSYS）。
// Ref: SRC-LINUX (7.3), SPEC-SPARC-V8 (Version 8), SPEC-SPARC-V9.

use polyisa_engine::bare::BareEnv;
use polyisa_guest_sparc::{CpuState, sem};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend as _, StateRef, W64};

use crate::{TrapHandler, TrapOutcome, sparc};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
mod windows;

/// SPARC の write が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct SparcIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// SPARC Linux の syscall 状態機械。%g1=番号、%o0–%o5=引数。
pub struct Linux {
    /// 標準入出力の capture。テストが読む。
    pub io: SparcIo,
    /// 開いたファイルの表（ゲスト fd 3 以降）。
    fds: polyisa_kernel::FdTable,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// mmap の次に置く場所。末尾から伸ばす。
    mmap_next: u64,
    umask: u32,
    /// ホストから見たプロセス識別子。getpid/gettid が返す。
    pid: u64,
    /// ゲストの作業ディレクトリ。空はホストの作業ディレクトリ。
    cwd: String,
    /// ゲストの実行ファイルのホストパス。/proc/self/exe の readlink 用。
    pub exe_path: String,
    /// 報告済みの未実装番号（一度だけ出す）。
    reported: Vec<u64>,
    /// 標準入力へ供給するバイト。
    pub stdin_buf: Vec<u8>,
    stdin_pos: usize,
    /// MONOTONIC 時計の起点。
    mono_start: Option<std::time::Instant>,
    /// fd 待ちの時計起点。初回の待ちで立ち上げ、呼び出し間で共有。
    wait_start: Option<std::time::Instant>,
    /// ディレクトリ fd の getdents 位置（エントリの通し番号）。
    dir_pos: std::collections::HashMap<u32, usize>,
    /// ユーザスタックの上端。窓退避・復帰でのフォルトを
    /// 写像の伸長で処理するために実行ループが設定する。
    /// 0 は未設定（伸長しない）。
    pub stack_top: u64,
    /// スタック成長の下限。
    pub stack_limit: u64,
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

impl Linux {
    /// SPARC Linux の状態機械を作る。データはビッグエンディアン。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: SparcIo::default(),
            fds: polyisa_kernel::FdTable::default(),
            heap_end: 0,
            mmap_next: 0x7000_0000,
            umask: 0o22,
            pid: 0,
            cwd: String::new(),
            exe_path: String::new(),
            reported: Vec::new(),
            stdin_buf: Vec::new(),
            stdin_pos: 0,
            mono_start: None,
            wait_start: None,
            dir_pos: std::collections::HashMap::new(),
            stack_top: 0,
            stack_limit: 0,
        }
    }

    fn pid(&mut self) -> u64 {
        if self.pid == 0 {
            self.pid = 1;
        }
        self.pid
    }

    /// 引数 `i`（0 起算）を取り出す。0–5 は %o0–%o5。
    /// 6 以降（スタック引数）は扱う syscall がないので 0 とする。
    /// 32 ビットモデルでは下位 32 ビットだけが意味を持つ。
    // Ref: SRC-LINUX (7.3) — syscall(2) の sparc 規約。
    fn arg(&mut self, env: &mut BareEnv, i: usize) -> u64 {
        if i >= 6 {
            return 0;
        }
        let v = reg(env, 8 + i as u8);
        if is_v9(env) { v } else { v & 0xffff_ffff }
    }

    /// 64 ビット引数を取り出す。sparc64 はそのまま 1 語。
    /// sparc32 は連続した 2 レジスタに上位語から入る
    /// （偶数レジスタへのそろえは行わない。pread64 の
    /// poshi/poslo は o3/o4 に入る）。
    // Ref: SRC-LINUX (7.3) — arch/sparc/kernel/sys_sparc32.c.
    fn arg64(&mut self, env: &mut BareEnv, idx: usize) -> u64 {
        if is_v9(env) {
            return self.arg(env, idx);
        }
        (self.arg(env, idx) << 32) | self.arg(env, idx + 1)
    }

    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: Endian::Be,
            align: Align::Unaligned,
            kind,
        }
    }

    /// ポインタ幅の語をメモリから読む（失敗は 0）。未写像なら
    /// スタック成長窓の内側に限って写像を伸ばしてもう一度試す。
    fn mem_u(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let ws = wsize(env) as usize;
        let mut b = [0u8; 8];
        let acc = self.acc(AccessKind::DataRead);
        if env
            .backend
            .mem
            .read(VirtAddr(addr), &mut b[..ws], acc)
            .is_err()
            && !(self.grow_stack(env, addr, ws as u64)
                && env
                    .backend
                    .mem
                    .read(VirtAddr(addr), &mut b[..ws], acc)
                    .is_ok())
        {
            return 0;
        }
        if ws == 8 {
            u64::from_be_bytes(b)
        } else {
            u64::from(u32::from_be_bytes(b[..4].try_into().unwrap()))
        }
    }

    /// ポインタ幅の語をメモリに書く。未写像ならスタック成長窓の
    /// 内側に限って写像を伸ばしてもう一度試す（カーネルの
    /// copy_to_user と同じくフォルト駆動で伸びる想定）。
    fn put_u(&mut self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        let ws = wsize(env);
        let b = if ws == 8 {
            v.to_be_bytes().to_vec()
        } else {
            (v as u32).to_be_bytes().to_vec()
        };
        self.put_bytes(env, addr, &b)
    }

    /// 32 ビット値を書く。
    fn put32(&mut self, env: &mut BareEnv, addr: u64, v: u32) -> bool {
        self.put_bytes(env, addr, &v.to_be_bytes())
    }

    /// 64 ビット値を書く。
    fn put64(&mut self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        self.put_bytes(env, addr, &v.to_be_bytes())
    }

    /// 16 ビット値を書く。
    fn put16(&mut self, env: &mut BareEnv, addr: u64, v: u16) -> bool {
        self.put_bytes(env, addr, &v.to_be_bytes())
    }

    /// `put_u`/`put32`/`put64`/`put16` の共通部。
    fn put_bytes(&mut self, env: &mut BareEnv, addr: u64, data: &[u8]) -> bool {
        if env.backend.mem.write(VirtAddr(addr), data).is_ok() {
            return true;
        }
        self.grow_stack(env, addr, data.len() as u64)
            && env.backend.mem.write(VirtAddr(addr), data).is_ok()
    }

    /// C 文字列を読む。上限 4096。
    fn read_cstr(&mut self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u32> {
        let mut out = Vec::new();
        let acc = self.acc(AccessKind::DataRead);
        for a in (addr..).take(4096) {
            let mut b = [0u8; 1];
            if env.backend.mem.read(VirtAddr(a), &mut b, acc).is_err()
                && !(self.grow_stack(env, a, 1)
                    && env.backend.mem.read(VirtAddr(a), &mut b, acc).is_ok())
            {
                return Err(sparc::errno::EFAULT);
            }
            if b[0] == 0 {
                return Ok(out);
            }
            out.push(b[0]);
        }
        Err(sparc::errno::ENAMETOOLONG)
    }

    fn read_bytes(&mut self, env: &mut BareEnv, addr: u64, len: usize) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u8; len.min(1 << 20)];
        if buf.is_empty() {
            return Ok(buf);
        }
        let acc = self.acc(AccessKind::DataRead);
        if env.backend.mem.read(VirtAddr(addr), &mut buf, acc).is_err()
            && !(self.grow_stack(env, addr, buf.len() as u64)
                && env.backend.mem.read(VirtAddr(addr), &mut buf, acc).is_ok())
        {
            return Err(sparc::errno::EFAULT);
        }
        Ok(buf)
    }

    fn write_bytes(&mut self, env: &mut BareEnv, addr: u64, data: &[u8]) -> Result<(), u32> {
        if env.backend.mem.write(VirtAddr(addr), data).is_ok() {
            return Ok(());
        }
        if self.grow_stack(env, addr, data.len() as u64)
            && env.backend.mem.write(VirtAddr(addr), data).is_ok()
        {
            return Ok(());
        }
        Err(sparc::errno::EFAULT)
    }

    /// ゲストのパスをホストのパスへ（相対は cwd から）。
    fn host_path(&self, guest: &[u8]) -> String {
        let path = String::from_utf8_lossy(guest).into_owned();
        if path.starts_with('/') || self.cwd.is_empty() {
            path
        } else {
            format!("{}/{}", self.cwd.trim_end_matches('/'), path)
        }
    }

    /// ソケット系 syscall を `sock` 正準層へ委譲する（socketcall
    /// 副番号の展開を含む）。errno は SunOS 系の独自値へ写し、
    /// SO_* も独自系。ポインタ幅は v8=4・v9=8。待ち要求は
    /// 単一スレッド消化で進め、進行不能はデッドロックとして報告。
    fn sock_call(&mut self, env: &mut BareEnv, n: u64, args: &[u64; 6]) -> Disp {
        let Some(name) = sparc::name(n) else {
            return fail_ret(sparc::errno::ENOSYS);
        };
        let mut abi = crate::sock::SockAbi::generic(if is_v9(env) { 8 } else { 4 }, Endian::Be);
        abi.errno = |e| host_errno(e as i32);
        abi.so_to_host = crate::sock::so_odd_to_host;
        abi.sock_nonblock = u64::from(sparc::oflag::NONBLOCK);
        abi.sock_cloexec = u64::from(sparc::oflag::CLOEXEC);
        let map = crate::sock::unix_path_map("", &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, args, &map, 0, &mono) {
            Some(Ok(v)) => ok_ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("sparc: deadlock in fd wait");
                }
                fail_ret((abi.errno)(e))
            }
            None => fail_ret(sparc::errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall を `wait` 正準層へ委譲する。errno は
    /// SunOS 系の独自値へ写し、ポインタ/時刻幅は v8=4・v9=8。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    fn wait_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 6]) -> Disp {
        let w = if is_v9(env) { 8 } else { 4 };
        let mut abi = crate::wait::WaitAbi::generic(w, w, Endian::Be);
        abi.errno = |e| host_errno(e as i32);
        abi.nonblock = u64::from(sparc::oflag::NONBLOCK);
        abi.cloexec = u64::from(sparc::oflag::CLOEXEC);
        abi.epoll_ev_size = 16; // sparc は u64 を 8 バイト整列（EPOLL_PACKED なし）
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, args, 0, &mono) {
            Some(Ok(v)) => ok_ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("sparc: deadlock in fd wait");
                }
                fail_ret((abi.errno)(e))
            }
            None => fail_ret(sparc::errno::ENOSYS),
        }
    }
}

/// syscall トレースのスイッチ。
fn trace() -> bool {
    std::env::var_os("POLYISA_SPARC_SYSCALLS").is_some()
}

/// `word64` パラメータ。V9（sparc64）なら真。
fn is_v9(env: &mut BareEnv) -> bool {
    env.backend.param::<polyisa_guest_sparc::Word64Param>()
}

/// `nwindows` パラメータ（既定 8）。
fn nwindows(env: &mut BareEnv) -> u64 {
    u64::from(env.backend.param::<polyisa_guest_sparc::NwindowsParam>())
}

/// ポインタ幅の語のバイト数。
fn wsize(env: &mut BareEnv) -> u64 {
    if is_v9(env) { 8 } else { 4 }
}

/// 物理レジスタスロットを指す。
fn gpr_ref(i: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, g) + i * 8)
}

/// 物理スロットを読む。
fn slot(env: &mut BareEnv, i: usize) -> u64 {
    env.backend.get(gpr_ref(i))
}

/// 物理スロットに書く。
fn set_slot(env: &mut BareEnv, i: usize, v: u64) {
    env.backend.set(gpr_ref(i), v);
}

/// カレント窓の物理番号。V8 は cwp そのまま、V9 は反転した
/// `(nw - cwp mod nw) mod nw` が基底になる（sem::phys_index と同じ式）。
fn cur_win(env: &mut BareEnv) -> u64 {
    let cwp = env.backend.get(sem::cwp_ref());
    let nw = nwindows(env);
    if is_v9(env) {
        (nw - cwp % nw) % nw
    } else {
        cwp
    }
}

/// 見えるレジスタ番号を物理スロット番号へ（sem::phys_index と同じ式）。
fn phys(env: &mut BareEnv, r: u8) -> usize {
    if r < 8 {
        return usize::from(r);
    }
    let nw = nwindows(env);
    let base = cur_win(env) * 16;
    8 + ((base + u64::from(r - 8)) % (nw * 16)) as usize
}

/// 窓 `w`（物理番号）のブロック内オフセット `off` のスロット番号。
/// 1 ブロック 16 本はその窓の out（+0..+7）と local（+8..+15）で、
/// in（+16..+23）は次の窓の out と別名なので `nw*16` で折り返す。
fn win_slot(env: &mut BareEnv, w: u64, off: u64) -> usize {
    let nw = nwindows(env);
    8 + ((w * 16 + off) % (nw * 16)) as usize
}

/// 見えるレジスタ `r`（0–31）を読む。
fn reg(env: &mut BareEnv, r: u8) -> u64 {
    if r == 0 {
        return 0;
    }
    let i = phys(env, r);
    slot(env, i)
}

/// 見えるレジスタ `r`（0–31）に書く。%g0 への書き込みは捨てる。
fn set_reg(env: &mut BareEnv, r: u8, v: u64) {
    if r != 0 {
        let v = if is_v9(env) { v } else { v & 0xffff_ffff };
        let i = phys(env, r);
        set_slot(env, i, v);
    }
}

/// キャリー flag を立てる・倒す。V8 は PSR.C（bit 20）、
/// V9 は %ccr の icc.c（bit 0）。
fn set_carry(env: &mut BareEnv, on: bool) {
    if is_v9(env) {
        // カーネルは icc.c（bit0）と xcc.c（bit4）の両方を更新する。
        // Ref: SRC-LINUX (7.3) — arch/sparc/kernel/syscalls.S.
        let c = env.backend.get(sem::ccr_ref());
        env.backend
            .set(sem::ccr_ref(), if on { c | 0x11 } else { c & !0x11 });
    } else {
        let p = env.backend.get(sem::psr_ref());
        env.backend.set(
            sem::psr_ref(),
            if on { p | (1 << 20) } else { p & !(1 << 20) },
        );
    }
}

/// pc を npc に、npc を +4 に進める（処理済みトラップの復帰）。
/// ウィンドウの退避・復元では呼ばない（save/restore を再実行する）。
fn next_insn(env: &mut BareEnv) {
    let mask = if is_v9(env) { u64::MAX } else { 0xffff_ffff };
    let npc = env.backend.get(sem::npc_ref());
    env.backend.set(sem::pc_ref(), npc & mask);
    env.backend.set(sem::npc_ref(), npc.wrapping_add(4) & mask);
}

/// 戻り値が -errno か（内部表現）。
fn is_err_r(v: u64) -> bool {
    (v as i64) < 0 && (v as i64) > -4096
}

/// 成功の戻り値。
fn ret(v: u64) -> u64 {
    v
}

/// 失敗（内部表現は -errno。コミット時に正の errno へ戻す）。
fn fail(errno: u32) -> u64 {
    (u64::from(errno)).wrapping_neg()
}

/// ホスト errno を sparc errno（SunOS 系の独自番号）に写して失敗を返す。
fn fail_host(e: i32) -> u64 {
    fail(host_errno(e))
}

/// ホスト（asm-generic）の errno を sparc の番号へ写す。
/// 34 までは同じ値で、35 以降のよく出るものだけ写す。
fn host_errno(e: i32) -> u32 {
    use sparc::errno as E;
    let Ok(v) = u32::try_from(e) else {
        return E::EIO;
    };
    match v {
        0..=34 => v,
        35 => E::EDEADLK,
        36 => E::ENAMETOOLONG,
        38 => E::ENOSYS,
        39 => E::ENOTEMPTY,
        40 => E::ELOOP,
        42 => E::ENOMSG,
        43 => E::EIDRM,
        60 => E::ENOSTR,
        61 => E::ENODATA,
        62 => E::ETIME,
        63 => E::ENOSR,
        67 => E::ENOLINK,
        71 => E::EPROTO,
        72 => E::EMULTIHOP,
        74 => E::EBADMSG,
        75 => E::EOVERFLOW,
        84 => E::EILSEQ,
        87 => E::EUSERS,
        88 => E::ENOTSOCK,
        89 => E::EDESTADDRREQ,
        90 => E::EMSGSIZE,
        91 => E::EPROTOTYPE,
        92 => E::ENOPROTOOPT,
        93 => E::EPROTONOSUPPORT,
        95 => E::EOPNOTSUPP,
        96 => E::EPFNOSUPPORT,
        97 => E::EAFNOSUPPORT,
        98 => E::EADDRINUSE,
        99 => E::EADDRNOTAVAIL,
        100 => E::ENETDOWN,
        101 => E::ENETUNREACH,
        102 => E::ENETRESET,
        103 => E::ECONNABORTED,
        104 => E::ECONNRESET,
        105 => E::ENOBUFS,
        106 => E::EISCONN,
        107 => E::ENOTCONN,
        108 => E::ESHUTDOWN,
        109 => E::ETOOMANYREFS,
        110 => E::ETIMEDOUT,
        111 => E::ECONNREFUSED,
        112 => E::EHOSTDOWN,
        113 => E::EHOSTUNREACH,
        114 => E::EALREADY,
        115 => E::EINPROGRESS,
        116 => E::ESTALE,
        122 => E::EDQUOT,
        _ => E::EIO,
    }
}

/// dispatch の戻り。
/// `stat` 系が書くバッファのレイアウト指定。
enum StatFmt {
    /// `stat`/`lstat`/`fstat`（`newfstatat` 相当含む）。
    Stat,
    /// `stat64`/`lstat64`/`fstat64`/`fstatat64`。
    Stat64,
    /// `statx`。
    Statx,
}

enum Disp {
    /// %o0 に書く値（内部表現。負なら -errno）。
    Ret(u64),
    Exit(u32),
    /// 未実装。ENOSYS を返して続ける。
    Unimpl,
}

fn ok_ret(v: u64) -> Disp {
    Disp::Ret(ret(v))
}

fn fail_ret(errno: u32) -> Disp {
    Disp::Ret(fail(errno))
}

fn fail_ret_host(e: i32) -> Disp {
    Disp::Ret(fail_host(e))
}

impl TrapHandler for Linux {
    /// `brk` の初期値。ローダが像の末尾を渡す。
    fn init_brk(&mut self, image_end: u64) {
        self.heap_end = image_end;
        self.mmap_next = image_end.div_ceil(0x1000) * 0x1000 + 0x800_0000;
    }

    fn handle_trap(&mut self, env: &mut BareEnv, _code: u32) -> TrapOutcome {
        // トラップ番号は実行時の値なので例外の code ではなく
        // TBR.tt 相当の状態から読む。
        let tt = env.backend.get(sem::tt_ref());
        match tt {
            // ta 0x10（sparc32 syscall）と ta 0x6d（sparc64 syscall）。
            0x90 | 0x16d => self.syscall(env),
            // ta 3（flushw）。窓の退避を全部行ってから次へ進む。
            0x83 | 0x103 => self.do_flushw(env),
            // ta 0x6e（sparc64 getcontext）。ucontext をユーザ
            // メモリに書き、トラップ命令の次へ進む。
            0x16e => {
                if is_v9(env) {
                    self.do_getcontext(env)
                } else {
                    TrapOutcome::Unimplemented
                }
            }
            // V8 の window_overflow。V9 は spill_*_normal（0x80–0x9f）。
            0x05 => {
                if is_v9(env) {
                    TrapOutcome::Unimplemented
                } else {
                    self.do_win_overflow(env)
                }
            }
            // V8 の window_underflow。V9 は fill_*_normal（0xc0–0xdf）。
            0x06 => {
                if is_v9(env) {
                    TrapOutcome::Unimplemented
                } else {
                    self.do_win_underflow(env)
                }
            }
            0x80..=0x9f => {
                if is_v9(env) {
                    self.do_win_overflow(env)
                } else {
                    TrapOutcome::Unimplemented
                }
            }
            0xc0..=0xdf => {
                if is_v9(env) {
                    self.do_win_underflow(env)
                } else {
                    TrapOutcome::Unimplemented
                }
            }
            _ => TrapOutcome::Unimplemented,
        }
    }
}

/// エポックからの秒。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// エポックからの（秒、マイクロ秒）。
fn now_us() -> (u64, u64) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs(), u64::from(d.subsec_micros()))
}

/// エポックからの（秒、ナノ秒）。
fn now_ns() -> (u64, u64) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs(), u64::from(d.subsec_nanos()))
}
