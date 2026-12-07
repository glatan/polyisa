// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Alpha の Linux syscall 処理（段階16-10/11）。
//!
//! `call_pal` の関数番号で振り分ける: `callsys`(0x83) が syscall
//! で、番号は v0、引数は a0–a5、戻り値は v0、a3=1 が失敗印。
//! `rduniq`/`wruniq` はスレッドポインタの転送。`imb`/`cflush`/
//! `draina` は順序付き実行のインタプリタでは何もしない。
//! 浮動小数点補完と非整列補完はこの実装では CPU 側が完結するため
//! （gentrap 経路の補完は発生しない）、OSF の getsysinfo/setsysinfo
//! は受理するだけで状態を持たない。
// Ref: SRC-LINUX (7.3), SPEC-ALPHA-ARM.

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{TrapHandler, TrapOutcome};
use polyisa_guest_alpha::sem;
use polyisa_kernel::FdTable;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

use crate::alpha::{AT_FDCWD, errno, name};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
#[cfg(test)]
mod tests;

/// `call_pal` の PAL 関数番号（Linux がユーザから使うもの）。
// Ref: SRC-LINUX (7.3) — arch/alpha/include/uapi/asm/pal.h.
mod pal {
    /// PAL_cflush: キャッシュフラッシュ。no-op。
    pub const CFLUSH: u32 = 0x01;
    /// PAL_draina: 命令キューの排出。no-op。
    pub const DRAINA: u32 = 0x02;
    /// PAL_callsys: Linux syscall 発行点。
    pub const CALLSYS: u32 = 0x83;
    /// PAL_imb: I-cache の一貫化。インタプリタでは no-op。
    pub const IMB: u32 = 0x86;
    /// PAL_rduniq: v0 ← スレッドユニーク値。
    pub const RDUNIQ: u32 = 0x9e;
    /// PAL_wruniq: スレッドユニーク値 ← a0。
    pub const WRUNIQ: u32 = 0x9f;
}

/// 整数レジスタの読み出し（v0=0, a0=16 .. a5=21, a3=19, ra=26, sp=30）。
fn reg(env: &mut BareEnv, n: u8) -> u64 {
    env.backend.get(sem::Gpr(n).state())
}

fn set_reg(env: &mut BareEnv, n: u8, v: u64) {
    sem::Gpr(n).set(&mut env.backend, v);
}

fn trace() -> bool {
    std::env::var_os("POLYISA_ALPHA_SYSCALLS").is_some()
}

/// 標準入出力の捕獲。テストが読む。
#[derive(Default)]
pub struct AlphaIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Alpha Linux の syscall 状態機械。v0=番号、a0–a5=引数。
// 単一プロセス模型の意図的な簡略化（fork なし、
// osf_select は ENOSYS、nanosleep はスタブ、statfs は合成値）。
pub struct Linux {
    /// 標準入出力の capture。
    pub io: AlphaIo,
    /// 標準入力へ供給するバイト。
    pub stdin_buf: Vec<u8>,
    /// /proc/self/exe の readlink が返す絶対パス。ローダが置く。
    pub exe_path: String,
    stdin_pos: usize,
    /// 開いたファイル（fd 3 以降）。0–2 は標準入出力。
    fds: FdTable,
    /// ゲストの相対パスをホストパスへ写す基準（chdir が動かす）。
    cwd: String,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// `brk` が下げられない下限（exec 時点のブレーク）。
    brk_start: u64,
    /// 匿名 mmap の次の割当位置（ヒープの上に空間を取る）。
    mmap_next: u64,
    /// 報告済みの未実装番号（一度だけ出す）。
    reported: Vec<u64>,
    /// ホストから見たプロセス識別子。
    pid: u64,
    /// gettimeofday/clock_gettime の単調時計の起点。
    mono_start: Option<std::time::Instant>,
    /// fd 待ちの時計起点。初回の待ちで立ち上げ、呼び出し間で共有。
    wait_start: Option<std::time::Instant>,
    /// rt_sigprocmask が見せる仮想のシグナルマスク。
    sig_mask: u64,
    /// getdents64 の fd ごとの走査位置（entries, pos）。
    dir_scans: std::collections::HashMap<u32, DirScan>,
    /// `umask` が保持する現在値。
    umask: u32,
    /// `prctl(PR_SET_NAME/GET_NAME)`・`comm` の仮想名。
    proc_name: [u8; 16],
    /// dup2 で 0–2 に結ばれたファイル（シェルのリダイレクト相当）。
    std_fds: [Option<std::fs::File>; 3],
    /// close された標準 fd。以後その fd の入出力は EBADF。
    std_closed: [bool; 3],
}

/// getdents64 の fd ごとの走査状態（entries, pos）。
type DirScan = (Vec<(u64, String, u8)>, usize);

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

impl Linux {
    /// Alpha Linux の状態機械を作る。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: AlphaIo::default(),
            stdin_buf: Vec::new(),
            exe_path: String::new(),
            stdin_pos: 0,
            fds: FdTable::default(),
            cwd: String::new(),
            heap_end: 0,
            brk_start: 0,
            mmap_next: 0,
            reported: Vec::new(),
            pid: 0,
            mono_start: None,
            wait_start: None,
            sig_mask: 0,
            dir_scans: std::collections::HashMap::new(),
            umask: 0o22,
            proc_name: *b"polyisa\0\0\0\0\0\0\0\0\0",
            std_fds: [None, None, None],
            std_closed: [false; 3],
        }
    }

    /// ゲストから見た pid。単一プロセスの模型なので常に 1（init）
    /// を返す（再現性のため固定 pid とする本実装の設計判断）。
    fn pid(&mut self) -> u64 {
        if self.pid == 0 {
            self.pid = 1;
        }
        self.pid
    }

    /// 引数 `i`（0 起算）を取り出す。a0–a5 = $16–$21。
    // Ref: SRC-LINUX (7.3) — syscall(2) の Alpha 規約。
    fn arg(&self, env: &mut BareEnv, i: usize) -> u64 {
        if i < 6 { reg(env, 16 + i as u8) } else { 0 }
    }

    /// LE/整列のデータアクセス属性。
    fn acc(kind: AccessKind) -> Access {
        Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind,
        }
    }

    /// ゲストメモリからバイト列を読む。
    fn read_bytes(&mut self, env: &mut BareEnv, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; len];
        env.backend
            .mem
            .read(VirtAddr(addr), &mut v, Self::acc(AccessKind::DataRead))
            .ok()?;
        Some(v)
    }

    /// NUL 終端のパス文字列を読む。
    fn read_cstr(&mut self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u32> {
        let mut out = Vec::new();
        let mut a = addr;
        loop {
            let b = self.read_bytes(env, a, 64).ok_or(errno::EFAULT)?;
            match b.iter().position(|&c| c == 0) {
                Some(i) => {
                    out.extend_from_slice(&b[..i]);
                    return Ok(out);
                }
                None => {
                    out.extend_from_slice(&b);
                    a += 64;
                    if out.len() > 4096 {
                        return Err(errno::ENAMETOOLONG);
                    }
                }
            }
        }
    }

    /// ゲストメモリへバイト列を書く。
    fn write_bytes(&mut self, env: &mut BareEnv, addr: u64, data: &[u8]) -> bool {
        env.backend.mem.write(VirtAddr(addr), data).is_ok()
    }

    /// LE の u32 を書く。
    fn put32(&mut self, env: &mut BareEnv, addr: u64, v: u32) -> bool {
        self.write_bytes(env, addr, &v.to_le_bytes())
    }

    /// LE の u64 を書く。
    fn put64(&mut self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        self.write_bytes(env, addr, &v.to_le_bytes())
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

    /// `dirfd` 指定のパスをホストパスへ。AT_FDCWD は cwd、
    /// その他は fd に覚えたパスを基点にする。
    fn host_path_at(&mut self, dirfd: i64, guest: &[u8]) -> Result<String, u32> {
        if String::from_utf8_lossy(guest).starts_with('/') {
            return Ok(self.host_path(guest));
        }
        if dirfd == AT_FDCWD {
            return Ok(self.host_path(guest));
        }
        if dirfd < 0 {
            return Err(errno::EBADF);
        }
        match self.fds.path_of(dirfd as u32) {
            Some(base) => Ok(format!(
                "{}/{}",
                base.trim_end_matches('/'),
                String::from_utf8_lossy(guest)
            )),
            None => Err(errno::EBADF),
        }
    }

    /// 単調時計のマイクロ秒。
    fn mono_us(&mut self) -> u64 {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            .as_micros() as u64
    }

    /// ゲストメモリの u64 を読む。
    fn read_u(&mut self, env: &mut BareEnv, addr: u64) -> Option<u64> {
        self.read_bytes(env, addr, 8)
            .map(|b| u64::from_le_bytes(b[..8].try_into().unwrap()))
    }

    /// ソケット系 syscall を `sock` 正準層へ委譲する。errno ・
    /// SO_*・O_* は OSF 系の独自値。待ち要求は単一スレッド消化で
    /// 進め、進行不能はデッドロックとして報告。
    fn sock_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 6]) -> AlphaResult {
        let mut abi = crate::sock::SockAbi::generic(8, Endian::Le);
        abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
        abi.so_to_host = crate::sock::so_odd_to_host;
        abi.sock_nonblock = 0x4; // O_NONBLOCK (OSF)
        abi.sock_cloexec = 1 << 21; // O_CLOEXEC
        let map = crate::sock::unix_path_map("", &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, args, &map, 0, &mono) {
            Some(Ok(v)) => AlphaResult::Value(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("alpha: deadlock in fd wait");
                }
                AlphaResult::Fail((abi.errno)(e))
            }
            None => AlphaResult::Fail(errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall を `wait` 正準層へ委譲する。errno
    /// ・O_* は OSF 系の独自値。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    fn wait_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 6]) -> AlphaResult {
        let mut abi = crate::wait::WaitAbi::generic(8, 8, Endian::Le);
        abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
        abi.nonblock = 0x4; // O_NONBLOCK (OSF)
        abi.cloexec = 1 << 21; // O_CLOEXEC
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, args, 0, &mono) {
            Some(Ok(v)) => AlphaResult::Value(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("alpha: deadlock in fd wait");
                }
                AlphaResult::Fail((abi.errno)(e))
            }
            None => AlphaResult::Fail(errno::ENOSYS),
        }
    }
}

/// ホストの io エラーを alpha の errno へ写す（主要写像のみ。
/// 未知は EIO）。alpha の errno は OSF 系の独自表。
fn host_errno(e: std::io::Error) -> u32 {
    match e.raw_os_error() {
        Some(1) => errno::EPERM,
        Some(2) => errno::ENOENT,
        Some(4) => errno::EINTR,
        Some(5) => errno::EIO,
        Some(9) => errno::EBADF,
        Some(11) => errno::EAGAIN,
        Some(12) => errno::ENOMEM,
        Some(13) => errno::EACCES,
        Some(14) => errno::EFAULT,
        Some(16) => errno::EBUSY,
        Some(17) => errno::EEXIST,
        Some(18) => errno::EXDEV,
        Some(20) => errno::ENOTDIR,
        Some(21) => errno::EISDIR,
        Some(22) => errno::EINVAL,
        Some(23) => errno::ENFILE,
        Some(24) => errno::EMFILE,
        Some(25) => errno::ENOTTY,
        Some(28) => errno::ENOSPC,
        Some(30) => errno::EROFS,
        Some(31) => errno::EMLINK,
        Some(32) => errno::EPIPE,
        Some(26) => errno::ETXTBSY,
        Some(27) => errno::EFBIG,
        Some(29) => errno::ESPIPE,
        Some(33) => errno::EDOM,
        Some(34) => errno::ERANGE,
        Some(36) => errno::ENAMETOOLONG,
        Some(39) => errno::ENOTEMPTY,
        Some(40) => errno::ELOOP,
        Some(75) => errno::EOVERFLOW,
        Some(116) => errno::ESTALE,
        // ソケット系（OSF 独自番号。sock 正準層から到達する）。
        Some(35) => errno::EDEADLK,
        Some(37) => errno::ENOLCK,
        Some(38) => errno::ENOSYS,
        Some(88) => errno::ENOTSOCK,
        Some(89) => 39, // EDESTADDRREQ
        Some(90) => errno::EMSGSIZE,
        Some(91) => 41, // EPROTOTYPE
        Some(92) => 42, // ENOPROTOOPT
        Some(93) => 43, // EPROTONOSUPPORT
        Some(94) => 44, // ESOCKTNOSUPPORT
        Some(95) => errno::EOPNOTSUPP,
        Some(96) => 46, // EPFNOSUPPORT
        Some(97) => errno::EAFNOSUPPORT,
        Some(98) => errno::EADDRINUSE,
        Some(99) => 49,  // EADDRNOTAVAIL
        Some(100) => 50, // ENETDOWN
        Some(101) => 51, // ENETUNREACH
        Some(102) => 52, // ENETRESET
        Some(103) => 53, // ECONNABORTED
        Some(104) => errno::ECONNRESET,
        Some(105) => 55, // ENOBUFS
        Some(106) => 56, // EISCONN
        Some(107) => 57, // ENOTCONN
        Some(108) => 58, // ESHUTDOWN
        Some(109) => 59, // ETOOMANYREFS
        Some(110) => errno::ETIMEDOUT,
        Some(111) => 61, // ECONNREFUSED
        Some(112) => 64, // EHOSTDOWN
        Some(113) => 65, // EHOSTUNREACH
        Some(114) => 37, // EALREADY
        Some(115) => errno::EINPROGRESS,
        Some(61) => 86, // ENODATA
        Some(62) => 83, // ETIME
        Some(63) => 82, // ENOSR
        Some(60) => 87, // ENOSTR
        Some(67) => 89, // ENOLINK
        Some(71) => 85, // EPROTO
        Some(42) => 80, // ENOMSG
        Some(43) => 81, // EIDRM
        Some(84) => errno::EILSEQ,
        _ => errno::EIO,
    }
}

/// syscall 内部戻り値。`(v0, a3)` に写すか、Exit で終了するか。
enum AlphaResult {
    /// v0 に値、a3=0。
    Value(u64),
    /// a3=1 で v0 が errno。
    Fail(u32),
    /// 終了コード。
    Exit(u32),
    /// 未実装番号。
    Unimpl,
}

impl From<Result<u64, u32>> for AlphaResult {
    fn from(r: Result<u64, u32>) -> Self {
        match r {
            Ok(v) => AlphaResult::Value(v),
            Err(e) => AlphaResult::Fail(e),
        }
    }
}

impl TrapHandler for Linux {
    /// `brk` の初期値。ローダが像の末尾を渡す。カーネルは
    /// ELF_PAGEALIGN（Alpha は 8KiB）で切り上げる。
    fn init_brk(&mut self, image_end: u64) {
        let b = image_end.next_multiple_of(0x2000);
        self.heap_end = b;
        self.brk_start = b;
    }

    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        match code {
            pal::CALLSYS => {}
            pal::RDUNIQ => {
                let v = env.backend.get(sem::uniq_ref());
                set_reg(env, 0, v);
                return TrapOutcome::Handled;
            }
            pal::WRUNIQ => {
                let v = reg(env, 16);
                env.backend.set(sem::uniq_ref(), v);
                return TrapOutcome::Handled;
            }
            // 順序付き実行のインタプリタではキャッシュ・キューの
            // 実効動作がないので imb/cflush/draina は no-op。
            pal::IMB | pal::CFLUSH | pal::DRAINA => return TrapOutcome::Handled,
            // halt/bpt/bugchk/gentrap とその他の PAL 関数はこの段階
            // では未実装（呼び出し側が Unimplemented に写す）。
            _ => return TrapOutcome::Unimplemented,
        }
        let nr_val = reg(env, 0);
        if trace() {
            let nm = name(nr_val).unwrap_or("?");
            eprintln!(
                "sys {nr_val} {nm} a0={:#x} a1={:#x}",
                reg(env, 16),
                reg(env, 17)
            );
        }
        match self.dispatch(env, nr_val) {
            AlphaResult::Value(v) => {
                set_reg(env, 0, v);
                set_reg(env, 19, 0);
                TrapOutcome::Handled
            }
            AlphaResult::Fail(e) => {
                set_reg(env, 0, u64::from(e));
                set_reg(env, 19, 1);
                TrapOutcome::Handled
            }
            AlphaResult::Exit(c) => TrapOutcome::Exit(c),
            AlphaResult::Unimpl => {
                let nm = name(nr_val).unwrap_or("?");
                if !self.reported.contains(&nr_val) {
                    self.reported.push(nr_val);
                    eprintln!("alpha: 未実装の syscall {nr_val}（{nm}）");
                }
                set_reg(env, 0, u64::from(errno::ENOSYS));
                set_reg(env, 19, 1);
                TrapOutcome::Handled
            }
        }
    }
}
