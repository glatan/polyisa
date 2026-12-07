// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux の syscall 処理。`cli` の実行ループからページゼロの
//! ゲートウェイ入口を `handle_trap` の code として委譲される。
//!
//! 規約（SRC-LINUX — arch/parisc syscall 規約）:
//! - 発行点は `ble 0x100(%sr2,%r0)`。ゲートウェイ番地 `0x100` が
//!   `handle_trap` の code に来る。
//! - 番号は `r20`、引数は `r26`（arg0）から `r21`（arg5）へ降順、
//!   戻り値は `r28`（エラーは負の errno）、戻り番地は `r31`。
//!   キュー（`iaoq_f`/`iaoq_b`）の `r31` への復帰は実行ループ側。
//! - `0xb0` は LWS（`r20`=副番号 0=CAS/1=CAS64/2=CAS2/3=xchg/
//!   4=store、`r26`=adr。CAS は `r25`=old・`r24`=new、CAS2/
//!   xchg/store はポインタ経由＋サイズコード。結果 `r28`、
//!   状態 `r21`=0/-errno）。
//! - `0xe0`（set_thread_pointer: `cr27 = r26`）は実行ループの
//!   内蔵処理で、ここには来ない。
//! - hppa 固有: 64 ビット引数は (hi, lo) の語対として渡る
//!   （`parisc_pread64`/`parisc_fadvise64_64` など）。mmap の
//!   オフセットはバイト単位、mmap2 はページオフセット。
//!
//! 実装対象は hppa32（BE）の Linux ユーザー ABI。FdTable による
//! fd 管理・dirfd 対応パス解決・stat/stat64/statx・getdents64・
//! ファイル操作全般を alpha/sys.rs の型に写す。fork/clone/
//! execve/wait4 などプロセス生成系は単一プロセスモデルのため
//! ENOSYS。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_parisc::sem;
use polyisa_kernel::FdTable;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;
use std::collections::HashMap;

use crate::parisc::{at, errno, gate, oflag, res};
use crate::{TrapHandler, TrapOutcome};

mod dispatch;
mod fd_io;
mod fs_meta;
mod lws;
mod mem_proc;
#[cfg(test)]
mod tests;

/// AT_FDCWD。
const AT_FDCWD: i64 = at::FDCWD;

/// getdents64 の fd ごとの走査状態（entries, pos）。
type DirScan = (Vec<(u64, String, u8)>, usize);

/// PA-RISC の write が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct PariscIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// fcntl が追跡する fd ごとの状態。open/dup/fcntl が保守する
/// （kernel の filp->f_flags・FD_CLOEXEC・FMODE_CREATED 相当）。
#[derive(Clone, Copy, Default)]
struct FdMeta {
    /// ゲストの file status flags（hppa O_* 値。O_CLOEXEC は
    /// f_flags に入らないので除く）。
    flags: u32,
    /// FD_CLOEXEC（F_GETFD/F_SETFD の対象）。
    cloexec: bool,
    /// この open が O_CREAT でファイルを新規作成したか
    /// （F_CREATED_QUERY の応答。kernel の FMODE_CREATED）。
    created: bool,
    /// 同一ファイル記述の ID（dup 系は同じ値を持つ）。
    /// F_DUPFD_QUERY の比較に使う。
    desc: u64,
}

/// PA-RISC Linux の syscall 状態機械。`r20`=番号、`r26`–`r21`=引数。
// 単一プロセス模型の意図的な簡略化（fork/exec なし、
// nanosleep はスタブ、statfs は合成値、シグナル配送なし）。
pub struct Linux {
    /// 標準入出力の capture。テストが読む。
    pub io: PariscIo,
    /// ゲスト fd → ホストファイル。ゲスト fd は 3 から。
    fds: FdTable,
    /// getdents64 の走査位置（fd ごと）。
    dir_scans: HashMap<u32, DirScan>,
    /// ゲストのカレントディレクトリ。相対パスの基点。
    cwd: String,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// brk 領域の開始（ELF の image_end）。`init_brk` が設定する。
    brk_start: u64,
    /// mmap の次に置く場所。末尾から伸ばす。
    mmap_next: u64,
    umask: u32,
    /// ホストから見たプロセス識別子。getpid/gettid が返す。
    pid: u64,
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
    /// getrandom の決定的乱数状態。
    rand_state: u64,
    /// rt_sigprocmask 系で覚える仮のシグナルマスク。
    sig_mask: u64,
    /// prctl(PR_SET_NAME) で覚える comm（16B）。
    proc_name: [u8; 16],
    /// 0–2 の差し替え fd（dup2 のリダイレクト先）。
    std_fds: [Option<std::fs::File>; 3],
    /// 0–2 の close 状態。
    std_closed: [bool; 3],
    /// fd ごとの fcntl 状態（flags/cloexec/created）。
    fd_meta: HashMap<u32, FdMeta>,
    /// ファイル記述 ID の発行元（0–2 は標準 fd が使う）。
    next_fd_desc: u64,
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

/// エラー errno を負値にして `r28` へ返す値にする。
fn fail(e: u32) -> u64 {
    (-(e as i64)) as u64
}

/// `r28` へ書く値・Exit・未実装の三択。
enum Disp {
    /// r28 にこの値を書いて続ける。
    Ret(u64),
    /// 終了コード付きで抜ける。
    Exit(u32),
    /// 未実装番号（ENOSYS を書いて報告する）。
    Unimpl,
}

fn ok(v: u64) -> Disp {
    Disp::Ret(v)
}

fn bad(e: u32) -> Disp {
    Disp::Ret(fail(e))
}

fn res(r: Result<u64, u32>) -> Disp {
    match r {
        Ok(v) => Disp::Ret(v),
        Err(e) => bad(e),
    }
}

impl Linux {
    /// PA-RISC Linux の状態機械を作る。データはビッグエンディアン。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: PariscIo::default(),
            fds: FdTable::default(),
            dir_scans: HashMap::new(),
            cwd: String::new(),
            heap_end: 0,
            brk_start: 0,
            mmap_next: 0x6000_0000,
            umask: 0o22,
            pid: 0,
            exe_path: String::new(),
            reported: Vec::new(),
            stdin_buf: Vec::new(),
            stdin_pos: 0,
            mono_start: None,
            wait_start: None,
            rand_state: 0x9e37_79b9_7f4a_7c15,
            sig_mask: 0,
            proc_name: [0; 16],
            std_fds: [None, None, None],
            std_closed: [false; 3],
            fd_meta: HashMap::new(),
            next_fd_desc: 3,
        }
    }

    /// ELF の `image_end` からプログラムブレークを初期化する。
    pub fn init_brk(&mut self, image_end: u64) {
        let e = image_end.div_ceil(4096) * 4096;
        self.brk_start = e;
        self.heap_end = e;
        // mmap 領域はヒープの後ろに十分な間を取る。
        self.mmap_next = self.mmap_next.max(e + 0x400_0000);
    }

    fn pid(&mut self) -> u64 {
        if self.pid == 0 {
            self.pid = 1;
        }
        self.pid
    }

    /// 単調時計の経過。
    fn mono(&mut self) -> std::time::Duration {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
    }

    // ---- メモリ補助（BE・32 ビット ABI）----

    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: Endian::Be,
            align: Align::Unaligned,
            kind,
        }
    }

    fn read_bytes(&mut self, env: &mut BareEnv, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; len.min(1 << 20)];
        env.backend
            .mem
            .read(VirtAddr(addr), &mut v, self.acc(AccessKind::DataRead))
            .ok()?;
        Some(v)
    }

    fn write_bytes(&mut self, env: &mut BareEnv, addr: u64, data: &[u8]) -> bool {
        env.backend.mem.write(VirtAddr(addr), data).is_ok()
    }

    /// BE の u32 を読む。
    fn get32(&mut self, env: &mut BareEnv, addr: u64) -> Option<u64> {
        env.backend
            .mem
            .read_value(VirtAddr(addr), 4, self.acc(AccessKind::DataRead))
            .ok()
    }

    /// BE の u16 を読む。
    fn get16(&mut self, env: &mut BareEnv, addr: u64) -> Option<u64> {
        env.backend
            .mem
            .read_value(VirtAddr(addr), 2, self.acc(AccessKind::DataRead))
            .ok()
    }

    /// BE の u64 を読む。
    fn get64(&mut self, env: &mut BareEnv, addr: u64) -> Option<u64> {
        env.backend
            .mem
            .read_value(VirtAddr(addr), 8, self.acc(AccessKind::DataRead))
            .ok()
    }

    /// BE の u32 を書く。
    fn put32(&mut self, env: &mut BareEnv, addr: u64, v: u32) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_be_bytes())
            .is_ok()
    }

    /// BE の u16 を書く。
    fn put16(&mut self, env: &mut BareEnv, addr: u64, v: u16) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_be_bytes())
            .is_ok()
    }

    /// BE の u64 を書く。
    fn put64(&mut self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_be_bytes())
            .is_ok()
    }

    /// C 文字列を読む。上限 4096。
    fn read_cstr(&mut self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u32> {
        let mut out = Vec::new();
        for i in 0..4096u64 {
            let mut b = [0u8; 1];
            if env
                .backend
                .mem
                .read(VirtAddr(addr + i), &mut b, self.acc(AccessKind::DataRead))
                .is_err()
            {
                return Err(errno::EFAULT);
            }
            if b[0] == 0 {
                return Ok(out);
            }
            out.push(b[0]);
        }
        Err(errno::ENAMETOOLONG)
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
        self.mono().as_micros() as u64
    }

    /// 引数 `i`（0 起算）を取り出す。0–5 は r26–r21 の降順、
    /// 6 は番号レジスタ r20 を指す内部添字。
    // Ref: SRC-LINUX (7.3) — syscall 規約（r26..r21=args, r20=nr）。
    fn arg(env: &mut BareEnv, i: usize) -> u64 {
        let r = match i {
            0..=5 => 26 - i as u8,
            6 => 20,
            _ => return 0,
        };
        env.backend.get(sem::Gr(r).state())
    }

    /// 戻り値を r28 に書く。
    // Ref: SRC-LINUX (7.3) — syscall 規約（r28=ret）。
    fn ret(env: &mut BareEnv, v: u64) {
        env.backend.set(sem::Gr(28).state(), v);
    }

    /// ソケット系 syscall を `sock` 正準層へ委譲する。errno は
    /// HP-UX 系の独自値・SO_* と O_* も独自系。待ち要求は単一
    /// スレッド消化で進め、進行不能はデッドロックとして報告。
    fn sock_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 6]) -> Disp {
        let mut abi = crate::sock::SockAbi::generic(4, Endian::Be);
        abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
        abi.so_to_host = crate::sock::so_odd_to_host;
        abi.sock_nonblock = oflag::NONBLOCK;
        abi.sock_cloexec = oflag::CLOEXEC;
        let map = crate::sock::unix_path_map("", &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, args, &map, 0, &mono) {
            Some(Ok(v)) => Disp::Ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("parisc: deadlock in fd wait");
                }
                bad((abi.errno)(e))
            }
            None => bad(errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall を `wait` 正準層へ委譲する。errno は
    /// HP-UX 系の独自値・O_* も独自系。hppa32 は u64 が 8B 整列
    /// なので epoll_event は 16B。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    fn wait_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 6]) -> Disp {
        let mut abi = crate::wait::WaitAbi::generic(4, 4, Endian::Be);
        abi.errno = |e| host_errno(std::io::Error::from_raw_os_error(e as i32));
        abi.epoll_ev_size = 16;
        abi.nonblock = oflag::NONBLOCK;
        abi.cloexec = oflag::CLOEXEC;
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, args, 0, &mono) {
            Some(Ok(v)) => Disp::Ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("parisc: deadlock in fd wait");
                }
                bad((abi.errno)(e))
            }
            None => bad(errno::ENOSYS),
        }
    }
}

/// ホストの io エラーを hppa の errno へ写す。hppa の errno は
/// 1–34 が asm-generic/errno-base.h と同値、35 以上は HP-UX 系の
/// 独自表（ENOSYS=251 など）。マッピングはホスト（generic Linux）
/// の errno 番号 → hppa の番号。
// Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/errno.h。
fn host_errno(e: std::io::Error) -> u32 {
    match e.raw_os_error() {
        Some(1) => errno::EPERM,
        Some(2) => errno::ENOENT,
        Some(3) => errno::ESRCH,
        Some(4) => errno::EINTR,
        Some(5) => errno::EIO,
        Some(6) => errno::ENXIO,
        Some(7) => errno::E2BIG,
        Some(8) => errno::ENOEXEC,
        Some(9) => errno::EBADF,
        Some(10) => errno::ECHILD,
        Some(11) => errno::EAGAIN,
        Some(12) => errno::ENOMEM,
        Some(13) => errno::EACCES,
        Some(14) => errno::EFAULT,
        Some(15) => errno::ENOTBLK,
        Some(16) => errno::EBUSY,
        Some(17) => errno::EEXIST,
        Some(18) => errno::EXDEV,
        Some(19) => errno::ENODEV,
        Some(20) => errno::ENOTDIR,
        Some(21) => errno::EISDIR,
        Some(22) => errno::EINVAL,
        Some(23) => errno::ENFILE,
        Some(24) => errno::EMFILE,
        Some(25) => errno::ENOTTY,
        Some(26) => errno::ETXTBSY,
        Some(27) => errno::EFBIG,
        Some(28) => errno::ENOSPC,
        Some(29) => errno::ESPIPE,
        Some(30) => errno::EROFS,
        Some(31) => errno::EMLINK,
        Some(32) => errno::EPIPE,
        Some(33) => errno::EDOM,
        Some(34) => errno::ERANGE,
        // --- generic errno.h の値（ホスト側）→ hppa 独自表 ---
        Some(35) => errno::EDEADLK,      // 45
        Some(36) => errno::ENAMETOOLONG, // 248
        Some(37) => errno::ENOLCK,       // 46
        Some(38) => errno::ENOSYS,       // 251
        Some(39) => errno::ENOTEMPTY,    // 247
        Some(40) => errno::ELOOP,        // 249
        // generic の 41 は未定義の穴（40=ELOOP の次は 42=ENOMSG）。
        Some(42) => errno::ENOMSG,           // 35
        Some(43) => errno::EIDRM,            // 36
        Some(44) => errno::ECHRNG,           // 37
        Some(45) => errno::EL2NSYNC,         // 38
        Some(46) => errno::EL3HLT,           // 39
        Some(47) => errno::EL3RST,           // 40
        Some(48) => errno::ELNRNG,           // 41
        Some(49) => errno::EUNATCH,          // 42
        Some(50) => errno::ENOCSI,           // 43
        Some(51) => errno::EL2HLT,           // 44
        Some(52) => errno::EBADE,            // 160
        Some(53) => errno::EBADR,            // 161
        Some(54) => errno::EXFULL,           // 162
        Some(55) => errno::ENOANO,           // 163
        Some(56) => errno::EBADRQC,          // 164
        Some(57) => errno::EBADSLT,          // 165
        Some(58) => errno::EDEADLK,          // EDEADLOCK = EDEADLK
        Some(59) => errno::EBFONT,           // 166
        Some(60) => errno::ENOSTR,           // 54
        Some(61) => errno::ENODATA,          // 51
        Some(62) => errno::ETIME,            // 52
        Some(63) => errno::ENOSR,            // 53
        Some(64) => errno::ENONET,           // 50
        Some(65) => errno::ENOPKG,           // 55
        Some(66) => errno::EREMOTE,          // 71
        Some(67) => errno::ENOLINK,          // 57
        Some(68) => errno::EADV,             // 58
        Some(69) => errno::ESRMNT,           // 59
        Some(70) => errno::ECOMM,            // 60
        Some(71) => errno::EPROTO,           // 61
        Some(72) => errno::EMULTIHOP,        // 64
        Some(73) => errno::EDOTDOT,          // 66
        Some(74) => errno::EBADMSG,          // 67
        Some(75) => errno::EOVERFLOW,        // 72
        Some(76) => errno::ENOTUNIQ,         // 167
        Some(77) => errno::EBADFD,           // 168
        Some(78) => errno::EREMCHG,          // 169
        Some(79) => errno::ELIBACC,          // 170
        Some(80) => errno::ELIBBAD,          // 171
        Some(81) => errno::ELIBSCN,          // 172
        Some(82) => errno::ELIBMAX,          // 173
        Some(83) => errno::ELIBEXEC,         // 174
        Some(84) => errno::EILSEQ,           // 47
        Some(85) => errno::ERESTART,         // 175
        Some(86) => errno::ESTRPIPE,         // 176
        Some(87) => errno::EUSERS,           // 68
        Some(88) => errno::ENOTSOCK,         // 216
        Some(89) => errno::EDESTADDRREQ,     // 217
        Some(90) => errno::EMSGSIZE,         // 218
        Some(91) => errno::EPROTOTYPE,       // 219
        Some(92) => errno::ENOPROTOOPT,      // 220
        Some(93) => errno::EPROTONOSUPPORT,  // 221
        Some(94) => errno::ESOCKTNOSUPPORT,  // 222
        Some(95) => errno::EOPNOTSUPP,       // 223
        Some(96) => errno::EPFNOSUPPORT,     // 224
        Some(97) => errno::EAFNOSUPPORT,     // 225
        Some(98) => errno::EADDRINUSE,       // 226
        Some(99) => errno::EADDRNOTAVAIL,    // 227
        Some(100) => errno::ENETDOWN,        // 228
        Some(101) => errno::ENETUNREACH,     // 229
        Some(102) => errno::ENETRESET,       // 230
        Some(103) => errno::ECONNABORTED,    // 231
        Some(104) => errno::ECONNRESET,      // 232
        Some(105) => errno::ENOBUFS,         // 233
        Some(106) => errno::EISCONN,         // 234
        Some(107) => errno::ENOTCONN,        // 235
        Some(108) => errno::ESHUTDOWN,       // 236
        Some(109) => errno::ETOOMANYREFS,    // 237
        Some(110) => errno::ETIMEDOUT,       // 238
        Some(111) => errno::ECONNREFUSED,    // 239
        Some(112) => errno::EHOSTDOWN,       // 241
        Some(113) => errno::EHOSTUNREACH,    // 242
        Some(114) => errno::EALREADY,        // 244
        Some(115) => errno::EINPROGRESS,     // 245
        Some(116) => errno::ESTALE,          // 70
        Some(117) => errno::EUCLEAN,         // 177
        Some(118) => errno::ENOTNAM,         // 178
        Some(119) => errno::ENAVAIL,         // 179
        Some(120) => errno::EISNAM,          // 180
        Some(121) => errno::EREMOTEIO,       // 181
        Some(122) => errno::EDQUOT,          // 69
        Some(123) => errno::ENOMEDIUM,       // 182
        Some(124) => errno::EMEDIUMTYPE,     // 183
        Some(125) => errno::ECANCELLED,      // 253
        Some(126) => errno::ENOKEY,          // 184
        Some(127) => errno::EKEYEXPIRED,     // 185
        Some(128) => errno::EKEYREVOKED,     // 186
        Some(129) => errno::EKEYREJECTED,    // 187
        Some(130) => errno::EOWNERDEAD,      // 254
        Some(131) => errno::ENOTRECOVERABLE, // 255
        Some(132) => errno::ERFKILL,         // 256
        Some(133) => errno::EHWPOISON,       // 257
        Some(134) => errno::EFTYPE,          // 258
        _ => errno::EIO,
    }
}

impl TrapHandler for Linux {
    /// `code` は実行ループが載せるゲートウェイ番地（0x100=syscall、
    /// 0xb0=LWS）。それ以外の番地は未対応。
    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        match code {
            gate::SYSCALL => self.syscall(env),
            gate::LWS => self.lws(env),
            _ => TrapOutcome::Unimplemented,
        }
    }
}
