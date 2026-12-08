// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 Linux の syscall 機械（段階21 IA10/IA11）。
//!
//! 発行点は `break 0x100000`（run::step が即値を code に載せて
//! `handle_trap` へ渡す）とゲートページの入口呼出。ゲートは
//! `install_gate_page` が `gate::CODE` に実バンドルを書く形で
//! 供給する（IP フックでなく命令列を置く選択: ia64 のゲートは
//! 固定領域の実行コードで、br.call/br.ret b6 の規約をそのまま
//! 再現できる。via_epc は epc の特権移行だけを差し替えて
//! via_break と同じ形に畳む近似）。
//! 番号は r15−`NR_BASE`、引数は現在フレームの out0–out5
//! （`sem::out_get`。epc 呼出では br.call で sol=0 になった新
//! フレームの先頭に呼出側の引数が写るので、両経路で同じ
//! 読み方が成立する）。結果は r8・r10。単一プロセス・単一
//! スレッド模型（fork/clone/execve/pipe 系は ENOSYS
//! Ref: SRC-LINUX-66 — kernel/entry.S, kernel/gate.S, syscall.tbl.

use polyisa_engine::bare::BareEnv;
use polyisa_guest_ia64::{bundle, encode_br_ret, encode_break_m, encode_nop_i};
use polyisa_kernel::FdTable;
use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};

use crate::ia64::{brk, errno, gate};
use crate::{TrapHandler, TrapOutcome};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
#[cfg(test)]
mod tests;

/// `AT_FDCWD`。SRC-LINUX-66 uapi-linux/fcntl.h。
const AT_FDCWD: i64 = -100;

fn trace() -> bool {
    std::env::var_os("POLYISA_IA64_SYSCALLS").is_some()
}

/// write が集めたバイト（テストが読む）。
#[derive(Default)]
pub struct Ia64Io {
    /// 標準出力。
    pub stdout: Vec<u8>,
    /// 標準エラー。
    pub stderr: Vec<u8>,
}

/// IA-64 Linux の syscall 状態機械。r15−NR_BASE=表番号、
/// out0–out5=引数、r8/r10=戻り値。
// 単一プロセス模型の意図的な簡略化（fork/execve
// なし、signal はスタブ、statfs は合成値、pipe は ENOSYS）。
pub struct Linux {
    /// 標準出力・標準エラーの捕獲。
    pub io: Ia64Io,
    /// 標準入力へ供給するバイト。
    pub stdin_buf: Vec<u8>,
    /// /proc/self/exe の readlink が返す絶対パス。ローダが置く。
    pub exe_path: String,
    stdin_pos: usize,
    /// 開いたファイルの表（ゲスト fd 3 以降）。
    fds: FdTable,
    /// ゲストの相対パスをホストパスへ写す基準（chdir が動かす）。
    cwd: String,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// `brk` が下げられない下限（exec 時点のブレーク）。
    brk_start: u64,
    /// 匿名 mmap の次の割当位置。
    mmap_next: u64,
    /// 報告済みの未実装番号（一度だけ出す）。
    reported: Vec<u64>,
    /// ホストから見たプロセス識別子（固定 pid=1）。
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
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: Ia64Io::default(),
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
            proc_name: *b"busybox\0\0\0\0\0\0\0\0\0",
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

    /// LE/非整列のデータアクセス属性。
    fn acc(kind: AccessKind) -> Access {
        Access {
            endian: Endian::Le,
            align: Align::Unaligned,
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
    fn read_cstr(&mut self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u64> {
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

    /// ゲストメモリの u64 を読む。
    fn read_u(&mut self, env: &mut BareEnv, addr: u64) -> Option<u64> {
        self.read_bytes(env, addr, 8)
            .map(|b| u64::from_le_bytes(b[..8].try_into().unwrap()))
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
    fn host_path_at(&mut self, dirfd: i64, guest: &[u8]) -> Result<String, u64> {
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

    /// ソケット系 syscall を `sock` 正準層へ委譲する。待ち要求は
    /// 単一スレッド消化で進め、進行不能はデッドロックとして報告。
    /// 戻り値 Err はゲスト errno（asm-generic と同値）。
    pub(super) fn sock_call(
        &mut self,
        env: &mut BareEnv,
        name: &str,
        args: &[u64; 6],
    ) -> Result<u64, u64> {
        let abi = crate::sock::SockAbi::generic(8, Endian::Le);
        let map = crate::sock::unix_path_map("", &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, args, &map, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("ia64: deadlock in fd wait");
                }
                Err(u64::from((abi.errno)(e)))
            }
            None => Err(errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall を `wait` 正準層へ委譲する。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    pub(super) fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    pub(super) fn wait_call(
        &mut self,
        env: &mut BareEnv,
        name: &str,
        args: &[u64; 6],
    ) -> Result<u64, u64> {
        let abi = crate::wait::WaitAbi::generic(8, 8, Endian::Le);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, args, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("ia64: deadlock in fd wait");
                }
                Err(u64::from((abi.errno)(e)))
            }
            None => Err(errno::ENOSYS),
        }
    }
}

/// syscall 内部戻り値。r8/r10 に写すか、Exit で終了するか。
enum Ia64Result {
    /// r8 に値、r10=0。
    Value(u64),
    /// r10=-1 で r8 が errno。
    Fail(u64),
    /// 終了コード。
    Exit(u32),
    /// 未実装番号（ENOSYS に畳んで一度だけ報告）。
    Unimpl,
}

impl From<Result<u64, u64>> for Ia64Result {
    fn from(r: Result<u64, u64>) -> Self {
        match r {
            Ok(v) => Ia64Result::Value(v),
            Err(e) => Ia64Result::Fail(e),
        }
    }
}

/// ホストの io エラーを ia64 の errno へ写す。ia64 は asm-generic
/// の errno 表でホスト Linux と同じ値なので、raw_os_error を
/// そのまま使う（未知は EIO）。
fn host_errno(e: std::io::Error) -> u64 {
    e.raw_os_error().map(|v| v as u64).unwrap_or(errno::EIO)
}

impl TrapHandler for Linux {
    /// `brk` の初期値。ローダが像の末尾を渡す。カーネルは
    /// ELF_PAGEALIGN（ia64 のページは 4KiB）で切り上げる。
    fn init_brk(&mut self, image_end: u64) {
        let b = image_end.next_multiple_of(4096);
        self.heap_end = b;
        self.brk_start = b;
    }

    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        // __IA64_BREAK_SYSCALL 以外の break 値（KDB/KPROBE は
        // ユーザモードで到達しない）と TRAP_ILL 等の内部番号は
        // 未実装に畳む。
        if code != brk::SYSCALL {
            return TrapOutcome::Unimplemented;
        }
        self.syscall(env)
    }
}

/// ゲート領域を写像し、コードページに via_break/via_epc 入口の
/// バンドルを書く。
///
/// 両入口とも `{ .mib break 0x100000; nop.i 0; br.ret.sptk.many b6 }`
/// （正本 gate.S の __kernel_syscall_via_break と同じ形）。
/// __kernel_syscall_via_epc は epc の特権移行で syscall 本体を
/// 呼ぶが、ユーザに観測される規約（r15/out 引数・r8/r10 戻り・
/// b6 経由の復帰）は同一なので同じバンドルに畳む
/// 。`gate::SIGTRAMP` は位置の予約のみで、
/// 中身はシグナル配送の実装時に置く。`gate::ADDR` 側は
/// AT_SYSINFO_EHDR が指す ELF ヘッダページの置き場として
/// 読み出し専用に開ける（中身はローダ側が供給する）。
// Ref: SRC-LINUX-66 — kernel/gate.S, kernel/mm-init.c.
pub fn install_gate_page(env: &mut BareEnv) -> Result<(), String> {
    let brk_w = encode_break_m(&[0, u64::from(brk::SYSCALL)]).ok_or("encode break.m")? as u64;
    let nop_w = encode_nop_i(&[0, 0]).ok_or("encode nop.i")? as u64;
    let ret_w = encode_br_ret(&[0, 6]).ok_or("encode br.ret")? as u64;
    let b = bundle::pack_bundle(8, false, brk_w, nop_w, ret_w);
    let mem = &mut env.backend.mem;
    mem.map(VirtAddr(gate::ADDR), 1, Perms::R)
        .map_err(|e| format!("gate ehdr: {e:?}"))?;
    mem.map(VirtAddr(gate::CODE), 1, Perms::RW)
        .map_err(|e| format!("gate code: {e:?}"))?;
    for addr in [gate::SYSCALL_VIA_BREAK, gate::SYSCALL_VIA_EPC] {
        mem.write(VirtAddr(addr), &b.to_le_bytes())
            .map_err(|e| format!("gate write: {e:?}"))?;
    }
    // コードページは PAGE_GATE（実行専用）に合わせる。
    mem.protect(VirtAddr(gate::CODE), 1, Perms::X)
        .map_err(|e| format!("gate protect: {e:?}"))
}
