// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux の syscall 処理（段階22 HX11）。
//!
//! 規約（正本 `kernel-asm/syscall.h`・`vm_entry.S`）: 発行点は
//! `trap0(#1)`（trap code 1）。番号は r6、引数は r0-r5、戻り値は
//! r0、失敗は r0 = -errno（32 ビット）。nr62 `sys_llseek`、nr222
//! `sys_mmap_pgoff`（pgoff 単位）、nr79/80 `fstatat64`/`fstat64`
//! （asm-generic `struct stat64`・time32・104 バイト・LE）。
//! nr84 `sys_sync_file_range2`、nr223 `sys_hexagon_fadvise64_64`。
//!
//! 単一プロセス・単一スレッド模型: clone/execve/wait/パイプ/
//! シグナル配送は未実装（ENOSYS または登録のみ受理 —
//!）。リトルエンディアンのみ。
//! 信頼できないゲストバイナリには使わないこと。
//! Ref: SRC-LINUX-HEXAGON-UAPI.

use polyisa_engine::bare::BareEnv;
use polyisa_guest_hexagon::sem;
use polyisa_kernel::FdTable;
use polyisa_mem::{Access, AccessKind, Align, Endian, PAGE_SIZE, PageNo, Perms, VirtAddr};
use polyisa_sem::Backend as _;

use crate::{TrapHandler, TrapOutcome, hexagon, hexagon::nr};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
#[cfg(test)]
mod tests;

/// write/writev が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct HexagonIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// errno。asm-generic の値。
mod errno {
    pub const EPERM: u64 = 1;
    pub const ENOENT: u64 = 2;
    pub const EIO: u64 = 5;
    pub const EBADF: u64 = 9;
    pub const ENOMEM: u64 = 12;
    pub const EACCES: u64 = 13;
    pub const EFAULT: u64 = 14;
    pub const EEXIST: u64 = 17;
    pub const ENOTDIR: u64 = 20;
    pub const EINVAL: u64 = 22;
    pub const ENOTTY: u64 = 25;
    pub const ERANGE: u64 = 34;
    pub const ENAMETOOLONG: u64 = 36;
    pub const ENOSYS: u64 = 38;
}

/// ホスト errno を asm-generic の番号に写す（代表分）。
fn host_errno(e: Option<i32>) -> u64 {
    match e {
        Some(2) => errno::ENOENT,
        Some(13) => errno::EACCES,
        Some(9) => errno::EBADF,
        Some(22) => errno::EINVAL,
        Some(1) => errno::EPERM,
        Some(20) => errno::ENOTDIR,
        _ => errno::EIO,
    }
}

/// Hexagon Linux の syscall 状態機械。
/// r6=番号、r0-r5=引数、r0=戻り値。
pub struct Linux {
    /// 標準出力・標準エラーの捕獲。テストが読む。
    pub io: HexagonIo,
    /// 開いたファイルの表（ゲスト fd 3 以降）。
    fds: FdTable,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// brk 領域の開始（ELF の image_end）。`init_brk` が設定する。
    brk_start: u64,
    /// mmap の次に置く場所。
    mmap_next: u64,
    /// getpid/gettid が返すプロセス識別子。
    pid: u64,
    /// ゲストの作業ディレクトリ。空は "/"（loongarch と同じ近似）。
    cwd: String,
    /// ゲストのルート（`--root`）。空は隔離なし。
    guest_root: String,
    /// 実行ファイルのパス。`readlinkat("/proc/self/exe")` が返す。
    pub exe_path: String,
    /// 標準入力へ供給するバイト。
    pub stdin_buf: Vec<u8>,
    stdin_pos: usize,
    /// syscall バッファが伸ばし得るスタック窓 `[lo, hi)`。
    /// 0/0 は成長しない（root 未指定の旧来動作）。
    stack_lo: u64,
    stack_hi: u64,
    /// getdents64 の fd 毎の読み出し位置（エントリ番号）。
    dir_pos: std::collections::BTreeMap<u32, u64>,
    /// rt_sigprocmask が保持する blocked マスク（配送しない近似 —
    sig_mask: u64,
    /// umask の保持値。
    umask: u32,
    /// MONOTONIC 時計の起点。
    mono_start: Option<std::time::Instant>,
    /// fd 待ちの時計起点。初回の待ちで立ち上げ、呼び出し間で共有。
    wait_start: Option<std::time::Instant>,
    /// 報告済みの未実装番号（一度だけ出す）。
    reported: Vec<u64>,
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

enum WriteFd {
    Stdout,
    Stderr,
    File,
}

impl Linux {
    /// Hexagon Linux の状態機械を作る。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: HexagonIo::default(),
            fds: FdTable::default(),
            heap_end: 0,
            brk_start: 0,
            mmap_next: 0x6000_0000,
            pid: std::process::id().into(),
            cwd: String::new(),
            guest_root: String::new(),
            exe_path: String::new(),
            stdin_buf: Vec::new(),
            stdin_pos: 0,
            stack_lo: 0,
            stack_hi: 0,
            dir_pos: std::collections::BTreeMap::new(),
            sig_mask: 0,
            umask: 0o22,
            mono_start: None,
            wait_start: None,
            reported: Vec::new(),
        }
    }

    /// syscall のバッファアクセスが伸ばし得るスタック窓を設定する。
    /// ローダが `Growth` に渡す `[limit, top)` と同じ範囲。
    pub fn set_stack_window(&mut self, lo: u64, hi: u64) {
        self.stack_lo = lo;
        self.stack_hi = hi;
    }

    /// `[addr, addr+len)` の未マップページをスタック窓の中で割付る。
    fn grow_stack(&self, env: &mut BareEnv, addr: u64, len: u64) {
        if self.stack_hi <= self.stack_lo || len == 0 {
            return;
        }
        let first = addr & !(PAGE_SIZE - 1);
        let last = addr.wrapping_add(len - 1) & !(PAGE_SIZE - 1);
        let mut p = first;
        while p <= last {
            if p >= self.stack_lo
                && p < self.stack_hi
                && !env.backend.mem.is_mapped(PageNo(p / PAGE_SIZE))
            {
                let _ = env.backend.mem.map(VirtAddr(p), 1, Perms::RW);
            }
            p = p.wrapping_add(PAGE_SIZE);
            if p == 0 {
                break;
            }
        }
    }

    /// ゲストのルートを設定する（`--root`・テストの chroot 相当）。
    pub fn set_guest_root(&mut self, root: &str) {
        self.guest_root = root.to_string();
    }

    /// アクセス属性（常に LE・非整列許容）。
    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: Endian::Le,
            align: Align::Unaligned,
            kind,
        }
    }

    /// r`i` を読む（32 ビットレジスタを u64 へゼロ拡張）。
    fn rget(&self, env: &mut BareEnv, i: u32) -> u64 {
        u64::from(env.backend.get(sem::r_ref(i)))
    }

    /// r`i` へ書く（32 ビットに折り返す）。
    fn rset(&self, env: &mut BareEnv, i: u32, v: u64) {
        env.backend.set(sem::r_ref(i), (v & 0xffff_ffff) as u32);
    }

    /// 戻り値の約束: 成功は値、失敗は -errno（r0・32 ビット）。
    /// Ref: SRC-LINUX-HEXAGON-UAPI — kernel-asm/syscall.h
    /// （syscall_get_return_value は r00、IS_ERR_VALUE で失敗判定）。
    fn ret(&self, env: &mut BareEnv, r: Result<u64, u64>) {
        let v = match r {
            Ok(v) => v & 0xffff_ffff,
            Err(e) => (0u64.wrapping_sub(e)) & 0xffff_ffff,
        };
        self.rset(env, 0, v);
    }

    /// ゲストメモリから `n` バイト読む。
    fn get_bytes(&self, env: &mut BareEnv, addr: u64, n: usize) -> Result<Vec<u8>, u64> {
        let mut buf = vec![0u8; n.min(1 << 22)];
        if buf.is_empty() {
            return Ok(buf);
        }
        let a = addr & 0xffff_ffff;
        if env
            .backend
            .mem
            .read(VirtAddr(a), &mut buf, self.acc(AccessKind::DataRead))
            .is_err()
        {
            self.grow_stack(env, a, buf.len() as u64);
            env.backend
                .mem
                .read(VirtAddr(a), &mut buf, self.acc(AccessKind::DataRead))
                .map_err(|_| errno::EFAULT)?;
        }
        Ok(buf)
    }

    /// ゲストメモリへバイト列を書く。
    fn put_bytes(&self, env: &mut BareEnv, addr: u64, data: &[u8]) -> Result<(), u64> {
        let a = addr & 0xffff_ffff;
        if env.backend.mem.write(VirtAddr(a), data).is_err() {
            self.grow_stack(env, a, data.len() as u64);
            env.backend
                .mem
                .write(VirtAddr(a), data)
                .map_err(|_| errno::EFAULT)?;
        }
        Ok(())
    }

    /// ゲストの u32 を読む（LE）。
    fn mem_u32(&self, env: &mut BareEnv, addr: u64) -> u32 {
        let b = self.get_bytes(env, addr, 4).unwrap_or_default();
        u32::from_le_bytes(b[..4].try_into().unwrap_or([0; 4]))
    }

    /// ゲストの u32 を書く（LE）。
    fn put_u32(&self, env: &mut BareEnv, addr: u64, v: u32) -> Result<(), u64> {
        self.put_bytes(env, addr, &v.to_le_bytes())
    }

    /// ゲストの u64 を書く（LE）。
    fn put_u64(&self, env: &mut BareEnv, addr: u64, v: u64) -> Result<(), u64> {
        self.put_bytes(env, addr, &v.to_le_bytes())
    }

    /// ゲストの u64 を読む（LE）。
    fn mem_u64(&self, env: &mut BareEnv, addr: u64) -> u64 {
        let b = self.get_bytes(env, addr, 8).unwrap_or_default();
        u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]))
    }

    /// NUL 終端のゲスト文字列を読む。
    fn cstr(&self, env: &mut BareEnv, addr: u64) -> Result<String, u64> {
        let mut out = Vec::new();
        for i in 0..4096u64 {
            let b = self.get_bytes(env, addr + i, 1)?;
            if b[0] == 0 {
                return String::from_utf8(out).map_err(|_| errno::EINVAL);
            }
            out.push(b[0]);
        }
        Err(errno::ENAMETOOLONG)
    }

    /// ゲストパスをホストパスへ写す。dirfd は AT_FDCWD(-100)
    /// か `remember_path` で覚えたディレクトリ fd。
    /// 最終要素のシンボリックリンクは辿らない。root 配下にノードが
    /// 無い `/dev/*` はホストの devtmpfs へ通す。
    fn host_path(&self, dirfd: u64, path: &str) -> Option<String> {
        // dirfd は 32 ビットレジスタ値（AT_FDCWD=-100 は 0xffffff9c
        // として届く）。u32 に落として比較する。
        const AT_FDCWD: u32 = (-100i32) as u32;
        let cwd = if self.cwd.is_empty() { "/" } else { &self.cwd };
        if path.starts_with('/') || dirfd as u32 == AT_FDCWD {
            let r = if self.guest_root.is_empty() {
                crate::guest_path::join_guest_path(cwd, path)
            } else {
                crate::guest_path::resolve_guest_path(&self.guest_root, cwd, path)?
            };
            if !self.guest_root.is_empty()
                && path.starts_with("/dev/")
                && !std::path::Path::new(&r).exists()
            {
                return Some(path.to_string());
            }
            return Some(r);
        }
        let dir = self.fds.path_of(dirfd as u32)?;
        Some(format!("{}/{}", dir.trim_end_matches('/'), path))
    }

    /// `host_path` に最終要素のシンボリックリンク解釈を重ねる。
    fn host_path_followed(&self, dirfd: u64, path: &str) -> Option<String> {
        const AT_FDCWD: u32 = (-100i32) as u32;
        if path.starts_with('/') || dirfd as u32 == AT_FDCWD {
            let cwd = if self.cwd.is_empty() { "/" } else { &self.cwd };
            if self.guest_root.is_empty() {
                return Some(crate::guest_path::join_guest_path(cwd, path));
            }
            let r = crate::guest_path::resolve_guest_path_links(&self.guest_root, cwd, path)?;
            if path.starts_with("/dev/") && !std::path::Path::new(&r).exists() {
                return Some(path.to_string());
            }
            return Some(r);
        }
        // dirfd 相対: 先に連結してから辿る（最小近似）。
        let p = self.host_path(dirfd, path)?;
        if self.guest_root.is_empty() {
            return Some(p);
        }
        crate::guest_path::resolve_guest_path_links(&self.guest_root, "/", &p)
    }

    /// ソケット系 syscall を `sock` 正準層へ委譲する。待ち要求は
    /// 単一スレッド消化で進め、進行不能はデッドロックとして報告。
    /// 戻り値 Err はゲスト errno（asm-generic と同値）。
    pub(super) fn sock_call(
        &mut self,
        env: &mut BareEnv,
        name: &str,
        a: &[u64; 6],
    ) -> Result<u64, u64> {
        let abi = crate::sock::SockAbi::generic(4, Endian::Le);
        let map = crate::sock::unix_path_map(&self.guest_root, &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, a, &map, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("hexagon: deadlock in fd wait");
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
        a: &[u64; 6],
    ) -> Result<u64, u64> {
        // hexagon は asm-generic：32 ビットでも timespec は 64 ビット幅。
        let mut abi = crate::wait::WaitAbi::generic(4, 8, Endian::Le);
        abi.epoll_ev_size = 16;
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, a, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("hexagon: deadlock in fd wait");
                }
                Err(u64::from((abi.errno)(e)))
            }
            None => Err(errno::ENOSYS),
        }
    }
}

/// `handle_trap` 内の syscall ディスパッチ。
impl TrapHandler for Linux {
    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        // Linux hexagon の syscall 発行点は trap0(#1)。
        // それ以外の trap0 番号・trap1 は未実装として止める。
        // Ref: SRC-LINUX-HEXAGON-UAPI — kernel/vm_entry.S
        // （`do_trap0(#1)` が syscall 入口）。
        if code != 1 {
            return TrapOutcome::Unimplemented;
        }
        let nr_ = self.rget(env, 6);
        let a = [
            self.rget(env, 0),
            self.rget(env, 1),
            self.rget(env, 2),
            self.rget(env, 3),
            self.rget(env, 4),
            self.rget(env, 5),
        ];
        if std::env::var_os("POLYISA_HEXAGON_SYSCALL").is_some() {
            eprintln!(
                "hexagon: syscall {}({}) args={:x?}",
                hexagon::name(nr_).unwrap_or("?"),
                nr_,
                a
            );
        }
        if nr_ == nr::EXIT || nr_ == nr::EXIT_GROUP {
            return TrapOutcome::Exit((a[0] & 0xff) as u32);
        }
        let r = self.dispatch(env, nr_, a);
        if let Err(e) = r
            && e == errno::ENOSYS
            && !self.reported.contains(&nr_)
        {
            self.reported.push(nr_);
            eprintln!(
                "hexagon: 未実装の syscall {nr_}（{}）",
                hexagon::name(nr_).unwrap_or("?")
            );
        }
        self.ret(env, r);
        TrapOutcome::Handled
    }

    fn init_brk(&mut self, image_end: u64) {
        self.brk_start = (image_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        self.heap_end = self.brk_start;
    }
}
