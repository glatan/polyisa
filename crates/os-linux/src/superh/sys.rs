// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH Linux の syscall 処理。
//!
//! 規約（SRC-LINUX — arch/sh syscall 規約）:
//! - 発行点は `trapa #0x10`–`#0x1f`（即値は引数の個数分だけ使い分ける）。
//! - 番号は R3、引数は R4–R7・R0・R1、戻り値は R0。失敗は R0 = -errno。
//! - SH には SYSCALL 命令はなく、全て trapa 経由。
//!
//! 単一プロセス・単一スレッド模型: fork/clone/execve/パイプ系は
//! ENOSYS。シグナル枠組みは登録を受理するだけで
//! 配送しない。統計・時刻の一部は合成値。直列化はゲストエンディアンに
//! 従う（LE/BE 両対応）。
//! 信頼できないゲストバイナリには使わないこと。
// Ref: SRC-LINUX (7.3) — arch/sh/kernel/entry-common.S,
// arch/sh/kernel/syscalls/syscall.tbl.

use polyisa_engine::bare::BareEnv;
use polyisa_guest_superh::sem;
use polyisa_kernel::FdTable;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

use crate::{TrapHandler, TrapOutcome, superh};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
/// write/writev が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct SuperhIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// SuperH Linux の syscall 状態機械。
/// R3=番号、R4–R7・R0・R1=引数、R0=戻り値。
pub struct Linux {
    /// 標準出力・標準エラーの捕獲。テストが読む。
    pub io: SuperhIo,
    /// 開いたファイルの表（ゲスト fd 3 以降）。
    fds: FdTable,
    /// プログラムブレーク。0 は未初期化。
    heap_end: u64,
    /// brk 領域の開始（ELF の image_end）。`init_brk` が設定する。
    brk_start: u64,
    /// mmap の次に置く場所。init_brk から離して取る。
    mmap_next: u64,
    /// ファイル作成の umask。
    umask: u32,
    /// ホストから見たプロセス識別子。getpid/gettid が返す。
    pid: u64,
    /// ゲストの作業ディレクトリ。空はホストの作業ディレクトリ。
    cwd: String,
    /// 実行ファイルのパス。`readlinkat("/proc/self/exe")` が返す。
    pub exe_path: String,
    /// データアクセスのエンディアン（ELF から実行ループが設定する）。
    pub endian: Endian,
    /// 標準入力へ供給するバイト。
    pub stdin_buf: Vec<u8>,
    stdin_pos: usize,
    /// MONOTONIC 時計の起点。
    mono_start: Option<std::time::Instant>,
    /// fd 待ちの時計起点。初回の待ちで立ち上げ、呼び出し間で共有。
    wait_start: Option<std::time::Instant>,
    /// ディレクトリ fd の getdents 位置（エントリの通し番号）。
    dir_pos: std::collections::HashMap<u32, usize>,
    /// 報告済みの未実装番号（一度だけ出す）。
    reported: Vec<u64>,
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

impl Linux {
    /// SuperH Linux の状態機械を作る。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: SuperhIo::default(),
            fds: FdTable::default(),
            heap_end: 0,
            brk_start: 0,
            mmap_next: 0x7000_0000,
            umask: 0o22,
            pid: std::process::id().into(),
            cwd: String::new(),
            exe_path: String::new(),
            endian: Endian::Le,
            stdin_buf: Vec::new(),
            stdin_pos: 0,
            mono_start: None,
            wait_start: None,
            dir_pos: std::collections::HashMap::new(),
            reported: Vec::new(),
        }
    }

    /// ゲストエンディアンのバイト列を u32 にする。
    fn u32_of(&self, b: &[u8]) -> u32 {
        match self.endian {
            Endian::Le => u32::from_le_bytes(b[..4].try_into().unwrap_or([0; 4])),
            Endian::Be => u32::from_be_bytes(b[..4].try_into().unwrap_or([0; 4])),
        }
    }

    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: self.endian,
            align: Align::Unaligned,
            kind,
        }
    }

    /// ゲストメモリから `n` バイト読む。
    fn get_bytes(&self, env: &mut BareEnv, addr: u64, n: usize) -> Result<Vec<u8>, u64> {
        let mut buf = vec![0u8; n.min(1 << 22)];
        if buf.is_empty() {
            return Ok(buf);
        }
        env.backend
            .mem
            .read(VirtAddr(addr), &mut buf, self.acc(AccessKind::DataRead))
            .map_err(|_| u64::from(superh::errno::EFAULT))?;
        Ok(buf)
    }

    /// ゲストメモリへバイト列を書く。
    fn put_bytes(&self, env: &mut BareEnv, addr: u64, data: &[u8]) -> Result<(), u64> {
        env.backend
            .mem
            .write(VirtAddr(addr), data)
            .map_err(|_| u64::from(superh::errno::EFAULT))
    }

    /// ゲストエンディアンで u16 を書く。
    fn put16(&self, env: &mut BareEnv, addr: u64, v: u16) -> Result<(), u64> {
        let b = match self.endian {
            Endian::Le => v.to_le_bytes(),
            Endian::Be => v.to_be_bytes(),
        };
        self.put_bytes(env, addr, &b)
    }

    /// ゲストエンディアンで u32 を書く。
    fn put32(&self, env: &mut BareEnv, addr: u64, v: u32) -> Result<(), u64> {
        let b = match self.endian {
            Endian::Le => v.to_le_bytes(),
            Endian::Be => v.to_be_bytes(),
        };
        self.put_bytes(env, addr, &b)
    }

    /// ゲストエンディアンで u64 を書く。
    fn put64(&self, env: &mut BareEnv, addr: u64, v: u64) -> Result<(), u64> {
        let b = match self.endian {
            Endian::Le => v.to_le_bytes(),
            Endian::Be => v.to_be_bytes(),
        };
        self.put_bytes(env, addr, &b)
    }

    /// ゲストエンディアンで u32 を読む（失敗時 0）。
    fn mem_u(&self, env: &mut BareEnv, addr: u64) -> u64 {
        let mut b = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(addr), &mut b, self.acc(AccessKind::DataRead))
            .map_or(0, |()| u64::from(self.u32_of(&b)))
    }

    /// NUL 終端のゲスト文字列を読む。
    fn get_cstr(&self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u64> {
        let mut out = Vec::new();
        let acc = self.acc(AccessKind::DataRead);
        for a in (addr..).take(4096) {
            let mut b = [0u8; 1];
            if env.backend.mem.read(VirtAddr(a), &mut b, acc).is_err() {
                return Err(u64::from(superh::errno::EFAULT));
            }
            if b[0] == 0 {
                return Ok(out);
            }
            out.push(b[0]);
        }
        Err(u64::from(superh::errno::ENAMETOOLONG))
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
    /// 副番号の展開を含む）。待ち要求は単一スレッド消化で進め、
    /// 進行不能はデッドロックとして報告。
    pub(super) fn sock_call(
        &mut self,
        env: &mut BareEnv,
        nr: u64,
        a: &[u64; 6],
    ) -> Result<u64, u64> {
        let Some(name) = superh::name(nr) else {
            return Err(u64::from(superh::errno::ENOSYS));
        };
        let abi = crate::sock::SockAbi::generic(4, self.endian);
        let map = crate::sock::unix_path_map("", &self.cwd);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, a, &map, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("superh: deadlock in fd wait");
                }
                Err(u64::from((abi.errno)(e)))
            }
            None => Err(u64::from(superh::errno::ENOSYS)),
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
        nr: u64,
        a: &[u64; 6],
    ) -> Result<u64, u64> {
        let Some(name) = superh::name(nr) else {
            return Err(u64::from(superh::errno::ENOSYS));
        };
        let abi = crate::wait::WaitAbi::generic(4, 4, self.endian);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, a, 0, &mono) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("superh: deadlock in fd wait");
                }
                Err(u64::from((abi.errno)(e)))
            }
            None => Err(u64::from(superh::errno::ENOSYS)),
        }
    }
}

impl TrapHandler for Linux {
    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        // `trapa #0x10`-`#0x1f` が syscall 発行点。
        if !(superh::TRAPA_SYS_BASE..=superh::TRAPA_SYS_TOP).contains(&code) {
            return TrapOutcome::Unimplemented;
        }
        let r = |env: &mut BareEnv, i: u8| env.backend.get(sem::R(i).state());
        let nr = u64::from(r(env, 3));
        let a = [
            u64::from(r(env, 4)),
            u64::from(r(env, 5)),
            u64::from(r(env, 6)),
            u64::from(r(env, 7)),
            u64::from(r(env, 0)),
            u64::from(r(env, 1)),
        ];
        if trace() {
            let name = superh::name(nr).unwrap_or("?");
            eprintln!(
                "sys {nr} {name} pc={:#x} a0={:#x} a1={:#x} a2={:#x} a3={:#x} a4={:#x} a5={:#x}",
                env.pc, a[0], a[1], a[2], a[3], a[4], a[5]
            );
        }
        match nr {
            superh::nr::EXIT | superh::nr::EXIT_GROUP => TrapOutcome::Exit(a[0] as u32),
            _ => {
                let ret = match self.syscall(env, nr, &a) {
                    Ok(v) => v & 0xffff_ffff,
                    Err(err) => (0u64).wrapping_sub(err),
                };
                env.backend.set(sem::R(0).state(), ret as u32);
                TrapOutcome::Handled
            }
        }
    }

    fn init_brk(&mut self, image_end: u64) {
        let e = image_end.div_ceil(4096) * 4096;
        self.brk_start = e;
        self.heap_end = e;
        self.mmap_next = e + 0x800_0000;
    }
}

/// syscall トレースのスイッチ。
fn trace() -> bool {
    std::env::var_os("POLYISA_SUPERH_SYSCALLS").is_some()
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

/// ホストの errno をゲスト errno に写す。SH の errno は
/// asm-generic でホスト Linux と同じ番号なので恒等写しでよい
/// （未知は EIO に畳む）。
fn host_errno(e: Option<i32>) -> u64 {
    let e = e.unwrap_or(superh::errno::EIO as i32);
    if e <= 0 || e > 133 {
        u64::from(superh::errno::EIO)
    } else {
        u64::from(e as u32)
    }
}
