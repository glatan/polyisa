// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ARM（AArch32・EABI）Linux の syscall 処理。
//!
//! 引数は r0–r5（7 個目以降はスタック）、番号は r7、戻り値は r0。
//! 失敗は r0 = -errno（負の値）で返す。errno・`O_*`/`MAP_*` の値は
//! asm-generic と同じなのでホストの errno をそのまま使う。
//!
//! `--root` 未指定時はホストのファイルへ直接アクセスする。
//! ここではホストのファイルに直接触る。信頼できないゲストバイナリには
//! 使わないこと。fork/clone/execve/パイプは未対応（ENOSYS）。
// Ref: SRC-LINUX (7.3).

use polyisa_engine::bare::BareEnv;
use polyisa_guest_arm::sem::Gpr;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

use crate::{TrapHandler, TrapOutcome, arm};

mod dispatch;
mod fd_io;
mod fs_meta;
mod mem_proc;
/// ARM の write が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct ArmIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// ARM Linux の syscall 状態機械。EABI（r7=番号、r0–r5=引数）。
pub struct Linux {
    /// 標準入出力の capture。テストが読む。
    pub io: ArmIo,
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
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

impl Linux {
    /// EABI の Linux 状態機械を作る。データはリトルエンディアン。
    #[must_use]
    pub fn new() -> Self {
        Self {
            io: ArmIo::default(),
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
        }
    }

    fn pid(&mut self) -> u64 {
        if self.pid == 0 {
            self.pid = 1;
        }
        self.pid
    }

    /// 引数 `i`（0 起算）を取り出す。6 個まではレジスタ、以降はスタック。
    fn arg(&self, env: &mut BareEnv, i: usize) -> u64 {
        if i < 6 {
            reg(env, i as u8)
        } else {
            let sp = reg(env, 13);
            self.mem_u(env, sp.wrapping_add(((i - 6) * 4) as u64))
        }
    }

    /// レジスタから 64 ビット引数を組み立てる（ARM は偶奇のペア。
    /// `lo` が小さい側の語。アライメントの丸めは呼び出し側が行う）。
    fn pair(&self, env: &mut BareEnv, lo_slot: usize) -> u64 {
        let a = self.arg(env, lo_slot) & 0xffff_ffff;
        let hi = self.arg(env, lo_slot + 1) & 0xffff_ffff;
        (hi << 32) | a
    }

    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: Endian::Le,
            align: Align::Unaligned,
            kind,
        }
    }

    /// 32 ビット値をメモリから読む。
    fn mem_u(&self, env: &mut BareEnv, addr: u64) -> u64 {
        let mut b = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(addr), &mut b, self.acc(AccessKind::DataRead))
            .map_or(0, |()| u64::from(u32::from_le_bytes(b)))
    }

    /// ポインタ幅（32 ビット）の値をメモリに書く。
    fn put_u(&self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &(v as u32).to_le_bytes())
            .is_ok()
    }

    /// 32 ビット値を書く。
    fn put32(&self, env: &mut BareEnv, addr: u64, v: u32) -> bool {
        self.put_u(env, addr, u64::from(v))
    }

    /// 64 ビット値を書く。
    fn put64(&self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_le_bytes())
            .is_ok()
    }

    /// 16 ビット値を書く。
    fn put16(&self, env: &mut BareEnv, addr: u64, v: u16) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.to_le_bytes())
            .is_ok()
    }

    /// C 文字列を読む。上限 4096。
    fn read_cstr(&self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u32> {
        let mut out = Vec::new();
        let acc = self.acc(AccessKind::DataRead);
        for a in (addr..).take(4096) {
            let mut b = [0u8; 1];
            if env.backend.mem.read(VirtAddr(a), &mut b, acc).is_err() {
                return Err(arm::errno::EFAULT);
            }
            if b[0] == 0 {
                return Ok(out);
            }
            out.push(b[0]);
        }
        Err(arm::errno::ENAMETOOLONG)
    }

    fn read_bytes(&self, env: &mut BareEnv, addr: u64, len: usize) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u8; len.min(1 << 20)];
        if buf.is_empty() {
            return Ok(buf);
        }
        env.backend
            .mem
            .read(VirtAddr(addr), &mut buf, self.acc(AccessKind::DataRead))
            .map_err(|_| arm::errno::EFAULT)?;
        Ok(buf)
    }

    fn write_bytes(&self, env: &mut BareEnv, addr: u64, data: &[u8]) -> Result<(), u32> {
        env.backend
            .mem
            .write(VirtAddr(addr), data)
            .map_err(|_| arm::errno::EFAULT)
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

    /// ソケット系 syscall を `sock` 正準層へ委譲する。待ち要求は
    /// 単一スレッド消化で進め、進行不能はデッドロックとして報告。
    fn sock_call(&mut self, env: &mut BareEnv, n: u64, args: &[u64; 8]) -> Disp {
        let Some(name) = arm::name(n) else {
            return fail_ret(arm::errno::ENOSYS);
        };
        let abi = crate::sock::SockAbi::generic(4, Endian::Le);
        let map = crate::sock::unix_path_map("", &self.cwd);
        let a6: &[u64; 6] = args[..6].try_into().unwrap_or(&[0; 6]);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, a6, &map, 0, &mono) {
            Some(Ok(v)) => ok_ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("arm: deadlock in fd wait");
                }
                fail_ret((abi.errno)(e))
            }
            None => fail_ret(arm::errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall の正準層呼び出し。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    fn wait_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 8]) -> Disp {
        let mut abi = crate::wait::WaitAbi::generic(4, 4, Endian::Le);
        abi.old_select = true; // oabi select(82) uses the packed-args form
        abi.epoll_ev_size = 16; // arm は u64 を 8 バイト整列（EPOLL_PACKED なし）
        let a6: &[u64; 6] = args[..6].try_into().unwrap_or(&[0; 6]);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, a6, 0, &mono) {
            Some(Ok(v)) => ok_ret(v),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("arm: deadlock in fd wait");
                }
                fail_ret((abi.errno)(e))
            }
            None => fail_ret(arm::errno::ENOSYS),
        }
    }
}

/// syscall トレースのスイッチ。
fn trace() -> bool {
    std::env::var_os("POLYISA_ARM_SYSCALLS").is_some()
}

fn reg(env: &mut BareEnv, i: u8) -> u64 {
    u64::from(env.backend.get(Gpr(i).state()))
}

fn set_reg(env: &mut BareEnv, i: u8, v: u64) {
    env.backend.set(Gpr(i).state(), v as u32);
}

/// 戻り値が -errno か。
fn is_err_r(v: u64) -> bool {
    let v = v as u32 as i32;
    (-4096..0).contains(&v)
}

/// 成功の戻り値（r0 に置く値そのもの）。
fn ret(v: u64) -> u64 {
    v & 0xffff_ffff
}

/// 失敗。r0 = -errno。
fn fail(errno: u32) -> u64 {
    u64::from(errno.wrapping_neg())
}

/// ホスト errno を ARM errno（asm-generic と同じ番号）に写して失敗を返す。
fn fail_host(e: i32) -> u64 {
    fail(e.unsigned_abs())
}

/// dispatch の戻り。
enum Disp {
    /// r0 に書く値。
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
        let nr = reg(env, 7) & 0xffff_ffff;
        if trace() {
            let name = arm::name(nr).unwrap_or("?");
            eprintln!(
                "sys {nr} {name} a0={:#x} a1={:#x}",
                reg(env, 0),
                reg(env, 1)
            );
        }
        let r = self.dispatch(env, nr);
        match r {
            Disp::Ret(v) => {
                set_reg(env, 0, v);
                TrapOutcome::Handled
            }
            Disp::Exit(code) => TrapOutcome::Exit(code),
            Disp::Unimpl => {
                let name = arm::name(nr).unwrap_or("?");
                if !self.reported.contains(&nr) {
                    self.reported.push(nr);
                    eprintln!("arm: 未実装の syscall {nr}（{name}）");
                }
                set_reg(env, 0, fail(arm::errno::ENOSYS));
                TrapOutcome::Handled
            }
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
