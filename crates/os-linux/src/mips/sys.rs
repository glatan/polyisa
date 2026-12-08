// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS Linux の syscall 処理。o32・n32・n64 を一つの実装で扱う。
//!
//! o32 は引数を a0–a3 とスタック（sp+16 以降）から取り、n32/n64 は
//! a0–a5 から取る。o32 の 64 ビット引数は偶数位置の語対で渡り、奇数位置に
//! 来るものはパッド語を一つ挟む。n32/n64 では 64 ビット引数は一本の
//! レジスタで渡る。エラーは a3=1 と v0=errno で返す。
//! errno は `mips::host_to_mips_errno` で MIPS の値に直す。
//!
//! `--root` 未指定時はホストのファイルへ直接アクセスする。
//! ここではホストのファイルに直接触る。信頼できないゲストバイナリには
//! 使わないこと。fork/clone/execve/パイプは未対応（ENOSYS）。
// Ref: SRC-LINUX (7.3).

use polyisa_engine::bare::BareEnv;
use polyisa_guest_mips::sem::Gpr;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

use crate::{TrapHandler, TrapOutcome, mips, mips_n32, mips_n64, mips_o32};

mod dispatch_64;
mod dispatch_o32;
mod fd_io;
mod fs_meta;
mod mem_proc;
#[cfg(test)]
mod tests;

/// ゲスト ABI。番号表・引数の取り出し・ポインタ幅が変わる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Abi {
    O32,
    N32,
    N64,
}

impl Abi {
    /// ポインタと `long` の幅。
    fn ptr_bits(self) -> u32 {
        match self {
            Abi::O32 | Abi::N32 => 32,
            Abi::N64 => 64,
        }
    }

    /// 番号から名前を引く（番号表は ABI ごと）。
    fn name(self, nr: u64) -> Option<&'static str> {
        match self {
            Abi::O32 => mips_o32::name(nr),
            Abi::N32 => mips_n32::name(nr),
            Abi::N64 => mips_n64::name(nr),
        }
    }

    /// 引数レジスタの数。o32 は 4、n32/n64 は 6。
    fn arg_regs(self) -> usize {
        match self {
            Abi::O32 => 4,
            Abi::N32 | Abi::N64 => 6,
        }
    }
}

/// o32 の write が集めたバイト。標準出力と標準エラーを分ける。
#[derive(Default)]
pub struct MipsIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// MIPS Linux の syscall 状態機械。
pub struct Linux {
    abi: Abi,
    endian: Endian,
    /// 標準入出力の capture。テストが読む。
    pub io: MipsIo,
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

impl Linux {
    /// o32 ABI の Linux 状態機械を作る。
    #[must_use]
    pub fn o32(endian: Endian) -> Self {
        Self::new(Abi::O32, endian)
    }

    /// n32 ABI。
    #[must_use]
    pub fn n32(endian: Endian) -> Self {
        Self::new(Abi::N32, endian)
    }

    /// n64 ABI。
    #[must_use]
    pub fn n64(endian: Endian) -> Self {
        Self::new(Abi::N64, endian)
    }

    /// ABI とエンディアンを指定して作る。ELF の形式に合わせる。
    #[must_use]
    pub fn new(abi: Abi, endian: Endian) -> Self {
        Self {
            abi,
            endian,
            io: MipsIo::default(),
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

    fn arg_regs(env: &mut BareEnv, i: usize) -> u64 {
        reg(env, (4 + i) as u8)
    }

    /// 引数 `i`（0 起算）を取り出す。o32 の 5 番目以降はスタックにある。
    fn arg(&self, env: &mut BareEnv, i: usize) -> u64 {
        let regs = self.abi.arg_regs();
        if i < regs {
            Self::arg_regs(env, i)
        } else {
            // o32 は sp+16 から 32 ビットずつ。n32/n64 は 7 番目以降が sp にある。
            let sp = reg(env, 29);
            let base = match self.abi {
                Abi::O32 => sp.wrapping_add(16),
                _ => sp,
            };
            let off = base.wrapping_add(((i - regs) * (self.abi.ptr_bits() as usize / 8)) as u64);
            self.mem_u(env, off)
        }
    }

    /// 取り出した引数列から 64 ビット引数を組み立てる。
    /// n32/n64 は一語（レジスタは 64 ビット）、o32 は偶数位置の二語。
    fn a64(&self, args: &[u64; 8], slot: usize) -> u64 {
        match self.abi {
            Abi::N32 | Abi::N64 => args[slot],
            _ => {
                let a = args[slot] & 0xffff_ffff;
                let b = args[slot + 1] & 0xffff_ffff;
                match self.endian {
                    Endian::Be => (a << 32) | b,
                    Endian::Le => (b << 32) | a,
                }
            }
        }
    }

    /// 呼び出し規約どおり結果を書き戻す。`v0` に値、`a3` に 0（成功）。
    fn ok(env: &mut BareEnv, v: u64) -> u64 {
        let _ = v;
        set_reg(env, 7, 0);
        v
    }

    /// エラー。`a3` に 1、`v0` に正の errno（MIPS の値）。
    fn fail(&self, env: &mut BareEnv, errno: u32) -> u64 {
        set_reg(env, 7, 1);
        u64::from(errno)
    }

    /// ホスト errno を MIPS errno に直して失敗を返す。
    fn fail_host(&self, env: &mut BareEnv, e: i32) -> u64 {
        self.fail(env, mips::host_to_mips_errno(e.max(0).unsigned_abs()))
    }

    /// 結果の書き戻し。戻り値 `r` を v0 に、a3 を 0 にする。
    fn ret(env: &mut BareEnv, r: u64) -> u64 {
        set_reg(env, 2, r);
        Self::ok(env, r)
    }

    /// 戻り値がポインタなら ABI 幅で包む。
    fn ret_ptr(&self, env: &mut BareEnv, r: u64) -> u64 {
        let r = match self.abi.ptr_bits() {
            32 => r & 0xffff_ffff,
            _ => r,
        };
        Self::ret(env, r)
    }

    fn acc(&self, kind: AccessKind) -> Access {
        Access {
            endian: self.endian,
            align: Align::Unaligned,
            kind,
        }
    }

    /// ポインタ幅の値をメモリから読む。
    fn mem_u(&self, env: &mut BareEnv, addr: u64) -> u64 {
        match self.abi.ptr_bits() {
            32 => {
                let mut b = [0u8; 4];
                env.backend
                    .mem
                    .read(VirtAddr(addr), &mut b, self.acc(AccessKind::DataRead))
                    .map_or(0, |()| {
                        u64::from(match self.endian {
                            Endian::Be => u32::from_be_bytes(b),
                            Endian::Le => u32::from_le_bytes(b),
                        })
                    })
            }
            _ => {
                let mut b = [0u8; 8];
                env.backend
                    .mem
                    .read(VirtAddr(addr), &mut b, self.acc(AccessKind::DataRead))
                    .map_or(0, |()| match self.endian {
                        Endian::Be => u64::from_be_bytes(b),
                        Endian::Le => u64::from_le_bytes(b),
                    })
            }
        }
    }

    /// ポインタ幅の値をメモリに書く。
    fn put_u(&self, env: &mut BareEnv, addr: u64, v: u64) -> bool {
        let bytes = match (self.abi.ptr_bits(), self.endian) {
            (32, Endian::Be) => (v as u32).to_be_bytes().to_vec(),
            (32, Endian::Le) => (v as u32).to_le_bytes().to_vec(),
            (_, Endian::Be) => v.to_be_bytes().to_vec(),
            (_, Endian::Le) => v.to_le_bytes().to_vec(),
        };
        env.backend.mem.write(VirtAddr(addr), &bytes).is_ok()
    }

    /// 固定サイズの値を書く（エンディアン適用）。
    fn put<N: NumBytes>(&self, env: &mut BareEnv, addr: u64, v: N) -> bool {
        env.backend
            .mem
            .write(VirtAddr(addr), &v.bytes(self.endian))
            .is_ok()
    }

    /// C 文字列を読む。上限 4096。
    fn read_cstr(&self, env: &mut BareEnv, addr: u64) -> Result<Vec<u8>, u32> {
        let mut out = Vec::new();
        let acc = self.acc(AccessKind::DataRead);
        for a in (addr..).take(4096) {
            let mut b = [0u8; 1];
            if env.backend.mem.read(VirtAddr(a), &mut b, acc).is_err() {
                return Err(mips::errno::EFAULT);
            }
            if b[0] == 0 {
                return Ok(out);
            }
            out.push(b[0]);
        }
        Err(mips::errno::ENAMETOOLONG)
    }

    fn read_bytes(&self, env: &mut BareEnv, addr: u64, len: usize) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u8; len.min(1 << 20)];
        if buf.is_empty() {
            return Ok(buf);
        }
        env.backend
            .mem
            .read(VirtAddr(addr), &mut buf, self.acc(AccessKind::DataRead))
            .map_err(|_| mips::errno::EFAULT)?;
        Ok(buf)
    }

    fn write_bytes(&self, env: &mut BareEnv, addr: u64, data: &[u8]) -> Result<(), u32> {
        env.backend
            .mem
            .write(VirtAddr(addr), data)
            .map_err(|_| mips::errno::EFAULT)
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

    fn fail_ret(&self, env: &mut BareEnv, errno: u32) -> Disp {
        Disp::Ret(self.fail(env, errno))
    }

    fn fail_ret_host(&self, env: &mut BareEnv, e: std::io::Error) -> Disp {
        Disp::Ret(self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)))
    }

    /// ソケット系 syscall を `sock` 正準層へ委譲する（socketcall
    /// 副番号の展開を含む）。errno・SO_*・O_* は MIPS 独自系。
    /// 待ち要求は単一スレッド消化で進め、進行不能はデッドロック
    /// として報告する。
    fn sock_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 8]) -> Disp {
        let mut abi = crate::sock::SockAbi::generic((self.abi.ptr_bits() / 8) as u8, self.endian);
        abi.errno = mips::host_to_mips_errno;
        abi.so_to_host = crate::sock::so_odd_to_host;
        abi.sock_nonblock = 0x80; // mips O_NONBLOCK
        abi.sock_cloexec = 0x80000; // mips O_CLOEXEC
        let map = crate::sock::unix_path_map("", &self.cwd);
        let a6: &[u64; 6] = args[..6].try_into().unwrap_or(&[0; 6]);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::sock::drive(&mut self.fds, &abi, env, name, a6, &map, 0, &mono) {
            Some(Ok(v)) => ret(Self::ok(env, v)),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("mips: deadlock in fd wait");
                }
                self.fail_ret(env, (abi.errno)(e))
            }
            None => self.fail_ret(env, mips::errno::ENOSYS),
        }
    }

    /// 待ち合わせ系 syscall を `wait` 正準層へ委譲する。
    /// errno・O_* は MIPS 独自系。時刻幅は o32/n32=4・n64=8。
    /// fd 待ち用の時計起点。初回の待ちで立ち上げ、呼び出し間で
    /// 共有する（timerfd の期限を跨呼び出しで揃える）。
    fn wait_epoch(&mut self) -> std::time::Instant {
        *self.wait_start.get_or_insert_with(std::time::Instant::now)
    }

    fn wait_call(&mut self, env: &mut BareEnv, name: &str, args: &[u64; 8]) -> Disp {
        let w = (self.abi.ptr_bits() / 8) as u8;
        let mut abi = crate::wait::WaitAbi::generic(w, w, self.endian);
        abi.errno = mips::host_to_mips_errno;
        abi.nonblock = 0x80; // mips O_NONBLOCK
        abi.cloexec = 0x80000; // mips O_CLOEXEC
        abi.epoll_ev_size = 16; // mips は u64 を 8 バイト整列（EPOLL_PACKED なし）
        let a6: &[u64; 6] = args[..6].try_into().unwrap_or(&[0; 6]);
        let t0 = self.wait_epoch();
        let mono = move || t0.elapsed().as_nanos() as u64;
        match crate::wait::drive(&mut self.fds, &abi, env, name, a6, 0, &mono) {
            Some(Ok(v)) => ret(Self::ok(env, v)),
            Some(Err(e)) => {
                if e == crate::sock::errno::EDEADLK {
                    eprintln!("mips: deadlock in fd wait");
                }
                self.fail_ret(env, (abi.errno)(e))
            }
            None => self.fail_ret(env, mips::errno::ENOSYS),
        }
    }
}

/// `statfs` 系のバッファ形式。MIPS の uapi が定める三つの並び。
#[derive(Clone, Copy, PartialEq, Eq)]
enum FsLayout {
    /// o32/n32 の `statfs`: u32 の列。68 バイト。
    Short,
    /// 32 ビット ABI の `statfs64`: u32 頭 + パッド + u64 群。92 バイト。
    W64,
    /// n64 の `statfs`: u64 の列。128 バイト。
    Full,
}

impl FsLayout {
    fn size(self) -> usize {
        match self {
            FsLayout::Short => 68,
            FsLayout::W64 => 92,
            FsLayout::Full => 128,
        }
    }
}

/// `read` 系で返す実体。
enum ReadFd<'a> {
    Stdin,
    File(&'a mut std::fs::File),
}

/// `write` 系で返す実体。
enum WriteFd<'a> {
    Stdout,
    Stderr,
    File(&'a mut std::fs::File),
}

fn reg(env: &mut BareEnv, i: u8) -> u64 {
    if i == 0 {
        0
    } else {
        env.backend.get(Gpr(i).state())
    }
}

fn get_reg(env: &mut BareEnv, i: u8) -> u64 {
    reg(env, i)
}

fn set_reg(env: &mut BareEnv, i: u8, v: u64) {
    if i != 0 {
        env.backend.set(Gpr(i).state(), v);
    }
}

/// エンディアンを取る数値のバイト化。
trait NumBytes {
    fn bytes(&self, e: Endian) -> Vec<u8>;
}

struct U32x(u32);
struct U64x(u64);

// put<> の型引数に使うマーカー。

impl NumBytes for U32x {
    fn bytes(&self, e: Endian) -> Vec<u8> {
        match e {
            Endian::Be => self.0.to_be_bytes().to_vec(),
            Endian::Le => self.0.to_le_bytes().to_vec(),
        }
    }
}

impl NumBytes for U64x {
    fn bytes(&self, e: Endian) -> Vec<u8> {
        match e {
            Endian::Be => self.0.to_be_bytes().to_vec(),
            Endian::Le => self.0.to_le_bytes().to_vec(),
        }
    }
}

impl TrapHandler for Linux {
    /// `brk` の初期値。ローダが像の末尾を渡す。
    fn init_brk(&mut self, image_end: u64) {
        self.heap_end = image_end;
        // mmap アリーナはヒープ直上には置かない。向上する brk と
        // 向上する mmap が衝突し、map() の重複書きが既存ページを
        // ゼロ初期化で上書きするため。
        self.mmap_next = image_end.div_ceil(0x1000) * 0x1000 + 0x800_0000;
    }

    fn handle_trap(&mut self, env: &mut BareEnv, _code: u32) -> TrapOutcome {
        let nr = reg(env, 2) & 0xffff_ffff;
        let base = match self.abi {
            Abi::O32 => 4000,
            Abi::N32 => 6000,
            Abi::N64 => 5000,
        };
        let off = nr.wrapping_sub(base);
        let abi = self.abi;
        if std::env::var_os("POLYISA_MIPS_SYSCALLS").is_some() {
            let name = abi.name(nr).unwrap_or("?");
            eprintln!(
                "sys {nr} {name} a0={:#x} a1={:#x}",
                reg(env, 4),
                reg(env, 5)
            );
        }
        let r = match abi {
            Abi::O32 => self.dispatch_o32(env, off),
            Abi::N32 => self.dispatch_64(env, off, mips_n32::name(nr)),
            Abi::N64 => self.dispatch_64(env, off, mips_n64::name(nr)),
        };
        match r {
            Disp::Ret(v) => {
                set_reg(env, 2, v);
                TrapOutcome::Handled
            }
            Disp::Exit(code) => TrapOutcome::Exit(code),
            Disp::Unimpl => {
                let name = abi.name(nr).unwrap_or("?");
                if !self.reported.contains(&nr) {
                    self.reported.push(nr);
                    eprintln!("mips {abi:?}: 未実装の syscall {nr}（{name}）");
                }
                set_reg(env, 2, u64::from(mips::errno::ENOSYS));
                set_reg(env, 7, 1);
                TrapOutcome::Handled
            }
        }
    }
}

enum Disp {
    /// v0 に書く値（a3 は個別に書く）。
    Ret(u64),
    Exit(u32),
    /// 未実装。ENOSYS を返して続ける。
    Unimpl,
}

/// dispatch の戻りを作る。ok() は a3=0、fail() は a3=1 を書いたうえで値を返す。
fn ret(v: u64) -> Disp {
    Disp::Ret(v)
}
