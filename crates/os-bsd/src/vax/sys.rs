// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 4.3BSD-Reno パーソナリティの実装。a.out の配置、初期スタック、
//! `chmk` のシステムコール機械、ファイル系・`break`/`sbrk`・`exit`。
//!
//! この裸モデルは VAX の仮想記憶を通さない —— ユーザの仮想
//! アドレスがそのまま物理メモリになる（VA=PA）。P0 空間
//! （0x0000_0000..0x3fff_ffff）に text/data/bss とヒープを置き、
//! P1 空間の上端近くにスタックを張る。
//!
//! 引数規約は `vax` モジュールの文書のとおり。
//! Ref: SPEC-BSD-43.
// と同じ近似（単一プロセス・root 模型）を取る ——
// BSD 側の行は OS6 で別途立てる。

use std::collections::HashMap;

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{TrapHandler, TrapOutcome};
use polyisa_guest_vax::{psl, reg, sem};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};

use super::{NAMES, errno, sig};

mod dispatch;
mod exec_load;
mod fd_io;
#[cfg(test)]
mod tests;

/// スタックの上端（P1 空間側。USRSTACK の近似）。
const STACK_TOP: u32 = 0x7fff_0000;
/// 起きてから張るスタック量（512 KiB）。
const STACK_SZ: u32 = 0x8_0000;

/// P0 空間の上端。
const P0_TOP: u64 = 0x4000_0000;

/// fd の上限（getdtablesize の値と同じ）。
const NOFILE: u32 = 64;

/// `write` 系で捕まえた標準出力と標準エラー、標準入力の供給列。
#[derive(Default)]
pub struct BsdIo {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// 標準入力に返す列。`read(0)` はこれを `stdin_pos` から出す。
    pub stdin: Vec<u8>,
    /// `stdin` の消費済み先頭位置。
    pub stdin_pos: usize,
    /// close(0-2) で立つ。消した stdio を次の open が拾える。
    pub closed: [bool; 3],
    /// stdio を複写した fd → 元の stdio 番号。
    alias: HashMap<u32, u32>,
}

/// パイプの読み側（`kernel::PipeTable` の id）。
struct PipeEnd {
    id: u64,
    read: bool,
}

/// 4.3BSD-Reno（VAX）の syscall 状態機械。
pub struct Bsd {
    /// 標準入出力の capture。テストが読む。
    pub io: BsdIo,
    /// ゲスト fd 3 以降のホストファイル表。
    fds: polyisa_kernel::FdTable,
    /// fd 0-2 に置かれたホストファイル（open/dup2 で stdio を
    /// 置き換えたもの）。
    low_files: [Option<std::fs::File>; 3],
    /// ディレクトリ fd（read は EISDIR、列挙は getdirentries）。
    dirs: HashMap<u32, DirFd>,
    /// パイプ端の表。
    pipes: HashMap<u32, PipeEnd>,
    pipe_tab: polyisa_kernel::PipeTable,
    /// ゲストルートのホストパス。空はホストの `cwd` 起点。
    root: String,
    /// ゲストの作業ディレクトリ。
    cwd: String,
    /// プログラムブレーク（仮想アドレス）。
    brk: u32,
    /// データの先頭（brk の下限）。
    data_lo: u32,
    /// getpid が返す識別子。
    pid: u32,
    /// `umask` の現値。
    umask: u32,
    /// シグナルマスク（配送経路はない ——）。
    sigmask: u32,
    /// ハンドラ表（ssig/sigvec が記録するだけで呼ばれない）。
    sigh: [SigEnt; 32],
    /// sigstack の置き場（受理のみ）。
    sigstack: (u32, u32),
    /// 一度だけ報告した未実装 syscall。
    reported: Vec<u32>,
}

/// ディレクトリ fd の記録。
#[derive(Clone)]
struct DirFd {
    /// ホスト側の実パス。
    host: String,
    /// ゲスト側のパス（fchdir の cwd 用）。
    guest: String,
    /// getdirentries の合成ストリーム内オフセット。
    pos: u64,
}

/// sigvec/ssig が保持するハンドラ記録（{handler, mask, flags}）。
#[derive(Clone, Copy, Default)]
struct SigEnt {
    handler: u32,
    mask: u32,
    flags: u32,
}

impl Default for Bsd {
    fn default() -> Self {
        Self::new("")
    }
}

/// dispatch の戻り。
enum Disp {
    /// r0 に置く値（成功）。
    Ret(u32),
    /// r0・r1 に置く 2 語の値。
    Ret2(u32, u32),
    /// errno で失敗。
    Fail(u32),
    /// プロセス終了。
    Exit(u32),
}

impl Bsd {
    /// パーソナリティを作る。`root` はゲストパスを引くホスト側の
    /// ルート（空ならルート閉じ込めなし）。
    #[must_use]
    pub fn new(root: &str) -> Self {
        Self {
            io: BsdIo::default(),
            fds: polyisa_kernel::FdTable::default(),
            low_files: [None, None, None],
            dirs: HashMap::new(),
            pipes: HashMap::new(),
            pipe_tab: polyisa_kernel::PipeTable::default(),
            root: root.to_string(),
            cwd: "/".to_string(),
            brk: 0,
            data_lo: 0,
            pid: 42,
            umask: 0o22,
            sigmask: 0,
            sigh: [SigEnt::default(); 32],
            sigstack: (0, 0),
            reported: Vec::new(),
        }
    }

    // ---- メモリアクセス（VA=PA） ----

    fn acc(kind: AccessKind) -> Access {
        Access {
            endian: Endian::Le,
            align: Align::Unaligned,
            kind,
        }
    }

    fn r32(env: &BareEnv, va: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        env.backend
            .mem
            .read(VirtAddr(va), &mut b, Self::acc(AccessKind::DataRead))
            .ok()?;
        Some(u32::from_le_bytes(b))
    }

    fn w32(env: &mut BareEnv, va: u64, v: u32) -> bool {
        env.backend
            .mem
            .write(VirtAddr(va), &v.to_le_bytes())
            .is_ok()
    }

    fn w16(env: &mut BareEnv, va: u64, v: u16) -> bool {
        env.backend
            .mem
            .write(VirtAddr(va), &v.to_le_bytes())
            .is_ok()
    }

    /// `ap` 起点の第 `i` 引数（4(ap) から 32 ビットずつ）。
    fn ag(env: &BareEnv, ap: u32, i: u32) -> u32 {
        Self::r32(env, u64::from(ap) + 4 + 4 * u64::from(i)).unwrap_or(0)
    }

    /// ゲストの読み出し（呼び側は長さを制限済み）。
    fn read_bytes(&self, env: &BareEnv, va: u64, n: usize) -> Result<Vec<u8>, u32> {
        let mut v = vec![0u8; n.min(1 << 20)];
        env.backend
            .mem
            .read(VirtAddr(va), &mut v, Self::acc(AccessKind::DataRead))
            .map_err(|_| errno::EFAULT)?;
        Ok(v)
    }

    fn write_bytes(&self, env: &mut BareEnv, va: u64, data: &[u8]) -> Result<(), u32> {
        env.backend
            .mem
            .write(VirtAddr(va), data)
            .map_err(|_| errno::EFAULT)
    }

    /// NUL 終端の文字列を読む。
    fn read_cstr(&self, env: &BareEnv, va: u64) -> Result<String, u32> {
        let mut v = Vec::new();
        for i in 0..4096u64 {
            let mut b = [0u8];
            env.backend
                .mem
                .read(VirtAddr(va + i), &mut b, Self::acc(AccessKind::DataRead))
                .map_err(|_| errno::EFAULT)?;
            if b[0] == 0 {
                return String::from_utf8(v).map_err(|_| errno::EINVAL);
            }
            v.push(b[0]);
        }
        Err(errno::ENAMETOOLONG)
    }

    // ---- パス解決 ----

    /// ゲストパスを正規化した絶対形にする（`..` はルートで飽和）。
    fn guest_abs(&self, g: &str) -> String {
        let abs = if g.starts_with('/') {
            g.to_string()
        } else {
            format!("{}/{}", self.cwd.trim_end_matches('/'), g)
        };
        let mut segs: Vec<&str> = Vec::new();
        for s in abs.split('/') {
            match s {
                "" | "." => {}
                ".." => {
                    segs.pop();
                }
                _ => segs.push(s),
            }
        }
        format!("/{}", segs.join("/"))
    }

    /// ゲストパスをルート内に解決する（`..` はルートで飽和）。
    fn resolve(&self, g: &str) -> Option<String> {
        let abs = self.guest_abs(g);
        Some(if self.root.is_empty() {
            abs
        } else {
            format!("{}{}", self.root.trim_end_matches('/'), abs)
        })
    }

    /// ゲストパスをホスト側に解決する（`open` 系の入口）。
    fn host_path(&self, env: &BareEnv, addr: u64) -> Result<String, u32> {
        let g = self.read_cstr(env, addr)?;
        self.resolve(&g).ok_or(errno::EACCES)
    }

    // ---- fd ----

    /// 次に使える fd（最小の空き。stdio を消した fd 0-2 も候補）。
    fn alloc_fd(&mut self) -> Option<u32> {
        (0..NOFILE).find(|&fd| !self.fd_used(fd))
    }

    fn fd_used(&self, fd: u32) -> bool {
        self.fds.ent(fd).is_some()
            || self.dirs.contains_key(&fd)
            || self.pipes.contains_key(&fd)
            || self.io.alias.contains_key(&fd)
            || match fd {
                0..=2 => self.low_files[fd as usize].is_some() || !self.io.closed[fd as usize],
                _ => false,
            }
    }

    /// fd に対応するホストファイル（0-2 なら low_files、それ
    /// 以降は FdTable）。
    fn file_for(&mut self, fd: u32) -> Option<&mut std::fs::File> {
        match fd {
            0..=2 => self.low_files[fd as usize].as_mut(),
            _ => self.fds.file_mut(fd),
        }
    }

    /// fd が指す stdio 番号。実体なしで stdio が有効なとき、
    /// または stdio を写した alias のときだけ Some（閉じた
    /// stdio・未使用の fd は None）。
    fn stdio_of(&self, fd: u32) -> Option<u32> {
        if let Some(&s) = self.io.alias.get(&fd) {
            return Some(s);
        }
        match fd {
            0..=2 if !self.io.closed[fd as usize] => Some(fd),
            _ => None,
        }
    }

    // ---- BSD struct stat ----
    // 4.3BSD-Reno: dev(4) ino(4) mode(2) nlink(2) uid(2) gid(2)
    // rdev(4) size(4) atime(4) spare(4) mtime(4) spare(4)
    // ctime(4) spare(4) blksize(4) blocks(4) spare4(8) = 64 B。

    /// sig（シグナル配送なしモデル）での終了。
    fn die(s: u8) -> Disp {
        Disp::Exit(u32::from(s) | sig::CORE)
    }
}

/// ホスト errno を BSD errno に写す。
fn host_err(e: Option<i32>) -> u32 {
    match e.unwrap_or(errno::EIO as i32) {
        1 => errno::EPERM,
        2 => errno::ENOENT,
        3 => errno::ESRCH,
        4 => errno::EINTR,
        5 => errno::EIO,
        9 => errno::EBADF,
        11 => errno::EAGAIN,
        12 => errno::ENOMEM,
        13 => errno::EACCES,
        14 => errno::EFAULT,
        16 => errno::EBUSY,
        17 => errno::EEXIST,
        18 => errno::EXDEV,
        19 => errno::ENODEV,
        20 => errno::ENOTDIR,
        21 => errno::EISDIR,
        22 => errno::EINVAL,
        23 | 24 => errno::EMFILE,
        25 => errno::ENOTTY,
        27 => errno::EFBIG,
        28 => errno::ENOSPC,
        29 => errno::ESPIPE,
        30 => errno::EROFS,
        31 => errno::EMLINK,
        32 => errno::EPIPE,
        _ => errno::EIO,
    }
}

/// トレースの出力口（環境変数で有効化）。
fn trace() -> bool {
    std::env::var_os("POLYISA_BSD_TRACE").is_some()
}

impl TrapHandler for Bsd {
    fn handle_trap(&mut self, env: &mut BareEnv, code: u32) -> TrapOutcome {
        if trace() && code != sem::scb::CHMK {
            eprintln!(
                "bsd trap code={code:#x} pc={:#x} sp={:#x} ap={:#x} psl={:#x}",
                env.pc,
                sem::r_get(&env.backend, reg::SP as u8),
                sem::r_get(&env.backend, reg::AP as u8),
                sem::psl_get(&env.backend),
            );
        }
        if code == sem::scb::CHMK {
            // sem が積んだコードを取り出して sp を戻す。
            let sp = sem::r_get(&env.backend, reg::SP as u8);
            let Some(call) = Self::r32(env, u64::from(sp)) else {
                return TrapOutcome::Exit(u32::from(sig::SEGV) | sig::CORE);
            };
            sem::r_set(&mut env.backend, reg::SP as u8, sp.wrapping_add(4));
            let ap = sem::r_get(&env.backend, reg::AP as u8);
            if trace() {
                let name = NAMES.get(call as usize).copied().unwrap_or("?");
                eprintln!("bsd sys {call}({name}) ap={ap:#x}");
            }
            let disp = self.dispatch(env, call, ap);
            // CUR_MOD を user に戻す（rei の復帰に相当）。
            let p = sem::psl_get(&env.backend);
            sem::psl_put(&mut env.backend, (p & !(0x3 << psl::CUR_MOD)) | psl::USER);
            match disp {
                Disp::Exit(c) => TrapOutcome::Exit(c),
                Disp::Ret(v) => {
                    sem::r_set(&mut env.backend, 0, v);
                    let p = sem::psl_get(&env.backend) & !(1 << psl::C);
                    sem::psl_put(&mut env.backend, p);
                    TrapOutcome::Handled
                }
                Disp::Ret2(a, b) => {
                    sem::r_set(&mut env.backend, 0, a);
                    sem::r_set(&mut env.backend, 1, b);
                    let p = sem::psl_get(&env.backend) & !(1 << psl::C);
                    sem::psl_put(&mut env.backend, p);
                    TrapOutcome::Handled
                }
                Disp::Fail(e) => {
                    sem::r_set(&mut env.backend, 0, e);
                    let p = sem::psl_get(&env.backend) | (1 << psl::C);
                    sem::psl_put(&mut env.backend, p);
                    TrapOutcome::Handled
                }
            }
        } else {
            // 権限外のチェンジモード・実機 fault 系はプロセス終了へ。
            // 算術 fault は下位 16 ビットが SCB 基底コードで上位に
            // 種別（FPE_*）が載る。
            let Disp::Exit(c) = (match code & 0xffff {
                sem::scb::ACV | sem::scb::TNV => Self::die(sig::SEGV),
                sem::scb::BPT => Self::die(sig::TRAP),
                sem::scb::ARITHMETIC => Self::die(sig::FPE),
                sem::scb::PRIV_INSN => Self::die(sig::ILL),
                _ => Self::die(sig::SYS),
            }) else {
                unreachable!()
            };
            TrapOutcome::Exit(c)
        }
    }

    fn handle_unimpl(&mut self, _env: &mut BareEnv, _pc: u64, _word: u64) -> TrapOutcome {
        TrapOutcome::Unimplemented
    }
}
