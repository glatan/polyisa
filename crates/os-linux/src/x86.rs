// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の Linux システムコール。文脈（`SysCtx`）と、状態を持たない
//! 個別の `sys_*` 処理を置く。fd・プロセス・スケジューラの状態機械は
//! `x86::sys`（`Linux`）にあり、実行ループからのトラップはそこが受ける。
//! 分割の軸は ADR-0015（無状態スタブ対状態機械）による。
//!
//! 番号表は ABI 名のモジュール（`x86_64`・`x86_32`）に置く。

// Ref: SRC-LINUX (7.3).

use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend;

/// Linux 汎用の errno 番号の一部。負数で返す。
// Ref: SRC-LINUX (7.3).
pub const EPERM: u32 = 1;
pub const ENOENT: u32 = 2;
pub const ESRCH: u32 = 3;
pub const EIO: u32 = 5;
pub const ENOEXEC: u32 = 8;
pub const EBADF: u32 = 9;
pub const ECHILD: u32 = 10;
pub const EAGAIN: u32 = 11;
pub const ETIMEDOUT: u32 = 110;
pub const EINTR: u32 = 4;
pub const EFAULT: u32 = 14;
pub const EACCES: u32 = 13;
pub const ENODEV: u32 = 19;
pub const ENOMEM: u32 = 12;
pub const ENOTDIR: u32 = 20;
pub const EISDIR: u32 = 21;
pub const EINVAL: u32 = 22;
pub const ESPIPE: u32 = 29;
pub const EPIPE: u32 = 32;
pub const ERANGE: u32 = 34;
pub const ENOTTY: u32 = 25;
pub const EOPNOTSUPP: u32 = 95;

pub fn get64(env: &mut BareEnv, r: Gpr) -> u64 {
    polyisa_guest_x86::sem::read64(&mut env.backend, r)
}

pub fn set64(env: &mut BareEnv, r: Gpr, v: u64) {
    polyisa_guest_x86::sem::write64(&mut env.backend, r, v)
}

pub fn data_access() -> Access {
    Access {
        endian: Endian::Le,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    }
}

/// ゲストの NUL 終端文字列を読む。上限を超えるか読めなければ None。
pub fn guest_c_string(env: &mut BareEnv, addr: u64) -> Option<String> {
    let acc = data_access();
    // 上限は 4096 バイト（NUL がなければ失敗扱い）。未写像ページまで読むと
    // read 全体が失敗するので、ページ境界ごとに読んで NUL を探す。
    const LIMIT: u64 = polyisa_mem::PAGE_SIZE;
    let mut buf = Vec::new();
    let mut cur = addr;
    let end = cur.checked_add(LIMIT)?;
    while cur < end {
        let n = (polyisa_mem::PAGE_SIZE - (cur % polyisa_mem::PAGE_SIZE)).min(end - cur);
        let mut chunk = vec![0u8; n as usize];
        env.backend.mem.read(VirtAddr(cur), &mut chunk, acc).ok()?;
        match chunk.iter().position(|&b| b == 0) {
            Some(i) => {
                buf.extend_from_slice(&chunk[..i]);
                return String::from_utf8(buf).ok();
            }
            None => buf.extend_from_slice(&chunk),
        }
        cur += n;
    }
    None
}

/// dirfd の AT_FDCWD を 32 ビットで比べるときの値。
pub const AT_FDCWD_U32: u32 = 0xffff_ff9c;

/// 32ビットの負 errno。
pub fn neg_errno(n: u32) -> u32 {
    (n as i32).wrapping_neg() as u32
}

/// 64ビットの負 errno（符号拡張する）。
pub fn neg_errno64(n: u32) -> u64 {
    (n as i32).wrapping_neg() as i64 as u64
}

/// 1 回のシステムコールで共通に使う値。
// Gap: GAP-0032
pub struct SysCtx {
    pub r_a: Gpr,
    pub r_b: Gpr,
    pub r_c: Gpr,
    /// 第4〜6引数のレジスタ（x86-64 は R10/R8/R9、x86-32 は ESI/EDI/EBP）。
    /// 3引数までしか使わないハンドラは見なくてよい。
    pub r_d: Gpr,
    pub r_e: Gpr,
    pub r_f: Gpr,
    pub is64: bool,
    /// x32 ABI。構造体内のポインタ・`long` フィールドは 32 ビット幅。
    pub x32: bool,
    pub at_fdcwd: u64,
}

impl SysCtx {
    /// dirfd が AT_FDCWD か。x86-64 は下位 32 ビット、x86-32 は値そのものを比べる。
    pub fn is_at_fdcwd(&self, dirfd: u64) -> bool {
        if self.is64 {
            (dirfd as u32) == AT_FDCWD_U32
        } else {
            dirfd == self.at_fdcwd
        }
    }

    /// 戻り値の負 errno。x86-64 は 64 ビット符号拡張、x86-32 は 32 ビット。
    pub fn neg(&self, n: u32) -> u64 {
        if self.is64 {
            neg_errno64(n)
        } else {
            u64::from(neg_errno(n))
        }
    }
}

/// eip レジスタの読み出し。FS/GS ベースは `CpuState` のレジスタなので、
/// トラップ側からも実行ループ側からも同じ `env.backend` 経由で届く。
pub fn eip_of(env: &mut BareEnv) -> u32 {
    env.backend.get(polyisa_guest_x86::sem::eip_ref())
}

mod fs_ops;
mod mem_time_sys;
mod net_stub;
mod proc_sched;
mod signal_frame;
mod signal_ops;
mod stat_fd;

pub use fs_ops::*;
pub use mem_time_sys::*;
pub use net_stub::*;
pub use proc_sched::*;
pub(crate) use signal_frame::signal_user_xfeatures;
pub use signal_frame::*;
pub use signal_ops::*;
pub use stat_fd::*;

/// Linux の syscall 処理（`cli` から移管した `Linux` 状態機械）。
pub mod elfload;
pub mod sys;

pub use sys::{Linux, SCHED_SLICE};

#[cfg(test)]
mod tests {
    use super::*;
    use polyisa_mem::Perms;

    #[test]
    fn min_sigstksz_follows_xstate_size() {
        // XSAVE-only (x87+SSE): 732+15+63+(576+4+112) = 1502 → 1504。
        assert_eq!(min_sigstksz_for_xfeatures(0x3), 1504);
        // AVX では xstate が 0x340 まで伸びる。
        assert_eq!(min_sigstksz_for_xfeatures(0x7), 1760);
        // 動的検査では magic2 と ia32 legacy header を差し引く。
        assert_eq!(required_sigstksz_for_xfeatures(0x3), MINSIGSTKSZ.max(1388));
    }

    #[test]
    fn c_string_spans_pages() {
        let mut env = BareEnv::new(8);
        env.backend.mem.map(VirtAddr(0), 2, Perms::RW).unwrap();
        // ページをまたぐ文字列（0x0FF8 から）。
        let s = b"hello-span\0";
        env.backend.mem.write(VirtAddr(0x0FF8), s).unwrap();
        assert_eq!(
            guest_c_string(&mut env, 0x0FF8).as_deref(),
            Some("hello-span")
        );
    }

    #[test]
    fn c_string_stops_at_unmapped_page() {
        let mut env = BareEnv::new(8);
        env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
        // NUL なしでページ末尾まで埋めると、次ページは未写像なので None。
        let s = vec![b'a'; polyisa_mem::PAGE_SIZE as usize];
        env.backend.mem.write(VirtAddr(0), &s).unwrap();
        assert_eq!(guest_c_string(&mut env, 0), None);
        // 途中に NUL があればその手前まで読める。
        env.backend.mem.write(VirtAddr(0x0FFE), &[0u8]).unwrap();
        assert_eq!(guest_c_string(&mut env, 0).map(|s| s.len()), Some(4094));
    }
}
