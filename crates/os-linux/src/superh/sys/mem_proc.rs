// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH Linux のメモリ管理・プロセス情報・時刻システムコールである。

use std::io::Read as _;

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::Linux;
use crate::superh;

impl Linux {
    /// `brk`。0 は現ブレークを返し、それ以外は要求値を適用する
    /// （失敗しても現ブレークを返す — kernel の sys_brk と同じ）。
    /// 拡大分のページはここで RW に張る。
    pub(super) fn sys_brk(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        if addr == 0 || addr < self.brk_start {
            return self.heap_end;
        }
        if addr > self.heap_end {
            let lo = self.heap_end.div_ceil(4096) * 4096;
            let hi = addr.div_ceil(4096) * 4096;
            if (lo..hi)
                .step_by(4096)
                .any(|a| env.backend.mem.is_mapped(polyisa_mem::PageNo(a / 4096)))
            {
                return self.heap_end;
            }
            if hi > lo
                && env
                    .backend
                    .mem
                    .map(VirtAddr(lo), (hi - lo) / 4096, Perms::RW)
                    .is_err()
            {
                return self.heap_end;
            }
        }
        self.heap_end = addr;
        addr
    }

    /// `mmap`/`mmap2`。`pgoff` はページ単位（呼び出し側が変換する）。
    /// 非 MAP_FIXED は自前の番地を割り当てる。file-backed は内容を
    /// 事前読みする近似（共有・後続 write の反映はない —）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_mmap(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        fd: i64,
        pgoff: u64,
    ) -> Result<u64, u64> {
        if len == 0 {
            return Err(u64::from(superh::errno::EINVAL));
        }
        let pages = len.div_ceil(4096);
        let fixed = flags & superh::mmap_flag::FIXED != 0;
        let base = if fixed {
            addr & !0xfff
        } else {
            let b = self.mmap_next;
            self.mmap_next += pages * 4096;
            b
        };
        let mut p = 0u8;
        if prot & superh::mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if prot & superh::mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & superh::mman::PROT_EXEC != 0 {
            p |= Perms::X.0;
        }
        if fixed {
            // MAP_FIXED は衝突していても置き換え。
            env.backend.mem.unmap(VirtAddr(base), pages);
        }
        match env.backend.mem.map(VirtAddr(base), pages, Perms(p)) {
            Ok(()) => {}
            Err(_) => return Err(u64::from(superh::errno::ENOMEM)),
        }
        if flags & superh::mmap_flag::ANONYMOUS == 0 && fd >= 0 {
            // ファイル対応: 内容を写像へ事前読みする。
            let mut left = (pages * 4096).min(1 << 24);
            let mut at = base;
            let mut off = pgoff * 4096;
            while left > 0 {
                let n = left.min(64 * 1024);
                let mut buf = vec![0u8; n as usize];
                let got = match self.fds.file_mut(fd as u32) {
                    Some(f) => match polyisa_host::pread(f, &mut buf, off) {
                        Ok(g) => g,
                        Err(_) => break,
                    },
                    None => break,
                };
                if got == 0 {
                    break;
                }
                self.put_bytes(env, at, &buf[..got])?;
                at += got as u64;
                off += got as u64;
                left -= got as u64;
            }
        }
        Ok(base)
    }

    /// `munmap`。
    pub(super) fn sys_munmap(&mut self, env: &mut BareEnv, addr: u64, len: u64) -> u64 {
        let pages = len.div_ceil(4096);
        env.backend.mem.unmap(VirtAddr(addr & !0xfff), pages);
        0
    }

    /// `mprotect`。ゲストページの許可を張り替える。未写像ページが
    /// あれば ENOMEM（Linux の VMA ギャップと同等の失敗として返す）。
    pub(super) fn sys_mprotect(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u32,
    ) -> Result<u64, u64> {
        let lo = addr & !0xfff;
        let Some(end) = addr.checked_add(len) else {
            return Err(u64::from(superh::errno::EINVAL));
        };
        let hi = end.div_ceil(4096) * 4096;
        if hi <= lo {
            return Err(u64::from(superh::errno::EINVAL));
        }
        let mut p = 0u8;
        if prot & superh::mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if prot & superh::mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & superh::mman::PROT_EXEC != 0 {
            p |= Perms::X.0;
        }
        match env
            .backend
            .mem
            .protect(VirtAddr(lo), (hi - lo) / 4096, Perms(p))
        {
            Ok(()) => Ok(0),
            Err(_) => Err(u64::from(superh::errno::ENOMEM)),
        }
    }

    /// `getrandom`。/dev/urandom を読み、開けなければ固定値で
    /// 埋める（エミュレーション環境の近似）。
    pub(super) fn sys_getrandom(
        &mut self,
        env: &mut BareEnv,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let n = (len as usize).min(1 << 20);
        let mut data = vec![0u8; n];
        match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut data)) {
            Ok(()) => {}
            Err(_) => {
                // 乱数源が無い環境では xorshift で埋める近似。
                let mut s = 0x2545_f491_4f6c_dd1du64;
                for b in &mut data {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    *b = s as u8;
                }
            }
        }
        self.put_bytes(env, buf, &data)?;
        Ok(n as u64)
    }

    /// `uname`（65B×6）。machine は sh4 とする。
    pub(super) fn sys_uname(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let fields = ["Linux", "polyisa", "6.1.0-polyisa", "#1", "sh4", "(none)"];
        for (i, f) in fields.iter().enumerate() {
            let mut b = [0u8; 65];
            b[..f.len()].copy_from_slice(f.as_bytes());
            self.put_bytes(env, addr + (i * 65) as u64, &b)?;
        }
        Ok(0)
    }

    /// `sysinfo`（32 ビット形式・64B）。値は合成。
    pub(super) fn sys_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let secs = self.mono_start.map(|s| s.elapsed().as_secs()).unwrap_or(0) as u32;
        let total = 512 * 1024 * 1024u32;
        self.put32(env, addr, secs)?; // uptime
        self.put32(env, addr + 4, 0)?; // loads[3]
        self.put32(env, addr + 8, 0)?;
        self.put32(env, addr + 12, 0)?;
        self.put32(env, addr + 16, total)?; // totalram
        self.put32(env, addr + 20, total)?; // freeram
        self.put32(env, addr + 24, 0)?; // sharedram
        self.put32(env, addr + 28, 0)?; // bufferram
        self.put32(env, addr + 32, 0)?; // totalswap
        self.put32(env, addr + 36, 0)?; // freeswap
        self.put16(env, addr + 40, 1)?; // procs
        self.put16(env, addr + 42, 0)?; // pad
        self.put32(env, addr + 44, 0)?; // totalhigh
        self.put32(env, addr + 48, 0)?; // freehigh
        self.put32(env, addr + 52, 1)?; // mem_unit
        Ok(0)
    }

    /// `gettimeofday`/`clock_gettime`/`time`/`times` の単調時計。
    pub(super) fn mono_us(&mut self) -> u64 {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            .as_micros() as u64
    }

    /// `timespec`（32 ビット。u32×2）を書く。
    pub(super) fn put_timespec(
        &self,
        env: &mut BareEnv,
        addr: u64,
        sec: u64,
        nsec: u64,
    ) -> Result<(), u64> {
        self.put32(env, addr, sec as u32)?;
        self.put32(env, addr + 4, nsec as u32)
    }
}
