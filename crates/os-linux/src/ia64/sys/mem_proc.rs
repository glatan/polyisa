// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 Linux のメモリ管理・プロセス情報・時刻・シグナル補助である。

use std::io::Read as _;

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Linux, host_errno};
use crate::ia64::{errno, mman};

impl Linux {
    /// `brk` の状態遷移。エミュレータのページは 4096（ia64 の
    /// CONFIG_IA64_PAGE_SIZE_4KB と同じ）。
    pub(super) fn sys_brk(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        if addr == 0 {
            return Ok(self.heap_end);
        }
        if addr < self.brk_start {
            return Err(errno::ENOMEM);
        }
        if addr > self.heap_end {
            // 旧ブレークを含む部分ページは既に写像済みなので、
            // その次のページからだけを新規に確保する。
            let lo = self.heap_end.div_ceil(4096) * 4096;
            let hi = addr.div_ceil(4096) * 4096;
            // ヒープ上方に先行する mmap があれば衝突（map は既存
            // ページを黙って置き換えるため、先に検査する）。
            if (lo..hi)
                .step_by(4096)
                .any(|a| env.backend.mem.is_mapped(polyisa_mem::PageNo(a / 4096)))
            {
                return Err(errno::ENOMEM);
            }
            if hi > lo
                && env
                    .backend
                    .mem
                    .map(VirtAddr(lo), (hi - lo) / 4096, Perms::RW)
                    .is_err()
            {
                return Err(errno::ENOMEM);
            }
        }
        self.heap_end = addr;
        Ok(addr)
    }

    /// `mmap`（ia64 の sys_mmap は第 6 引数をバイトオフセットで
    /// 取る）。`pg_shift` が真なら mmap2 のページ単位オフセット。
    // Ref: SRC-LINUX-66 — arch/ia64/kernel/sys_ia64.c sys_mmap2。
    pub(super) fn sys_mmap(
        &mut self,
        env: &mut BareEnv,
        args: &[u64; 6],
        pg_shift: u32,
    ) -> Result<u64, u64> {
        let (addr, len, prot, flags) = (args[0], args[1], args[2] as u32, args[3] as u32);
        let (fd, off) = (args[4] as u32 as i32 as i64, args[5] << pg_shift);
        if len == 0 || len > (1 << 30) {
            return Err(if len == 0 {
                errno::EINVAL
            } else {
                errno::ENOMEM
            });
        }
        if u64::from(flags) & mman::MAP_FIXED != 0 && addr & 0xfff != 0 {
            return Err(errno::EINVAL);
        }
        if u64::from(flags) & mman::MAP_ANONYMOUS == 0
            && (fd < 0 || self.file_of(fd as u32).is_none())
        {
            return Err(errno::EBADF);
        }
        let pages = len.div_ceil(4096);
        let base = if u64::from(flags) & mman::MAP_FIXED != 0 {
            addr & !0xfff
        } else {
            // 既存写像を踏まない隙間を上向きに探す。
            let mut b = self.mmap_next.max(self.brk_start + 0x400_0000);
            let mut tries = 0;
            while (b..b + pages * 4096)
                .step_by(4096)
                .any(|a| env.backend.mem.is_mapped(polyisa_mem::PageNo(a / 4096)))
            {
                tries += 1;
                if tries > 4096 {
                    return Err(errno::ENOMEM);
                }
                b += 4096;
            }
            self.mmap_next = b + pages * 4096;
            b
        };
        let mut p = 0u8;
        if u64::from(prot) & mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if u64::from(prot) & mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if u64::from(prot) & mman::PROT_EXEC != 0 {
            p |= Perms::X.0;
        }
        if env
            .backend
            .mem
            .map(VirtAddr(base), pages, Perms(p))
            .is_err()
        {
            return Err(errno::ENOMEM);
        }
        if u64::from(flags) & mman::MAP_ANONYMOUS == 0 {
            let f = self.file_of(fd as u32).unwrap();
            let mut buf = vec![0u8; len as usize];
            let n = polyisa_host::pread(f, &mut buf, off).map_err(host_errno)?;
            buf.truncate(n);
            if !self.write_bytes(env, base, &buf) {
                return Err(errno::EFAULT);
            }
        }
        Ok(base)
    }

    /// `munmap`。
    pub(super) fn sys_munmap(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
    ) -> Result<u64, u64> {
        if len == 0 || addr & 0xfff != 0 {
            return Err(errno::EINVAL);
        }
        let Some(end) = addr.checked_add(len) else {
            return Err(errno::EINVAL);
        };
        if len > (1 << 30) {
            return Err(errno::ENOMEM);
        }
        let pages = end.div_ceil(4096) - addr / 4096;
        env.backend.mem.unmap(VirtAddr(addr), pages);
        Ok(0)
    }

    /// `mprotect`。範囲はページ境界に丸める。
    pub(super) fn sys_mprotect(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u32,
    ) -> Result<u64, u64> {
        let lo = addr & !0xfff;
        let Some(end) = addr.checked_add(len) else {
            return Err(errno::EINVAL);
        };
        let hi = end.div_ceil(4096) * 4096;
        if hi <= lo {
            return Err(errno::EINVAL);
        }
        let mut p = 0u8;
        if u64::from(prot) & mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if u64::from(prot) & mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if u64::from(prot) & mman::PROT_EXEC != 0 {
            p |= Perms::X.0;
        }
        match env
            .backend
            .mem
            .protect(VirtAddr(lo), (hi - lo) / 4096, Perms(p))
        {
            Ok(()) => Ok(0),
            Err(_) => Err(errno::ENOMEM),
        }
    }

    /// `mremap`。MREMAP_MAYMOVE 付きだけ新領域へ複写して畳む
    /// （インプレース伸長はモデルに無い）。
    pub(super) fn sys_mremap(
        &mut self,
        env: &mut BareEnv,
        old_addr: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
    ) -> Result<u64, u64> {
        if flags & mman::MREMAP_MAYMOVE == 0 {
            return Err(errno::ENOMEM);
        }
        let data = self
            .read_bytes(env, old_addr, old_len.min(new_len) as usize)
            .ok_or(errno::EFAULT)?;
        let args = [
            0,
            new_len,
            mman::PROT_READ | mman::PROT_WRITE,
            mman::MAP_PRIVATE | mman::MAP_ANONYMOUS,
            0,
            0,
        ];
        let base = self.sys_mmap(env, &args, 0)?;
        if !self.write_bytes(env, base, &data) {
            return Err(errno::EFAULT);
        }
        let _ = self.sys_munmap(env, old_addr, old_len);
        Ok(base)
    }

    /// `mincore`。全写像ページは常駐なので vec に 1 を詰める。
    pub(super) fn sys_mincore(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        vec: u64,
    ) -> Result<u64, u64> {
        if addr & 0xfff != 0 {
            return Err(errno::EINVAL);
        }
        let pages = len.div_ceil(4096).min(1 << 20);
        if !self.write_bytes(env, vec, &vec![1u8; pages as usize]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `getrlimit`/`prlimit64` の struct rlimit（u64×2）。
    /// 資源番号は asm-generic の順序（STACK=3, CORE=4, RSS=5,
    /// NPROC=6, NOFILE=7, MEMLOCK=8, AS=9）。
    // Ref: SRC-LINUX-66 — uapi-asm-generic/resource.h.
    pub(super) fn put_rlimit(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        res: u64,
    ) -> Result<u64, u64> {
        let (cur, max) = match res {
            // RLIMIT_STACK はスタック窓と一致させる。
            3 => (8 << 20, u64::MAX),
            // RLIMIT_NOFILE は FdTable の上限と一致。
            7 => (1024, 1024),
            _ => (u64::MAX, u64::MAX),
        };
        if !self.put64(env, addr, cur) || !self.put64(env, addr + 8, max) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// timespec（u64×2）を書く。
    pub(super) fn put_timespec(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        sec: u64,
        nsec: u64,
    ) -> Result<u64, u64> {
        if !self.put64(env, addr, sec) || !self.put64(env, addr + 8, nsec) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `clock_gettime`。全クロック id を実時間に揃える。
    pub(super) fn sys_clock_gettime(
        &mut self,
        env: &mut BareEnv,
        _clk: u64,
        tp: u64,
    ) -> Result<u64, u64> {
        if tp == 0 {
            return Err(errno::EFAULT);
        }
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.put_timespec(env, tp, d.as_secs(), u64::from(d.subsec_nanos()))
    }

    /// `gettimeofday`（tv = {u64 sec, u64 usec}。tz はゼロ埋めの
    /// struct timezone を書く）。
    pub(super) fn sys_gettimeofday(
        &mut self,
        env: &mut BareEnv,
        tv: u64,
        tz: u64,
    ) -> Result<u64, u64> {
        if tz != 0 && !self.write_bytes(env, tz, &[0u8; 8]) {
            return Err(errno::EFAULT);
        }
        if tv == 0 {
            return Ok(0);
        }
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        if !self.put64(env, tv, d.as_secs())
            || !self.put64(env, tv + 8, u64::from(d.subsec_micros()))
        {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `getrandom`。
    pub(super) fn sys_getrandom(
        &mut self,
        env: &mut BareEnv,
        buf: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let mut data = vec![0u8; len.min(1 << 20) as usize];
        match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut data)) {
            Ok(()) => {
                if !self.write_bytes(env, buf, &data) {
                    return Err(errno::EFAULT);
                }
                Ok(data.len() as u64)
            }
            Err(e) => Err(host_errno(e)),
        }
    }

    /// `uname`。machine は "ia64"。
    // Ref: SRC-LINUX-66 — struct new_utsname。
    pub(super) fn sys_uname(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        const FIELDS: [&str; 6] = ["Linux", "polyisa", "6.6.0", "#1 polyisa", "ia64", "(none)"];
        let mut image = [0u8; 65 * 6];
        for (i, s) in FIELDS.iter().enumerate() {
            let b = s.as_bytes();
            image[65 * i..65 * i + b.len()].copy_from_slice(b);
        }
        if !self.write_bytes(env, addr, &image) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `sysinfo`（uptime@0、loads[3]@8、totalram@32、freeram@40、
    /// mem_unit@104）。
    pub(super) fn sys_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let secs = self.mono_start.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        let mut img = [0u8; 112];
        img[..8].copy_from_slice(&(secs as i64).to_le_bytes());
        img[32..40].copy_from_slice(&(512u64 << 20).to_le_bytes());
        img[40..48].copy_from_slice(&(256u64 << 20).to_le_bytes());
        img[104..108].copy_from_slice(&1u32.to_le_bytes());
        if !self.write_bytes(env, addr, &img[..112]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `times`（tms: utime/stime/cutime/cstime の long×4）。
    pub(super) fn sys_times(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let us = self.mono_us();
        let ticks = us / 10_000; // USER_HZ=100 換算
        let mut img = [0u8; 32];
        img[..8].copy_from_slice(&ticks.to_le_bytes());
        if addr != 0 && !self.write_bytes(env, addr, &img) {
            return Err(errno::EFAULT);
        }
        Ok(ticks)
    }

    /// `nanosleep`/`clock_nanosleep`。req を読んで EFAULT/EINVAL を
    /// 返せるようにし、実時間は眠らず rem を 0 にする（速度優先）。
    pub(super) fn sys_nanosleep(
        &mut self,
        env: &mut BareEnv,
        req: u64,
        rem: u64,
    ) -> Result<u64, u64> {
        if req == 0 || self.read_u(env, req).is_none() {
            return Err(errno::EFAULT);
        }
        let nsec = self.read_u(env, req + 8).ok_or(errno::EFAULT)?;
        if nsec >= 1_000_000_000 {
            return Err(errno::EINVAL);
        }
        if rem != 0 && (!self.put64(env, rem, 0) || !self.put64(env, rem + 8, 0)) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `rt_sigaction`。oldact に SIG_DFL 相当を書く。
    /// sigaction = {handler u64, flags u64, restorer u64, mask 8B}
    /// = 32B（asm-generic の並び）。
    pub(super) fn sys_rt_sigaction(
        &mut self,
        env: &mut BareEnv,
        _act: u64,
        oldact: u64,
        sz: u64,
    ) -> Result<u64, u64> {
        // rt_sigaction の sigsetsize は 8 固定（別サイズは EINVAL）。
        if sz != 8 {
            return Err(errno::EINVAL);
        }
        if oldact != 0 && !self.write_bytes(env, oldact, &[0u8; 32]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `rt_sigprocmask`（SIG_BLOCK=0/UNBLOCK=1/SETMASK=2）。
    pub(super) fn sys_rt_sigprocmask(
        &mut self,
        env: &mut BareEnv,
        how: u64,
        set: u64,
        old: u64,
        sz: u64,
    ) -> Result<u64, u64> {
        if sz != 8 {
            return Err(errno::EINVAL);
        }
        if old != 0 && !self.put64(env, old, self.sig_mask) {
            return Err(errno::EFAULT);
        }
        if set != 0 {
            let v = self.read_u(env, set).ok_or(errno::EFAULT)?;
            self.sig_mask = match how {
                0 => self.sig_mask | v,
                1 => self.sig_mask & !v,
                2 => v,
                _ => return Err(errno::EINVAL),
            };
        }
        Ok(0)
    }

    /// `getcpu`（cpu/node を NULL 許容で書く）。
    pub(super) fn sys_getcpu(
        &mut self,
        env: &mut BareEnv,
        cpu: u64,
        node: u64,
        _cache: u64,
    ) -> Result<u64, u64> {
        if cpu != 0 && !self.put32(env, cpu, 0) {
            return Err(errno::EFAULT);
        }
        if node != 0 && !self.put32(env, node, 0) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }
}
