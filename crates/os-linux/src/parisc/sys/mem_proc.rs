// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC Linux のメモリ写像・時刻・乱数・シグナル・ソケットおよび待機系システムコールである。

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Linux, host_errno};
use crate::parisc::{errno, mman, res, sig};

impl Linux {
    /// `brk`。0 は現ブレークを返し、それ以外は要求値を適用する
    /// （失敗しても現ブレークを返す — kernel の sys_brk と同じ）。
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

    /// `mmap`/`mmap2`。`pgoff_bytes` が真なら最終引数をページ
    /// オフセット（mmap2）、偽ならバイトオフセット（mmap）として
    /// 解釈する。hppa の MAP_FIXED=0x04、MAP_ANONYMOUS=0x10 は
    /// asm-generic（0x10/0x20）と異なる独自値。
    // Ref: SRC-LINUX (7.3) — arch/parisc/include/uapi/asm/mman.h。
    pub(super) fn sys_mmap(
        &mut self,
        env: &mut BareEnv,
        args: &[u64; 6],
        pgoff_bytes: bool,
    ) -> Result<u64, u32> {
        let (addr, len, prot, flags) = (args[0], args[1], args[2] as u32, args[3] as u32);
        let (fd, off) = (
            args[4] as u32 as i32 as i64,
            if pgoff_bytes { args[5] << 12 } else { args[5] },
        );
        if len == 0 || len > (1 << 30) {
            return Err(if len == 0 {
                errno::EINVAL
            } else {
                errno::ENOMEM
            });
        }
        if flags as u64 & u64::from(mman::MAP_FIXED) != 0 && addr & 0xfff != 0 {
            return Err(errno::EINVAL); // MAP_FIXED はページ整列必須
        }
        // mmap はバイトオフセットがページ整列必須（EINVAL）。
        if !pgoff_bytes && off & 0xfff != 0 {
            return Err(errno::EINVAL);
        }
        if flags as u64 & u64::from(mman::MAP_ANONYMOUS) == 0
            && (fd < 0 || self.file_of(fd as u32).is_none())
        {
            return Err(errno::EBADF);
        }
        let pages = len.div_ceil(4096);
        let base = if flags as u64 & u64::from(mman::MAP_FIXED) != 0 {
            addr & !0xfff
        } else {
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
        if prot & mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if prot & mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & mman::PROT_EXEC != 0 {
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
        if flags as u64 & u64::from(mman::MAP_ANONYMOUS) == 0 {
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
    ) -> Result<u64, u32> {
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

    /// `mprotect`。範囲をページ境界に丸めて権限を変える。
    pub(super) fn sys_mprotect(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u32,
    ) -> Result<u64, u32> {
        let lo = addr & !0xfff;
        let Some(end) = addr.checked_add(len) else {
            return Err(errno::EINVAL);
        };
        let hi = end.div_ceil(4096) * 4096;
        if hi <= lo {
            return Err(errno::EINVAL);
        }
        let mut p = 0u8;
        if prot & mman::PROT_READ != 0 {
            p |= Perms::R.0;
        }
        if prot & mman::PROT_WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & mman::PROT_EXEC != 0 {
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

    /// `mincore`。全写像ページは常駐なので vec に 1 を詰める。
    pub(super) fn sys_mincore(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        vec: u64,
    ) -> Result<u64, u32> {
        if addr & 0xfff != 0 {
            return Err(errno::EINVAL);
        }
        let pages = len.div_ceil(4096).min(1 << 20);
        if !self.write_bytes(env, vec, &vec![1u8; pages as usize]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `getrlimit`（struct rlimit = u32×2）。資源番号は hppa では
    /// asm-generic/resource.h の汎用順序（STACK=3、NOFILE=7、AS=9）。
    // Ref: SRC-LINUX (7.3) — include/uapi/asm-generic/resource.h.
    pub(super) fn sys_getrlimit(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        r: u64,
    ) -> Result<u64, u32> {
        // resource >= RLIM_NLIMITS(16) は EINVAL（do_prlimit）。
        if r >= res::NLIMITS {
            return Err(errno::EINVAL);
        }
        let (cur, max) = match r {
            res::STACK => (8 << 20, res::RLIM_INFINITY),
            res::NOFILE => (u64::from(Self::MAX_FD), u64::from(Self::MAX_FD)),
            _ => (res::RLIM_INFINITY, res::RLIM_INFINITY),
        };
        if !self.put32(env, addr, cur as u32) || !self.put32(env, addr + 4, max as u32) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `prlimit64`（struct rlimit64 = u64×2）を old_limit へ書く。
    pub(super) fn sys_prlimit64(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        r: u64,
    ) -> Result<u64, u32> {
        if r >= res::NLIMITS {
            return Err(errno::EINVAL);
        }
        let (cur, max) = match r {
            res::STACK => (8 << 20, res::RLIM64_INFINITY),
            res::NOFILE => (u64::from(Self::MAX_FD), u64::from(Self::MAX_FD)),
            _ => (res::RLIM64_INFINITY, res::RLIM64_INFINITY),
        };
        if !self.put64(env, addr, cur) || !self.put64(env, addr + 8, max) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `capget`。cap_user_header {version u32, pid i32} を読み、
    /// cap_user_data {effective, permitted, inheritable}×tocopy を
    /// 書く。root 模型なので effective/permitted は CAP_FULL_SET、
    /// inheritable は空。バージョン不正なら V3 を書き戻して EINVAL。
    // Ref: SRC-LINUX (7.3) — kernel/capability.c sys_capget と
    // include/uapi/linux/capability.h。
    pub(super) fn sys_capget(
        &mut self,
        env: &mut BareEnv,
        hdr: u64,
        datap: u64,
    ) -> Result<u64, u32> {
        const V1: u32 = 0x1998_0330;
        const V2: u32 = 0x2007_1026;
        const V3: u32 = 0x2008_0522; // _KERNEL_CAPABILITY_VERSION
        let version = self.get32(env, hdr).ok_or(errno::EFAULT)? as u32;
        let pid = self.get32(env, hdr + 4).ok_or(errno::EFAULT)? as u32 as i32;
        let tocopy = match version {
            V1 => 1,
            V2 | V3 => 2,
            _ => {
                // 未対応バージョンは V3 を書き戻して EINVAL。
                if !self.put32(env, hdr, V3) {
                    return Err(errno::EFAULT);
                }
                return Err(errno::EINVAL);
            }
        };
        // pid==0 は自分。他 pid は単一プロセス模型では存在しない。
        if pid != 0 && i64::from(pid) != self.pid() as i64 {
            return Err(errno::ESRCH);
        }
        if datap == 0 {
            return Ok(0); // データ不要の問い合わせ
        }
        // CAP_LAST_CAP=40 → 上位 u32 は 0x1ff。
        let full: [u32; 2] = [0xffff_ffff, 0x1ff];
        for i in 0..tocopy {
            let a = datap + (i * 12) as u64;
            if !self.put32(env, a, full[i as usize])
                || !self.put32(env, a + 4, full[i as usize])
                || !self.put32(env, a + 8, 0)
            {
                return Err(errno::EFAULT);
            }
        }
        Ok(0)
    }

    /// timespec（i32 sec + i32 nsec、hppa32 の old_timespec32）を書く。
    pub(super) fn put_timespec(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        sec: u64,
        nsec: u64,
    ) -> Result<u64, u32> {
        if !self.put32(env, addr, sec as u32) || !self.put32(env, addr + 4, nsec as u32) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// timespec64（i64 sec + i64 nsec）を書く。
    pub(super) fn put_timespec64(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        sec: u64,
        nsec: u64,
    ) -> Result<u64, u32> {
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
    ) -> Result<u64, u32> {
        if tp == 0 {
            return Err(errno::EFAULT);
        }
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.put_timespec(env, tp, d.as_secs(), u64::from(d.subsec_nanos()))
    }

    /// `clock_gettime64`。
    pub(super) fn sys_clock_gettime64(
        &mut self,
        env: &mut BareEnv,
        _clk: u64,
        tp: u64,
    ) -> Result<u64, u32> {
        if tp == 0 {
            return Err(errno::EFAULT);
        }
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.put_timespec64(env, tp, d.as_secs(), u64::from(d.subsec_nanos()))
    }

    /// `gettimeofday`（tv = {u32 sec, u32 usec}。tz はゼロ埋めの
    /// struct timezone {i32,i32} を書く）。
    pub(super) fn sys_gettimeofday(
        &mut self,
        env: &mut BareEnv,
        tv: u64,
        tz: u64,
    ) -> Result<u64, u32> {
        if tz != 0 && !self.write_bytes(env, tz, &[0u8; 8]) {
            return Err(errno::EFAULT);
        }
        if tv == 0 {
            return Ok(0);
        }
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        if !self.put32(env, tv, d.as_secs() as u32) || !self.put32(env, tv + 4, d.subsec_micros()) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `getrandom`。決定的 xorshift で埋める（再現性のため）。
    pub(super) fn sys_getrandom(
        &mut self,
        env: &mut BareEnv,
        buf: u64,
        len: u64,
    ) -> Result<u64, u32> {
        let n = usize::try_from(len).unwrap_or(1 << 20).min(1 << 20);
        let mut out = vec![0u8; n];
        let mut s = self.rand_state;
        for b in out.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
        self.rand_state = s;
        if !self.write_bytes(env, buf, &out) {
            return Err(errno::EFAULT);
        }
        Ok(n as u64)
    }

    /// `uname`。machine は "parisc"。
    // Ref: SRC-LINUX (7.3) — struct new_utsname。
    pub(super) fn sys_uname(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u32> {
        const FIELDS: [&str; 6] = [
            "Linux",
            "polyisa",
            "7.3.0",
            "#1 polyisa",
            "parisc",
            "(none)",
        ];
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

    /// `sysinfo`（hppa32 の struct sysinfo: 4 バイト long = 64B。
    /// uptime@0、loads[3]@4、totalram@16、freeram@20、sharedram@24、
    /// bufferram@28、totalswap@32、freeswap@36、procs u16@40、pad@42、
    /// totalhigh@44、freehigh@48、mem_unit u32@52）。
    // Ref: SRC-LINUX (7.3) — include/uapi/linux/sysinfo.h.
    pub(super) fn sys_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u32> {
        let secs = self.mono().as_secs() as u32;
        let total = 512u32 << 20;
        let mut ok = true;
        ok &= self.put32(env, addr, secs); // uptime
        ok &= self.put32(env, addr + 4, 0); // loads[0]
        ok &= self.put32(env, addr + 8, 0);
        ok &= self.put32(env, addr + 12, 0);
        ok &= self.put32(env, addr + 16, total); // totalram
        ok &= self.put32(env, addr + 20, total); // freeram
        ok &= self.put32(env, addr + 24, 0);
        ok &= self.put32(env, addr + 28, 0);
        ok &= self.put32(env, addr + 32, 0);
        ok &= self.put32(env, addr + 36, 0);
        ok &= self.put16(env, addr + 40, 1); // procs
        ok &= self.put16(env, addr + 42, 0);
        ok &= self.put32(env, addr + 44, 0);
        ok &= self.put32(env, addr + 48, 0);
        ok &= self.put32(env, addr + 52, 1); // mem_unit
        if ok { Ok(0) } else { Err(errno::EFAULT) }
    }

    /// `times`（tms: long×4 = 16 バイト。戻り値はクロック）。
    pub(super) fn sys_times(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u32> {
        let us = self.mono_us();
        let ticks = us / 10_000; // USER_HZ=100 換算
        if addr != 0 {
            let mut img = [0u8; 16];
            img[..4].copy_from_slice(&(ticks as u32).to_be_bytes());
            if !self.write_bytes(env, addr, &img) {
                return Err(errno::EFAULT);
            }
        }
        Ok(ticks)
    }

    /// `nanosleep`/`clock_nanosleep`/`clock_nanosleep_time64`。
    /// req を読んで EFAULT/EINVAL を返せるようにし、実時間は眠らず
    /// rem を 0 にする（速度優先）。
    pub(super) fn sys_nanosleep(
        &mut self,
        env: &mut BareEnv,
        req: u64,
        rem: u64,
        ts64: bool,
    ) -> Result<u64, u32> {
        let (sec, nsec) = if ts64 {
            (
                self.get64(env, req).ok_or(errno::EFAULT)?,
                self.get64(env, req + 8).ok_or(errno::EFAULT)?,
            )
        } else {
            (
                self.get32(env, req).ok_or(errno::EFAULT)?,
                self.get32(env, req + 4).ok_or(errno::EFAULT)?,
            )
        };
        let _ = sec;
        if nsec >= 1_000_000_000 {
            return Err(errno::EINVAL);
        }
        if rem != 0 {
            let ok = if ts64 {
                self.put64(env, rem, 0) && self.put64(env, rem + 8, 0)
            } else {
                self.put32(env, rem, 0) && self.put32(env, rem + 4, 0)
            };
            if !ok {
                return Err(errno::EFAULT);
            }
        }
        Ok(0)
    }

    /// `rt_sigaction`。hppa32 の compat_sigaction は
    /// {handler u32, flags u32, restorer u32, mask u64} = 20B。
    /// oldact に SIG_DFL 相当を書く。
    pub(super) fn sys_rt_sigaction(
        &mut self,
        env: &mut BareEnv,
        _act: u64,
        oldact: u64,
        sz: u64,
    ) -> Result<u64, u32> {
        if sz != 8 {
            return Err(errno::EINVAL);
        }
        if oldact != 0 && !self.write_bytes(env, oldact, &[0u8; 20]) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }

    /// `rt_sigprocmask`（SIG_BLOCK=0/UNBLOCK=1/SETMASK=2。
    /// sigset_t は 8B 固定）。
    pub(super) fn sys_rt_sigprocmask(
        &mut self,
        env: &mut BareEnv,
        how: u64,
        set: u64,
        old: u64,
        sz: u64,
    ) -> Result<u64, u32> {
        if sz != 8 {
            return Err(errno::EINVAL);
        }
        if old != 0 && !self.put64(env, old, self.sig_mask) {
            return Err(errno::EFAULT);
        }
        if set != 0 {
            let v = self.get64(env, set).ok_or(errno::EFAULT)?;
            let m = match how {
                0 => self.sig_mask | v,
                1 => self.sig_mask & !v,
                2 => v,
                _ => return Err(errno::EINVAL),
            };
            // SIGKILL/SIGSTOP はブロック不可（sigprocmask の
            // sigmask_lock 下で SIGKILL/SIGSTOP ビットを落とす）。
            self.sig_mask = m & !(sig::bit(sig::KILL) | sig::bit(sig::STOP));
        }
        Ok(0)
    }

    /// `sigprocmask`（旧型。old_sigset_t = u32）。
    pub(super) fn sys_sigprocmask(
        &mut self,
        env: &mut BareEnv,
        how: u64,
        set: u64,
        old: u64,
    ) -> Result<u64, u32> {
        if old != 0 && !self.put32(env, old, self.sig_mask as u32) {
            return Err(errno::EFAULT);
        }
        if set != 0 {
            let v = self.get32(env, set).ok_or(errno::EFAULT)?;
            let m = match how {
                0 => self.sig_mask | v,
                1 => self.sig_mask & !v,
                2 => v,
                _ => return Err(errno::EINVAL),
            };
            self.sig_mask = m & !(sig::bit(sig::KILL) | sig::bit(sig::STOP));
        }
        Ok(0)
    }

    /// `getcpu`（cpu/node を NULL 許容で書く）。
    pub(super) fn sys_getcpu(
        &mut self,
        env: &mut BareEnv,
        cpu: u64,
        node: u64,
    ) -> Result<u64, u32> {
        if cpu != 0 && !self.put32(env, cpu, 0) {
            return Err(errno::EFAULT);
        }
        if node != 0 && !self.put32(env, node, 0) {
            return Err(errno::EFAULT);
        }
        Ok(0)
    }
}
