// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon Linux のメモリ管理・プロセス情報・時刻・シグナル補助である。

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{PAGE_SIZE, PageNo, Perms, VirtAddr};

use super::{Linux, errno};

impl Linux {
    pub(super) fn sys_brk(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let addr = addr & 0xffff_ffff;
        if self.heap_end == 0 {
            self.heap_end = self.brk_start;
        }
        if addr == 0 || addr < self.brk_start {
            return self.heap_end;
        }
        // 伸ばす分をページ割付する（縮小は許す・回収しない近似）。
        if addr > self.heap_end {
            let first = self.heap_end & !(PAGE_SIZE - 1);
            let mut p = first;
            while p < addr {
                if !env.backend.mem.is_mapped(PageNo(p / PAGE_SIZE))
                    && env.backend.mem.map(VirtAddr(p), 1, Perms::RW).is_err()
                {
                    return self.heap_end;
                }
                p += PAGE_SIZE;
            }
        }
        self.heap_end = addr;
        addr
    }

    /// `mmap2(addr, len, prot, flags, fd, pgoff)`。pgoff は
    /// 4KiB ページ単位（asm-generic `sys_mmap2` → hexagon では
    /// `sys_mmap_pgoff`）。file-backed は内容を事前読みする近似
    /// （共有・後続 write の反映はない）。
    /// Ref: SRC-LINUX — mm/mmap.c（sys_mmap2）,
    /// kernel/syscalltab.c（sys_mmap2→sys_mmap_pgoff）。
    pub(super) fn sys_mmap2(&mut self, env: &mut BareEnv, a: [u64; 6]) -> Result<u64, u64> {
        let (addr, len, prot, flags, fd, pgoff) = (a[0], a[1], a[2], a[3], a[4], a[5]);
        let len = (len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        if len == 0 || len > 0x4000_0000 {
            return Err(errno::EINVAL);
        }
        const MAP_FIXED: u64 = 0x10;
        const MAP_ANONYMOUS: u64 = 0x20;
        const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
        let mut base = if flags & MAP_FIXED != 0 {
            addr & !(PAGE_SIZE - 1)
        } else {
            // hint が空きなら hint を使う（musl ldso は hint 付きで
            // 呼ぶ）。埋まっていれば従来どおり次の窓から取る。
            let hint = addr & !(PAGE_SIZE - 1);
            let mut ok = hint != 0;
            if ok {
                for p in (hint..hint + len).step_by(PAGE_SIZE as usize) {
                    if env.backend.mem.is_mapped(PageNo(p / PAGE_SIZE)) {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                hint
            } else {
                let b = self.mmap_next;
                self.mmap_next = self.mmap_next.wrapping_add(len);
                b
            }
        };
        if flags & MAP_FIXED_NOREPLACE != 0 {
            for p in (base..base + len).step_by(PAGE_SIZE as usize) {
                if env.backend.mem.is_mapped(PageNo(p / PAGE_SIZE)) {
                    return Err(errno::EEXIST);
                }
            }
        }
        // MAP_FIXED で既存の写像に重なる分は張り直す。
        if flags & MAP_FIXED != 0 {
            env.backend.mem.unmap(VirtAddr(base), len / PAGE_SIZE);
        }
        let pages = len / PAGE_SIZE;
        // PROT_* の下位 3 ビットは Perms の R/W/X と同じ配列。
        let want = Perms((prot & 7) as u8);
        let file_backed = flags & MAP_ANONYMOUS == 0 && self.fds.file(fd as u32).is_some();
        // ファイル裏付けは中身の事前読みを伴うので、書き込み
        // 不可の要求でも RW で割り付けて埋めてから protect で
        // 要求の許可へ戻す。
        env.backend
            .mem
            .map(
                VirtAddr(base),
                pages,
                if file_backed { Perms::RW } else { want },
            )
            .map_err(|_| errno::ENOMEM)?;
        if file_backed {
            // pgoff をバイトオフセットに直して pread で読む
            // （fd の現位置を動かさない）。
            let mut left = len.min(1 << 24);
            let mut at = base;
            let mut off = pgoff << 12;
            while left > 0 {
                let n = left.min(64 * 1024) as usize;
                let mut buf = vec![0u8; n];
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
            if want.0 & Perms::W.0 == 0 {
                let _ = env.backend.mem.protect(VirtAddr(base), pages, want);
            }
        }
        if base == 0 {
            // ベース 0 を返すとエラー値に見えるので退避する
            // （通常 hint なしは mmap_next から取るので到達しない）。
            base = self.mmap_next;
            self.mmap_next = self.mmap_next.wrapping_add(len);
        }
        Ok(base)
    }

    /// `munmap`。写像を外す。
    pub(super) fn sys_munmap(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
    ) -> Result<u64, u64> {
        let at = (addr & 0xffff_ffff) & !(PAGE_SIZE - 1);
        let pages = (len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        env.backend.mem.unmap(VirtAddr(at), pages / PAGE_SIZE);
        Ok(0)
    }

    /// `mprotect`。写像済みの範囲だけ権限を更新する（部分的に
    /// 未写像の範囲は無視する近似）。
    pub(super) fn sys_mprotect(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u64,
    ) -> Result<u64, u64> {
        let want = Perms((prot & 7) as u8);
        let at = (addr & 0xffff_ffff) & !(PAGE_SIZE - 1);
        let pages = len.div_ceil(PAGE_SIZE);
        for i in 0..pages {
            let p = at + i * PAGE_SIZE;
            if env.backend.mem.is_mapped(PageNo(p / PAGE_SIZE)) {
                let _ = env.backend.mem.protect(VirtAddr(p), 1, want);
            }
        }
        Ok(0)
    }

    /// `prlimit64(pid, res, new, old)`。old に rlimit64（u64×2）
    /// の合成値を書く。new は受理のみ（単一プロセス近似 — Gap:
    ///）。resource >= RLIM_NLIMITS(16) は EINVAL。
    pub(super) fn sys_prlimit64(
        &mut self,
        env: &mut BareEnv,
        res: u64,
        new: u64,
        old: u64,
    ) -> Result<u64, u64> {
        const RLIM_NLIMITS: u64 = 16;
        const RLIM64_INFINITY: u64 = u64::MAX;
        if res >= RLIM_NLIMITS {
            return Err(errno::EINVAL);
        }
        if new != 0 {
            // 書き込みは受理のみ（反映しない近似）。
        }
        if old != 0 {
            self.put_u64(env, old, RLIM64_INFINITY)?;
            self.put_u64(env, old + 8, RLIM64_INFINITY)?;
        }
        Ok(0)
    }

    /// `getrlimit(res, rlim*)`（32 ビット ABI: u32×2）。
    pub(super) fn sys_getrlimit(
        &mut self,
        env: &mut BareEnv,
        res: u64,
        addr: u64,
    ) -> Result<u64, u64> {
        if res >= 16 {
            return Err(errno::EINVAL);
        }
        self.put_u32(env, addr, u32::MAX)?;
        self.put_u32(env, addr + 4, u32::MAX)?;
        Ok(0)
    }

    /// `setrlimit`。受理のみ（単一プロセス近似）。
    pub(super) fn sys_setrlimit(&mut self, res: u64) -> Result<u64, u64> {
        if res >= 16 {
            return Err(errno::EINVAL);
        }
        Ok(0)
    }

    /// `rt_sigaction(sig, act, oldact, sigsetsize)`。配送しない
    /// 近似。oldact には SIG_DFL 相当の
    /// asm-generic `struct sigaction`（{handler u32, flags u32,
    /// restorer u32, mask u64} = 20B）のゼロを書く。sigsetsize は
    /// 8 固定でなければ EINVAL。
    pub(super) fn sys_rt_sigaction(
        &mut self,
        env: &mut BareEnv,
        oldact: u64,
        sz: u64,
    ) -> Result<u64, u64> {
        if sz != 8 {
            return Err(errno::EINVAL);
        }
        if oldact != 0 {
            self.put_bytes(env, oldact, &[0u8; 20])?;
        }
        Ok(0)
    }

    /// `rt_sigprocmask(how, set, oldset, sigsetsize)`。
    /// SIG_BLOCK=0/UNBLOCK=1/SETMASK=2。blocked マスクは保持する
    /// が配送はしない。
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
        if old != 0 {
            self.put_u64(env, old, self.sig_mask)?;
        }
        if set != 0 {
            let b = self.get_bytes(env, set, 8)?;
            let v = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
            let m = match how {
                0 => self.sig_mask | v,
                1 => self.sig_mask & !v,
                2 => v,
                _ => return Err(errno::EINVAL),
            };
            // SIGKILL(9)/SIGSTOP(19) はブロック不可。
            self.sig_mask = m & !((1u64 << (9 - 1)) | (1u64 << (19 - 1)));
        }
        Ok(0)
    }

    /// `uname`。utsname は 6×65 バイト。machine は "hexagon"。
    pub(super) fn sys_uname(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let mut img = [0u8; 65 * 6];
        for (i, s) in [
            "Linux",
            "polyisa",
            "6.1.0-polyisa",
            "#1",
            "hexagon",
            "(none)",
        ]
        .iter()
        .enumerate()
        {
            img[i * 65..i * 65 + s.len()].copy_from_slice(s.as_bytes());
        }
        self.put_bytes(env, addr, &img).map(|_| 0)
    }

    /// `clock_gettime`（time32 timespec {i32,i32}）。
    pub(super) fn sys_clock_gettime(
        &mut self,
        env: &mut BareEnv,
        clk: u64,
        ts: u64,
    ) -> Result<u64, u64> {
        let (sec, nsec) = self.clock_value(clk);
        self.put_u32(env, ts, sec as u32)?;
        self.put_u32(env, ts + 4, nsec)?;
        Ok(0)
    }

    /// `clock_gettime64`（timespec64 {i64,i64}・LE）。
    pub(super) fn sys_clock_gettime64(
        &mut self,
        env: &mut BareEnv,
        clk: u64,
        ts: u64,
    ) -> Result<u64, u64> {
        let (sec, nsec) = self.clock_value(clk);
        self.put_u64(env, ts, sec)?;
        self.put_u64(env, ts + 8, u64::from(nsec))?;
        Ok(0)
    }

    /// `clock_getres` / `clock_getres_time64`。1ns を報告する。
    pub(super) fn sys_clock_getres(
        &mut self,
        env: &mut BareEnv,
        ts: u64,
        w64: bool,
    ) -> Result<u64, u64> {
        if ts != 0 {
            if w64 {
                self.put_u64(env, ts, 0)?;
                self.put_u64(env, ts + 8, 1)?;
            } else {
                self.put_u32(env, ts, 0)?;
                self.put_u32(env, ts + 4, 1)?;
            }
        }
        Ok(0)
    }

    /// 時計の値。REALTIME は壁時計、それ以外は起点からの経過。
    pub(super) fn clock_value(&mut self, clk: u64) -> (u64, u32) {
        match clk {
            0 => {
                let d = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                (d.as_secs(), d.subsec_nanos())
            }
            _ => {
                let start = *self.mono_start.get_or_insert_with(std::time::Instant::now);
                let d = start.elapsed();
                (d.as_secs(), d.subsec_nanos())
            }
        }
    }

    /// `nanosleep`（time32）。短い要求だけ実際に眠る近似
    pub(super) fn sys_nanosleep(
        &mut self,
        env: &mut BareEnv,
        req: u64,
        _rem: u64,
    ) -> Result<u64, u64> {
        let sec = u64::from(self.mem_u32(env, req));
        let nsec = self.mem_u32(env, req + 4);
        let d = std::time::Duration::new(sec, nsec);
        if d.as_millis() < 5000 {
            std::thread::sleep(d);
        }
        Ok(0)
    }

    /// `gettimeofday`。timeval = {i32 sec, i32 usec}（time32）。
    pub(super) fn sys_gettimeofday(
        &mut self,
        env: &mut BareEnv,
        tv: u64,
        _tz: u64,
    ) -> Result<u64, u64> {
        if tv != 0 {
            let d = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            self.put_u32(env, tv, d.as_secs() as u32)?;
            self.put_u32(env, tv + 4, d.subsec_micros())?;
        }
        Ok(0)
    }

    /// `sysinfo`（32 ビット ABI・64 バイト: uptime u32@0,
    /// loads u32[3]@4, totalram@16, freeram@20, sharedram@24,
    /// bufferram@28, totalswap@32, freeswap@36, procs u16@40,
    /// pad@42, totalhigh@44, freehigh@48, mem_unit@52, _f@56）。
    /// 合成値（total/free 1 GiB 風）。
    pub(super) fn sys_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> Result<u64, u64> {
        let mut b = [0u8; 64];
        let w32 = |v: u32, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        let w16 = |v: u16, b: &mut [u8]| b.copy_from_slice(&v.to_le_bytes());
        let start = *self.mono_start.get_or_insert_with(std::time::Instant::now);
        w32(start.elapsed().as_secs() as u32, &mut b[0..4]);
        w32(1 << 30, &mut b[16..20]); // totalram
        w32(1 << 30, &mut b[20..24]); // freeram
        w32(1 << 29, &mut b[24..28]); // sharedram
        w16(2, &mut b[40..42]); // procs
        w32(1, &mut b[52..56]); // mem_unit
        self.put_bytes(env, addr, &b)?;
        Ok(0)
    }

    /// `times`。tms 4×u32 を 0 で返し、経過 tick（100Hz 想定）を戻す。
    pub(super) fn sys_times(&mut self, env: &mut BareEnv, buf: u64) -> Result<u64, u64> {
        if buf != 0 {
            self.put_bytes(env, buf, &[0u8; 16])?;
        }
        let start = *self.mono_start.get_or_insert_with(std::time::Instant::now);
        Ok(start.elapsed().as_millis() as u64 / 10)
    }

    /// `getrusage`（32 ビット ABI・72 バイト）の最小 0 初期化。
    pub(super) fn sys_getrusage(
        &mut self,
        env: &mut BareEnv,
        _who: u64,
        buf: u64,
    ) -> Result<u64, u64> {
        self.put_bytes(env, buf, &[0u8; 72])?;
        Ok(0)
    }

    /// `getrandom`。決定論的な疑似乱数（xorshift）で埋める。
    /// 暗号学的品質は持たない。テスト決定性のための合成値
    pub(super) fn sys_getrandom(
        &mut self,
        env: &mut BareEnv,
        buf: u64,
        len: u64,
        _f: u64,
    ) -> Result<u64, u64> {
        let n = (len as usize).min(1 << 20);
        let mut out = vec![0u8; n];
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15 ^ u64::from(self.pid as u32);
        for chunk in out.chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            chunk.copy_from_slice(&s.to_le_bytes()[..chunk.len()]);
        }
        self.put_bytes(env, buf, &out)?;
        Ok(n as u64)
    }

    /// `sched_getaffinity`。1 CPU を報告する。
    pub(super) fn sys_sched_getaffinity(
        &mut self,
        env: &mut BareEnv,
        _pid: u64,
        size: u64,
        mask: u64,
    ) -> Result<u64, u64> {
        if size == 0 || size > 128 {
            return Err(errno::EINVAL);
        }
        self.put_bytes(env, mask, &vec![0u8; size as usize])?;
        self.put_u32(env, mask, 1)?;
        Ok(0)
    }

    /// `getcpu`。
    pub(super) fn sys_getcpu(
        &mut self,
        env: &mut BareEnv,
        cpu: u64,
        node: u64,
        _c: u64,
    ) -> Result<u64, u64> {
        if cpu != 0 {
            self.put_u32(env, cpu, 0)?;
        }
        if node != 0 {
            self.put_u32(env, node, 0)?;
        }
        Ok(0)
    }

    /// `getgroups`。0 グループ（補助グループなし）を返す。
    pub(super) fn sys_getgroups(&mut self, _size: u64, _list: u64) -> Result<u64, u64> {
        Ok(0)
    }

    /// `getresuid`/`getresgid`（uid=euid=suid=0 を書く）。
    pub(super) fn sys_getresid(&mut self, env: &mut BareEnv, a: [u64; 3]) -> Result<u64, u64> {
        for p in a {
            if p != 0 {
                self.put_u32(env, p, 0)?;
            }
        }
        Ok(0)
    }
}
