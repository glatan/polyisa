// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k Linux のメモリ管理・プロセス情報・時刻システムコールである。

use std::io::Read as _;

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Linux, fail, fail_host, ret};
use crate::m68k;

impl Linux {
    /// `mmap2`（addr は無視して自前割当。fixed ならその位置）。
    pub(super) fn do_mmap(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
    ) -> u64 {
        if len == 0 {
            return fail(m68k::errno::EINVAL);
        }
        let pages = len.div_ceil(4096);
        let fixed = flags & m68k::mmap_flag::FIXED != 0;
        let base = if fixed {
            addr & !0xfff
        } else {
            let b = self.mmap_next;
            self.mmap_next += pages * 4096;
            b
        };
        let mut p = 0u8;
        if prot & m68k::prot::READ != 0 {
            p |= Perms::R.0;
        }
        if prot & m68k::prot::WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & m68k::prot::EXEC != 0 {
            p |= Perms::X.0;
        }
        match env.backend.mem.map(VirtAddr(base), pages, Perms(p)) {
            Ok(()) => ret(base),
            Err(_) => fail(m68k::errno::ENOMEM),
        }
    }

    /// `brk`。新しいブレークを返す。
    pub(super) fn do_brk(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        if self.heap_end == 0 {
            // 未初期化なら今のアドレスをそのまま返す。
            return ret(addr);
        }
        if addr != 0 && addr > self.heap_end {
            // 旧ブレークを含む部分ページは既に写像・使用済みなので、
            // その次のページからだけを新規に確保する（再写像で bss を
            // ゼロ化しないため）。
            let lo = self.heap_end.div_ceil(4096) * 4096;
            let hi = addr.div_ceil(4096) * 4096;
            if hi > lo {
                let pages = (hi - lo) / 4096;
                let _ = env.backend.mem.map(VirtAddr(lo), pages, Perms::RW);
            }
            self.heap_end = addr;
        } else if addr != 0 {
            self.heap_end = addr;
        }
        ret(self.heap_end)
    }

    /// `uname`（65B×6）。machine は m68k とする。
    pub(super) fn do_uname(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"polyisa",
            b"6.19.0",
            b"#1 polyisa",
            b"m68k",
            b"(none)",
        ];
        for (i, f) in fields.iter().enumerate() {
            let mut buf = [0u8; 65];
            buf[..f.len()].copy_from_slice(f);
            if self.write_bytes(env, addr + (i * 65) as u64, &buf).is_err() {
                return fail(m68k::errno::EFAULT);
            }
        }
        ret(0)
    }

    /// `sysinfo`（32 ビット形式・64B）。
    pub(super) fn do_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let secs = self.mono_start.map(|s| s.elapsed().as_secs()).unwrap_or(0) as u32;
        let total = 512 * 1024 * 1024u32;
        let mut ok = true;
        ok &= self.put32(env, addr, secs); // uptime
        ok &= self.put32(env, addr + 4, 0); // loads[0]
        ok &= self.put32(env, addr + 8, 0);
        ok &= self.put32(env, addr + 12, 0);
        ok &= self.put32(env, addr + 16, total);
        ok &= self.put32(env, addr + 20, total);
        ok &= self.put32(env, addr + 24, 0);
        ok &= self.put32(env, addr + 28, 0);
        ok &= self.put32(env, addr + 32, 0);
        ok &= self.put32(env, addr + 36, 0);
        ok &= self.put16(env, addr + 40, 1); // procs
        ok &= self.put16(env, addr + 42, 0);
        ok &= self.put32(env, addr + 44, 0);
        ok &= self.put32(env, addr + 48, 0);
        ok &= self.put32(env, addr + 52, 1); // mem_unit
        if ok {
            ret(0)
        } else {
            fail(m68k::errno::EFAULT)
        }
    }

    /// `getrandom`。
    pub(super) fn do_getrandom(&mut self, env: &mut BareEnv, buf: u64, len: u64) -> u64 {
        let mut data = vec![0u8; len.min(1 << 20) as usize];
        match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut data)) {
            Ok(()) => match self.write_bytes(env, buf, &data) {
                Ok(()) => ret(data.len() as u64),
                Err(e) => fail(e),
            },
            Err(e) => fail_host(e.raw_os_error().unwrap_or(m68k::errno::EIO as i32)),
        }
    }

    /// `gettimeofday`/`clock_gettime`/`time`/`times` の単調時計。
    pub(super) fn mono_us(&mut self) -> u64 {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            .as_micros() as u64
    }

    /// `timespec`（32 ビット。u32×2）を書く。
    pub(super) fn put_timespec(&self, env: &mut BareEnv, addr: u64, sec: u64, nsec: u64) -> bool {
        self.put32(env, addr, sec as u32) && self.put32(env, addr + 4, nsec as u32)
    }
}
