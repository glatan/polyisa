// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS Linux のメモリ写像・時刻・乱数・ソケットおよび待機系システムコールである。

use std::io::Read as _;

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Abi, Linux, U32x, U64x};
use crate::mips;

impl Linux {
    /// 無名 mmap/mmap2。ファイル写像は ENOSYS。
    pub(super) fn do_mmap(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
    ) -> u64 {
        let len = len.max(1);
        let pages = len.div_ceil(polyisa_mem::PAGE_SIZE);
        let base = if flags & u64::from(mips::mflag::FIXED) != 0 && addr != 0 {
            addr
        } else {
            let b = self.mmap_next;
            self.mmap_next = self.mmap_next.wrapping_add(pages * polyisa_mem::PAGE_SIZE);
            b
        };
        let mut p = 0u8;
        if prot & 1 != 0 {
            p |= Perms::R.0;
        }
        if prot & 2 != 0 {
            p |= Perms::W.0;
        }
        if prot & 4 != 0 {
            p |= Perms::X.0;
        }
        match env.backend.mem.map(VirtAddr(base), pages, Perms(p)) {
            Ok(()) => self.ret_ptr(env, base),
            Err(_) => self.fail(env, mips::errno::ENOMEM),
        }
    }

    /// brk。0 なら現在値を返す。像の末尾は `init_brk` で受ける。
    pub(super) fn do_brk(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        if addr == 0 {
            return self.ret_ptr(env, self.heap_end);
        }
        if addr < self.heap_end {
            // 縮小は受け付けるが解放はしない。
            self.heap_end = addr;
            return self.ret_ptr(env, self.heap_end);
        }
        let page_base = self.heap_end.next_multiple_of(polyisa_mem::PAGE_SIZE);
        if addr > page_base {
            let need = (addr - page_base).div_ceil(polyisa_mem::PAGE_SIZE);
            if env
                .backend
                .mem
                .map(VirtAddr(page_base), need, Perms::RW)
                .is_err()
            {
                return self.fail(env, mips::errno::ENOMEM);
            }
        }
        self.heap_end = addr;
        self.ret_ptr(env, self.heap_end)
    }

    /// `utsname` 6 フィールド。フィールド幅は 65。
    pub(super) fn do_uname(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"polyisa",
            b"6.19.0",
            b"#1 polyisa",
            b"mips",
            b"(none)",
        ];
        let machine: &[u8] = match self.abi {
            Abi::O32 | Abi::N32 => b"mips",
            Abi::N64 => b"mips64",
        };
        let fields = [
            fields[0], fields[1], fields[2], fields[3], machine, fields[5],
        ];
        for (i, f) in fields.iter().enumerate() {
            let mut buf = [0u8; 65];
            buf[..f.len()].copy_from_slice(f);
            if env
                .backend
                .mem
                .write(VirtAddr(addr + (i * 65) as u64), &buf)
                .is_err()
            {
                return self.fail(env, mips::errno::EFAULT);
            }
        }
        Self::ret(env, 0)
    }

    /// `sysinfo`（112 バイト）。最小限の値を返す。
    pub(super) fn do_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let secs = self.mono_start.map(|s| s.elapsed().as_secs()).unwrap_or(0) as i64;
        let w =
            |env: &mut BareEnv, off: u64, v: i64| self.put::<U64x>(env, addr + off, U64x(v as u64));
        let mem_unit = 1u64;
        let total = 512 * 1024 * 1024u64;
        let _ = w(env, 0, secs);
        let _ = w(env, 8, 0); // loads[3] は飛ばす
        let _ = w(env, 20, (total / mem_unit) as i64);
        let _ = w(env, 28, (total / mem_unit) as i64);
        let _ = w(env, 84, mem_unit as i64);
        Self::ret(env, 0)
    }

    /// `getrandom`。
    pub(super) fn do_getrandom(&mut self, env: &mut BareEnv, buf: u64, len: u64) -> u64 {
        let mut data = vec![0u8; len.min(1 << 20) as usize];
        match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut data)) {
            Ok(()) => match self.write_bytes(env, buf, &data) {
                Ok(()) => Self::ret(env, data.len() as u64),
                Err(e) => self.fail(env, e),
            },
            Err(e) => self.fail_host(env, e.raw_os_error().unwrap_or(mips::errno::EIO as i32)),
        }
    }

    /// `gettimeofday`/`clock_gettime`/`time`/`times`。
    pub(super) fn mono_us(&mut self) -> u64 {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            .as_micros() as u64
    }

    pub(super) fn put_timespec(&self, env: &mut BareEnv, addr: u64, sec: u64, nsec: u64) -> bool {
        if self.abi.ptr_bits() == 64 {
            self.put::<U64x>(env, addr, U64x(sec)) && self.put::<U64x>(env, addr + 8, U64x(nsec))
        } else {
            self.put::<U32x>(env, addr, U32x(sec as u32))
                && self.put::<U32x>(env, addr + 4, U32x(nsec as u32))
        }
    }

    /// 現在時刻（sec, usec）。
    pub(super) fn now() -> (u64, u64) {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs(), u64::from(d.subsec_micros())))
            .unwrap_or((0, 0))
    }
}
