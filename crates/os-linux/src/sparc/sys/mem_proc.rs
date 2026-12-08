// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC Linux のメモリ管理・プロセス情報・時刻システムコールである。

use std::io::{Read as _, Seek as _, SeekFrom};

use polyisa_engine::bare::BareEnv;
use polyisa_mem::{Perms, VirtAddr};

use super::{Linux, fail, fail_host, is_v9, ret, wsize};
use crate::sparc;

impl Linux {
    /// `mmap`/`mmap2`（addr は無視して自前割当。fixed ならその位置）。
    /// sparc の mmap（71）のオフセットはバイト単位、mmap2（56・32 だけ）
    /// はページ単位。ファイル写像は `fd` を `offset` まで読んで
    /// 内容を置くだけ（書き戻しはしない。MAP_SHARED は近似）。
    pub(super) fn do_mmap(&mut self, env: &mut BareEnv, args: &[u64; 6], page_off: bool) -> u64 {
        let (addr, len, prot, flags) = (args[0], args[1], args[2], args[3]);
        let (fd, off) = (args[4] as u32 as i32 as i64, args[5]);
        if len == 0 {
            return fail(sparc::errno::EINVAL);
        }
        let pages = len.div_ceil(4096);
        let fixed = flags & sparc::mmap_flag::FIXED != 0;
        let base = if fixed {
            addr & !0xfff
        } else {
            let b = self.mmap_next;
            self.mmap_next += pages * 4096;
            b
        };
        let mut p = 0u8;
        if prot & sparc::prot::READ != 0 {
            p |= Perms::R.0;
        }
        if prot & sparc::prot::WRITE != 0 {
            p |= Perms::W.0;
        }
        if prot & sparc::prot::EXEC != 0 {
            p |= Perms::X.0;
        }
        if env
            .backend
            .mem
            .map(VirtAddr(base), pages, Perms(p))
            .is_err()
        {
            return fail(sparc::errno::ENOMEM);
        }
        // 匿名写像でなければ fd の中身を offset から読み込む。
        let anon = flags & sparc::mmap_flag::ANONYMOUS != 0;
        if !anon && fd >= 0 {
            let off = if page_off { off * 4096 } else { off };
            let r = self.file_of(fd as u32).and_then(|f| {
                f.seek(SeekFrom::Start(off))
                    .map_err(|_| sparc::errno::EIO)?;
                let mut buf = vec![0u8; len as usize];
                let n = f.read(&mut buf).map_err(|_| sparc::errno::EIO)?;
                buf.truncate(n);
                Ok(buf)
            });
            match r {
                Ok(buf) => {
                    if self.write_bytes(env, base, &buf).is_err() {
                        return fail(sparc::errno::EFAULT);
                    }
                }
                Err(e) => return fail(e),
            }
        }
        ret(base)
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

    /// `uname`（65B×6）。machine は ABI で sparc64 / sparc。
    pub(super) fn do_uname(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let machine: &[u8] = if is_v9(env) { b"sparc64" } else { b"sparc" };
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"polyisa",
            b"6.19.0",
            b"#1 polyisa",
            machine,
            b"(none)",
        ];
        for (i, f) in fields.iter().enumerate() {
            let mut buf = [0u8; 65];
            buf[..f.len()].copy_from_slice(f);
            if self.write_bytes(env, addr + (i * 65) as u64, &buf).is_err() {
                return fail(sparc::errno::EFAULT);
            }
        }
        ret(0)
    }

    /// `sysinfo`。フィールドはポインタ幅の語（long）が並ぶ。
    pub(super) fn do_sysinfo(&mut self, env: &mut BareEnv, addr: u64) -> u64 {
        let secs = self.mono_start.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        let ws = wsize(env);
        let total = 512 * 1024 * 1024u64;
        let mut ok = true;
        ok &= self.put_u(env, addr, secs); // uptime
        ok &= self.put_u(env, addr + ws, 0); // loads[0]
        ok &= self.put_u(env, addr + ws * 2, 0);
        ok &= self.put_u(env, addr + ws * 3, 0);
        ok &= self.put_u(env, addr + ws * 4, total);
        ok &= self.put_u(env, addr + ws * 5, total);
        ok &= self.put_u(env, addr + ws * 6, 0);
        ok &= self.put_u(env, addr + ws * 7, 0);
        ok &= self.put_u(env, addr + ws * 8, 0);
        ok &= self.put_u(env, addr + ws * 9, 0);
        ok &= self.put16(env, addr + ws * 10, 1); // procs
        ok &= self.put16(env, addr + ws * 10 + 2, 0);
        ok &= self.put32(env, addr + ws * 10 + 4, 0); // totalhigh
        ok &= self.put32(env, addr + ws * 10 + 8, 0); // freehigh
        ok &= self.put32(env, addr + ws * 10 + 12, 1); // mem_unit
        if ok {
            ret(0)
        } else {
            fail(sparc::errno::EFAULT)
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
            Err(e) => fail_host(e.raw_os_error().unwrap_or(sparc::errno::EIO as i32)),
        }
    }

    /// `gettimeofday`/`clock_gettime`/`time`/`times` の単調時計。
    pub(super) fn mono_us(&mut self) -> u64 {
        self.mono_start
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            .as_micros() as u64
    }

    /// `timespec`（ポインタ幅の語×2）を書く。
    pub(super) fn put_timespec(
        &mut self,
        env: &mut BareEnv,
        addr: u64,
        sec: u64,
        nsec: u64,
    ) -> bool {
        let ws = wsize(env);
        self.put_u(env, addr, sec) && self.put_u(env, addr + ws, nsec)
    }
}
