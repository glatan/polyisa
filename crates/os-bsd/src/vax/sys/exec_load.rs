// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 4.3BSD-Reno VAX の a.out 読み込みおよび execve 処理である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_vax::{psl, reg, sem};
use polyisa_loader::aout;
use polyisa_mem::{Perms, VirtAddr};

use super::{Bsd, Disp, P0_TOP, STACK_SZ, STACK_TOP, host_err};
use crate::vax::errno;

impl Bsd {
    /// `break`/`sbrk` 共通部。`abs` なら絶対の新ブレーク、
    /// さもなくば増分。戻りは `abs` で 0、増分で旧ブレーク。
    pub(super) fn sys_brk(&mut self, env: &mut BareEnv, v: u32, abs: bool) -> Disp {
        let old = self.brk;
        let new = if abs { v } else { self.brk.wrapping_add(v) };
        if new < self.data_lo {
            return Disp::Fail(errno::EINVAL);
        }
        if u64::from(new) >= u64::from(STACK_TOP - STACK_SZ) {
            return Disp::Fail(errno::ENOMEM);
        }
        let hi = (u64::from(new) + polyisa_mem::PAGE_SIZE - 1) & !(polyisa_mem::PAGE_SIZE - 1);
        let cur = (u64::from(old) + polyisa_mem::PAGE_SIZE - 1) & !(polyisa_mem::PAGE_SIZE - 1);
        if hi > cur {
            let pages = (hi - cur) / polyisa_mem::PAGE_SIZE;
            let perms = Perms(Perms::R.0 | Perms::W.0);
            if env.backend.mem.map(VirtAddr(cur), pages, perms).is_err() {
                return Disp::Fail(errno::ENOMEM);
            }
        }
        self.brk = new;
        Disp::Ret(if abs { 0 } else { old })
    }

    /// execve(name, argv, envp)。成功したら戻らない —— 空間を
    /// 組み替えてエントリへ跳ぶ。fd は持ち越す。
    pub(super) fn sys_exec(&mut self, env: &mut BareEnv, name: u32, argp: u32, _envp: u32) -> Disp {
        let path = match self.host_path(env, u64::from(name)) {
            Ok(p) => p,
            Err(e) => return Disp::Fail(e),
        };
        match polyisa_host::stat(&path) {
            // ホストの実行ビットは見ない（ディストリ固めのパーミッ
            // ションは失われている）。通常ファイルであることだけ確認
            // し、実行可能性は a.out のパースに委ねる。
            Ok(m) if m.mode & 0o170000 == 0o100000 => {}
            Ok(_) => return Disp::Fail(errno::EACCES),
            Err(e) => return Disp::Fail(host_err(e.raw_os_error())),
        }
        // argp が指す char *argv[]（NULL 終端）を読む。
        let mut argv: Vec<String> = Vec::new();
        for i in 0..2048u64 {
            let Some(p) = Self::r32(env, u64::from(argp) + 4 * i) else {
                return Disp::Fail(errno::EFAULT);
            };
            if p == 0 {
                break;
            }
            match self.read_cstr(env, u64::from(p)) {
                Ok(s) => argv.push(s),
                Err(e) => return Disp::Fail(e),
            }
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return Disp::Fail(host_err(e.raw_os_error())),
        };
        let h = match aout::parse(&bytes, aout::Arch::Vax) {
            Ok(h) => h,
            Err(_) => return Disp::Fail(errno::ENOEXEC),
        };
        // 空間を潰す前に境界を検査しておく（失敗時に旧像が残る）。
        let data_va: u64 = match h.magic {
            aout::OMAGIC => h.text,
            _ => h.text.next_multiple_of(1024),
        };
        if data_va + h.data + h.bss >= u64::from(STACK_TOP - STACK_SZ) {
            return Disp::Fail(errno::ENOMEM);
        }
        if argv.is_empty() {
            argv.push(self.read_cstr(env, u64::from(name)).unwrap_or_default());
        }
        env.backend
            .mem
            .unmap(VirtAddr(0), P0_TOP / polyisa_mem::PAGE_SIZE);
        env.backend.mem.unmap(
            VirtAddr(u64::from(STACK_TOP - STACK_SZ)),
            u64::from(STACK_SZ) / polyisa_mem::PAGE_SIZE,
        );
        match self.load_exec(env, &bytes, &argv) {
            Ok(entry) => {
                env.pc = u64::from(entry);
                sem::r_set(&mut env.backend, reg::PC as u8, entry);
                Disp::Ret(0)
            }
            Err(_) => Disp::Fail(errno::ENOEXEC),
        }
    }

    /// a.out を読み、仮想アドレス空間・初期スタックを組み立てて
    /// エントリポイントを返す。
    ///
    /// 配置（Ref: SPEC-BSD-43 §5 a.out、N_TXTOFF マクロ）:
    /// - 0413 (ZMAGIC): text は file offset 1024 → vaddr 0、
    ///   data は file offset 1024+text → text 以降の 1024 境界
    /// - 0407 (OMAGIC): text は file offset 32 → vaddr 0、
    ///   data は text の直後に連続
    ///
    /// 初期スタック: [argc][argv*][0][envp*][0]、envp は空。
    /// エントリは `a_entry + 2` —— 先頭の 2 バイトは calls 用の
    /// レジスタセーブマスクで、rei 経由の飛び込みでは飛び越す。
    pub fn load_exec(
        &mut self,
        env: &mut BareEnv,
        bytes: &[u8],
        argv: &[String],
    ) -> Result<u32, String> {
        let h = aout::parse(bytes, aout::Arch::Vax).map_err(|e| format!("a.out: {e:?}"))?;
        let txtoff = if h.magic == aout::ZMAGIC {
            1024
        } else {
            h.hdr_len
        };
        let text_bytes = bytes
            .get(txtoff as usize..(txtoff + h.text) as usize)
            .ok_or_else(|| "a.out: text が切れている".to_string())?;
        let data_bytes = bytes
            .get((txtoff + h.text) as usize..(txtoff + h.text + h.data) as usize)
            .ok_or_else(|| "a.out: data が切れている".to_string())?;
        if h.entry + 2 >= P0_TOP {
            return Err("entry が P0 空間を外れる".to_string());
        }

        let data_va: u64 = match h.magic {
            aout::OMAGIC => h.text,
            // NMAGIC/ZMAGIC は次の 1024 境界（BSD の CLBYTES=1024）。
            _ => h.text.next_multiple_of(1024),
        };
        let bss_lo = data_va + h.data;
        if bss_lo + h.bss >= u64::from(STACK_TOP - STACK_SZ) {
            return Err("data+bss がユーザ空間を超える".to_string());
        }
        self.data_lo = data_va as u32;
        self.brk = (bss_lo + h.bss) as u32;

        // P0 側の写像（text+data+bss までを一続きで）。
        let perms = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        let hi = (bss_lo + h.bss + polyisa_mem::PAGE_SIZE - 1) & !(polyisa_mem::PAGE_SIZE - 1);
        env.backend
            .mem
            .map(VirtAddr(0), hi / polyisa_mem::PAGE_SIZE, perms)
            .map_err(|e| format!("mem: {e:?}"))?;
        env.backend
            .mem
            .write(VirtAddr(0), text_bytes)
            .map_err(|e| format!("text: {e:?}"))?;
        env.backend
            .mem
            .write(VirtAddr(data_va), data_bytes)
            .map_err(|e| format!("data: {e:?}"))?;

        // スタック領域を張る。
        let sb = u64::from(STACK_TOP - STACK_SZ);
        env.backend
            .mem
            .map(
                VirtAddr(sb),
                u64::from(STACK_SZ) / polyisa_mem::PAGE_SIZE,
                perms,
            )
            .map_err(|e| format!("stack: {e:?}"))?;

        // 初期スタック: 文字列を上端から下へ、続いてポインタ表。
        let mut sp: u64 = u64::from(STACK_TOP);
        let mut strs: Vec<u32> = Vec::new();
        for s in argv.iter().rev() {
            sp = (sp - s.len() as u64 - 1) & !3;
            env.backend
                .mem
                .write(VirtAddr(sp), s.as_bytes())
                .map_err(|e| format!("argv: {e:?}"))?;
            strs.push(sp as u32);
        }
        strs.reverse();
        // envp 終端・argv 終端・argv・argc（envp は空）。ポインタ
        // 表がスタック領域を割り込むような巨大 argv は E2BIG 相当。
        let put = |env: &mut BareEnv, sp: u64, v: u32| -> Result<(), String> {
            if sp < sb || !Self::w32(env, sp, v) {
                return Err("argv がスタックに収まらない".to_string());
            }
            Ok(())
        };
        sp -= 4;
        put(env, sp, 0)?;
        sp -= 4;
        put(env, sp, 0)?;
        for a in strs.iter().rev() {
            sp -= 4;
            put(env, sp, *a)?;
        }
        sp -= 4;
        put(env, sp, strs.len() as u32)?;

        // レジスタと PSL: r0-r11 = 0、sp = argc の位置、
        // pc = a_entry + 2（calls マスクを飛び越す）、CUR=PRV=user。
        for i in 0..12u8 {
            sem::r_set(&mut env.backend, i, 0);
        }
        sem::r_set(&mut env.backend, reg::AP as u8, 0);
        sem::r_set(&mut env.backend, reg::FP as u8, 0);
        sem::r_set(&mut env.backend, reg::SP as u8, sp as u32);
        let entry = (h.entry + 2) as u32;
        sem::r_set(&mut env.backend, reg::PC as u8, entry);
        sem::psl_put(&mut env.backend, psl::USER | 0x3 << psl::PRV_MOD);
        Ok(entry)
    }
}
