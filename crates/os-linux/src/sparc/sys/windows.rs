// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC レジスタウィンドウの退避・復元およびコンテキスト取得処理である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_sparc::sem;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

use super::{Linux, cur_win, is_v9, next_insn, nwindows, reg, set_slot, slot, win_slot};
use crate::TrapOutcome;

impl Linux {
    /// 窓 `w`（物理番号）の退避域の先頭アドレス。その窓の
    /// %o6（%sp）が指し、V9 では 2047 の BIAS を足す。
    pub(super) fn win_spill_addr(&mut self, env: &mut BareEnv, w: u64) -> u64 {
        let v9 = is_v9(env);
        let i = win_slot(env, w, 6);
        let sp = slot(env, i);
        if v9 {
            sp.wrapping_add(2047)
        } else {
            sp & 0xffff_ffff
        }
    }

    /// 窓 `w`（物理番号）の l0–i7 を、その窓の %o6（%sp）が指す
    /// 退避域へ書く。退避先は各フレームの先頭 16 語で、V9 は
    /// さらに 2047 の BIAS を足した場所。失敗は偽。
    // Ref: SRC-LINUX (7.3) — arch/sparc/kernel/wof.S の STORE_WINDOW(sp)。
    pub(super) fn spill_window(&mut self, env: &mut BareEnv, w: u64) -> bool {
        let v9 = is_v9(env);
        let addr = self.win_spill_addr(env, w);
        let mut buf = vec![0u8; if v9 { 128 } else { 64 }];
        for j in 0..16usize {
            let i = win_slot(env, w, 8 + j as u64);
            let v = slot(env, i);
            if v9 {
                buf[j * 8..j * 8 + 8].copy_from_slice(&v.to_be_bytes());
            } else {
                buf[j * 4..j * 4 + 4].copy_from_slice(&(v as u32).to_be_bytes());
            }
        }
        self.write_bytes(env, addr, &buf).is_ok()
    }

    /// 窓 `w`（物理番号）の l0–i7 を退避域から読み戻す。
    /// 退避先は `w` の %o6 の値で、そのスロットはカレント窓の
    /// %i6 と別名なので、現在値から取る。失敗は偽。
    // Ref: SRC-LINUX (7.3) — arch/sparc/kernel/wuf.S の LOAD_WINDOW(sp)。
    pub(super) fn fill_window(&mut self, env: &mut BareEnv, w: u64) -> bool {
        let v9 = is_v9(env);
        let p = cur_win(env);
        let i = win_slot(env, p, 22);
        let sp = slot(env, i);
        let addr = if v9 {
            sp.wrapping_add(2047)
        } else {
            sp & 0xffff_ffff
        };
        let n = if v9 { 128 } else { 64 };
        let buf = match self.read_bytes(env, addr, n) {
            Ok(b) => b,
            Err(_) => return false,
        };
        for j in 0..16usize {
            let v = if v9 {
                u64::from_be_bytes(buf[j * 8..j * 8 + 8].try_into().unwrap())
            } else {
                u64::from(u32::from_be_bytes(
                    buf[j * 4..j * 4 + 4].try_into().unwrap(),
                ))
            };
            let i = win_slot(env, w, 8 + j as u64);
            set_slot(env, i, v);
        }
        true
    }

    /// flushw（ta 3）。退避対象の窓すべてを書き出す。
    pub(super) fn do_flushw(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let nw = nwindows(env);
        let p = cur_win(env);
        let n = env.backend.get(sem::canrestore_ref());
        for k in 1..=n {
            let w = (p + k) % nw;
            if !self.spill_window(env, w) {
                let addr = self.win_spill_addr(env, w);
                let len = if is_v9(env) { 128 } else { 64 };
                if !(self.grow_stack(env, addr, len) && self.spill_window(env, w)) {
                    return TrapOutcome::Unimplemented;
                }
            }
        }
        env.backend.set(sem::canrestore_ref(), 0);
        env.backend.set(sem::cansave_ref(), nw - 2);
        next_insn(env);
        TrapOutcome::Handled
    }

    /// `ta 0x6e`（sparc64 getcontext）。ユーザの %o0 が指す
    /// ucontext にトラップ時点のコンテキストを書く。カーネルは
    /// `sparc64_get_context` で struct をゼロ初期化してから
    /// sigmask・mc_gregs（tstate/pc/npc/y/g1-g7/o0-o7）・
    /// mc_fp・mc_i7 を書き、FPU 領域は enab=0 のまま残す。
    /// Ref: SRC-LINUX — arch/sparc/kernel/signal_64.c,
    /// arch/sparc/include/uapi/asm/uctx.h.
    ///
    /// ユーザレイアウト（64 ビット、オフセット 16 進）:
    ///   uc_link@00, uc_flags@08, uc_sigmask@10, pad@18,
    ///   mc_gregs@20（TSTATE/PC/NPC/Y/G1-G7/O0-O7 の順 19 語）、
    ///   mc_fp@b8, mc_i7@c0, mc_fpregs@c8（enab=0）。
    ///   uc_mcontext は long double 整列で 0x20 から始まる。
    pub(super) fn do_getcontext(&mut self, env: &mut BareEnv) -> TrapOutcome {
        const UC_SIZE: u64 = 0x1e0;
        let ucp = reg(env, 8);
        if !self
            .write_bytes(env, ucp, &vec![0u8; UC_SIZE as usize])
            .is_ok()
        {
            return TrapOutcome::Unimplemented;
        }
        // sigmask はシグナル非対応のため 0（ゼロ初期化済み）。
        let npc = env.backend.get(sem::npc_ref());
        let mut g = [0u64; 19];
        g[0] = env.backend.get(sem::tstate_ref());
        g[1] = npc;
        g[2] = npc.wrapping_add(4);
        g[3] = env.backend.get(sem::y_ref());
        for (i, slot) in g.iter_mut().enumerate().skip(4) {
            *slot = reg(env, (i - 3) as u8);
        }
        for (i, v) in g.iter().enumerate() {
            if !self.put64(env, ucp + 0x20 + i as u64 * 8, *v) {
                return TrapOutcome::Unimplemented;
            }
        }
        let fp = reg(env, 30);
        let i7 = reg(env, 31);
        if !self.put64(env, ucp + 0xb8, fp) || !self.put64(env, ucp + 0xc0, i7) {
            return TrapOutcome::Unimplemented;
        }
        next_insn(env);
        TrapOutcome::Handled
    }

    /// `addr..addr+len` の未写像ページを、スタック成長窓の
    /// `[stack_limit, stack_top)` 内にあるものだけ写像する。
    /// 戻り値は「もう一度試せるか」。
    pub(super) fn grow_stack(&mut self, env: &mut BareEnv, addr: u64, len: u64) -> bool {
        if self.stack_top == 0 || addr < self.stack_limit || addr + len > self.stack_top {
            return false;
        }
        let rw = Perms(Perms::R.0 | Perms::W.0);
        let mut a = addr & !0xfff;
        while a < addr + len {
            if !env.backend.mem.is_mapped(polyisa_mem::PageNo(a / 4096))
                && env.backend.mem.map(VirtAddr(a), 1, rw).is_err()
            {
                return false;
            }
            a += 4096;
        }
        true
    }

    /// ウィンドウあふれ。cansave==0 で save できないとき、最古の
    /// in-register 祖先窓（restore 方向の端 = 物理番号で
    /// p+canrestore）を退避して clean 窓にし、pc を動かさず
    /// save を再実行させる。save が入る窓（物理 p-1）は clean 窓
    /// であり、退避対象ではない。
    pub(super) fn do_win_overflow(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let nw = nwindows(env);
        let p = cur_win(env);
        let w = (p + env.backend.get(sem::canrestore_ref())) % nw;
        if !self.spill_window(env, w) {
            // 退避先が未写像なら、スタック成長窓の内側に限って
            // 写像を伸ばしてもう一度試す。
            let addr = self.win_spill_addr(env, w);
            let len = if is_v9(env) { 128 } else { 64 };
            if !(self.grow_stack(env, addr, len) && self.spill_window(env, w)) {
                return TrapOutcome::Unimplemented;
            }
        }
        // 空きは 1 枚分戻る。退避した分の中身はスタックへ移ったので
        // canrestore からは外す（戻る途中の不足トラップで埋め戻す）。
        env.backend.set(sem::cansave_ref(), 1);
        let cr = env.backend.get(sem::canrestore_ref());
        env.backend.set(sem::canrestore_ref(), cr.saturating_sub(1));
        TrapOutcome::Handled
    }

    /// ウィンドウ不足。canrestore==0 で restore できないとき、
    /// restore 方向の隣（物理番号で p+1）の窓をスタックから
    /// 埋め戻し、pc を動かさず restore を再実行させる。
    pub(super) fn do_win_underflow(&mut self, env: &mut BareEnv) -> TrapOutcome {
        let nw = nwindows(env);
        let p = cur_win(env);
        let w = (p + 1) % nw;
        if !self.fill_window(env, w) {
            let addr = self.win_spill_addr(env, w);
            let len = if is_v9(env) { 128 } else { 64 };
            if !(self.grow_stack(env, addr, len) && self.fill_window(env, w)) {
                return TrapOutcome::Unimplemented;
            }
        }
        // RESTORED と同じ規約：埋め戻した窓が live に戻るので
        // canrestore を増やし、clean 窩が 1 枚減る分 cansave を
        // 減らす。
        let cr = env.backend.get(sem::canrestore_ref());
        env.backend.set(sem::canrestore_ref(), cr + 1);
        let cs = env.backend.get(sem::cansave_ref());
        env.backend.set(sem::cansave_ref(), cs.saturating_sub(1));
        TrapOutcome::Handled
    }
}
