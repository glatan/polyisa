// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シャドウ TLB とページキャッシュを用いた高速メモリアクセス生成である。

use polyisa_ir::{Id, Wid};

use super::analysis::slot;
use super::codegen::{Arg, Gen};
use super::{RAX, RBX, RCX, RDX, RSP, pcache_enabled};
use crate::ctx::RtCtx;
use crate::rt;

impl Gen<'_> {
    /// load の高速経路。shadow TLB を生成コードで直接引き、
    /// 不命中・権限不足・ページ跨ぎはヘルパーへ落ちる。
    /// エントリは 32 バイト: +0 tag（無効は u64::MAX）、+8 host、
    /// +16 perms。読み出しは写像が生きているかぎり正しい。
    /// 書き込み側は複製前に項目を落とすので stale にならない。
    pub(super) fn load_fast(&mut self, d: Id, addr: Id, w: Wid, acc: polyisa_mem::Access) {
        if pcache_enabled() {
            self.load_fast_pc(d, addr, w, acc);
            return;
        }
        let bytes = w.bytes() as i32;
        self.e.vload(RAX, addr, Wid::W64);
        // rcx = 項目の番地、rdx = ページ番号。
        self.e.mov_rr(RCX, RAX);
        self.e.shr_ri(RCX, 12);
        self.e.mov_rr(RDX, RCX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        // タグ一致の検査。
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        let slow1 = self.e.jcc(0x5); // jne -> slow
        // 読み許可（Perms::R = 1）の検査。
        self.e.test8_mi(RCX, 16, 1);
        let slow2 = self.e.jcc(0x4); // jz -> slow
        // ページ跨ぎの検査: offset + bytes <= 4096。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        let slow3 = self.e.jcc(0x3); // jae -> slow
        // host 番地を作って読む。
        self.e.and_ri(RAX, 4095);
        self.e.alu_rm(0x03, RAX, RCX, 8); // add rax, [rcx+8] (host base)
        match w {
            Wid::W8 => {
                self.e.movzx8(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W16 => {
                self.e.movzx16(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W32 => {
                self.e.mov_rm32(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W64 => {
                self.e.mov_rm(RAX, RAX, 0);
                self.e.vstore(d, RAX, w);
            }
            Wid::W128 => {
                self.e.mov_rm(RCX, RAX, 8);
                self.e.mov_rm(RAX, RAX, 0);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
            }
            Wid::W1 => unreachable!("1 ビットの load はない"),
        }
        // この先の fault_check はヘルパーの戻り値（rax）を検査する。
        // 高速経路の rax は読んだ値そのものなので、非零だと偽の
        // 故障になる。値はすでにスロットに収めたので rax を 0 に
        // してから合流する。
        self.e.xor_rr(RAX, RAX);
        let done = self.e.jmp();
        // 低速経路: ヘルパーへ。
        let slow = self.e.pos();
        self.e.patch_to(slow1, slow);
        self.e.patch_to(slow2, slow);
        self.e.patch_to(slow3, slow);
        self.rt_call(
            rt::rt_load as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(d),
            ],
        );
        self.e.patch(done);
    }

    /// `src` の指すホスト番地から `d` に幅 `w` で読む。
    /// `src` と `d` の受け側（rcx）が被らないよう内部で避ける。
    fn emit_load_data(&mut self, src: u8, d: Id, w: Wid) {
        match w {
            Wid::W8 => {
                self.e.movzx8(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W16 => {
                self.e.movzx16(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W32 => {
                self.e.mov_rm32(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W64 => {
                self.e.mov_rm(src, src, 0);
                self.e.vstore(d, src, w);
            }
            Wid::W128 => {
                let hi = if src == RCX { RDX } else { RCX };
                self.e.mov_rm(hi, src, 8);
                self.e.mov_rm(src, src, 0);
                self.e.store(RSP, slot(d), src, Wid::W64);
                self.e.store(RSP, slot(d) + 8, hi, Wid::W64);
            }
            Wid::W1 => unreachable!("1 ビットの load はない"),
        }
    }

    /// `ptr` の指すホスト番地へ値 `v` を幅 `w` で書く。
    /// 値の一時レジスタは `ptr` 以外を使う。
    fn emit_store_data(&mut self, ptr: u8, v: Id, w: Wid) {
        let tmp = if ptr == RAX { RDX } else { RAX };
        if w == Wid::W128 {
            // 16 バイトは 8 バイトずつ 2 連装で書く。値は
            // write-through のスロットにあるので半分ずつ読める。
            self.e.load(tmp, RSP, slot(v), Wid::W64, false);
            self.e.mov_mr(ptr, 0, tmp);
            self.e.load(tmp, RSP, slot(v) + 8, Wid::W64, false);
            self.e.mov_mr(ptr, 8, tmp);
        } else {
            self.e.vload(tmp, v, w);
            match w {
                Wid::W8 => self.e.mov_mr8(ptr, 0, tmp),
                Wid::W16 => self.e.mov_mr16(ptr, 0, tmp),
                Wid::W32 => self.e.mov_mr32(ptr, 0, tmp),
                Wid::W64 => self.e.mov_mr(ptr, 0, tmp),
                _ => unreachable!("store fast path は W128 まで"),
            }
        }
    }

    /// 最終アクセスページキャッシュを捨てる。写像・フレームの
    /// 私物化（COW）・DIRECT_W 充填可否を変えうるヘルパーを
    /// 呼んだあとに焼く（ページ番号を u64::MAX に戻す）。
    fn pcache_nuke(&mut self) {
        self.e.st_imm32(RBX, coff!(mem_ld_page), -1);
        self.e.st_imm32(RBX, coff!(mem_st_page), -1);
    }

    /// メモリ空間を触りうるヘルパーの呼び出し。戻ったあとの
    /// ページキャッシュは必ず捨てる（参照するのは高速経路の
    /// 生成だけだが、無効でも 2 命令なので一括で処理する）。
    pub(super) fn rt_call_mem(&mut self, f: *const (), args: &[Arg]) {
        self.rt_call(f, args);
        if pcache_enabled() {
            self.pcache_nuke();
        }
    }

    /// ページキャッシュつきの load 高速経路。
    ///
    /// 最初は ctx の `mem_ld_page` とページ番号を比べ、一致すれば
    /// TLB 添字形成・タグ/許可検査を省いて `mem_ld_delta` を足すだけ。
    /// delta は「タグ一致・R 許可」を通った項目からだけ充填するので
    /// ページの写像そのものへの言及になる。充填以降に写像や host を
    /// 変えうるのはメモリヘルパー（rt_load/rt_store/rt_cmpx/…）だけで、
    /// その帰り道は必ず `pcache_nuke` が割り込むため、ヒット側は
    /// 検査を再実行しなくてよい。
    /// `mem_ld_page` は u64::MAX が空を表す（ページ番号は 2^52
    /// 未満）。呼び出しは `call_block` ごとなのでキャッシュの寿命は
    /// 連結チェーン 1 本ぶん — 連結内の別ブロックのアクセスにも効く。
    fn load_fast_pc(&mut self, d: Id, addr: Id, w: Wid, acc: polyisa_mem::Access) {
        let bytes = w.bytes() as i32;
        let mut dones: Vec<usize> = Vec::new();
        let mut slows: Vec<usize> = Vec::new();
        self.e.vload(RAX, addr, Wid::W64);
        // rdx = ページ番号。
        self.e.mov_rr(RDX, RAX);
        self.e.shr_ri(RDX, 12);
        // 直前に検査したページなら delta を足すだけ。
        self.e.alu_rm(0x3B, RDX, RBX, coff!(mem_ld_page)); // cmp rdx,[ctx]
        let full0 = self.e.jcc(0x5); // jne -> full
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow（ページ跨ぎ）
        self.e.alu_rm(0x03, RAX, RBX, coff!(mem_ld_delta)); // add rax,[ctx]
        self.emit_load_data(RAX, d, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 通常経路: shadow TLB を引く。rdx はページ番号のまま生きる。
        let full = self.e.pos();
        self.e.patch_to(full0, full);
        self.e.mov_rr(RCX, RDX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        slows.push(self.e.jcc(0x5)); // jne -> slow
        // 読み許可（Perms::R = 1）の検査。
        self.e.test8_mi(RCX, 16, 1);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        // 検査を通った項目から {page, delta} を充填する。
        // delta = host_base - page_base。
        self.e.mov_mr(RBX, coff!(mem_ld_page), RDX);
        self.e.shl_ri(RDX, 12);
        self.e.neg_r(true, RDX);
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.e.mov_mr(RBX, coff!(mem_ld_delta), RDX);
        // ページ跨ぎの検査: offset + bytes <= 4096。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        // host 番地 = host_base + offset を rdx に作って読む。
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.emit_load_data(RDX, d, w);
        // fault_check 合流の前に rax を 0 にする（値はスロットに収めた）。
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 低速経路: ヘルパーへ。戻り道でキャッシュを捨てる
        // （lazy 充填・複製・許可変更がありうる）。
        let slow = self.e.pos();
        for p in slows {
            self.e.patch_to(p, slow);
        }
        self.rt_call_mem(
            rt::rt_load as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(d),
            ],
        );
        let done = self.e.pos();
        for p in dones {
            self.e.patch_to(p, done);
        }
    }

    /// store の高速経路。shadow TLB の項目がタグ一致・W 許可・
    /// 直接書き込み可（DIRECT_W）でページ内に収まるときだけ、
    /// ホストメモリへ直接書く。外れるときはヘルパーへ落ちる
    /// （COW の複製・コード書き込み検出・許可検査はそちら）。
    pub(super) fn store_fast(&mut self, addr: Id, v: Id, w: Wid, acc: polyisa_mem::Access) {
        if pcache_enabled() {
            self.store_fast_pc(addr, v, w, acc);
            return;
        }
        let bytes = w.bytes() as i32;
        self.e.vload(RAX, addr, Wid::W64);
        // rcx = 項目の番地、rdx = ページ番号。
        self.e.mov_rr(RCX, RAX);
        self.e.shr_ri(RCX, 12);
        self.e.mov_rr(RDX, RCX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        let slow1 = self.e.jcc(0x5); // jne -> slow
        // 書き許可（Perms::W = 2）の検査。
        self.e.test8_mi(RCX, 16, 2);
        let slow2 = self.e.jcc(0x4); // jz -> slow
        // 直接書き込み可ビット（bit 8 = 2 バイト目の bit 0）の検査。
        self.e.test8_mi(RCX, 17, 1);
        let slow3 = self.e.jcc(0x4); // jz -> slow
        // ページ跨ぎの検査。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        let slow4 = self.e.jcc(0x3); // jae -> slow
        // host 番地を作り、値を rdx に読んで書く。
        self.e.and_ri(RAX, 4095);
        self.e.alu_rm(0x03, RAX, RCX, 8); // add rax, [rcx+8] (host base)
        if w == Wid::W128 {
            // 16 バイトは 8 バイトずつ 2 連装で書く。値は
            // write-through のスロットにあるので半分ずつ読める。
            self.e.load(RDX, RSP, slot(v), Wid::W64, false);
            self.e.mov_mr(RAX, 0, RDX);
            self.e.load(RDX, RSP, slot(v) + 8, Wid::W64, false);
            self.e.mov_mr(RAX, 8, RDX);
        } else {
            self.e.vload(RDX, v, w);
            match w {
                Wid::W8 => self.e.mov_mr8(RAX, 0, RDX),
                Wid::W16 => self.e.mov_mr16(RAX, 0, RDX),
                Wid::W32 => self.e.mov_mr32(RAX, 0, RDX),
                Wid::W64 => self.e.mov_mr(RAX, 0, RDX),
                _ => unreachable!("store fast path は W128 まで"),
            }
        }
        // load と同じく fault_check 合流の前に rax を 0 にする。
        self.e.xor_rr(RAX, RAX);
        let done = self.e.jmp();
        let slow = self.e.pos();
        self.e.patch_to(slow1, slow);
        self.e.patch_to(slow2, slow);
        self.e.patch_to(slow3, slow);
        self.e.patch_to(slow4, slow);
        self.rt_call(
            rt::rt_store as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(v),
            ],
        );
        self.e.patch(done);
    }

    /// ページキャッシュつきの store 高速経路。考え方は
    /// `load_fast_pc` と同じで、`mem_st_*` は W+DIRECT_W の
    /// 検査を通った項目だけが充填する。DIRECT_W が充填後に
    /// 落ちうるのは予約の有効化（LdRes のヘルパー）・コード印
    /// （mark_code・コンパイル側の仕事で実行中には走らない）
    /// ・COW 複製（rt_store 等）だけで、いずれもヘルパー呼び出し
    /// 経路に乗るため帰り道の nuke で担保する。
    fn store_fast_pc(&mut self, addr: Id, v: Id, w: Wid, acc: polyisa_mem::Access) {
        let bytes = w.bytes() as i32;
        let mut dones: Vec<usize> = Vec::new();
        let mut slows: Vec<usize> = Vec::new();
        self.e.vload(RAX, addr, Wid::W64);
        // rdx = ページ番号。
        self.e.mov_rr(RDX, RAX);
        self.e.shr_ri(RDX, 12);
        // 直前に検査したページなら delta を足して書くだけ。
        self.e.alu_rm(0x3B, RDX, RBX, coff!(mem_st_page)); // cmp rdx,[ctx]
        let full0 = self.e.jcc(0x5); // jne -> full
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        self.e.alu_rm(0x03, RAX, RBX, coff!(mem_st_delta)); // add rax,[ctx]
        self.emit_store_data(RAX, v, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 通常経路: shadow TLB。
        let full = self.e.pos();
        self.e.patch_to(full0, full);
        self.e.mov_rr(RCX, RDX);
        self.e.and_ri(RCX, 4095);
        self.e.shl_ri(RCX, 5);
        self.e.alu_rm(0x03, RCX, RBX, coff!(tlb_base)); // add rcx, [ctx.tlb]
        self.e.alu_rm(0x3B, RDX, RCX, 0); // cmp rdx, [rcx]
        slows.push(self.e.jcc(0x5)); // jne -> slow
        // 書き許可（Perms::W = 2）と直接書き込み可（bit 8）の検査。
        self.e.test8_mi(RCX, 16, 2);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        self.e.test8_mi(RCX, 17, 1);
        slows.push(self.e.jcc(0x4)); // jz -> slow
        // 検査を通った項目から {page, delta} を充填する。
        self.e.mov_mr(RBX, coff!(mem_st_page), RDX);
        self.e.shl_ri(RDX, 12);
        self.e.neg_r(true, RDX);
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.e.mov_mr(RBX, coff!(mem_st_delta), RDX);
        // ページ跨ぎの検査。
        self.e.mov_rr(RDX, RAX);
        self.e.and_ri(RDX, 4095);
        self.e.cmp_ri(RDX, 4097 - bytes);
        slows.push(self.e.jcc(0x3)); // jae -> slow
        // host 番地を rdx に作って書く。
        self.e.alu_rm(0x03, RDX, RCX, 8); // add rdx, [rcx+8]
        self.emit_store_data(RDX, v, w);
        self.e.xor_rr(RAX, RAX);
        dones.push(self.e.jmp());
        // 低速経路。rt_store は COW・予約解除・コード検出で
        // 写像や DIRECT_W を変えうるので帰り道で nuke する。
        let slow = self.e.pos();
        for p in slows {
            self.e.patch_to(p, slow);
        }
        self.rt_call_mem(
            rt::rt_store as *const (),
            &[
                Arg::Val(addr),
                Arg::Imm(u64::from(w.bits())),
                Arg::Imm(rt::pack_access(acc)),
                Arg::Ptr(v),
            ],
        );
        let done = self.e.pos();
        for p in dones {
            self.e.patch_to(p, done);
        }
    }
}
