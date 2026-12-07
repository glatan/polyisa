// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数演算・比較・条件分岐・x86 フラグ生成のコード生成である。

use polyisa_ir::{BinOp, Id, Wid};
use polyisa_sem::Cmp;

use super::analysis::slot;
use super::codegen::{Arg, Gen};
use super::flag_fuse::FusedBr;
use super::{RAX, RCX, RDX, RSP};
use crate::rt;

impl Gen<'_> {
    /// Cmp の emission。W128 はヘルパー。W32/W64 は aware:
    /// 被演算子をキャッシュから任意レジスタで受け、幅正確に比較し、
    /// 死んだ被演算子のレジスタに結果を破壊的に置く。
    /// 幅正確 cmp なので被演算子の正準形を仮定しない。
    /// 結果は setcc+movzx で全ビット正準化（0/1）してから cstore。
    pub(super) fn gen_cmp(&mut self, d: Id, op: Cmp, a: Id, b: Id, w: Wid) {
        if w == Wid::W128 {
            // x86 ゲストの 64 ビット除算はガード検査が W128 比較に
            // なるので頻出する。hi の比較で決着し、等しければ lo で
            // 決める。符号ありは hi を符号比較し、lo は hi が共通の
            // 定数だけずれるので符号なし比較でよい。Eq/Ne は xor で
            // 畳んで分岐なし。
            if matches!(op, Cmp::Eq | Cmp::Ne) {
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.alu_rm(0x33, RAX, RSP, slot(b)); // xor rax, [b.lo]
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.alu_rm(0x33, RDX, RSP, slot(b) + 8);
                self.e.alu_rr_w(true, 0x0B, RAX, RDX); // or rax, rdx
                let cc = Self::cmp_cc(op);
                self.e.setcc_al(cc);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.st8(RSP, slot(d), RAX);
                return;
            }
            // hi の決着条件: 方向別に「これなら真」「これなら偽」。
            let (cc_true, cc_false) = match op {
                Cmp::LtU | Cmp::LeU => (0x2u8, 0x7u8), // jb / ja
                Cmp::GtU | Cmp::GeU => (0x7, 0x2),
                Cmp::LtS | Cmp::LeS => (0xC, 0xF), // jl / jg
                _ => (0xF, 0xC),
            };
            // hi 比較。cmp rax, [b.hi]。
            self.e.load(RAX, RSP, slot(a) + 8, Wid::W64, false);
            self.e.alu_rm(0x3B, RAX, RSP, slot(b) + 8);
            let to_true = self.e.jcc(cc_true);
            let to_false = self.e.jcc(cc_false);
            // hi が等しい: lo は符号なし比較。signed の op は
            // unsigned の対応に読み替える。
            let fine = match op {
                Cmp::LtS => Cmp::LtU,
                Cmp::LeS => Cmp::LeU,
                Cmp::GtS => Cmp::GtU,
                Cmp::GeS => Cmp::GeU,
                _ => op,
            };
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.alu_rm(0x3B, RAX, RSP, slot(b));
            let cc = Self::cmp_cc(fine);
            self.e.setcc_al(cc);
            let done = self.e.jmp();
            // 決着パス: 真なら 1、偽なら 0。
            let tpos = self.e.pos();
            self.e.patch(to_true);
            let _ = tpos;
            self.e.mov_ri(RAX, 1);
            let done2 = self.e.jmp();
            self.e.patch(to_false);
            self.e.xor_rr(RAX, RAX);
            self.e.patch(done);
            self.e.patch(done2);
            self.vclobber(RAX);
            self.vclobber(RDX);
            self.e.st8(RSP, slot(d), RAX);
            return;
        }
        if !matches!(w, Wid::W32 | Wid::W64) {
            // W8/W16 はスロット経由。signed 比較は符号拡張で読む:
            // 0 拡張のまま 64 ビット cmp すると負の値が巨大な正数に
            // 見えて順序が逆転する。unsigned は 0 拡張どうしなので
            // 64 ビット cmp で大小が保たれる。
            let signed = matches!(op, Cmp::LtS | Cmp::GtS | Cmp::LeS | Cmp::GeS);
            if signed {
                self.e.vsload(RAX, a, w);
                self.e.vsload(RCX, b, w);
            } else {
                self.e.vload(RAX, a, w);
                self.e.vload(RCX, b, w);
            }
            self.e.cmp_rr(RAX, RCX);
            let cc = Self::cmp_cc(op);
            self.e.setcc_al(cc);
            self.vclobber(RAX);
            self.e.st8(RSP, slot(d), RAX);
            return;
        }
        let wide = w == Wid::W64;
        let cc = Self::cmp_cc(op);
        let ra = self.cload_excl(RAX, a, w, &[]);
        // 定数被演算子の即値折り込み。W32 は生ビットがそのまま
        // 入るので常に畳める。W64 は符号拡張 imm32 で表せるときだけ。
        let kb = self.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            if wide {
                let v32 = v as u64 as i64 as i32;
                if i64::from(v32) == v as u64 as i64 {
                    Some(v32)
                } else {
                    None
                }
            } else {
                Some(v as u32 as i32)
            }
        });
        let rb = if imm.is_none() {
            Some(self.cload_excl(RCX, b, w, &[ra]))
        } else {
            None
        };
        // 比較は読むだけなので、cmp を先に出せば結果レジスタは
        // 被演算子を壊してよいかだけで決められる。
        if let Some(v32) = imm {
            self.e.cmp_ri_w(wide, ra, v32);
        } else {
            self.e.cmp_rr_w(wide, ra, rb.unwrap());
        }
        // 結果の置き場: この位置で死ぬ被演算子のレジスタを破壊的に
        // 使う。両方生きていれば被演算子と被らないスクラッチ。
        // 破壊的 reuse は無効化中: cmp 単独（maxpos=0 で Bin を全止め）
        // では verify クリーン、Bin 単独でもクリーンだが、両方有効だと
        // 0x47a547（flags 合成ブロック）で divergence する。相互作用の
        // 構造は未解明 — plan7 の記録を参照。
        let dead_a = false;
        let dead_b = false;
        let rd = if dead_a {
            ra
        } else if dead_b && rb.is_some() {
            rb.unwrap()
        } else {
            [RAX, RCX, RDX]
                .into_iter()
                .find(|r| Some(*r) != Some(ra) && Some(*r) != rb)
                .unwrap_or(RDX)
        };
        // setcc は下位バイトだけ書く。movzx で全ビット正準化する。
        // movzx は旗を壊さないので setcc の結果に影響しない。
        self.e.setcc_rb(cc, rd);
        self.e.movzx_r32_r8(rd, rd);
        self.vclobber(rd);
        self.cstore(d, rd, Wid::W1);
    }

    /// 比較演算に対応する x86 コンディションコード。
    fn cmp_cc(op: Cmp) -> u8 {
        match op {
            Cmp::Eq => 0x4,
            Cmp::Ne => 0x5,
            Cmp::LtU => 0x2,
            Cmp::LtS => 0xC,
            Cmp::GtU => 0x7,
            Cmp::GtS => 0xF,
            Cmp::LeU => 0x6,
            Cmp::LeS => 0xE,
            Cmp::GeU => 0x3,
            Cmp::GeS => 0xD,
        }
    }

    /// x86 融合旗 op。被演算子でホストの算術を再実行し、
    /// ホストの旗を lahf/seto で抽出する。x86-on-x86 では
    /// 旗の意味が一致するので、IR での数十命令の展開が
    /// 十数命令の抜き出しで済む。出力は 6 旗のビットだけで、
    /// 旧フラグとの併合は IR 側の通常の命令が行う
    /// （併合を IR に残すと flags_chain が連鎖を切断できる）。
    /// W32/W64 のみ。logic の AF はホストでは不定なのでマスクで外す。
    pub(super) fn gen_flags_x86(&mut self, d: Id, kind: u8, x: Id, y: Id, v: Id, w: Wid) {
        let wide = w == Wid::W64;
        let xv = if kind == 2 { v } else { x };
        if wide {
            self.e.mov_rm(RCX, RSP, slot(xv));
        } else {
            self.e.mov_rm32(RCX, RSP, slot(xv));
        }
        match kind {
            0 => self.e.alu_rm_w(wide, 0x03, RCX, RSP, slot(y)), // add
            1 => self.e.alu_rm_w(wide, 0x2B, RCX, RSP, slot(y)), // sub
            _ => self.e.test_rr_w(wide, RCX),
        }
        // 旗を抜き出す。ah = SF:ZF:0:AF:0:PF:1:CF。
        self.e.lahf();
        self.e.setcc_r(0x0, RCX); // seto cl
        self.e.movzx_r32_r8(RCX, RCX);
        self.e.shl_ri32(RCX, 11);
        self.e.movzx_eax_ah();
        let mask: i32 = if kind == 2 { 0xC5 } else { 0xD5 };
        self.e.and_ri32(RAX, mask);
        self.e.or_rr32(RAX, RCX);
        self.e.mov_mr32(RSP, slot(d), RAX);
    }

    /// 融合分岐の旗立て。`gen_flags_x86` の再実行部だけを行い、
    /// ホスト旗を生きたままにする（直後に jcc が続く）。
    pub(super) fn gen_flag_set(&mut self, fb: FusedBr) {
        if fb.wide {
            self.e.mov_rm(RCX, RSP, slot(fb.xv));
        } else {
            self.e.mov_rm32(RCX, RSP, slot(fb.xv));
        }
        match fb.kind {
            0 => self.e.alu_rm_w(fb.wide, 0x03, RCX, RSP, slot(fb.y)), // add
            1 => self.e.alu_rm_w(fb.wide, 0x2B, RCX, RSP, slot(fb.y)), // sub
            _ => self.e.test_rr_w(fb.wide, RCX),
        }
        self.vclobber(RCX);
    }

    pub(super) fn gen_bin(&mut self, d: Id, op: BinOp, a: Id, b: Id, w: Wid) {
        // キャッシュ対応でないパス（W128・シフト・ヘルパー）は
        // レジスタを黙って使うので先に落とす。
        let aware = matches!(
            op,
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
        ) && w != Wid::W128;
        if !aware {
            self.vflush();
        }
        // W128 のシフト。カウントで 3 分岐: <64 は shld/shrd で跨ぎ
        // ビットを運び、64〜127 は半分がそのまま移動、128 以上は 0。
        // x86 のシフトはカウントを 6 ビットにマスクするので 64〜127 の
        // 経路では引かずにそのまま cl を使える。
        if matches!(op, BinOp::Shl | BinOp::ShrL) && w == Wid::W128 {
            let right = op == BinOp::ShrL;
            self.e.load(RCX, RSP, slot(b), Wid::W64, false);
            self.e.load(RAX, RSP, slot(b) + 8, Wid::W64, false);
            self.e.cmp_ri(RAX, 0);
            let to_zero1 = self.e.jcc(0x5); // jne -> zero
            self.e.cmp_ri(RCX, 128);
            let to_zero2 = self.e.jcc(0x3); // jae -> zero
            self.e.cmp_ri(RCX, 64);
            let to_ge64 = self.e.jcc(0x3); // jae -> ge64
            // c < 64: 跨ぎビットあり。
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
            if right {
                // lo = (alo >> c) | (ahi << (64-c))、hi = ahi >> c。
                self.e.shd_cl(true, RAX, RDX);
                self.e.shift_cl(5, RDX);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            } else {
                // hi = (ahi << c) | (alo >> (64-c))、lo = alo << c。
                self.e.shd_cl(false, RDX, RAX);
                self.e.shift_cl(4, RAX);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            }
            let done1 = self.e.jmp();
            // 64 <= c < 128: 半分がそのまま反対側へ。
            self.e.patch(to_ge64);
            self.e.load(
                RAX,
                RSP,
                slot(a) + if right { 8 } else { 0 },
                Wid::W64,
                false,
            );
            self.e.shift_cl(if right { 5 } else { 4 }, RAX);
            self.e.xor_rr(RDX, RDX);
            if right {
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
            } else {
                self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                self.e.store(RSP, slot(d), RDX, Wid::W64);
            }
            let done2 = self.e.jmp();
            // c >= 128 またはカウント上位が非零: 0。
            self.e.patch(to_zero1);
            self.e.patch(to_zero2);
            self.e.xor_rr(RAX, RAX);
            self.e.store(RSP, slot(d), RAX, Wid::W64);
            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
            self.e.patch(done1);
            self.e.patch(done2);
            return;
        }
        // W128 の加減算は add/adc（sub/sbb）の連鎖。下位の CF を
        // 上位にそのまま繋げる。途中で host の旗を壊す命令を挟まない。
        if matches!(op, BinOp::Add | BinOp::Sub) && w == Wid::W128 {
            let (opcode, cfc) = match op {
                BinOp::Add => (0x03, 0x13), // add / adc
                _ => (0x2B, 0x1B),          // sub / sbb
            };
            self.e.load(RAX, RSP, slot(a), Wid::W64, false);
            self.e.alu_rm(opcode, RAX, RSP, slot(b));
            self.e.load(RCX, RSP, slot(a) + 8, Wid::W64, false);
            // load は旗を壊さないので adc/sbb に CF が届く。
            self.e.alu_rm(cfc, RCX, RSP, slot(b) + 8);
            self.e.store(RSP, slot(d), RAX, Wid::W64);
            self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
            return;
        }
        // ビット単位の演算は幅に無関係なので、W128 は上下 64 ビットの
        // 2 回に分けて inline できる。
        if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) && w == Wid::W128 {
            let opcode = match op {
                BinOp::And => 0x23,
                BinOp::Or => 0x0B,
                _ => 0x33,
            };
            for half in 0..2i32 {
                let off = half * 8;
                self.e.load(RAX, RSP, slot(a) + off, Wid::W64, false);
                self.e.alu_rm(opcode, RAX, RSP, slot(b) + off);
                self.e.store(RSP, slot(d) + off, RAX, Wid::W64);
            }
            return;
        }
        match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
                if matches!(w, Wid::W8 | Wid::W16) =>
            {
                let opcode = match op {
                    BinOp::Add => 0x03,
                    BinOp::Sub => 0x2B,
                    BinOp::And => 0x23,
                    BinOp::Or => 0x0B,
                    _ => 0x33,
                };
                self.e.vload(RAX, a, w);
                self.e.alu_rm(opcode, RAX, RSP, slot(b));
                self.e.vstore(d, RAX, w);
            }
            // W8/W16 は正準形を保てないので caching/破壊の対象外:
            // 8/16 ビット演算は上位をクリアしない partial write で、
            // 32 ビット演算では幅を超えたゴミが残る。常にスロット経由の
            // 素直な emission にする（write-through で常に正しい）。
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
                if matches!(w, Wid::W32 | Wid::W64) =>
            {
                let opcode = match op {
                    BinOp::Add => 0x03,
                    BinOp::Sub => 0x2B,
                    BinOp::And => 0x23,
                    BinOp::Or => 0x0B,
                    _ => 0x33,
                };
                // 値レジスタキャッシュ経由。スロットは write-through で
                // 常に正しいので、レジスタにある被演算子は読み直さない。
                // 定数は即値に折り込み、可換なら後ろの被演算子に回す。
                let commutative = !matches!(op, BinOp::Sub);
                let (a, b) = if commutative
                    && self.kmap.get(a as usize).copied().flatten().is_some()
                    && self.kmap.get(b as usize).copied().flatten().is_none()
                {
                    (b, a)
                } else {
                    (a, b)
                };
                let kb = self.kmap.get(b as usize).copied().flatten();
                let imm = kb.and_then(|v| {
                    let v32 = v as u64 as i64 as i32;
                    if i64::from(v32) == v as u64 as i64 {
                        Some(v32)
                    } else {
                        None
                    }
                });
                // 静的 liveness で a がこの op で死ぬなら、a のレジスタで
                // 破壊的に演算する — write-through でスロットは常に正しい
                // ので壊しても読み直せる。連鎖ではコピーが要らない。
                // 幅正確な演算にするのは正準形のため: W32 の 32 ビット
                // 演算は上位を自動で 0 にし、レジスタの値がつねに
                // ゼロ拡張済みになる（64 ビット演算だと W32 値の桁上がりで
                // 上位が汚れ、cmp 等にゴミが伝播する）。
                let wide = w == Wid::W64;
                let maxpos = std::env::var("POLYISA_JIT_DESTRUCT_MAXPOS")
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                let ra = self.cload_excl(RAX, a, w, &[]);
                let dead_a = self.destruct
                    && self.depth == 1
                    && a != b
                    && self.pos < maxpos
                    && Self::scratch_reg(ra)
                    && self.lastuse.get(a as usize).copied().unwrap_or(0) == self.pos;
                let dst = if dead_a {
                    ra
                } else {
                    if ra != RAX {
                        self.e.mov_rr(RAX, ra);
                    }
                    RAX
                };
                if let Some(v32) = imm {
                    if wide {
                        self.e.alu_ri(opcode, dst, v32);
                    } else {
                        self.e.alu_ri32(opcode, dst, v32);
                    }
                } else if let Some(rb) = self.cached(b) {
                    if rb != dst {
                        self.e.alu_rr_w(wide, opcode, dst, rb);
                    } else {
                        if (b as usize) < self.slotread.len() {
                            self.slotread[b as usize] = true;
                        }
                        self.e.alu_rm_w(wide, opcode, dst, RSP, slot(b));
                    }
                } else {
                    if (b as usize) < self.slotread.len() {
                        self.slotread[b as usize] = true;
                    }
                    self.e.alu_rm_w(wide, opcode, dst, RSP, slot(b));
                }
                // 演算は dst を壊す（a の値はスロットから読み直せる）。
                self.vclobber(dst);
                self.cstore(d, dst, w);
            }
            // 乗算の上位。x86 の 1 被演算子 mul/imul は rdx:rax に
            // 全桁を出すので上位は rdx を取るだけ。ヘルパーだと
            // 1 回 10-20ns の ABI 呼び出しで、hot loop の除算
            // （magic number 除算は mulh にコンパイルされる）を
            // 直撃する。W32/W64 のみ — W8/W16 は partial write を
            // 避けてヘルパーのまま。Mulhsu は符号の混ざる修正項が
            // 要るので後回し。
            BinOp::Mulh | BinOp::Mulhu if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                self.e.vload(RAX, a, w);
                if matches!(op, BinOp::Mulhu) {
                    self.e.mul1_rm(wide, RSP, slot(b));
                } else {
                    self.e.imul1_rm(wide, RSP, slot(b));
                }
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RDX, w);
            }
            BinOp::Mul if w != Wid::W128 => {
                self.e.vload(RAX, a, w);
                self.e.imul_rm(RAX, RSP, slot(b));
                self.e.vstore(d, RAX, w);
            }
            // 除算・剰余。IR は全域定義（0 除算: 商は全ビット 1・剰余は
            // 被除数、MIN/-1 は wrapping）なので host の div/idiv は
            // #DE を起こさないようガードして使う。ヘルパー落ちだと
            // vflush つきの ABI 呼出が乗り、hash や magic number を
            // 伴わない生の除算を直撃する。W8/W16 は partial write を
            // 避けてヘルパーのまま。
            // W128 の除算。x86 ゲストの 64 ビット除算は rdx:rax/除数の
            // 構造上 W128 で IR に載るが、実際は hi が正準形(符号なしは 0、
            // 符号ありは lo の符号拡張)であることが殆ど。その場合は
            // 64 ビットのネイティブ除算に縮退できる（cpubench では
            // rt_alu の実質全部がこの経路）。非正準はヘルパーへ。
            BinOp::Udiv | BinOp::Urem if w == Wid::W128 => {
                // 正準形の検査: a.hi == 0 && b.hi == 0。
                self.e.load(RDX, RSP, slot(b) + 8, Wid::W64, false);
                self.e.test_rr(RDX, RDX);
                let slow1 = self.e.jcc(0x5); // jnz -> slow
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.test_rr(RDX, RDX);
                let slow2 = self.e.jcc(0x5); // jnz -> slow
                // narrow: lo 同士の 64 ビット符号なし除算。
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.xor_rr(RDX, RDX);
                self.e.div1_rm(true, RSP, slot(b));
                if op == BinOp::Urem {
                    self.e.mov_rr(RAX, RDX);
                }
                // 結果の hi は 0（商も剰余も 64 ビットに収まる）。
                self.e.xor_rr(RDX, RDX);
                let done1 = self.e.jmp();
                self.e.patch(zero);
                if op == BinOp::Udiv {
                    // 商は 128 ビット全て 1。
                    self.e.alu_ri(0x0B, RAX, -1);
                    self.e.mov_rr(RDX, RAX);
                } else {
                    // 剰余は被除数そのもの（hi は検査済みで 0）。
                    self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                    self.e.xor_rr(RDX, RDX);
                }
                self.e.patch(done1);
                let donefast = self.e.jmp();
                // slow: ヘルパーへ。
                self.e.patch(slow1);
                self.e.patch(slow2);
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
                let doneslow = self.e.jmp();
                // 合流: RAX/RDX に lo/hi が乗っている経路だけ書く。
                self.e.patch(donefast);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
                self.vclobber(RAX);
                self.vclobber(RCX);
                self.vclobber(RDX);
                self.e.patch(doneslow);
            }
            BinOp::Udiv | BinOp::Urem if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                self.e.vload(RCX, b, w);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.vload(RAX, a, w);
                self.e.xor_rr(RDX, RDX);
                self.e.div1_rm(wide, RSP, slot(b));
                if op == BinOp::Urem {
                    self.e.mov_rr(RAX, RDX);
                }
                let done = self.e.jmp();
                self.e.patch(zero);
                match op {
                    BinOp::Udiv => self.e.alu_ri(0x0B, RAX, -1), // or rax,-1
                    _ => self.e.vload(RAX, a, w),                // 剰余は被除数
                }
                self.e.patch(done);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RAX, w);
            }
            BinOp::Sdiv | BinOp::Srem if w == Wid::W128 => {
                // 正準形: hi は lo の bit63 の符号拡張。xor で潰して
                // ZF を見る（cmp のレジスタ形がないため）。
                // 除数の検査。
                self.e.load(RDX, RSP, slot(b) + 8, Wid::W64, false);
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.mov_rr(RAX, RCX);
                self.e.sar_ri(RAX, 63);
                self.e.xor_rr(RDX, RAX);
                let slow1 = self.e.jcc(0x5); // jnz -> slow
                // 被除数の検査。RAX に lo を残す（dividend として使う）。
                self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                self.e.mov_rr(RCX, RAX);
                self.e.sar_ri(RCX, 63);
                self.e.xor_rr(RDX, RCX);
                let slow2 = self.e.jcc(0x5); // jnz -> slow
                // narrow。RAX = dividend lo。除数の 0 と -1 を検査。
                self.e.load(RCX, RSP, slot(b), Wid::W64, false);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.cmp_ri(RCX, -1);
                let dodiv = self.e.jcc(0x5); // jnz -> 通常除算
                // 除数 -1: 商は 0-a（wrapping neg）、剰余は 0。
                if op == BinOp::Sdiv {
                    self.e.neg_r(true, RAX);
                } else {
                    self.e.xor_rr(RAX, RAX);
                }
                let writehi1 = self.e.jmp();
                self.e.patch(dodiv);
                // cqo は hi を正しく符号拡張する（正準形なので一致）。
                self.e.cqo(true);
                self.e.idiv1_rm(true, RSP, slot(b));
                if op == BinOp::Srem {
                    self.e.mov_rr(RAX, RDX);
                }
                self.e.patch(writehi1);
                // 結果は i64 に収まる — hi は符号拡張。
                self.e.mov_rr(RDX, RAX);
                self.e.sar_ri(RDX, 63);
                let done1 = self.e.jmp();
                self.e.patch(zero);
                if op == BinOp::Sdiv {
                    self.e.alu_ri(0x0B, RAX, -1);
                    self.e.mov_rr(RDX, RAX);
                } else {
                    // 剰余は被除数そのもの（hi も残す）。
                    self.e.load(RAX, RSP, slot(a), Wid::W64, false);
                    self.e.load(RDX, RSP, slot(a) + 8, Wid::W64, false);
                }
                self.e.patch(done1);
                let donefast = self.e.jmp();
                self.e.patch(slow1);
                self.e.patch(slow2);
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
                let doneslow = self.e.jmp();
                self.e.patch(donefast);
                self.e.store(RSP, slot(d), RAX, Wid::W64);
                self.e.store(RSP, slot(d) + 8, RDX, Wid::W64);
                self.vclobber(RAX);
                self.vclobber(RCX);
                self.vclobber(RDX);
                self.e.patch(doneslow);
            }
            BinOp::Sdiv | BinOp::Srem if matches!(w, Wid::W32 | Wid::W64) => {
                let wide = w == Wid::W64;
                // 除数は符号拡張で読み -1 との比較を 64 ビットで揃える。
                self.e.vsload(RCX, b, w);
                self.e.test_rr(RCX, RCX);
                let zero = self.e.jcc(0x4); // jz -> 0 除算
                self.e.cmp_ri(RCX, -1);
                let minus1 = self.e.jcc(0x5); // jnz -> 通常の除算
                // 除数 -1: 商は 0-a（wrapping neg — MIN/-1 も MIN に
                // 潰れて正しい）、剰余は 0。
                match op {
                    BinOp::Sdiv => {
                        self.e.vload(RAX, a, w);
                        self.e.neg_r(wide, RAX);
                    }
                    _ => self.e.xor_rr(RAX, RAX),
                }
                let done1 = self.e.jmp();
                self.e.patch(minus1);
                self.e.vload(RAX, a, w);
                self.e.cqo(wide);
                self.e.idiv1_rm(wide, RSP, slot(b));
                if op == BinOp::Srem {
                    self.e.mov_rr(RAX, RDX);
                }
                let done2 = self.e.jmp();
                self.e.patch(zero);
                match op {
                    BinOp::Sdiv => self.e.alu_ri(0x0B, RAX, -1),
                    _ => self.e.vload(RAX, a, w),
                }
                self.e.patch(done1);
                self.e.patch(done2);
                self.vclobber(RAX);
                self.vclobber(RDX);
                self.e.vstore(d, RAX, w);
            }
            BinOp::Shl | BinOp::ShrL | BinOp::ShrA
                if w != Wid::W128 && std::env::var_os("POLYISA_JIT_NOSHIFT").is_none() =>
            {
                // 回数が定数なら cmp+jae+xor の分岐ごと消える。
                // c < 幅なら即値シフト 1 命令、c >= 幅なら 0/符号埋めだけ。
                if let Some(kc) = self.kmap.get(b as usize).copied().flatten() {
                    let wb = u128::from(w.bits());
                    match op {
                        BinOp::ShrA => self.e.vsload(RAX, a, w),
                        _ => self.e.vload(RAX, a, w),
                    }
                    if kc < wb {
                        if kc != 0 {
                            match op {
                                BinOp::Shl => self.e.shl_ri(RAX, kc as u8),
                                BinOp::ShrL => self.e.shr_ri(RAX, kc as u8),
                                _ => self.e.sar_ri(RAX, kc as u8),
                            }
                        }
                    } else {
                        match op {
                            // 符号ビットの複製だけが残る。
                            BinOp::ShrA => self.e.sar_ri(RAX, 63),
                            _ => self.e.xor_rr(RAX, RAX),
                        }
                    }
                    self.e.vstore(d, RAX, w);
                    return;
                }
                match op {
                    BinOp::ShrA => self.e.vsload(RAX, a, w),
                    _ => self.e.vload(RAX, a, w),
                }
                self.e.vload(RCX, b, w);
                self.e.cmp_ri(RCX, w.bits() as i32);
                // n >= w は別扱い。
                let big = self.e.jcc(0x3); // jae
                match op {
                    BinOp::Shl => self.e.shift_cl(4, RAX),
                    BinOp::ShrL => self.e.shift_cl(5, RAX),
                    _ => self.e.shift_cl(7, RAX),
                }
                let done = self.e.jmp();
                self.e.patch(big);
                match op {
                    // 符号埋め。
                    BinOp::ShrA => self.e.sar_ri(RAX, 63),
                    _ => self.e.xor_rr(RAX, RAX),
                }
                self.e.patch(done);
                self.e.vstore(d, RAX, w);
            }
            _ => {
                // 幅 128・除算・mulh・浮動小数点はヘルパーへ。
                self.rt_call(
                    rt::rt_alu as *const (),
                    &[
                        Arg::Imm(rt::bin_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(d),
                    ],
                );
            }
        }
    }
}
