// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 機械語命令エンコーディングの低水準エミッタである。

use polyisa_ir::{Id, Wid};

use super::analysis::slot;
use super::{RBP, RSP};

/// エミッタ。
pub(super) struct Em {
    pub(super) c: Vec<u8>,
    /// デッドストア除去の計画（パス 2 のみ）。値 id で索引し、
    /// true ならその値のスロットへのストアを省略する。
    /// キャッシュ登録は残るのでレジスタ経由の使用は動く。
    pub(super) deadstore: Option<Vec<bool>>,
}

impl Em {
    pub(super) fn new() -> Self {
        Self {
            c: Vec::with_capacity(512),
            deadstore: None,
        }
    }
    pub(super) fn u8(&mut self, v: u8) {
        self.c.push(v);
    }
    pub(super) fn i32(&mut self, v: i32) {
        self.c.extend(v.to_le_bytes());
    }
    pub(super) fn u64(&mut self, v: u64) {
        self.c.extend(v.to_le_bytes());
    }
    pub(super) fn pos(&self) -> usize {
        self.c.len()
    }
    /// `pos` の rel32 を現在位置へ向かせる。
    pub(super) fn patch(&mut self, pos: usize) {
        let rel = self.c.len() - pos - 4;
        self.c[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }
    /// `pos` の rel32 を `target` の位置へ向かせる。
    pub(super) fn patch_to(&mut self, pos: usize, target: usize) {
        let rel = target as isize - pos as isize - 4;
        self.c[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    /// REX。`r` は reg フィールド、`m` は r/m フィールドの拡張。
    pub(super) fn rex(&mut self, w: bool, r: u8, m: u8) {
        let v = 0x40 | ((w as u8) << 3) | (((r >> 3) & 1) << 2) | ((m >> 3) & 1);
        if v != 0x40 {
            self.u8(v);
        }
    }

    /// `[base + off]` の modrm(+sib)+disp。reg フィールドは `reg`。
    pub(super) fn rm_mem(&mut self, reg: u8, base: u8, off: i32) {
        let mdo = if off == 0 && base != RBP {
            0u8
        } else if (-128..128).contains(&off) {
            1
        } else {
            2
        };
        let sib = base & 7 == 4;
        self.u8(mdo << 6 | (reg & 7) << 3 | if sib { 4 } else { base & 7 });
        if sib {
            // scale=0, index=100 (なし), base
            self.u8(0x20 | (base & 7));
        }
        match mdo {
            1 => self.u8(off as u8),
            2 => self.i32(off),
            _ => {}
        }
    }

    // ---- 基本の転送 ----

    /// `mov r64, imm64`。
    pub(super) fn mov_ri(&mut self, r: u8, v: u64) {
        self.rex(true, 0, r);
        self.u8(0xB8 | (r & 7));
        self.u64(v);
    }
    /// `mov r64, r64`。
    pub(super) fn mov_rr(&mut self, d: u8, s: u8) {
        self.rex(true, s, d);
        self.u8(0x89);
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// 32 ビットの mov。上位 32 ビットはゼロに正準化される。
    pub(super) fn mov_rr32(&mut self, d: u8, s: u8) {
        self.rex(false, s, d);
        self.u8(0x89);
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// `mov r64, [base+off]`。
    pub(super) fn mov_rm(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8B);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r64`。
    pub(super) fn mov_mr(&mut self, base: u8, off: i32, r: u8) {
        self.rex(true, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov r32, [base+off]`（上位は 0）。
    pub(super) fn mov_rm32(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x8B);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r32`。
    pub(super) fn mov_mr32(&mut self, base: u8, off: i32, r: u8) {
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r8`。sil/dil/spl/bpl（r>=4）は REX 必須。
    pub(super) fn mov_mr8(&mut self, base: u8, off: i32, r: u8) {
        self.rex_b(r, base);
        self.u8(0x88);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r16`。
    pub(super) fn mov_mr16(&mut self, base: u8, off: i32, r: u8) {
        self.u8(0x66);
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    pub(super) fn movzx8(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x0F);
        self.u8(0xB6);
        self.rm_mem(r, base, off);
    }
    pub(super) fn movzx16(&mut self, r: u8, base: u8, off: i32) {
        self.rex(false, r, base);
        self.u8(0x0F);
        self.u8(0xB7);
        self.rm_mem(r, base, off);
    }
    pub(super) fn movsx8(&mut self, r: u8, base: u8, off: i32) {
        // REX.W が要る: なしだと movsx r32,m8 になり上位 32 ビットが
        // 0 で埋まる。値は 64 ビット正規化の契約なので符号拡張は
        // 常に 64 ビットまで伸ばす。
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xBE);
        self.rm_mem(r, base, off);
    }
    pub(super) fn movsx16(&mut self, r: u8, base: u8, off: i32) {
        // movsx8 と同じく REX.W が要る。
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xBF);
        self.rm_mem(r, base, off);
    }
    pub(super) fn movsxd(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x63);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r8`。sil/dil/spl/bpl（r>=4）は REX 必須。
    pub(super) fn st8(&mut self, base: u8, off: i32, r: u8) {
        self.rex_b(r, base);
        self.u8(0x88);
        self.rm_mem(r, base, off);
    }
    /// `mov [base+off], r16`。
    pub(super) fn st16(&mut self, base: u8, off: i32, r: u8) {
        self.u8(0x66);
        self.rex(false, r, base);
        self.u8(0x89);
        self.rm_mem(r, base, off);
    }
    /// `mov qword [base+off], imm32`（符号拡張される）。
    pub(super) fn st_imm32(&mut self, base: u8, off: i32, v: i32) {
        self.rex(true, 0, base);
        self.u8(0xC7);
        self.rm_mem(0, base, off);
        self.i32(v);
    }
    /// `lea r64, [base+off]`。
    pub(super) fn lea(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8D);
        self.rm_mem(r, base, off);
    }

    /// 幅 `w` の値を `[base+off]` から `r` へ読む（`signed` で符号拡張）。
    pub(super) fn load(&mut self, r: u8, base: u8, off: i32, w: Wid, signed: bool) {
        match (w.bytes(), signed) {
            (1, true) => self.movsx8(r, base, off),
            (1, false) => self.movzx8(r, base, off),
            (2, true) => self.movsx16(r, base, off),
            (2, false) => self.movzx16(r, base, off),
            (4, true) => self.movsxd(r, base, off),
            (4, false) => self.mov_rm32(r, base, off),
            _ => self.mov_rm(r, base, off),
        }
    }
    /// `r` の値を幅 `w` で `[base+off]` へ書く。
    pub(super) fn store(&mut self, base: u8, off: i32, r: u8, w: Wid) {
        match w.bytes() {
            1 => self.st8(base, off, r),
            2 => self.st16(base, off, r),
            4 => self.mov_mr32(base, off, r),
            _ => self.mov_mr(base, off, r),
        }
    }

    // ---- 演算・分岐 ----

    /// `add/sub/and/or/xor r64, [base+off]`。
    pub(super) fn alu_rm(&mut self, opcode: u8, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(opcode);
        self.rm_mem(r, base, off);
    }
    /// `not r64`。
    pub(super) fn not_r(&mut self, r: u8) {
        self.rex(true, 2, r);
        self.u8(0xF7);
        self.u8(0xC0 | 2 << 3 | (r & 7));
    }
    /// `cmp r64, imm32`。
    pub(super) fn cmp_ri(&mut self, r: u8, v: i32) {
        self.rex(true, 7, r);
        self.u8(0x81);
        self.u8(0xC0 | 7 << 3 | (r & 7));
        self.i32(v);
    }
    /// `cmp byte [base+off], 0`。
    pub(super) fn cmp8_m(&mut self, base: u8, off: i32) {
        self.u8(0x80);
        self.rm_mem(7, base, off);
        self.u8(0);
    }
    /// `cmp r64, r64`。
    pub(super) fn cmp_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x39);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// 幅正確な cmp。a - b の旗を立てる。wide=false なら 32 ビット。
    /// 上位ビットを見ないので被演算子の正準形を仮定しない。
    pub(super) fn cmp_rr_w(&mut self, wide: bool, a: u8, b: u8) {
        self.rex(wide, b, a);
        self.u8(0x39);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// 幅正確な cmp r, imm32。wide=false なら 32 ビットで、
    /// 定数はゲスト幅の生ビットをそのまま入れればよい。
    pub(super) fn cmp_ri_w(&mut self, wide: bool, a: u8, imm: i32) {
        self.rex(wide, 0, a);
        self.u8(0x81);
        self.u8(0xC0 | 7 << 3 | (a & 7));
        self.i32(imm);
    }
    /// byte レジスタアクセス用の REX。sil/dil/spl/bpl（index 4-7）は
    /// REX なしだと ah/ch/dh/bh を意味するので、index 4 以上では
    /// ビットが立っていなくても REX を出す。
    pub(super) fn rex_b(&mut self, r: u8, m: u8) {
        let v = 0x40 | (((r >> 3) & 1) << 2) | ((m >> 3) & 1);
        if v != 0x40 || r >= 4 || m >= 4 {
            self.u8(v);
        }
    }
    /// setcc を任意レジスタの下位バイトへ。上位は変えないので、
    /// 正準化が要るなら事前に xor でゼロしておくこと。
    pub(super) fn setcc_rb(&mut self, cc: u8, r: u8) {
        self.rex_b(0, r);
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0 | (r & 7));
    }
    /// バイト test r,r。条件値の判定用（!= 0）。
    pub(super) fn test8_rr(&mut self, r: u8) {
        self.rex_b(r, r);
        self.u8(0x84);
        self.u8(0xC0 | (r & 7) << 3 | (r & 7));
    }
    /// 幅正確な cmovcc d, s。wide=false の 32 ビット形は
    /// 上位 32 ビットをクリアするので W32 の正準化にもなる。
    pub(super) fn cmovcc_w(&mut self, wide: bool, cc: u8, d: u8, s: u8) {
        self.rex(wide, d, s);
        self.u8(0x0F);
        self.u8(0x40 | cc);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `mul r/m`（F7 /4、符号なし rdx:rax = rax * src）。
    pub(super) fn mul1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 4, base);
        self.u8(0xF7);
        self.rm_mem(4, base, off);
    }
    /// `imul r/m`（F7 /5 の 1 被演算子形、符号あり rdx:rax = rax * src）。
    pub(super) fn imul1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 5, base);
        self.u8(0xF7);
        self.rm_mem(5, base, off);
    }
    /// `div r/m`（F7 /6、符号なし rdx:rax / src → 商 rax・剰余 rdx）。
    pub(super) fn div1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 6, base);
        self.u8(0xF7);
        self.rm_mem(6, base, off);
    }
    /// `idiv r/m`（F7 /7、符号あり）。
    pub(super) fn idiv1_rm(&mut self, wide: bool, base: u8, off: i32) {
        self.rex(wide, 7, base);
        self.u8(0xF7);
        self.rm_mem(7, base, off);
    }
    /// `neg r/m`（F7 /3）。wide=false なら 32 ビットで上位は 0 に正準化。
    pub(super) fn neg_r(&mut self, wide: bool, r: u8) {
        self.rex(wide, 3, r);
        self.u8(0xF7);
        self.u8(0xC0 | 3 << 3 | (r & 7));
    }
    /// `cqo`/`cdq`（rdx:rax への符号拡張。wide=false なら cdq）。
    pub(super) fn cqo(&mut self, wide: bool) {
        if wide {
            self.u8(0x48);
        }
        self.u8(0x99);
    }
    /// `imul r64, [base+off]`。
    pub(super) fn imul_rm(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x0F);
        self.u8(0xAF);
        self.rm_mem(r, base, off);
    }
    /// `shr r64, imm8`。
    pub(super) fn shr_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 5, r);
        self.u8(0xC1);
        self.u8(0xC0 | 5 << 3 | (r & 7));
        self.u8(v);
    }
    /// `shl r64, imm8`。
    pub(super) fn shl_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 4, r);
        self.u8(0xC1);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.u8(v);
    }
    /// `and r64, imm32`。
    pub(super) fn and_ri(&mut self, r: u8, v: i32) {
        self.rex(true, 4, r);
        self.u8(0x81);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.i32(v);
    }
    /// `test byte [base+off], imm8`。
    pub(super) fn test8_mi(&mut self, base: u8, off: i32, v: u8) {
        self.u8(0xF6);
        self.rm_mem(0, base, off);
        self.u8(v);
    }
    /// `shl/shr/sar r64, cl`。`kind` は 4/5/7。
    pub(super) fn shift_cl(&mut self, kind: u8, r: u8) {
        self.rex(true, kind, r);
        self.u8(0xD3);
        self.u8(0xC0 | (kind & 7) << 3 | (r & 7));
    }
    /// `shld d, s, cl` / `shrd d, s, cl`。d を s のビットで埋めながら
    /// cl だけずらす。128 ビットシフトの構成要素。
    pub(super) fn shd_cl(&mut self, right: bool, d: u8, s: u8) {
        self.rex(true, s, d);
        self.u8(0x0F);
        self.u8(if right { 0xAD } else { 0xA5 });
        self.u8(0xC0 | (s & 7) << 3 | (d & 7));
    }
    /// `sar r64, imm8`。
    pub(super) fn sar_ri(&mut self, r: u8, v: u8) {
        self.rex(true, 7, r);
        self.u8(0xC1);
        self.u8(0xC0 | 7 << 3 | (r & 7));
        self.u8(v);
    }
    /// `setcc al`（`cc` は 0..=0xf）。
    pub(super) fn setcc_al(&mut self, cc: u8) {
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0);
    }
    /// `cmovcc r64, r64`。
    pub(super) fn cmovcc(&mut self, cc: u8, d: u8, s: u8) {
        self.rex(true, d, s);
        self.u8(0x0F);
        self.u8(0x40 | cc);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `jcc rel32`（`cc` は 0..=0xf）。位置を返す。
    pub(super) fn jcc(&mut self, cc: u8) -> usize {
        self.u8(0x0F);
        self.u8(0x80 | cc);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp rel32`。位置を返す。
    pub(super) fn jmp(&mut self) -> usize {
        self.u8(0xE9);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp rax`。
    pub(super) fn jmp_rax(&mut self) {
        self.u8(0xFF);
        self.u8(0xE0);
    }
    /// `call rax`。
    pub(super) fn call_rax(&mut self) {
        self.u8(0xFF);
        self.u8(0xD0);
    }
    /// `cmp r64, [rip+rel32]`。rel32 の位置を返す。
    pub(super) fn cmp_rip(&mut self, r: u8) -> usize {
        self.rex(true, r, 0);
        self.u8(0x3B);
        self.u8((r & 7) << 3 | 5);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `lea r, [rip+rel32]`。rel32 の位置を返す。
    pub(super) fn lea_rip(&mut self, r: u8) -> usize {
        self.rex(true, r, 0);
        self.u8(0x8D);
        self.u8((r & 7) << 3 | 5);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// `jmp qword [rip+rel32]`（絶対番地の間接 jmp）。rel32 の位置を返す。
    pub(super) fn jmp_rip(&mut self) -> usize {
        self.u8(0xFF);
        self.u8(0x25);
        let p = self.pos();
        self.i32(0);
        p
    }
    /// disp32 固定の `[base+off]` modrm+disp（patch site で命令長を
    /// フィールド番地に依らず固定するため）。
    pub(super) fn rm_mem32(&mut self, reg: u8, base: u8, off: i32) {
        self.u8(2 << 6 | (reg & 7) << 3 | if base & 7 == 4 { 4 } else { base & 7 });
        if base & 7 == 4 {
            self.u8(0x20 | (base & 7));
        }
        self.i32(off);
    }
    /// `mov r64, [base+off]`（disp32 固定）。
    pub(super) fn mov_rm32d(&mut self, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(0x8B);
        self.rm_mem32(r, base, off);
    }
    /// `add/sub/and/or/xor r64, [base+off]`（disp32 固定）。
    pub(super) fn alu_rm32d(&mut self, opcode: u8, r: u8, base: u8, off: i32) {
        self.rex(true, r, base);
        self.u8(opcode);
        self.rm_mem32(r, base, off);
    }
    /// `cmp byte [base+off], 0`（disp32 固定）。
    pub(super) fn cmp8_m32(&mut self, base: u8, off: i32) {
        self.u8(0x80);
        self.rm_mem32(7, base, off);
        self.u8(0);
    }
    /// `add qword [base+off], imm32`（disp32 固定）。imm32 の位置を返す。
    pub(super) fn add_mi32(&mut self, base: u8, off: i32, v: i32) -> usize {
        self.rex(true, 0, base);
        self.u8(0x81);
        self.rm_mem32(0, base, off);
        let p = self.pos();
        self.i32(v);
        p
    }
    /// `test r64, r64`。
    pub(super) fn test_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x85);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// `xor r64, r64`。
    pub(super) fn xor_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b, a);
        self.u8(0x31);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    /// `add/sub/and/or/xor r64, imm32`（81 /r — sub 拡張は opcode 依存）。
    /// `opcode` は 03 系の値で、対応する /r 拡張番号に写す。
    pub(super) fn alu_ri(&mut self, opcode: u8, d: u8, v: i32) {
        let subop = match opcode {
            0x03 => 0, // add
            0x0B => 1, // or
            0x23 => 4, // and
            0x2B => 5, // sub
            0x33 => 6, // xor
            _ => unreachable!(),
        };
        self.rex(true, subop, d);
        self.u8(0x81);
        self.u8(0xC0 | subop << 3 | (d & 7));
        self.i32(v);
    }

    /// `add/sub r, [base+off]`。`wide` で REX.W、さもなくば 32 ビット。
    /// opcode は add=0x03・sub=0x2B。
    pub(super) fn alu_rm_w(&mut self, wide: bool, opcode: u8, r: u8, base: u8, off: i32) {
        // wide でなくても r8+ や高い base を使うときは REX が要る。
        // さもないと reg フィールドが 3 ビットに潰れて違うレジスタを
        // 演算してしまう（32 ビット演算でも REX.R/B は必要）。
        if wide {
            self.rex(true, r, base);
        } else if r >= 8 || base >= 8 {
            self.rex(false, r, base);
        }
        self.u8(opcode);
        self.rm_mem(r, base, off);
    }
    /// `add/sub/and/or/xor r, r`（wide で 64、さもなくば 32 ビット）。
    /// 03 系 opcode（reg がデスト）。
    pub(super) fn alu_rr_w(&mut self, wide: bool, opcode: u8, d: u8, s: u8) {
        if wide {
            self.rex(true, d, s);
        } else if d >= 8 || s >= 8 {
            self.rex(false, d, s);
        }
        self.u8(opcode);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `add/sub/and/or/xor r32, imm32`。
    pub(super) fn alu_ri32(&mut self, opcode: u8, d: u8, v: i32) {
        let subop = match opcode {
            0x03 => 0,
            0x0B => 1,
            0x23 => 4,
            0x2B => 5,
            0x33 => 6,
            _ => unreachable!(),
        };
        if d >= 8 {
            self.rex(false, subop, d);
        }
        self.u8(0x81);
        self.u8(0xC0 | subop << 3 | (d & 7));
        self.i32(v);
    }
    /// `test r, r`（wide/32 ビット）。
    pub(super) fn test_rr_w(&mut self, wide: bool, r: u8) {
        if wide {
            self.rex(true, r, r);
        }
        self.u8(0x85);
        self.u8(0xC0 | (r & 7) << 3 | (r & 7));
    }
    /// `lahf`。ah に SF:ZF:0:AF:0:PF:1:CF を読む。
    pub(super) fn lahf(&mut self) {
        self.u8(0x9F);
    }
    /// `setcc r8`（下位バイトレジスタのみ）。
    pub(super) fn setcc_r(&mut self, cc: u8, r: u8) {
        self.u8(0x0F);
        self.u8(0x90 | cc);
        self.u8(0xC0 | (r & 7));
    }
    /// `movzx r32, r8`（下位レジスタのみ・REX なし）。
    pub(super) fn movzx_r32_r8(&mut self, d: u8, s: u8) {
        self.rex_b(d, s);
        self.u8(0x0F);
        self.u8(0xB6);
        self.u8(0xC0 | (d & 7) << 3 | (s & 7));
    }
    /// `movzx eax, ah` — 上位バイト専用の特別形。
    pub(super) fn movzx_eax_ah(&mut self) {
        self.u8(0x0F);
        self.u8(0xB6);
        self.u8(0xC4);
    }
    /// `shl r32, imm8`。
    pub(super) fn shl_ri32(&mut self, r: u8, v: u8) {
        self.u8(0xC1);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.u8(v);
    }
    /// `and r32, imm32`。
    pub(super) fn and_ri32(&mut self, r: u8, v: i32) {
        self.u8(0x81);
        self.u8(0xC0 | 4 << 3 | (r & 7));
        self.i32(v);
    }
    /// `or r32, r32`。
    pub(super) fn or_rr32(&mut self, a: u8, b: u8) {
        self.u8(0x09);
        self.u8(0xC0 | (b & 7) << 3 | (a & 7));
    }
    pub(super) fn push(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x50 | (r & 7));
    }
    pub(super) fn pop(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x58 | (r & 7));
    }
    pub(super) fn ret(&mut self) {
        self.u8(0xC3);
    }

    // ---- 値スロット ----

    /// 値を `r` に読む（`W1`/`W8`..`W64`、0 拡張）。
    pub(super) fn vload(&mut self, r: u8, id: Id, w: Wid) {
        self.load(r, RSP, slot(id), w, false);
    }
    /// 値を符号拡張して読む。
    pub(super) fn vsload(&mut self, r: u8, id: Id, w: Wid) {
        self.load(r, RSP, slot(id), w, true);
    }
    /// `r` をスロットへ書く。
    pub(super) fn vstore(&mut self, id: Id, r: u8, w: Wid) {
        if self
            .deadstore
            .as_ref()
            .is_some_and(|ds| ds.get(id as usize).copied().unwrap_or(false))
        {
            return;
        }
        self.store(RSP, slot(id), r, w);
    }
    /// `c` の値（バイト）を 0 と比べる。
    pub(super) fn test_cond(&mut self, c: Id) {
        self.cmp8_m(RSP, slot(c));
    }
}
