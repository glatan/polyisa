// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32 のバレルシフタ・データ処理命令・乗算・飽和演算である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::mem_branch::bx;
use super::state::{
    Gpr, bor, cpsr, cpsr_ref, fb, flag_c, flag_v, inv, k32, k64, rd, set_flags, set_nz, set_nzcv,
    set_q, tb, unimpl, wr,
};

// ---- シフタ ----

/// 即値シフト。`(結果, キャリー)`。`ty`: 0 lsl, 1 lsr, 2 asr, 3 ror/rrx。
/// `amt` は符号化された 5 ビット量（lsr/asr/ror で 0 は 32 または RRX）。
pub(super) fn sh_imm<B: Backend>(
    b: &mut B,
    v: B::V<W32>,
    ty: u32,
    amt: u32,
    c_in: B::B,
) -> (B::V<W32>, B::B) {
    let one = k32(b, 1);
    let z = k32(b, 0);
    let msb = k32(b, 1 << 31);
    match (ty, amt) {
        (0, 0) => (v, c_in),
        (0, n) => {
            let __h14 = k32(b, n);

            // LSL #n：落ちる最後のビットは bit(32-n)。
            let r = b.shl(v, __h14);
            let __h15 = k32(b, 32 - n);
            let __h16 = b.shr_l(v, __h15);

            let cbit = b.and(__h16, one);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            (r, c)
        }
        (1, 0) => {
            // LSR #32：結果 0、キャリーは bit31。
            let cbit = b.and(v, msb);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            (z, c)
        }
        (1, n) => {
            let __h17 = k32(b, n);

            // LSR #n
            let r = b.shr_l(v, __h17);
            let __h18 = k32(b, n - 1);
            let __h19 = b.shr_l(v, __h18);

            let cbit = b.and(__h19, one);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            (r, c)
        }
        (2, 0) => {
            // ASR #32：全ビット符号、キャリーは bit31。
            let cbit = b.and(v, msb);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            let __h20 = k32(b, 0xffff_ffff);

            let all = b.select::<W32>(c, __h20, z);
            (all, c)
        }
        (2, n) => {
            let __h21 = k32(b, n);

            // ASR #n
            let r = b.shr_a(v, __h21);
            let __h22 = k32(b, n - 1);
            let __h23 = b.shr_l(v, __h22);

            let cbit = b.and(__h23, one);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            (r, c)
        }
        (3, 0) => {
            // RRX：キャリーを最上位に入れて 1 回転。
            let cbit = b.and(v, one);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            let top = b.select::<W32>(c_in, msb, z);
            let __h24 = b.shr_l(v, one);

            let r = b.or(__h24, top);
            (r, c)
        }
        (_, n) => {
            let __h25 = k32(b, n);

            // ROR #n
            let lo = b.shr_l(v, __h25);
            let __h26 = k32(b, 32 - n);

            let hi = b.shl(v, __h26);
            let r = b.or(lo, hi);
            let cbit = b.and(r, msb);
            let c = b.cmp::<W32>(Cmp::Ne, cbit, z);
            (r, c)
        }
    }
}

/// レジスタシフト。`rs` はシフト量レジスタの値（下位 8 ビットを見る）。
fn sh_reg<B: Backend>(
    b: &mut B,
    v: B::V<W32>,
    ty: u32,
    rs: B::V<W32>,
    c_in: B::B,
) -> (B::V<W32>, B::B) {
    let one = k32(b, 1);
    let z = k32(b, 0);
    let msb = k32(b, 1 << 31);
    let __h27 = k32(b, 0xff);

    let amt = b.and(rs, __h27);
    let __h28 = k32(b, 31);

    let a5 = b.and(amt, __h28);
    let az = b.cmp::<W32>(Cmp::Eq, amt, z);
    let __h29 = k32(b, 32);

    let lt32 = b.cmp::<W32>(Cmp::LtU, amt, __h29);
    let __h30 = k32(b, 32);

    let eq32 = b.cmp::<W32>(Cmp::Eq, amt, __h30);
    let (r, c) = match ty {
        0 => {
            // LSL：n<32 は左、n>=32 は 0。キャリー：n<32 → bit(32-n)、
            // n=32 → bit0、n>32 → 0。
            let shift = b.shl(v, a5);
            let rr = b.select::<W32>(lt32, shift, z);
            let __h31 = k32(b, 32);

            let back = b.sub(__h31, amt);
            let __h32 = b.shr_l(v, back);

            let cb = b.and(__h32, one);
            let c_lt = b.cmp::<W32>(Cmp::Ne, cb, z);
            let b0 = b.and(v, one);
            let c_eq = b.cmp::<W32>(Cmp::Ne, b0, z);
            let __h33 = sel_b(b, c_lt);

            let c_pre = b.select::<W32>(lt32, __h33, z);
            let __h34 = sel_b(b, c_eq);

            let c_all = b.select::<W32>(eq32, __h34, c_pre);
            let c = b.cmp::<W32>(Cmp::Ne, c_all, z);
            (rr, c)
        }
        1 => {
            // LSR：n<32 → bit(n-1)、n=32 → bit31、n>32 → 0。
            let shift = b.shr_l(v, a5);
            let rr = b.select::<W32>(lt32, shift, z);
            let back = b.sub(amt, one);
            let __h35 = b.shr_l(v, back);

            let cb = b.and(__h35, one);
            let c_lt = b.cmp::<W32>(Cmp::Ne, cb, z);
            let b31 = b.and(v, msb);
            let c_eq = b.cmp::<W32>(Cmp::Ne, b31, z);
            let __h36 = sel_b(b, c_lt);

            let c_pre = b.select::<W32>(lt32, __h36, z);
            let __h37 = sel_b(b, c_eq);

            let c_all = b.select::<W32>(eq32, __h37, c_pre);
            let c = b.cmp::<W32>(Cmp::Ne, c_all, z);
            (rr, c)
        }
        2 => {
            // ASR：n<32 → bit(n-1)、n>=32 → bit31。値も n>=32 で全符号。
            let shift = b.shr_a(v, a5);
            let b31 = b.and(v, msb);
            let sgn = b.cmp::<W32>(Cmp::Ne, b31, z);
            let __h38 = k32(b, 0xffff_ffff);

            let all = b.select::<W32>(sgn, __h38, z);
            let rr = b.select::<W32>(lt32, shift, all);
            let back = b.sub(amt, one);
            let __h39 = b.shr_l(v, back);

            let cb = b.and(__h39, one);
            let c_lt = b.cmp::<W32>(Cmp::Ne, cb, z);
            let __h40 = sel_b(b, c_lt);
            let __h41 = sel_b(b, sgn);

            let c_pre = b.select::<W32>(lt32, __h40, __h41);
            let c = b.cmp::<W32>(Cmp::Ne, c_pre, z);
            (rr, c)
        }
        _ => {
            // ROR：n&31==0 かつ n!=0 は値不変・c=bit31。
            let lo = b.shr_l(v, a5);
            let __h42 = k32(b, 32);
            let __h43 = b.sub(__h42, a5);
            let __h44 = k32(b, 31);

            let back = b.and(__h43, __h44);
            let hi = b.shl(v, back);
            let rot = b.or(lo, hi);
            let a5z = b.cmp::<W32>(Cmp::Eq, a5, z);
            let anz = b.cmp::<W32>(Cmp::Ne, amt, z);
            let rr = b.select::<W32>(a5z, v, rot);
            let b31r = b.and(rot, msb);
            let c_rot = b.cmp::<W32>(Cmp::Ne, b31r, z);
            let b31v = b.and(v, msb);
            let c_31 = b.cmp::<W32>(Cmp::Ne, b31v, z);
            let __h45 = sel_b(b, c_31);
            let __h46 = sel_b(b, c_rot);

            let c_mid = b.select::<W32>(a5z, __h45, __h46);
            let __h47 = sel_b(b, c_in);

            let c_fin = b.select::<W32>(anz, c_mid, __h47);
            let c = b.cmp::<W32>(Cmp::Ne, c_fin, z);
            (rr, c)
        }
    };
    // amt==0 はシフトなし・キャリー不変。
    let ro = b.select::<W32>(az, v, r);
    let __h48 = sel_b(b, c_in);
    let __h49 = sel_b(b, c);

    let co = b.select::<W32>(az, __h48, __h49);
    let cc = b.cmp::<W32>(Cmp::Ne, co, z);
    (ro, cc)
}

/// 真偽値を 0/1 の値にする。
fn sel_b<B: Backend>(b: &mut B, c: B::B) -> B::V<W32> {
    let __h50 = k32(b, 1);
    let __h51 = k32(b, 0);

    b.select::<W32>(c, __h50, __h51)
}

// ---- データ処理 ----

/// 即値形式のオペランド 2。`(拡張した値, キャリー)`。
fn dp_op2_imm<B: Backend>(b: &mut B, word: u32) -> (B::V<W32>, B::B) {
    let imm = k32(b, word & 0xff);
    let rot = ((word >> 8) & 0xf) * 2;
    let c_in = flag_c(b);
    if rot == 0 {
        (imm, c_in)
    } else {
        sh_imm(b, imm, 3, rot, c_in)
    }
}

/// レジスタ・即値シフト形式のオペランド 2。
fn dp_op2_reg_imm<B: Backend>(b: &mut B, word: u32, pc: u64) -> (B::V<W32>, B::B) {
    let rm = (word & 0xf) as u8;
    let ty = (word >> 5) & 3;
    let amt = (word >> 7) & 31;
    let v = rd(b, rm, pc);
    let c_in = flag_c(b);
    sh_imm(b, v, ty, amt, c_in)
}

/// レジスタ・レジスタシフト形式のオペランド 2。
fn dp_op2_reg_reg<B: Backend>(b: &mut B, word: u32, pc: u64) -> (B::V<W32>, B::B) {
    let rm = (word & 0xf) as u8;
    let ty = (word >> 5) & 3;
    let rs = ((word >> 8) & 0xf) as u8;
    let v = rd(b, rm, pc);
    let s = rd(b, rs, pc);
    let c_in = flag_c(b);
    sh_reg(b, v, ty, s, c_in)
}

/// データ処理の実行。op2 とシフタキャリーは済んでいる。
fn dp_exec<B: Backend>(b: &mut B, word: u32, pc: u64, op2: B::V<W32>, carry: B::B) -> Flow<B> {
    let op4 = (word >> 21) & 0xf;
    let s = (word >> 20) & 1 != 0;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rn = ((word >> 16) & 0xf) as u8;
    let a = rd(b, rn, pc);
    let not2 = b.not(op2);
    match op4 {
        // 論理系（テスト 8-11 は rd を書かない）
        0 | 1 | 8 | 9 | 12 | 13 | 14 | 15 => {
            let res = match op4 {
                0 | 8 => b.and(a, op2),
                1 | 9 => b.xor(a, op2),
                12 => b.or(a, op2),
                13 => op2,
                14 => b.and(a, not2),
                _ => not2,
            };
            if s {
                set_nz(b, res, carry);
            }
            // テスト 8-11（TST/TEQ/CMP/CMN 相当の 8-11）は rd を書かない。
            if !(8..12).contains(&op4) {
                wr(b, rdn, res);
            }
        }
        // 算術系
        _ => {
            let (res, c, v) = match op4 {
                2 | 10 => {
                    // sub / cmp = a + ~op2 + 1
                    let t = tb(b);
                    b.add_with_carry::<W32>(a, not2, t)
                }
                3 => {
                    // rsb = op2 + ~a + 1
                    let t = tb(b);
                    let na = b.not(a);
                    b.add_with_carry::<W32>(op2, na, t)
                }
                4 | 11 => {
                    // add / cmn
                    let f = fb(b);
                    b.add_with_carry::<W32>(a, op2, f)
                }
                5 => {
                    // adc
                    let c0 = flag_c(b);
                    b.add_with_carry::<W32>(a, op2, c0)
                }
                6 => {
                    // sbc = a + ~op2 + C
                    let c0 = flag_c(b);
                    b.add_with_carry::<W32>(a, not2, c0)
                }
                _ => {
                    // rsc = op2 + ~a + C
                    let c0 = flag_c(b);
                    let na = b.not(a);
                    b.add_with_carry::<W32>(op2, na, c0)
                }
            };
            if s {
                set_nzcv(b, res, c, v);
            }
            if op4 < 8 {
                wr(b, rdn, res);
            }
        }
    }
    Ok(())
}

// ---- 乗算 ----

/// MUL/MLA/UMAAL/MLS。bits[23:21] が op。
/// フィールド：Rd=[19:16]、Rn(acc or RdHi for umaal)=[15:12]、Rs=[11:8]、Rm=[3:0]。
/// UMAAL は [15:12] が RdLo、[19:16] が RdHi。
pub fn mul<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op = (word >> 21) & 7;
    let s = (word >> 20) & 1 != 0;
    let rdn = ((word >> 16) & 0xf) as u8;
    let rna = ((word >> 12) & 0xf) as u8;
    let rs = ((word >> 8) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rm, pc);
    let c = rd(b, rs, pc);
    match op {
        0 | 2 if op == 0 => {}
        _ => {}
    }
    match op & 3 {
        0 => {
            let p = b.mul::<W32>(a, c);
            if s {
                let __h79 = flag_c(b);

                set_nz(b, p, __h79);
            }
            wr(b, rdn, p);
        }
        1 => {
            let acc = rd(b, rna, pc);
            let p = b.mul::<W32>(a, c);
            let r = b.add(p, acc);
            if s {
                let __h80 = flag_c(b);

                set_nz(b, r, __h80);
            }
            wr(b, rdn, r);
        }
        2 => {
            // umaal：[15:12] が RdLo、[19:16] が RdHi。
            let lo = rd(b, rna, pc);
            let hi = rd(b, rdn, pc);
            let p64 = {
                let a64 = b.zext::<W32, W64>(a);
                let c64 = b.zext::<W32, W64>(c);
                b.mul::<W64>(a64, c64)
            };
            // 累算は RdLo + RdHi の二項和（連結ではない）。
            let lo64 = b.zext::<W32, W64>(lo);
            let hi64 = b.zext::<W32, W64>(hi);
            let acc64 = b.add(lo64, hi64);
            let r = b.add(p64, acc64);
            let rlo = b.trunc::<W64, W32>(r);
            let __h83 = k64(b, 32);
            let __h84 = b.shr_l(r, __h83);

            let rhi = b.trunc::<W64, W32>(__h84);
            b.set(Gpr(rna).state(), rlo);
            b.set(Gpr(rdn).state(), rhi);
        }
        _ => {
            // mls rd,rm,rs,rn：rd = rn - rm*rs
            let acc = rd(b, rna, pc);
            let p = b.mul::<W32>(a, c);
            let r = b.sub(acc, p);
            wr(b, rdn, r);
        }
    }
    Ok(())
}

/// UMULL/UMLAL/SMULL/SMLAL。bits[22:21] が op。
/// フィールド：RdHi=[19:16]、RdLo=[15:12]、Rs=[11:8]、Rn=[3:0]。
pub fn mull<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op = (word >> 21) & 3;
    let s = (word >> 20) & 1 != 0;
    let rhi_n = ((word >> 16) & 0xf) as u8;
    let rlo_n = ((word >> 12) & 0xf) as u8;
    let rs = ((word >> 8) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rm, pc);
    let c = rd(b, rs, pc);
    let p64 = if op < 2 {
        let a64 = b.zext::<W32, W64>(a);
        let c64 = b.zext::<W32, W64>(c);
        b.mul::<W64>(a64, c64)
    } else {
        let a64 = b.sext::<W32, W64>(a);
        let c64 = b.sext::<W32, W64>(c);
        b.mul::<W64>(a64, c64)
    };
    let r = if op & 1 != 0 {
        let lo = rd(b, rlo_n, pc);
        let hi = rd(b, rhi_n, pc);
        let acc = {
            let lo64 = b.zext::<W32, W64>(lo);
            let hi64 = b.zext::<W32, W64>(hi);
            let __h85 = k64(b, 32);
            let __h86 = b.shl(hi64, __h85);

            b.or(lo64, __h86)
        };
        b.add(p64, acc)
    } else {
        p64
    };
    if s {
        let msb = k64(b, 1 << 63);
        let z64 = k64(b, 0);
        let masked = b.and(r, msb);
        let n = b.cmp::<W64>(Cmp::Ne, masked, z64);
        let z = b.cmp::<W64>(Cmp::Eq, r, z64);
        let c0 = flag_c(b);
        let v0 = flag_v(b);
        set_flags(b, n, z, c0, v0);
    }
    let rlo = b.trunc::<W64, W32>(r);
    let __h87 = k64(b, 32);
    let __h88 = b.shr_l(r, __h87);

    let rhi = b.trunc::<W64, W32>(__h88);
    b.set(Gpr(rlo_n).state(), rlo);
    b.set(Gpr(rhi_n).state(), rhi);
    Ok(())
}

// ---- dp 領域の misc（bit4=0 / bit4=1）----

/// `dp_reg`（bit4=0）領域の misc 面。MRS/MSR レジスタと半積算。
fn dp_misc_reg<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op5 = (word >> 20) & 0x1f;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let b74 = (word >> 4) & 0xf;
    // 半積算（[7:4] = 1??0）：smla/smlal/smlaw/smulw/smul。
    if b74 & 0b1001 == 0b1000 {
        return smulxy(b, word, pc);
    }
    match op5 {
        // MRS：Rd = cpsr（[19:16]=0xf）。SPSR はユーザにない。
        0x10 if (word >> 16) & 0xf == 0xf => {
            let v = cpsr(b);
            wr(b, rdn, v);
            Ok(())
        }
        // MSR レジスタ→cpsr。フィールドマスク [19:16]：bit3=f(NZCVQ)、
        // bit1=s(GE)。c/x はユーザで変えられないので無視する。
        0x12 => {
            let mask = (word >> 16) & 0xf;
            let v = rd(b, rm, pc);
            let cs = cpsr(b);
            let mut take = 0u32;
            if mask & 8 != 0 {
                take |= 0xff00_0000;
            }
            if mask & 4 != 0 {
                take |= 0x000f_0000;
            }
            let keep = !take;
            let __h103 = k32(b, keep);
            let __h104 = b.and(cs, __h103);
            let __h105 = k32(b, take);
            let __h106 = b.and(v, __h105);

            let new = b.or(__h104, __h106);
            b.set(cpsr_ref(), new);
            Ok(())
        }
        _ => Err(unimpl(b)),
    }
}

/// 半積算（[7:4]=1yx0 または 1y10）。bits[27:20] で smla/smlal/smlaw/smulw/smul を分ける。
/// フィールドの対応（検証済み）：
/// - SMLA<xy>：Ra=[19:16], Rd=[15:12], Rs=[11:8], Rn=[3:0]。x=bit6→Rn、y=bit5→Rs。
/// - SMLAL<xy>：RdLo=[19:16], RdHi=[15:12], Rn=[11:8], Rs=[3:0]。x=bit6→Rn、y=bit5→Rs。
/// - SMLAW<y>：Ra=[19:16], Rd=[15:12], Rs=[11:8], Rn=[3:0]。y=bit6→Rs の半部。
/// - SMULW<y>：Ra=[19:16](=0), Rd=[15:12], Rs=[11:8], Rn=[3:0]。
/// - SMUL<xy>：Rd=[19:16], Rs=[11:8], Rn=[3:0]。
fn smulxy<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    let x = (word >> 6) & 1;
    let y = (word >> 5) & 1;
    let f_hi = ((word >> 16) & 0xf) as u8;
    let f_lo = ((word >> 12) & 0xf) as u8;
    let f_118 = ((word >> 8) & 0xf) as u8;
    let f_30 = (word & 0xf) as u8;
    // 半部の切り出し。
    fn half<B: Backend>(b: &mut B, v: B::V<W32>, hi: u32) -> B::V<polyisa_sem::W16> {
        let v = if hi != 0 {
            let __h107 = k32(b, 16);
            b.shr_l(v, __h107)
        } else {
            v
        };
        b.trunc::<W32, polyisa_sem::W16>(v)
    }
    match top8 {
        // smla<xy>：rd = Ra + half(Rn[3:0],y)*half(Rm[11:8],x)。
        0x10 => {
            let __h108 = rd(b, f_30, pc);

            let na = half(b, __h108, y);
            let __h109 = rd(b, f_118, pc);

            let sa = half(b, __h109, x);
            let __h110 = b.sext::<polyisa_sem::W16, W32>(na);
            let __h111 = b.sext::<polyisa_sem::W16, W32>(sa);

            let p = b.mul::<W32>(__h110, __h111);
            // smla<xy>：Rd=[19:16]、Ra=[15:12]。
            let acc = rd(b, f_lo, pc);
            let r = b.add(p, acc);
            wr(b, f_hi, r);
        }
        // smlal<xy>：RdHi:RdLo += half(Rn,y)*half(Rm,x)。
        // RdHi=[19:16]、RdLo=[15:12]、Rm=[11:8]、Rn=[3:0]。
        0x14 => {
            let __h112 = rd(b, f_118, pc);

            let na = half(b, __h112, x);
            let __h113 = rd(b, f_30, pc);

            let sa = half(b, __h113, y);
            let __h114 = b.sext::<polyisa_sem::W16, W32>(na);
            let __h115 = b.sext::<polyisa_sem::W16, W32>(sa);

            let p = b.mul::<W32>(__h114, __h115);
            let p64 = b.sext::<W32, W64>(p);
            let lo = rd(b, f_lo, pc);
            let hi = rd(b, f_hi, pc);
            let acc = {
                let lo64 = b.zext::<W32, W64>(lo);
                let hi64 = b.zext::<W32, W64>(hi);
                let __h116 = k64(b, 32);
                let __h117 = b.shl(hi64, __h116);

                b.or(lo64, __h117)
            };
            let r = b.add(p64, acc);
            let __h118 = b.trunc::<W64, W32>(r);

            b.set(Gpr(f_lo).state(), __h118);
            let __h119 = k64(b, 32);
            let __h120 = b.shr_l(r, __h119);
            let __h121 = b.trunc::<W64, W32>(__h120);

            b.set(Gpr(f_hi).state(), __h121);
        }
        // smlaw<y>/smulw<y>：[7:4] bit5 が 0 なら累算つき。
        0x12 => {
            let n = rd(b, f_30, pc);
            let __h122 = rd(b, f_118, pc);

            let sh = half(b, __h122, x);
            let n64 = b.sext::<W32, W64>(n);
            let sh64 = b.sext::<polyisa_sem::W16, W64>(sh);
            let p = b.mul::<W64>(n64, sh64);
            let __h126 = k64(b, 16);

            let p = b.shr_a(p, __h126);
            let p = b.trunc::<W64, W32>(p);
            if y == 0 {
                // smlaw<y>：Rd=[19:16]、Ra=[15:12]。rd = Ra + p。
                let acc = rd(b, f_lo, pc);
                let r = b.add(acc, p);
                wr(b, f_hi, r);
            } else {
                // smulw<y>：rd = p（Ra 面は 0 固定）
                wr(b, f_hi, p);
            }
        }
        // smul<xy>：rd = half(Rn[3:0],y)*half(Rm[11:8],x)。
        0x16 => {
            let __h127 = rd(b, f_30, pc);

            let na = half(b, __h127, y);
            let __h128 = rd(b, f_118, pc);

            let sa = half(b, __h128, x);
            let __h129 = b.sext::<polyisa_sem::W16, W32>(na);
            let __h130 = b.sext::<polyisa_sem::W16, W32>(sa);

            let p = b.mul::<W32>(__h129, __h130);
            wr(b, f_hi, p);
        }
        _ => return Err(unimpl(b)),
    }
    Ok(())
}

/// `dp_sreg`（bit4=1, bit7=0）領域の misc 面。BX/BLX/CLZ/BKPT/Q 系。
fn dp_misc_sreg<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    let b74 = (word >> 4) & 0xf;
    let rm = (word & 0xf) as u8;
    // レジスタシフト版の TST/TEQ/CMP/CMN（op5 奇数）は misc ではなく
    // 通常のデータ処理として実行する。
    if matches!(top8, 0x11 | 0x13 | 0x15 | 0x17) {
        let (op2, carry) = dp_op2_reg_reg(b, word, pc);
        return dp_exec(b, word, pc, op2, carry);
    }
    match (top8, b74) {
        // bx：0001 0010、bits[11:8]=1111、bits[7:4]=0001
        (0x12, 1) if (word >> 8) & 0xf == 0xf => bx(b, pc, rm, false),
        // blx：0001 0010、bits[11:8]=1111、bits[7:4]=0011
        (0x12, 3) if (word >> 8) & 0xf == 0xf => bx(b, pc, rm, true),
        // bkpt：0001 0010、bits[7:4]=0111
        (0x12, 7) => Err(b.raise(GuestException {
            kind: ExceptionKind::Break,
            code: u64::from((word >> 4 & 0xfff0) | (word & 0xf)),
            addr: None,
            in_delay_slot: false,
        })),
        // clz：0001 0110、bits[11:8]=1111、bits[7:4]=0001
        (0x16, 1) if (word >> 8) & 0xf == 0xf => {
            let v = rd(b, rm, pc);
            let r = clz32(b, v);
            let rdn = ((word >> 12) & 0xf) as u8;
            wr(b, rdn, r);
            Ok(())
        }
        // qadd/qsub/qdadd/qdsub：bits[7:4]=0101。
        (0x10, 5) | (0x12, 5) | (0x14, 5) | (0x16, 5) => {
            let rdn = ((word >> 12) & 0xf) as u8;
            let rn = ((word >> 16) & 0xf) as u8;
            let a = rd(b, rm, pc);
            let c = rd(b, rn, pc);
            qop(b, top8, a, c, rdn)
        }
        _ => Err(unimpl(b)),
    }
}

/// 32 ビット値の先頭ゼロ数。
fn clz32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let z = k32(b, 0);
    let mut count = k32(b, 32);
    let mut cur = v;
    // 二分で数える：上位 w ビットが非ゼロなら v=hi、count-=w。
    for w in [16u32, 8, 4, 2, 1] {
        let __h131 = k32(b, w);

        let hi = b.shr_l(cur, __h131);
        let nz = b.cmp::<W32>(Cmp::Ne, hi, z);
        let __h132 = k32(b, w);

        let dec = b.select::<W32>(nz, __h132, z);
        count = b.sub(count, dec);
        cur = b.select::<W32>(nz, hi, cur);
    }
    // cur は 0 または 1（全ビットが残る）。v=0 のとき count=32。
    let is_one = b.cmp::<W32>(Cmp::Ne, cur, z);
    let __h133 = k32(b, 1);

    let dec = b.select::<W32>(is_one, __h133, z);
    b.sub(count, dec)
}

/// 飽和演算。qadd/qsub/qdadd/qdsub を top8 で分ける。
/// フィールド：Rd=[15:12]、Rn=[19:16]、Rm=[3:0]。`a`=Rm、`c`=Rn。
fn qop<B: Backend>(b: &mut B, top8: u32, a: B::V<W32>, c: B::V<W32>, rdn: u8) -> Flow<B> {
    // a=Rm[3:0] が左項、c=Rn[19:16]。QD* は Rn*2 を先に飽和する。
    let a64 = b.sext::<W32, W64>(a);
    let c64 = b.sext::<W32, W64>(c);
    let c2 = b.add(c64, c64);
    let c2t = b.trunc::<W64, W32>(c2);
    let c2b = b.sext::<W32, W64>(c2t);
    let c2ok = b.cmp::<W64>(Cmp::Eq, c2, c2b);
    let c2sat = inv(b, c2ok);
    let __h0 = k64(b, 0);
    let c2neg = b.cmp::<W64>(Cmp::LtS, c2, __h0);
    let smin = k64(b, 0xffff_ffff_8000_0000);
    let smax = k64(b, 0x7fff_ffff);
    let c2cl = b.select::<W64>(c2neg, smin, smax);
    let c2s = b.select::<W64>(c2sat, c2cl, c2);
    let res64 = match top8 {
        0x10 => b.add(a64, c64), // qadd: Rm + Rn
        0x12 => b.sub(a64, c64), // qsub: Rm - Rn
        0x14 => b.add(a64, c2s), // qdadd: Rm + sat(2*Rn)
        _ => b.sub(a64, c2s),    // qdsub: Rm - sat(2*Rn)
    };
    // 32 ビット符号に飽和する。res != sext(res[31:0]) なら飽和。
    let lo = b.trunc::<W64, W32>(res64);
    let back = b.sext::<W32, W64>(lo);
    let same = b.cmp::<W64>(Cmp::Eq, res64, back);
    let sat = inv(b, same);
    let __h0 = k64(b, 0);

    let sign = b.cmp::<W64>(Cmp::LtS, res64, __h0);
    let __h1 = k64(b, 0xffff_ffff_8000_0000);
    let __h2 = k64(b, 0x7fff_ffff);

    let cl = b.select::<W64>(sign, __h1, __h2);
    let r64 = b.select::<W64>(sat, cl, res64);
    // QD* では二倍の飽和でも Q が立つ。
    let q = if top8 & 4 != 0 {
        bor(b, sat, c2sat)
    } else {
        sat
    };
    set_q(b, q);
    let __h3 = b.trunc::<W64, W32>(r64);

    wr(b, rdn, __h3);
    Ok(())
}

// ---- dp 領域の入口 ----

/// `dp_imm`（001 領域）。MOVW/MOVT・MSR 即値・ヒント・データ処理即値。
pub fn dp_imm<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    // movw（0011 0000）/ movt（0011 0100）：imm4[19:16]<<12 | imm12。
    if top8 == 0x30 || top8 == 0x34 {
        let rdn = ((word >> 12) & 0xf) as u8;
        let imm = ((word >> 4) & 0xf000) | (word & 0xfff);
        if top8 == 0x34 {
            let v = rd(b, rdn, pc);
            let __h4 = k32(b, 0xffff);

            let keep = b.and(v, __h4);
            let __h5 = k32(b, imm << 16);

            let new = b.or(keep, __h5);
            wr(b, rdn, new);
        } else {
            let __h6 = k32(b, imm);

            wr(b, rdn, __h6);
        }
        return Ok(());
    }
    // MSR 即値（0011 0R10 mask 1111 imm12）とヒント（Rd=0xf 面）。
    let op5 = (word >> 20) & 0x1f;
    if matches!(op5, 0x12 | 0x16) {
        let rdn = ((word >> 12) & 0xf) as u8;
        if rdn == 0xf {
            let mask = (word >> 16) & 0xf;
            if op5 == 0x12 && mask & 8 != 0 {
                // cpsr_f だけ書く簡易実装（ユーザで変えられるのはフラグだけ）。
                let (op2, _c) = dp_op2_imm(b, word);
                let cs = cpsr(b);
                let take = 0xf000_0000;
                let __h7 = k32(b, !take);
                let __h8 = b.and(cs, __h7);
                let __h9 = k32(b, take);
                let __h10 = b.and(op2, __h9);

                let new = b.or(__h8, __h10);
                b.set(cpsr_ref(), new);
            }
            return Ok(());
        }
        return Err(unimpl(b));
    }
    // ヒント（nop/yield/wfe/wfi/sev/hlt）は Rd=0xf で Rn=0xf の面。
    // 無害なので no-op として通す。
    let (op2, carry) = dp_op2_imm(b, word);
    dp_exec(b, word, pc, op2, carry)
}

/// `dp_reg`（000 領域・bit4=0）。データ処理＋bit4=0 の misc。
pub fn dp_reg<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op5 = (word >> 20) & 0x1f;
    let b74 = (word >> 4) & 0xf;
    // 半積算と misc は [24:20]=10000-10110（opcode 8-11・S=0）の領域だけ。
    // 半積算は [7:4]=1??0（bit4=0,bit7=1）。それ以外はデータ処理。
    if matches!(op5, 0x10 | 0x12 | 0x14 | 0x16) {
        if b74 & 0b1001 == 0b1000 {
            return smulxy(b, word, pc);
        }
        return dp_misc_reg(b, word, pc);
    }
    let (op2, carry) = dp_op2_reg_imm(b, word, pc);
    dp_exec(b, word, pc, op2, carry)
}

/// `dp_sreg`（000 領域・bit4=1, bit7=0）。データ処理レジスタシフト＋misc。
pub fn dp_sreg<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op5 = (word >> 20) & 0x1f;
    if matches!(op5, 0x10..=0x17) {
        return dp_misc_sreg(b, word, pc);
    }
    let (op2, carry) = dp_op2_reg_reg(b, word, pc);
    dp_exec(b, word, pc, op2, carry)
}
