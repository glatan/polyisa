// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 汎用レジスタの算術・論理・転送・条件コード・比較交換命令（`alu`・`mov`・`ccmp`・`cmpxchg` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128, Width};

use super::mmx_3dnow::{cat32, cat64, set_zf};
use super::sse_avx_move::lane128;
use super::stack_flow::asize_mask;
use super::xsave::bool_k;
use crate::MapDec;
use crate::decode::{self, Hw, Rm};
use crate::sem::{
    self, FLAG_CF, FLAG_OF, FLAG_PF, FLAG_SF, FLAG_ZF, Gpr, eflags_ref, pick, read_cf, read_of,
    read_pf, read_sf, read_zf, update_add_flags, update_addc_flags, update_logic_flags,
    update_sub_flags, update_subb_flags,
};

/// 二項演算の種別。
#[derive(Clone, Copy)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

fn alu_op<B: Backend, W: Hw>(b: &mut B, op: Alu, x: B::V<W>, y: B::V<W>) -> B::V<W> {
    match op {
        Alu::Add | Alu::Adc => b.add::<W>(x, y),
        Alu::Or => b.or::<W>(x, y),
        Alu::And => b.and::<W>(x, y),
        Alu::Sub | Alu::Sbb | Alu::Cmp => b.sub::<W>(x, y),
        Alu::Xor => b.xor::<W>(x, y),
    }
}

fn alu_flags<B: Backend, W: Hw>(
    b: &mut B,
    op: Alu,
    x: B::V<W>,
    y: B::V<W>,
    c: B::V<W>,
    v: B::V<W>,
) {
    match op {
        Alu::Add | Alu::Adc => update_addc_flags(b, x, y, c, v),
        Alu::Or | Alu::And | Alu::Xor => update_logic_flags(b, v),
        Alu::Sub | Alu::Sbb | Alu::Cmp => update_subb_flags(b, x, y, c, v),
    }
}

/// ADC/SBB のキャリー入力 `c`（0/1）と、それを足した被演算子 `y+c`。
fn alu_carry<B: Backend, W: Hw>(b: &mut B, op: Alu, y: B::V<W>) -> (B::V<W>, B::V<W>) {
    if matches!(op, Alu::Adc | Alu::Sbb) {
        let cf = read_cf(b);
        let one = b.konst::<W>(W::from_u128(1));
        let zero = b.konst::<W>(W::from_u128(0));
        let c = b.select::<W>(cf, one, zero);
        (b.add::<W>(y, c), c)
    } else {
        let zero = b.konst::<W>(W::from_u128(0));
        (y, zero)
    }
}

/// TEST：AND して旗だけ更新する（書き戻さない）。
pub fn test<'a, B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    match w {
        8 => test_w::<B, W8>(b, rm, d, src),
        16 => test_w::<B, W16>(b, rm, d, src),
        32 => test_w::<B, W32>(b, rm, d, src),
        _ => test_w::<B, W64>(b, rm, d, src),
    }
}

fn test_w<'a, B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    let x = rd_w::<B, W>(b, rm, d)?;
    let y = match src {
        Src::Reg(g) => grd_w::<B, W>(b, g, d),
        Src::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i))),
        Src::Ea(e) => rd_w::<B, W>(b, e, d)?,
    };
    let v = b.and::<W>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// `dst op= src`（E←G / E←imm / A←imm）。`imm` は既に値化した即値。
/// CMP は書き戻さない。
pub fn alu<'a, B: Backend>(
    b: &mut B,
    op: Alu,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    match w {
        8 => alu_w::<B, W8>(b, op, rm, d, src),
        16 => alu_w::<B, W16>(b, op, rm, d, src),
        32 => alu_w::<B, W32>(b, op, rm, d, src),
        _ => alu_w::<B, W64>(b, op, rm, d, src),
    }
}

/// 右被演算子：レジスタか即値か、もう一方の被演算子（r/m）。
pub enum Src<'a, V> {
    Reg(Gpr),
    Imm(u64),
    Ea(&'a Rm<V>),
}

fn alu_w<'a, B: Backend, W: Hw>(
    b: &mut B,
    op: Alu,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    let x = rd_w::<B, W>(b, rm, d)?;
    let y = match src {
        Src::Reg(g) => grd_w::<B, W>(b, g, d),
        Src::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i))),
        Src::Ea(e) => rd_w::<B, W>(b, e, d)?,
    };
    let (y2, c) = alu_carry::<B, W>(b, op, y);
    let v = alu_op::<B, W>(b, op, x, y2);
    if !d.nf {
        alu_flags::<B, W>(b, op, x, y, c, v);
    }
    if !matches!(op, Alu::Cmp) {
        wr_dst::<B, W>(b, rm, d, v)?;
    }
    Ok(())
}

pub(super) fn rd_w<B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Result<B::V<W>, B::Exit> {
    decode::rd::<B, W>(b, rm, d)
}

pub(super) fn wr_w<B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    v: B::V<W>,
) -> Result<(), B::Exit> {
    decode::wr::<B, W>(b, rm, d, v)
}

pub(super) fn grd_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, d: &MapDec) -> B::V<W> {
    W::get(b, g, d)
}

pub(super) fn gwr_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, d: &MapDec, v: B::V<W>) {
    W::put(b, g, d, v)
}

/// NDD/ZU 宛先への書き込み。幅にかかわらずレジスタ全体へ書く
/// （8/16 ビット形でも上位はゼロ拡張。APX の NDD は常に
/// zero-upper）。
pub(super) fn put_ndd<B: Backend, W: Hw>(b: &mut B, g: Gpr, v: B::V<W>) {
    let v64 = b.zext::<W, W64>(v);
    sem::write64(b, g, v64);
}

/// 宛先オペランドへの書き戻し。APX の NDD では vvvv レジスタへ
/// 書き、通常形は被演算子自身へ書く。
pub(super) fn wr_dst<B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    v: B::V<W>,
) -> Result<(), B::Exit> {
    if d.ndd {
        put_ndd::<B, W>(b, Gpr(d.vex_v), v);
        Ok(())
    } else {
        wr_w::<B, W>(b, rm, d, v)
    }
}

/// B の否定（真偽値は select/cmp で組み立てる）。
pub(super) fn bnot<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let n = b.select::<W32>(c, one, zero);
    b.cmp::<W32>(Cmp::Eq, n, zero)
}

/// B の和。
pub(super) fn bor<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let a = b.select::<W32>(x, one, zero);
    let c = b.select::<W32>(y, one, zero);
    let s = b.or::<W32>(a, c);
    b.cmp::<W32>(Cmp::Ne, s, zero)
}

/// B の積。
pub(super) fn band<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let a = b.select::<W32>(x, one, zero);
    let c = b.select::<W32>(y, one, zero);
    let s = b.and::<W32>(a, c);
    b.cmp::<W32>(Cmp::Ne, s, zero)
}

/// cc 番号（0-F）の条件値。
pub(super) fn cc<B: Backend>(b: &mut B, n: u8) -> B::B {
    match n {
        0x0 => read_of(b),
        0x1 => {
            let v = read_of(b);
            bnot(b, v)
        }
        0x2 => read_cf(b),
        0x3 => {
            let v = read_cf(b);
            bnot(b, v)
        }
        0x4 => read_zf(b),
        0x5 => {
            let v = read_zf(b);
            bnot(b, v)
        }
        0x6 => {
            let x = read_cf(b);
            let y = read_zf(b);
            bor(b, x, y)
        }
        0x7 => {
            let x = read_cf(b);
            let y = read_zf(b);
            let e = bor(b, x, y);
            bnot(b, e)
        }
        0x8 => read_sf(b),
        0x9 => {
            let v = read_sf(b);
            bnot(b, v)
        }
        0xA => read_pf(b),
        0xB => {
            let v = read_pf(b);
            bnot(b, v)
        }
        0xC => {
            let (sf, of) = (sf_num(b), of_num(b));
            b.cmp::<W32>(Cmp::Ne, sf, of)
        }
        0xD => {
            let (sf, of) = (sf_num(b), of_num(b));
            b.cmp::<W32>(Cmp::Eq, sf, of)
        }
        0xE => {
            let (sf, of) = (sf_num(b), of_num(b));
            let s_o = b.cmp::<W32>(Cmp::Ne, sf, of);
            let z = read_zf(b);
            bor(b, z, s_o)
        }
        _ => {
            let (sf, of) = (sf_num(b), of_num(b));
            let s_o = b.cmp::<W32>(Cmp::Eq, sf, of);
            let z = read_zf(b);
            let nz = bnot(b, z);
            band(b, nz, s_o)
        }
    }
}

fn sf_num<B: Backend>(b: &mut B) -> B::V<W32> {
    sem::sf_num(b)
}

fn of_num<B: Backend>(b: &mut B) -> B::V<W32> {
    sem::of_num(b)
}

/// CCMPscc/CTESTscc の source condition。1010/1011 は PF/NP ではなく
/// 常に真/偽になる。
fn cc_nci<B: Backend>(b: &mut B, n: u8) -> B::B {
    match n {
        0xA => bool_k(b, true),
        0xB => bool_k(b, false),
        _ => cc(b, n),
    }
}

/// NCI エンコードの dfv（物理 vvvv ビット）と scc（物理 V'/aaa ビット）。
/// `MapDec::vex_v` はレジスタ番号用に反転済みなので、ここでは元の
/// ペイロード値へ戻す。
fn nci_fields(d: &MapDec) -> (u8, u8) {
    let dfv = (!d.vex_v) & 0xF;
    let sc3 = (!((d.vex_v >> 4) & 1)) & 1;
    let scc = (sc3 << 3) | (d.evex_aaa & 7);
    (dfv, scc)
}

fn dfv_flags(dfv: u8) -> u32 {
    let cf = u32::from(dfv & 1);
    let zf = u32::from((dfv >> 1) & 1);
    let sf = u32::from((dfv >> 2) & 1);
    let of = u32::from((dfv >> 3) & 1);
    cf * FLAG_CF + zf * FLAG_ZF + sf * FLAG_SF + of * FLAG_OF + cf * FLAG_PF
}

/// 条件が真なら通常の CMP/TEST の旗、偽なら dfv の旗を選ぶ。
/// 被演算子は条件に関係なく先に読む（メモリは偽でも読み、フォールトする）。
fn nci_select_flags<B: Backend>(b: &mut B, old: B::V<W32>, cond: B::B, dfv: u8) {
    let new = b.get(eflags_ref());
    let ones = b.konst::<W32>(u32::MAX);
    let zero = b.konst::<W32>(0);
    let cm = b.select::<W32>(cond, ones, zero);
    let ncm = b.not::<W32>(cm);
    let mask = b.konst::<W32>(sem::FLAG_OSZPCA);
    let def = b.konst::<W32>(dfv_flags(dfv));
    let cm_mask = b.and::<W32>(cm, mask);
    let new_part = b.and::<W32>(new, cm_mask);
    let ncm_mask = b.and::<W32>(ncm, mask);
    let def_part = b.and::<W32>(def, ncm_mask);
    let nmask = b.not::<W32>(mask);
    let rest = b.and::<W32>(old, nmask);
    let chosen = b.or::<W32>(new_part, def_part);
    let merged = b.or::<W32>(chosen, rest);
    b.set(eflags_ref(), merged);
}

/// CCMPscc。条件が真なら CMP、偽なら dfv を旗へ写す。
pub fn ccmp<'a, B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    match w {
        8 => ccmp_w::<B, W8>(b, rm, d, src),
        16 => ccmp_w::<B, W16>(b, rm, d, src),
        32 => ccmp_w::<B, W32>(b, rm, d, src),
        _ => ccmp_w::<B, W64>(b, rm, d, src),
    }
}

fn ccmp_w<'a, B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    let (dfv, scc) = nci_fields(d);
    let cond = cc_nci(b, scc);
    let old = b.get(eflags_ref());
    let x = rd_w::<B, W>(b, rm, d)?;
    let y = match src {
        Src::Reg(g) => grd_w::<B, W>(b, g, d),
        Src::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i))),
        Src::Ea(e) => rd_w::<B, W>(b, e, d)?,
    };
    let v = b.sub::<W>(x, y);
    update_sub_flags(b, x, y, v);
    nci_select_flags(b, old, cond, dfv);
    Ok(())
}

/// CTESTscc。条件が真なら TEST、偽なら dfv を旗へ写す。
pub fn ctest<'a, B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    match w {
        8 => ctest_w::<B, W8>(b, rm, d, src),
        16 => ctest_w::<B, W16>(b, rm, d, src),
        32 => ctest_w::<B, W32>(b, rm, d, src),
        _ => ctest_w::<B, W64>(b, rm, d, src),
    }
}

fn ctest_w<'a, B: Backend, W: Hw>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    let (dfv, scc) = nci_fields(d);
    let cond = cc_nci(b, scc);
    let old = b.get(eflags_ref());
    let x = rd_w::<B, W>(b, rm, d)?;
    let y = match src {
        Src::Reg(g) => grd_w::<B, W>(b, g, d),
        Src::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i))),
        Src::Ea(e) => rd_w::<B, W>(b, e, d)?,
    };
    let v = b.and::<W>(x, y);
    update_logic_flags(b, v);
    nci_select_flags(b, old, cond, dfv);
    Ok(())
}

/// MOV/XCHG の E←G / G←E / E←imm。xchg は両方に書く。
pub fn mov_e<'a, B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Src<'a, B::V<W64>>,
) -> Flow<B> {
    match w {
        8 => {
            let v = match src {
                Src::Reg(g) => grd_w::<B, W8>(b, g, d),
                Src::Imm(i) => b.konst::<W8>(i as u8),
                Src::Ea(e) => rd_w::<B, W8>(b, e, d)?,
            };
            wr_w::<B, W8>(b, rm, d, v)
        }
        16 => {
            let v = match src {
                Src::Reg(g) => grd_w::<B, W16>(b, g, d),
                Src::Imm(i) => b.konst::<W16>(i as u16),
                Src::Ea(e) => rd_w::<B, W16>(b, e, d)?,
            };
            wr_w::<B, W16>(b, rm, d, v)
        }
        32 => {
            let v = match src {
                Src::Reg(g) => grd_w::<B, W32>(b, g, d),
                Src::Imm(i) => b.konst::<W32>(i as u32),
                Src::Ea(e) => rd_w::<B, W32>(b, e, d)?,
            };
            wr_w::<B, W32>(b, rm, d, v)
        }
        _ => {
            let v = match src {
                Src::Reg(g) => grd_w::<B, W64>(b, g, d),
                Src::Imm(i) => b.konst::<W64>(i),
                Src::Ea(e) => rd_w::<B, W64>(b, e, d)?,
            };
            wr_w::<B, W64>(b, rm, d, v)
        }
    }
}

/// MOV G←E。
pub fn mov_r<B: Backend>(b: &mut B, w: u8, dst: Gpr, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        8 => {
            let v = rd_w::<B, W8>(b, rm, d)?;
            let (r8, hi) = decode::reg8(d, dst);
            sem::write8(b, r8, hi, v);
            Ok(())
        }
        16 => {
            let v = rd_w::<B, W16>(b, rm, d)?;
            gwr_w::<B, W16>(b, dst, d, v);
            Ok(())
        }
        32 => {
            let v = rd_w::<B, W32>(b, rm, d)?;
            gwr_w::<B, W32>(b, dst, d, v);
            Ok(())
        }
        _ => {
            let v = rd_w::<B, W64>(b, rm, d)?;
            gwr_w::<B, W64>(b, dst, d, v);
            Ok(())
        }
    }
}

/// XCHG E,G。
pub fn xchg<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, d: &MapDec, g: Gpr) -> Flow<B> {
    match w {
        8 => {
            let a = rd_w::<B, W8>(b, rm, d)?;
            let c = grd_w::<B, W8>(b, g, d);
            wr_w::<B, W8>(b, rm, d, c)?;
            let (r8, hi) = decode::reg8(d, g);
            sem::write8(b, r8, hi, a);
            Ok(())
        }
        16 => {
            let a = rd_w::<B, W16>(b, rm, d)?;
            let c = grd_w::<B, W16>(b, g, d);
            wr_w::<B, W16>(b, rm, d, c)?;
            gwr_w::<B, W16>(b, g, d, a);
            Ok(())
        }
        32 => {
            let a = rd_w::<B, W32>(b, rm, d)?;
            let c = grd_w::<B, W32>(b, g, d);
            wr_w::<B, W32>(b, rm, d, c)?;
            gwr_w::<B, W32>(b, g, d, a);
            Ok(())
        }
        _ => {
            let a = rd_w::<B, W64>(b, rm, d)?;
            let c = grd_w::<B, W64>(b, g, d);
            wr_w::<B, W64>(b, rm, d, c)?;
            gwr_w::<B, W64>(b, g, d, a);
            Ok(())
        }
    }
}

/// MOVZX/MOVSX/MOVSXD G←E。src_w はソース幅（8/16/32）。
pub fn movzx<B: Backend>(
    b: &mut B,
    dst_w: u8,
    src_w: u8,
    dst: Gpr,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    signed: bool,
) -> Flow<B> {
    let v64: B::V<W64> = match (src_w, signed) {
        (8, false) => {
            let v = rd_w::<B, W8>(b, rm, d)?;
            b.zext::<W8, W64>(v)
        }
        (8, true) => {
            let v = rd_w::<B, W8>(b, rm, d)?;
            b.sext::<W8, W64>(v)
        }
        (16, false) => {
            let v = rd_w::<B, W16>(b, rm, d)?;
            b.zext::<W16, W64>(v)
        }
        (16, true) => {
            let v = rd_w::<B, W16>(b, rm, d)?;
            b.sext::<W16, W64>(v)
        }
        (_, false) => {
            let v = rd_w::<B, W32>(b, rm, d)?;
            b.zext::<W32, W64>(v)
        }
        (_, true) => {
            let v = rd_w::<B, W32>(b, rm, d)?;
            b.sext::<W32, W64>(v)
        }
    };
    match dst_w {
        16 => {
            let v: B::V<W16> = b.trunc::<W64, W16>(v64);
            gwr_w::<B, W16>(b, dst, d, v);
        }
        32 => {
            let v: B::V<W32> = b.trunc::<W64, W32>(v64);
            gwr_w::<B, W32>(b, dst, d, v);
        }
        _ => sem::write64(b, dst, v64),
    }
    Ok(())
}

/// LEA。実効アドレスをレジスタに入れる（メモリアクセスしない）。
/// `rm` の番地はセグメント基底込みなので、`seg` を差し戻してオフセットにする。
pub fn lea<B: Backend>(
    b: &mut B,
    w: u8,
    dst: Gpr,
    rm: &Rm<B::V<W64>>,
    asize: u8,
    seg: u64,
    d: &MapDec,
) -> Flow<B> {
    let Rm::Mem { a, .. } = rm else {
        return Ok(()); // #UD（mod=11）は呼び出し側で排除済み想定
    };
    let s = b.konst::<W64>(seg);
    let a = b.sub::<W64>(*a, s);
    match (w, asize) {
        (16, _) => {
            let v: B::V<W16> = b.trunc::<W64, W16>(a);
            gwr_w::<B, W16>(b, dst, d, v);
        }
        (32, _) => {
            let v: B::V<W32> = b.trunc::<W64, W32>(a);
            gwr_w::<B, W32>(b, dst, d, v);
        }
        (_, 64) => sem::write64(b, dst, a),
        _ => {
            let v: B::V<W32> = b.trunc::<W64, W32>(a);
            let v = b.zext::<W32, W64>(v);
            sem::write64(b, dst, v);
        }
    }
    Ok(())
}

/// INC/DEC。CF は保存される。
pub fn incdec<B: Backend>(b: &mut B, inc: bool, w: u8, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        8 => incdec_w::<B, W8>(b, inc, rm, d),
        16 => incdec_w::<B, W16>(b, inc, rm, d),
        32 => incdec_w::<B, W32>(b, inc, rm, d),
        _ => incdec_w::<B, W64>(b, inc, rm, d),
    }
}

fn incdec_w<B: Backend, W: Hw>(b: &mut B, inc: bool, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let cf_mask = b.konst::<W32>(sem::FLAG_CF);
    let all = b.get(eflags_ref());
    let saved = b.and::<W32>(all, cf_mask);
    let x = rd_w::<B, W>(b, rm, d)?;
    let one = b.konst::<W>(W::from_u128(1));
    let v = if inc {
        b.add::<W>(x, one)
    } else {
        b.sub::<W>(x, one)
    };
    wr_dst::<B, W>(b, rm, d, v)?;
    if d.nf {
        return Ok(());
    }
    if inc {
        update_add_flags(b, x, one, v);
    } else {
        update_sub_flags(b, x, one, v);
    }
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!sem::FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let merged = b.or::<W32>(cleared, saved);
    b.set(eflags_ref(), merged);
    Ok(())
}

/// NOT。旗は変えない。
pub fn not<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        8 => {
            let x = rd_w::<B, W8>(b, rm, d)?;
            {
                let v = b.not::<W8>(x);
                wr_dst::<B, W8>(b, rm, d, v)
            }
        }
        16 => {
            let x = rd_w::<B, W16>(b, rm, d)?;
            {
                let v = b.not::<W16>(x);
                wr_dst::<B, W16>(b, rm, d, v)
            }
        }
        32 => {
            let x = rd_w::<B, W32>(b, rm, d)?;
            {
                let v = b.not::<W32>(x);
                wr_dst::<B, W32>(b, rm, d, v)
            }
        }
        _ => {
            let x = rd_w::<B, W64>(b, rm, d)?;
            {
                let v = b.not::<W64>(x);
                wr_dst::<B, W64>(b, rm, d, v)
            }
        }
    }
}

/// NEG。CF は被演算子が 0 以外で立つ。
pub fn neg<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        8 => neg_w::<B, W8>(b, rm, d),
        16 => neg_w::<B, W16>(b, rm, d),
        32 => neg_w::<B, W32>(b, rm, d),
        _ => neg_w::<B, W64>(b, rm, d),
    }
}

fn neg_w<B: Backend, W: Hw>(b: &mut B, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let x = rd_w::<B, W>(b, rm, d)?;
    let z = b.konst::<W>(W::from_u128(0));
    let v = b.sub::<W>(z, x);
    wr_dst::<B, W>(b, rm, d, v)?;
    // NEG は 0-x の減算と同じ旗。CF は x!=0 のとき立つ（0 からの
    // 借りがちょうどその条件）。
    if !d.nf {
        update_sub_flags(b, z, x, v);
    }
    Ok(())
}

/// RAO-INT の AADD/AAND/AOR/AXOR。返り値とフラグ更新はない。
/// op は 0:add, 1:and, 2:or, 3:xor。
pub fn rao_op<B: Backend>(
    b: &mut B,
    op: u8,
    w: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg = decode::reg(d);
    let src64 = sem::read64(b, reg);
    if w == 64 {
        let x = rd_w::<B, W64>(b, ea, d)?;
        let y: B::V<W64> = src64;
        let r = match op {
            0 => b.add::<W64>(x, y),
            1 => b.and::<W64>(x, y),
            2 => b.or::<W64>(x, y),
            _ => b.xor::<W64>(x, y),
        };
        wr_w::<B, W64>(b, ea, d, r)
    } else {
        let x = rd_w::<B, W32>(b, ea, d)?;
        let y: B::V<W32> = b.trunc::<W64, W32>(src64);
        let r = match op {
            0 => b.add::<W32>(x, y),
            1 => b.and::<W32>(x, y),
            2 => b.or::<W32>(x, y),
            _ => b.xor::<W32>(x, y),
        };
        wr_w::<B, W32>(b, ea, d, r)
    }
}

/// CMPccXADD。old=mem として cmp old,r1 の旗を立て、cc 成立なら
/// mem=old+r2(vvvv)、r1=old とする。幅は 32 または 64。
pub fn cmpccxadd<B: Backend>(
    b: &mut B,
    ccnum: u8,
    w: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let r1g = decode::reg(d);
    let r1all = sem::read64(b, r1g);
    let r2all = sem::read64(b, Gpr(d.vex_v));
    if w == 64 {
        let old = rd_w::<B, W64>(b, ea, d)?;
        let r1: B::V<W64> = r1all;
        let diff = b.sub::<W64>(old, r1);
        sem::update_sub_flags(b, old, r1, diff);
        let r2: B::V<W64> = r2all;
        let sum = b.add::<W64>(old, r2);
        let take = cc(b, ccnum);
        let out = b.select::<W64>(take, sum, old);
        wr_w::<B, W64>(b, ea, d, out)?;
        sem::write64(b, r1g, old);
    } else {
        let old = rd_w::<B, W32>(b, ea, d)?;
        let r1: B::V<W32> = b.trunc::<W64, W32>(r1all);
        let diff = b.sub::<W32>(old, r1);
        sem::update_sub_flags(b, old, r1, diff);
        let r2: B::V<W32> = b.trunc::<W64, W32>(r2all);
        let sum = b.add::<W32>(old, r2);
        let take = cc(b, ccnum);
        let out = b.select::<W32>(take, sum, old);
        wr_w::<B, W32>(b, ea, d, out)?;
        let z = b.zext::<W32, W64>(old);
        sem::write64(b, r1g, z);
    }
    Ok(())
}

/// 幅 w の被演算子を 64 ビット値として読む。
pub(super) fn rd_any<B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Result<B::V<W64>, B::Exit> {
    match w {
        16 => {
            let v = rd_w::<B, W16>(b, rm, d)?;
            Ok(b.zext::<W16, W64>(v))
        }
        64 => rd_w::<B, W64>(b, rm, d),
        _ => {
            let v = rd_w::<B, W32>(b, rm, d)?;
            Ok(b.zext::<W32, W64>(v))
        }
    }
}

/// SETcc r/m8。
pub fn setcc<B: Backend>(b: &mut B, n: u8, rm: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let take = cc(b, n);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    // APX ZU ではレジスタ宛先の上位をゼロにする。vvvv は使わず、
    // ND ビットが ZU の選択子。メモリ宛先は byte 書きのまま。
    if d.ndd
        && let Rm::Reg(g) = rm
    {
        put_ndd::<B, W8>(b, *g, v);
        return Ok(());
    }
    wr_w::<B, W8>(b, rm, d, v)
}

/// APX の CMOVcc/CFCMOVcc。NDD 形は `ndd = cc ? r/m : reg`。
/// NF は新宛先ではなくフォールト抑制・条件付きストアの選択子。
fn cmov_apx<B: Backend>(
    b: &mut B,
    n: u8,
    w: u8,
    dst: Gpr,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    match w {
        16 => cmov_apx_w::<B, W16>(b, n, dst, rm, d),
        32 => cmov_apx_w::<B, W32>(b, n, dst, rm, d),
        _ => cmov_apx_w::<B, W64>(b, n, dst, rm, d),
    }
}

fn cmov_apx_w<B: Backend, W: Hw>(
    b: &mut B,
    n: u8,
    dst: Gpr,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    let take = cc(b, n);
    if d.ndd {
        let ndd = Gpr(d.vex_v);
        let src1 = grd_w::<B, W>(b, dst, d);
        if d.nf {
            // CFCMOV ndd,reg,r/m。偽では reg を返し、メモリは読まない。
            return b.if_then_else(
                take,
                |b| {
                    let v = rd_w::<B, W>(b, rm, d)?;
                    put_ndd::<B, W>(b, ndd, v);
                    Ok(())
                },
                |b| {
                    // CFCMOV の偽側で r/m がメモリのときは reg
                    // ソースを全幅コピーする。レジスタ直形では通常
                    // どおり結果幅へゼロ拡張する（SDE 10.13 との
                    // 差分で確認した非対称）。
                    if matches!(rm, Rm::Mem { .. }) {
                        let v = sem::read64(b, dst);
                        sem::write64(b, ndd, v);
                    } else {
                        put_ndd::<B, W>(b, ndd, src1);
                    }
                    Ok(())
                },
            );
        }
        // NDD CMOV。メモリは条件が偽でも読む。
        let src2 = rd_w::<B, W>(b, rm, d)?;
        let v = b.select::<W>(take, src2, src1);
        put_ndd::<B, W>(b, ndd, v);
        return Ok(());
    }
    if !d.nf {
        // CFCMOV reg,r/m。真なら r/m、偽なら 0。メモリは真のときだけ読む。
        return b.if_then_else(
            take,
            |b| {
                let v = rd_w::<B, W>(b, rm, d)?;
                put_ndd::<B, W>(b, dst, v);
                Ok(())
            },
            |b| {
                let z = b.konst::<W>(W::from_u128(0));
                put_ndd::<B, W>(b, dst, z);
                Ok(())
            },
        );
    }
    // CFCMOV r/m,reg（条件付きストア）。真なら r/m へ reg を書き、
    // 偽ではレジスタ宛先を 0 にし、メモリ宛先は触れない。
    let src = grd_w::<B, W>(b, dst, d);
    b.if_then_else(
        take,
        |b| match rm {
            Rm::Reg(g) => {
                put_ndd::<B, W>(b, *g, src);
                Ok(())
            }
            Rm::Mem { .. } => wr_w::<B, W>(b, rm, d, src),
        },
        |b| {
            if let Rm::Reg(g) = rm {
                let z = b.konst::<W>(W::from_u128(0));
                put_ndd::<B, W>(b, *g, z);
            }
            Ok(())
        },
    )
}

/// CMOVcc G,E（取らなければ何もしない）。
pub fn cmov<B: Backend>(
    b: &mut B,
    n: u8,
    w: u8,
    dst: Gpr,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    if d.evex && d.vex_map == 4 {
        return cmov_apx(b, n, w, dst, rm, d);
    }
    let take = cc(b, n);
    match w {
        16 => {
            let v = rd_w::<B, W16>(b, rm, d)?;
            let cur = grd_w::<B, W16>(b, dst, d);
            let sv = b.select::<W16>(take, v, cur);
            gwr_w::<B, W16>(b, dst, d, sv);
        }
        32 => {
            let v = rd_w::<B, W32>(b, rm, d)?;
            let cur = grd_w::<B, W32>(b, dst, d);
            let sv = b.select::<W32>(take, v, cur);
            gwr_w::<B, W32>(b, dst, d, sv);
        }
        _ => {
            let v = rd_w::<B, W64>(b, rm, d)?;
            let cur = grd_w::<B, W64>(b, dst, d);
            let sv = b.select::<W64>(take, v, cur);
            sem::write64(b, dst, sv);
        }
    }
    Ok(())
}

/// BSWAP。
pub fn bswap<B: Backend>(b: &mut B, w: u8, g: Gpr) -> Flow<B> {
    if w == 64 {
        return sem::bswap_r64(b, g);
    }
    if w == 32 {
        return sem::bswap_r32(b, g);
    }
    Ok(())
}

/// CBW/CWDE/CDQE（98）：AL→AX / AX→EAX / EAX→RAX の符号拡張。
/// ソースはターゲット幅の半分。
pub fn cwde<B: Backend>(b: &mut B, w: u8, d: &MapDec) -> Flow<B> {
    match w {
        16 => {
            let al = sem::read8(b, Gpr(0), false);
            let v = b.sext::<W8, W16>(al);
            gwr_w::<B, W16>(b, Gpr(0), d, v);
        }
        32 => {
            let ax = grd_w::<B, W16>(b, Gpr(0), d);
            let v = b.sext::<W16, W32>(ax);
            gwr_w::<B, W32>(b, Gpr(0), d, v);
        }
        _ => {
            let eax = grd_w::<B, W32>(b, Gpr(0), d);
            let v = b.sext::<W32, W64>(eax);
            sem::write64(b, Gpr(0), v);
        }
    }
    Ok(())
}

/// CDQ 系（99）：AX→DX:AX / EAX→EDX:EAX / RAX→RDX:RAX。
pub fn cdq<B: Backend>(b: &mut B, w: u8) -> Flow<B> {
    match w {
        16 => {
            let ax = {
                let v: B::V<W32> = b.get(Gpr(0).state());
                b.trunc::<W32, W16>(v)
            };
            let neg = {
                let s = b.konst::<W16>(15);
                b.shr_a::<W16>(ax, s)
            };
            let cur: B::V<W32> = b.get(Gpr(2).state());
            let mask = b.konst::<W32>(0xffff_0000);
            let kept = b.and::<W32>(cur, mask);
            let v32 = b.zext::<W16, W32>(neg);
            let merged = b.or::<W32>(kept, v32);
            b.set(Gpr(2).state(), merged);
        }
        32 => {
            let ax: B::V<W32> = b.get(Gpr(0).state());
            let s = b.konst::<W32>(31);
            let v = b.shr_a::<W32>(ax, s);
            b.set(Gpr(2).state(), v);
            sem::clear_hi(b, Gpr(2));
        }
        _ => {
            let ax = sem::read64(b, Gpr(0));
            let s = b.konst::<W64>(63);
            let v = b.shr_a::<W64>(ax, s);
            sem::write64(b, Gpr(2), v);
        }
    }
    Ok(())
}

/// SAHF：AH を旗の低8ビット（SF/ZF/AF/PF/CF）に入れる。
pub fn sahf<B: Backend>(b: &mut B) -> Flow<B> {
    let ah = sem::read8(b, Gpr(0), true);
    let mask = b.konst::<W8>(0xd5); // SF|ZF|AF|PF|CF
    let bits = b.and::<W8>(ah, mask);
    let f = b.get(eflags_ref());
    let kmask = b.konst::<W32>(!0xffu32);
    let keep = b.and::<W32>(f, kmask);
    let low = b.zext::<W8, W32>(bits);
    let two = b.konst::<W32>(0x2);
    let fixed = b.or::<W32>(low, two);
    let merged = b.or::<W32>(keep, fixed);
    b.set(eflags_ref(), merged);
    Ok(())
}

/// LAHF：SF/ZF/AF/PF/CF と低8ビットの固定値を AH に入れる。
pub fn lahf<B: Backend>(b: &mut B) -> Flow<B> {
    let f = b.get(eflags_ref());
    let mask = b.konst::<W32>(0xd5);
    let low = b.and::<W32>(f, mask);
    let two = b.konst::<W32>(0x2);
    let fixed = b.or::<W32>(low, two);
    let v = b.trunc::<W32, W8>(fixed);
    sem::write8(b, Gpr(0), true, v);
    Ok(())
}

/// フラグ操作（CLC/STC/CMC/CLD/STD）。
pub fn flagop<B: Backend>(b: &mut B, bit: u32, op: u8) -> Flow<B> {
    let f = b.get(eflags_ref());
    let m = b.konst::<W32>(bit);
    let nm = b.not::<W32>(m);
    let v = match op {
        0 => b.and::<W32>(f, nm), // clear
        1 => b.or::<W32>(f, m),   // set
        _ => b.xor::<W32>(f, m),  // complement
    };
    b.set(eflags_ref(), v);
    Ok(())
}

/// NOP。
pub fn nop<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// 無効命令例外（#UD）。ユーザーモードでは OS パーソナリティが
/// シグナルへ変換する退出として表す。
pub fn undefined<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code: 0x06,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    }))
}

/// UD2 / HLT 等のトラップ（ユーザーモードは #UD/#GP）。
pub fn trap<B: Backend>(b: &mut B, eip: u32, code: u64) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    }))
}

/// INT n（OS パーソナリティが処理する退出）。
pub fn int_n<B: Backend>(b: &mut B, eip: u32, n: u8) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: u64::from(n),
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    }))
}

fn cmpxchg_w<B: Backend, W: Hw>(b: &mut B, ea: &Rm<B::V<W64>>, d: &MapDec, src: Gpr) -> Flow<B> {
    let t = rd_w::<B, W>(b, ea, d)?;
    let acc = W::get(b, Gpr(0), d);
    let v = b.sub::<W>(acc, t);
    update_sub_flags(b, acc, t, v);
    let zero = b.konst::<W>(W::from_u128(0));
    let eq = b.cmp::<W>(Cmp::Eq, v, zero);
    // 等価時は宛先のみ、非等価時はアキュムレータのみ書く。等価時に
    // acc を「同じ値」で書き戻すと 32 ビット形が上位を消してしまう。
    let sv = W::get(b, src, d);
    b.if_then_else(
        eq,
        |b| wr_w::<B, W>(b, ea, d, sv),
        |b| {
            W::put(b, Gpr(0), d, t);
            Ok(())
        },
    )?;
    Ok(())
}

/// CMPXCHG r/m, r（AL/AX/EAX/RAX と比較）。
pub fn cmpxchg<B: Backend>(b: &mut B, w: u8, ea: &Rm<B::V<W64>>, d: &MapDec, src: Gpr) -> Flow<B> {
    match w {
        8 => cmpxchg_w::<B, W8>(b, ea, d, src),
        16 => cmpxchg_w::<B, W16>(b, ea, d, src),
        64 => cmpxchg_w::<B, W64>(b, ea, d, src),
        _ => cmpxchg_w::<B, W32>(b, ea, d, src),
    }
}

fn xadd_w<B: Backend, W: Hw>(b: &mut B, ea: &Rm<B::V<W64>>, d: &MapDec, src: Gpr) -> Flow<B> {
    let t = rd_w::<B, W>(b, ea, d)?;
    let s = W::get(b, src, d);
    let v = b.add::<W>(t, s);
    update_add_flags(b, t, s, v);
    // dst と src が同じレジスタでは被演算子への書き戻しを
    // しない（xadd r,r は r=2*r で確定する）。
    let same = matches!(ea, Rm::Reg(g) if *g == src);
    wr_w::<B, W>(b, ea, d, v)?;
    if !same {
        W::put(b, src, d, t);
    }
    Ok(())
}

/// XADD r/m, r（交換しつつ加算）。
pub fn xadd<B: Backend>(b: &mut B, w: u8, ea: &Rm<B::V<W64>>, d: &MapDec, src: Gpr) -> Flow<B> {
    match w {
        8 => xadd_w::<B, W8>(b, ea, d, src),
        16 => xadd_w::<B, W16>(b, ea, d, src),
        64 => xadd_w::<B, W64>(b, ea, d, src),
        _ => xadd_w::<B, W32>(b, ea, d, src),
    }
}

/// ADCX/ADOX r, r/m。`of` が真なら ADOX（OF を桁上げ入力・出力に
/// 使う）、偽なら ADCX（CF）。結果は dst = dst + src + carry。
/// 更新するのは対応する旗だけで、他のフラグは保つ。
fn adcx_w<B: Backend, W: Hw, W2: Width>(
    b: &mut B,
    of: bool,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    let src = rd_w::<B, W>(b, ea, d)?;
    let dst = W::get(b, g, d);
    let c = if of { read_of(b) } else { read_cf(b) };
    let zero = b.konst::<W>(W::from_u128(0));
    let one = b.konst::<W>(W::from_u128(1));
    let cin = b.select::<W>(c, one, zero);
    let d2 = b.zext::<W, W2>(dst);
    let s2 = b.zext::<W, W2>(src);
    let c2 = b.zext::<W, W2>(cin);
    let t = b.add::<W2>(d2, s2);
    let t = b.add::<W2>(t, c2);
    let v: B::V<W> = b.trunc::<W2, W>(t);
    let top = b.konst::<W2>(W2::from_u128(1u128 << W::BITS));
    let co = b.and::<W2>(t, top);
    let zero2 = b.konst::<W2>(W2::from_u128(0));
    let cout = b.cmp::<W2>(Cmp::Ne, co, zero2);
    W::put(b, g, d, v);
    let bit = if of { sem::FLAG_OF } else { sem::FLAG_CF };
    let old: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!bit);
    let f = b.and::<W32>(old, mask);
    let nv = pick(b, cout, bit);
    let f = b.or::<W32>(f, nv);
    b.set(eflags_ref(), f);
    Ok(())
}

/// ADCX/ADOX r, r/m。
pub fn adcx<B: Backend>(
    b: &mut B,
    w: u8,
    of: bool,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    match w {
        16 => adcx_w::<B, W16, W32>(b, of, g, ea, d),
        64 => adcx_w::<B, W64, W128>(b, of, g, ea, d),
        _ => adcx_w::<B, W32, W64>(b, of, g, ea, d),
    }
}

/// MOV AL/eAX, [moffs]（A0/A1）。
pub fn mov_moffs_ld<B: Backend>(
    b: &mut B,
    w: u8,
    moffs: u64,
    seg: u64,
    seg_ss: bool,
    d: &MapDec,
    real16: bool,
) -> Flow<B> {
    let mraw = b.konst::<W64>(moffs & asize_mask(d.asize));
    let sg = b.konst::<W64>(seg);
    let addr = b.add::<W64>(mraw, sg);
    let sf = seg | if seg_ss { decode::WSEG_SS } else { 0 };
    let wseg = if real16 {
        match d.asize {
            16 => Some((sf, mraw)),
            32 => Some((sf | decode::WSEG_32, mraw)),
            _ => None,
        }
    } else {
        None
    };
    match w {
        8 => {
            let v: B::V<W8> = decode::mem_load(b, addr, wseg)?;
            W8::put(b, Gpr(0), d, v);
        }
        16 => {
            let v: B::V<W16> = decode::mem_load(b, addr, wseg)?;
            W16::put(b, Gpr(0), d, v);
        }
        64 => {
            let v: B::V<W64> = decode::mem_load(b, addr, wseg)?;
            W64::put(b, Gpr(0), d, v);
        }
        _ => {
            let v: B::V<W32> = decode::mem_load(b, addr, wseg)?;
            W32::put(b, Gpr(0), d, v);
        }
    }
    Ok(())
}

/// MOV [moffs], AL/eAX（A2/A3）。
pub fn mov_moffs_st<B: Backend>(
    b: &mut B,
    w: u8,
    moffs: u64,
    seg: u64,
    seg_ss: bool,
    d: &MapDec,
    real16: bool,
) -> Flow<B> {
    let mraw = b.konst::<W64>(moffs & asize_mask(d.asize));
    let sg = b.konst::<W64>(seg);
    let addr = b.add::<W64>(mraw, sg);
    let sf = seg | if seg_ss { decode::WSEG_SS } else { 0 };
    let wseg = if real16 {
        match d.asize {
            16 => Some((sf, mraw)),
            32 => Some((sf | decode::WSEG_32, mraw)),
            _ => None,
        }
    } else {
        None
    };
    match w {
        8 => {
            let v = W8::get(b, Gpr(0), d);
            decode::mem_store(b, addr, wseg, v)?;
        }
        16 => {
            let v = W16::get(b, Gpr(0), d);
            decode::mem_store(b, addr, wseg, v)?;
        }
        64 => {
            let v = W64::get(b, Gpr(0), d);
            decode::mem_store(b, addr, wseg, v)?;
        }
        _ => {
            let v = W32::get(b, Gpr(0), d);
            decode::mem_store(b, addr, wseg, v)?;
        }
    }
    Ok(())
}

/// `bits` 幅（16/32/64）のバイト順反転。
fn bswap_bits<B: Backend>(b: &mut B, v: B::V<W64>, bits: u32) -> B::V<W64> {
    let n = bits / 8;
    let mut acc = b.konst::<W64>(0);
    for i in 0..n {
        let sh = b.konst::<W64>(u64::from(i * 8));
        let kff = b.konst::<W64>(0xFF);
        let shv = b.shr_l::<W64>(v, sh);
        let byte = b.and::<W64>(shv, kff);
        let to = b.konst::<W64>(u64::from((n - 1 - i) * 8));
        let placed = b.shl::<W64>(byte, to);
        acc = b.or::<W64>(acc, placed);
    }
    acc
}

/// MOVBE load。`w` ビットのメモリを読み、バイト順を反転して GPR に書く。
pub fn movbe_ld<B: Backend>(b: &mut B, w: u8, reg: Gpr, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let v: B::V<W64> = match w {
        16 => {
            let x: B::V<W16> = decode::rd16(b, ea)?;
            b.zext::<W16, W64>(x)
        }
        64 => decode::rd64(b, ea)?,
        _ => {
            let x: B::V<W32> = decode::rd32(b, ea)?;
            b.zext::<W32, W64>(x)
        }
    };
    let r = bswap_bits(b, v, u32::from(w));
    match w {
        64 => sem::write64(b, reg, r),
        16 => {
            let r16: B::V<W16> = b.trunc::<W64, W16>(r);
            gwr_w::<B, W16>(b, reg, d, r16);
        }
        _ => {
            let r32: B::V<W32> = b.trunc::<W64, W32>(r);
            gwr_w::<B, W32>(b, reg, d, r32);
        }
    }
    Ok(())
}

/// MOVBE store。GPR の `w` ビットをバイト順反転してメモリに書く。
pub fn movbe_st<B: Backend>(b: &mut B, w: u8, reg: Gpr, d: &MapDec, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let v: B::V<W64> = match w {
        16 => {
            let x: B::V<W16> = grd_w::<B, W16>(b, reg, d);
            b.zext::<W16, W64>(x)
        }
        64 => grd_w::<B, W64>(b, reg, d),
        _ => {
            let x: B::V<W32> = grd_w::<B, W32>(b, reg, d);
            b.zext::<W32, W64>(x)
        }
    };
    let r = bswap_bits(b, v, u32::from(w));
    match w {
        16 => {
            let r16: B::V<W16> = b.trunc::<W64, W16>(r);
            decode::wr16(b, ea, r16)
        }
        64 => {
            let r64: B::V<W64> = r;
            decode::wr64(b, ea, r64)
        }
        _ => {
            let r32: B::V<W32> = b.trunc::<W64, W32>(r);
            decode::wr32(b, ea, r32)
        }
    }
}

/// CMPXCHG8B/CMPXCHG16B。EDX:EAX（または RDX:RAX）とメモリを比較し、
/// 等しければ ECX:EBX（RCX:RBX）を書き込み、違えばメモリ値を
/// EDX:EAX（RDX:RAX）へ読む。ZF に結果を書く。
pub fn cmpxchg_m<B: Backend>(
    b: &mut B,
    wide: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let Rm::Mem { a, .. } = ea else {
        return Ok(());
    };
    let a = *a;
    if wide {
        // 128 ビット形（REX.W）。RDX:RAX を期待値、RCX:RBX を新値。
        let acc_lo = sem::read64(b, Gpr(0));
        let acc_hi = sem::read64(b, Gpr(2));
        let new_lo = sem::read64(b, Gpr(3));
        let new_hi = sem::read64(b, Gpr(1));
        let old = b.load::<W128>(a, sem::DATA_READ)?;
        let acc = cat64(b, acc_lo, acc_hi);
        let new = cat64(b, new_lo, new_hi);
        let eq = b.cmp::<W128>(Cmp::Eq, old, acc);
        let to_mem = b.select::<W128>(eq, new, old);
        b.store::<W128>(a, to_mem, sem::DATA_WRITE)?;
        let old_lo = lane128(b, old, 0, 64);
        let old_hi = lane128(b, old, 64, 64);
        let olo: B::V<W64> = b.trunc::<W128, W64>(old_lo);
        let ohi: B::V<W64> = b.trunc::<W128, W64>(old_hi);
        let r_lo = b.select::<W64>(eq, acc_lo, olo);
        let r_hi = b.select::<W64>(eq, acc_hi, ohi);
        sem::write64(b, Gpr(0), r_lo);
        sem::write64(b, Gpr(2), r_hi);
        set_zf(b, eq);
    } else {
        let acc_lo: B::V<W32> = b.get(sem::Gpr(0).state());
        let acc_hi: B::V<W32> = b.get(sem::Gpr(2).state());
        let new_lo: B::V<W32> = b.get(sem::Gpr(3).state());
        let new_hi: B::V<W32> = b.get(sem::Gpr(1).state());
        let old = b.load::<W64>(a, sem::DATA_READ)?;
        let acc = cat32(b, acc_lo, acc_hi);
        let new = cat32(b, new_lo, new_hi);
        let eq = b.cmp::<W64>(Cmp::Eq, old, acc);
        let to_mem = b.select::<W64>(eq, new, old);
        b.store::<W64>(a, to_mem, sem::DATA_WRITE)?;
        let olo: B::V<W32> = b.trunc::<W64, W32>(old);
        let __h18 = b.konst::<W64>(32);
        let ohi64 = b.shr_l::<W64>(old, __h18);
        let ohi: B::V<W32> = b.trunc::<W64, W32>(ohi64);
        let r_lo = b.select::<W32>(eq, acc_lo, olo);
        let r_hi = b.select::<W32>(eq, acc_hi, ohi);
        gwr_w::<B, W32>(b, Gpr(0), d, r_lo);
        gwr_w::<B, W32>(b, Gpr(2), d, r_hi);
        set_zf(b, eq);
    }
    Ok(())
}
