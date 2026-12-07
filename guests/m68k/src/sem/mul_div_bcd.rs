// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k の乗除算（16/32/64 ビット）と BCD 演算命令である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W8, W16, W32, W64};

use super::super::ea;
use super::state::{
    D, bnot, bsel, ccr_ref, ext_bit, ext_reg, get_dx, if_then, illegal, read_ea, set_nzvc, sr_bit,
    write_ea, x_flag,
};

#[derive(Clone, Copy)]
pub(super) enum MulDiv {
    Mulu,
    Muls,
    Divu,
    Divs,
}

/// C11: 乗除算。source EA は data アドレッシング（An 直は illegal）。
/// divu は Dn.l ÷ ea.w → 商:下位 word・剰余:上位 word。商が 16 ビットに
/// 収まらなければ V=1 で Dn は変わらない。divs は符号付き同様。
/// 0 除算は例外ベクタ 5。N/Z は商に対して、V/C は演算規約どおり。
// Ref: SPEC-M68K-PRM (Rev 1) §MULU/MULS/DIVU/DIVS.
pub(super) fn muldiv<B: Backend>(b: &mut B, w: u64, pc: u64, kind: MulDiv) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 || (emode == 7 && ereg >= 5) {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, 2, pc + 2)?;
    let v = read_ea(b, &e, 2)?;
    let dn = ea::dest_reg(w);
    let d = b.get(D(dn).state());
    match kind {
        MulDiv::Mulu | MulDiv::Muls => {
            let p = match kind {
                MulDiv::Mulu => {
                    let mk = b.konst::<W32>(0xFFFF);
                    let dl = b.and(d, mk);
                    b.mul(dl, v)
                }
                _ => {
                    let d16 = b.trunc::<W32, W16>(d);
                    let v16 = b.trunc::<W32, W16>(v);
                    let ds = b.sext::<W16, W32>(d16);
                    let vs = b.sext::<W16, W32>(v16);
                    b.mul(ds, vs)
                }
            };
            b.set(D(dn).state(), p);
            set_nzvc(b, p, 4);
            Ok(())
        }
        MulDiv::Divu | MulDiv::Divs => {
            let z = b.konst::<W32>(0);
            let is0 = b.cmp(Cmp::Eq, v, z);
            b.if_then_else(
                is0,
                |bb| {
                    Err(bb.raise(GuestException {
                        kind: ExceptionKind::Trap,
                        // m68k 例外ベクタ 5（ゼロ除算）。
                        code: 5,
                        addr: None,
                        in_delay_slot: false,
                    }))
                },
                |bb| div_core(bb, d, v, dn, matches!(kind, MulDiv::Divs)),
            )
        }
    }
}

/// 除算本体（除数 0 以外）。商の範囲外なら V=1 で Dn を変えない。
fn div_core<B: Backend>(b: &mut B, d: B::V<W32>, v: B::V<W32>, dn: u8, signed: bool) -> Flow<B> {
    let (q, r) = if signed {
        let vs = {
            let v16 = b.trunc::<W32, W16>(v);
            b.sext::<W16, W32>(v16)
        };
        (b.sdiv(d, vs), b.srem(d, vs))
    } else {
        (b.udiv(d, v), b.urem(d, v))
    };
    // 商が符号付き/符号なし16ビットに収まるか。
    let ovf = if signed {
        let off = b.konst::<W32>(32768);
        let adj = b.add(q, off);
        let lim = b.konst::<W32>(65535);
        b.cmp(Cmp::GtU, adj, lim)
    } else {
        let lim = b.konst::<W32>(0xFFFF);
        b.cmp(Cmp::GtU, q, lim)
    };
    b.if_then_else(
        ovf,
        |bb| {
            // 68000 のオーバーフロー規約: V=1, N=1, Z=0, C=0
            // （Dn は変わらない）。
            let ccr = bb.get(ccr_ref());
            let km = bb.konst::<W8>((1 << sr_bit::X) | 0xE0);
            let keep = bb.and(ccr, km);
            let nv = bb.konst::<W8>((1 << sr_bit::N) | (1 << sr_bit::V));
            let out = bb.or(keep, nv);
            bb.set(ccr_ref(), out);
            Ok(())
        },
        |bb| {
            let sh = bb.konst::<W32>(16);
            let rs = bb.shl(r, sh);
            let qm = bb.konst::<W32>(0xFFFF);
            let ql = bb.and(q, qm);
            let res = bb.or(rs, ql);
            bb.set(D(dn).state(), res);
            set_nzvc(bb, ql, 2);
            Ok(())
        },
    )
}

fn bcd_flags<B: Backend>(b: &mut B, res8: B::V<W32>, c: B::B, v: B::B) {
    let ccr = b.get(ccr_ref());
    // 上位予約のみ保持（X も十進キャリーで上書き）。
    let km = b.konst::<W8>(0xE0);
    let keep = b.and(ccr, km);
    let msb = b.konst::<W32>(0x80);
    let np = b.and(res8, msb);
    let z32 = b.konst::<W32>(0);
    let is_n = b.cmp(Cmp::Ne, np, z32);
    let is_z = b.cmp(Cmp::Eq, res8, z32);
    let z8 = b.konst::<W8>(0);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let xck = b.konst::<W8>((1 << sr_bit::X) | (1 << sr_bit::C));
    // Z は「旧 Z && 結果==0」の累積。値域で AND する。
    let zsel = b.select(is_z, zk, z8);
    let old_z = {
        let zmk = b.konst::<W8>(1 << sr_bit::Z);
        b.and(ccr, zmk)
    };
    let new_z = b.and(old_z, zsel);
    let n8 = b.select(is_n, nk, z8);
    let v8 = b.select(v, vk, z8);
    let xc8 = b.select(c, xck, z8);
    let nz = b.or(n8, new_z);
    let vx = b.or(v8, xc8);
    let fl = b.or(nz, vx);
    let out = b.or(keep, fl);
    b.set(ccr_ref(), out);
}

/// C12: abcd/sbcd のレジスタ形。byte 演算、Dn の上位は保持。
// Ref: SPEC-M68K-PRM (Rev 1) §ABCD/SBCD.
pub(super) fn bcd_reg<B: Backend>(b: &mut B, w: u64, add: bool) -> Flow<B> {
    let dn = ea::dest_reg(w);
    let rn = ea::ea_reg(w);
    let src = {
        let v = b.get(D(rn).state());
        let m = b.konst::<W32>(0xFF);
        b.and(v, m)
    };
    let dst_full = b.get(D(dn).state());
    let dst = {
        let m = b.konst::<W32>(0xFF);
        b.and(dst_full, m)
    };
    let x = x_flag(b);
    let (res8, c, v) = if add {
        bcd_add(b, src, dst, x)
    } else {
        bcd_sub(b, dst, src, x)
    };
    let km = b.konst::<W32>(0xFFFF_FF00);
    let hi = b.and(dst_full, km);
    let nv = b.or(hi, res8);
    b.set(D(dn).state(), nv);
    bcd_flags(b, res8, c, v);
    Ok(())
}

/// C12: abcd/sbcd のメモリ形 -(Ay),-(Ax)。
/// Ay==Ax のとき評価順で2回デクリメントされる。
pub(super) fn bcd_mem<B: Backend>(b: &mut B, w: u64, pc: u64, add: bool) -> Flow<B> {
    let ax = ea::dest_reg(w);
    let ay = ea::ea_reg(w);
    let (se, _n1) = ea::eval(b, 4, ay, 1, pc + 2)?;
    let src = read_ea(b, &se, 1)?;
    let (de, _n2) = ea::eval(b, 4, ax, 1, pc + 2)?;
    let dst = read_ea(b, &de, 1)?;
    let x = x_flag(b);
    let (res8, c, v) = if add {
        bcd_add(b, src, dst, x)
    } else {
        bcd_sub(b, dst, src, x)
    };
    write_ea(b, &de, 1, res8)?;
    bcd_flags(b, res8, c, v);
    Ok(())
}

/// BCD 加算: src+dst+x の10進補正。戻り値は (結果 byte, キャリー, オーバーフロー)。
/// TODO(cpu-models): V の算出式は 68000 固有。68020+ では Param で切り替える。
/// 補正規則は SST (実機) で検証済み:
///   lo>9 → lo+=6、res>0x9F → +0x60 かつ C/X=1、V=(res & ~raw) & 0x80。
fn bcd_add<B: Backend>(
    b: &mut B,
    src: B::V<W32>,
    dst: B::V<W32>,
    x: B::V<W32>,
) -> (B::V<W32>, B::B, B::B) {
    let lm = b.konst::<W32>(0x0F);
    let sl = b.and(src, lm);
    let dl = b.and(dst, lm);
    let slx = b.add(sl, x);
    let lo = b.add(slx, dl);
    let nine = b.konst::<W32>(9);
    let lgt = b.cmp(Cmp::GtU, lo, nine);
    let six = b.konst::<W32>(6);
    let z = b.konst::<W32>(0);
    let adj = b.select(lgt, six, z);
    let lo2 = b.add(lo, adj);
    let hm = b.konst::<W32>(0xF0);
    let sh = b.and(src, hm);
    let dh = b.and(dst, hm);
    let t = b.add(sh, dh);
    let res = b.add(t, lo2);
    let n9f = b.konst::<W32>(0x9F);
    let c = b.cmp(Cmp::GtU, res, n9f);
    let c60 = b.konst::<W32>(0x60);
    let adj2 = b.select(c, c60, z);
    let res2 = b.add(res, adj2);
    let mm = b.konst::<W32>(0xFF);
    let res8 = b.and(res2, mm);
    // V = 補正後の bit7 が生和の bit7 と異なって立つ: res & ~raw & 0x80。
    let sx = b.add(src, x);
    let raw = {
        let t = b.add(sx, dst);
        b.and(t, mm)
    };
    let nraw = b.not(raw);
    let t2 = b.and(res8, nraw);
    let mk = b.konst::<W32>(0x80);
    let msb = b.and(t2, mk);
    let v = b.cmp(Cmp::Ne, msb, z);
    (res8, c, v)
}

/// BCD 減算: dst-src-x の10進補正。戻り値は (結果 byte, キャリー, オーバーフロー)。
/// TODO(cpu-models): V の算出式は 68000 固有。68020+ では Param で切り替える。
/// 補正規則は SST (実機) で検証済み:
///   bc=(dst^src^res)&0x110 の bit4 で -6、bit8 で -0x60、
///   C/X = 補正後 res<0、V=(~res & raw) & 0x80。
fn bcd_sub<B: Backend>(
    b: &mut B,
    dst: B::V<W32>,
    src: B::V<W32>,
    x: B::V<W32>,
) -> (B::V<W32>, B::B, B::B) {
    let dsx = b.sub(dst, x);
    let res0 = b.sub(dsx, src);
    let mm = b.konst::<W32>(0xFF);
    let raw = b.and(res0, mm);
    let m1ff = b.konst::<W32>(0x1FF);
    let res9 = b.and(res0, m1ff);
    let xs = b.xor(dst, src);
    let xf = b.xor(xs, res9);
    let m110 = b.konst::<W32>(0x110);
    let bc = b.and(xf, m110);
    let bm = b.konst::<W32>(0x10);
    let lb = b.and(bc, bm);
    let z = b.konst::<W32>(0);
    let bor = b.cmp(Cmp::Ne, lb, z);
    let six = b.konst::<W32>(6);
    let adj = b.select(bor, six, z);
    let res = b.sub(res0, adj);
    let hm = b.konst::<W32>(0x100);
    let hb = b.and(bc, hm);
    let hbz = b.cmp(Cmp::Ne, hb, z);
    let c60 = b.konst::<W32>(0x60);
    let adj2 = b.select(hbz, c60, z);
    let res2 = b.sub(res, adj2);
    let c = b.cmp(Cmp::LtS, res2, z);
    let res8 = b.and(res2, mm);
    // V = 補正後の bit7 が下がり生差では立つ: ~res & raw & 0x80。
    let nres = b.not(res8);
    let t2 = b.and(nres, raw);
    let mk = b.konst::<W32>(0x80);
    let msb = b.and(t2, mk);
    let v = b.cmp(Cmp::Ne, msb, z);
    (res8, c, v)
}

/// C12: nbcd <ea>。0 - dst - X の10進補正。EA は data alterable。
// Ref: SPEC-M68K-PRM (Rev 1) §NBCD.
pub(super) fn nbcd<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 || (emode == 7 && ereg >= 2) {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, 1, pc + 2)?;
    let dst = read_ea(b, &e, 1)?;
    let x = x_flag(b);
    let z = b.konst::<W32>(0);
    let (res8, c, v) = bcd_sub(b, z, dst, x);
    write_ea(b, &e, 1, res8)?;
    bcd_flags(b, res8, c, v);
    Ok(())
}

/// mull（0x4C00 + ext）。32x32→32 または 64 ビット積。
/// ext[15:12]=Dl（積下位・32 ビット宛先）、ext[11]=符号、
/// ext[10]=64 ビット形式、ext[2:0]=Dh（積上位）。68020+。
// Ref: SPEC-M68K-PRM (Rev 1) §MULS.L/MULU.L.
pub(super) fn mull<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    // <ea> は data（An 直は不可。PC 相対・即値は可）。
    if emode == 1 || (emode == 7 && ereg >= 5) {
        return Err(illegal(b));
    }
    let ext = ea::ext_w16(b, pc + 2)?;
    let e32 = b.zext::<W16, W32>(ext);
    // ext[15:12]=Dl（積の下位・32 ビット形式の宛先）、
    // ext[2:0]=Dh（64 ビット積の上位）。
    let dl_n = ext_reg(b, e32, 12);
    let dh_n = ext_reg(b, e32, 0);
    let is_signed = ext_bit(b, e32, 11);
    let is64 = ext_bit(b, e32, 10);
    let (e, _n) = ea::eval(b, emode, ereg, 4, pc + 4)?;
    let src = read_ea(b, &e, 4)?;
    let dl = get_dx(b, dl_n);
    let a64u = b.zext::<W32, W64>(src);
    let b64u = b.zext::<W32, W64>(dl);
    let a64s = b.sext::<W32, W64>(src);
    let b64s = b.sext::<W32, W64>(dl);
    let a64 = b.select(is_signed, a64s, a64u);
    let b64 = b.select(is_signed, b64s, b64u);
    let prod = b.mul(a64, b64);
    let hi64 = {
        let s = b.konst::<W64>(32);
        b.shr_l(prod, s)
    };
    let hi = b.trunc::<W64, W32>(hi64);
    let lo = b.trunc::<W64, W32>(prod);
    // N/Z: 64 ビット形式は積全体、32 ビット形式は下位のみ。
    let zero64 = b.konst::<W64>(0);
    let z0 = b.cmp(Cmp::Eq, prod, zero64);
    let k0a = b.konst::<W32>(0);
    let z1 = b.cmp(Cmp::Eq, lo, k0a);
    let is_z = bsel(b, is64, z0, z1);
    let n64 = {
        let s = b.konst::<W64>(63);
        let t = b.shr_l(prod, s);
        b.cmp(Cmp::Ne, t, zero64)
    };
    let n32 = {
        let m = b.konst::<W32>(0x8000_0000);
        let t = b.and(lo, m);
        let z = b.konst::<W32>(0);
        b.cmp(Cmp::Ne, t, z)
    };
    let is_n = bsel(b, is64, n64, n32);
    // V: 32 ビット形式で上位に情報が残るとき（mulu: hi≠0、
    // muls: hi が lo の符号拡張と一致しない）。64 では常に 0。
    let k0b = b.konst::<W32>(0);
    let hinz = b.cmp(Cmp::Ne, hi, k0b);
    let losx = b.sext::<W32, W64>(lo);
    let losx_hi = {
        let s = b.konst::<W64>(32);
        b.shr_l(losx, s)
    };
    let sdif = b.cmp(Cmp::Ne, hi64, losx_hi);
    let v32 = bsel(b, is_signed, sdif, hinz);
    let kz = b.konst::<W64>(0);
    let ko = b.konst::<W64>(1);
    let v64 = b.cmp(Cmp::Ne, kz, ko); // 常に false
    let is_v = bsel(b, is64, v64, v32);
    if_then(b, is64, |bb| {
        bb.set_indexed(ea::d_array(), dh_n, hi);
        Ok(())
    })?;
    b.set_indexed(ea::d_array(), dl_n, lo);
    // flags: N/Z 更新、V 上記、C=0。
    let ccr = b.get(ccr_ref());
    let km0 = b.konst::<W8>(0xF0);
    let keep = b.and(ccr, km0);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let v8 = b.select(is_v, vk, z8);
    let zf = b.select(is_z, zk, z8);
    let nv = b.or(n8, v8);
    let nvz = b.or(nv, zf);
    let out = b.or(keep, nvz);
    b.set(ccr_ref(), out);
    Ok(())
}

/// divl（0x4C40 + ext）。32/32→商→Dq・余り→Dr（32 ビット形式）
/// または 64/32（64 ビット形式、被除数は Dr:Dq）。
/// ext[15:12]=Dq（被除数・商）、ext[11]=符号、ext[10]=64
/// ビット被除数、ext[2:0]=Dr（剰余）。68020+。
// Ref: SPEC-M68K-PRM (Rev 1) §DIVS.L/DIVSL.L/DIVU.L/DIVUL.L.
pub(super) fn divl<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 || (emode == 7 && ereg >= 5) {
        return Err(illegal(b));
    }
    let ext = ea::ext_w16(b, pc + 2)?;
    let e32 = b.zext::<W16, W32>(ext);
    // ext[15:12]=Dq（被除数・商）、ext[2:0]=Dr（剰余・64 ビット
    // 被除数の上位）。
    let dq_n = ext_reg(b, e32, 12);
    let dr_n = ext_reg(b, e32, 0);
    let is_signed = ext_bit(b, e32, 11);
    let is64 = ext_bit(b, e32, 10);
    let (e, _n) = ea::eval(b, emode, ereg, 4, pc + 4)?;
    let src = read_ea(b, &e, 4)?;
    let dqv = get_dx(b, dq_n);
    let drv = get_dx(b, dr_n);
    let zero = b.konst::<W32>(0);
    let is_z = b.cmp(Cmp::Eq, src, zero);
    // 0 除算はベクタ 5。
    b.if_then_else(
        is_z,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::Trap,
                code: 5,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |_bb| Ok(()),
    )?;
    // 除数は常に 32 ビット（符号形式では i32→i64）。
    let src64u = b.zext::<W32, W64>(src);
    let src64s = b.sext::<W32, W64>(src);
    // 被除数: 32 ビット形式は Dq（符号形式は i32→i64）、
    // 64 ビット形式は Dr:Dq の結合値。
    let dq64u = b.zext::<W32, W64>(dqv);
    let dq64s = b.sext::<W32, W64>(dqv);
    let dq64 = b.select(is_signed, dq64s, dq64u);
    let hi64 = {
        let s = b.konst::<W64>(32);
        let v = b.zext::<W32, W64>(drv);
        b.shl(v, s)
    };
    let dvd64 = b.or(hi64, dq64u);
    let dvd = b.select(is64, dvd64, dq64);
    let qu = b.udiv(dvd, src64u);
    let qs = b.sdiv(dvd, src64s);
    let q64 = b.select(is_signed, qs, qu);
    let ru = b.urem(dvd, src64u);
    let rs = b.srem(dvd, src64s);
    let r64 = b.select(is_signed, rs, ru);
    let q32 = b.trunc::<W64, W32>(q64);
    let r32 = b.trunc::<W64, W32>(r64);
    // V: 商が 32 ビットに収まらない。符号なしは上位 32 ビットが
    // 非零、符号付きは i32 に切ると元に戻らない。
    let qhi = {
        let s = b.konst::<W64>(32);
        b.shr_l(q64, s)
    };
    let kz64 = b.konst::<W64>(0);
    let vu = b.cmp(Cmp::Ne, qhi, kz64);
    let qs32 = b.sext::<W32, W64>(q32);
    let vs = b.cmp(Cmp::Ne, qs32, q64);
    let is_v = bsel(b, is_signed, vs, vu);
    // flags: N/Z は商、V 上記、C=0。V=1 のとき商・余りは書かない。
    let sm32 = b.konst::<W32>(0x8000_0000);
    let n_at = b.and(q32, sm32);
    let is_n = b.cmp(Cmp::Ne, n_at, zero);
    let is_qz = b.cmp(Cmp::Eq, q32, zero);
    let ccr = b.get(ccr_ref());
    let km0 = b.konst::<W8>(0xF0);
    let keep = b.and(ccr, km0);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let v8 = b.select(is_v, vk, z8);
    let zf = b.select(is_qz, zk, z8);
    let nv = b.or(n8, v8);
    let nvz = b.or(nv, zf);
    let out = b.or(keep, nvz);
    let not_v = bnot(b, is_v);
    if_then(b, not_v, |bb| {
        bb.set_indexed(ea::d_array(), dq_n, q32);
        bb.set_indexed(ea::d_array(), dr_n, r32);
        Ok(())
    })?;
    b.set(ccr_ref(), out);
    Ok(())
}
