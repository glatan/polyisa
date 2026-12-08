// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の整数算術・比較・乗除算・積和・飽和クリップ命令である。

use polyisa_mem::Endian;
use polyisa_sem::{Backend, Cmp, ExceptionKind, W32, W64};

use crate::Insn;

use super::state::{
    R, SR_M, SR_Q, add_n, and_n, band, bnot, bor, bval, get_flag, get_t, k, k64, load_s, mac_add,
    mach_ref, macl_ref, raise, rget, rset, selv, set_flag, set_t, set_t_cmp, sext, sext_bits,
    shl_n, shr_n, sub_n,
};

pub(super) fn exec_arith<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    endian: Endian,
) -> Result<(), B::Exit> {
    match insn {
        // ---- 算術 ----
        Insn::AddImm => {
            let x = rget(b, ops[0]);
            let v = add_n(b, x, sext(ops[1], 8) as u32);
            rset(b, ops[0], v);
        }
        Insn::Add => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.add(x, y);
            rset(b, ops[0], v);
        }
        Insn::Addc => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let t = get_t(b);
            let s1 = b.add(rn, rm);
            let c1 = b.cmp(Cmp::GtU, rn, s1);
            let s2 = b.add(s1, t);
            let c2 = b.cmp(Cmp::GtU, s1, s2);
            let c1v = bval(b, c1);
            let c2v = bval(b, c2);
            let cv = b.or(c1v, c2v);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, cv, zz);
            rset(b, ops[0], s2);
            set_t_cmp(b, c);
        }
        Insn::Addv => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let s = b.add(rn, rm);
            rset(b, ops[0], s);
            // 被演算子の符号が同じで結果と異なればオーバーフロー。
            let zero = k(b, 0);
            let d = b.xor(rn, rm);
            let dif = b.cmp(Cmp::LtS, d, zero);
            let e = b.xor(s, rn);
            let chg = b.cmp(Cmp::LtS, e, zero);
            let nd = bnot(b, dif);
            let samev = bval(b, nd);
            let chgv = bval(b, chg);
            let both = b.and(samev, chgv);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, both, zz);
            set_t_cmp(b, c);
        }
        Insn::Sub => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.sub(x, y);
            rset(b, ops[0], v);
        }
        Insn::Subc => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let t = get_t(b);
            let s1 = b.sub(rn, rm);
            let c1 = b.cmp(Cmp::GtU, s1, rn);
            let s2 = b.sub(s1, t);
            let c2 = b.cmp(Cmp::GtU, s2, s1);
            let c1v = bval(b, c1);
            let c2v = bval(b, c2);
            let cv = b.or(c1v, c2v);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, cv, zz);
            rset(b, ops[0], s2);
            set_t_cmp(b, c);
        }
        Insn::Subv => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let s = b.sub(rn, rm);
            rset(b, ops[0], s);
            let zero = k(b, 0);
            let d = b.xor(rn, rm);
            let dif = b.cmp(Cmp::LtS, d, zero);
            let e = b.xor(s, rn);
            let chg = b.cmp(Cmp::LtS, e, zero);
            let difv = bval(b, dif);
            let chgv = bval(b, chg);
            let both = b.and(difv, chgv);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, both, zz);
            set_t_cmp(b, c);
        }
        Insn::Neg => {
            let zero = k(b, 0);
            let x = rget(b, ops[1]);
            let v = b.sub(zero, x);
            rset(b, ops[0], v);
        }
        Insn::Negc => {
            let rm = rget(b, ops[1]);
            let t = get_t(b);
            let sum = b.add(rm, t);
            let zz = k(b, 0);
            let bor = b.cmp(Cmp::Ne, sum, zz);
            let v = b.sub(zz, sum);
            rset(b, ops[0], v);
            set_t_cmp(b, bor);
        }
        Insn::CmpEqImm => {
            let r0 = R(0).get(b);
            let c = k(b, sext(ops[0], 8) as u64 & 0xffff_ffff);
            let c = b.cmp(Cmp::Eq, r0, c);
            set_t_cmp(b, c);
        }
        Insn::CmpEq | Insn::CmpHs | Insn::CmpGe | Insn::CmpHi | Insn::CmpGt => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let op = match insn {
                Insn::CmpEq => Cmp::Eq,
                Insn::CmpHs => Cmp::GeU,
                Insn::CmpGe => Cmp::GeS,
                Insn::CmpHi => Cmp::GtU,
                _ => Cmp::GtS,
            };
            let c = b.cmp(op, rn, rm);
            set_t_cmp(b, c);
        }
        Insn::CmpPl => {
            let x = rget(b, ops[0]);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::GtS, x, zz);
            set_t_cmp(b, c);
        }
        Insn::CmpPz => {
            let x = rget(b, ops[0]);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::GeS, x, zz);
            set_t_cmp(b, c);
        }
        Insn::CmpStr => {
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let x = b.xor(rn, rm);
            let zz = k(b, 0);
            let b0 = and_n(b, x, 0xff);
            let s8 = shr_n(b, x, 8);
            let b1 = and_n(b, s8, 0xff);
            let s16 = shr_n(b, x, 16);
            let b2 = and_n(b, s16, 0xff);
            let b3 = shr_n(b, x, 24);
            let e0 = b.cmp(Cmp::Eq, b0, zz);
            let e1 = b.cmp(Cmp::Eq, b1, zz);
            let e2 = b.cmp(Cmp::Eq, b2, zz);
            let e3 = b.cmp(Cmp::Eq, b3, zz);
            let v0 = bval(b, e0);
            let v1 = bval(b, e1);
            let v2 = bval(b, e2);
            let v3 = bval(b, e3);
            let t01 = b.or(v0, v1);
            let t23 = b.or(v2, v3);
            let acc = b.or(t01, t23);
            set_t(b, acc);
        }
        Insn::Div0s => {
            // Q=MSB(Rn)、M=MSB(Rm)、T=!(Q==M)。
            // Ref: SPEC-SUPERH-SH2A §6.4.16.
            let rn = rget(b, ops[0]);
            let rm = rget(b, ops[1]);
            let q0 = shr_n(b, rn, 31);
            let q = and_n(b, q0, 1);
            let m0 = shr_n(b, rm, 31);
            let mm = and_n(b, m0, 1);
            set_flag(b, SR_Q, q);
            set_flag(b, SR_M, mm);
            let x = b.xor(q, mm);
            set_t(b, x);
        }
        Insn::Div0u => {
            // M=Q=T=0。
            // Ref: SPEC-SUPERH-SH2A §6.4.17.
            let z0 = k(b, 0);
            let z1 = k(b, 0);
            let z2 = k(b, 0);
            set_flag(b, SR_M, z0);
            set_flag(b, SR_Q, z1);
            set_t(b, z2);
        }
        Insn::Div1 => {
            // SPEC-SUPERH-SH2A §6.4.18 の手続き。
            let rm = rget(b, ops[1]);
            let old_q = get_flag(b, SR_Q);
            let mbit = get_flag(b, SR_M);
            let rn = rget(b, ops[0]);
            let nq0 = shr_n(b, rn, 31);
            let new_q = and_n(b, nq0, 1);
            let t = get_t(b);
            let rns = shl_n(b, rn, 1);
            let rn2 = b.or(rns, t);
            // old_q==M → sub 系、それ以外 → add 系。
            let sub_case = b.cmp(Cmp::Eq, old_q, mbit);
            let sub = b.sub(rn2, rm);
            let add = b.add(rn2, rm);
            let after = selv(b, sub_case, sub, add);
            // cb: sub 系は (after > rn2)（borrow）、add 系は
            // (after < rn2)（carry）。
            let sc = b.cmp(Cmp::GtU, after, rn2);
            let ac = b.cmp(Cmp::GtU, rn2, after);
            let scv = bval(b, sc);
            let acv = bval(b, ac);
            let cb = selv(b, sub_case, scv, acv);
            // Q' = new_q ⊕ M ⊕ cb（Ref: SPEC-SUPERH-JCORE —
            // datapath.vhm の `a_msb xor sr_in.m xor co_or_borrow`）。
            let qm = b.xor(new_q, mbit);
            let qf = b.xor(qm, cb);
            rset(b, ops[0], after);
            set_flag(b, SR_Q, qf);
            // T = (Q == M)。
            let eq = b.cmp(Cmp::Eq, qf, mbit);
            let v = bval(b, eq);
            set_t(b, v);
        }
        Insn::Dt => {
            let dtx = rget(b, ops[0]);
            let v = sub_n(b, dtx, 1);
            rset(b, ops[0], v);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Eq, v, zz);
            set_t_cmp(b, c);
        }
        Insn::MulsW => {
            let x0src = rget(b, ops[0]);
            let x0 = and_n(b, x0src, 0xffff);
            let y0src = rget(b, ops[1]);
            let y0 = and_n(b, y0src, 0xffff);
            let x = sext_bits(b, x0, 16);
            let y = sext_bits(b, y0, 16);
            let p = b.mul(x, y);
            b.set(macl_ref(), p);
        }
        Insn::MuluW => {
            let xsrc = rget(b, ops[0]);
            let x = and_n(b, xsrc, 0xffff);
            let ysrc = rget(b, ops[1]);
            let y = and_n(b, ysrc, 0xffff);
            let p = b.mul(x, y);
            b.set(macl_ref(), p);
        }
        Insn::MulL => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let p = b.mul(x, y);
            b.set(macl_ref(), p);
        }
        Insn::Dmuls => {
            let dxsrc = rget(b, ops[0]);
            let x = b.sext::<W32, W64>(dxsrc);
            let dysrc = rget(b, ops[1]);
            let y = b.sext::<W32, W64>(dysrc);
            let p = b.mul(x, y);
            let c32 = k64(b, 32);
            let s = b.shr_l(p, c32);
            let hi = b.trunc::<W64, W32>(s);
            let lo = b.trunc::<W64, W32>(p);
            b.set(mach_ref(), hi);
            b.set(macl_ref(), lo);
        }
        Insn::Dmulu => {
            let dxsrc = rget(b, ops[0]);
            let x = b.zext::<W32, W64>(dxsrc);
            let dysrc = rget(b, ops[1]);
            let y = b.zext::<W32, W64>(dysrc);
            let p = b.mul(x, y);
            let c32 = k64(b, 32);
            let s = b.shr_l(p, c32);
            let hi = b.trunc::<W64, W32>(s);
            let lo = b.trunc::<W64, W32>(p);
            b.set(mach_ref(), hi);
            b.set(macl_ref(), lo);
        }
        Insn::MacW => {
            // MAC += sext16(mem16[Rm]) * sext16(mem16[Rn]);
            // Rm+=2, Rn+=2。S ビットの飽和は近似。
            let a = rget(b, ops[1]);
            let xv = load_s(b, a, 2, false, endian)?;
            let x0 = and_n(b, xv, 0xffff);
            let x = sext_bits(b, x0, 16);
            let ea2 = rget(b, ops[0]);
            let yv = load_s(b, ea2, 2, false, endian)?;
            let y0 = and_n(b, yv, 0xffff);
            let y = sext_bits(b, y0, 16);
            let x64 = b.sext::<W32, W64>(x);
            let y64 = b.sext::<W32, W64>(y);
            let p = b.mul(x64, y64);
            mac_add(b, p);
            let am = add_n(b, a, 2);
            rset(b, ops[1], am);
            let an = add_n(b, ea2, 2);
            rset(b, ops[0], an);
        }
        Insn::MacL => {
            let a = rget(b, ops[1]);
            let x = load_s(b, a, 4, true, endian)?;
            let ea2 = rget(b, ops[0]);
            let y = load_s(b, ea2, 4, true, endian)?;
            let x64 = b.sext::<W32, W64>(x);
            let y64 = b.sext::<W32, W64>(y);
            let p = b.mul(x64, y64);
            mac_add(b, p);
            let am = add_n(b, a, 4);
            rset(b, ops[1], am);
            let an = add_n(b, ea2, 4);
            rset(b, ops[0], an);
        }
        Insn::Clrmac => {
            let z0 = k(b, 0);
            let z1 = k(b, 0);
            b.set(mach_ref(), z0);
            b.set(macl_ref(), z1);
        }
        Insn::Mulr => {
            let x = R(0).get(b);
            let y = rget(b, ops[0]);
            let p = b.mul(x, y);
            rset(b, ops[0], p);
        }
        Insn::Divs => {
            // DIVS R0,Rn: Rn = Rn / R0（符号付き商のみ）。
            // 0 除算は 0 除算例外、INT_MIN ÷ -1 はオーバーフロー
            // 例外。T ビットは変化しない（T Bit 欄は "—"）。
            // いずれも ExceptionKind::DivZero で退出する（ユーザ
            // レベルでは SIGFPE 相当）。
            // Ref: SPEC-SUPERH-SH2A §6.3.13.
            let rn = rget(b, ops[0]);
            let d = R(0).get(b);
            let zz = k(b, 0);
            let dz = b.cmp(Cmp::Eq, d, zz);
            let imm = k(b, 0x8000_0000);
            let m1 = k(b, 0xffff_ffff);
            let is_min = b.cmp(Cmp::Eq, rn, imm);
            let is_m1 = b.cmp(Cmp::Eq, d, m1);
            let both = band(b, is_min, is_m1);
            let bad = bor(b, dz, both);
            b.if_then_else(
                bad,
                |b| Err(raise::<B>(b, ExceptionKind::DivZero, 0)),
                |b| {
                    let q = b.sdiv(rn, d);
                    rset(b, ops[0], q);
                    Ok(())
                },
            )?;
        }
        Insn::Divu => {
            // DIVU R0,Rn: Rn = Rn / R0（符号無し商のみ）。
            // 0 除算は 0 除算例外。T ビットは変化しない。
            // Ref: SPEC-SUPERH-SH2A §6.3.14.
            let rn = rget(b, ops[0]);
            let d = R(0).get(b);
            let zz = k(b, 0);
            let dz = b.cmp(Cmp::Eq, d, zz);
            b.if_then_else(
                dz,
                |b| Err(raise::<B>(b, ExceptionKind::DivZero, 0)),
                |b| {
                    let q = b.udiv(rn, d);
                    rset(b, ops[0], q);
                    Ok(())
                },
            )?;
        }
        Insn::ClipsB | Insn::ClipsW | Insn::ClipuB | Insn::ClipuW => {
            let x = rget(b, ops[0]);
            let (lo, hi, signed) = match insn {
                Insn::ClipsB => (-0x80i64, 0x7f, true),
                Insn::ClipsW => (-0x8000, 0x7fff, true),
                Insn::ClipuB => (0, 0xff, false),
                _ => (0, 0xffff, false),
            };
            let lov = k(b, lo as u64 & 0xffff_ffff);
            let hiv = k(b, hi as u64);
            let below = if signed {
                b.cmp(Cmp::LtS, x, lov)
            } else {
                b.cmp(Cmp::LtU, x, lov)
            };
            let above = if signed {
                b.cmp(Cmp::GtS, x, hiv)
            } else {
                b.cmp(Cmp::GtU, x, hiv)
            };
            let v0 = selv(b, below, lov, x);
            let v = selv(b, above, hiv, v0);
            let changed = b.cmp(Cmp::Ne, v, x);
            rset(b, ops[0], v);
            set_t_cmp(b, changed);
        }
        _ => unreachable!(),
    }
    Ok(())
}
