// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の RR 形式・入口ディスパッチ（`exec`・`exec2`）・乗除算である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::bfp::{b3, ed, fp_ltest};
use super::ri_ril::{ri, ril};
use super::rx_rs_si::{rs, rx};
use super::rxy_rie::{e3, e5, eb, ec};
use super::state::*;
use super::string_ss::{clcl, mvcl, ss};
use super::sys_rre::{b9, s_b2};

// ======================== 入口 ========================

/// `Insn` と命令語（下位 len ビット）から 1 命令を実行する。`pc` は命令
/// アドレス（分岐・再実行の基準）。
pub fn exec<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    match insn {
        EMisc => e_misc(b, w),
        Spm => {
            let a = g(b, rr1(w));
            let __h51 = k(b, 24);
            let __h50 = b.shr_l::<W64>(a, __h51);
            let __h52 = k(b, 0x7f);

            let ccpm = b.and(__h50, __h52);
            let __h55 = k(b, 4);
            let __h54 = b.shr_l::<W64>(ccpm, __h55);
            let __h56 = k(b, 3);

            let __h53 = b.and(__h54, __h56);

            b.set(cc_ref(), __h53);
            let __h58 = k(b, 0xf);
            let __h57 = b.and(ccpm, __h58);

            b.set(pm_ref(), __h57);
            Ok(())
        }
        Balr | Basr => {
            let (r, x) = (rr1(w), rr2(w));
            let ret = k(b, pc.wrapping_add(2));
            let t = g(b, x);
            set_g(b, r, ret);
            if x != 0 {
                b.jump(t);
            }
            Ok(())
        }
        Bsm | Bassm => {
            let (r, x) = (rr1(w), rr2(w));
            let ret = k(b, pc.wrapping_add(2));
            let __hbs = g(b, x);
            // 分岐先は r2 のビット 0（AMODE 選択ビット）を除いた値。
            let __hbm = k(b, !1u64);
            let t = b.and(__hbs, __hbm);
            set_g(b, r, ret);
            if x != 0 {
                b.jump(t);
            }
            Ok(())
        }
        Bctr => {
            let (r, x) = (rr1(w), rr2(w));
            let __h59 = g(b, r);
            let __h60 = k(b, 1);

            let v = b.sub(__h59, __h60);
            let __h61 = b.trunc::<W64, W32>(v);

            set_g32(b, r, __h61);
            let __h63 = k(b, 0xffff_ffff);
            let __h62 = b.and(v, __h63);
            let __h64 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, __h62, __h64);
            if x == 0 {
                // BCTR r1,0: デクリメントのみで分岐しない。
                return Ok(());
            }
            let t = g(b, x);
            b.if_then_else(
                nz,
                |bb| {
                    bb.jump(t);
                    Ok(())
                },
                |_| Ok(()),
            )
        }
        Bcr => {
            let x = rr2(w);
            if x == 0 {
                // BCR m,0: r2=0 は分岐せず nop 相当（ホットパッチ埋めに使う）。
                return Ok(());
            }
            let __h65 = g(b, x);
            cjump(b, rr1(w), __h65)
        }
        Svc => unimp(b, 0x0a),
        Mvcl => mvcl(b, w, pc),
        Clcl => clcl(b, w, pc),
        Lpr | Lnr | Ltr | Lcr => {
            let (r, x) = (rr1(w), rr2(w));
            let v2 = g(b, x);
            // 絶対値・負の絶対値は 32 ビット領域で max/min として計算する。
            // `x | sign` では 0 が INT_MIN になる誤りが起きる。
            let x32 = b.trunc::<W64, W32>(v2);
            let z32 = b.konst::<W32>(0);
            let neg = b.sub(z32, x32);
            let lt = b.cmp(Cmp::LtS, x32, z32);
            let v = match insn {
                Lpr => b.select(lt, neg, x32),
                Lnr => b.select(lt, x32, neg),
                Ltr => x32,
                _ => neg,
            };
            set_g32(b, r, v);
            let s = b.sext::<W32, W64>(v);
            if insn == Ltr {
                cc_test(b, s);
            } else {
                // LPR/LNR/LCR: 0/1/2 で、INT_MIN 入力（結果がそのまま
                // 0x80000000 に見える）は CC3。
                let __h69 = k(b, 0xffff_ffff_8000_0000);

                let min = b.cmp(Cmp::Eq, s, __h69);
                cc_signed(b, s, min);
            }
            Ok(())
        }
        Nr | Or | Xr => {
            let op = match insn {
                Nr => 0,
                Or => 1,
                _ => 2,
            };
            let __h70 = g(b, rr2(w));

            let xv = b.trunc::<W64, W32>(__h70);
            log32(b, rr1(w), xv, op)
        }
        Lr => {
            let __h71 = g(b, rr2(w));

            let v = b.trunc::<W64, W32>(__h71);
            set_g32(b, rr1(w), v);
            Ok(())
        }
        Cr => {
            let __h73 = g(b, rr2(w));

            let __h72 = b.trunc::<W64, W32>(__h73);
            cmp32(b, rr1(w), __h72, true)
        }
        Clr => {
            let __h75 = g(b, rr2(w));

            let __h74 = b.trunc::<W64, W32>(__h75);
            cmp32(b, rr1(w), __h74, false)
        }
        Ar => {
            let __h77 = g(b, rr2(w));

            let __h76 = b.trunc::<W64, W32>(__h77);
            arith32(b, rr1(w), __h76, false)
        }
        Sr => {
            let __h79 = g(b, rr2(w));

            let __h78 = b.trunc::<W64, W32>(__h79);
            arith32(b, rr1(w), __h78, true)
        }
        Alr => {
            let __h81 = g(b, rr2(w));

            let __h80 = b.trunc::<W64, W32>(__h81);
            arith32l(b, rr1(w), __h80, false)
        }
        Slr => {
            let __h83 = g(b, rr2(w));

            let __h82 = b.trunc::<W64, W32>(__h83);
            arith32l(b, rr1(w), __h82, true)
        }
        Mr => mr(b, w),
        Dr => dr(b, w),
        Lpdr | Lndr | Ltdr | Lcdr | Lper | Lner | Lter | Lcer => fp_ltest(b, insn, w),
        Ldr | Ler => {
            let v = b.get(Fpr(rr2(w) & 15).state());
            if insn == Ler {
                let __h84 = b.get(Fpr(rr1(w) & 15).state());
                let __h85 = k(b, 0xffff_ffff);

                let hi = b.and(__h84, __h85);
                let __h86 = k(b, 0xffff_ffff_0000_0000);

                let nv = b.and(v, __h86);
                let __h87 = b.or(nv, hi);

                b.set(Fpr(rr1(w) & 15).state(), __h87);
            } else {
                b.set(Fpr(rr1(w) & 15).state(), v);
            }
            Ok(())
        }
        Ldxr | Ledr => {
            // LDXR/LEDR: 拡張→長、長→短。試作は f64 近似。
            let v = b.get(Fpr(rr2(w) & 15).state());
            let s = b.fcvt_ff::<W64, W32>(v, 0);
            let out = if insn == Ledr {
                b.zext::<W32, W64>(s)
            } else {
                v
            };
            b.set(Fpr(rr1(w) & 15).state(), out);
            Ok(())
        }
        // 32/48 ビット命令は第 2 段へ。
        _ => exec2(b, insn, w, pc),
    }
}

fn e_misc<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    match w & 0xffff {
        0x010a => unimp(b, 0x010a), // PFPO（10 進変換）は範囲外。
        0x01ff => unimp(b, 0x01ff), // TRAP2。
        _ => unimp(b, w & 0xffff),
    }
}

/// MR: 偶奇ペア下位 32 × 下位 32 → 64 ビット積をペアに置く。
fn mr<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    let (r, x) = (rr1(w), rr2(w));
    if r & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let __h89 = g(b, r + 1);
    let __h88 = b.trunc::<W64, W32>(__h89);

    let a = b.sext::<W32, W64>(__h88);
    let __h91 = g(b, x);
    let __h90 = b.trunc::<W64, W32>(__h91);

    let y = b.sext::<W32, W64>(__h90);
    let p = b.mul::<W64>(a, y);
    // 積はペアの下位 32 ビットずつに置く（上位 32 ビットは保持）。
    let __h93 = k(b, 32);
    let __h92 = b.shr_l::<W64>(p, __h93);
    let hi = b.trunc::<W64, W32>(__h92);
    let lo = b.trunc::<W64, W32>(p);
    set_g32(b, r, hi);
    set_g32(b, r + 1, lo);
    Ok(())
}

/// DR: 偶奇ペア 64 / r2 下位 32 → 商を r1+1、余りを r1 の下位 32。
fn dr<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    let (r, x) = (rr1(w), rr2(w));
    let __h96 = g(b, x);
    let __h95 = b.trunc::<W64, W32>(__h96);
    let __h94 = b.sext::<W32, W64>(__h95);

    dr_body(b, r, __h94)
}

pub(super) fn dr_body<B: Backend>(b: &mut B, r: u8, dvs: B::V<W64>) -> Flow<B> {
    if r & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let __h98 = g(b, r);
    let __h97 = b.trunc::<W64, W32>(__h98);

    let hi = b.zext::<W32, W64>(__h97);
    let __h100 = g(b, r + 1);
    let __h99 = b.trunc::<W64, W32>(__h100);

    let lo = b.zext::<W32, W64>(__h99);
    let __h102 = k(b, 32);
    let __h101 = b.shl::<W64>(hi, __h102);

    let dvd = b.or(__h101, lo);
    let __h103 = k(b, 0);

    let dz = b.cmp(Cmp::Eq, dvs, __h103);
    b.if_then_else(
        dz,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::DivZero,
                code: 0x1d,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |bb| {
            let q = bb.sdiv::<W64>(dvd, dvs);
            let rem = bb.srem::<W64>(dvd, dvs);
            let keep = bb.konst::<W64>(0xffff_ffff_0000_0000);
            let __h105 = bb.trunc::<W64, W32>(q);
            let __h104 = bb.sext::<W32, W64>(__h105);
            let __h106 = bb.konst::<W64>(0xffff_ffff);

            let q32 = bb.and(__h104, __h106);
            let __h108 = bb.trunc::<W64, W32>(rem);
            let __h107 = bb.sext::<W32, W64>(__h108);
            let __h109 = bb.konst::<W64>(0xffff_ffff);

            let r32 = bb.and(__h107, __h109);
            let __h112 = g(bb, r + 1);
            let __h111 = bb.and(__h112, keep);
            let __h110 = bb.or(__h111, q32);

            bb.set(Gpr(r + 1).state(), __h110);
            let __h115 = g(bb, r);
            let __h114 = bb.and(__h115, keep);
            let __h113 = bb.or(__h114, r32);

            bb.set(Gpr(r).state(), __h113);
            Ok(())
        },
    )
}

/// 生成 Insn → 意味論の第 2 段ディスパッチ（32/48 ビット側）。
pub fn exec2<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    match insn {
        // RX。
        Sth | La | Stc | Ic | Ex | Bal | Bct | Bc | Lh | Ch | Ah | Sh | Mh | Bas | Cvd | Cvb
        | St | Lae | N | Cl | O | X | L | C | A | S | Mulw | D | Al | Sl | Std | Mxd | Ld | Cd
        | Ad | Sd | Md | Dd | Aw | Sw | Ste | Ms | Le | Ce | Ae | Se | Mde | De | Au | Su => {
            rx(b, insn, w, pc)
        }
        // RS/SI/RI。
        Diag | Brxh | Brxle | Bxh | Bxle | Srl | Sll | Sra | Sla | Srdl | Sldl | Srda | Slda
        | Stm | Tm | Mvi | Ts | Ni | Cli | Oi | Xi | Lm | Lam | Stam | Mvcle | Clcle | Stnsm
        | Stosm | Icm | Stcm | Clm | Cs | Cds | Nihh | Nihl | Nilh | Nill | Oihh | Oihl | Oilh
        | Oill | Llihh | Llihl | Llilh | Llill | Tmlh | Tmll | Tmhh | Tmhl | Brc | Bras | Brct
        | Brctg | Lhi | Lghi | Ahi | Aghi | Mhi | Mghi | Chi | Cghi => rs_ri(b, insn, w, pc),
        // B2/B9/B3。
        SB2 => s_b2(b, w, pc),
        B3 => b3(b, w, pc),
        B9 => b9(b, w, pc),
        // RIL。
        Larl | Lgfi | Brcl | Brasl | Xihf | Xilf | Iihf | Iilf | Nihf | Nilf | Oihf | Oilf
        | Llihf | Llilf | Msgfi | Msfi | Slgfi | Slfi | Agfi | Afi | Algfi | Alfi | Cgfi | Cfi
        | Clgfi | Clfi | Llhrl | Lghrl | Lhrl | Llghrl | Sthrl | Lgrl | Stgrl | Lgfrl | Lrl
        | Llgfrl | Strl | Bprp | Exrl | Cghrl | Chrl | Clghrl | Clhrl | Cgrl | Clgrl | Cgfrl
        | Crl | Clgfrl | Clrl => ril(b, insn, w, pc),
        // SS。
        Mvn | Mvc | Mvz | Nc | Clc | Oc | Xc | Tr | Trt | Ed | Edmk | Srp | Mvo | Pack | Unpk
        | Zap | Cp | Ap | Sp | Mp | Dp => ss(b, insn, w, pc),
        // RXY/RSY/RIE/RXE/SIL。
        E3 => e3(b, w, pc),
        Eb => eb(b, w, pc),
        Ec => ec(b, w, pc),
        Rxe => ed(b, w, pc),
        E5 => e5(b, w, pc),
        _ => unimp(b, w & 0xffff_ffff_ffff),
    }
}

/// RS/SI/RI のうち RI（A5/A7）を RI 側へ振り分ける。
fn rs_ri<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    match insn {
        Nihh | Nihl | Nilh | Nill | Oihh | Oihl | Oilh | Oill | Llihh | Llihl | Llilh | Llill
        | Tmlh | Tmll | Tmhh | Tmhl | Brc | Bras | Brct | Brctg | Lhi | Lghi | Ahi | Aghi | Mhi
        | Mghi | Chi | Cghi => ri(b, insn, w, pc),
        _ => rs(b, insn, w, pc),
    }
}
