// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の 2 進浮動小数点（BFP：0xB3・0xED・RR 符号操作）命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::state::*;

/// LPDR 系の符号操作と LT 系の CC。f0 近似の整数ビット操作。
pub(super) fn fp_ltest<B: Backend>(b: &mut B, insn: crate::Insn, w: u64) -> Flow<B> {
    use crate::Insn::*;
    let (r, x) = (rr1(w), rr2(w));
    let v = b.get(Fpr(x).state());
    let sign = k(b, 0x8000_0000_0000_0000);
    let short = matches!(insn, Lper | Lner | Lter | Lcer);
    let out = match insn {
        Lpdr | Lper => {
            let __h116 = b.not(sign);
            b.and(v, __h116)
        }
        Lndr | Lner => b.or(v, sign),
        Lcdr | Lcer => b.xor(v, sign),
        _ => v,
    };
    let out = if short {
        let __h117 = k(b, 0xffff_ffff_0000_0000);

        b.and(out, __h117)
    } else {
        out
    };
    b.set(Fpr(r).state(), out);
    if matches!(insn, Ltdr | Lter) {
        let __h118 = b.and(out, sign);
        let __h119 = k(b, 0);

        // テスト: 0/負/正。近似はビットの符号（NaN/-0.0 の厳密さは GAP）。
        let neg = b.cmp(Cmp::Ne, __h118, __h119);
        let __h121 = b.not(sign);
        let __h120 = b.and(out, __h121);
        let __h122 = k(b, 0);

        let is0 = b.cmp(Cmp::Eq, __h120, __h122);
        let __h124 = k(b, 0);
        let __h126 = k(b, 1);
        let __h127 = k(b, 2);

        let __h125 = b.select(neg, __h126, __h127);

        let __h123 = b.select(is0, __h124, __h125);

        b.set(cc_ref(), __h123);
    }
    Ok(())
}

// ======================== B3（BFP RRE/RRF） ========================

/// 0xB3 系の BFP（2 値・3 値・変換・テスト）。byte1 が機能。
/// レイアウト: `B3 func | m3 または // | r1 r2`（RRF は r3 が byte3 下位）。
/// fp128（拡張）系は f64 近似で、片方のレジスタだけを読み書きする（GAP）。
pub fn b3<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = ((w >> 16) & 0xff) as u8;
    let m3 = ((w >> 12) & 0xf) as u8;
    let r1 = ((w >> 4) & 0xf) as u8;
    let r2 = (w & 0xf) as u8;
    let fr = |i: u8| Fpr(i & 15).state();
    let fg = |b: &mut B, i: u8| b.get(fr(i));
    match f {
        // 非負/負/テスト/反転（短・長・拡張）。
        0x00 | 0x01 | 0x02 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x40 | 0x41 | 0x42 | 0x43 => {
            let short = f < 0x10;
            let v = fg(b, r2);
            let sign = k(b, 0x8000_0000_0000_0000);
            let out = match f & 0x0f {
                0 => {
                    let __h536 = b.not(sign);
                    b.and(v, __h536)
                }
                1 => b.or(v, sign),
                3 => b.xor(v, sign),
                _ => v,
            };
            let out = if short {
                let __h537 = k(b, 0xffff_ffff_0000_0000);

                b.and(out, __h537)
            } else {
                out
            };
            b.set(fr(r1), out);
            if matches!(f, 0x02 | 0x12 | 0x42) {
                fp_test_cc(b, out, short);
            }
            Ok(())
        }
        // 変換: LDEBR(f32→f64) / LEXBR(f32→拡張 f64 近似) / LDXBR(f64→拡張) /
        // LDBR / LEBR / LXBR（コピー/丸め）。
        0x04 => {
            let v = fg(b, r2);
            let __h540 = k(b, 32);
            let __h539 = b.shr_l::<W64>(v, __h540);
            let __h538 = b.trunc::<W64, W32>(__h539);

            let d = b.fcvt_ff::<W32, W64>(__h538, 0);
            b.set(fr(r1), d);
            Ok(())
        }
        0x05 | 0x06 | 0x45 | 0x46 => {
            // LEXBR/LDXBR/LEDBR 等: 拡張宛ても f64 近似。
            let v = fg(b, r2);
            b.set(fr(r1), v);
            let __h541 = k(b, 0);

            b.set(fr((r1 + 2) & 15), __h541);
            Ok(())
        }
        0x07 => {
            // MXDBR: f32 → f64。
            let v = fg(b, r2);
            let __h544 = k(b, 32);
            let __h543 = b.shr_l::<W64>(v, __h544);
            let __h542 = b.trunc::<W64, W32>(__h543);

            let d = b.fcvt_ff::<W32, W64>(__h542, 0);
            b.set(fr(r1), d);
            Ok(())
        }
        // 2 値演算。0x0e/0x0f/0x1e/0x1f は RRD の MAEBR/MADBR/
        // MSEBR/MSDBR で別途処理。
        0x08..=0x0d | 0x14 | 0x15 | 0x17 | 0x18..=0x1d | 0x48..=0x4d => fp_bin(b, f, r1, r2),
        0x16 => {
            // SQXBR: 拡張平方根は f64 近似。
            let v = fg(b, r2);
            let __h545 = b.fsqrt::<W64>(v);

            b.set(fr(r1), __h545);
            Ok(())
        }
        // 3 値演算（RRD 形式: `B3 ff | r1 0 | r3 r2`。byte2 上位が r1、
        // byte3 上位が r3、下位が r2。フィールド配置は 2 値 RRE と異なる）。
        // オペランド順は R1,R3,R2。MAEBR/MADBR: r1 = r3*r2 + r1、
        // MSEBR/MSDBR: r1 = r3*r2 - r1。
        0x0e | 0x1e | 0x0f | 0x1f => {
            // RRD: byte2 上位が r1（宛先）、byte3 上位が r3、下位が r2。
            let (dr, mr3, s2) = (m3, r1, r2);
            let short = matches!(f, 0x0e | 0x0f);
            let a64 = fg64(b, s2, short);
            let y64 = fg64(b, mr3, short);
            let acc = fg64(b, dr, short);
            let addend = if matches!(f, 0x0f | 0x1f) {
                let __hs = k(b, 0x8000_0000_0000_0000);
                b.xor(acc, __hs)
            } else {
                acc
            };
            let d = b.fmadd::<W64>(a64, y64, addend);
            put_f(b, dr, d, short);
            Ok(())
        }
        // GPR → FP（cdfbr 等）と FP → GPR（cfdbr 等）。
        0x94 | 0x95 | 0xa4 | 0xa5 => {
            // CEFBR/CDFBR/CEGBR/CDGBR: r2(GPR)→ f1。
            let v = g(b, r2);
            let v32 = b.trunc::<W64, W32>(v);
            let d = if f == 0x94 || f == 0xa4 {
                // E 形式（f32）: 32/64 ビット入力を f32 化して上位に置く。
                let t = if f == 0x94 {
                    b.fcvt_from_s32::<W32>(v32, 0)
                } else {
                    b.fcvt_from_s64::<W32>(v, 0)
                };
                let __h558 = b.zext::<W32, W64>(t);
                let __h559 = k(b, 32);

                b.shl::<W64>(__h558, __h559)
            } else {
                if f == 0x95 {
                    b.fcvt_from_s32::<W64>(v32, 0)
                } else {
                    b.fcvt_from_s64::<W64>(v, 0)
                }
            };
            b.set(fr(r1), d);
            Ok(())
        }
        0xcd | 0xc1 => {
            // LGDR(0xcd): r1 = f2 のビット / LDGR(0xc1): f1 = r2 のビット。
            if f == 0xcd {
                let v = fg(b, r2);
                set_g(b, r1, v);
            } else {
                let v = g(b, r2);
                b.set(fr(r1), v);
            }
            Ok(())
        }
        0x96 | 0xa6 => {
            // CXFBR/CXGBR: 拡張宛ても f64 近似。
            let v = g(b, r2);
            let t = if f == 0x96 {
                let __h560 = b.trunc::<W64, W32>(v);

                b.fcvt_from_s32::<W64>(__h560, 0)
            } else {
                b.fcvt_from_s64::<W64>(v, 0)
            };
            b.set(fr(r1), t);
            let __h561 = k(b, 0);

            b.set(fr((r1 + 2) & 15), __h561);
            Ok(())
        }
        0x98 | 0x99 | 0xa8 | 0xa9 | 0x9a | 0xaa => {
            // CFEBR/CFDBR/CGEBR/CGDBR/CFXBR/CGXBR: f2 → r1。m3 が丸め。
            let src = fg(b, r2);
            let d = if matches!(f, 0x99 | 0xa9 | 0x9a | 0xaa) {
                src
            } else {
                let __h563 = k(b, 32);
                let __h562 = b.shr_l::<W64>(src, __h563);

                // f32 → f64 正規化してから整数化。
                let s = b.trunc::<W64, W32>(__h562);
                b.fcvt_ff::<W32, W64>(s, 0)
            };
            let long = matches!(f, 0xa8..=0xaa);
            if long {
                let v = fcvt_s64_m3(b, d, m3);
                set_g(b, r1, v);
            } else {
                let v = fcvt_s32_m3(b, d, m3);
                set_g32(b, r1, v);
            }
            // PoP: 変換系命令は CC を変更しない。
            Ok(())
        }
        0x47 | 0x57 | 0x5f => {
            // FIXBR/FIEBR/FIDBR: 整数部に丸める（m3 が丸めモード、0 なら
            // FPC の DRM）。FIEBR のオペランドと結果は FPR のビット 0-31
            //（上位 32 ビットの f32）で、下位 32 ビットは保存される。
            let v = fg64(b, r2, f == 0x57);
            let i = fcvt_s64_m3(b, v, m3);
            let d = b.fcvt_from_s64::<W64>(i, 0);
            put_f(b, r1, d, f == 0x57);
            Ok(())
        }
        0x50 | 0x51 => {
            // TBEDR/TBDR: HFP→BFP 変換は範囲外。
            unimp(b, 0xb300 + u64::from(f))
        }
        0x53 | 0x5b => {
            // DIEBR/DIDBR: 商と余りの同時計算。
            // byte2 上位=r3（除数）、byte2 下位=m4（商の丸め指定子）、
            // byte3 上位=r1（商）、byte3 下位=r2（被除数）。
            let r3i = ((w >> 12) & 0xf) as u8;
            let m4 = ((w >> 8) & 0xf) as u8;
            let short = f == 0x53;
            let n = fg64(b, r2, short);
            let dv = fg64(b, r3i, short);
            let q = b.fdiv::<W64>(n, dv);
            // 商は m4 の丸めモードで整数化（0 なら FPC の DRM）。
            let qi = fcvt_s64_m3(b, q, m4);
            let qf = b.fcvt_from_s64::<W64>(qi, 0);
            let __h567 = b.fmul::<W64>(qf, dv);

            let rem = b.fsub::<W64>(n, __h567);
            put_f(b, r1, qf, short);
            put_f(b, r3i, rem, short);
            Ok(())
        }
        0x62 | 0x69 => {
            // LTXR/CXR（HFP）は範囲外。
            unimp(b, 0xb300 + u64::from(f))
        }
        0x84 => {
            let __h568 = g(b, r1);

            // SFPC: FPC = r1 下位 32。
            let v = b.trunc::<W64, W32>(__h568);
            let __h569 = b.zext::<W32, W64>(v);

            b.set(fpc_ref(), __h569);
            Ok(())
        }
        0x8c => {
            // EFPC: r1 下位 32 = FPC。
            let v = b.get(fpc_ref());
            let __h570 = b.trunc::<W64, W32>(v);

            set_g32(b, r1, __h570);
            Ok(())
        }
        _ => unimp(b, 0xb300 + u64::from(f)),
    }
}

/// s390 の M3 丸めモードを softfloat Rm へ写す。
/// s390: 0=FPC 指定, 1=RNA, 4=RNE, 5=RTZ, 6=RUP(+∞), 7=RDN(-∞)。
/// （2/3 = prepare-for-shorter は正確な f64 では区別しない → RNE）。
/// softfloat: 0=Rne, 1=Rtz, 2=Rdn, 3=Rup, 4=Rmm。
// Ref: SPEC-S390-ZARCH-POP — 変換系命令の丸めモード指定子。
fn m3_to_rm(m3: u8) -> u8 {
    match m3 & 7 {
        1 => 4, // RNA（最遠方向）→ Rmm
        4 => 0, // RNE → Rne
        5 => 1, // RTZ → Rtz
        6 => 3, // +∞ → Rup
        7 => 2, // -∞ → Rdn
        // 0（FPC 現行）と未規定値は既定の最近接偶数に倒す。
        _ => 0,
    }
}

/// FPC レジスタの BFP 丸めモード（ビット 29-31）を softfloat Rm へ写す。
/// s390 DRM: 0=RNE, 1=RTZ, 2=+∞, 3=-∞, 7=RNA。その他は RNE。
fn fpc_drm_codes() -> [(u64, u8); 4] {
    [(1, 1), (2, 3), (3, 2), (7, 4)]
}

/// f64→s64 変換。m3=0（FPC 現行）のとき FPC の DRM に従って結果を選択する。
fn fcvt_s64_m3<B: Backend>(b: &mut B, d: B::V<W64>, m3: u8) -> B::V<W64> {
    if m3 & 7 != 0 {
        return b.fcvt_s64::<W64>(d, m3_to_rm(m3));
    }
    let fpc = b.get(fpc_ref());
    let m = k(b, 7);
    let drm = b.and(fpc, m);
    let mut res = b.fcvt_s64::<W64>(d, 0);
    for (code, rm) in fpc_drm_codes() {
        let v = b.fcvt_s64::<W64>(d, rm);
        let c = k(b, code);
        let hit = b.cmp(Cmp::Eq, drm, c);
        res = b.select(hit, v, res);
    }
    res
}

/// f64→s32 変換。m3=0 のとき FPC の DRM に従う。
fn fcvt_s32_m3<B: Backend>(b: &mut B, d: B::V<W64>, m3: u8) -> B::V<W32> {
    if m3 & 7 != 0 {
        return b.fcvt_s32::<W64>(d, m3_to_rm(m3));
    }
    let fpc = b.get(fpc_ref());
    let m = k(b, 7);
    let drm = b.and(fpc, m);
    let mut res = b.fcvt_s32::<W64>(d, 0);
    for (code, rm) in fpc_drm_codes() {
        let v = b.fcvt_s32::<W64>(d, rm);
        let c = k(b, code);
        let hit = b.cmp(Cmp::Eq, drm, c);
        res = b.select(hit, v, res);
    }
    res
}

/// BFP 比較の CC: 0=等しい、1=op1<op2、2=op1>op2、3=非順序（NaN）。
fn fp_cmp_cc<B: Backend>(b: &mut B, a: B::V<W64>, x: B::V<W64>) {
    let eq = b.feq::<W64>(a, x);
    let lt = b.flt::<W64>(a, x);
    let gt = b.flt::<W64>(x, a);
    let lt_or_gt = bor(b, lt, gt);
    let ord = bor(b, eq, lt_or_gt);
    let __h0 = k(b, 0);
    let __h1 = k(b, 1);
    let __h2 = k(b, 2);
    let lt2 = b.select(lt, __h1, __h2);
    let base = b.select(eq, __h0, lt2);
    let __h3 = k(b, 3);
    let cc = b.select(ord, base, __h3);
    b.set(cc_ref(), cc);
}

/// LPTE/LTC 系のテスト CC（0/負/正）。近似はビット符号、NaN で 3。
fn fp_test_cc<B: Backend>(b: &mut B, v: B::V<W64>, short: bool) {
    // NaN の検出（fclass の bit8=sNaN、bit9=qNaN）。
    let cls = if short {
        let __h = k(b, 32);
        let s = b.shr_l::<W64>(v, __h);
        let s32 = b.trunc::<W64, W32>(s);
        let c = b.fclass::<W32>(s32);
        b.zext::<W32, W64>(c)
    } else {
        let c = b.fclass::<W64>(v);
        b.zext::<W32, W64>(c)
    };
    let nm = k(b, 0x300);
    let nan_bits = b.and(cls, nm);
    let __hz = k(b, 0);
    let nan = b.cmp(Cmp::Ne, nan_bits, __hz);
    let sign = k(b, 0x8000_0000_0000_0000);
    let __h571 = b.and(v, sign);
    let __h572 = k(b, 0);

    let neg = b.cmp(Cmp::Ne, __h571, __h572);
    let __h574 = b.not(sign);
    let __h573 = b.and(v, __h574);
    let __h575 = k(b, 0);

    let is0 = b.cmp(Cmp::Eq, __h573, __h575);
    let __h577 = k(b, 0);
    let __h579 = k(b, 1);
    let __h580 = k(b, 2);

    let __h578 = b.select(neg, __h579, __h580);

    let __h576 = b.select(is0, __h577, __h578);
    let __h3 = k(b, 3);
    let cc = b.select(nan, __h3, __h576);

    b.set(cc_ref(), cc);
}

/// 2 値 BFP 演算。f32/f64 を選び、結果はレジスタの対応する半分に置く。
fn fp_bin<B: Backend>(b: &mut B, f: u8, r1: u8, r2: u8) -> Flow<B> {
    let _fr = |i: u8| Fpr(i & 15).state();
    // 拡張（0x48-0x4d）も f64 近似。
    let short = matches!(f, 0x08..=0x0f | 0x14 | 0x17);
    let a64 = fg64(b, r1, short);
    let y64 = fg64(b, r2, short);
    let (d, cc_v) = match f & 0x0f {
        0x8 | 0x9 => {
            // 比較（KEB/CEB/KDB/CDB/KXB/CXB）。NaN なら CC3。
            fp_cmp_cc(b, a64, y64);
            return Ok(());
        }
        0xa => (b.fadd::<W64>(a64, y64), 0),
        0xb => (b.fsub::<W64>(a64, y64), 0),
        0xc | 0x7 => (b.fmul::<W64>(a64, y64), 0),
        0xd => (b.fdiv::<W64>(a64, y64), 0),
        0x4 => (b.fsqrt::<W64>(y64), 0),
        0x5 => (b.fsqrt::<W64>(y64), 0),
        _ => return unimp(b, 0xb300 + u64::from(f)),
    };
    let _ = cc_v;
    put_f(b, r1, d, short);
    Ok(())
}

fn fg64<B: Backend>(b: &mut B, i: u8, short: bool) -> B::V<W64> {
    let v = b.get(Fpr(i & 15).state());
    if short {
        let __h590 = k(b, 32);
        let __h589 = b.shr_l::<W64>(v, __h590);

        let s = b.trunc::<W64, W32>(__h589);
        b.fcvt_ff::<W32, W64>(s, 0)
    } else {
        v
    }
}

fn put_f<B: Backend>(b: &mut B, i: u8, d: B::V<W64>, short: bool) {
    if short {
        let s = b.fcvt_ff::<W64, W32>(d, 0);
        let cur = b.get(Fpr(i & 15).state());
        let __h592 = b.zext::<W32, W64>(s);
        let __h593 = k(b, 32);

        let __h591 = b.shl::<W64>(__h592, __h593);
        let __h595 = k(b, 0xffff_ffff);
        let __h594 = b.and(cur, __h595);

        let nv = b.or(__h591, __h594);
        b.set(Fpr(i & 15).state(), nv);
    } else {
        b.set(Fpr(i & 15).state(), d);
    }
}

/// RXE/RXF 形式（0xED）。BFP メモリ演算。
pub fn ed<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = func(w);
    let r = r1_48(w);
    let x2 = f3_48(w);
    let b2 = ((w >> 28) & 0xf) as u8;
    let a = ea(b, x2, b2, disp20(w));
    match f {
        0x64..=0x67 => {
            // LEY/LDY/STEY/STDY。
            match f {
                0x64 => {
                    let __h743 = b.load::<W32>(a, RD)?;

                    let v = b.zext::<W32, W64>(__h743);
                    let cur = b.get(Fpr(r & 15).state());
                    let __h746 = k(b, 32);
                    let __h745 = b.shl::<W64>(v, __h746);
                    let __h748 = k(b, 0xffff_ffff);
                    let __h747 = b.and(cur, __h748);

                    let __h744 = b.or(__h745, __h747);

                    b.set(Fpr(r & 15).state(), __h744);
                }
                0x65 => {
                    let v = b.load::<W64>(a, RD)?;
                    b.set(Fpr(r & 15).state(), v);
                }
                0x66 => {
                    let v = b.get(Fpr(r & 15).state());
                    let __h751 = k(b, 32);
                    let __h750 = b.shr_l::<W64>(v, __h751);
                    let __h749 = b.trunc::<W64, W32>(__h750);

                    b.store::<W32>(a, __h749, WR)?;
                }
                _ => {
                    let v = b.get(Fpr(r & 15).state());
                    b.store::<W64>(a, v, WR)?;
                }
            }
            Ok(())
        }
        0x04 => {
            let __h752 = b.load::<W32>(a, RD)?;

            // LDEB: f32 → f64。
            let s = b.zext::<W32, W64>(__h752);
            let __h753 = b.trunc::<W64, W32>(s);

            let d = b.fcvt_ff::<W32, W64>(__h753, 0);
            b.set(Fpr(r & 15).state(), d);
            Ok(())
        }
        // メモリ対 BFP 2 値演算（0x0e/0x0f/0x1e/0x1f は RXF の MAD/MSD 系）。
        0x08..=0x0d | 0x14 | 0x15 | 0x18..=0x1d => {
            let short = matches!(f, 0x08..=0x0d | 0x14);
            let m = if short {
                let __h754 = b.load::<W32>(a, RD)?;

                let s = b.zext::<W32, W64>(__h754);
                let __h755 = b.trunc::<W64, W32>(s);

                b.fcvt_ff::<W32, W64>(__h755, 0)
            } else {
                b.load::<W64>(a, RD)?
            };
            let a64 = fg64(b, r, short);
            let d = match f & 0x0f {
                0x8 | 0x9 => {
                    // KEB/CEB/KDB/CDB。NaN なら CC3。
                    fp_cmp_cc(b, a64, m);
                    return Ok(());
                }
                0xa => b.fadd::<W64>(a64, m),
                0xb => b.fsub::<W64>(a64, m),
                0xc => b.fmul::<W64>(a64, m),
                0xd => b.fdiv::<W64>(a64, m),
                0x4 => b.fsqrt::<W64>(m),
                0x5 => b.fsqrt::<W64>(m),
                _ => return unimp(b, 0xed00 + u64::from(f)),
            };
            put_f(b, r, d, short);
            Ok(())
        }
        0x0e | 0x0f | 0x1e | 0x1f => {
            // MAEB/MSEB/MADB/MSDB（RXF: byte4 上位が r1、byte1 上位が r3）。
            let r3 = ((w >> 36) & 0xf) as u8;
            let r1f = ((w >> 12) & 0xf) as u8;
            let short = f == 0x0e || f == 0x0f;
            let m = if short {
                let __h760 = b.load::<W32>(a, RD)?;

                let s = b.zext::<W32, W64>(__h760);
                let __h761 = b.trunc::<W64, W32>(s);

                b.fcvt_ff::<W32, W64>(__h761, 0)
            } else {
                b.load::<W64>(a, RD)?
            };
            let a64 = fg64(b, r3, short);
            let acc = fg64(b, r1f, short);
            let prod = b.fmul::<W64>(a64, m);
            // MAD/MAE は acc+prod、MSD/MSE は prod−acc（PoP の順序）。
            let d = if f == 0x0e || f == 0x1e {
                b.fadd::<W64>(prod, acc)
            } else {
                b.fsub::<W64>(prod, acc)
            };
            put_f(b, r1f, d, short);
            Ok(())
        }
        _ => unimp(b, 0xed00 + u64::from(f)),
    }
}
