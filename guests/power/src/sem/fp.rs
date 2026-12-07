// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）のスカラー浮動小数点（op59/op63）および DFP 入口の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::dfp_fmt::{
    d32_dec, d64_enc, d64_fprf, d64_inf, d64_qnan, eff_rm_imm, fpscr_set_fpcc, fpscr_set_fprf,
};
use super::dfp_ops::{
    d64_addsub, d64_cffix, d64_cmp, d64_ctfix, d64_dedpd, d64_denbcd, d64_diex, d64_div, d64_dxex,
    d64_mul, d64_qua, d64_quantize, d64_rint, d64_rrnd, d64_rsp, d64_shift, d64_tstclass,
    d64_tstex, d64_tstsf,
};
use super::state::*;

// ---------------- FP（op59/63） ----------------

/// FP 比較。bf フィールドに [lt,gt,eq,un] を書く。
/// unordered は「どちら側にも fle が立たない」で取る（NaN 検出）。
pub(super) fn do_fcmp<B: Backend>(b: &mut B, bf: u8, a: B::V<W64>, x: B::V<W64>) {
    let lt = b.flt::<W64>(a, x);
    let gt = b.flt::<W64>(x, a);
    let eq = b.feq::<W64>(a, x);
    let le_ab = b.fle::<W64>(a, x);
    let le_ba = b.fle::<W64>(x, a);
    let ordered = bor(b, le_ab, le_ba);
    let un = bnot(b, ordered);
    let ltf = bsel64(b, lt, CR_LT, 0);
    let gtf = bsel64(b, gt, CR_GT, 0);
    let eqf = bsel64(b, eq, CR_EQ, 0);
    let unf = bsel64(b, un, CR_SO, 0);
    let f1 = b.or(ltf, gtf);
    let f2 = b.or(eqf, unf);
    let f = b.or(f1, f2);
    set_crf(b, bf, f);
}

/// CR1 = FP 例外フラグ（近似: 何もしない）。
fn record_cr1<B: Backend>(_b: &mut B) {}

/// FP の単項（frsp/fcti*/fcfi*/fneg/fmr/fnabs/fabs/fsqrt/fri*/fcpsgn/ftdiv/ftsqrt）。
fn fp_xo10<B: Backend>(b: &mut B, word: u32, xo10: u32, t: u8, a: u8, bb: u8) -> Option<B::V<W64>> {
    let _ = t;
    let _ = word;
    let _ = a;
    let v: B::V<W64> = match xo10 {
        // frsp: f32 精度に丸める。
        12 => {
            let x = fpr(b, bb);
            let w = b.fcvt_ff::<W64, W32>(x, 0);
            b.fcvt_ff::<W32, W64>(w, 0)
        }
        // fctiw/fctiwz/fctiwu/fctiwuz。
        14 => {
            let x = fpr(b, bb);
            let w = b.fcvt_s32::<W64>(x, 0);
            b.sext::<W32, W64>(w)
        }
        15 => {
            let x = fpr(b, bb);
            let w = b.fcvt_s32::<W64>(x, 1);
            b.sext::<W32, W64>(w)
        }
        142 => {
            let x = fpr(b, bb);
            let w = b.fcvt_u32::<W64>(x, 0);
            b.zext::<W32, W64>(w)
        }
        143 => {
            let x = fpr(b, bb);
            let w = b.fcvt_u32::<W64>(x, 1);
            b.zext::<W32, W64>(w)
        }
        // fctid/fctidz/fctidu/fctiduz。
        814 => {
            let x = fpr(b, bb);
            b.fcvt_s64::<W64>(x, 0)
        }
        815 => {
            let x = fpr(b, bb);
            b.fcvt_s64::<W64>(x, 1)
        }
        942 => {
            let x = fpr(b, bb);
            b.fcvt_u64::<W64>(x, 0)
        }
        943 => {
            let x = fpr(b, bb);
            b.fcvt_u64::<W64>(x, 1)
        }
        // fcfid/fcfidu。
        846 => {
            let x = fpr(b, bb);
            b.fcvt_from_s64::<W64>(x, 0)
        }
        974 => {
            let x = fpr(b, bb);
            b.fcvt_from_u64::<W64>(x, 0)
        }
        // fneg/fmr/fnabs/fabs。
        40 => {
            let x = fpr(b, bb);
            let __h225 = k(b, 1 << 63);
            b.xor(x, __h225)
        }
        72 => fpr(b, bb),
        136 => {
            let x = fpr(b, bb);
            let __h226 = k(b, 1 << 63);
            b.or(x, __h226)
        }
        264 => {
            let x = fpr(b, bb);
            let __h227 = k(b, !(1u64 << 63));
            b.and(x, __h227)
        }
        // fsqrt（A 形式でも見えるが XO10 で先に見る）。
        22 => {
            let x = fpr(b, bb);
            b.fsqrt::<W64>(x)
        }
        // frin/friz/frip/frim: 整数値に丸める。s64 往復で近似。
        392 | 424 | 456 | 488 => {
            let x = fpr(b, bb);
            let rm = match xo10 {
                424 => 1,
                _ => 0,
            };
            let i = b.fcvt_s64::<W64>(x, rm);
            b.fcvt_from_s64::<W64>(i, 0)
        }
        // fcpsgn: 符号を x から y へ。
        8 => {
            let x = fpr(b, a);
            let y = fpr(b, bb);
            let __h228 = k(b, 1 << 63);
            let sign = b.and(x, __h228);
            let __h229 = k(b, !(1u64 << 63));
            let mag = b.and(y, __h229);
            b.or(sign, mag)
        }
        _ => return None,
    };
    Some(v)
}

/// op63: 倍精度 FP と FPSCR 系。
#[allow(clippy::too_many_lines)]
pub fn x63<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let xo10 = (word >> 1) & 0x3ff;
    let xo5 = (word >> 1) & 0x1f;
    let t = ((word >> 21) & 31) as u8;
    let a = ((word >> 16) & 31) as u8;
    let bb = ((word >> 11) & 31) as u8;
    let c = ((word >> 6) & 31) as u8;
    let rc = word & 1 != 0;
    // X 形式（XO10）の一致を先に見る。
    if let Some(v) = fp_xo10(b, word, xo10, t, a, bb) {
        set_fpr(b, t, v);
        if rc {
            record_cr1(b);
        }
        return Ok(());
    }
    match xo10 {
        0 | 32 => {
            // fcmpu/fcmpo。
            let x = fpr(b, a);
            let y = fpr(b, bb);
            do_fcmp(b, ((word >> 23) & 7) as u8, x, y);
            Ok(())
        }
        128 => {
            // ftdiv: 除算可能性検査。近似で LT=0,GT=1,EQ=0,SO=0。
            let f = k(b, CR_GT);
            set_crf(b, ((word >> 23) & 7) as u8, f);
            Ok(())
        }
        160 => {
            // ftsqrt。
            let f = k(b, CR_GT);
            set_crf(b, ((word >> 23) & 7) as u8, f);
            Ok(())
        }
        583 => {
            // mffs: FPSCR を FPR に写す。
            let v = b.get(fpscr_ref());
            set_fpr(b, t, v);
            Ok(())
        }
        711 => {
            // mtfsf: FLM で指定したフィールドを FPRB で上書き。
            let flm = ((word >> 17) & 0xff) as u64;
            let mut mask = 0u64;
            for i in 0..8u64 {
                if flm & (0x80 >> i) != 0 {
                    mask |= 0xf << (28 - 4 * i);
                }
            }
            let fv = fpr(b, bb);
            let __h230 = k(b, mask);
            let ins = b.and(fv, __h230);
            let cur = b.get(fpscr_ref());
            let __h231 = k(b, !mask);
            let keep = b.and(cur, __h231);
            let v = b.or(ins, keep);
            b.set(fpscr_ref(), v);
            Ok(())
        }
        38 | 70 => {
            // mtfsb1/mtfsb0。FPSCR の bit BT（IBM 0–31、LE では 31–BT）。
            let bf = ((word >> 21) & 31) as u64;
            let cur = b.get(fpscr_ref());
            let __h232 = k(b, 1 << (31 - bf));
            let v = if xo10 == 38 {
                b.or(cur, __h232)
            } else {
                let __h233 = k(b, !(1u64 << (31 - bf)));
                b.and(cur, __h233)
            };
            b.set(fpscr_ref(), v);
            Ok(())
        }
        134 => {
            // mtfsfi: フィールド BF（bits25:23）に IMM（bits15:12）を書く。
            let bf = ((word >> 23) & 7) as u64;
            let imm = ((word >> 12) & 0xf) as u64;
            let sh = 28 - 4 * bf;
            let cur = b.get(fpscr_ref());
            let __h234 = k(b, !(0xfu64 << sh));
            let keep = b.and(cur, __h234);
            let put = k(b, imm << sh);
            let v = b.or(keep, put);
            b.set(fpscr_ref(), v);
            Ok(())
        }
        64 => {
            // mcrfs: CR[bf] = FPSCR フィールド（クリアは近似で省略）。
            let bf = ((word >> 23) & 7) as u8;
            let cur = b.get(fpscr_ref());
            let sh = 28 - 4 * u64::from(bf);
            let __h236 = k(b, 0xf);
            let __h421 = k(b, sh);
            let __h235 = b.shr_l(cur, __h421);
            let f = b.and(__h235, __h236);
            set_crf(b, bf, f);
            Ok(())
        }
        _ => {
            // A 形式（XO5）。
            let v: B::V<W64> = match xo5 {
                21 => {
                    let x = fpr(b, a);
                    let y = fpr(b, bb);
                    b.fadd::<W64>(x, y)
                }
                20 => {
                    let x = fpr(b, a);
                    let y = fpr(b, bb);
                    b.fsub::<W64>(x, y)
                }
                25 => {
                    let x = fpr(b, a);
                    let y = fpr(b, c);
                    b.fmul::<W64>(x, y)
                }
                18 => {
                    let x = fpr(b, a);
                    let y = fpr(b, bb);
                    b.fdiv::<W64>(x, y)
                }
                29 => {
                    let x = fpr(b, a);
                    let y = fpr(b, c);
                    let z = fpr(b, bb);
                    b.fmadd::<W64>(x, y, z)
                }
                28 => {
                    let x = fpr(b, a);
                    let y = fpr(b, c);
                    let z = fpr(b, bb);
                    let __h237 = k(b, 0);
                    let nz = b.fsub::<W64>(__h237, z);
                    b.fmadd::<W64>(x, y, nz)
                }
                31 => {
                    let x = fpr(b, a);
                    let y = fpr(b, c);
                    let z = fpr(b, bb);
                    let p = b.fmadd::<W64>(x, y, z);
                    let __h238 = k(b, 0);
                    b.fsub::<W64>(__h238, p)
                }
                30 => {
                    let x = fpr(b, a);
                    let y = fpr(b, c);
                    let z = fpr(b, bb);
                    let __h239 = k(b, 0);
                    let nz = b.fsub::<W64>(__h239, z);
                    let p = b.fmadd::<W64>(x, y, nz);
                    let __h240 = k(b, 0);
                    b.fsub::<W64>(__h240, p)
                }
                23 => {
                    // fsel: A>=+0.0 ? C : B（符号ビットが 0 で非 NaN）。
                    let a0 = fpr(b, a);
                    let __h241 = k(b, 1 << 63);
                    let sm = b.and(a0, __h241);
                    let __h242 = k(b, 0);
                    let pos = b.cmp(Cmp::Eq, sm, __h242);
                    let le1 = b.fle::<W64>(a0, a0); // NaN でない
                    let ok = band(b, pos, le1);
                    let cx = fpr(b, c);
                    let bx = fpr(b, bb);
                    b.select(ok, cx, bx)
                }
                22 => {
                    let x = fpr(b, bb);
                    b.fsqrt::<W64>(x)
                }
                26 => {
                    // frsqrte: 1/sqrt の近似を正確な計算で返す。
                    let x = fpr(b, bb);
                    let sq = b.fsqrt::<W64>(x);
                    let __h243 = k(b, 0x3ff0_0000_0000_0000);
                    b.fdiv::<W64>(__h243, sq)
                }
                _ => return unimp(b, u64::from(xo10)),
            };
            set_fpr(b, t, v);
            if rc {
                record_cr1(b);
            }
            Ok(())
        }
    }
}

/// op59: 単精度 FP（A 形式）と fcfids/fcfidus/dtstsfi。
pub fn x59<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let xo10 = (word >> 1) & 0x3ff;
    let xo5 = (word >> 1) & 0x1f;
    let t = ((word >> 21) & 31) as u8;
    let a = ((word >> 16) & 31) as u8;
    let bb = ((word >> 11) & 31) as u8;
    let c = ((word >> 6) & 31) as u8;
    let rc = word & 1 != 0;
    // XO10 の単項（fcfids/fcfidus/dtstsfi 系）。
    match xo10 {
        334 => {
            // fcfids: s64 → f32。
            let x = fpr(b, bb);
            let v = b.fcvt_from_s64::<W64>(x, 0);
            let w = b.fcvt_ff::<W64, W32>(v, 0);
            let d = b.fcvt_ff::<W32, W64>(w, 0);
            set_fpr(b, t, d);
            if rc {
                record_cr1(b);
            }
            return Ok(());
        }
        462 => {
            // fcfidus。
            let x = fpr(b, bb);
            let v = b.fcvt_from_u64::<W64>(x, 0);
            let w = b.fcvt_ff::<W64, W32>(v, 0);
            let d = b.fcvt_ff::<W32, W64>(w, 0);
            set_fpr(b, t, d);
            if rc {
                record_cr1(b);
            }
            return Ok(());
        }
        931 => return Ok(()), // 未実装系: NOP 近似。
        _ => {}
    }
    // ---------------- DFP64（Z22/Z23 形式） ----------------
    // Z23: XO は pos23-30（word bits1-8）、RMC は pos21-22（bits9-10）。
    let xo8 = (word >> 1) & 0xff;
    let rmc2 = (word >> 9) & 3;
    let bf = t >> 2;
    match xo8 {
        3 | 35 | 67 | 99 | 227 => {
            // dqua=3, drrnd=35, dquai=67, drintx=99, drintn=227。
            let rmc = rmc2;
            let rm = {
                let r0 = (word >> 16) & 1; // drintx/drintn の R ビット
                eff_rm_imm(b, r0, rmc)
            };
            let w = match xo8 {
                3 => {
                    let xa = fpr(b, a);
                    let xb = fpr(b, bb);
                    d64_qua(b, xa, xb, rm)
                }
                35 => {
                    let xa = fpr(b, a);
                    let xb = fpr(b, bb);
                    let m63 = k(b, 0x3f);
                    let rs = b.and(xa, m63);
                    d64_rrnd(b, rs, xb, rm)
                }
                67 => {
                    // TE は符号付き 5 ビット（pos11-15）。
                    let te = ((word >> 16) & 31) as i32;
                    let te_s = (te << 27) >> 27;
                    let et = k(b, (te_s as i64 + 398) as u64);
                    let xb = fpr(b, bb);
                    d64_quantize(b, et, xb, rm, true)
                }
                99 => {
                    let xb = fpr(b, bb);
                    d64_rint(b, xb, rm, true)
                }
                _ => {
                    let xb = fpr(b, bb);
                    d64_rint(b, xb, rm, false)
                }
            };
            set_fpr(b, t, w);
            if rc {
                record_cr1(b);
            }
            return Ok(());
        }
        _ => {}
    }
    // Z22: XO は pos21-30 または 22-30（xo10 の下位）。フィールドは命令系ごと。
    match xo10 {
        2 | 514 | 34 | 546 => {
            // dadd=2, dsub=514, dmul=34, ddiv=546。
            let xa = fpr(b, a);
            let xb = fpr(b, bb);
            let rm = {
                let f = b.get(fpscr_ref());
                let m = k(b, 3);
                b.and(f, m)
            };
            let w = match xo10 {
                2 => d64_addsub(b, xa, xb, false, rm),
                514 => d64_addsub(b, xa, xb, true, rm),
                34 => d64_mul(b, xa, xb, rm),
                _ => d64_div(b, xa, xb, rm),
            };
            set_fpr(b, t, w);
            if rc {
                record_cr1(b);
            }
            return Ok(());
        }
        642 | 130 => {
            // dcmpu=642 / dcmpo=130。
            let xa = fpr(b, a);
            let xb = fpr(b, bb);
            let cr = d64_cmp(b, xa, xb, xo10 == 130);
            set_crf(b, bf, cr);
            fpscr_set_fpcc(b, cr);
            return Ok(());
        }
        _ => {}
    }
    // XO が pos22-30（9 ビット）で pos21 がオペランドフィールドに食われる系。
    let xo9 = (word >> 1) & 0x1ff;
    match xo9 {
        194 | 226 => {
            // dtstdc=194 / dtstdg=226。DCM は pos16-21（bits10-15）。
            let dcm = (word >> 10) & 0x3f;
            let xa = fpr(b, a);
            let cr = d64_tstclass(b, xa, dcm, xo9 == 226);
            set_crf(b, bf, cr);
            fpscr_set_fpcc(b, cr);
            return Ok(());
        }
        66 | 98 => {
            // dscli=66 / dscri=98。SH は pos16-21（bits10-15）。
            let sh = (word >> 10) & 0x3f;
            let xa = fpr(b, a);
            let w = d64_shift(b, xa, sh, xo9 == 66);
            set_fpr(b, t, w);
            return Ok(());
        }
        _ => {}
    }
    match xo10 {
        162 => {
            // dtstex。
            let xa = fpr(b, a);
            let xb = fpr(b, bb);
            let cr = d64_tstex(b, xa, xb);
            set_crf(b, bf, cr);
            fpscr_set_fpcc(b, cr);
            return Ok(());
        }
        674 | 675 => {
            // dtstsf=674（k=FRA&0x3f）/ dtstsfi=675（UIM 即値 pos10-15）。
            let xb = fpr(b, bb);
            let k6 = if xo10 == 674 {
                let xa = fpr(b, a);
                let m = k(b, 0x3f);
                b.and(xa, m)
            } else {
                k(b, u64::from((word >> 16) & 0x3f))
            };
            let cr = d64_tstsf(b, k6, xb);
            set_crf(b, bf, cr);
            fpscr_set_fpcc(b, cr);
            return Ok(());
        }
        258 => {
            // dctdp：FRB の下位 32 ビットの decimal32 を decimal64 に。
            let xb = fpr(b, bb);
            let m32 = k(b, 0xffff_ffff);
            let w32 = b.and(xb, m32);
            let d = d32_dec(b, w32);
            let w = {
                let w_fin = d64_enc(b, d.sgn, d.be, d.cb);
                let infw = d64_inf(b, d.sgn);
                let nanw = d64_qnan(b, d.sgn);
                let w1 = b.select(d.inf, infw, w_fin);
                b.select(d.nan, nanw, w1)
            };
            set_fpr(b, t, w);
            let frf = d64_fprf(b, w);
            fpscr_set_fprf(b, frf);
            return Ok(());
        }
        770 => {
            // drsp：decimal64 → decimal32（下位 32 ビットに格納）。
            let xb = fpr(b, bb);
            let rm = {
                let f = b.get(fpscr_ref());
                let m = k(b, 3);
                b.and(f, m)
            };
            let w = d64_rsp(b, xb, rm);
            set_fpr(b, t, w);
            let frf = d64_fprf(b, w);
            fpscr_set_fprf(b, frf);
            return Ok(());
        }
        290 => {
            // dctfix：decimal64 → s64。
            let xb = fpr(b, bb);
            let rm = {
                let f = b.get(fpscr_ref());
                let m = k(b, 3);
                b.and(f, m)
            };
            let w = d64_ctfix(b, xb, rm);
            set_fpr(b, t, w);
            return Ok(());
        }
        802 => {
            // dcffix：s64 → decimal64。
            let xb = fpr(b, bb);
            let rm = {
                let f = b.get(fpscr_ref());
                let m = k(b, 3);
                b.and(f, m)
            };
            let w = d64_cffix(b, xb, rm);
            set_fpr(b, t, w);
            return Ok(());
        }
        354 => {
            // dxex。
            let xb = fpr(b, bb);
            let w = d64_dxex(b, xb);
            set_fpr(b, t, w);
            return Ok(());
        }
        866 => {
            // diex。
            let xa = fpr(b, a);
            let xb = fpr(b, bb);
            let w = d64_diex(b, xa, xb);
            set_fpr(b, t, w);
            return Ok(());
        }
        322 | 834 => {
            // ddedpd=322（SP=pos11-12）/ denbcd=834（S=pos11）。
            let xb = fpr(b, bb);
            let sp = (word >> 19) & 3;
            let s = (word >> 20) & 1;
            let w = if xo10 == 322 {
                d64_dedpd(b, xb, sp)
            } else {
                d64_denbcd(b, xb, s != 0)
            };
            set_fpr(b, t, w);
            return Ok(());
        }
        _ => {}
    }
    let v32: B::V<W32> = match xo5 {
        21 => {
            let __h244 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h244, 0);
            let __h245 = fpr(b, bb);
            let y = b.fcvt_ff::<W64, W32>(__h245, 0);
            b.fadd::<W32>(x, y)
        }
        20 => {
            let __h246 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h246, 0);
            let __h247 = fpr(b, bb);
            let y = b.fcvt_ff::<W64, W32>(__h247, 0);
            b.fsub::<W32>(x, y)
        }
        25 => {
            let __h248 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h248, 0);
            let __h249 = fpr(b, c);
            let y = b.fcvt_ff::<W64, W32>(__h249, 0);
            b.fmul::<W32>(x, y)
        }
        18 => {
            let __h250 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h250, 0);
            let __h251 = fpr(b, bb);
            let y = b.fcvt_ff::<W64, W32>(__h251, 0);
            b.fdiv::<W32>(x, y)
        }
        29 => {
            let __h252 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h252, 0);
            let __h253 = fpr(b, c);
            let y = b.fcvt_ff::<W64, W32>(__h253, 0);
            let __h254 = fpr(b, bb);
            let z = b.fcvt_ff::<W64, W32>(__h254, 0);
            b.fmadd::<W32>(x, y, z)
        }
        28 => {
            let __h255 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h255, 0);
            let __h256 = fpr(b, c);
            let y = b.fcvt_ff::<W64, W32>(__h256, 0);
            let __h257 = fpr(b, bb);
            let z = b.fcvt_ff::<W64, W32>(__h257, 0);
            let __h258 = k32(b, 0);
            let nz = b.fsub::<W32>(__h258, z);
            b.fmadd::<W32>(x, y, nz)
        }
        31 => {
            let __h259 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h259, 0);
            let __h260 = fpr(b, c);
            let y = b.fcvt_ff::<W64, W32>(__h260, 0);
            let __h261 = fpr(b, bb);
            let z = b.fcvt_ff::<W64, W32>(__h261, 0);
            let p = b.fmadd::<W32>(x, y, z);
            let __h262 = k32(b, 0);
            b.fsub::<W32>(__h262, p)
        }
        30 => {
            let __h263 = fpr(b, a);
            let x = b.fcvt_ff::<W64, W32>(__h263, 0);
            let __h264 = fpr(b, c);
            let y = b.fcvt_ff::<W64, W32>(__h264, 0);
            let __h265 = fpr(b, bb);
            let z = b.fcvt_ff::<W64, W32>(__h265, 0);
            let __h266 = k32(b, 0);
            let nz = b.fsub::<W32>(__h266, z);
            let p = b.fmadd::<W32>(x, y, nz);
            let __h267 = k32(b, 0);
            b.fsub::<W32>(__h267, p)
        }
        24 => {
            let __h268 = fpr(b, bb);
            // fres: 1/a の近似。
            let x = b.fcvt_ff::<W64, W32>(__h268, 0);
            let __h269 = k32(b, 0x3f80_0000);
            b.fdiv::<W32>(__h269, x)
        }
        26 => {
            let __h270 = fpr(b, bb);
            // frsqrtes: 1/sqrt の近似。
            let x = b.fcvt_ff::<W64, W32>(__h270, 0);
            let sq = b.fsqrt::<W32>(x);
            let __h271 = k32(b, 0x3f80_0000);
            b.fdiv::<W32>(__h271, sq)
        }
        22 => {
            let __h272 = fpr(b, bb);
            let x = b.fcvt_ff::<W64, W32>(__h272, 0);
            b.fsqrt::<W32>(x)
        }
        _ => return unimp(b, u64::from(xo10)),
    };
    let d = b.fcvt_ff::<W32, W64>(v32, 0);
    set_fpr(b, t, d);
    if rc {
        record_cr1(b);
    }
    Ok(())
}
