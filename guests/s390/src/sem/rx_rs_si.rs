// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の RX/RS/SI 形式（ロード・演算・シフト・分岐）命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W32, W64};

use super::rr_dispatch::dr_body;
use super::rxy_rie::{clm_body, icm_body, stcm_body};
use super::state::*;
use super::string_ss::{clcle, mvcle};

// ======================== RX/RS/SI/RI ========================

/// RX 形式のロード・演算・分岐。`w` は 32 ビット。
pub fn rx<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    let (r, x2, b2, d) = (r1(w), f3(w), b2f(w), d2(w));
    let a = ea(b, x2, b2, d as i64);
    match insn {
        La | Lae => {
            // 64 ビットアドレス指定モードでは実効アドレスを 64 ビット全部
            // 書く。ESA（31 ビット）では下位 32 ビットの書き換え。
            let m = b.get(amask_ref());
            let __h202 = k(b, u64::MAX);

            let is64 = b.cmp(Cmp::Eq, m, __h202);
            let __h205 = g(b, r);
            let __h206 = k(b, 0xffff_ffff_0000_0000);

            let hi = b.and(__h205, __h206);
            let __h207 = b.trunc::<W64, W32>(a);

            let lo = b.zext::<W32, W64>(__h207);
            let __h204 = b.or(hi, lo);

            let v = b.select(is64, a, __h204);
            set_g(b, r, v);
            Ok(())
        }
        Ic => {
            // IC はビット 56–63（最下位バイト）だけを更新する。
            let __h204 = b.load::<W8>(a, RD)?;

            let byte = b.zext::<W8, W64>(__h204);
            let old = g(b, r);
            let __hk = k(b, 0xffff_ffff_ffff_ff00);
            let hi = b.and(old, __hk);
            let v = b.or(hi, byte);
            set_g(b, r, v);
            Ok(())
        }
        Stc => {
            let __h206 = g(b, r);

            let v = b.trunc::<W64, W8>(__h206);
            b.store::<W8>(a, v, WR)?;
            Ok(())
        }
        Sth => store_r(b, r, a, 2),
        St => store_r(b, r, a, 4),
        Lh => {
            let v = ldx(b, a, 2, true)?;
            let __h207 = b.trunc::<W64, W32>(v);

            set_g32(b, r, __h207);
            Ok(())
        }
        L => {
            let v = ldx(b, a, 4, false)?;
            let __h208 = b.trunc::<W64, W32>(v);

            set_g32(b, r, __h208);
            Ok(())
        }
        Bal | Bas => {
            let ret = k(b, pc.wrapping_add(4));
            set_g(b, r, ret);
            b.jump(a);
            Ok(())
        }
        Bct => {
            let __h209 = g(b, r);
            let __h210 = k(b, 1);

            let v = b.sub(__h209, __h210);
            let __h211 = b.trunc::<W64, W32>(v);

            set_g32(b, r, __h211);
            let __h213 = k(b, 0xffff_ffff);
            let __h212 = b.and(v, __h213);
            let __h214 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, __h212, __h214);
            b.if_then_else(
                nz,
                |bb| {
                    bb.jump(a);
                    Ok(())
                },
                |_| Ok(()),
            )
        }
        Bc => cjump(b, r, a),
        Ch => {
            let __h215 = ldx(b, a, 2, true)?;

            let v = b.trunc::<W64, W32>(__h215);
            cmp32(b, r, v, true)
        }
        C => {
            let __h216 = ldx(b, a, 4, false)?;

            let v = b.trunc::<W64, W32>(__h216);
            cmp32(b, r, v, true)
        }
        Cl => {
            let __h217 = ldx(b, a, 4, false)?;

            let v = b.trunc::<W64, W32>(__h217);
            cmp32(b, r, v, false)
        }
        Ah | Sh => {
            let __h218 = ldx(b, a, 2, true)?;

            let v = b.trunc::<W64, W32>(__h218);
            arith32(b, r, v, insn == Sh)
        }
        A | S => {
            let __h219 = ldx(b, a, 4, false)?;

            let v = b.trunc::<W64, W32>(__h219);
            arith32(b, r, v, insn == S)
        }
        Al | Sl => {
            let __h220 = ldx(b, a, 4, false)?;

            let v = b.trunc::<W64, W32>(__h220);
            arith32l(b, r, v, insn == Sl)
        }
        N | O | X => {
            let __h221 = ldx(b, a, 4, false)?;

            let v = b.trunc::<W64, W32>(__h221);
            let op = match insn {
                N => 0,
                O => 1,
                _ => 2,
            };
            log32(b, r, v, op)
        }
        Mh => {
            let m = ldx(b, a, 2, true)?;
            let __h223 = g(b, r);
            let __h222 = b.trunc::<W64, W32>(__h223);

            let v = b.sext::<W32, W64>(__h222);
            let p = b.mul::<W64>(v, m);
            let __h224 = b.trunc::<W64, W32>(p);

            set_g32(b, r, __h224);
            Ok(())
        }
        Mulw => {
            // M: 偶奇ペア × mem32。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let m = ldx(b, a, 4, true)?;
            let __h226 = g(b, r + 1);
            let __h225 = b.trunc::<W64, W32>(__h226);

            let v = b.sext::<W32, W64>(__h225);
            let p = b.mul::<W64>(v, m);
            // 積はペアの下位 32 ビットずつに置く（上位 32 ビットは保持）。
            let __h228 = k(b, 32);
            let __h227 = b.shr_l::<W64>(p, __h228);
            let hi = b.trunc::<W64, W32>(__h227);
            let lo = b.trunc::<W64, W32>(p);
            set_g32(b, r, hi);
            set_g32(b, r + 1, lo);
            Ok(())
        }
        Ms => {
            let m = ldx(b, a, 4, true)?;
            let __h230 = g(b, r);
            let __h229 = b.trunc::<W64, W32>(__h230);

            let v = b.sext::<W32, W64>(__h229);
            let p = b.mul::<W64>(v, m);
            let __h231 = b.trunc::<W64, W32>(p);

            set_g32(b, r, __h231);
            Ok(())
        }
        D => {
            let m = ldx(b, a, 4, true)?;
            dr_body(b, r, m)
        }
        Cvb => unimp(b, 0x4f), // CVB（10 進変換）は範囲外。
        Cvd => unimp(b, 0x4e), // CVD も同じ。
        Ex => unimp(b, 0x44),  // EX（ execute ）は範囲外。
        // BFP メモリ形式（HFP ロード・ストアはレジスタのビットをそのまま運ぶ）。
        Le => {
            let __h232 = b.load::<W32>(a, RD)?;

            let v = b.zext::<W32, W64>(__h232);
            let cur = b.get(Fpr(r & 15).state());
            let __h235 = k(b, 0);
            let __h234 = b.and(v, __h235);
            let __h238 = k(b, 32);
            let __h237 = b.shl::<W64>(v, __h238);
            let __h240 = k(b, 0xffff_ffff);
            let __h239 = b.and(cur, __h240);

            let __h236 = b.or(__h237, __h239);

            let __h233 = b.or(__h234, __h236);

            b.set(Fpr(r & 15).state(), __h233);
            Ok(())
        }
        Ld => {
            let v = b.load::<W64>(a, RD)?;
            b.set(Fpr(r & 15).state(), v);
            Ok(())
        }
        Ste => {
            let v = b.get(Fpr(r & 15).state());
            let __h243 = k(b, 32);
            let __h242 = b.shr_l::<W64>(v, __h243);
            let __h241 = b.trunc::<W64, W32>(__h242);

            b.store::<W32>(a, __h241, WR)?;
            Ok(())
        }
        Std => {
            let v = b.get(Fpr(r & 15).state());
            b.store::<W64>(a, v, WR)?;
            Ok(())
        }
        // HFP の算術・比較（AD/SD/MD/DD/CD/MXD/AW/SW/AU/SU/AE/SE/MDE/DE/CE）は範囲外。
        _ => unimp(b, w & 0xffff_ffff),
    }
}

/// RS/SI 形式（stm/lm/シフト/tm/mvi/ni/cli/oi/xi/mvcle/clcle/bx 等）。
pub fn rs<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    let (r, f3v, b2, d) = (r1(w), f3(w), b2f(w), d2(w));
    match insn {
        Stm | Lm | Lam | Stam => {
            // r3–r1 を連続ワードとして書く/読む（wrap-around）。
            let base = ea(b, 0, b2, d as i64);
            let r3 = f3v;
            let mut i = r;
            loop {
                let off = k(b, u64::from((i.wrapping_sub(r)) & 15) * 4);
                let a = b.add(base, off);
                if insn == Stm || insn == Stam {
                    let v = if insn == Stam {
                        b.get(Acr(i).state())
                    } else {
                        g(b, i)
                    };
                    let __h244 = b.trunc::<W64, W32>(v);

                    b.store::<W32>(a, __h244, WR)?;
                } else {
                    let __h245 = b.load::<W32>(a, RD)?;

                    let v = b.zext::<W32, W64>(__h245);
                    if insn == Lam {
                        b.set(Acr(i).state(), v);
                    } else {
                        let __h246 = b.trunc::<W64, W32>(v);

                        set_g32(b, i, __h246);
                    }
                }
                if i == r3 {
                    break;
                }
                i = (i + 1) & 15;
            }
            Ok(())
        }
        Srl | Sll | Sra | Sla | Srdl | Sldl | Srda | Slda => shift_r(b, insn, w),
        Tm | Ni | Cli | Oi | Xi | Mvi => si_op(b, insn, w),
        Ts => {
            // TS: 読んで CC（最左ビットが 1 なら CC1、0 なら CC0）、0xff を書く。
            let a = ea(b, 0, b2, d as i64);
            let __h247 = b.load::<W8>(a, RD)?;

            let v = b.zext::<W8, W64>(__h247);
            let __h2x = k(b, 0x80);
            let tb = b.and(v, __h2x);
            let __h248 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, tb, __h248);
            let __h250 = k(b, 1);
            let __h251 = k(b, 0);

            let __h249 = b.select(nz, __h250, __h251);

            b.set(cc_ref(), __h249);
            let __h252 = b.konst::<W8>(0xff);

            b.store::<W8>(a, __h252, WR)?;
            Ok(())
        }
        Brxh | Brxle | Bxh | Bxle => bx(b, insn, w, pc),
        Diag => unimp(b, 0x83),
        Stnsm | Stosm => {
            // STNSM/STOSM: アクセスレジスタ操作（ユーザーモードでは実質 no-op）。
            let a = ea(b, 0, b2, d as i64);
            let v = g(b, r);
            let __h253 = b.trunc::<W64, W8>(v);

            b.store::<W8>(a, __h253, WR)?;
            Ok(())
        }
        Mvcle => mvcle(b, w, pc),
        Clcle => clcle(b, w, pc),
        Icm => {
            // ICM: 下位 32 ビット（バイト 4–7）へマスク選択で挿入。
            let a = ea(b, 0, b2, d as i64);
            icm_body(b, r, f3v, a, 4, false)
        }
        Stcm => {
            let a = ea(b, 0, b2, d as i64);
            stcm_body(b, r, f3v, a, 4, false)
        }
        Clm => {
            // CLM: 下位 32 ビットのマスク選択バイトとメモリ比較。
            let a = ea(b, 0, b2, d as i64);
            clm_body(b, r, f3v, a, 4, false)
        }
        Cs => {
            // CS: 32 ビット CAS（r1 下位=期待値、r3 下位=新値）。
            let a = ea(b, 0, b2, d as i64);
            let __h400 = g(b, r);
            let old = b.trunc::<W64, W32>(__h400);
            let __h401 = g(b, f3v);
            let new = b.trunc::<W64, W32>(__h401);
            let got = b.cmpxchg::<W32>(a, old, new, WR)?;
            let eq = b.cmp(Cmp::Eq, got, old);
            b.if_then_else(
                eq,
                |bb| {
                    let __h402 = bb.konst::<W64>(0);
                    bb.set(cc_ref(), __h402);
                    Ok(())
                },
                |bb| {
                    set_g32(bb, r, got);
                    let __h403 = bb.konst::<W64>(1);
                    bb.set(cc_ref(), __h403);
                    Ok(())
                },
            )
        }
        Cds => {
            // CDS: 64 ビット CAS = ペアの下位 32 ビット 2 個
            //（r1/r1+1 の下位半分 = 期待値、r3/r3+1 の下位半分 = 新値）。
            if r & 1 != 0 || f3v & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let a = ea(b, 0, b2, d as i64);
            let __hc0 = g(b, r);
            let old0 = b.trunc::<W64, W32>(__hc0);
            let __hc1 = g(b, r + 1);
            let old1 = b.trunc::<W64, W32>(__hc1);
            let m0 = b.load::<W32>(a, RD)?;
            let same = {
                let e0 = b.cmp(Cmp::Eq, m0, old0);
                let __h404 = k(b, 4);
                let a1 = b.add(a, __h404);
                let m1 = b.load::<W32>(a1, RD)?;
                let e1 = b.cmp(Cmp::Eq, m1, old1);
                band(b, e0, e1)
            };
            b.if_then_else(
                same,
                |bb| {
                    let __hn0 = g(bb, f3v);
                    let n0 = bb.trunc::<W64, W32>(__hn0);
                    bb.store::<W32>(a, n0, WR)?;
                    let __h405 = bb.konst::<W64>(4);
                    let a1 = bb.add(a, __h405);
                    let __hn1 = g(bb, f3v + 1);
                    let n1 = bb.trunc::<W64, W32>(__hn1);
                    bb.store::<W32>(a1, n1, WR)?;
                    let __h406 = bb.konst::<W64>(0);
                    bb.set(cc_ref(), __h406);
                    Ok(())
                },
                |bb| {
                    let __h407 = bb.konst::<W64>(4);
                    let a1 = bb.add(a, __h407);
                    let m1 = bb.load::<W32>(a1, RD)?;
                    set_g32(bb, r, m0);
                    set_g32(bb, r + 1, m1);
                    let __h408 = bb.konst::<W64>(1);
                    bb.set(cc_ref(), __h408);
                    Ok(())
                },
            )
        }
        X08 | X09 => unimp(b, w & 0xffff),
        _ => unimp(b, w & 0xffff_ffff),
    }
}

/// RS のシフト群。アドレスは変位+b2（x2 フィールドなし）で下位 6 ビット。
fn shift_r<B: Backend>(b: &mut B, insn: crate::Insn, w: u64) -> Flow<B> {
    use crate::Insn::*;
    let (r, _r3, b2, d) = (r1(w), f3(w), b2f(w), d2(w));
    let a = ea(b, 0, b2, d as i64);
    let __h254 = k(b, 63);

    let n = b.and(a, __h254);
    match insn {
        Srl | Sra | Sll | Sla => {
            let __h256 = g(b, r);
            let __h255 = b.trunc::<W64, W32>(__h256);

            let v = b.zext::<W32, W64>(__h255);
            let (out, ovf) = match insn {
                Srl => (b.shr_l::<W64>(v, n), bfalse(b)),
                Sll => {
                    let __h257 = b.shl::<W64>(v, n);
                    let __h258 = k(b, 0xffff_ffff);

                    (b.and(__h257, __h258), bfalse(b))
                }
                Sra => {
                    let __h260 = b.trunc::<W64, W32>(v);

                    let __h259 = b.sext::<W32, W64>(__h260);
                    (b.shr_a::<W64>(__h259, n), bfalse(b))
                }
                _ => {
                    let __h261 = b.trunc::<W64, W32>(v);

                    // SLA: 符号左シフト。オーバーフローで CC3（近似: シフト後の
                    // 32 ビットが元の符号と違う/上位に食い込んだら）。
                    let sv = b.sext::<W32, W64>(__h261);
                    let sh = b.shl::<W64>(sv, n);
                    let back = b.shr_a::<W64>(sh, n);
                    let neq = b.cmp(Cmp::Ne, back, sv);
                    let __h262 = k(b, 0xffff_ffff);

                    (b.and(sh, __h262), neq)
                }
            };
            let o32 = b.trunc::<W64, W32>(out);
            set_g32(b, r, o32);
            let s = b.sext::<W32, W64>(o32);
            if insn == Sla {
                // SRL/SLL/SRA は CC を設定しない（SLA のみ 0/1/2/3）。
                cc_signed(b, s, ovf);
            }
            Ok(())
        }
        Srdl | Sldl | Srda | Slda => {
            // 偶奇ペアの 64 ビットシフト。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let __h264 = g(b, r);
            let __h263 = b.trunc::<W64, W32>(__h264);

            let hi = b.zext::<W32, W64>(__h263);
            let __h266 = g(b, r + 1);
            let __h265 = b.trunc::<W64, W32>(__h266);

            let lo = b.zext::<W32, W64>(__h265);
            let __h268 = k(b, 32);
            let __h267 = b.shl::<W64>(hi, __h268);

            let v = b.or(__h267, lo);
            let (out, ovf) = match insn {
                Srdl => (b.shr_l::<W64>(v, n), bfalse(b)),
                Sldl => (b.shl::<W64>(v, n), bfalse(b)),
                Srda => (b.shr_a::<W64>(v, n), bfalse(b)),
                _ => {
                    let sh = b.shl::<W64>(v, n);
                    let back = b.shr_a::<W64>(sh, n);
                    let neq = b.cmp(Cmp::Ne, back, v);
                    (sh, neq)
                }
            };
            let __h271 = k(b, 32);
            let __h270 = b.shr_l::<W64>(out, __h271);
            let __h269 = b.trunc::<W64, W32>(__h270);

            set_g32(b, r, __h269);
            let __h272 = b.trunc::<W64, W32>(out);

            set_g32(b, r + 1, __h272);
            if insn == Slda {
                // SRDL/SLDL/SRDA は CC を設定しない（SLDA のみ）。
                cc_signed(b, out, ovf);
            }
            Ok(())
        }
        _ => unimp(b, w & 0xffff_ffff),
    }
}

/// SI 形式の即値演算（ni/oi/xi/cli/mvi/tm）。
fn si_op<B: Backend>(b: &mut B, insn: crate::Insn, w: u64) -> Flow<B> {
    use crate::Insn::*;
    let i2 = (w >> 16) & 0xff;
    let a = ea(b, 0, b2f(w), d2(w) as i64);
    let __h273 = b.load::<W8>(a, RD)?;

    let v = b.zext::<W8, W64>(__h273);
    let iv = k(b, i2);
    match insn {
        Mvi => {
            let __h274 = b.konst::<W8>(i2 as u8);

            b.store::<W8>(a, __h274, WR)?;
            Ok(())
        }
        Ni | Oi | Xi => {
            let r = match insn {
                Ni => b.and(v, iv),
                Oi => b.or(v, iv),
                _ => b.xor(v, iv),
            };
            let __h275 = b.trunc::<W64, W8>(r);

            b.store::<W8>(a, __h275, WR)?;
            let __h276 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, r, __h276);
            let __h278 = k(b, 1);
            let __h279 = k(b, 0);

            let __h277 = b.select(nz, __h278, __h279);

            b.set(cc_ref(), __h277);
            Ok(())
        }
        Cli => {
            cc_cmp(b, v, iv, false);
            Ok(())
        }
        Tm => {
            let r = b.and(v, iv);
            let __h280 = k(b, 0);

            let is0 = b.cmp(Cmp::Eq, r, __h280);
            let all = b.cmp(Cmp::Eq, r, iv);
            let __h281 = k(b, 0);
            let __h283 = k(b, 3);
            let __h284 = k(b, 1);

            let __h282 = b.select(all, __h283, __h284);

            // CC: 0=全部 0、1=混在、3=全部 1。
            let cc = b.select(is0, __h281, __h282);
            b.set(cc_ref(), cc);
            Ok(())
        }
        _ => unimp(b, w & 0xffff_ffff),
    }
}

/// BXH/BXLE 系の共通処理。PoP の奇偶規約: 増分は常に r3、比較値は
/// r3|1（r3 が奇数なら r3|1 == r3 で両方 r3）。`high` なら加算結果が
/// 比較値より大きいとき、なら low-or-equal のとき分岐する。
pub(super) fn bx_body<B: Backend>(
    b: &mut B,
    r: u8,
    r3: u8,
    target: B::V<W64>,
    is64: bool,
    high: bool,
) -> Flow<B> {
    let inc = r3;
    let lim = r3 | 1;
    if is64 {
        let cur = g(b, r);
        let i = g(b, inc);
        let v = b.add(cur, i);
        set_g(b, r, v);
        let l = g(b, lim);
        let c = if high {
            b.cmp(Cmp::GtS, v, l)
        } else {
            b.cmp(Cmp::LeS, v, l)
        };
        b.if_then_else(
            c,
            |bb| {
                bb.jump(target);
                Ok(())
            },
            |_| Ok(()),
        )
    } else {
        let cur = g(b, r);
        let i = g(b, inc);
        let v = b.add(cur, i);
        let v32 = b.trunc::<W64, W32>(v);
        set_g32(b, r, v32);
        let vs = b.sext::<W32, W64>(v32);
        let lw = g(b, lim);
        let lt = b.trunc::<W64, W32>(lw);
        let l = b.sext::<W32, W64>(lt);
        let c = if high {
            b.cmp(Cmp::GtS, vs, l)
        } else {
            b.cmp(Cmp::LeS, vs, l)
        };
        b.if_then_else(
            c,
            |bb| {
                bb.jump(target);
                Ok(())
            },
            |_| Ok(()),
        )
    }
}

/// BXH/BXLE（RS、絶対 D2(B2)）と BRXH/BRXLE（RSI、PC+I2*2）。
/// どちらも 32 ビット版。
fn bx<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    let (r, r3) = (r1(w), f3(w));
    let target = if matches!(insn, Brxh | Brxle) {
        // RSI: bytes 2-3 は符号つき 16 ビット相対（×2）。
        let i2 = (w as u16) as i16 as i64;
        k(b, pc.wrapping_add((i2 << 1) as u64))
    } else {
        // RS: 絶対 D2(B2)。
        ea(b, 0, b2f(w), d2(w) as i64)
    };
    let high = matches!(insn, Brxh | Bxh);
    bx_body(b, r, r3, target, false, high)
}
