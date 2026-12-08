// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の浮動小数点命令（転送・算術・変換・FSCA/FSRRA/FIPR/FTRV）である。

use polyisa_mem::Endian;
use polyisa_sem::{Backend, F32, F64, W32, W64};

use crate::Insn;

use super::state::{
    FPSCR_FR, FPSCR_PR, FPSCR_SZ, R, add_n, afr_get, afr_set, and_n, axd_get, bval, dr_get, dr_set,
    fpul_ref, fv_get, get_fpscr_bit, if_then_f, if_then_w, k, k64, kf, load_s, load2, nz, pair_get,
    pair_set, rget, rset, selv, set_fpscr_bit, set_t, store_s,
};

pub(super) fn exec_fp<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    endian: Endian,
) -> Result<(), B::Exit> {
    match insn {
        // ---- FP ----
        // fr[]/xf[] はビットイメージ。F32/F64 への解釈は trunc の
        // 再解釈で行う。FPSCR.FR で FR/XD バンクが入れ替わり、
        // SZ=1 で FMOV 系は 8 バイトの対転送、PR=1 で算術・比較・
        // FLOAT/FTRC/FNEG/FABS/FSQRT 系は DR ペアの倍精度として
        // 再解釈される（同一符号化の実行モード。独立符号化ではない）。
        // Ref: SPEC-SUPERH-SH4 §6.
        Insn::FmovSLd | Insn::FmovSLdp | Insn::FmovSIdxLd => {
            // fmov.s @Rm,FRn / @Rm+,FRn / @(R0,Rm),FRn。
            // ops = [n(FR), m(ベースR)]。SZ=1 は対転送（FR ペア。
            // n の奇数なら XDn）。@Rm+ の更新幅は SZ=1 で +8、
            // SZ=0 で +4。
            // Ref: SPEC-SUPERH-SH4 §6（FMOV @Rm+,DRn は "post-
            // incremented by 8"）。
            let base = rget(b, ops[1]);
            let ea = if insn == Insn::FmovSIdxLd {
                let r0 = R(0).get(b);
                b.add(base, r0)
            } else {
                base
            };
            let sz_v = get_fpscr_bit(b, FPSCR_SZ);
            let sz = nz(b, sz_v);
            b.if_then_else(
                sz,
                |b| {
                    let (hi, lo) = load2(b, ea, endian)?;
                    pair_set(b, ops[0], hi, lo)
                },
                |b| {
                    let v = load_s(b, ea, 4, true, endian)?;
                    afr_set(b, ops[0], v)
                },
            )?;
            if insn == Insn::FmovSLdp {
                let four = k(b, 4);
                let eight = k(b, 8);
                let inc = selv(b, sz, eight, four);
                let bump = b.add(ea, inc);
                rset(b, ops[1], bump);
            }
        }
        Insn::FmovSSt | Insn::FmovSStp | Insn::FmovSIdxSt => {
            // fmov.s FRm,@Rn / FRm,@-Rn / FRm,@(R0,Rn)。
            // ops = [n(ベースR), m(FR)]。SZ=1 は対転送（m の奇数なら
            // XDm）。@-Rn の先行減算は SZ=1 で -8、SZ=0 で -4。
            // Ref: SPEC-SUPERH-SH4 §6（FMOV DRm,@-Rn は "pre-
            // decremented by 8"）。
            let base = rget(b, ops[0]);
            let sz_v = get_fpscr_bit(b, FPSCR_SZ);
            let sz = nz(b, sz_v);
            let ea = if insn == Insn::FmovSIdxSt {
                let r0 = R(0).get(b);
                b.add(base, r0)
            } else if insn == Insn::FmovSStp {
                let four = k(b, 4);
                let eight = k(b, 8);
                let dec = selv(b, sz, eight, four);
                b.sub(base, dec)
            } else {
                base
            };
            b.if_then_else(
                sz,
                |b| {
                    let (hi, lo) = pair_get(b, ops[1]);
                    store_s(b, ea, hi, 4, endian)?;
                    let ea2 = add_n(b, ea, 4);
                    store_s(b, ea2, lo, 4, endian)
                },
                |b| {
                    let v = afr_get(b, ops[1]);
                    store_s(b, ea, v, 4, endian)
                },
            )?;
            if insn == Insn::FmovSStp {
                rset(b, ops[0], ea);
            }
        }
        Insn::FmovSD12Ld | Insn::FmovSD12St => {
            // SH-2A FPU の disp12 形式。disp は 4 倍スケール。
            // St: ops = [n(ベースR), m(FR), d]。Ld: ops = [n(FR),
            // m(ベースR), d]。
            let (fr_i, base_i) = if insn == Insn::FmovSD12Ld {
                (0usize, 1usize)
            } else {
                (1usize, 0usize)
            };
            let base = rget(b, ops[base_i]);
            let ea = add_n(b, base, ops[2] as u32 * 4);
            let sz_v = get_fpscr_bit(b, FPSCR_SZ);
            let sz = nz(b, sz_v);
            if insn == Insn::FmovSD12Ld {
                b.if_then_else(
                    sz,
                    |b| {
                        let (hi, lo) = load2(b, ea, endian)?;
                        pair_set(b, ops[fr_i], hi, lo)
                    },
                    |b| {
                        let v = load_s(b, ea, 4, true, endian)?;
                        afr_set(b, ops[fr_i], v)
                    },
                )?;
            } else {
                b.if_then_else(
                    sz,
                    |b| {
                        let (hi, lo) = pair_get(b, ops[fr_i]);
                        store_s(b, ea, hi, 4, endian)?;
                        let ea2 = add_n(b, ea, 4);
                        store_s(b, ea2, lo, 4, endian)
                    },
                    |b| {
                        let v = afr_get(b, ops[fr_i]);
                        store_s(b, ea, v, 4, endian)
                    },
                )?;
            }
        }
        Insn::FmovReg => {
            // fmov FRm,FRn — ビット転送。SZ=1 は対転送（FR ペア。
            // n/m それぞれの奇数ビットが立つ側は XDn/XDm で、
            // DRm→XDn・XDm→DRn・XDm→XDn の各組合せがこの一手で
            // 起きる）。fmov 系の転送幅は SZ だけで決まり PR は
            // 参照しない。
            // Ref: SPEC-SUPERH-SH4 §6 fmov 項（nnn0/mmm0=DR、
            // nnn1/mmm1=XD）。
            let sz_v = get_fpscr_bit(b, FPSCR_SZ);
            let pair = nz(b, sz_v);
            b.if_then_else(
                pair,
                |b| {
                    let (hi, lo) = pair_get(b, ops[1]);
                    pair_set(b, ops[0], hi, lo)
                },
                |b| {
                    let v = afr_get(b, ops[1]);
                    afr_set(b, ops[0], v)
                },
            )?;
        }
        Insn::Fadd | Insn::Fsub | Insn::Fmul | Insn::Fdiv => {
            // ops = [n, m]。PR=1 は DR ペアの倍精度（n/m は偶数基底
            // n&14）。それ以外は単精度。
            let pr_v = get_fpscr_bit(b, FPSCR_PR);
            let pr = nz(b, pr_v);
            b.if_then_else(
                pr,
                |b| {
                    let n = ops[0] & 14;
                    let m = ops[1] & 14;
                    let an = dr_get(b, n);
                    let am = dr_get(b, m);
                    let r = match insn {
                        Insn::Fadd => b.fadd::<F64>(an, am),
                        Insn::Fsub => b.fsub::<F64>(an, am),
                        Insn::Fmul => b.fmul::<F64>(an, am),
                        _ => b.fdiv::<F64>(an, am),
                    };
                    dr_set(b, n, r)
                },
                |b| {
                    let an_v = afr_get(b, ops[0]);
                    let am_v = afr_get(b, ops[1]);
                    let an: B::V<F32> = b.trunc(an_v);
                    let am: B::V<F32> = b.trunc(am_v);
                    let r = match insn {
                        Insn::Fadd => b.fadd::<F32>(an, am),
                        Insn::Fsub => b.fsub::<F32>(an, am),
                        Insn::Fmul => b.fmul::<F32>(an, am),
                        _ => b.fdiv::<F32>(an, am),
                    };
                    let v: B::V<W32> = b.zext(r);
                    afr_set(b, ops[0], v)
                },
            )?;
        }
        Insn::Fmac => {
            // FMAC は単精度固定（FRn += FR0*FRm。PR=1 でも単精度）。
            let an_v = afr_get(b, ops[0]);
            let am_v = afr_get(b, ops[1]);
            let a0v = afr_get(b, 0);
            let an: B::V<F32> = b.trunc(an_v);
            let am: B::V<F32> = b.trunc(am_v);
            let a0: B::V<F32> = b.trunc(a0v);
            let r = b.fmadd::<F32>(a0, am, an);
            let v: B::V<W32> = b.zext(r);
            afr_set(b, ops[0], v)?;
        }
        Insn::FcmpEq | Insn::FcmpGt => {
            // T = (Rn == Rm) / (Rn > Rm)。PR=1 は DR 比較。
            let pr_v = get_fpscr_bit(b, FPSCR_PR);
            let pr = nz(b, pr_v);
            let c = if_then_w(
                b,
                pr,
                |b| {
                    let an = dr_get(b, ops[0] & 14);
                    let am = dr_get(b, ops[1] & 14);
                    let cc = if insn == Insn::FcmpEq {
                        b.feq::<F64>(an, am)
                    } else {
                        b.flt::<F64>(am, an)
                    };
                    bval(b, cc)
                },
                |b| {
                    let an_v = afr_get(b, ops[0]);
                    let am_v = afr_get(b, ops[1]);
                    let an: B::V<F32> = b.trunc(an_v);
                    let am: B::V<F32> = b.trunc(am_v);
                    let cc = if insn == Insn::FcmpEq {
                        b.feq::<F32>(an, am)
                    } else {
                        b.flt::<F32>(am, an)
                    };
                    bval(b, cc)
                },
            );
            set_t(b, c);
        }
        Insn::Fsts => {
            // fsts fpul,FRn — FPUL を FRn へビット転送（単精度固定）。
            let v = b.get(fpul_ref());
            afr_set(b, ops[0], v)?;
        }
        Insn::Flds => {
            // flds FRm,fpul。
            let v = afr_get(b, ops[0]);
            b.set(fpul_ref(), v);
        }
        Insn::Float => {
            // float fpul,FRn。PR=1 は FPUL(i32)→DRn(倍精度)。
            let pr_v = get_fpscr_bit(b, FPSCR_PR);
            let pr = nz(b, pr_v);
            let x = b.get(fpul_ref());
            b.if_then_else(
                pr,
                |b| {
                    let r = b.fcvt_from_s32::<F64>(x, 0);
                    dr_set(b, ops[0] & 14, r)
                },
                |b| {
                    let r = b.fcvt_from_s32::<F32>(x, 0);
                    let v: B::V<W32> = b.zext(r);
                    afr_set(b, ops[0], v)
                },
            )?;
        }
        Insn::Ftrc => {
            // ftrc FRm,fpul（ゼロ方向切捨て）。PR=1 は DRm→i32。
            let pr_v = get_fpscr_bit(b, FPSCR_PR);
            let pr = nz(b, pr_v);
            let v = if_then_w(
                b,
                pr,
                |b| {
                    let a = dr_get(b, ops[0] & 14);
                    b.fcvt_s32::<F64>(a, 1)
                },
                |b| {
                    let av = afr_get(b, ops[0]);
                    let a: B::V<F32> = b.trunc(av);
                    b.fcvt_s32::<F32>(a, 1)
                },
            );
            b.set(fpul_ref(), v);
        }
        Insn::Fldi0 | Insn::Fldi1 => {
            // FLDI0/FLDI1 は単精度固定の命令で、PR には従わない。
            // 常に FRn へ 32 ビット定数を書く（0x00000000 /
            // 0x3f800000）。PR=1 での実行は規格上未定義だが、
            // 擬似コードは無条件の FRn 書き込みなのでそれに倣う。
            // Ref: SPEC-SUPERH-SH4A §10.3.8/§10.3.9（"FR[n] =
            // 0x00000000/0x3F800000"・PR=0 のみ有効）。
            let v = if insn == Insn::Fldi0 {
                k(b, 0)
            } else {
                k(b, 0x3f80_0000)
            };
            afr_set(b, ops[0], v)?;
        }
        Insn::Fneg | Insn::Fabs | Insn::Fsqrt => {
            // PR=1 は DR ペア上の単項演算。
            let pr_v = get_fpscr_bit(b, FPSCR_PR);
            let pr = nz(b, pr_v);
            b.if_then_else(
                pr,
                |b| {
                    let n = ops[0] & 14;
                    match insn {
                        Insn::Fneg => {
                            let w64: B::V<W64> = {
                                let v = dr_get(b, n);
                                b.trunc(v)
                            };
                            let sgn = k64(b, 0x8000_0000_0000_0000);
                            let v = b.xor(w64, sgn);
                            let r: B::V<F64> = b.trunc(v);
                            dr_set(b, n, r)
                        }
                        Insn::Fabs => {
                            let w64: B::V<W64> = {
                                let v = dr_get(b, n);
                                b.trunc(v)
                            };
                            let msk = k64(b, 0x7fff_ffff_ffff_ffff);
                            let v = b.and(w64, msk);
                            let r: B::V<F64> = b.trunc(v);
                            dr_set(b, n, r)
                        }
                        _ => {
                            let a = dr_get(b, n);
                            let r = b.fsqrt::<F64>(a);
                            dr_set(b, n, r)
                        }
                    }
                },
                |b| {
                    let v: B::V<W32> = match insn {
                        Insn::Fneg => {
                            let a = afr_get(b, ops[0]);
                            let sgn = k(b, 0x8000_0000);
                            b.xor(a, sgn)
                        }
                        Insn::Fabs => {
                            let a = afr_get(b, ops[0]);
                            and_n(b, a, 0x7fff_ffff)
                        }
                        _ => {
                            let av = afr_get(b, ops[0]);
                            let a: B::V<F32> = b.trunc(av);
                            let r = b.fsqrt::<F32>(a);
                            b.zext(r)
                        }
                    };
                    afr_set(b, ops[0], v)
                },
            )?;
        }
        // ---- FP 特殊・変換 ----
        Insn::Fschg => {
            // FPSCR.SZ の反転（対転送モードの切替）。
            let sz = get_fpscr_bit(b, FPSCR_SZ);
            let one = k(b, 1);
            let v = b.xor(sz, one);
            set_fpscr_bit(b, FPSCR_SZ, v);
        }
        Insn::Fpchg => {
            // FPSCR.PR の反転（単/倍精度モード切替。SH-4A）。
            let pr = get_fpscr_bit(b, FPSCR_PR);
            let one = k(b, 1);
            let v = b.xor(pr, one);
            set_fpscr_bit(b, FPSCR_PR, v);
        }
        Insn::Frchg => {
            // FPSCR.FR の反転（FR↔XD バンクの切替）。
            let fr = get_fpscr_bit(b, FPSCR_FR);
            let one = k(b, 1);
            let v = b.xor(fr, one);
            set_fpscr_bit(b, FPSCR_FR, v);
        }
        Insn::Fcnvsd => {
            // fcnvsd fpul,DRn — FPUL の f32 を倍精度へ変換。
            // ops = [n3（DR 基底 = n3*2）]。
            let w = b.get(fpul_ref());
            let s: B::V<F32> = b.trunc(w);
            let d = b.fcvt_ff::<F32, F64>(s, 0);
            dr_set(b, ops[0] * 2, d)?;
        }
        Insn::Fcnvds => {
            // fcnvds DRn,fpul — 倍精度を f32 へ変換して FPUL へ。
            let d = dr_get(b, ops[0] * 2);
            let s = b.fcvt_ff::<F64, F32>(d, 0);
            let v: B::V<W32> = b.zext(s);
            b.set(fpul_ref(), v);
        }
        Insn::Fsca => {
            // fsca fpul,DRn — FPUL[15:0] を角度（1 周=65536）として
            // FR[2*n3]=sin、FR[2*n3+1]=cos（二つの単精度）。
            // Ref: SPEC-SUPERH-SH4 §10（FSCA）。
            // sin/cos は範囲折り畳み＋minimax 近似（
            // 専用ユニットの精度・速度は近似的）。
            let x = b.get(fpul_ref());
            let a = and_n(b, x, 0xffff);
            let af = b.fcvt_from_u32::<F32>(a, 0);
            // θ = a * (2π/65536)。
            let scale = kf(b, 0x38c9_0fdb); // 2π/65536 = 9.5874e-5
            let th = b.fmul::<F32>(af, scale);
            let (sn, cs) = fsca_sincos(b, th);
            let base = ops[0] * 2;
            let sv: B::V<W32> = b.zext(sn);
            let cv: B::V<W32> = b.zext(cs);
            afr_set(b, base, sv)?;
            afr_set(b, base + 1, cv)?;
        }
        Insn::Fsrra => {
            // fsrra FRn — 1/√FRn（単精度。FRn>0 前提）。
            let av = afr_get(b, ops[0]);
            let a: B::V<F32> = b.trunc(av);
            let one = kf(b, 0x3f80_0000);
            let s = b.fsqrt::<F32>(a);
            let r = b.fdiv::<F32>(one, s);
            let v: B::V<W32> = b.zext(r);
            afr_set(b, ops[0], v)?;
        }
        Insn::Fipr => {
            // fipr FVm,FVn — 内積を FVn[3] へ。ops=[fvn, fvm]
            // （2 ビット番号、基底は *4）。
            let n = ops[0] * 4;
            let m = ops[1] * 4;
            let a0 = fv_get(b, n, 0);
            let b0 = fv_get(b, m, 0);
            let a1 = fv_get(b, n, 1);
            let b1 = fv_get(b, m, 1);
            let a2 = fv_get(b, n, 2);
            let b2 = fv_get(b, m, 2);
            let a3 = fv_get(b, n, 3);
            let b3 = fv_get(b, m, 3);
            let q01 = b.fmul::<F32>(a1, b1);
            let p = b.fmadd::<F32>(a0, b0, q01);
            let p2 = b.fmadd::<F32>(a2, b2, p);
            let r = b.fmadd::<F32>(a3, b3, p2);
            let v: B::V<W32> = b.zext(r);
            afr_set(b, n + 3, v)?;
        }
        Insn::Ftrv => {
            // ftrv xmtrx,FVn — XD バンクの 4×4 行列（列優先）で
            // FVn を変換。ops=[fvn]。out[i] = Σ_j M[i+4j]·v[j]。
            // Ref: SPEC-SUPERH-SH4 §10（FTRV は XD0-15 の行列）。
            let n = ops[0] * 4;
            let v0 = fv_get(b, n, 0);
            let v1 = fv_get(b, n, 1);
            let v2 = fv_get(b, n, 2);
            let v3 = fv_get(b, n, 3);
            for i in 0..4u64 {
                let m0w = axd_get(b, i);
                let m1w = axd_get(b, i + 4);
                let m2w = axd_get(b, i + 8);
                let m3w = axd_get(b, i + 12);
                let m0: B::V<F32> = b.trunc(m0w);
                let m1: B::V<F32> = b.trunc(m1w);
                let m2: B::V<F32> = b.trunc(m2w);
                let m3: B::V<F32> = b.trunc(m3w);
                let q01 = b.fmul::<F32>(m1, v1);
                let p = b.fmadd::<F32>(m0, v0, q01);
                let p2 = b.fmadd::<F32>(m2, v2, p);
                let r = b.fmadd::<F32>(m3, v3, p2);
                let w: B::V<W32> = b.zext(r);
                afr_set(b, n + i, w)?;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// FSCA の sin/cos（θ ∈ [0, 2π)）。`backend` の実数演算だけで構成する:
/// θ を [-π/2, π/2] に折り畳んで cephes 系の minimax 多項式で近似する。
/// （専用ユニットの精密さではなく数値近似）
// Ref: SPEC-SUPERH-SH4 §10.
fn fsca_sincos<B: Backend>(b: &mut B, th: B::V<F32>) -> (B::V<F32>, B::V<F32>) {
    // 定数群（f32 ビット列）。
    const PI_2: u32 = 0x3fc9_0fdb; // π/2
    const PI: u32 = 0x4049_0fdb; // π
    const PI3_2: u32 = 0x4096_cbe4; // 3π/2
    const PI2: u32 = 0x40c9_0fdb; // 2π
    let hpi2 = kf(b, PI_2);
    let hpi = kf(b, PI);
    let h3pi2 = kf(b, PI3_2);
    let h2pi = kf(b, PI2);
    // θ' の区画: q0 = θ<π/2, q1 = θ<3π/2。
    let q0 = b.flt::<F32>(th, hpi2);
    let q1 = b.flt::<F32>(th, h3pi2);
    // x = θ≤π/2 ? θ : (θ≤3π/2 ? π-θ : θ-2π)。
    let x_mid = b.fsub::<F32>(hpi, th);
    let x_hi = b.fsub::<F32>(th, h2pi);
    let x = if_then_f(b, q0, |_| th, |b| if_then_f(b, q1, |_| x_mid, |_| x_hi));
    // sin の minimax: x + x³·(c1 + x²(c2 + x²(c3 + x²c4)))
    // （cephes — 係数は SPEC-SUPERH ではなく汎用の近似式。）
    let c1 = kf(b, 0xbe2a_aaab); // -0.16666667
    let c2 = kf(b, 0x3c08_89cd); // 0.00833216
    let c3 = kf(b, 0xb94c_cce7); // -0.00019515296
    let c4 = kf(b, 0x35de_6f97); // 4.0599948e-6
    let x2 = b.fmul::<F32>(x, x);
    let p = b.fmadd::<F32>(x2, c4, c3);
    let p2 = b.fmadd::<F32>(x2, p, c2);
    let p3 = b.fmadd::<F32>(x2, p2, c1);
    let x3 = b.fmul::<F32>(x2, x);
    let sn = b.fmadd::<F32>(x3, p3, x);
    // cos = sin(θ + π/2) を同じ折り畳みで。
    let th2 = b.fadd::<F32>(th, hpi2);
    // th2 を [0,2π) に畳む（th2≥2π なら引く）。θ<3π/2 では th2<2π。
    let wrap = b.flt::<F32>(th, h3pi2);
    let th2 = if_then_f(b, wrap, |_| th2, |b| b.fsub::<F32>(th2, h2pi));
    let cq0 = b.flt::<F32>(th2, hpi2);
    let cq1 = b.flt::<F32>(th2, h3pi2);
    let cx_mid = b.fsub::<F32>(hpi, th2);
    let cx_hi = b.fsub::<F32>(th2, h2pi);
    let cx = if_then_f(
        b,
        cq0,
        |_| th2,
        |b| if_then_f(b, cq1, |_| cx_mid, |_| cx_hi),
    );
    let cx2 = b.fmul::<F32>(cx, cx);
    let c4b = kf(b, 0x35de_6f97);
    let c3b = kf(b, 0xb94c_cce7);
    let c2b = kf(b, 0x3c08_89cd);
    let c1b = kf(b, 0xbe2a_aaab);
    let cp = b.fmadd::<F32>(cx2, c4b, c3b);
    let cp2 = b.fmadd::<F32>(cx2, cp, c2b);
    let cp3 = b.fmadd::<F32>(cx2, cp2, c1b);
    let cx3 = b.fmul::<F32>(cx2, cx);
    let cs = b.fmadd::<F32>(cx3, cp3, cx);
    (sn, cs)
}
