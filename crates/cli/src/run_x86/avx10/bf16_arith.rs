// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10.2 の BF16 算術・FMA・比較・分類・MINMAX・ドット積命令である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::{Insn, MapDec, sem};
use polyisa_sem::Backend;
use polyisa_softfloat::{BF16, F16, F32, F64, Rm};

use super::{Avx10State, StepResult, bf_r, bf2f, bf64, bf64r, ftz16, ftz32, merge16, qnan16, rd16};

/// スカラ BF16 比較 `VCOMISBF16` を実行する。
pub(super) fn exec_vcomisbf16(env: &mut BareEnv, md: &MapDec, x: &[u8; 64], y: &[u8; 64]) -> bool {
    if md.insn != Insn::Vcomisbf16XvWv {
        return false;
    }
    let a = bf_r(x, 0);
    let c = bf_r(y, 0);
    let (zf, pf, cf) = if a.is_nan() || c.is_nan() {
        (1u32, 1u32, 1u32)
    } else {
        let av = bf64(a);
        let cv = bf64(c);
        if av == cv {
            (1, 0, 0)
        } else if av < cv {
            (0, 0, 1)
        } else {
            (0, 0, 0)
        }
    };
    let cur: u32 = env.backend.get(sem::eflags_ref());
    let mut f = cur & !(0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x800);
    f |= cf | (pf << 2) | (zf << 6);
    env.backend.set(sem::eflags_ref(), f);
    true
}

/// BF16 算術・FMA・比較・分類・VMINMAX・ドット積を実行する。
pub(super) fn exec(env: &mut BareEnv, s: &mut Avx10State<'_>) -> Option<StepResult> {
    let md = s.md;
    let insn = md.insn;
    match insn {
        Insn::VminmaxphXvHvWvIb
        | Insn::VminmaxpsXvHvWvIb
        | Insn::VminmaxpdXvHvWvIb
        | Insn::VminmaxsdXvHvWvIb
        | Insn::VminmaxshXvHvWvIb
        | Insn::VminmaxssXvHvWvIb => {
            let scalar = matches!(
                insn,
                Insn::VminmaxsdXvHvWvIb | Insn::VminmaxshXvHvWvIb | Insn::VminmaxssXvHvWvIb
            );
            let (ebw, eb) = if matches!(insn, Insn::VminmaxpdXvHvWvIb | Insn::VminmaxsdXvHvWvIb) {
                (8usize, 64u32)
            } else if matches!(insn, Insn::VminmaxpsXvHvWvIb | Insn::VminmaxssXvHvWvIb) {
                (4, 32)
            } else {
                (2, 16)
            };
            let lanes = if scalar { 1 } else { s.vbytes / ebw };
            let signbit = 1u64 << (eb - 1);
            let expbits = if eb == 64 {
                11
            } else if eb == 32 {
                8
            } else {
                5
            };
            let fracbits = eb - expbits - 1;
            let expmask = ((1u64 << expbits) - 1) << fracbits;
            let fracmask = (1u64 << fracbits) - 1;
            let quiet = 1u64 << (fracbits - 1);
            let rd = |v: &[u8; 64], i: usize| -> u64 {
                let mut x = 0u64;
                for j in 0..ebw {
                    x |= u64::from(v[i * ebw + j]) << (8 * j);
                }
                x
            };
            let num = |bits: u64| -> f64 {
                match eb {
                    64 => f64::from_bits(bits),
                    32 => f32::from_bits(bits as u32) as f64,
                    _ => {
                        f32::from_bits(F16::from_bits(bits).to_f32(Rm::Rne).0.bits() as u32) as f64
                    }
                }
            };
            for i in 0..lanes {
                if s.k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd(&s.old, i) };
                    for j in 0..ebw {
                        s.out[i * ebw + j] = (keep >> (8 * j)) as u8;
                    }
                    continue;
                }
                let mut aw = rd(&s.x, i);
                let mut bw = rd(&s.y, i);
                if eb != 16 && s.mxcsr & 0x40 != 0 {
                    for w in [&mut aw, &mut bw] {
                        if *w & expmask == 0 && *w & fracmask != 0 {
                            *w &= signbit;
                        }
                    }
                }
                let an = aw & expmask == expmask && aw & fracmask != 0;
                let bn = bw & expmask == expmask && bw & fracmask != 0;
                let op = md.imm & 3;
                let number = md.imm & 0x10 != 0;
                let mut r = if an || bn {
                    if number && !(an && bn) {
                        if an { bw } else { aw }
                    } else if an {
                        aw | quiet
                    } else {
                        bw | quiet
                    }
                } else {
                    let av = num(aw);
                    let bv = num(bw);
                    let mag = op >= 2;
                    let (xcmp, ycmp) = if mag { (av.abs(), bv.abs()) } else { (av, bv) };
                    let take_a = if xcmp < ycmp {
                        op == 0 || op == 2
                    } else if xcmp > ycmp {
                        op == 1 || op == 3
                    } else if av == 0.0 && bv == 0.0 {
                        let aneg = aw & signbit != 0;
                        let bneg = bw & signbit != 0;
                        if op == 0 || op == 2 {
                            aneg || !bneg
                        } else {
                            !aneg || bneg
                        }
                    } else if mag {
                        // magnitude tie は signed minimum/maximum に落ちる。
                        if av < bv {
                            op == 2
                        } else if av > bv {
                            op == 3
                        } else {
                            aw <= bw
                        }
                    } else {
                        aw <= bw
                    };
                    if take_a { aw } else { bw }
                };
                let rnan = r & expmask == expmask && r & fracmask != 0;
                if !rnan {
                    let sign = match (md.imm >> 2) & 3 {
                        0 => aw & signbit,
                        1 => r & signbit,
                        2 => 0,
                        _ => signbit,
                    };
                    r = (r & !signbit) | sign;
                }
                for j in 0..ebw {
                    s.out[i * ebw + j] = (r >> (8 * j)) as u8;
                }
            }
            if scalar {
                s.out[ebw..16].copy_from_slice(&s.x[ebw..16]);
            }
        }
        Insn::Vminmaxbf16XvHvWvIb => {
            for i in 0..s.lanes16 {
                let a = bf_r(&s.x, i);
                let b = bf_r(&s.y, i);
                let aw = a.bits() as u16;
                let bw = b.bits() as u16;
                let op = md.imm & 3;
                let number = md.imm & 0x10 != 0;
                let an = a.is_nan();
                let bn = b.is_nan();
                let mut r = if an || bn {
                    if number && !(an && bn) {
                        if an { bw } else { aw }
                    } else if an {
                        aw | 0x40
                    } else {
                        bw | 0x40
                    }
                } else {
                    let av = bf64(a);
                    let bv = bf64(b);
                    let mag = op >= 2;
                    let (xcmp, ycmp) = if mag { (av.abs(), bv.abs()) } else { (av, bv) };
                    let take_a = if xcmp < ycmp {
                        op == 0 || op == 2
                    } else if xcmp > ycmp {
                        op == 1 || op == 3
                    } else if mag {
                        // magnitude が等しいときは minimum/maximum に落ちる。
                        if av == 0.0 && bv == 0.0 {
                            let aneg = aw & 0x8000 != 0;
                            if op == 2 { aneg } else { !(aneg) }
                        } else if op == 2 {
                            aw <= bw
                        } else {
                            aw >= bw
                        }
                    } else if av == 0.0 && bv == 0.0 {
                        let aneg = aw & 0x8000 != 0;
                        if op == 0 { aneg } else { !(aneg) }
                    } else {
                        aw <= bw
                    };
                    if take_a { aw } else { bw }
                };
                let rnan = (r & 0x7f80) == 0x7f80 && r & 0x7f != 0;
                if !rnan {
                    let sign = match (md.imm >> 2) & 3 {
                        0 => aw & 0x8000,
                        1 => r & 0x8000,
                        2 => 0,
                        _ => 0x8000,
                    };
                    r = (r & 0x7fff) | sign;
                }
                if r & 0x7f80 == 0 && r & 0x7f != 0 {
                    r &= 0x8000;
                }
                s.out[i * 2..i * 2 + 2].copy_from_slice(&r.to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vgetexpbf16XvWv
        | Insn::Vrndscalebf16XvWvIb
        | Insn::Vgetmantbf16XvWvIb
        | Insn::Vreducebf16XvWvIb => {
            for i in 0..s.lanes16 {
                let raw = rd16(&s.y, i);
                let a = bf_r(&s.y, i);
                let bits = if insn == Insn::Vgetexpbf16XvWv {
                    if a.is_nan() {
                        qnan16(raw)
                    } else if a.is_inf() {
                        0x7f80
                    } else if a.is_zero() {
                        0xff80
                    } else {
                        let e = i64::from((raw >> 7) & 0xff) - 127;
                        let (f, _) = F64::from_i64(e, Rm::Rne);
                        f.to_bf16(Rm::Rne).0.bits() as u16
                    }
                } else if insn == Insn::Vgetmantbf16XvWvIb {
                    if a.is_nan() {
                        qnan16(raw)
                    } else {
                        let sign = raw & 0x8000 != 0;
                        let sc0 = md.imm & 4 != 0;
                        let sc1 = md.imm & 8 != 0;
                        if (!sign && (a.is_zero() || a.is_inf())) || (sign && sc1 && !a.is_zero()) {
                            if sign && sc1 && !a.is_zero() {
                                0x7fc0
                            } else {
                                0x3f80
                            }
                        } else if sign && (a.is_zero() || a.is_inf()) {
                            if sc0 { 0x3f80 } else { 0xbf80 }
                        } else {
                            // finite nonzero。DAZ 済み入力の exponent/fraction から
                            // interval に応じて exponent だけを正規化する。
                            let mut out = raw & 0x807f;
                            if sc0 {
                                out &= !0x8000;
                            }
                            let exp = i32::from((raw >> 7) & 0xff);
                            let unbiased = exp - 127;
                            let interval = md.imm & 3;
                            let newexp = match interval {
                                0 => 127,
                                1 => {
                                    if unbiased & 1 != 0 {
                                        126
                                    } else {
                                        127
                                    }
                                }
                                2 => 126,
                                _ => {
                                    if raw & 0x40 != 0 {
                                        126
                                    } else {
                                        127
                                    }
                                }
                            };
                            (out & !0x7f80) | ((newexp as u16) << 7)
                        }
                    }
                } else {
                    if a.is_nan() {
                        qnan16(raw)
                    } else if a.is_inf() {
                        raw & 0x8000 | 0x7f80
                    } else {
                        let x = bf64(a);
                        let m = (md.imm >> 4) as i32;
                        let scale = 2f64.powi(m);
                        let rounded = (x * scale).round_ties_even() / scale;
                        let v = if insn == Insn::Vreducebf16XvWvIb {
                            x - rounded
                        } else {
                            rounded
                        };
                        let r = bf64r(v);
                        if r & 0x7f80 == 0 && r & 0x7f != 0 {
                            r & 0x8000
                        } else {
                            r
                        }
                    }
                };
                s.out[i * 2..i * 2 + 2].copy_from_slice(&bits.to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vscalefbf16XvHvWv => {
            for i in 0..s.lanes16 {
                let a = bf_r(&s.x, i);
                let c = bf_r(&s.y, i);
                let bits = if a.is_nan() || c.is_nan() {
                    0x7fc0
                } else {
                    let x = bf64(a);
                    let n = bf64(c).floor().clamp(-2048.0, 2048.0) as i32;
                    let v = x * 2f64.powi(n);
                    let r = bf64r(v);
                    if r & 0x7f80 == 0 && r & 0x7f != 0 {
                        r & 0x8000
                    } else {
                        r
                    }
                };
                s.out[i * 2..i * 2 + 2].copy_from_slice(&bits.to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vfmadd132bf16XvHvWv
        | Insn::Vfmadd213bf16XvHvWv
        | Insn::Vfmadd231bf16XvHvWv
        | Insn::Vfmsub132bf16XvHvWv
        | Insn::Vfmsub213bf16XvHvWv
        | Insn::Vfmsub231bf16XvHvWv
        | Insn::Vfnmadd132bf16XvHvWv
        | Insn::Vfnmadd213bf16XvHvWv
        | Insn::Vfnmadd231bf16XvHvWv
        | Insn::Vfnmsub132bf16XvHvWv
        | Insn::Vfnmsub213bf16XvHvWv
        | Insn::Vfnmsub231bf16XvHvWv => {
            for i in 0..s.lanes16 {
                let dst = bf_r(&s.old, i);
                let src1 = bf_r(&s.x, i);
                let src2 = bf_r(&s.y, i);
                let order132 = matches!(
                    insn,
                    Insn::Vfmadd132bf16XvHvWv
                        | Insn::Vfmsub132bf16XvHvWv
                        | Insn::Vfnmadd132bf16XvHvWv
                        | Insn::Vfnmsub132bf16XvHvWv
                );
                let order213 = matches!(
                    insn,
                    Insn::Vfmadd213bf16XvHvWv
                        | Insn::Vfmsub213bf16XvHvWv
                        | Insn::Vfnmadd213bf16XvHvWv
                        | Insn::Vfnmsub213bf16XvHvWv
                );
                let (a, b, c) = if order132 {
                    (dst, src2, src1)
                } else if order213 {
                    (src1, dst, src2)
                } else {
                    (src1, src2, dst)
                };
                let neg_product = matches!(
                    insn,
                    Insn::Vfnmadd132bf16XvHvWv
                        | Insn::Vfnmadd213bf16XvHvWv
                        | Insn::Vfnmadd231bf16XvHvWv
                        | Insn::Vfnmsub132bf16XvHvWv
                        | Insn::Vfnmsub213bf16XvHvWv
                        | Insn::Vfnmsub231bf16XvHvWv
                );
                let sub = matches!(
                    insn,
                    Insn::Vfmsub132bf16XvHvWv
                        | Insn::Vfmsub213bf16XvHvWv
                        | Insn::Vfmsub231bf16XvHvWv
                        | Insn::Vfnmsub132bf16XvHvWv
                        | Insn::Vfnmsub213bf16XvHvWv
                        | Insn::Vfnmsub231bf16XvHvWv
                );
                let a = if neg_product {
                    BF16::from_bits(a.bits() ^ 0x8000)
                } else {
                    a
                };
                let c = if sub {
                    BF16::from_bits(c.bits() ^ 0x8000)
                } else {
                    c
                };
                let (g, f) = a.fmadd_rm(b, c, Rm::Rne);
                s.flags |= f;
                s.out[i * 2..i * 2 + 2].copy_from_slice(&ftz16(g).to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vcmpbf16KvHvWvIb | Insn::Vfpclassbf16KvWvIb => {
            let mut bits = 0u64;
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    continue;
                }
                let hit = if insn == Insn::Vcmpbf16KvHvWvIb {
                    let a = bf_r(&s.x, i);
                    let c = bf_r(&s.y, i);
                    let unord = a.is_nan() || c.is_nan();
                    let eq = !unord && a.eq(c).0;
                    let lt = !unord && a.lt(c).0;
                    let le = lt || eq;
                    match md.imm & 0x1f {
                        0 | 8 | 16 | 24 => eq,
                        1 | 17 => lt,
                        2 | 18 => le,
                        3 | 19 => unord,
                        4 | 12 | 20 | 28 => !eq,
                        5 | 21 => unord || !lt,
                        6 | 22 => unord || !le,
                        7 | 23 => !unord,
                        9 | 25 => lt || unord,
                        10 | 26 => le || unord,
                        11 | 27 => false,
                        13 | 29 => le && !lt,
                        14 | 30 => !le && !unord,
                        _ => true,
                    }
                } else {
                    let w = rd16(&s.y, i);
                    // DAZ: BF16 非正規入力は符号付き zero として分類する。
                    let w = if w & 0x7f80 == 0 && w & 0x7f != 0 {
                        w & 0x8000
                    } else {
                        w
                    };
                    let sign = w & 0x8000 != 0;
                    let exp = w & 0x7f80;
                    let frac = w & 0x7f;
                    let nan = exp == 0x7f80 && frac != 0;
                    let inf = exp == 0x7f80 && frac == 0;
                    let zero = exp == 0 && frac == 0;
                    let qnan = nan && frac & 0x40 != 0;
                    let snan = nan && !qnan;
                    let classes = u64::from(qnan)
                        | u64::from(!sign && zero) << 1
                        | u64::from(sign && zero) << 2
                        | u64::from(!sign && inf) << 3
                        | u64::from(sign && inf) << 4
                        // bit5 の denormal class は BF16 では常に 0。
                        | u64::from(sign && !nan && !inf && !zero) << 6
                        | u64::from(snan) << 7;
                    classes & md.imm != 0
                };
                bits |= u64::from(hit) << i;
            }
            // マスク宛先は ModRM.reg の 3 ビット。KL より上は 0。
            let kdst = (md.modrm >> 3) & 7;
            env.backend.set(sem::kref(kdst), bits);
            return Some(StepResult::EarlyReturn);
        }
        Insn::Vaddbf16XvHvWv
        | Insn::Vsubbf16XvHvWv
        | Insn::Vmulbf16XvHvWv
        | Insn::Vdivbf16XvHvWv
        | Insn::Vminbf16XvHvWv
        | Insn::Vmaxbf16XvHvWv
        | Insn::Vsqrtbf16XvWv
        | Insn::Vrcpbf16XvWv
        | Insn::Vrsqrtbf16XvWv => {
            for i in 0..s.lanes16 {
                let a = bf_r(&s.x, i);
                let c = bf_r(&s.y, i);
                let (g, f) = match insn {
                    Insn::Vaddbf16XvHvWv => a.add_rm(c, Rm::Rne),
                    Insn::Vsubbf16XvHvWv => a.sub_rm(c, Rm::Rne),
                    Insn::Vmulbf16XvHvWv => a.mul_rm(c, Rm::Rne),
                    Insn::Vdivbf16XvHvWv => a.div_rm(c, Rm::Rne),
                    // x86 の MIN/MAX は src1 < src2 なら src1、それ以外
                    // （非順序・同値を含む）は src2 を返す。
                    Insn::Vminbf16XvHvWv => (if a.lt(c).0 { a } else { c }, 0),
                    Insn::Vmaxbf16XvHvWv => (if c.lt(a).0 { a } else { c }, 0),
                    Insn::Vsqrtbf16XvWv => c.sqrt_rm(Rm::Rne),
                    Insn::Vrcpbf16XvWv => BF16::from_bits(0x3f80).div_rm(c, Rm::Rne),
                    _ => BF16::from_bits(0x3f80).div_rm(c.sqrt_rm(Rm::Rne).0, Rm::Rne),
                };
                s.flags |= f;
                s.out[i * 2..i * 2 + 2].copy_from_slice(&ftz16(g).to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::VdpphpsXvHvWv => {
            let lanes32 = s.vbytes / 4;
            let f16f = |w: u16| {
                F32::from_bits(u64::from(
                    F16::from_bits(u64::from(w)).to_f32(Rm::Rne).0.bits() as u32,
                ))
            };
            for i in 0..lanes32 {
                if s.k >> i & 1 == 0 {
                    let keep: [u8; 4] = if md.evex_z {
                        [0; 4]
                    } else {
                        s.old[i * 4..i * 4 + 4].try_into().unwrap()
                    };
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&keep);
                    continue;
                }
                let mut accb = u32::from_le_bytes(s.old[i * 4..i * 4 + 4].try_into().unwrap());
                let m = accb & 0x7fff_ffff;
                if m != 0 && m < 0x0080_0000 {
                    accb &= 0x8000_0000;
                }
                let acc = F32::from_bits(u64::from(accb));
                let h1o = rd16(&s.x, 2 * i + 1);
                let h2o = rd16(&s.y, 2 * i + 1);
                let h1e = rd16(&s.x, 2 * i);
                let h2e = rd16(&s.y, 2 * i);
                let nan32 = |h: u16| -> Option<u32> {
                    if h & 0x7c00 != 0x7c00 || h & 0x3ff == 0 {
                        return None;
                    }
                    // FP16 NaN の payload は FP32 へそのまま拡張する
                    // （fraction は 13 bit 左へ移る）。fmadd の
                    // canonical NaN より入力 NaN の伝播を優先する。
                    Some((u32::from(h & 0x8000) << 16) | 0x7f80_0000 | (u32::from(h & 0x3ff) << 13))
                };
                // 偶数側の積から見る実機の NaN 伝播に合わせ、
                // src1 even/src2 even/src1 odd/src2 odd の順で最初の
                // NaN payload を返す。
                if let Some(n) = [h1e, h2e, h1o, h2o].iter().find_map(|&h| nan32(h)) {
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
                    continue;
                }
                let s1o = f16f(h1o);
                let s2o = f16f(h2o);
                let s1e = f16f(h1e);
                let s2e = f16f(h2e);
                let (mid, f1) = s1o.fmadd_rm(s2o, acc, Rm::Rne);
                let (res, f2) = s1e.fmadd_rm(s2e, mid, Rm::Rne);
                s.flags |= f1 | f2;
                s.out[i * 4..i * 4 + 4].copy_from_slice(&ftz32(res).to_le_bytes());
            }
        }
        Insn::Vdpbf16psXvHvWv => {
            // bf16 要素対の積を f32 へ蓄積するドット積。DAZ 入力・
            // FTZ 出力で、高位要素対の積から順に各ステップを
            // RNE で f32 に畳む近似（gaps: AVX10.2 の累積精度）。
            let lanes32 = s.vbytes / 4;
            for i in 0..lanes32 {
                if s.k >> i & 1 == 0 {
                    let keep: [u8; 4] = if md.evex_z {
                        [0; 4]
                    } else {
                        s.old[i * 4..i * 4 + 4].try_into().unwrap()
                    };
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&keep);
                    continue;
                }
                let mut accb = u32::from_le_bytes(s.old[i * 4..i * 4 + 4].try_into().unwrap());
                let m = accb & 0x7fff_ffff;
                if m != 0 && m < 0x0080_0000 {
                    accb &= 0x8000_0000;
                }
                // NaN の伝播は入力優先順位に従う: src1lo > src2lo >
                // src1hi > src2hi > srcdest。選ばれた NaN は fp32 へ
                // 変換し quiet 化する。bf16 の quiet bit は fraction の
                // 最上位(bit6)で、fp32 では bit22 に対応する。
                let nan16 = |w: u16| w & 0x7f80 == 0x7f80 && w & 0x7f != 0;
                let xlo = bf_r(&s.x, 2 * i).bits() as u16;
                let ylo = bf_r(&s.y, 2 * i).bits() as u16;
                let xhi = bf_r(&s.x, 2 * i + 1).bits() as u16;
                let yhi = bf_r(&s.y, 2 * i + 1).bits() as u16;
                let quiet32 = |w: u16| (u32::from(w) << 16) | 0x0040_0000;
                let pri_nan = if nan16(xlo) {
                    Some(quiet32(xlo))
                } else if nan16(ylo) {
                    Some(quiet32(ylo))
                } else if nan16(xhi) {
                    Some(quiet32(xhi))
                } else if nan16(yhi) {
                    Some(quiet32(yhi))
                } else if accb & 0x7f80_0000 == 0x7f80_0000 && accb & 0x007f_ffff != 0 {
                    Some(accb | 0x0040_0000)
                } else {
                    None
                };
                if let Some(nb) = pri_nan {
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&nb.to_le_bytes());
                    continue;
                }
                let acc = F32::from_bits(u64::from(accb));
                let (lo, f1) = bf2f(bf_r(&s.x, 2 * i)).mul_rm(bf2f(bf_r(&s.y, 2 * i)), Rm::Rne);
                let (hi, f2) =
                    bf2f(bf_r(&s.x, 2 * i + 1)).mul_rm(bf2f(bf_r(&s.y, 2 * i + 1)), Rm::Rne);
                let (s1, f3) = acc.add_rm(hi, Rm::Rne);
                let (s2, f4) = s1.add_rm(lo, Rm::Rne);
                s.flags |= f1 | f2 | f3 | f4;
                s.out[i * 4..i * 4 + 4].copy_from_slice(&ftz32(s2).to_le_bytes());
            }
        }
        _ => return None,
    }
    Some(StepResult::Commit)
}
