// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10.2 の FP8・FP6・FP4・BF16・FP16 相互変換命令である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_x86::{Insn, MapDec, decode, sem};
use polyisa_mem::VirtAddr;
use polyisa_sem::Backend;
use polyisa_softfloat::{E4M3, E5M2, F16, F32, Rm};

use super::super::amx_ace::{ace_mxcsr_status, amx_mem_exit, amx_ud};
use super::{Avx10State, StepResult, f2e4, f2e5, merge16, rd16, rd32, zget, zput};

/// rm 側を宛先とする狭幅ダウンコンバージョンを実行する。
pub(super) fn exec_downcvt_rm(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    vbytes: usize,
) -> Option<Result<(), InterpExit>> {
    if !matches!(
        md.insn,
        Insn::Vcvthf82bf4sWvXv | Insn::Vcvtbf82bf4sWvXv | Insn::VpmovssdbWvXv
    ) {
        return None;
    }
    Some(exec_downcvt_rm_inner(env, md, next_rip, seg, eip, vbytes))
}

fn exec_downcvt_rm_inner(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    vbytes: usize,
) -> Result<(), InterpExit> {
    // AVX10_V2_AUX の downconversion は rm 側が宛先。
    // レジスタ形では rm レジスタ、メモリ形では狭い出力だけを書く。
    let kk: u64 = if md.evex_aaa == 0 {
        u64::MAX
    } else {
        env.backend.get(sem::kref(md.evex_aaa))
    };
    let src = zget(env, decode::reg_x5(md));
    let rm = decode::rm_of(&mut env.backend, md, next_rip, seg, false, false);
    if md.insn == Insn::VpmovssdbWvXv {
        let lanes = vbytes / 4;
        let sat = |i: usize| -> u8 {
            let v = i32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
            v.clamp(-127, 127) as i8 as u8
        };
        match rm {
            decode::Rm::Reg(_) => {
                let dr = decode::rm_reg_x5(md);
                let oldv = zget(env, dr);
                let mut outv = [0u8; 64];
                for i in 0..lanes {
                    if kk >> i & 1 != 0 {
                        outv[i] = sat(i);
                    } else if !md.evex_z {
                        outv[i] = oldv[i];
                    }
                }
                zput(env, dr, &outv);
            }
            decode::Rm::Mem { a, .. } => {
                if md.evex_z {
                    return Err(amx_ud(eip));
                }
                for i in 0..lanes {
                    if kk >> i & 1 != 0 {
                        env.backend
                            .mem
                            .write(VirtAddr(a + i as u64), &[sat(i)])
                            .map_err(|er| amx_mem_exit(a, er))?;
                    }
                }
            }
        }
        return Ok(());
    }
    // FP8→FP4。NaN/Inf と範囲外は最大 magnitude へ飽和し、
    // 有限値は FP4 E2M1 の 8 段階へ RNE で量子化する。
    let bf8 = md.insn == Insn::Vcvtbf82bf4sWvXv;
    let fp8_to_fp4 = |b: u8| -> u8 {
        let sign = (b >> 4) & 8;
        let f = if bf8 {
            E5M2::from_bits(u64::from(b)).to_f32(Rm::Rne).0
        } else {
            E4M3::from_bits(u64::from(b)).to_f32(Rm::Rne).0
        };
        let v = f32::from_bits(f.bits() as u32);
        if v.is_nan() || v.is_infinite() || v.abs() > 6.0 {
            return sign | 7;
        }
        const MAGS: [f32; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];
        let av = v.abs();
        let mut best = 0usize;
        let mut best_dist = (MAGS[0] - av).abs();
        for (idx, mag) in MAGS.iter().enumerate().skip(1) {
            let dist = (mag - av).abs();
            if dist < best_dist || (dist == best_dist && idx & 1 == 0) {
                best_dist = dist;
                best = idx;
            }
        }
        sign | best as u8
    };
    let lanes = vbytes;
    let mut packed = [0u8; 32];
    for i in 0..lanes {
        let nib = fp8_to_fp4(src[i]);
        if i & 1 == 0 {
            packed[i / 2] |= nib;
        } else {
            packed[i / 2] |= nib << 4;
        }
    }
    let nbytes = lanes / 2;
    match rm {
        decode::Rm::Reg(_) => {
            let dr = decode::rm_reg_x5(md);
            let mut outv = [0u8; 64];
            outv[..nbytes].copy_from_slice(&packed[..nbytes]);
            zput(env, dr, &outv);
        }
        decode::Rm::Mem { a, .. } => {
            env.backend
                .mem
                .write(VirtAddr(a), &packed[..nbytes])
                .map_err(|er| amx_mem_exit(a, er))?;
        }
    }
    Ok(())
}

/// FP8・FP6・FP4・BF16・FP16 のパック変換を実行する。
pub(super) fn exec(s: &mut Avx10State<'_>) -> Option<StepResult> {
    let md = s.md;
    let insn = md.insn;
    match insn {
        Insn::Vcvthf82phXvWv => {
            for i in 0..s.lanes16 {
                let v = s.y[i];
                let sign = u16::from(v & 0x80) << 8;
                let e = (v & 0x78) >> 3;
                let mut m = v & 7;
                let mut en = i32::from(e) + 8;
                if e == 0 && m != 0 {
                    let lz = if m > 3 {
                        0
                    } else if m > 1 {
                        1
                    } else {
                        2
                    };
                    en -= lz;
                    m = (m << (lz + 1)) & 7;
                } else if e == 0 {
                    en = 0;
                } else if e == 0xf && m == 7 {
                    en = 0x1f;
                }
                let h = sign | (((en as u16) & 0x1f) << 10) | (u16::from(m) << 7);
                s.out[i * 2..i * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vcvtbf42hf8XvWv => {
            const LUT: [u8; 8] = [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];
            for i in 0..s.vbytes {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    continue;
                }
                let bit = i * 4;
                let nib = (s.y[bit / 8] >> (bit % 8)) & 0xf;
                s.out[i] = LUT[usize::from(nib & 7)] | ((nib & 8) << 4);
            }
        }
        Insn::Vcvtbf82bf6sXvWv | Insn::Vcvthf82hf6sXvWv => {
            let e3m2 = insn == Insn::Vcvtbf82bf6sXvWv;
            let fp6_val = |code: u8| -> f32 {
                let (e, m, bias, mb) = if e3m2 {
                    (u32::from((code >> 2) & 7), u32::from(code & 3), 3, 2)
                } else {
                    (u32::from((code >> 3) & 3), u32::from(code & 7), 1, 3)
                };
                if e == 0 {
                    (m as f32) * 2f32.powi(1 - bias - mb)
                } else {
                    (1.0 + (m as f32) / (1u32 << mb) as f32) * 2f32.powi(e as i32 - bias)
                }
            };
            let conv = |b: u8| -> u8 {
                let f = if e3m2 {
                    E5M2::from_bits(u64::from(b)).to_f32(Rm::Rne).0
                } else {
                    E4M3::from_bits(u64::from(b)).to_f32(Rm::Rne).0
                };
                let v = f32::from_bits(f.bits() as u32);
                let sign = (b >> 2) & 0x20;
                if v.is_nan() || v.is_infinite() {
                    return sign | 0x1f;
                }
                let av = v.abs();
                let mut best = 0u8;
                let mut best_dist = (fp6_val(0) - av).abs();
                for code in 1u8..32 {
                    let dist = (fp6_val(code) - av).abs();
                    if dist < best_dist || (dist == best_dist && code & 1 == 0) {
                        best_dist = dist;
                        best = code;
                    }
                }
                sign | best
            };
            for (i, &yb) in s.y.iter().enumerate().take(s.vbytes) {
                let c = conv(yb);
                let bit = i * 6;
                for j in 0..6 {
                    let dstbit = bit + j;
                    if c >> j & 1 != 0 {
                        s.out[dstbit / 8] |= 1 << (dstbit % 8);
                    }
                }
            }
        }
        Insn::Vcvthf62hf8XvWv | Insn::Vcvtbf62hf8XvWv => {
            let e3m2 = insn == Insn::Vcvtbf62hf8XvWv;
            let get6 = |idx: usize| -> u8 {
                let bit = idx * 6;
                let mut v = 0u8;
                for j in 0..6 {
                    let srcbit = bit + j;
                    v |= ((s.y[srcbit / 8] >> (srcbit % 8)) & 1) << j;
                }
                v
            };
            let conv = |v: u8| -> u8 {
                let sgn = u32::from((v >> 5) & 1) << 7;
                if e3m2 {
                    let e = (v >> 2) & 7;
                    let m = v & 3;
                    let (eo, mo) = if e == 0 {
                        if m == 0 {
                            (0, 0)
                        } else if m == 1 {
                            (3, 0)
                        } else {
                            (4, (m & 1) << 2)
                        }
                    } else {
                        (e + 4, m << 1)
                    };
                    (sgn | (u32::from(eo) << 3) | u32::from(mo)) as u8
                } else {
                    let e = (v >> 3) & 3;
                    let m = v & 7;
                    let (eo, mo) = if e == 0 {
                        if m == 0 {
                            (0, 0)
                        } else if m == 1 {
                            (4, 0)
                        } else if m <= 3 {
                            (5, (m & 1) << 2)
                        } else {
                            (6, (m & 3) << 1)
                        }
                    } else {
                        (e + 6, m)
                    };
                    (sgn | (u32::from(eo) << 3) | u32::from(mo)) as u8
                }
            };
            for i in 0..s.vbytes {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                } else {
                    s.out[i] = conv(get6(i));
                }
            }
        }
        Insn::Vcvtps2bf8XvWv
        | Insn::Vcvtps2bf8sXvWv
        | Insn::Vcvtps2hf8XvWv
        | Insn::Vcvtps2hf8sXvWv
        | Insn::Vcvtrops2hf8XvWv
        | Insn::Vcvtrops2hf8sXvWv
        | Insn::Vcvtbiasps2bf8XvHvWv
        | Insn::Vcvtbiasps2bf8sXvHvWv
        | Insn::Vcvtbiasps2hf8XvHvWv
        | Insn::Vcvtbiasps2hf8sXvHvWv => {
            let hf8 = matches!(
                insn,
                Insn::Vcvtps2hf8XvWv
                    | Insn::Vcvtps2hf8sXvWv
                    | Insn::Vcvtrops2hf8XvWv
                    | Insn::Vcvtrops2hf8sXvWv
                    | Insn::Vcvtbiasps2hf8XvHvWv
                    | Insn::Vcvtbiasps2hf8sXvHvWv
            );
            let sat = matches!(
                insn,
                Insn::Vcvtps2bf8sXvWv
                    | Insn::Vcvtps2hf8sXvWv
                    | Insn::Vcvtrops2hf8sXvWv
                    | Insn::Vcvtbiasps2bf8sXvHvWv
                    | Insn::Vcvtbiasps2hf8sXvHvWv
            );
            let rto = matches!(insn, Insn::Vcvtrops2hf8XvWv | Insn::Vcvtrops2hf8sXvWv);
            let biasform = matches!(
                insn,
                Insn::Vcvtbiasps2bf8XvHvWv
                    | Insn::Vcvtbiasps2bf8sXvHvWv
                    | Insn::Vcvtbiasps2hf8XvHvWv
                    | Insn::Vcvtbiasps2hf8sXvHvWv
            );
            let lowmask = |n: u32| -> u32 { if n >= 32 { u32::MAX } else { (1u32 << n) - 1 } };
            let f32_to_fp8 = |bits: u32, bias: u32| -> u8 {
                let sgn = (bits >> 24) & 0x80;
                let ei = ((bits >> 23) & 0xff) as i32;
                let mi = bits & 0x7f_ffff;
                let (mut eo, mut mo): (i32, u32);
                if ei == 0xff {
                    if hf8 {
                        eo = 0xf;
                        mo = if sat && mi == 0 { 6 } else { 7 };
                    } else if sat {
                        if mi == 0 {
                            eo = 0x1e;
                            mo = 3;
                        } else {
                            eo = 0x1f;
                            mo = 2 | ((mi >> 21) & 1);
                        }
                    } else {
                        eo = 0x1f;
                        mo = if mi != 0 { 2 | ((mi >> 21) & 1) } else { 0 };
                    }
                } else if ei == 0 {
                    eo = 0;
                    mo = 0;
                } else if biasform {
                    let (mut eb, mut mb, rebias, discard) = if hf8 {
                        (ei, mi.wrapping_add(bias & 0xf_ffff), 7, 20)
                    } else {
                        (ei, mi.wrapping_add(bias & 0x1f_ffff), 15, 21)
                    };
                    if mb & 0xff80_0000 != 0 {
                        eb += 1;
                    }
                    mb &= 0x7f_ffff;
                    let newexp = eb - 127 + rebias;
                    let maxexp = if hf8 { 16 } else { 31 };
                    if newexp >= maxexp {
                        if hf8 {
                            eo = 0xf;
                            mo = if sat { 6 } else { 7 };
                        } else if sat {
                            eo = 0x1e;
                            mo = 3;
                        } else {
                            eo = 0x1f;
                            mo = 0;
                        }
                    } else if newexp <= 0 {
                        eo = 0;
                        mo = 0;
                        let shiftbase = if hf8 { 21 } else { 22 };
                        if shiftbase - newexp <= 24 {
                            let mant = mb | 0x80_0000;
                            let shift = (shiftbase - newexp) as u32;
                            mo = mant >> shift;
                        }
                    } else {
                        eo = newexp;
                        mo = mb >> discard;
                    }
                } else {
                    let (rebias, discard, maxexp, mantmask) = if hf8 {
                        (7, 20, 16, 0x7u32)
                    } else {
                        (15, 21, 31, 0x3u32)
                    };
                    let newexp = ei - 127 + rebias;
                    if newexp >= maxexp {
                        if hf8 {
                            eo = 0xf;
                            mo = if sat { 6 } else { 7 };
                        } else if sat {
                            eo = 0x1e;
                            mo = 3;
                        } else {
                            eo = 0x1f;
                            mo = 0;
                        }
                    } else if newexp <= 0 {
                        eo = 0;
                        mo = 0;
                        let shiftbase = if hf8 { 21 } else { 22 };
                        let shn = shiftbase - newexp;
                        if shn <= 24 {
                            let mant = mi | 0x80_0000;
                            let shift = shn as u32;
                            mo = mant >> shift;
                            if rto {
                                if mant & lowmask(shift) != 0 {
                                    mo |= 1;
                                }
                            } else {
                                let low = mant & lowmask(shift);
                                let half = 1u32 << (shift - 1);
                                if low > half || (low == half && mo & 1 != 0) {
                                    mo += 1;
                                    if mo & mantmask == 0 {
                                        eo += 1;
                                    }
                                }
                            }
                        } else if rto {
                            mo = 1;
                        }
                    } else {
                        eo = newexp;
                        mo = mi >> discard;
                        if rto {
                            if mi & lowmask(discard) != 0 {
                                mo |= 1;
                            }
                            if sat && eo == 0xf && mo == 7 {
                                mo = 6;
                            }
                        } else {
                            let half = 1u32 << (discard - 1);
                            let low = mi & lowmask(discard);
                            if low > half || (low == half && mo & 1 != 0) {
                                let clamp = if hf8 {
                                    (sat && eo == 0xf && mo == 6) || (!sat && eo == 0xf && mo == 7)
                                } else {
                                    sat && eo == 0x1e && mo == 3
                                };
                                if !clamp {
                                    mo += 1;
                                    if mo & mantmask == 0 {
                                        eo += 1;
                                    }
                                }
                            }
                            if hf8 && sat && eo == 0xf && mo == 7 {
                                mo = 6;
                            }
                        }
                    }
                }
                (sgn | (((eo as u32) << if hf8 { 3 } else { 2 }) & 0x7f)
                    | (mo & if hf8 { 7 } else { 3 })) as u8
            };
            let lanes = s.vbytes / 4;
            for i in 0..lanes {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    continue;
                }
                let bias = if biasform { rd32(&s.x, i) } else { 0 };
                s.out[i] = f32_to_fp8(rd32(&s.y, i), bias);
            }
        }
        Insn::Vcvtbf82psXvWv | Insn::Vcvthf82psXvWv => {
            let lanes = s.vbytes / 4;
            for i in 0..lanes {
                if s.k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&s.old, i) };
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let f = if insn == Insn::Vcvtbf82psXvWv {
                    E5M2::from_bits(u64::from(s.y[i])).to_f32(Rm::Rne).0
                } else {
                    E4M3::from_bits(u64::from(s.y[i])).to_f32(Rm::Rne).0
                };
                s.out[i * 4..i * 4 + 4].copy_from_slice(&(f.bits() as u32).to_le_bytes());
            }
        }
        Insn::Vcvtph2bf4sXvWv
        | Insn::Vcvtph2snsXvWv
        | Insn::Vcvtph2unsXvWv
        | Insn::Vcvt2ph2bf4sXvHvWv
        | Insn::Vcvt2ph2snsXvHvWv
        | Insn::Vcvt2ph2unsXvHvWv
        | Insn::Vcvtbiasph2bf4sXvHvWv
        | Insn::Vcvtbf162bf4sXvWv
        | Insn::Vcvtbf162snsXvWv
        | Insn::Vcvtbf162unsXvWv
        | Insn::Vcvt2bf162bf4sXvHvWv
        | Insn::Vcvt2bf162snsXvHvWv
        | Insn::Vcvt2bf162unsXvHvWv
        | Insn::Vcvtbiasbf162bf4sXvHvWv => {
            let bf16in = matches!(
                insn,
                Insn::Vcvtbf162bf4sXvWv
                    | Insn::Vcvtbf162snsXvWv
                    | Insn::Vcvtbf162unsXvWv
                    | Insn::Vcvt2bf162bf4sXvHvWv
                    | Insn::Vcvt2bf162snsXvHvWv
                    | Insn::Vcvt2bf162unsXvHvWv
                    | Insn::Vcvtbiasbf162bf4sXvHvWv
            );
            let two = matches!(
                insn,
                Insn::Vcvt2ph2bf4sXvHvWv
                    | Insn::Vcvt2ph2snsXvHvWv
                    | Insn::Vcvt2ph2unsXvHvWv
                    | Insn::Vcvt2bf162bf4sXvHvWv
                    | Insn::Vcvt2bf162snsXvHvWv
                    | Insn::Vcvt2bf162unsXvHvWv
            );
            let biasform = matches!(
                insn,
                Insn::Vcvtbiasph2bf4sXvHvWv | Insn::Vcvtbiasbf162bf4sXvHvWv
            );
            let target_fp4 = matches!(
                insn,
                Insn::Vcvtph2bf4sXvWv
                    | Insn::Vcvt2ph2bf4sXvHvWv
                    | Insn::Vcvtbiasph2bf4sXvHvWv
                    | Insn::Vcvtbf162bf4sXvWv
                    | Insn::Vcvt2bf162bf4sXvHvWv
                    | Insn::Vcvtbiasbf162bf4sXvHvWv
            );
            let target_signed = matches!(
                insn,
                Insn::Vcvtph2snsXvWv
                    | Insn::Vcvt2ph2snsXvHvWv
                    | Insn::Vcvtbf162snsXvWv
                    | Insn::Vcvt2bf162snsXvHvWv
            );
            let f16_bits = |w: u16| -> u16 {
                if bf16in {
                    F32::from_bits(u64::from((w as u32) << 16))
                        .to_f16(Rm::Rne)
                        .0
                        .bits() as u16
                } else {
                    w
                }
            };
            let f16_val = |w: u16| -> f32 {
                f32::from_bits(F16::from_bits(u64::from(w)).to_f32(Rm::Rne).0.bits() as u32)
            };
            let fp16_to_fp4 = |w: u16| -> u8 {
                let v = f16_val(w);
                if v.is_nan() {
                    return 8;
                }
                let sign = u8::from(v < 0.0) << 3;
                let mut av = v.abs();
                const MAGS: [f32; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];
                if av.is_infinite() || av > 6.0 {
                    av = 6.0;
                }
                let mut best = 0usize;
                let mut best_dist = (MAGS[0] - av).abs();
                for (idx, mag) in MAGS.iter().enumerate().skip(1) {
                    let dist = (mag - av).abs();
                    if dist < best_dist || (dist == best_dist && idx & 1 == 0) {
                        best_dist = dist;
                        best = idx;
                    }
                }
                sign | best as u8
            };
            let fp16_to_int4 = |w: u16, signed: bool| -> u8 {
                let v = f16_val(w);
                if v.is_nan() {
                    return 0;
                }
                if v.is_infinite() {
                    return if signed {
                        if v < 0.0 { 8 } else { 7 }
                    } else if v < 0.0 {
                        0
                    } else {
                        15
                    };
                }
                let r = v.round_ties_even() as i32;
                let r = if signed {
                    r.clamp(-8, 7)
                } else {
                    r.clamp(0, 15)
                };
                (r as u8) & 0xf
            };
            let bias_fp4 = |bias: u8, w: u16| -> u8 {
                if f16_val(w).is_nan() {
                    return 8;
                }
                let sign = ((w >> 12) as u8) & 8;
                let exp = i32::from((w >> 10) & 0x1f);
                let mant = w & 0x3ff;
                if exp == 0x1f {
                    return sign | 7;
                }
                if exp == 0 && mant == 0 {
                    return sign;
                }
                let biased = (mant >> 7).wrapping_add(u16::from(bias));
                let bit = i32::from(((biased >> 7) & 1) as u8);
                let mag = (((exp - 14) << 1) | bit).clamp(0, 7);
                sign | mag as u8
            };
            let convert = |w: u16, bias: u8| -> u8 {
                let h = f16_bits(w);
                if biasform {
                    bias_fp4(bias, h)
                } else if target_fp4 {
                    fp16_to_fp4(h)
                } else {
                    fp16_to_int4(h, target_signed)
                }
            };
            let put = |outv: &mut [u8; 64], i: usize, nib: u8| {
                if i & 1 == 0 {
                    outv[i / 2] |= nib & 0xf;
                } else {
                    outv[i / 2] |= (nib & 0xf) << 4;
                }
            };
            if two {
                for i in 0..s.lanes16 {
                    put(&mut s.out, i, convert(rd16(&s.y, i), s.x[2 * i]));
                    put(
                        &mut s.out,
                        s.lanes16 + i,
                        convert(rd16(&s.x, i), s.x[2 * i]),
                    );
                }
            } else {
                for i in 0..s.lanes16 {
                    put(&mut s.out, i, convert(rd16(&s.y, i), s.x[2 * i]));
                }
            }
        }
        Insn::Vcvtbf162uf8XvWv
        | Insn::Vcvtbf162uf8sXvWv
        | Insn::Vcvt2bf162uf8XvHvWv
        | Insn::Vcvt2bf162uf8sXvHvWv => {
            let sat = matches!(insn, Insn::Vcvtbf162uf8sXvWv | Insn::Vcvt2bf162uf8sXvHvWv);
            let two = matches!(insn, Insn::Vcvt2bf162uf8XvHvWv | Insn::Vcvt2bf162uf8sXvHvWv);
            let cvt = |w: u16| -> u8 {
                let exp8 = i32::from((w >> 7) & 0xff);
                let mant7 = u32::from(w & 0x7f);
                if exp8 == 0xff {
                    return if mant7 != 0 {
                        0xff
                    } else if sat {
                        0xfe
                    } else {
                        0xff
                    };
                }
                if exp8 == 0 {
                    return 0;
                }
                let mut exp5 = exp8 - 112;
                if exp5 >= 32 {
                    return if sat { 0xfe } else { 0xff };
                }
                let (mut mant3, guard, sticky) = if exp5 >= 1 {
                    (mant7 >> 4, (mant7 >> 3) & 1, u32::from((mant7 & 7) != 0))
                } else if exp5 >= -3 {
                    let shift = 1 - exp5;
                    let full = (1u32 << 7) | mant7;
                    let s_total = 4 + shift;
                    let mant3 = full >> s_total;
                    let guard = (full >> (s_total - 1)) & 1;
                    let sticky = u32::from(s_total > 1 && (full & ((1 << (s_total - 1)) - 1)) != 0);
                    exp5 = 0;
                    (mant3, guard, sticky)
                } else {
                    return 0;
                };
                if guard != 0 && (sticky != 0 || mant3 & 1 != 0) {
                    mant3 += 1;
                }
                if mant3 >> 3 != 0 {
                    mant3 = 0;
                    exp5 += 1;
                    if exp5 >= 32 {
                        return if sat { 0xfe } else { 0xff };
                    }
                }
                let result = (((exp5 as u8) & 0x1f) << 3) | ((mant3 as u8) & 7);
                if result == 0xff && sat { 0xfe } else { result }
            };
            if two {
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(rd16(&s.y, i));
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                    let hi = s.lanes16 + i;
                    if s.k >> hi & 1 != 0 {
                        s.out[hi] = cvt(rd16(&s.x, i));
                    } else {
                        s.out[hi] = if md.evex_z { 0 } else { s.old[hi] };
                    }
                }
            } else {
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(rd16(&s.y, i));
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                }
            }
        }
        Insn::Vcvtbiasbf162bf8XvHvWv
        | Insn::Vcvtbiasbf162bf8sXvHvWv
        | Insn::Vcvtbiasbf162hf8XvHvWv
        | Insn::Vcvtbiasbf162hf8sXvHvWv => {
            let hf8 = matches!(
                insn,
                Insn::Vcvtbiasbf162hf8XvHvWv | Insn::Vcvtbiasbf162hf8sXvHvWv
            );
            let sat = matches!(
                insn,
                Insn::Vcvtbiasbf162bf8sXvHvWv | Insn::Vcvtbiasbf162hf8sXvHvWv
            );
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    continue;
                }
                let w = rd16(&s.y, i);
                let bias = s.x[2 * i] as i8 as i16;
                let sign = ((w >> 15) as u8) << 7;
                let exp8 = i32::from((w >> 7) & 0xff);
                let mant7 = w & 0x7f;
                let r = if exp8 == 0xff {
                    if mant7 != 0 {
                        sign | if hf8 { 0x7f } else { 0x7e }
                    } else if hf8 {
                        sign | if sat { 0x7e } else { 0x7f }
                    } else {
                        sign | if sat { 0x7b } else { 0x7c }
                    }
                } else if exp8 == 0 {
                    sign
                } else if hf8 {
                    let mut exp4 = exp8 - 120;
                    if exp4 > 15 {
                        sign | if sat { 0x7e } else { 0x7f }
                    } else if exp4 >= 1 {
                        let biased = (mant7 & 0xf) as i16 + bias;
                        let mut mant3 = (mant7 >> 4) as i16 + (biased >> 4);
                        if mant3 >= 8 {
                            mant3 = 0;
                            exp4 += 1;
                        }
                        if exp4 > 15 || (exp4 == 15 && mant3 == 7) {
                            sign | if sat { 0x7e } else { 0x7f }
                        } else {
                            sign | (((exp4 as u8) & 0xf) << 3) | ((mant3 as u8) & 7)
                        }
                    } else {
                        sign
                    }
                } else {
                    let mut exp5 = exp8 - 112;
                    if exp5 >= 31 {
                        sign | if sat { 0x7b } else { 0x7c }
                    } else if exp5 >= 1 {
                        let biased = (mant7 & 0x1f) as i16 + bias;
                        let mut mant2 = (mant7 >> 5) as i16 + (biased >> 5);
                        if mant2 >= 4 {
                            mant2 = 0;
                            exp5 += 1;
                            if exp5 >= 31 {
                                sign | if sat { 0x7b } else { 0x7c }
                            } else {
                                sign | (((exp5 as u8) & 0x1f) << 2) | ((mant2 as u8) & 3)
                            }
                        } else {
                            sign | (((exp5 as u8) & 0x1f) << 2) | ((mant2 as u8) & 3)
                        }
                    } else {
                        sign
                    }
                };
                s.out[i] = r;
            }
        }
        Insn::Vcvtbf162bf8XvWv
        | Insn::Vcvtbf162bf8sXvWv
        | Insn::Vcvtbf162hf8XvWv
        | Insn::Vcvtbf162hf8sXvWv
        | Insn::Vcvt2bf162bf8XvHvWv
        | Insn::Vcvt2bf162bf8sXvHvWv
        | Insn::Vcvt2bf162hf8XvHvWv
        | Insn::Vcvt2bf162hf8sXvHvWv => {
            let hf8 = matches!(
                insn,
                Insn::Vcvtbf162hf8XvWv
                    | Insn::Vcvtbf162hf8sXvWv
                    | Insn::Vcvt2bf162hf8XvHvWv
                    | Insn::Vcvt2bf162hf8sXvHvWv
            );
            let sat = matches!(
                insn,
                Insn::Vcvtbf162bf8sXvWv
                    | Insn::Vcvtbf162hf8sXvWv
                    | Insn::Vcvt2bf162bf8sXvHvWv
                    | Insn::Vcvt2bf162hf8sXvHvWv
            );
            let two = matches!(
                insn,
                Insn::Vcvt2bf162bf8XvHvWv
                    | Insn::Vcvt2bf162bf8sXvHvWv
                    | Insn::Vcvt2bf162hf8XvHvWv
                    | Insn::Vcvt2bf162hf8sXvHvWv
            );
            let cvt = |w: u16, fl: &mut u8| -> u8 {
                let v = F32::from_bits(u64::from((w as u32) << 16));
                let sgn = ((v.bits() >> 31) & 1) << 7;
                if hf8 {
                    f2e4(v, sat, sgn, fl)
                } else {
                    f2e5(v, sat, sgn, fl)
                }
            };
            if two {
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(rd16(&s.y, i), &mut s.flags);
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                    let hi = s.lanes16 + i;
                    if s.k >> hi & 1 != 0 {
                        s.out[hi] = cvt(rd16(&s.x, i), &mut s.flags);
                    } else {
                        s.out[hi] = if md.evex_z { 0 } else { s.old[hi] };
                    }
                }
            } else {
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(rd16(&s.y, i), &mut s.flags);
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                }
            }
        }
        Insn::Vcvtbf82bf16XvWv | Insn::Vcvthf82bf16XvWv => {
            for i in 0..s.lanes16 {
                let fp32 = if insn == Insn::Vcvtbf82bf16XvWv {
                    E5M2::from_bits(u64::from(s.y[i])).to_f32(Rm::Rne).0
                } else {
                    E4M3::from_bits(u64::from(s.y[i])).to_f32(Rm::Rne).0
                };
                let h = fp32.to_bf16(Rm::Rne).0.bits() as u16;
                s.out[i * 2..i * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vcvt2ps2phxXvHvWv => {
            let half = s.vbytes / 4;
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    continue;
                }
                let bits = if i < half {
                    rd32(&s.y, i)
                } else {
                    rd32(&s.x, i - half)
                };
                let input_denormal = (bits & 0x7f80_0000) == 0 && bits & 0x007f_ffff != 0;
                if input_denormal && s.mxcsr & 0x40 == 0 {
                    s.mx_status |= 1 << 1;
                }
                let mut f = F32::from_bits(u64::from(bits));
                if input_denormal && s.mxcsr & 0x40 != 0 {
                    f = F32::from_bits(u64::from(bits & 0x8000_0000));
                }
                let (h, fl) = f.to_f16(Rm::Rne);
                s.mx_status |= ace_mxcsr_status(fl);
                s.out[i * 2..i * 2 + 2].copy_from_slice(&(h.bits() as u16).to_le_bytes());
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vcvtbiasph2bf8XvHvWv
        | Insn::Vcvtbiasph2bf8sXvHvWv
        | Insn::Vcvtbiasph2hf8XvHvWv
        | Insn::Vcvtbiasph2hf8sXvHvWv => {
            let sat = matches!(
                insn,
                Insn::Vcvtbiasph2bf8sXvHvWv | Insn::Vcvtbiasph2hf8sXvHvWv
            );
            let hf8 = matches!(
                insn,
                Insn::Vcvtbiasph2hf8XvHvWv | Insn::Vcvtbiasph2hf8sXvHvWv
            );
            let bf8_bias = |x: u16, b: u8| -> u8 {
                let sign = x & 0x8000;
                let exp = (x >> 10) & 0x1f;
                let frac = x & 0x3ff;
                if exp == 0x1f && frac == 0 {
                    let mag = if sat { 0x7b } else { 0x7c };
                    return ((sign >> 8) as u8) | mag;
                }
                if exp == 0x1f {
                    return ((x >> 8) as u8) | 0x02;
                }
                let temp = x.wrapping_add(u16::from(b));
                if sat && (temp >> 8) & 0x7f == 0x7c {
                    ((temp >> 8) as u8 & 0x80) | 0x7b
                } else {
                    (temp >> 8) as u8
                }
            };
            let hf8_bias = |x: u16, b: u8| -> u8 {
                let sign = ((x & 0x8000) >> 8) as u8;
                let e_fp16 = u32::from((x >> 10) & 0x1f);
                let m_fp16 = u32::from(x & 0x3ff);
                if e_fp16 == 0x1f && m_fp16 == 0 {
                    return sign | (0xf << 3) | if sat { 6 } else { 7 };
                }
                if e_fp16 == 0x1f {
                    return sign | (0xf << 3) | 7;
                }
                let x_bias = x.wrapping_add(u16::from(b >> 1));
                let eb = u32::from((x_bias >> 10) & 0x1f);
                let mb = u32::from(x_bias & 0x3ff);
                let (e, m) = if eb > 8 + 15 || (eb == 8 + 15 && mb >= 0x380) {
                    (0xf, if sat { 6 } else { 7 })
                } else if e_fp16 == 0 {
                    let m = (m_fp16 + (u32::from(b) << 7)) >> 15;
                    (0, m)
                } else if eb <= 8 {
                    let mut m = m_fp16 | 0x400;
                    m += u32::from(b) << (8 - e_fp16);
                    m >>= 9 - e_fp16;
                    let e = m >> 10;
                    (e, (m >> 7) & 7)
                } else {
                    (eb - 8, mb >> 7)
                };
                sign | (((e as u8) & 0xf) << 3) | ((m as u8) & 7)
            };
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    continue;
                }
                let x16 = rd16(&s.y, i);
                let b = s.x[2 * i];
                s.out[i] = if hf8 {
                    hf8_bias(x16, b)
                } else {
                    bf8_bias(x16, b)
                };
            }
        }
        Insn::Vcvtph2bf8XvWv
        | Insn::Vcvtph2bf8sXvWv
        | Insn::Vcvtph2hf8XvWv
        | Insn::Vcvtph2hf8sXvWv
        | Insn::Vcvt2ph2bf8XvHvWv
        | Insn::Vcvt2ph2bf8sXvHvWv
        | Insn::Vcvt2ph2hf8XvHvWv
        | Insn::Vcvt2ph2hf8sXvHvWv => {
            // FP8 変換。入力は f16。`two` は 2 ソース形で要素対ごとの
            // 交互配置、`sat` は飽和形。
            let (two, sat, hf8) = match insn {
                Insn::Vcvtph2bf8XvWv => (false, false, false),
                Insn::Vcvtph2bf8sXvWv => (false, true, false),
                Insn::Vcvtph2hf8XvWv => (false, false, true),
                Insn::Vcvtph2hf8sXvWv => (false, true, true),
                Insn::Vcvt2ph2bf8XvHvWv => (true, false, false),
                Insn::Vcvt2ph2bf8sXvHvWv => (true, true, false),
                Insn::Vcvt2ph2hf8XvHvWv => (true, false, true),
                Insn::Vcvt2ph2hf8sXvHvWv => (true, true, true),
                _ => unreachable!(),
            };
            let f16f = |w: u16| {
                F32::from_bits(u64::from(
                    (F16::from_bits(u64::from(w)).to_f32(Rm::Rne).0.bits()) as u32,
                ))
            };
            let cvt = |v: F32, fl: &mut u8| -> u8 {
                let sgn = ((v.bits() >> 31) & 1) << 7;
                if hf8 {
                    f2e4(v, sat, sgn, fl)
                } else {
                    f2e5(v, sat, sgn, fl)
                }
            };
            if two {
                // 出力の下位半分 ← src2（r/m）、上位半分 ← src1（vvvv）。
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(f16f(rd16(&s.y, i)), &mut s.flags);
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                    if s.k >> (s.lanes16 + i) & 1 != 0 {
                        s.out[s.lanes16 + i] = cvt(f16f(rd16(&s.x, i)), &mut s.flags);
                    } else {
                        s.out[s.lanes16 + i] = if md.evex_z { 0 } else { s.old[s.lanes16 + i] };
                    }
                }
            } else {
                // 1 ソース形は出力が半幅。上位は 0。
                for i in 0..s.lanes16 {
                    if s.k >> i & 1 != 0 {
                        s.out[i] = cvt(f16f(rd16(&s.y, i)), &mut s.flags);
                    } else {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    }
                }
            }
        }
        _ => return None,
    }
    Some(StepResult::Commit)
}
