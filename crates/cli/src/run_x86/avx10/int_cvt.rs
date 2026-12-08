// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10.2 の浮動小数点から整数（飽和・切捨て・スカラ・ベクタ）への変換命令である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_x86::{Insn, MapDec, decode, sem};
use polyisa_mem::{Access, VirtAddr};
use polyisa_sem::Backend;
use polyisa_softfloat::{BF16, F16, Rm};

use super::super::amx_ace::amx_mem_exit;
use super::{Avx10State, StepResult, bf_r, bf64, int_byte_status, merge16, rd16, rd32, zget};

/// スカラ浮動小数点から汎用レジスタ整数への飽和切捨て変換を実行する。
pub(super) fn exec_scalar_cvtt(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    mode: u8,
    acc_r: Access,
) -> Option<Result<(), InterpExit>> {
    if !matches!(
        md.insn,
        Insn::Vcvttsd2sisGvWv
            | Insn::Vcvttsd2usisGvWv
            | Insn::Vcvttss2sisGvWv
            | Insn::Vcvttss2usisGvWv
    ) {
        return None;
    }
    Some(exec_scalar_cvtt_inner(env, md, next_rip, seg, mode, acc_r))
}

fn exec_scalar_cvtt_inner(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    mode: u8,
    acc_r: Access,
) -> Result<(), InterpExit> {
    let sd = matches!(md.insn, Insn::Vcvttsd2sisGvWv | Insn::Vcvttsd2usisGvWv);
    let unsigned = matches!(md.insn, Insn::Vcvttsd2usisGvWv | Insn::Vcvttss2usisGvWv);
    let ibw = if sd { 8usize } else { 4 };
    let bits = match decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
        decode::Rm::Reg(r) => {
            let v = zget(env, decode::rm_reg_x5(md));
            let _ = r;
            v.iter()
                .take(ibw)
                .enumerate()
                .fold(0u64, |x, (j, b)| x | (u64::from(*b) << (8 * j)))
        }
        decode::Rm::Mem { a, .. } => {
            let mut buf = [0u8; 8];
            env.backend
                .mem
                .read(VirtAddr(a), &mut buf[..ibw], acc_r)
                .map_err(|er| amx_mem_exit(a, er))?;
            buf.iter()
                .take(ibw)
                .enumerate()
                .fold(0u64, |x, (j, b)| x | (u64::from(*b) << (8 * j)))
        }
    };
    let v = if sd {
        let mut b = bits;
        if env.backend.get(sem::mxcsr_ref()) & 0x40 != 0
            && b & 0x7ff0_0000_0000_0000 == 0
            && b & 0x000f_ffff_ffff_ffff != 0
        {
            b &= 0x8000_0000_0000_0000;
        }
        f64::from_bits(b)
    } else {
        let mut b = bits as u32;
        if env.backend.get(sem::mxcsr_ref()) & 0x40 != 0
            && b & 0x7f80_0000 == 0
            && b & 0x007f_ffff != 0
        {
            b &= 0x8000_0000;
        }
        f32::from_bits(b) as f64
    };
    let tv = v.trunc();
    let wide = mode == 64 && md.vex_w;
    let val = if tv.is_nan() {
        0
    } else if wide {
        if unsigned {
            if tv >= 18_446_744_073_709_551_616.0 {
                u64::MAX
            } else if tv <= 0.0 {
                0
            } else {
                tv as u64
            }
        } else if tv >= 9_223_372_036_854_775_808.0 {
            i64::MAX as u64
        } else if tv <= -9_223_372_036_854_775_808.0 {
            i64::MIN as u64
        } else {
            (tv as i64) as u64
        }
    } else if unsigned {
        if tv >= 4_294_967_296.0 {
            u64::from(u32::MAX)
        } else if tv <= 0.0 {
            0
        } else {
            u64::from(tv as u32)
        }
    } else if tv >= 2_147_483_648.0 {
        u64::from(i32::MAX as u32)
    } else if tv <= -2_147_483_648.0 {
        u64::from(i32::MIN as u32)
    } else {
        u64::from((tv as i32) as u32)
    };
    let g = decode::reg(md);
    if wide {
        sem::write64(&mut env.backend, g, val);
    } else {
        <polyisa_sem::W32 as decode::Hw>::put(&mut env.backend, g, md, val as u32);
    }
    // MXCSR の invalid/precision。invalid は NaN/Inf/範囲外
    // （飽和が起きた場合）、precision はそれ以外で小数部を
    // 落とした場合。
    let (sat_lo, sat_hi) = if wide {
        if unsigned {
            (tv < 0.0, tv >= 18_446_744_073_709_551_616.0)
        } else {
            (
                tv < -9_223_372_036_854_775_808.0,
                tv >= 9_223_372_036_854_775_808.0,
            )
        }
    } else if unsigned {
        (tv < 0.0, tv >= 4_294_967_296.0)
    } else {
        (tv < -2_147_483_648.0, tv >= 2_147_483_648.0)
    };
    let invalid = tv.is_nan() || tv.is_infinite() || sat_lo || sat_hi;
    let mut st = 0u32;
    if invalid {
        st |= 1;
    } else if tv != v {
        st |= 1 << 5;
    }
    if st != 0 {
        let cur: u32 = env.backend.get(sem::mxcsr_ref());
        env.backend.set(sem::mxcsr_ref(), cur | st);
    }
    Ok(())
}

/// ベクタ浮動小数点から整数・飽和バイトへの変換を実行する。
pub(super) fn exec(s: &mut Avx10State<'_>) -> Option<StepResult> {
    let md = s.md;
    let insn = md.insn;
    match insn {
        Insn::Vcvttph2ibsXvWv
        | Insn::Vcvtph2ibsXvWv
        | Insn::Vcvttph2iubsXvWv
        | Insn::Vcvtph2iubsXvWv => {
            let trunc = matches!(insn, Insn::Vcvttph2ibsXvWv | Insn::Vcvttph2iubsXvWv);
            let unsigned = matches!(insn, Insn::Vcvttph2iubsXvWv | Insn::Vcvtph2iubsXvWv);
            let rc = if !trunc && md.evex_b && md.modrm >> 6 == 3 {
                md.evex_ll
            } else {
                ((s.mxcsr >> 13) & 3) as u8
            };
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    continue;
                }
                let h = rd16(&s.y, i);
                let v = f32::from_bits(F16::from_bits(u64::from(h)).to_f32(Rm::Rne).0.bits() as u32)
                    as f64;
                let rounded = if trunc {
                    v.trunc()
                } else {
                    match rc {
                        1 => v.floor(),
                        2 => v.ceil(),
                        3 => v.trunc(),
                        _ => v.round_ties_even(),
                    }
                };
                if h & 0x7c00 == 0 && h & 0x3ff != 0 && s.mxcsr & 0x40 == 0 {
                    s.mx_status |= 1 << 1;
                }
                s.mx_status |= int_byte_status(v, rounded, unsigned);
                let byte = if rounded.is_nan() {
                    0
                } else if unsigned {
                    if rounded >= 255.0 {
                        255
                    } else if rounded <= 0.0 {
                        0
                    } else {
                        rounded as u8
                    }
                } else if rounded >= 127.0 {
                    127
                } else if rounded <= -128.0 {
                    0x80
                } else {
                    rounded as i8 as u8
                };
                s.out[i * 2] = byte;
                s.out[i * 2 + 1] = 0;
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        Insn::Vcvttpd2dqsXvWv
        | Insn::Vcvttpd2qqsXvWv
        | Insn::Vcvttpd2udqsXvWv
        | Insn::Vcvttpd2uqqsXvWv
        | Insn::Vcvttps2dqsXvWv
        | Insn::Vcvttps2qqsXvWv
        | Insn::Vcvttps2udqsXvWv
        | Insn::Vcvttps2uqqsXvWv => {
            let pd = matches!(
                insn,
                Insn::Vcvttpd2dqsXvWv
                    | Insn::Vcvttpd2qqsXvWv
                    | Insn::Vcvttpd2udqsXvWv
                    | Insn::Vcvttpd2uqqsXvWv
            );
            let qout = matches!(
                insn,
                Insn::Vcvttpd2qqsXvWv
                    | Insn::Vcvttpd2uqqsXvWv
                    | Insn::Vcvttps2qqsXvWv
                    | Insn::Vcvttps2uqqsXvWv
            );
            let unsigned = matches!(
                insn,
                Insn::Vcvttpd2udqsXvWv
                    | Insn::Vcvttpd2uqqsXvWv
                    | Insn::Vcvttps2udqsXvWv
                    | Insn::Vcvttps2uqqsXvWv
            );
            let ibw = if pd { 8usize } else { 4 };
            let obw = if qout { 8usize } else { 4 };
            let lanes = s.vbytes / ibw;
            let rdi = |vbuf: &[u8; 64], i: usize| -> u64 {
                let mut x = 0u64;
                for j in 0..ibw {
                    x |= u64::from(vbuf[i * ibw + j]) << (8 * j);
                }
                x
            };
            for i in 0..lanes {
                if s.k >> i & 1 == 0 {
                    for j in 0..obw {
                        s.out[i * obw + j] = if md.evex_z { 0 } else { s.old[i * obw + j] };
                    }
                    continue;
                }
                let bits = rdi(&s.y, i);
                let v = if pd {
                    let mut b = bits;
                    if s.mxcsr & 0x40 != 0
                        && b & 0x7ff0_0000_0000_0000 == 0
                        && b & 0x000f_ffff_ffff_ffff != 0
                    {
                        b &= 0x8000_0000_0000_0000;
                    }
                    f64::from_bits(b)
                } else {
                    let mut b = bits as u32;
                    if s.mxcsr & 0x40 != 0 && b & 0x7f80_0000 == 0 && b & 0x007f_ffff != 0 {
                        b &= 0x8000_0000;
                    }
                    f32::from_bits(b) as f64
                };
                let tv = v.trunc();
                let val: u64 = if tv.is_nan() {
                    0
                } else if qout {
                    if unsigned {
                        if tv >= 18_446_744_073_709_551_616.0 {
                            u64::MAX
                        } else if tv <= 0.0 {
                            0
                        } else {
                            tv as u64
                        }
                    } else if tv >= 9_223_372_036_854_775_808.0 {
                        i64::MAX as u64
                    } else if tv <= -9_223_372_036_854_775_808.0 {
                        i64::MIN as u64
                    } else {
                        (tv as i64) as u64
                    }
                } else if unsigned {
                    if tv >= 4_294_967_296.0 {
                        u32::MAX as u64
                    } else if tv <= 0.0 {
                        0
                    } else {
                        u64::from(tv as u32)
                    }
                } else if tv >= 2_147_483_648.0 {
                    i32::MAX as u32 as u64
                } else if tv <= -2_147_483_648.0 {
                    i32::MIN as u32 as u64
                } else {
                    (tv as i32) as u32 as u64
                };
                // MXCSR の invalid/precision。invalid は NaN/Inf/範囲外
                // （飽和が起きた場合）、precision はそれ以外で小数部を
                // 落とした場合。mask されたレーンでは立てない。
                let (sat_lo, sat_hi) = if qout {
                    if unsigned {
                        (tv < 0.0, tv >= 18_446_744_073_709_551_616.0)
                    } else {
                        (
                            tv < -9_223_372_036_854_775_808.0,
                            tv >= 9_223_372_036_854_775_808.0,
                        )
                    }
                } else if unsigned {
                    (tv < 0.0, tv >= 4_294_967_296.0)
                } else {
                    (tv < -2_147_483_648.0, tv >= 2_147_483_648.0)
                };
                let invalid = tv.is_nan() || tv.is_infinite() || sat_lo || sat_hi;
                if invalid {
                    s.mx_status |= 1;
                } else if tv != v {
                    s.mx_status |= 1 << 5;
                }
                for j in 0..obw {
                    s.out[i * obw + j] = (val >> (8 * j)) as u8;
                }
            }
        }
        Insn::Vcvttps2ibsXvWv
        | Insn::Vcvtps2ibsXvWv
        | Insn::Vcvttps2iubsXvWv
        | Insn::Vcvtps2iubsXvWv => {
            let trunc = matches!(insn, Insn::Vcvttps2ibsXvWv | Insn::Vcvttps2iubsXvWv);
            let unsigned = matches!(insn, Insn::Vcvttps2iubsXvWv | Insn::Vcvtps2iubsXvWv);
            let rc = if !trunc && md.evex_b && md.modrm >> 6 == 3 {
                md.evex_ll
            } else {
                ((s.mxcsr >> 13) & 3) as u8
            };
            let lanes32 = s.vbytes / 4;
            for i in 0..lanes32 {
                if s.k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&s.old, i) };
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let mut bits = rd32(&s.y, i);
                if s.mxcsr & 0x40 != 0 && bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
                    bits &= 0x8000_0000;
                }
                let v = f32::from_bits(bits) as f64;
                let rounded = if trunc {
                    v.trunc()
                } else {
                    match rc {
                        1 => v.floor(),
                        2 => v.ceil(),
                        3 => v.trunc(),
                        _ => v.round_ties_even(),
                    }
                };
                s.mx_status |= int_byte_status(v, rounded, unsigned);
                let byte = if rounded.is_nan() {
                    0
                } else if unsigned {
                    if rounded >= 255.0 {
                        255
                    } else if rounded <= 0.0 {
                        0
                    } else {
                        rounded as u8
                    }
                } else if rounded >= 127.0 {
                    127
                } else if rounded <= -128.0 {
                    0x80
                } else {
                    rounded as i8 as u8
                };
                s.out[i * 4] = byte;
                s.out[i * 4 + 1..i * 4 + 4].fill(0);
            }
        }
        Insn::Vcvttbf162ibsXvWv
        | Insn::Vcvtbf162ibsXvWv
        | Insn::Vcvttbf162iubsXvWv
        | Insn::Vcvtbf162iubsXvWv => {
            let trunc = matches!(insn, Insn::Vcvttbf162ibsXvWv | Insn::Vcvttbf162iubsXvWv);
            let unsigned = matches!(insn, Insn::Vcvttbf162iubsXvWv | Insn::Vcvtbf162iubsXvWv);
            for i in 0..s.lanes16 {
                if s.k >> i & 1 == 0 {
                    continue;
                }
                let a = bf_r(&s.y, i);
                let mut bits = a.bits() as u16;
                if bits & 0x7f80 == 0 && bits & 0x7f != 0 {
                    bits &= 0x8000;
                }
                let v = bf64(BF16::from_bits(u64::from(bits)));
                let rounded = if trunc {
                    v.trunc()
                } else {
                    v.round_ties_even()
                };
                let byte = if rounded.is_nan() {
                    0
                } else if unsigned {
                    if rounded >= 255.0 {
                        255
                    } else if rounded <= 0.0 {
                        0
                    } else {
                        rounded as u8
                    }
                } else if rounded >= 127.0 {
                    127
                } else if rounded <= -128.0 {
                    0x80
                } else {
                    rounded as i8 as u8
                };
                s.out[i * 2] = byte;
                s.out[i * 2 + 1] = 0;
            }
            merge16(&mut s.out, &s.old, s.lanes16, s.k, md);
        }
        _ => return None,
    }
    Some(StepResult::Commit)
}
