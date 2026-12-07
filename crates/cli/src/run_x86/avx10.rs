// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10（AVX10.2・FP8・BF16・VNNI・変換命令）の具体実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend, ExceptionKind};

use super::amx_ace::{ace_mxcsr_status, amx_mem_exit, amx_ud};

/// AVX10.2 の BF16/FP8 命令。要素幅が可変で値依存のため、
/// AMX と同じく InterpBackend の具体値レベルで実行する。
pub(super) fn avx10_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Option<Result<(), InterpExit>> {
    use polyisa_guest_x86::Insn;
    if !matches!(
        md.insn,
        Insn::VmpsadbwXvHvWvIb
            | Insn::VpdpbssdXvHvWv
            | Insn::VpdpbssdsXvHvWv
            | Insn::VpdpbsudXvHvWv
            | Insn::VpdpbsudsXvHvWv
            | Insn::VpdpbuudXvHvWv
            | Insn::VpdpbuudsXvHvWv
            | Insn::VpdpwsudXvHvWv
            | Insn::VpdpwsudsXvHvWv
            | Insn::VpdpwusdXvHvWv
            | Insn::VpdpwusdsXvHvWv
            | Insn::VpdpwuudXvHvWv
            | Insn::VpdpwuudsXvHvWv
            | Insn::Vcvttsd2sisGvWv
            | Insn::Vcvttsd2usisGvWv
            | Insn::Vcvttss2sisGvWv
            | Insn::Vcvttss2usisGvWv
            | Insn::Vcvttpd2dqsXvWv
            | Insn::Vcvttpd2qqsXvWv
            | Insn::Vcvttpd2udqsXvWv
            | Insn::Vcvttpd2uqqsXvWv
            | Insn::Vcvttps2dqsXvWv
            | Insn::Vcvttps2qqsXvWv
            | Insn::Vcvttps2udqsXvWv
            | Insn::Vcvttps2uqqsXvWv
            | Insn::Vcvttps2ibsXvWv
            | Insn::Vcvtps2ibsXvWv
            | Insn::Vcvttps2iubsXvWv
            | Insn::Vcvtps2iubsXvWv
            | Insn::Vcvttph2ibsXvWv
            | Insn::Vcvtph2ibsXvWv
            | Insn::Vcvttph2iubsXvWv
            | Insn::Vcvtph2iubsXvWv
            | Insn::Vcvttbf162ibsXvWv
            | Insn::Vcvtbf162ibsXvWv
            | Insn::Vcvttbf162iubsXvWv
            | Insn::Vcvtbf162iubsXvWv
            | Insn::VminmaxsdXvHvWvIb
            | Insn::VminmaxshXvHvWvIb
            | Insn::VminmaxssXvHvWvIb
            | Insn::VminmaxphXvHvWvIb
            | Insn::VminmaxpsXvHvWvIb
            | Insn::VminmaxpdXvHvWvIb
            | Insn::Vcvtbiasph2bf8XvHvWv
            | Insn::Vcvtbiasph2bf8sXvHvWv
            | Insn::Vcvtbiasph2hf8XvHvWv
            | Insn::Vcvtbiasph2hf8sXvHvWv
            | Insn::VdpphpsXvHvWv
            | Insn::VpinterleavelbXvHvWv
            | Insn::VpinterleavehbXvHvWv
            | Insn::VpinterleavelwXvHvWv
            | Insn::VpinterleavehwXvHvWv
            | Insn::Vbmacor16x16x16XvHvWv
            | Insn::Vbmacxor16x16x16XvHvWv
            | Insn::VbitrevXvWv
            | Insn::Vcvthf82bf4sWvXv
            | Insn::Vcvtbf82bf4sWvXv
            | Insn::Vcvtbf42hf8XvWv
            | Insn::Vcvtbf82bf6sXvWv
            | Insn::Vcvthf82hf6sXvWv
            | Insn::Vcvthf62hf8XvWv
            | Insn::Vcvtbf62hf8XvWv
            | Insn::VpmovssdbWvXv
            | Insn::VunpackbXvWvIb
            | Insn::Vcvtps2bf8XvWv
            | Insn::Vcvtps2bf8sXvWv
            | Insn::Vcvtps2hf8XvWv
            | Insn::Vcvtps2hf8sXvWv
            | Insn::Vcvtrops2hf8XvWv
            | Insn::Vcvtrops2hf8sXvWv
            | Insn::Vcvtbiasps2bf8XvHvWv
            | Insn::Vcvtbiasps2bf8sXvHvWv
            | Insn::Vcvtbiasps2hf8XvHvWv
            | Insn::Vcvtbiasps2hf8sXvHvWv
            | Insn::Vcvtbf82psXvWv
            | Insn::Vcvthf82psXvWv
            | Insn::Vcvtph2bf4sXvWv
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
            | Insn::Vcvtbiasbf162bf4sXvHvWv
            | Insn::Vcvtbf162uf8XvWv
            | Insn::Vcvtbf162uf8sXvWv
            | Insn::Vcvt2bf162uf8XvHvWv
            | Insn::Vcvt2bf162uf8sXvHvWv
            | Insn::Vcvtbiasbf162bf8XvHvWv
            | Insn::Vcvtbiasbf162bf8sXvHvWv
            | Insn::Vcvtbiasbf162hf8XvHvWv
            | Insn::Vcvtbiasbf162hf8sXvHvWv
            | Insn::Vcvtbf162bf8XvWv
            | Insn::Vcvtbf162bf8sXvWv
            | Insn::Vcvtbf162hf8XvWv
            | Insn::Vcvtbf162hf8sXvWv
            | Insn::Vcvt2bf162bf8XvHvWv
            | Insn::Vcvt2bf162bf8sXvHvWv
            | Insn::Vcvt2bf162hf8XvHvWv
            | Insn::Vcvt2bf162hf8sXvHvWv
            | Insn::Vcvtbf82bf16XvWv
            | Insn::Vcvthf82bf16XvWv
            | Insn::Vcvthf82phXvWv
            | Insn::VmovwXvWv
            | Insn::VmovwWvXv
            | Insn::Vcomisbf16XvWv
            | Insn::Vminmaxbf16XvHvWvIb
            | Insn::VpmldsabflydqXvHvWvIb
            | Insn::Vcvt2ps2phxXvHvWv
            | Insn::Vgetexpbf16XvWv
            | Insn::Vscalefbf16XvHvWv
            | Insn::Vrndscalebf16XvWvIb
            | Insn::Vgetmantbf16XvWvIb
            | Insn::Vreducebf16XvWvIb
            | Insn::Vfmadd132bf16XvHvWv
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
            | Insn::Vfnmsub231bf16XvHvWv
            | Insn::Vcmpbf16KvHvWvIb
            | Insn::Vfpclassbf16KvWvIb
            | Insn::Vaddbf16XvHvWv
            | Insn::Vsubbf16XvHvWv
            | Insn::Vmulbf16XvHvWv
            | Insn::Vdivbf16XvHvWv
            | Insn::Vminbf16XvHvWv
            | Insn::Vmaxbf16XvHvWv
            | Insn::Vsqrtbf16XvWv
            | Insn::Vrcpbf16XvWv
            | Insn::Vrsqrtbf16XvWv
            | Insn::Vdpbf16psXvHvWv
            | Insn::Vcvtph2bf8XvWv
            | Insn::Vcvtph2bf8sXvWv
            | Insn::Vcvtph2hf8XvWv
            | Insn::Vcvtph2hf8sXvWv
            | Insn::Vcvt2ph2bf8XvHvWv
            | Insn::Vcvt2ph2bf8sXvHvWv
            | Insn::Vcvt2ph2hf8XvHvWv
            | Insn::Vcvt2ph2hf8sXvHvWv
    ) {
        return None;
    }
    Some(avx10_exec(env, md, next_rip, seg, eip, mode))
}

fn avx10_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{Insn, decode, sem};
    use polyisa_softfloat::{BF16, E4M3, E5M2, F16, F32, F64, Rm};
    // EVEX のベクトル命令は XCR0[2:1]=11（SSE+AVX）と XCR0[7:5]=111
    // （opmask/zmm）が許可されているときだけ実行できる。未許可は #UD。
    if md.evex {
        let x0: u64 = env.backend.get(sem::xcr0_ref());
        if x0 & 0xe6 != 0xe6 {
            return Err(amx_ud(eip));
        }
    }
    // AVX10.2 の VNNI/VMPSADBW は VEX 形と Insn を共有する。
    // EVEX 幅は evex_ll、VEX 幅は vex_l から決める。
    let ll = if md.evex {
        usize::from(md.evex_ll)
    } else {
        usize::from(md.vex_l)
    };
    let er512 = md.evex_b
        && md.modrm >> 6 == 3
        && matches!(
            md.insn,
            Insn::Vcvtph2ibsXvWv
                | Insn::Vcvtph2iubsXvWv
                | Insn::Vcvtps2ibsXvWv
                | Insn::Vcvtps2iubsXvWv
        );
    let vbytes = if er512 { 64 } else { 16usize << ll };
    let acc_r = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    // ベクタレジスタの読み書き（16 バイト part 単位の StateRef 経由）。
    let zget = |env: &mut BareEnv, r: u8| -> [u8; 64] {
        let mut v = [0u8; 64];
        for p in 0..4 {
            v[p * 16..p * 16 + 16]
                .copy_from_slice(&env.backend.get(sem::zreg_ref(r, p)).to_le_bytes());
        }
        v
    };
    let zput = |env: &mut BareEnv, r: u8, v: &[u8; 64]| {
        for p in 0..4 {
            env.backend.set(
                sem::zreg_ref(r, p),
                u128::from_le_bytes(v[p * 16..p * 16 + 16].try_into().unwrap()),
            );
        }
    };
    if matches!(
        md.insn,
        Insn::Vcvttsd2sisGvWv
            | Insn::Vcvttsd2usisGvWv
            | Insn::Vcvttss2sisGvWv
            | Insn::Vcvttss2usisGvWv
    ) {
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
        return Ok(());
    }
    if matches!(md.insn, Insn::VmovwXvWv | Insn::VmovwWvXv) {
        let load = md.insn == Insn::VmovwXvWv;
        let src_reg = if load {
            decode::rm_reg_x5(md)
        } else {
            decode::reg_x5(md)
        };
        match decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
            decode::Rm::Reg(_) => {
                let src = zget(env, src_reg);
                let mut v = [0u8; 64];
                v[..2].copy_from_slice(&src[..2]);
                let dst = if load {
                    decode::reg_x5(md)
                } else {
                    decode::rm_reg_x5(md)
                };
                zput(env, dst, &v);
            }
            decode::Rm::Mem { a, .. } => {
                if load {
                    let mut w = [0u8; 2];
                    env.backend
                        .mem
                        .read(VirtAddr(a), &mut w, acc_r)
                        .map_err(|er| amx_mem_exit(a, er))?;
                    let mut v = [0u8; 64];
                    v[..2].copy_from_slice(&w);
                    zput(env, decode::reg_x5(md), &v);
                } else {
                    let v = zget(env, decode::reg_x5(md));
                    env.backend
                        .mem
                        .write(VirtAddr(a), &v[..2])
                        .map_err(|er| amx_mem_exit(a, er))?;
                }
            }
        }
        return Ok(());
    }
    // AVX10_V2_AUX の downconversion は rm 側が宛先。
    // レジスタ形では rm レジスタ、メモリ形では狭い出力だけを書く。
    if matches!(
        md.insn,
        Insn::Vcvthf82bf4sWvXv | Insn::Vcvtbf82bf4sWvXv | Insn::VpmovssdbWvXv
    ) {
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
        return Ok(());
    }
    // 第 2 ソース（rm）。ベクタ幅ぶん読む。b=1 は要素ブロードキャスト
    // （bf16 形のみ宣言上許可）。
    let src2 = |env: &mut BareEnv| -> Result<[u8; 64], InterpExit> {
        match decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
            decode::Rm::Reg(_) => Ok(zget(env, decode::rm_reg_x5(md))),
            decode::Rm::Mem { a, .. } => {
                let mut v = [0u8; 64];
                if md.evex_b {
                    let ebw = if matches!(
                        md.insn,
                        Insn::Vcvttpd2dqsXvWv
                            | Insn::Vcvttpd2qqsXvWv
                            | Insn::Vcvttpd2udqsXvWv
                            | Insn::Vcvttpd2uqqsXvWv
                    ) {
                        8
                    } else if matches!(
                        md.insn,
                        Insn::Vdpbf16psXvHvWv
                            | Insn::VdpphpsXvHvWv
                            | Insn::Vcvt2ps2phxXvHvWv
                            | Insn::Vcvtps2bf8XvWv
                            | Insn::Vcvtps2bf8sXvWv
                            | Insn::Vcvtps2hf8XvWv
                            | Insn::Vcvtps2hf8sXvWv
                            | Insn::Vcvtrops2hf8XvWv
                            | Insn::Vcvtrops2hf8sXvWv
                            | Insn::Vcvtbiasps2bf8XvHvWv
                            | Insn::Vcvtbiasps2bf8sXvHvWv
                            | Insn::Vcvtbiasps2hf8XvHvWv
                            | Insn::Vcvtbiasps2hf8sXvHvWv
                            | Insn::Vcvttps2ibsXvWv
                            | Insn::Vcvtps2ibsXvWv
                            | Insn::Vcvttps2iubsXvWv
                            | Insn::Vcvtps2iubsXvWv
                            | Insn::Vcvttps2dqsXvWv
                            | Insn::Vcvttps2qqsXvWv
                            | Insn::Vcvttps2udqsXvWv
                            | Insn::Vcvttps2uqqsXvWv
                            | Insn::VpdpbssdXvHvWv
                            | Insn::VpdpbssdsXvHvWv
                            | Insn::VpdpbsudXvHvWv
                            | Insn::VpdpbsudsXvHvWv
                            | Insn::VpdpbuudXvHvWv
                            | Insn::VpdpbuudsXvHvWv
                            | Insn::VpdpwsudXvHvWv
                            | Insn::VpdpwsudsXvHvWv
                            | Insn::VpdpwusdXvHvWv
                            | Insn::VpdpwusdsXvHvWv
                            | Insn::VpdpwuudXvHvWv
                            | Insn::VpdpwuudsXvHvWv
                    ) {
                        4
                    } else {
                        2
                    };
                    let mut e = [0u8; 4];
                    env.backend
                        .mem
                        .read(VirtAddr(a), &mut e[..ebw], acc_r)
                        .map_err(|er| amx_mem_exit(a, er))?;
                    for i in 0..vbytes / ebw {
                        v[i * ebw..i * ebw + ebw].copy_from_slice(&e[..ebw]);
                    }
                } else {
                    let n = if md.insn == Insn::Vcomisbf16XvWv {
                        2
                    } else if matches!(md.insn, Insn::Vcvtbf82psXvWv | Insn::Vcvthf82psXvWv) {
                        vbytes / 4
                    } else if matches!(
                        md.insn,
                        Insn::Vcvthf82phXvWv
                            | Insn::Vcvtbf82bf16XvWv
                            | Insn::Vcvthf82bf16XvWv
                            | Insn::Vcvtbf42hf8XvWv
                    ) || matches!(md.insn, Insn::Vcvttps2qqsXvWv | Insn::Vcvttps2uqqsXvWv)
                    {
                        vbytes / 2
                    } else {
                        vbytes
                    };
                    env.backend
                        .mem
                        .read(VirtAddr(a), &mut v[..n], acc_r)
                        .map_err(|er| amx_mem_exit(a, er))?;
                }
                Ok(v)
            }
        }
    };
    let dst_r = decode::reg_x5(md);
    let old = zget(env, dst_r);
    let x = zget(env, md.vex_v);
    let y = src2(env)?;
    // マスク（aaa=0 は全 1）。z でマスクオフの要素を 0 にする。
    let k: u64 = if md.evex_aaa == 0 {
        u64::MAX
    } else {
        env.backend.get(sem::kref(md.evex_aaa))
    };
    let rd16 = |v: &[u8; 64], i: usize| u16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap());
    let rd32 = |v: &[u8; 64], i: usize| u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
    if md.insn == Insn::VpmldsabflydqXvHvWvIb {
        // ML-DSA butterfly。25 bit signed の係数を dword から取り出し、
        // Montgomery reduction 後に 23+3 bit folding で dword へ戻す。
        let sx25 = |w: u32| -> i32 { (((w & 0x1ff_ffff) << 7) as i32) >> 7 };
        let mont = |a: i32, b: i32| -> i32 {
            const Q: u64 = 8_380_417;
            const QINV: u64 = 58_728_449;
            let t1 = i64::from(a) * i64::from(b);
            let t2 = u64::from(t1 as u32) * QINV;
            let t3 = u64::from(t2 as u32) * Q;
            ((t1 - t3 as i64) >> 32) as i32
        };
        let fold = |v: i32| -> u32 {
            let low = (v as u32) & 0x7f_ffff;
            let hi3 = ((v as u32) >> 23) & 7;
            let hi = ((hi3 << 29) as i32) >> 29;
            (low as i32).wrapping_add(hi << 13).wrapping_sub(hi) as u32
        };
        let dword = |v: &[u8; 64], idx: usize| {
            u32::from_le_bytes(v[idx * 4..idx * 4 + 4].try_into().unwrap())
        };
        let imm = md.imm as u8;
        let ab_sel = (imm >> 2) & 3;
        let z_sel = imm & 3;
        let gs = imm & 0x10 != 0;
        let mut out = [0u8; 64];
        for j in 0..vbytes / 8 {
            let (ai, bi, src) = match ab_sel {
                0 => (2 * j, 2 * j, true),
                1 => (2 * j + 1, 2 * j + 1, true),
                2 => {
                    let base = (j / 2) * 4 + (j % 2);
                    (base, base + 2, false)
                }
                _ => (2 * j, 2 * j + 1, false),
            };
            let inp = if src { &old } else { &x };
            let inp_b = &x;
            let a = sx25(dword(inp, ai));
            let b = sx25(dword(inp_b, bi));
            let zi = match z_sel {
                0 | 3 => (j / 2) * 4,
                1 => (j / 2) * 4 + 1,
                _ => 2 * j,
            };
            let z = sx25(dword(&y, zi));
            let (ra, rb) = if gs {
                let m = mont(a - b, z);
                (a + b, m)
            } else {
                let m = mont(b, z);
                (a + m, a - m)
            };
            out[j * 8..j * 8 + 4].copy_from_slice(&fold(ra).to_le_bytes());
            out[j * 8 + 4..j * 8 + 8].copy_from_slice(&fold(rb).to_le_bytes());
        }
        zput(env, dst_r, &out);
        return Ok(());
    }
    let mut flags = 0u8;
    let vcvt2_mxcsr: u32 = env.backend.get(sem::mxcsr_ref());
    // AVX10.2 の bf16 演算・VDPBF16PS は DAZ/FTZ が無条件に効く
    // （bf16/f32 の非正規の入出力を ±0 にフラッシュ）。
    let bf_r = |v: &[u8; 64], i: usize| -> BF16 {
        let w = rd16(v, i);
        let m = w & 0x7fff;
        BF16::from_bits(u64::from(if m != 0 && m < 0x0080 { w & 0x8000 } else { w }))
    };
    let ftz16 = |v: BF16| -> u16 {
        let b = v.bits() as u16;
        let m = b & 0x7fff;
        if m != 0 && m < 0x0080 { b & 0x8000 } else { b }
    };
    let ftz32 = |v: F32| -> u32 {
        let b = v.bits() as u32;
        let m = b & 0x7fff_ffff;
        if m != 0 && m < 0x0080_0000 {
            b & 0x8000_0000
        } else {
            b
        }
    };
    let bf2f = |v: BF16| F32::from_bits(u64::from(v.to_f32(Rm::Rne).0.bits() as u32));
    let bf64 = |v: BF16| f32::from_bits((v.bits() as u32) << 16) as f64;
    let bf64r = |x: f64| -> u16 { F64::from_bits(x.to_bits()).to_bf16(Rm::Rne).0.bits() as u16 };
    let qnan16 = |w: u16| w | 0x40;
    let f2e5 = |v: F32, sat: bool, sgn: u64, _fl: &mut u8| -> u8 {
        let (r, _f) = v.to_e5m2(Rm::Rne);
        // 飽和形: オーバーフローは最大有限値 0x7B（57344）に飽和。
        if sat && !v.is_nan() && r.bits() & 0x7f == 0x7c {
            return (0x7b | sgn) as u8;
        }
        r.bits() as u8
    };
    let f2e4 = |v: F32, sat: bool, sgn: u64, _fl: &mut u8| -> u8 {
        let (r, _f) = v.to_e4m3(Rm::Rne);
        if sat && !v.is_nan() && r.bits() & 0x7f == 0x7f {
            return (0x7e | sgn) as u8;
        }
        r.bits() as u8
    };
    let mut out = [0u8; 64];
    // この dispatcher で発生した MXCSR status bit。各 conversion が
    // softfloat/入力形状から集め、命令終了時に sticky flag へ OR する。
    let mut mx_status = 0u32;
    // FP16/FP32 -> integer byte conversion の例外。NaN/Inf または
    // 丸め後の整数が符号付き/符号なし byte に入らなければ invalid、
    // 有限値の小数部を捨てたときは precision とする。
    let int_byte_status = |v: f64, rounded: f64, unsigned: bool| -> u32 {
        let out_of_range = if unsigned {
            rounded < 0.0 || rounded > 255.0
        } else {
            rounded < -128.0 || rounded > 127.0
        };
        if rounded.is_nan() || rounded.is_infinite() || out_of_range {
            1
        } else if rounded != v {
            1 << 5
        } else {
            0
        }
    };
    let lanes16 = vbytes / 2;
    let insn = md.insn;
    let merge16 = |out: &mut [u8; 64], old: &[u8; 64], d: &polyisa_guest_x86::MapDec| {
        for i in 0..lanes16 {
            if k >> i & 1 == 0 {
                let keep = if d.evex_z { 0 } else { rd16(old, i) };
                out[i * 2..i * 2 + 2].copy_from_slice(&keep.to_le_bytes());
            }
        }
    };
    if insn == Insn::Vcomisbf16XvWv {
        let a = bf_r(&x, 0);
        let c = bf_r(&y, 0);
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
        return Ok(());
    }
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
                ((vcvt2_mxcsr >> 13) & 3) as u8
            };
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    continue;
                }
                let h = rd16(&y, i);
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
                if h & 0x7c00 == 0 && h & 0x3ff != 0 && vcvt2_mxcsr & 0x40 == 0 {
                    mx_status |= 1 << 1;
                }
                mx_status |= int_byte_status(v, rounded, unsigned);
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
                out[i * 2] = byte;
                out[i * 2 + 1] = 0;
            }
            merge16(&mut out, &old, md);
        }
        Insn::VmpsadbwXvHvWvIb => {
            for lane in 0..vbytes / 16 {
                let control = if lane % 2 == 0 { md.imm } else { md.imm >> 3 };
                let blk2 = (control & 3) as usize * 4;
                let blk1 = ((control >> 2) & 1) as usize * 4;
                for i in 0..8 {
                    let wi = lane * 8 + i;
                    if k >> wi & 1 == 0 {
                        let keep = if md.evex_z { 0 } else { rd16(&old, wi) };
                        out[wi * 2..wi * 2 + 2].copy_from_slice(&keep.to_le_bytes());
                        continue;
                    }
                    let mut sum = 0u16;
                    for j in 0..4 {
                        let a = x[lane * 16 + blk1 + i + j];
                        let b = y[lane * 16 + blk2 + j];
                        sum += a.abs_diff(b) as u16;
                    }
                    out[wi * 2..wi * 2 + 2].copy_from_slice(&sum.to_le_bytes());
                }
            }
        }
        Insn::VpdpbssdXvHvWv
        | Insn::VpdpbssdsXvHvWv
        | Insn::VpdpbsudXvHvWv
        | Insn::VpdpbsudsXvHvWv
        | Insn::VpdpbuudXvHvWv
        | Insn::VpdpbuudsXvHvWv
        | Insn::VpdpwsudXvHvWv
        | Insn::VpdpwsudsXvHvWv
        | Insn::VpdpwusdXvHvWv
        | Insn::VpdpwusdsXvHvWv
        | Insn::VpdpwuudXvHvWv
        | Insn::VpdpwuudsXvHvWv => {
            let byte = matches!(
                insn,
                Insn::VpdpbssdXvHvWv
                    | Insn::VpdpbssdsXvHvWv
                    | Insn::VpdpbsudXvHvWv
                    | Insn::VpdpbsudsXvHvWv
                    | Insn::VpdpbuudXvHvWv
                    | Insn::VpdpbuudsXvHvWv
            );
            let sat = matches!(
                insn,
                Insn::VpdpbssdsXvHvWv
                    | Insn::VpdpbsudsXvHvWv
                    | Insn::VpdpbuudsXvHvWv
                    | Insn::VpdpwsudsXvHvWv
                    | Insn::VpdpwusdsXvHvWv
                    | Insn::VpdpwuudsXvHvWv
            );
            let uu = matches!(
                insn,
                Insn::VpdpbuudXvHvWv
                    | Insn::VpdpbuudsXvHvWv
                    | Insn::VpdpwuudXvHvWv
                    | Insn::VpdpwuudsXvHvWv
            );
            let s1signed = matches!(
                insn,
                Insn::VpdpbssdXvHvWv
                    | Insn::VpdpbssdsXvHvWv
                    | Insn::VpdpbsudXvHvWv
                    | Insn::VpdpbsudsXvHvWv
                    | Insn::VpdpwsudXvHvWv
                    | Insn::VpdpwsudsXvHvWv
            );
            let s2signed = matches!(
                insn,
                Insn::VpdpbssdXvHvWv
                    | Insn::VpdpbssdsXvHvWv
                    | Insn::VpdpwusdXvHvWv
                    | Insn::VpdpwusdsXvHvWv
            );
            let lanes32 = vbytes / 4;
            for i in 0..lanes32 {
                if k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&old, i) };
                    out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let mut sum = if uu {
                    i64::from(rd32(&old, i))
                } else {
                    i64::from(rd32(&old, i) as i32)
                };
                if byte {
                    for j in 0..4 {
                        let av = x[i * 4 + j];
                        let bv = y[i * 4 + j];
                        let a = if s1signed {
                            i64::from(av as i8)
                        } else {
                            i64::from(av)
                        };
                        let b = if s2signed {
                            i64::from(bv as i8)
                        } else {
                            i64::from(bv)
                        };
                        sum += a * b;
                    }
                } else {
                    for j in 0..2 {
                        let ai = i * 4 + j * 2;
                        let aw = u16::from_le_bytes([x[ai], x[ai + 1]]);
                        let bw = u16::from_le_bytes([y[ai], y[ai + 1]]);
                        let a = if s1signed {
                            i64::from(aw as i16)
                        } else {
                            i64::from(aw)
                        };
                        let b = if s2signed {
                            i64::from(bw as i16)
                        } else {
                            i64::from(bw)
                        };
                        sum += a * b;
                    }
                }
                let r = if sat {
                    if uu {
                        sum.clamp(0, i64::from(u32::MAX)) as u32
                    } else {
                        sum.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32 as u32
                    }
                } else {
                    sum as u32
                };
                out[i * 4..i * 4 + 4].copy_from_slice(&r.to_le_bytes());
            }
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
            let lanes = vbytes / ibw;
            let rdi = |vbuf: &[u8; 64], i: usize| -> u64 {
                let mut x = 0u64;
                for j in 0..ibw {
                    x |= u64::from(vbuf[i * ibw + j]) << (8 * j);
                }
                x
            };
            for i in 0..lanes {
                if k >> i & 1 == 0 {
                    for j in 0..obw {
                        out[i * obw + j] = if md.evex_z { 0 } else { old[i * obw + j] };
                    }
                    continue;
                }
                let bits = rdi(&y, i);
                let v = if pd {
                    let mut b = bits;
                    if vcvt2_mxcsr & 0x40 != 0
                        && b & 0x7ff0_0000_0000_0000 == 0
                        && b & 0x000f_ffff_ffff_ffff != 0
                    {
                        b &= 0x8000_0000_0000_0000;
                    }
                    f64::from_bits(b)
                } else {
                    let mut b = bits as u32;
                    if vcvt2_mxcsr & 0x40 != 0 && b & 0x7f80_0000 == 0 && b & 0x007f_ffff != 0 {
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
                    mx_status |= 1;
                } else if tv != v {
                    mx_status |= 1 << 5;
                }
                for j in 0..obw {
                    out[i * obw + j] = (val >> (8 * j)) as u8;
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
                ((vcvt2_mxcsr >> 13) & 3) as u8
            };
            let lanes32 = vbytes / 4;
            for i in 0..lanes32 {
                if k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&old, i) };
                    out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let mut bits = rd32(&y, i);
                if vcvt2_mxcsr & 0x40 != 0 && bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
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
                mx_status |= int_byte_status(v, rounded, unsigned);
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
                out[i * 4] = byte;
                out[i * 4 + 1..i * 4 + 4].fill(0);
            }
        }
        Insn::Vcvttbf162ibsXvWv
        | Insn::Vcvtbf162ibsXvWv
        | Insn::Vcvttbf162iubsXvWv
        | Insn::Vcvtbf162iubsXvWv => {
            let trunc = matches!(insn, Insn::Vcvttbf162ibsXvWv | Insn::Vcvttbf162iubsXvWv);
            let unsigned = matches!(insn, Insn::Vcvttbf162iubsXvWv | Insn::Vcvtbf162iubsXvWv);
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    continue;
                }
                let a = bf_r(&y, i);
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
                out[i * 2] = byte;
                out[i * 2 + 1] = 0;
            }
            merge16(&mut out, &old, md);
        }
        Insn::Vcvthf82phXvWv => {
            for i in 0..lanes16 {
                let v = y[i];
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
                out[i * 2..i * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::VpinterleavelbXvHvWv
        | Insn::VpinterleavehbXvHvWv
        | Insn::VpinterleavelwXvHvWv
        | Insn::VpinterleavehwXvHvWv => {
            let word = matches!(
                insn,
                Insn::VpinterleavelwXvHvWv | Insn::VpinterleavehwXvHvWv
            );
            let hi = matches!(
                insn,
                Insn::VpinterleavehbXvHvWv | Insn::VpinterleavehwXvHvWv
            );
            if word {
                let lanes = lanes16;
                let base = if hi { lanes / 2 } else { 0 };
                for i in 0..lanes {
                    if k >> i & 1 == 0 {
                        let keep = if md.evex_z { 0 } else { rd16(&old, i) };
                        out[i * 2..i * 2 + 2].copy_from_slice(&keep.to_le_bytes());
                        continue;
                    }
                    let v = if i & 1 == 0 {
                        rd16(&x, base + i / 2)
                    } else {
                        rd16(&y, base + i / 2)
                    };
                    out[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
                }
            } else {
                let lanes = vbytes;
                let base = if hi { lanes / 2 } else { 0 };
                for i in 0..lanes {
                    if k >> i & 1 == 0 {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                        continue;
                    }
                    out[i] = if i & 1 == 0 {
                        x[base + i / 2]
                    } else {
                        y[base + i / 2]
                    };
                }
            }
        }
        Insn::Vcvtbf42hf8XvWv => {
            const LUT: [u8; 8] = [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];
            for i in 0..vbytes {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                    continue;
                }
                let bit = i * 4;
                let nib = (y[bit / 8] >> (bit % 8)) & 0xf;
                out[i] = LUT[usize::from(nib & 7)] | ((nib & 8) << 4);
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
            for (i, &yb) in y.iter().enumerate().take(vbytes) {
                let c = conv(yb);
                let bit = i * 6;
                for j in 0..6 {
                    let dstbit = bit + j;
                    if c >> j & 1 != 0 {
                        out[dstbit / 8] |= 1 << (dstbit % 8);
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
                    v |= ((y[srcbit / 8] >> (srcbit % 8)) & 1) << j;
                }
                v
            };
            let conv = |v: u8| -> u8 {
                let s = u32::from((v >> 5) & 1) << 7;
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
                    (s | (u32::from(eo) << 3) | u32::from(mo)) as u8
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
                    (s | (u32::from(eo) << 3) | u32::from(mo)) as u8
                }
            };
            for i in 0..vbytes {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                } else {
                    out[i] = conv(get6(i));
                }
            }
        }
        Insn::VunpackbXvWvIb => {
            let imm = md.imm;
            let sign_ex = imm & 0x20 != 0;
            let size = usize::from(((imm >> 2) & 7) as u8).max(2);
            let start = if size == 2 {
                usize::from((imm & 3) as u8)
            } else if size <= 4 {
                usize::from((imm & 1) as u8)
            } else {
                0
            };
            for i in 0..vbytes {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                    continue;
                }
                let bit = (start * vbytes + i) * size;
                let mut elem = 0u8;
                for j in 0..size {
                    let srcbit = bit + j;
                    elem |= ((y[srcbit / 8] >> (srcbit % 8)) & 1) << j;
                }
                if sign_ex && elem & (1 << (size - 1)) != 0 {
                    elem |= 0xffu8 << size;
                }
                out[i] = elem;
            }
        }
        Insn::Vbmacor16x16x16XvHvWv | Insn::Vbmacxor16x16x16XvHvWv => {
            let xorop = insn == Insn::Vbmacxor16x16x16XvHvWv;
            out[..vbytes].copy_from_slice(&old[..vbytes]);
            let row16 = |v: &[u8; 64], q: usize, r: usize| -> u16 {
                let q64 = u64::from_le_bytes(v[q * 8..q * 8 + 8].try_into().unwrap());
                ((q64 >> ((r & 3) * 16)) & 0xffff) as u16
            };
            for m in 0..vbytes / 32 {
                let qbase = m * 4;
                for i in 0..16 {
                    let arow = row16(&x, qbase + i / 4, i);
                    for j in 0..16 {
                        let bitpos = m * 256 + i * 16 + j;
                        let byte = bitpos / 8;
                        let bit = bitpos % 8;
                        let mut acc = (out[byte] >> bit) & 1;
                        for kk in 0..16 {
                            let brow = row16(&y, qbase + kk / 4, kk);
                            let prod = (((arow >> kk) & 1) & ((brow >> j) & 1)) as u8;
                            if xorop {
                                acc ^= prod;
                            } else {
                                acc |= prod;
                            }
                        }
                        out[byte] = (out[byte] & !(1u8 << bit)) | (acc << bit);
                    }
                }
            }
        }
        Insn::VbitrevXvWv => {
            for i in 0..vbytes {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                } else {
                    out[i] = y[i].reverse_bits();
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
                let s = (bits >> 24) & 0x80;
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
                (s | (((eo as u32) << if hf8 { 3 } else { 2 }) & 0x7f)
                    | (mo & if hf8 { 7 } else { 3 })) as u8
            };
            let lanes = vbytes / 4;
            for i in 0..lanes {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                    continue;
                }
                let bias = if biasform { rd32(&x, i) } else { 0 };
                out[i] = f32_to_fp8(rd32(&y, i), bias);
            }
        }
        Insn::Vcvtbf82psXvWv | Insn::Vcvthf82psXvWv => {
            let lanes = vbytes / 4;
            for i in 0..lanes {
                if k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&old, i) };
                    out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let f = if insn == Insn::Vcvtbf82psXvWv {
                    E5M2::from_bits(u64::from(y[i])).to_f32(Rm::Rne).0
                } else {
                    E4M3::from_bits(u64::from(y[i])).to_f32(Rm::Rne).0
                };
                out[i * 4..i * 4 + 4].copy_from_slice(&(f.bits() as u32).to_le_bytes());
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
                for i in 0..lanes16 {
                    put(&mut out, i, convert(rd16(&y, i), x[2 * i]));
                    put(&mut out, lanes16 + i, convert(rd16(&x, i), x[2 * i]));
                }
            } else {
                for i in 0..lanes16 {
                    put(&mut out, i, convert(rd16(&y, i), x[2 * i]));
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
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(rd16(&y, i));
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                    }
                    let hi = lanes16 + i;
                    if k >> hi & 1 != 0 {
                        out[hi] = cvt(rd16(&x, i));
                    } else {
                        out[hi] = if md.evex_z { 0 } else { old[hi] };
                    }
                }
            } else {
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(rd16(&y, i));
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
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
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                    continue;
                }
                let w = rd16(&y, i);
                let bias = x[2 * i] as i8 as i16;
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
                out[i] = r;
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
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(rd16(&y, i), &mut flags);
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                    }
                    let hi = lanes16 + i;
                    if k >> hi & 1 != 0 {
                        out[hi] = cvt(rd16(&x, i), &mut flags);
                    } else {
                        out[hi] = if md.evex_z { 0 } else { old[hi] };
                    }
                }
            } else {
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(rd16(&y, i), &mut flags);
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                    }
                }
            }
        }
        Insn::Vcvtbf82bf16XvWv | Insn::Vcvthf82bf16XvWv => {
            for i in 0..lanes16 {
                let fp32 = if insn == Insn::Vcvtbf82bf16XvWv {
                    E5M2::from_bits(u64::from(y[i])).to_f32(Rm::Rne).0
                } else {
                    E4M3::from_bits(u64::from(y[i])).to_f32(Rm::Rne).0
                };
                let h = fp32.to_bf16(Rm::Rne).0.bits() as u16;
                out[i * 2..i * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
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
            let lanes = if scalar { 1 } else { vbytes / ebw };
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
                if k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd(&old, i) };
                    for j in 0..ebw {
                        out[i * ebw + j] = (keep >> (8 * j)) as u8;
                    }
                    continue;
                }
                let mut aw = rd(&x, i);
                let mut bw = rd(&y, i);
                if eb != 16 && vcvt2_mxcsr & 0x40 != 0 {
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
                    out[i * ebw + j] = (r >> (8 * j)) as u8;
                }
            }
            if scalar {
                out[ebw..16].copy_from_slice(&x[ebw..16]);
            }
        }
        Insn::Vminmaxbf16XvHvWvIb => {
            for i in 0..lanes16 {
                let a = bf_r(&x, i);
                let b = bf_r(&y, i);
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
                out[i * 2..i * 2 + 2].copy_from_slice(&r.to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::Vcvt2ps2phxXvHvWv => {
            let half = vbytes / 4;
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    continue;
                }
                let bits = if i < half {
                    rd32(&y, i)
                } else {
                    rd32(&x, i - half)
                };
                let input_denormal = (bits & 0x7f80_0000) == 0 && bits & 0x007f_ffff != 0;
                if input_denormal && vcvt2_mxcsr & 0x40 == 0 {
                    mx_status |= 1 << 1;
                }
                let mut f = F32::from_bits(u64::from(bits));
                if input_denormal && vcvt2_mxcsr & 0x40 != 0 {
                    f = F32::from_bits(u64::from(bits & 0x8000_0000));
                }
                let (h, fl) = f.to_f16(Rm::Rne);
                mx_status |= ace_mxcsr_status(fl);
                out[i * 2..i * 2 + 2].copy_from_slice(&(h.bits() as u16).to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::Vgetexpbf16XvWv
        | Insn::Vrndscalebf16XvWvIb
        | Insn::Vgetmantbf16XvWvIb
        | Insn::Vreducebf16XvWvIb => {
            for i in 0..lanes16 {
                let raw = rd16(&y, i);
                let a = bf_r(&y, i);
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
                out[i * 2..i * 2 + 2].copy_from_slice(&bits.to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::Vscalefbf16XvHvWv => {
            for i in 0..lanes16 {
                let a = bf_r(&x, i);
                let c = bf_r(&y, i);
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
                out[i * 2..i * 2 + 2].copy_from_slice(&bits.to_le_bytes());
            }
            merge16(&mut out, &old, md);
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
            for i in 0..lanes16 {
                let dst = bf_r(&old, i);
                let src1 = bf_r(&x, i);
                let src2 = bf_r(&y, i);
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
                flags |= f;
                out[i * 2..i * 2 + 2].copy_from_slice(&ftz16(g).to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::Vcmpbf16KvHvWvIb | Insn::Vfpclassbf16KvWvIb => {
            let mut bits = 0u64;
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    continue;
                }
                let hit = if insn == Insn::Vcmpbf16KvHvWvIb {
                    let a = bf_r(&x, i);
                    let c = bf_r(&y, i);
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
                    let w = rd16(&y, i);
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
            return Ok(());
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
            for i in 0..lanes16 {
                let a = bf_r(&x, i);
                let c = bf_r(&y, i);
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
                flags |= f;
                out[i * 2..i * 2 + 2].copy_from_slice(&ftz16(g).to_le_bytes());
            }
            merge16(&mut out, &old, md);
        }
        Insn::VdpphpsXvHvWv => {
            let lanes32 = vbytes / 4;
            let f16f = |w: u16| {
                F32::from_bits(u64::from(
                    F16::from_bits(u64::from(w)).to_f32(Rm::Rne).0.bits() as u32,
                ))
            };
            for i in 0..lanes32 {
                if k >> i & 1 == 0 {
                    let keep: [u8; 4] = if md.evex_z {
                        [0; 4]
                    } else {
                        old[i * 4..i * 4 + 4].try_into().unwrap()
                    };
                    out[i * 4..i * 4 + 4].copy_from_slice(&keep);
                    continue;
                }
                let mut accb = u32::from_le_bytes(old[i * 4..i * 4 + 4].try_into().unwrap());
                let m = accb & 0x7fff_ffff;
                if m != 0 && m < 0x0080_0000 {
                    accb &= 0x8000_0000;
                }
                let acc = F32::from_bits(u64::from(accb));
                let h1o = rd16(&x, 2 * i + 1);
                let h2o = rd16(&y, 2 * i + 1);
                let h1e = rd16(&x, 2 * i);
                let h2e = rd16(&y, 2 * i);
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
                    out[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
                    continue;
                }
                let s1o = f16f(h1o);
                let s2o = f16f(h2o);
                let s1e = f16f(h1e);
                let s2e = f16f(h2e);
                let (mid, f1) = s1o.fmadd_rm(s2o, acc, Rm::Rne);
                let (res, f2) = s1e.fmadd_rm(s2e, mid, Rm::Rne);
                flags |= f1 | f2;
                out[i * 4..i * 4 + 4].copy_from_slice(&ftz32(res).to_le_bytes());
            }
        }
        Insn::Vdpbf16psXvHvWv => {
            // bf16 要素対の積を f32 へ蓄積するドット積。DAZ 入力・
            // FTZ 出力で、高位要素対の積から順に各ステップを
            // RNE で f32 に畳む近似（gaps: AVX10.2 の累積精度）。
            let lanes32 = vbytes / 4;
            for i in 0..lanes32 {
                if k >> i & 1 == 0 {
                    let keep: [u8; 4] = if md.evex_z {
                        [0; 4]
                    } else {
                        old[i * 4..i * 4 + 4].try_into().unwrap()
                    };
                    out[i * 4..i * 4 + 4].copy_from_slice(&keep);
                    continue;
                }
                let mut accb = u32::from_le_bytes(old[i * 4..i * 4 + 4].try_into().unwrap());
                let m = accb & 0x7fff_ffff;
                if m != 0 && m < 0x0080_0000 {
                    accb &= 0x8000_0000;
                }
                // NaN の伝播は入力優先順位に従う: src1lo > src2lo >
                // src1hi > src2hi > srcdest。選ばれた NaN は fp32 へ
                // 変換し quiet 化する。bf16 の quiet bit は fraction の
                // 最上位(bit6)で、fp32 では bit22 に対応する。
                let nan16 = |w: u16| w & 0x7f80 == 0x7f80 && w & 0x7f != 0;
                let xlo = bf_r(&x, 2 * i).bits() as u16;
                let ylo = bf_r(&y, 2 * i).bits() as u16;
                let xhi = bf_r(&x, 2 * i + 1).bits() as u16;
                let yhi = bf_r(&y, 2 * i + 1).bits() as u16;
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
                    out[i * 4..i * 4 + 4].copy_from_slice(&nb.to_le_bytes());
                    continue;
                }
                let acc = F32::from_bits(u64::from(accb));
                let (lo, f1) = bf2f(bf_r(&x, 2 * i)).mul_rm(bf2f(bf_r(&y, 2 * i)), Rm::Rne);
                let (hi, f2) = bf2f(bf_r(&x, 2 * i + 1)).mul_rm(bf2f(bf_r(&y, 2 * i + 1)), Rm::Rne);
                let (s1, f3) = acc.add_rm(hi, Rm::Rne);
                let (s2, f4) = s1.add_rm(lo, Rm::Rne);
                flags |= f1 | f2 | f3 | f4;
                out[i * 4..i * 4 + 4].copy_from_slice(&ftz32(s2).to_le_bytes());
            }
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
            for i in 0..lanes16 {
                if k >> i & 1 == 0 {
                    out[i] = if md.evex_z { 0 } else { old[i] };
                    continue;
                }
                let x16 = rd16(&y, i);
                let b = x[2 * i];
                out[i] = if hf8 {
                    hf8_bias(x16, b)
                } else {
                    bf8_bias(x16, b)
                };
            }
        }
        _ => {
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
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(f16f(rd16(&y, i)), &mut flags);
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                    }
                    if k >> (lanes16 + i) & 1 != 0 {
                        out[lanes16 + i] = cvt(f16f(rd16(&x, i)), &mut flags);
                    } else {
                        out[lanes16 + i] = if md.evex_z { 0 } else { old[lanes16 + i] };
                    }
                }
            } else {
                // 1 ソース形は出力が半幅。上位は 0。
                for i in 0..lanes16 {
                    if k >> i & 1 != 0 {
                        out[i] = cvt(f16f(rd16(&y, i)), &mut flags);
                    } else {
                        out[i] = if md.evex_z { 0 } else { old[i] };
                    }
                }
            }
        }
    }
    // embedded rounding(SAE)では FP 例外は完全に抑制される。
    // それ以外では MXCSR flag を commit し、unmasked の例外があれば
    // destination を commit せず #XM を fault として配送する。
    let sae = md.evex_b && md.modrm >> 6 == 3;
    if !sae && mx_status != 0 {
        let mxcsr: u32 = env.backend.get(sem::mxcsr_ref());
        env.backend.set(sem::mxcsr_ref(), mxcsr | mx_status);
        let unmasked = [(0u8, 7u8), (1, 8), (2, 9), (3, 10), (4, 11), (5, 12)]
            .iter()
            .any(|&(st, mask)| mx_status & (1 << st) != 0 && mxcsr & (1 << mask) == 0);
        if unmasked {
            return Err(InterpExit::Exception(polyisa_sem::GuestException {
                kind: ExceptionKind::Fp,
                code: 19,
                addr: Some(u64::from(eip)),
                in_delay_slot: false,
            }));
        }
    }
    zput(env, dst_r, &out);
    env.backend.fp_flags |= flags;
    Ok(())
}
