// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10（AVX10.2・FP8・BF16・VNNI・変換命令）の具体実行である。

mod bf16_arith;
mod fp8_cvt;
mod int_cvt;
mod vnni_pqc;

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_x86::{Insn, MapDec, decode, sem};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend, ExceptionKind};
use polyisa_softfloat::{BF16, F32, F64, Rm};

use super::amx_ace::{amx_mem_exit, amx_ud};

/// AVX10 命令の実行結果。`EarlyReturn` は MXCSR・宛先コミットを行わず終了する。
pub(super) enum StepResult {
    Commit,
    EarlyReturn,
}

/// AVX10 サブモジュール間で共有する実行コンテキスト。
pub(super) struct Avx10State<'a> {
    pub(super) md: &'a MapDec,
    pub(super) vbytes: usize,
    pub(super) lanes16: usize,
    pub(super) x: [u8; 64],
    pub(super) y: [u8; 64],
    pub(super) old: [u8; 64],
    pub(super) k: u64,
    pub(super) mxcsr: u32,
    pub(super) out: [u8; 64],
    pub(super) mx_status: u32,
    pub(super) flags: u8,
}

pub(super) fn zget(env: &mut BareEnv, r: u8) -> [u8; 64] {
    let mut v = [0u8; 64];
    for p in 0..4 {
        v[p * 16..p * 16 + 16].copy_from_slice(&env.backend.get(sem::zreg_ref(r, p)).to_le_bytes());
    }
    v
}

pub(super) fn zput(env: &mut BareEnv, r: u8, v: &[u8; 64]) {
    for p in 0..4 {
        env.backend.set(
            sem::zreg_ref(r, p),
            u128::from_le_bytes(v[p * 16..p * 16 + 16].try_into().unwrap()),
        );
    }
}

pub(super) fn rd16(v: &[u8; 64], i: usize) -> u16 {
    u16::from_le_bytes(v[i * 2..i * 2 + 2].try_into().unwrap())
}

pub(super) fn rd32(v: &[u8; 64], i: usize) -> u32 {
    u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap())
}

// AVX10.2 の bf16 演算・VDPBF16PS は DAZ/FTZ が無条件に効く
// （bf16/f32 の非正規の入出力を ±0 にフラッシュ）。
pub(super) fn bf_r(v: &[u8; 64], i: usize) -> BF16 {
    let w = rd16(v, i);
    let m = w & 0x7fff;
    BF16::from_bits(u64::from(if m != 0 && m < 0x0080 { w & 0x8000 } else { w }))
}

pub(super) fn ftz16(v: BF16) -> u16 {
    let b = v.bits() as u16;
    let m = b & 0x7fff;
    if m != 0 && m < 0x0080 { b & 0x8000 } else { b }
}

pub(super) fn ftz32(v: F32) -> u32 {
    let b = v.bits() as u32;
    let m = b & 0x7fff_ffff;
    if m != 0 && m < 0x0080_0000 {
        b & 0x8000_0000
    } else {
        b
    }
}

pub(super) fn bf2f(v: BF16) -> F32 {
    F32::from_bits(u64::from(v.to_f32(Rm::Rne).0.bits() as u32))
}

pub(super) fn bf64(v: BF16) -> f64 {
    f32::from_bits((v.bits() as u32) << 16) as f64
}

pub(super) fn bf64r(x: f64) -> u16 {
    F64::from_bits(x.to_bits()).to_bf16(Rm::Rne).0.bits() as u16
}

pub(super) fn qnan16(w: u16) -> u16 {
    w | 0x40
}

pub(super) fn f2e5(v: F32, sat: bool, sgn: u64, _fl: &mut u8) -> u8 {
    let (r, _f) = v.to_e5m2(Rm::Rne);
    // 飽和形: オーバーフローは最大有限値 0x7B（57344）に飽和。
    if sat && !v.is_nan() && r.bits() & 0x7f == 0x7c {
        return (0x7b | sgn) as u8;
    }
    r.bits() as u8
}

pub(super) fn f2e4(v: F32, sat: bool, sgn: u64, _fl: &mut u8) -> u8 {
    let (r, _f) = v.to_e4m3(Rm::Rne);
    if sat && !v.is_nan() && r.bits() & 0x7f == 0x7f {
        return (0x7e | sgn) as u8;
    }
    r.bits() as u8
}

// FP16/FP32 -> integer byte conversion の例外。NaN/Inf または
// 丸め後の整数が符号付き/符号なし byte に入らなければ invalid、
// 有限値の小数部を捨てたときは precision とする。
pub(super) fn int_byte_status(v: f64, rounded: f64, unsigned: bool) -> u32 {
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
}

pub(super) fn merge16(out: &mut [u8; 64], old: &[u8; 64], lanes16: usize, k: u64, d: &MapDec) {
    for i in 0..lanes16 {
        if k >> i & 1 == 0 {
            let keep = if d.evex_z { 0 } else { rd16(old, i) };
            out[i * 2..i * 2 + 2].copy_from_slice(&keep.to_le_bytes());
        }
    }
}

/// AVX10.2 の BF16/FP8 命令。要素幅が可変で値依存のため、
/// AMX と同じく InterpBackend の具体値レベルで実行する。
pub(super) fn avx10_step(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Option<Result<(), InterpExit>> {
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

fn load_src2(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    vbytes: usize,
    acc_r: Access,
) -> Result<[u8; 64], InterpExit> {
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
                let mut e = [0u8; 8];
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
}

fn avx10_exec(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Result<(), InterpExit> {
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
    if let Some(res) = int_cvt::exec_scalar_cvtt(env, md, next_rip, seg, mode, acc_r) {
        return res;
    }
    if let Some(res) = vnni_pqc::exec_vmovw(env, md, next_rip, seg, acc_r) {
        return res;
    }
    if let Some(res) = fp8_cvt::exec_downcvt_rm(env, md, next_rip, seg, eip, vbytes) {
        return res;
    }

    let dst_r = decode::reg_x5(md);
    let old = zget(env, dst_r);
    let x = zget(env, md.vex_v);
    let y = load_src2(env, md, next_rip, seg, vbytes, acc_r)?;
    // マスク（aaa=0 は全 1）。z でマスクオフの要素を 0 にする。
    let k: u64 = if md.evex_aaa == 0 {
        u64::MAX
    } else {
        env.backend.get(sem::kref(md.evex_aaa))
    };

    if vnni_pqc::exec_mldsa(env, md, vbytes, dst_r, &old, &x, &y) {
        return Ok(());
    }
    if bf16_arith::exec_vcomisbf16(env, md, &x, &y) {
        return Ok(());
    }

    let mut state = Avx10State {
        md,
        vbytes,
        lanes16: vbytes / 2,
        x,
        y,
        old,
        k,
        mxcsr: env.backend.get(sem::mxcsr_ref()),
        out: [0u8; 64],
        mx_status: 0,
        flags: 0,
    };

    let res = int_cvt::exec(&mut state)
        .or_else(|| vnni_pqc::exec(&mut state))
        .or_else(|| fp8_cvt::exec(&mut state))
        .or_else(|| bf16_arith::exec(env, &mut state))
        .expect("avx10_step で許可された命令のディスパッチ漏れ");

    if matches!(res, StepResult::EarlyReturn) {
        return Ok(());
    }

    // embedded rounding(SAE)では FP 例外は完全に抑制される。
    // それ以外では MXCSR flag を commit し、unmasked の例外があれば
    // destination を commit せず #XM を fault として配送する。
    let sae = md.evex_b && md.modrm >> 6 == 3;
    if !sae && state.mx_status != 0 {
        let mxcsr: u32 = env.backend.get(sem::mxcsr_ref());
        env.backend.set(sem::mxcsr_ref(), mxcsr | state.mx_status);
        let unmasked = [(0u8, 7u8), (1, 8), (2, 9), (3, 10), (4, 11), (5, 12)]
            .iter()
            .any(|&(st, mask)| state.mx_status & (1 << st) != 0 && mxcsr & (1 << mask) == 0);
        if unmasked {
            return Err(InterpExit::Exception(polyisa_sem::GuestException {
                kind: ExceptionKind::Fp,
                code: 19,
                addr: Some(u64::from(eip)),
                in_delay_slot: false,
            }));
        }
    }
    zput(env, dst_r, &state.out);
    env.backend.fp_flags |= state.flags;
    Ok(())
}
