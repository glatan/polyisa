// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX10.2 の VNNI・整数積和・ビット操作・PQC 補助命令である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_x86::{Insn, MapDec, decode};
use polyisa_mem::{Access, VirtAddr};

use super::super::amx_ace::amx_mem_exit;
use super::{Avx10State, StepResult, rd16, rd32, zget, zput};

/// `VMOVW`（16 ビット GPR/メモリ転送）を実行する。
pub(super) fn exec_vmovw(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    acc_r: Access,
) -> Option<Result<(), InterpExit>> {
    if !matches!(md.insn, Insn::VmovwXvWv | Insn::VmovwWvXv) {
        return None;
    }
    Some(exec_vmovw_inner(env, md, next_rip, seg, acc_r))
}

fn exec_vmovw_inner(
    env: &mut BareEnv,
    md: &MapDec,
    next_rip: u64,
    seg: u64,
    acc_r: Access,
) -> Result<(), InterpExit> {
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
    Ok(())
}

/// ML-DSA バタフライ命令 `VPMLDSABFLYDQ` を実行する。
pub(super) fn exec_mldsa(
    env: &mut BareEnv,
    md: &MapDec,
    vbytes: usize,
    dst_r: u8,
    old: &[u8; 64],
    x: &[u8; 64],
    y: &[u8; 64],
) -> bool {
    if md.insn != Insn::VpmldsabflydqXvHvWvIb {
        return false;
    }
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
    let dword =
        |v: &[u8; 64], idx: usize| u32::from_le_bytes(v[idx * 4..idx * 4 + 4].try_into().unwrap());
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
        let inp = if src { old } else { x };
        let inp_b = x;
        let a = sx25(dword(inp, ai));
        let b = sx25(dword(inp_b, bi));
        let zi = match z_sel {
            0 | 3 => (j / 2) * 4,
            1 => (j / 2) * 4 + 1,
            _ => 2 * j,
        };
        let z = sx25(dword(y, zi));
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
    true
}

/// VNNI・MPSADBW・インターリーブ・アンパック・ビット行列命令を実行する。
pub(super) fn exec(s: &mut Avx10State<'_>) -> Option<StepResult> {
    let md = s.md;
    let insn = md.insn;
    match insn {
        Insn::VmpsadbwXvHvWvIb => {
            for lane in 0..s.vbytes / 16 {
                let control = if lane % 2 == 0 { md.imm } else { md.imm >> 3 };
                let blk2 = (control & 3) as usize * 4;
                let blk1 = ((control >> 2) & 1) as usize * 4;
                for i in 0..8 {
                    let wi = lane * 8 + i;
                    if s.k >> wi & 1 == 0 {
                        let keep = if md.evex_z { 0 } else { rd16(&s.old, wi) };
                        s.out[wi * 2..wi * 2 + 2].copy_from_slice(&keep.to_le_bytes());
                        continue;
                    }
                    let mut sum = 0u16;
                    for j in 0..4 {
                        let a = s.x[lane * 16 + blk1 + i + j];
                        let b = s.y[lane * 16 + blk2 + j];
                        sum += a.abs_diff(b) as u16;
                    }
                    s.out[wi * 2..wi * 2 + 2].copy_from_slice(&sum.to_le_bytes());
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
            let lanes32 = s.vbytes / 4;
            for i in 0..lanes32 {
                if s.k >> i & 1 == 0 {
                    let keep = if md.evex_z { 0 } else { rd32(&s.old, i) };
                    s.out[i * 4..i * 4 + 4].copy_from_slice(&keep.to_le_bytes());
                    continue;
                }
                let mut sum = if uu {
                    i64::from(rd32(&s.old, i))
                } else {
                    i64::from(rd32(&s.old, i) as i32)
                };
                if byte {
                    for j in 0..4 {
                        let av = s.x[i * 4 + j];
                        let bv = s.y[i * 4 + j];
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
                        let aw = u16::from_le_bytes([s.x[ai], s.x[ai + 1]]);
                        let bw = u16::from_le_bytes([s.y[ai], s.y[ai + 1]]);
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
                s.out[i * 4..i * 4 + 4].copy_from_slice(&r.to_le_bytes());
            }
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
                let lanes = s.lanes16;
                let base = if hi { lanes / 2 } else { 0 };
                for i in 0..lanes {
                    if s.k >> i & 1 == 0 {
                        let keep = if md.evex_z { 0 } else { rd16(&s.old, i) };
                        s.out[i * 2..i * 2 + 2].copy_from_slice(&keep.to_le_bytes());
                        continue;
                    }
                    let v = if i & 1 == 0 {
                        rd16(&s.x, base + i / 2)
                    } else {
                        rd16(&s.y, base + i / 2)
                    };
                    s.out[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
                }
            } else {
                let lanes = s.vbytes;
                let base = if hi { lanes / 2 } else { 0 };
                for i in 0..lanes {
                    if s.k >> i & 1 == 0 {
                        s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                        continue;
                    }
                    s.out[i] = if i & 1 == 0 {
                        s.x[base + i / 2]
                    } else {
                        s.y[base + i / 2]
                    };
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
            for i in 0..s.vbytes {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                    continue;
                }
                let bit = (start * s.vbytes + i) * size;
                let mut elem = 0u8;
                for j in 0..size {
                    let srcbit = bit + j;
                    elem |= ((s.y[srcbit / 8] >> (srcbit % 8)) & 1) << j;
                }
                if sign_ex && elem & (1 << (size - 1)) != 0 {
                    elem |= 0xffu8 << size;
                }
                s.out[i] = elem;
            }
        }
        Insn::Vbmacor16x16x16XvHvWv | Insn::Vbmacxor16x16x16XvHvWv => {
            let xorop = insn == Insn::Vbmacxor16x16x16XvHvWv;
            s.out[..s.vbytes].copy_from_slice(&s.old[..s.vbytes]);
            let row16 = |v: &[u8; 64], q: usize, r: usize| -> u16 {
                let q64 = u64::from_le_bytes(v[q * 8..q * 8 + 8].try_into().unwrap());
                ((q64 >> ((r & 3) * 16)) & 0xffff) as u16
            };
            for m in 0..s.vbytes / 32 {
                let qbase = m * 4;
                for i in 0..16 {
                    let arow = row16(&s.x, qbase + i / 4, i);
                    for j in 0..16 {
                        let bitpos = m * 256 + i * 16 + j;
                        let byte = bitpos / 8;
                        let bit = bitpos % 8;
                        let mut acc = (s.out[byte] >> bit) & 1;
                        for kk in 0..16 {
                            let brow = row16(&s.y, qbase + kk / 4, kk);
                            let prod = (((arow >> kk) & 1) & ((brow >> j) & 1)) as u8;
                            if xorop {
                                acc ^= prod;
                            } else {
                                acc |= prod;
                            }
                        }
                        s.out[byte] = (s.out[byte] & !(1u8 << bit)) | (acc << bit);
                    }
                }
            }
        }
        Insn::VbitrevXvWv => {
            for i in 0..s.vbytes {
                if s.k >> i & 1 == 0 {
                    s.out[i] = if md.evex_z { 0 } else { s.old[i] };
                } else {
                    s.out[i] = s.y[i].reverse_bits();
                }
            }
        }
        _ => return None,
    }
    Some(StepResult::Commit)
}
