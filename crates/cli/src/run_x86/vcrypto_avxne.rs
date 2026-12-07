// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VEX 暗号命令（SHA512・SM3・SM4）および AVX-NE-CONVERT 命令の具体実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend;

use super::amx_ace::amx_mem_exit;

/// SHA512/SM3/SM4 の VEX 形。全て固定幅の整数写像だが、
/// 128/256 ビットの lane 構造とメモリ読み込みを既存の AMX/AVX10
/// 例外写像へ合わせるため具体値で実行する。
pub(super) fn vcrypto_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
) -> Option<Result<(), InterpExit>> {
    use polyisa_guest_x86::Insn;
    if !matches!(
        md.insn,
        Insn::Vsha512rnds2XvHvWv
            | Insn::Vsha512msg1XvWv
            | Insn::Vsha512msg2XvWv
            | Insn::Vsm3msg1XvHvWv
            | Insn::Vsm3msg2XvHvWv
            | Insn::Vsm4key4XvHvWv
            | Insn::Vsm4rnds4XvHvWv
    ) {
        return None;
    }
    Some(vcrypto_exec(env, md, next_rip, seg, eip))
}

const SM4_SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

fn sm4_sub_word(x: u32) -> u32 {
    let mut r = 0u32;
    for i in 0..4 {
        r |= u32::from(SM4_SBOX[(x >> (8 * i)) as u8 as usize]) << (8 * i);
    }
    r
}

fn vcrypto_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    _eip: u32,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{Insn, decode, sem};
    let vbytes = if md.vex_l { 32usize } else { 16 };
    let acc_r = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    let zget = |env: &mut BareEnv, r: u8| -> [u8; 32] {
        let mut v = [0u8; 32];
        for p in 0..2 {
            v[p * 16..p * 16 + 16]
                .copy_from_slice(&env.backend.get(sem::zreg_ref(r, p)).to_le_bytes());
        }
        v
    };
    let zput = |env: &mut BareEnv, r: u8, v: &[u8; 32]| {
        for p in 0..2 {
            env.backend.set(
                sem::zreg_ref(r, p),
                u128::from_le_bytes(v[p * 16..p * 16 + 16].try_into().unwrap()),
            );
        }
    };
    let read_src = |env: &mut BareEnv, bytes: usize| -> Result<[u8; 32], InterpExit> {
        match decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
            decode::Rm::Reg(_) => Ok(zget(env, decode::rm_reg_x5(md))),
            decode::Rm::Mem { a, .. } => {
                let mut v = [0u8; 32];
                env.backend
                    .mem
                    .read(VirtAddr(a), &mut v[..bytes], acc_r)
                    .map_err(|er| amx_mem_exit(a, er))?;
                Ok(v)
            }
        }
    };
    let dst_r = decode::reg_x5(md);
    let dst = zget(env, dst_r);
    let s1 = zget(env, md.vex_v);
    let q64 = |v: &[u8; 32], i: usize| u64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
    let d32 = |v: &[u8; 32], i: usize| u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
    let mut out = [0u8; 32];
    let put64 = |out: &mut [u8; 32], i: usize, x: u64| {
        out[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
    };
    match md.insn {
        Insn::Vsha512rnds2XvHvWv => {
            let s2 = read_src(env, 16)?;
            let ch = |e: u64, f: u64, g: u64| (e & f) ^ (!e & g);
            let maj = |a: u64, b: u64, c: u64| (a & b) ^ (a & c) ^ (b & c);
            let sg0 = |x: u64| x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39);
            let sg1 = |x: u64| x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41);
            let mut a = q64(&s1, 3);
            let mut b = q64(&s1, 2);
            let mut c = q64(&dst, 3);
            let mut d = q64(&dst, 2);
            let mut e = q64(&s1, 1);
            let mut f = q64(&s1, 0);
            let mut g = q64(&dst, 1);
            let mut h = q64(&dst, 0);
            for i in 0..2 {
                let wk = q64(&s2, i);
                let t1 = ch(e, f, g)
                    .wrapping_add(sg1(e))
                    .wrapping_add(wk)
                    .wrapping_add(h);
                let t2 = maj(a, b, c).wrapping_add(sg0(a));
                let na = t1.wrapping_add(t2);
                let ne = t1.wrapping_add(d);
                h = g;
                g = f;
                f = e;
                d = c;
                c = b;
                b = a;
                e = ne;
                a = na;
            }
            put64(&mut out, 3, a);
            put64(&mut out, 2, b);
            put64(&mut out, 1, e);
            put64(&mut out, 0, f);
        }
        Insn::Vsha512msg1XvWv => {
            let s2 = read_src(env, 16)?;
            let sg0 = |x: u64| x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
            let w = [
                q64(&dst, 0),
                q64(&dst, 1),
                q64(&dst, 2),
                q64(&dst, 3),
                q64(&s2, 0),
            ];
            for i in 0..4 {
                put64(&mut out, i, w[i].wrapping_add(sg0(w[i + 1])));
            }
        }
        Insn::Vsha512msg2XvWv => {
            let s2 = read_src(env, 32)?;
            let sg1 = |x: u64| x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6);
            let mut w = [0u64; 4];
            w[0] = q64(&dst, 0).wrapping_add(sg1(q64(&s2, 2)));
            w[1] = q64(&dst, 1).wrapping_add(sg1(q64(&s2, 3)));
            w[2] = q64(&dst, 2).wrapping_add(sg1(w[0]));
            w[3] = q64(&dst, 3).wrapping_add(sg1(w[1]));
            for (i, x) in w.iter().enumerate() {
                put64(&mut out, i, *x);
            }
        }
        Insn::Vsm3msg1XvHvWv | Insn::Vsm3msg2XvHvWv => {
            let s2 = read_src(env, 16)?;
            let p1 = |x: u32| x ^ x.rotate_left(15) ^ x.rotate_left(23);
            if md.insn == Insn::Vsm3msg1XvHvWv {
                for i in 0..4 {
                    let mut x = d32(&dst, i) ^ d32(&s2, i);
                    if i < 3 {
                        x ^= d32(&s1, i).rotate_left(15);
                    }
                    out[i * 4..i * 4 + 4].copy_from_slice(&p1(x).to_le_bytes());
                }
            } else {
                let mut first = 0u32;
                for i in 0..4 {
                    let mut x = d32(&dst, i) ^ d32(&s2, i) ^ d32(&s1, i).rotate_left(7);
                    if i == 0 {
                        first = x;
                    } else if i == 3 {
                        x ^= p1(first.rotate_left(15));
                    }
                    out[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
                }
            }
        }
        _ => {
            // VSM4KEY4/VSM4RNDS4。128 ビットレーンごとに独立。
            let s2 = read_src(env, vbytes)?;
            let key = md.insn == Insn::Vsm4key4XvHvWv;
            for lane in 0..vbytes / 16 {
                let base = lane * 4;
                let mut a = d32(&s1, base);
                let mut b = d32(&s1, base + 1);
                let mut c = d32(&s1, base + 2);
                let mut d = d32(&s1, base + 3);
                for j in 0..4 {
                    let x0 = b ^ c ^ d ^ d32(&s2, base + j);
                    let x1 = sm4_sub_word(x0);
                    let lin = if key {
                        x1 ^ x1.rotate_left(13) ^ x1.rotate_left(23)
                    } else {
                        x1 ^ x1.rotate_left(2)
                            ^ x1.rotate_left(10)
                            ^ x1.rotate_left(18)
                            ^ x1.rotate_left(24)
                    };
                    let x = a ^ lin;
                    out[(base + j) * 4..(base + j) * 4 + 4].copy_from_slice(&x.to_le_bytes());
                    a = b;
                    b = c;
                    c = d;
                    d = x;
                }
            }
        }
    }
    zput(env, dst_r, &out);
    Ok(())
}

/// AVX-NE-CONVERT の VEX 形。狭い浮動小数点変換で例外を
/// 立てない命令群なので、AVX10 と同じく具体値で処理する。
pub(super) fn avxne_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
) -> Option<Result<(), InterpExit>> {
    use polyisa_guest_x86::Insn;
    if !matches!(
        md.insn,
        Insn::Vcvtneoph2psXvWv
            | Insn::Vcvtneeph2psXvWv
            | Insn::Vcvtneebf162psXvWv
            | Insn::Vcvtneobf162psXvWv
            | Insn::Vbcstnesh2psXvWv
            | Insn::Vbcstnebf162psXvWv
            | Insn::Vcvtneps2bf16XvWv
    ) {
        return None;
    }
    Some(avxne_exec(env, md, next_rip, seg, eip))
}

/// FP16 をビット保存で FP32 へ広げる。有限値は正確で、
/// 非正規 FP16 は正規 FP32 になる。NaN は quiet bit を立てる。
fn fp16_bits_to_fp32(h: u16) -> u32 {
    let s = u32::from(h & 0x8000) << 16;
    let e = u32::from((h >> 10) & 0x1f);
    let m = u32::from(h & 0x03ff);
    if e == 0 {
        if m == 0 {
            return s;
        }
        let v = (m as f32) * 2f32.powi(-24);
        return s | (v.to_bits() & 0x7fff_ffff);
    }
    if e == 0x1f {
        if m == 0 {
            return s | 0x7f80_0000;
        }
        return s | 0x7f80_0000 | (m << 13) | 0x0040_0000;
    }
    s | ((e + 112) << 23) | (m << 13)
}

fn avxne_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    _eip: u32,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{Insn, decode, sem};
    let vbytes = if md.vex_l { 32usize } else { 16 };
    let acc_r = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    let zget = |env: &mut BareEnv, r: u8| -> [u8; 32] {
        let mut v = [0u8; 32];
        for p in 0..2 {
            v[p * 16..p * 16 + 16]
                .copy_from_slice(&env.backend.get(sem::zreg_ref(r, p)).to_le_bytes());
        }
        v
    };
    let zput = |env: &mut BareEnv, r: u8, v: &[u8; 32]| {
        for p in 0..2 {
            env.backend.set(
                sem::zreg_ref(r, p),
                u128::from_le_bytes(v[p * 16..p * 16 + 16].try_into().unwrap()),
            );
        }
    };
    let rm = decode::rm_of(&mut env.backend, md, next_rip, seg, false, false);
    let mut src = [0u8; 32];
    match rm {
        decode::Rm::Reg(_) => {
            src = zget(env, decode::rm_reg_x5(md));
        }
        decode::Rm::Mem { a, .. } => {
            let read_len = if matches!(md.insn, Insn::Vbcstnesh2psXvWv | Insn::Vbcstnebf162psXvWv) {
                2
            } else {
                vbytes
            };
            env.backend
                .mem
                .read(VirtAddr(a), &mut src[..read_len], acc_r)
                .map_err(|er| amx_mem_exit(a, er))?;
        }
    }
    let mut out = [0u8; 32];
    match md.insn {
        Insn::Vcvtneoph2psXvWv
        | Insn::Vcvtneeph2psXvWv
        | Insn::Vcvtneebf162psXvWv
        | Insn::Vcvtneobf162psXvWv => {
            let odd = matches!(md.insn, Insn::Vcvtneoph2psXvWv | Insn::Vcvtneobf162psXvWv);
            let bf = matches!(md.insn, Insn::Vcvtneebf162psXvWv | Insn::Vcvtneobf162psXvWv);
            for i in 0..vbytes / 4 {
                let at = i * 4 + if odd { 2 } else { 0 };
                let h = u16::from_le_bytes(src[at..at + 2].try_into().unwrap());
                let w = if bf {
                    u32::from(h) << 16
                } else {
                    fp16_bits_to_fp32(h)
                };
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        Insn::Vbcstnesh2psXvWv | Insn::Vbcstnebf162psXvWv => {
            let h = u16::from_le_bytes(src[0..2].try_into().unwrap());
            let w = if md.insn == Insn::Vbcstnebf162psXvWv {
                u32::from(h) << 16
            } else {
                fp16_bits_to_fp32(h)
            };
            for i in 0..vbytes / 4 {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        _ => {
            // VCVTNEPS2BF16。RNE 固定・MXCSR 非参照で、入力の
            // 非正規は符号付き 0 へフラッシュする。出力は xmm の下位半分。
            for i in 0..vbytes / 4 {
                let mut w = u32::from_le_bytes(src[i * 4..i * 4 + 4].try_into().unwrap());
                if w & 0x7fff_ffff != 0 && w & 0x7f80_0000 == 0 {
                    w &= 0x8000_0000;
                }
                let h = if w & 0x7f80_0000 == 0x7f80_0000 && w & 0x007f_ffff != 0 {
                    // NaN は符号とペイロード上位を残し、quiet bit を立てる。
                    ((w >> 16) & 0x8000) | 0x7f80 | ((w >> 16) & 0x007f) | 0x40
                } else {
                    // 7FFFh + 保持最下位ビットを足して偶数丸めし、上位 16 ビットを取る。
                    (w.wrapping_add(0x7fff + ((w >> 16) & 1)) >> 16) & 0xffff
                };
                out[i * 2..i * 2 + 2].copy_from_slice(&(h as u16).to_le_bytes());
            }
        }
    }
    let dst = decode::reg_x5(md);
    zput(env, dst, &out);
    Ok(())
}
