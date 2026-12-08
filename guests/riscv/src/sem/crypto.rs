// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（Zkn/Zks：AES・SM4・SM3・SHA256・SHA512）暗号拡張命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::bitmanip::{rol32, ror32, ror64, shl64, shr64};
use super::rv64i_m::write_w;
use super::state::{Gpr, const_w64, read, write};

fn ror32_const<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let k = b.konst::<W32>(n);
    ror32(b, x, k)
}

fn ror64_const<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let k = const_w64(b, n);
    ror64(b, x, k)
}

struct AesTables {
    sbox: [u32; 256],
    inv_sbox: [u32; 256],
    fwd: [[u32; 256]; 4],
    inv: [[u32; 256]; 4],
    inv_id: [[u32; 256]; 4],
}

const fn aes_gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

const fn aes_gf_pow(mut x: u8, mut n: u32) -> u8 {
    let mut out = 1u8;
    while n != 0 {
        if n & 1 != 0 {
            out = aes_gf_mul(out, x);
        }
        x = aes_gf_mul(x, x);
        n >>= 1;
    }
    out
}

const fn aes_sbox_val(x: u8) -> u8 {
    let inv = if x == 0 { 0 } else { aes_gf_pow(x, 254) };
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

const fn aes_mixcolumn_fwd_const(x: u32) -> u32 {
    let s0 = x as u8;
    let s1 = (x >> 8) as u8;
    let s2 = (x >> 16) as u8;
    let s3 = (x >> 24) as u8;
    let b0 = aes_gf_mul(s0, 2) ^ aes_gf_mul(s1, 3) ^ s2 ^ s3;
    let b1 = s0 ^ aes_gf_mul(s1, 2) ^ aes_gf_mul(s2, 3) ^ s3;
    let b2 = s0 ^ s1 ^ aes_gf_mul(s2, 2) ^ aes_gf_mul(s3, 3);
    let b3 = aes_gf_mul(s0, 3) ^ s1 ^ s2 ^ aes_gf_mul(s3, 2);
    ((b3 as u32) << 24) | ((b2 as u32) << 16) | ((b1 as u32) << 8) | b0 as u32
}

const fn aes_mixcolumn_inv_const(x: u32) -> u32 {
    let s0 = x as u8;
    let s1 = (x >> 8) as u8;
    let s2 = (x >> 16) as u8;
    let s3 = (x >> 24) as u8;
    let b0 = aes_gf_mul(s0, 0xe) ^ aes_gf_mul(s1, 0xb) ^ aes_gf_mul(s2, 0xd) ^ aes_gf_mul(s3, 9);
    let b1 = aes_gf_mul(s0, 9) ^ aes_gf_mul(s1, 0xe) ^ aes_gf_mul(s2, 0xb) ^ aes_gf_mul(s3, 0xd);
    let b2 = aes_gf_mul(s0, 0xd) ^ aes_gf_mul(s1, 9) ^ aes_gf_mul(s2, 0xe) ^ aes_gf_mul(s3, 0xb);
    let b3 = aes_gf_mul(s0, 0xb) ^ aes_gf_mul(s1, 0xd) ^ aes_gf_mul(s2, 9) ^ aes_gf_mul(s3, 0xe);
    ((b3 as u32) << 24) | ((b2 as u32) << 16) | ((b1 as u32) << 8) | b0 as u32
}

const fn aes_tables() -> AesTables {
    let mut sbox8 = [0u8; 256];
    let mut inv_sbox8 = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let v = aes_sbox_val(i as u8);
        sbox8[i] = v;
        inv_sbox8[v as usize] = i as u8;
        i += 1;
    }
    let mut sbox = [0u32; 256];
    let mut inv_sbox = [0u32; 256];
    let mut fwd = [[0u32; 256]; 4];
    let mut inv = [[0u32; 256]; 4];
    let mut inv_id = [[0u32; 256]; 4];
    let mut pos = 0usize;
    while pos < 4 {
        let mut x = 0usize;
        while x < 256 {
            let sh = (pos * 8) as u32;
            let sx = sbox8[x] as u32;
            let ix = inv_sbox8[x] as u32;
            sbox[x] = sx;
            inv_sbox[x] = ix;
            fwd[pos][x] = aes_mixcolumn_fwd_const(sx << sh);
            inv[pos][x] = aes_mixcolumn_inv_const(ix << sh);
            inv_id[pos][x] = aes_mixcolumn_inv_const((x as u32) << sh);
            x += 1;
        }
        pos += 1;
    }
    AesTables {
        sbox,
        inv_sbox,
        fwd,
        inv,
        inv_id,
    }
}

const AES_TABLES: AesTables = aes_tables();

fn byte64<B: Backend>(b: &mut B, x: B::V<W64>, index: u64) -> B::V<W32> {
    let s = shr64(b, x, index * 8);
    b.trunc::<W64, W32>(s)
}

fn pack32<B: Backend>(b: &mut B, bytes: [B::V<W32>; 4]) -> B::V<W32> {
    let ff = b.konst::<W32>(0xff);
    let mut out = b.konst::<W32>(0);
    for (i, byte) in bytes.into_iter().enumerate() {
        let v = b.and(byte, ff);
        let sh = b.konst::<W32>((i as u32) * 8);
        let part = b.shl(v, sh);
        out = b.or(out, part);
    }
    out
}

fn pack64<B: Backend>(b: &mut B, bytes: [B::V<W32>; 8]) -> B::V<W64> {
    let mut out = const_w64(b, 0);
    for (i, byte) in bytes.into_iter().enumerate() {
        let v = b.zext::<W32, W64>(byte);
        let ff = const_w64(b, 0xff);
        let v = b.and(v, ff);
        let part = shl64(b, v, (i as u64) * 8);
        out = b.or(out, part);
    }
    out
}

fn aes_apply_sbox64<B: Backend>(b: &mut B, x: B::V<W64>, inverse: bool) -> B::V<W64> {
    let table = if inverse {
        &AES_TABLES.inv_sbox
    } else {
        &AES_TABLES.sbox
    };
    let mut bytes = [b.konst::<W32>(0); 8];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let idx = byte64(b, x, i as u64);
        *slot = lut32(b, idx, table);
    }
    pack64(b, bytes)
}

fn aes_shiftrows_fwd64<B: Backend>(b: &mut B, rs2v: B::V<W64>, rs1v: B::V<W64>) -> B::V<W64> {
    let b0 = byte64(b, rs1v, 0);
    let b1 = byte64(b, rs1v, 5);
    let b2 = byte64(b, rs2v, 2);
    let b3 = byte64(b, rs2v, 7);
    let b4 = byte64(b, rs1v, 4);
    let b5 = byte64(b, rs2v, 1);
    let b6 = byte64(b, rs2v, 6);
    let b7 = byte64(b, rs1v, 3);
    pack64(b, [b0, b1, b2, b3, b4, b5, b6, b7])
}

fn aes_shiftrows_inv64<B: Backend>(b: &mut B, rs2v: B::V<W64>, rs1v: B::V<W64>) -> B::V<W64> {
    let b0 = byte64(b, rs1v, 0);
    let b1 = byte64(b, rs2v, 5);
    let b2 = byte64(b, rs2v, 2);
    let b3 = byte64(b, rs1v, 7);
    let b4 = byte64(b, rs1v, 4);
    let b5 = byte64(b, rs1v, 1);
    let b6 = byte64(b, rs2v, 6);
    let b7 = byte64(b, rs2v, 3);
    pack64(b, [b0, b1, b2, b3, b4, b5, b6, b7])
}

fn aes_mix64_tables<B: Backend>(b: &mut B, x: B::V<W64>, tables: &[[u32; 256]; 4]) -> B::V<W64> {
    let zero = b.konst::<W32>(0);
    let mut cols = [zero; 2];
    for (col, slot) in cols.iter_mut().enumerate() {
        let mut out = zero;
        for pos in 0..4u64 {
            let idx = byte64(b, x, (col as u64) * 4 + pos);
            let v = lut32(b, idx, &tables[pos as usize]);
            out = b.xor(out, v);
        }
        *slot = out;
    }
    let lo = b.zext::<W32, W64>(cols[0]);
    let hi0 = b.zext::<W32, W64>(cols[1]);
    let hi = shl64(b, hi0, 32);
    b.or(lo, hi)
}

fn aes64_round<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    rs2: Gpr,
    decrypt: bool,
    mix: bool,
) -> Flow<B> {
    let x1 = read(b, rs1);
    let x2 = read(b, rs2);
    let sr = if decrypt {
        aes_shiftrows_inv64(b, x2, x1)
    } else {
        aes_shiftrows_fwd64(b, x2, x1)
    };
    let out = if mix {
        let tables = if decrypt {
            &AES_TABLES.inv
        } else {
            &AES_TABLES.fwd
        };
        aes_mix64_tables(b, sr, tables)
    } else {
        aes_apply_sbox64(b, sr, decrypt)
    };
    write(b, rd, out);
    Ok(())
}

pub fn aes64es<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    aes64_round(b, rd, rs1, rs2, false, false)
}

pub fn aes64esm<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    aes64_round(b, rd, rs1, rs2, false, true)
}

pub fn aes64ds<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    aes64_round(b, rd, rs1, rs2, true, false)
}

pub fn aes64dsm<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    aes64_round(b, rd, rs1, rs2, true, true)
}

pub fn aes64im<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let out = aes_mix64_tables(b, x, &AES_TABLES.inv_id);
    write(b, rd, out);
    Ok(())
}

fn aes_subword<B: Backend>(b: &mut B, x: B::V<W32>) -> B::V<W32> {
    let ff = b.konst::<W32>(0xff);
    let mut bytes = [b.konst::<W32>(0); 4];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let sh = b.konst::<W32>((i as u32) * 8);
        let idx0 = b.shr_l(x, sh);
        let idx = b.and(idx0, ff);
        *slot = lut32(b, idx, &AES_TABLES.sbox);
    }
    pack32(b, bytes)
}

pub fn aes64ks1i<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rnum: u8) -> Flow<B> {
    let x = read(b, rs1);
    let hi64 = shr64(b, x, 32);
    let tmp1 = b.trunc::<W64, W32>(hi64);
    let tmp2 = if rnum == 10 {
        tmp1
    } else {
        ror32_const(b, tmp1, 8)
    };
    let tmp3 = aes_subword(b, tmp2);
    let rc = if rnum < 10 {
        [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36][rnum as usize]
    } else {
        0
    };
    let rcv = b.konst::<W32>(rc);
    let w = b.xor(tmp3, rcv);
    let lo = b.zext::<W32, W64>(w);
    let hi0 = b.zext::<W32, W64>(w);
    let hi = shl64(b, hi0, 32);
    let out = b.or(lo, hi);
    write(b, rd, out);
    Ok(())
}

pub fn aes64ks2<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x1 = read(b, rs1);
    let x2 = read(b, rs2);
    let ff64 = const_w64(b, 0xffff_ffff);
    let rs1_hi64 = shr64(b, x1, 32);
    let rs2_lo64 = b.and(x2, ff64);
    let rs2_hi64 = shr64(b, x2, 32);
    let rs1_hi = b.trunc::<W64, W32>(rs1_hi64);
    let rs2_lo = b.trunc::<W64, W32>(rs2_lo64);
    let rs2_hi = b.trunc::<W64, W32>(rs2_hi64);
    let w0 = b.xor(rs1_hi, rs2_lo);
    let w1 = b.xor(w0, rs2_hi);
    let lo = b.zext::<W32, W64>(w0);
    let hi0 = b.zext::<W32, W64>(w1);
    let hi = shl64(b, hi0, 32);
    let out = b.or(lo, hi);
    write(b, rd, out);
    Ok(())
}

#[rustfmt::skip]
const SM4_SBOX: [u8; 256] = [
    0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
    0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
    0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
    0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
    0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
    0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
    0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
    0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
    0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
    0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
    0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
    0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
    0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
    0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
    0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48,
];

const fn sm4_t_tables() -> ([u32; 256], [u32; 256]) {
    let mut ed = [0u32; 256];
    let mut ks = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let x = SM4_SBOX[i] as u32;
        // 仕様は byte をゼロ拡張した x に対し、線形層をマスク付きの
        // 左シフト合成として定義する。単純な 32 ビット rotate とは
        // 桁上がりの扱いが違うので、その形で固定しておく。
        ed[i] = x
            ^ x.wrapping_shl(8)
            ^ x.wrapping_shl(2)
            ^ x.wrapping_shl(18)
            ^ ((x & 0x3f).wrapping_shl(26))
            ^ ((x & 0xc0).wrapping_shl(10));
        ks[i] = x
            ^ ((x & 0x07).wrapping_shl(29))
            ^ ((x & 0xfe).wrapping_shl(7))
            ^ ((x & 0x01).wrapping_shl(23))
            ^ ((x & 0xf8).wrapping_shl(13));
        i += 1;
    }
    (ed, ks)
}

const SM4_T_ED: [u32; 256] = sm4_t_tables().0;
const SM4_T_KS: [u32; 256] = sm4_t_tables().1;

fn lut32<B: Backend>(b: &mut B, idx: B::V<W32>, table: &[u32; 256]) -> B::V<W32> {
    let ff = b.konst::<W32>(0xff);
    let idx = b.and(idx, ff);
    let mut out = b.konst::<W32>(table[0]);
    for (i, v) in table.iter().enumerate().skip(1) {
        let k = b.konst::<W32>(i as u32);
        let eq = b.cmp(Cmp::Eq, idx, k);
        let val = b.konst::<W32>(*v);
        out = b.select(eq, val, out);
    }
    out
}

fn sm4_op<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, bs: u8, key_sched: bool) -> Flow<B> {
    let x64 = read(b, rs1);
    let x = b.trunc::<W64, W32>(x64);
    let a64 = read(b, rs2);
    let a = b.trunc::<W64, W32>(a64);
    let sh = b.konst::<W32>((bs as u32) * 8);
    let byte0 = b.shr_l(a, sh);
    let t = if key_sched {
        lut32(b, byte0, &SM4_T_KS)
    } else {
        lut32(b, byte0, &SM4_T_ED)
    };
    let rot = rol32_const(b, t, (bs as u32) * 8);
    let out = b.xor(x, rot);
    write_w(b, rd, out);
    Ok(())
}

pub fn sm4ed<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, bs: u8) -> Flow<B> {
    sm4_op(b, rd, rs1, rs2, bs, false)
}

pub fn sm4ks<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, bs: u8) -> Flow<B> {
    sm4_op(b, rd, rs1, rs2, bs, true)
}

fn rol32_const<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let k = b.konst::<W32>(n);
    rol32(b, x, k)
}

fn sm3p<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, a: u32, c: u32) -> Flow<B> {
    let x64 = read(b, rs1);
    let x = b.trunc::<W64, W32>(x64);
    let l = rol32_const(b, x, a);
    let r = rol32_const(b, x, c);
    let t = b.xor(x, l);
    let out = b.xor(t, r);
    write_w(b, rd, out);
    Ok(())
}

pub fn sm3p0<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sm3p(b, rd, rs1, 9, 17)
}

pub fn sm3p1<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sm3p(b, rd, rs1, 15, 23)
}

fn sha256_op<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, kind: u8) -> Flow<B> {
    let x64 = read(b, rs1);
    let x = b.trunc::<W64, W32>(x64);
    let (a, c, d, shift) = match kind {
        0 => (ror32_const(b, x, 7), ror32_const(b, x, 18), None, 3),
        1 => (ror32_const(b, x, 17), ror32_const(b, x, 19), None, 10),
        2 => (
            ror32_const(b, x, 2),
            ror32_const(b, x, 13),
            Some(ror32_const(b, x, 22)),
            0,
        ),
        _ => (
            ror32_const(b, x, 6),
            ror32_const(b, x, 11),
            Some(ror32_const(b, x, 25)),
            0,
        ),
    };
    let mut out = b.xor(a, c);
    if let Some(v) = d {
        out = b.xor(out, v);
    } else {
        let k = b.konst::<W32>(shift);
        let v = b.shr_l(x, k);
        out = b.xor(out, v);
    }
    write_w(b, rd, out);
    Ok(())
}

pub fn sha256sig0<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha256_op(b, rd, rs1, 0)
}
pub fn sha256sig1<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha256_op(b, rd, rs1, 1)
}
pub fn sha256sum0<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha256_op(b, rd, rs1, 2)
}
pub fn sha256sum1<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha256_op(b, rd, rs1, 3)
}

fn sha512_op<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, kind: u8) -> Flow<B> {
    let x = read(b, rs1);
    let (a, c, d, shift) = match kind {
        0 => (ror64_const(b, x, 1), ror64_const(b, x, 8), None, 7),
        1 => (ror64_const(b, x, 19), ror64_const(b, x, 61), None, 6),
        2 => (
            ror64_const(b, x, 28),
            ror64_const(b, x, 34),
            Some(ror64_const(b, x, 39)),
            0,
        ),
        _ => (
            ror64_const(b, x, 14),
            ror64_const(b, x, 18),
            Some(ror64_const(b, x, 41)),
            0,
        ),
    };
    let mut out = b.xor(a, c);
    if let Some(v) = d {
        out = b.xor(out, v);
    } else {
        let k = const_w64(b, shift);
        let v = b.shr_l(x, k);
        out = b.xor(out, v);
    }
    write(b, rd, out);
    Ok(())
}

pub fn sha512sig0<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha512_op(b, rd, rs1, 0)
}
pub fn sha512sig1<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha512_op(b, rd, rs1, 1)
}
pub fn sha512sum0<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha512_op(b, rd, rs1, 2)
}
pub fn sha512sum1<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr) -> Flow<B> {
    sha512_op(b, rd, rs1, 3)
}
