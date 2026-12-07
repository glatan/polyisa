// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AES-NI・PCLMULQDQ・SHA-NI・GFNI 暗号命令群の意味論である。

use polyisa_sem::{Backend, W64, W128};

use super::sse_avx_int::{vbin2, vun2};
use super::sse_avx_move::{lane128, nez, put_lane128, reg_x, rx};
use crate::MapDec;
use crate::decode::Rm;
use crate::sem::{self, Xmm};

/// AES の S-box。
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES の逆 S-box。
const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// 8 ビットの値で 256 エントリの表を引く。select の二分木で構成する
/// （ヘルパー機構は未配線なので素の演算で表す）。
fn lut8<B: Backend>(
    b: &mut B,
    idx: B::V<W128>,
    t: &[u8; 256],
    bit: u32,
    base: usize,
) -> B::V<W128> {
    if bit == 8 {
        return b.konst::<W128>(u128::from(t[base]));
    }
    let lo = lut8(b, idx, t, bit + 1, base);
    let hi = lut8(b, idx, t, bit + 1, base | (1usize << bit));
    let mask = b.konst::<W128>(1u128 << bit);
    let v = b.and::<W128>(idx, mask);
    let c = nez::<B, W128>(b, v);
    b.select::<W128>(c, hi, lo)
}

/// GF(2^8) の xtime（×2）。`x` は下位 8 ビットに値を持つ。
fn aes_xtime<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let one = b.konst::<W128>(1);
    let t0 = b.shl::<W128>(x, one);
    let ff = b.konst::<W128>(0xff);
    let t = b.and::<W128>(t0, ff);
    let h80 = b.konst::<W128>(0x80);
    let h = b.and::<W128>(x, h80);
    let hp = nez::<B, W128>(b, h);
    let k1b = b.konst::<W128>(0x1b);
    let red = b.xor::<W128>(t, k1b);
    b.select::<W128>(hp, red, t)
}

/// GF(2^8) の定数乗算。`x` は下位 8 ビットに値を持つ。
fn aes_mul<B: Backend>(b: &mut B, x: B::V<W128>, c: u8) -> B::V<W128> {
    let mut r = b.konst::<W128>(0);
    let mut t = x;
    for i in 0..8 {
        if c >> i & 1 != 0 {
            r = b.xor::<W128>(r, t);
        }
        t = aes_xtime(b, t);
    }
    r
}

/// SubBytes/InvSubBytes。16 バイトすべてに S-box を適用する。
fn aes_sub_bytes<B: Backend>(b: &mut B, v: B::V<W128>, inv: bool) -> B::V<W128> {
    let t = if inv { &AES_INV_SBOX } else { &AES_SBOX };
    let mut r = b.konst::<W128>(0);
    for i in 0..16u32 {
        let byte = lane128(b, v, i * 8, 8);
        let s = lut8(b, byte, t, 0, 0);
        r = put_lane128(b, r, s, i * 8, 8);
    }
    r
}

/// ShiftRows/InvShiftRows。バイト `4c+r`（列 c・行 r）を行 r の
/// ローテートで並べ替える。順変換は左、逆変換は右に r 列回す。
fn aes_shift_rows<B: Backend>(b: &mut B, v: B::V<W128>, inv: bool) -> B::V<W128> {
    let mut r = b.konst::<W128>(0);
    for c in 0..4u32 {
        for row in 0..4u32 {
            let sc = if inv {
                (c + 4 - row) % 4
            } else {
                (c + row) % 4
            };
            let byte = lane128(b, v, (4 * sc + row) * 8, 8);
            r = put_lane128(b, r, byte, (4 * c + row) * 8, 8);
        }
    }
    r
}

/// MixColumns/InvMixColumns。各列（dword）に GF(2^8) の行列を掛ける。
fn aes_mix_columns<B: Backend>(b: &mut B, v: B::V<W128>, inv: bool) -> B::V<W128> {
    const M: [[u8; 4]; 4] = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
    const MI: [[u8; 4]; 4] = [
        [14, 11, 13, 9],
        [9, 14, 11, 13],
        [13, 9, 14, 11],
        [11, 13, 9, 14],
    ];
    let m = if inv { &MI } else { &M };
    let mut r = b.konst::<W128>(0);
    for c in 0..4u32 {
        let a: Vec<B::V<W128>> = (0..4u32)
            .map(|i| lane128(b, v, (4 * c + i) * 8, 8))
            .collect();
        for (row, coef) in m.iter().enumerate() {
            let mut o = b.konst::<W128>(0);
            for i in 0..4usize {
                let p = aes_mul(b, a[i], coef[i]);
                o = b.xor::<W128>(o, p);
            }
            r = put_lane128(b, r, o, (4 * c + row as u32) * 8, 8);
        }
    }
    r
}

/// AES-NI のラウンド変換の値計算。`kind`: 0=ENC 1=ENCLAST
/// 2=DEC 3=DECLAST。IMC は逆 MixColumns だけなので別扱い。
fn aesround_val<B: Backend>(b: &mut B, kind: u8, mut v: B::V<W128>, key: B::V<W128>) -> B::V<W128> {
    match kind {
        0 | 1 => {
            v = aes_sub_bytes(b, v, false);
            v = aes_shift_rows(b, v, false);
            if kind == 0 {
                v = aes_mix_columns(b, v, false);
            }
        }
        _ => {
            v = aes_shift_rows(b, v, true);
            v = aes_sub_bytes(b, v, true);
            if kind == 2 {
                v = b.xor::<W128>(v, key);
                return aes_mix_columns(b, v, true);
            }
        }
    }
    b.xor::<W128>(v, key)
}

/// AES-NI のラウンド変換。`kind`: 0=ENC 1=ENCLAST 2=DEC 3=DECLAST 4=IMC。
pub fn aesround<B: Backend>(
    b: &mut B,
    kind: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let key = rx(b, ea, 128)?;
    let v = if kind == 4 {
        aes_mix_columns(b, key, true)
    } else {
        let x: B::V<W128> = b.get(sem::xmm_ref(dst));
        aesround_val(b, kind, x, key)
    };
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// VAESENC/VAESDEC 系。VEX.256 でも各 128 ビットレーン独立。
pub fn vaesround<B: Backend>(
    b: &mut B,
    kind: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| aesround_val(b, kind, a, c))
}

/// VAESIMC。入力は第2オペランドだけ。
pub fn vaesimc<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, x| aes_mix_columns(b, x, true))
}

/// AESKEYGENASSIST。各 64 ビット半区画について、下位 dword に
/// SubWord(Xi)、上位 dword に RotWord(SubWord(Xi))^rcon を置く
/// （X1=SRC[63:32]、X3=SRC[127:96]）。
pub fn aeskeygenassist<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let src = rx(b, ea, 128)?;
    let r = aeskeygenassist_val(b, imm, src);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// AESKEYGENASSIST の 128 ビットレーン内演算。
fn aeskeygenassist_val<B: Backend>(b: &mut B, imm: u8, src: B::V<W128>) -> B::V<W128> {
    let subw = |b: &mut B, w: B::V<W128>| {
        let mut r = b.konst::<W128>(0);
        for i in 0..4u32 {
            let byte = lane128(b, w, i * 8, 8);
            let s = lut8(b, byte, &AES_SBOX, 0, 0);
            r = put_lane128(b, r, s, i * 8, 8);
        }
        r
    };
    let rotw = |b: &mut B, w: B::V<W128>| {
        let k8 = b.konst::<W128>(8);
        let k24 = b.konst::<W128>(24);
        let kff = b.konst::<W128>(0xffff_ffff);
        let lo = b.shr_l::<W128>(w, k8);
        let hi0 = b.shl::<W128>(w, k24);
        let hi = b.and::<W128>(hi0, kff);
        b.or::<W128>(lo, hi)
    };
    let krcon = b.konst::<W128>(u128::from(imm));
    let mut r = b.konst::<W128>(0);
    for (q, at, rot) in [
        (32u32, 0u32, false),
        (32, 32, true),
        (96, 64, false),
        (96, 96, true),
    ] {
        let w = lane128(b, src, q, 32);
        let w = if rot { rotw(b, w) } else { w };
        let mut s = subw(b, w);
        if rot {
            s = b.xor::<W128>(s, krcon);
        }
        r = put_lane128(b, r, s, at, 32);
    }
    r
}

/// VAESKEYGENASSIST。
pub fn vaeskeygenassist<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, x| aeskeygenassist_val(b, imm, x))
}

/// PCLMULQDQ の 128 ビットレーン内演算。imm[0]・imm[4] で両
/// オペランドの qword を選び、64×64 のキャリーレス乗算を返す。
fn pclmulqdq_val<B: Backend>(b: &mut B, imm: u8, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let x = lane128(b, a, if imm & 1 == 0 { 0 } else { 64 }, 64);
    let y = lane128(b, c, if imm & 0x10 == 0 { 0 } else { 64 }, 64);
    let mut r = b.konst::<W128>(0);
    for i in 0..64u32 {
        let ki = b.konst::<W128>(u128::from(i));
        let sh = b.shr_l::<W128>(y, ki);
        let k1 = b.konst::<W128>(1);
        let bit = b.and::<W128>(sh, k1);
        let has = nez::<B, W128>(b, bit);
        let xs = b.shl::<W128>(x, ki);
        let xr = b.xor::<W128>(r, xs);
        r = b.select::<W128>(has, xr, r);
    }
    r
}

/// PCLMULQDQ。
pub fn pclmulqdq<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let a: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let c = rx(b, ea, 128)?;
    let r = pclmulqdq_val(b, imm, a, c);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// VPCLMULQDQ。VEX.256 でも 128 ビットレーンごとに独立。
pub fn vpclmulqdq<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| pclmulqdq_val(b, imm, a, c))
}

/// dword レーンの 32 ビットローテート。`x` は下位 32 ビットを持つ。
fn rol32<B: Backend>(b: &mut B, x: B::V<W128>, n: u32) -> B::V<W128> {
    let kl = b.konst::<W128>(u128::from(n));
    let kr = b.konst::<W128>(u128::from(32 - n));
    let l = b.shl::<W128>(x, kl);
    let r = b.shr_l::<W128>(x, kr);
    let t = b.or::<W128>(l, r);
    let m = b.konst::<W128>(0xffff_ffff);
    b.and::<W128>(t, m)
}

/// dword レーンの右ローテート。
fn ror32<B: Backend>(b: &mut B, x: B::V<W128>, n: u32) -> B::V<W128> {
    let kr = b.konst::<W128>(u128::from(n));
    let kl = b.konst::<W128>(u128::from(32 - n));
    let r = b.shr_l::<W128>(x, kr);
    let l = b.shl::<W128>(x, kl);
    let t = b.or::<W128>(l, r);
    let m = b.konst::<W128>(0xffff_ffff);
    b.and::<W128>(t, m)
}

/// 下位 32 ビットに丸める。
pub(super) fn m32<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let m = b.konst::<W128>(0xffff_ffff);
    b.and::<W128>(x, m)
}

/// dword レーン i（0 が最下位）を取り出す。
pub(super) fn dw<B: Backend>(b: &mut B, v: B::V<W128>, i: u32) -> B::V<W128> {
    lane128(b, v, i * 32, 32)
}

/// dst の dword レーン i を v の下位で置き換える。
fn put_dw<B: Backend>(b: &mut B, dst: B::V<W128>, v: B::V<W128>, i: u32) -> B::V<W128> {
    put_lane128(b, dst, v, i * 32, 32)
}

/// SHA1RNDS4。imm[1:0] が論理関数と定数を選ぶ。SRC1 = (A,B,C,D)、
/// SRC2 = (W0+E, W1, W2, W3)。4 ラウンド分をまとめて計算する。
pub fn sha1rnds4<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    const K: [u64; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let kk = b.konst::<W128>(u128::from(K[usize::from(imm & 3)]));
    let fsel = imm & 3;
    let (mut a, mut bb, mut c, mut dd) = (dw(b, s1, 3), dw(b, s1, 2), dw(b, s1, 1), dw(b, s1, 0));
    // 0 ラウンド目は SRC2[127:96]（W0+E の和）をそのまま使う。
    let mut e = dw(b, s2, 3);
    for i in 0..4u32 {
        let f = match fsel {
            0 => {
                let t0 = b.and::<W128>(bb, c);
                let nb = b.not::<W128>(bb);
                let t1 = b.and::<W128>(nb, dd);
                b.xor::<W128>(t0, t1)
            }
            2 => {
                let t0 = b.and::<W128>(bb, c);
                let t1 = b.and::<W128>(bb, dd);
                let t2 = b.and::<W128>(c, dd);
                let t3 = b.xor::<W128>(t0, t1);
                b.xor::<W128>(t3, t2)
            }
            _ => {
                let t = b.xor::<W128>(bb, c);
                b.xor::<W128>(t, dd)
            }
        };
        let addend = if i == 0 {
            e
        } else {
            let w = dw(b, s2, 3 - i);
            b.add::<W128>(e, w)
        };
        let r5 = rol32(b, a, 5);
        let t0 = b.add::<W128>(f, r5);
        let t1 = b.add::<W128>(t0, addend);
        let t2 = b.add::<W128>(t1, kk);
        let na = m32(b, t2);
        e = dd;
        dd = c;
        c = rol32(b, bb, 30);
        bb = a;
        a = na;
    }
    let mut r = b.konst::<W128>(0);
    r = put_dw(b, r, a, 3);
    r = put_dw(b, r, bb, 2);
    r = put_dw(b, r, c, 1);
    r = put_dw(b, r, dd, 0);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA1NEXTE。DEST[127:96] = SRC2[127:96] + rol30(SRC1[127:96])、
/// 残りは SRC2 そのまま。
pub fn sha1nexte<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let a = dw(b, s1, 3);
    let t = rol32(b, a, 30);
    let s2top = dw(b, s2, 3);
    let top = b.add::<W128>(s2top, t);
    let top = m32(b, top);
    let r = put_dw(b, s2, top, 3);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA1MSG1。DEST = [W2^W0, W3^W1, W4^W2, W5^W3]（dword 順に
/// 上から）。W4/W5 は SRC2 の上位 2 dword。
pub fn sha1msg1<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let mut r = b.konst::<W128>(0);
    for (a1, a2, oi) in [
        (dw(b, s1, 1), dw(b, s1, 3), 3u32),
        (dw(b, s1, 0), dw(b, s1, 2), 2),
        (dw(b, s2, 3), dw(b, s1, 1), 1),
        (dw(b, s2, 2), dw(b, s1, 0), 0),
    ] {
        let t = b.xor::<W128>(a1, a2);
        r = put_dw(b, r, t, oi);
    }
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA1MSG2。W16-W19 を順に (SRC1^W13..)^rol1 で作る
/// （W19 は W16 に依存する逐次形）。
pub fn sha1msg2<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let w13 = dw(b, s2, 2);
    let w14 = dw(b, s2, 1);
    let w15 = dw(b, s2, 0);
    let __dw0 = dw(b, s1, 3);
    let t13 = b.xor::<W128>(__dw0, w13);
    let w16 = rol32(b, t13, 1);
    let __dw1 = dw(b, s1, 2);
    let t14 = b.xor::<W128>(__dw1, w14);
    let w17 = rol32(b, t14, 1);
    let __dw2 = dw(b, s1, 1);
    let t15 = b.xor::<W128>(__dw2, w15);
    let w18 = rol32(b, t15, 1);
    let __dw3 = dw(b, s1, 0);
    let t16 = b.xor::<W128>(__dw3, w16);
    let w19 = rol32(b, t16, 1);
    let mut r = b.konst::<W128>(0);
    r = put_dw(b, r, w16, 3);
    r = put_dw(b, r, w17, 2);
    r = put_dw(b, r, w18, 1);
    r = put_dw(b, r, w19, 0);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA-256 の補助関数。
fn sha256_ch<B: Backend>(b: &mut B, e: B::V<W128>, f: B::V<W128>, g: B::V<W128>) -> B::V<W128> {
    let t0 = b.and::<W128>(e, f);
    let ne = b.not::<W128>(e);
    let t1 = b.and::<W128>(ne, g);
    b.xor::<W128>(t0, t1)
}

fn sha256_maj<B: Backend>(b: &mut B, a: B::V<W128>, bb: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    let t0 = b.and::<W128>(a, bb);
    let t1 = b.and::<W128>(a, c);
    let t2 = b.and::<W128>(bb, c);
    let t3 = b.xor::<W128>(t0, t1);
    b.xor::<W128>(t3, t2)
}

fn sha256_sig0<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let t0 = ror32(b, x, 2);
    let t1 = ror32(b, x, 13);
    let t2 = ror32(b, x, 22);
    let t3 = b.xor::<W128>(t0, t1);
    b.xor::<W128>(t3, t2)
}

fn sha256_sig1<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let t0 = ror32(b, x, 6);
    let t1 = ror32(b, x, 11);
    let t2 = ror32(b, x, 25);
    let t3 = b.xor::<W128>(t0, t1);
    b.xor::<W128>(t3, t2)
}

fn sha256_s0<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let t0 = ror32(b, x, 7);
    let t1 = ror32(b, x, 18);
    let k3 = b.konst::<W128>(3);
    let t2 = b.shr_l::<W128>(x, k3);
    let t3 = b.xor::<W128>(t0, t1);
    let t4 = b.xor::<W128>(t3, t2);
    m32(b, t4)
}

fn sha256_s1<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let t0 = ror32(b, x, 17);
    let t1 = ror32(b, x, 19);
    let k10 = b.konst::<W128>(10);
    let t2 = b.shr_l::<W128>(x, k10);
    let t3 = b.xor::<W128>(t0, t1);
    let t4 = b.xor::<W128>(t3, t2);
    m32(b, t4)
}

/// SHA256RNDS2。SRC1 = (C,D,G,H)、SRC2 = (A,B,E,F)、暗黙の XMM0 の
/// 下位 2 dword が W+K の和。2 ラウンドで (A,B,E,F) を更新する。
pub fn sha256rnds2<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let x0: B::V<W128> = b.get(sem::xmm_ref(Xmm(0)));
    let wk = [dw(b, x0, 0), dw(b, x0, 1)];
    let (mut a, mut bb) = (dw(b, s2, 3), dw(b, s2, 2));
    let (mut c, mut dd) = (dw(b, s1, 3), dw(b, s1, 2));
    let (mut e, mut f) = (dw(b, s2, 1), dw(b, s2, 0));
    let (mut g, mut h) = (dw(b, s1, 1), dw(b, s1, 0));
    for w in wk {
        let ch = sha256_ch(b, e, f, g);
        let s1_ = sha256_sig1(b, e);
        let t0 = b.add::<W128>(ch, s1_);
        let t1 = b.add::<W128>(t0, w);
        let t1 = b.add::<W128>(t1, h);
        let t1 = m32(b, t1);
        let maj = sha256_maj(b, a, bb, c);
        let s0_ = sha256_sig0(b, a);
        let t2 = b.add::<W128>(maj, s0_);
        let t3 = b.add::<W128>(t1, t2);
        let na = m32(b, t3);
        let ne0 = b.add::<W128>(t1, dd);
        let ne = m32(b, ne0);
        h = g;
        g = f;
        f = e;
        e = ne;
        dd = c;
        c = bb;
        bb = a;
        a = na;
    }
    let mut r = b.konst::<W128>(0);
    r = put_dw(b, r, a, 3);
    r = put_dw(b, r, bb, 2);
    r = put_dw(b, r, e, 1);
    r = put_dw(b, r, f, 0);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA256MSG1。DEST.d_i = SRC1.d_i + σ0(d_{i+1})（最上位だけ
/// SRC2[31:0] を σ0 入力に使う）。
pub fn sha256msg1<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let w4 = dw(b, s2, 0);
    let mut r = b.konst::<W128>(0);
    for i in 0..4u32 {
        let w = dw(b, s1, i);
        let x = if i == 3 { w4 } else { dw(b, s1, i + 1) };
        let s = sha256_s0(b, x);
        let t0 = b.add::<W128>(w, s);
        let t = m32(b, t0);
        r = put_dw(b, r, t, i);
    }
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// SHA256MSG2。W16-W19 を逐次に作る（W18/W19 は直前の結果に依存）。
pub fn sha256msg2<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let w14 = dw(b, s2, 2);
    let w15 = dw(b, s2, 3);
    let s14 = sha256_s1(b, w14);
    let __dw4 = dw(b, s1, 0);
    let t0 = b.add::<W128>(__dw4, s14);
    let w16 = m32(b, t0);
    let s15 = sha256_s1(b, w15);
    let __dw5 = dw(b, s1, 1);
    let t1 = b.add::<W128>(__dw5, s15);
    let w17 = m32(b, t1);
    let s16 = sha256_s1(b, w16);
    let __dw6 = dw(b, s1, 2);
    let t2 = b.add::<W128>(__dw6, s16);
    let w18 = m32(b, t2);
    let s17 = sha256_s1(b, w17);
    let __dw7 = dw(b, s1, 3);
    let t3 = b.add::<W128>(__dw7, s17);
    let w19 = m32(b, t3);
    let mut r = b.konst::<W128>(0);
    r = put_dw(b, r, w19, 3);
    r = put_dw(b, r, w18, 2);
    r = put_dw(b, r, w17, 1);
    r = put_dw(b, r, w16, 0);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// GF(2^8) の乗算（還元多項式 x^8+x^4+x^3+x+1 = 0x11B）。
/// 両オペランドは下位 8 ビットを持つ。
fn gf8mul<B: Backend>(b: &mut B, x: B::V<W128>, y: B::V<W128>) -> B::V<W128> {
    let mut t = b.konst::<W128>(0);
    for i in 0..8u32 {
        let ki = b.konst::<W128>(u128::from(i));
        let sh = b.shr_l::<W128>(y, ki);
        let k1 = b.konst::<W128>(1);
        let bit = b.and::<W128>(sh, k1);
        let c = nez::<B, W128>(b, bit);
        let xs = b.shl::<W128>(x, ki);
        let xt = b.xor::<W128>(t, xs);
        t = b.select::<W128>(c, xt, t);
    }
    for i in (8..15u32).rev() {
        let ki = b.konst::<W128>(u128::from(i));
        let sh = b.shr_l::<W128>(t, ki);
        let k1 = b.konst::<W128>(1);
        let bit = b.and::<W128>(sh, k1);
        let c = nez::<B, W128>(b, bit);
        let p = b.konst::<W128>(0x11bu128 << (i - 8));
        let tp = b.xor::<W128>(t, p);
        t = b.select::<W128>(c, tp, t);
    }
    t
}

/// GF(2^8) の逆元 x^254（x=0 では 0）。
fn gf8inv<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    // 254 = 2+4+8+16+32+64+128 なので x^{2^i}（i=1..7）を掛け合わせる。
    let mut r = b.konst::<W128>(1);
    let mut t = x;
    for _ in 0..7 {
        t = gf8mul(b, t, t);
        r = gf8mul(b, r, t);
    }
    m32(b, r)
}

/// GF2P8MULB。各バイトを GF(2^8) で乗算する。
pub fn gf2p8mulb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let r = gf2p8mulb_val(b, s1, s2);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// GF2P8MULB の 128 ビットレーン内演算。
fn gf2p8mulb_val<B: Backend>(b: &mut B, s1: B::V<W128>, s2: B::V<W128>) -> B::V<W128> {
    let mut r = b.konst::<W128>(0);
    for i in 0..16u32 {
        let x = lane128(b, s1, i * 8, 8);
        let y = lane128(b, s2, i * 8, 8);
        let p = gf8mul(b, x, y);
        r = put_lane128(b, r, p, i * 8, 8);
    }
    r
}

/// VGF2P8MULB。
pub fn vgf2p8mulb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| gf2p8mulb_val(b, a, c))
}

/// バイト値（下位 8 ビット）のパリティを 0/1 の値で返す。
fn parity8<B: Backend>(b: &mut B, x: B::V<W128>) -> B::V<W128> {
    let k4 = b.konst::<W128>(4);
    let t0 = b.shr_l::<W128>(x, k4);
    let t = b.xor::<W128>(x, t0);
    let k2 = b.konst::<W128>(2);
    let t1 = b.shr_l::<W128>(t, k2);
    let t = b.xor::<W128>(t, t1);
    let k1 = b.konst::<W128>(1);
    let t2 = b.shr_l::<W128>(t, k1);
    let t = b.xor::<W128>(t, t2);
    b.and::<W128>(t, k1)
}

/// GF2P8AFFINEQB/AFFINEINVQB。qword ごとに 8x8 ビット行列を
/// 各バイトに掛け、imm8 を XOR する。inv=true は入力バイトを
/// GF(2^8) で逆元にしてから掛ける。
pub fn gf2p8affine<B: Backend>(
    b: &mut B,
    inv: bool,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let s1: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let s2 = rx(b, ea, 128)?;
    let r = gf2p8affine_val(b, inv, imm, s1, s2);
    b.set(sem::xmm_ref(reg_x(d)), r);
    Ok(())
}

/// GF2P8AFFINEQB/AFFINEINVQB の 128 ビットレーン内演算。
fn gf2p8affine_val<B: Backend>(
    b: &mut B,
    inv: bool,
    imm: u8,
    s1: B::V<W128>,
    s2: B::V<W128>,
) -> B::V<W128> {
    let mut r = b.konst::<W128>(0);
    for q in 0..2u32 {
        let mat = lane128(b, s2, q * 64, 64);
        for i in 0..8u32 {
            let mut x = lane128(b, s1, (q * 8 + i) * 8, 8);
            if inv {
                x = gf8inv(b, x);
            }
            let mut ob = b.konst::<W128>(0);
            for k in 0..8u32 {
                let row = lane128(b, mat, (7 - k) * 8, 8);
                let prod = b.and::<W128>(row, x);
                let mut bit = parity8(b, prod);
                if imm >> k & 1 != 0 {
                    let k1 = b.konst::<W128>(1);
                    bit = b.xor::<W128>(bit, k1);
                }
                let kk = b.konst::<W128>(u128::from(k));
                let sh = b.shl::<W128>(bit, kk);
                ob = b.or::<W128>(ob, sh);
            }
            r = put_lane128(b, r, ob, (q * 8 + i) * 8, 8);
        }
    }
    r
}

/// VGF2P8AFFINEQB/AFFINEINVQB。
pub fn vgf2p8affine<B: Backend>(
    b: &mut B,
    inv: bool,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| gf2p8affine_val(b, inv, imm, a, c))
}
