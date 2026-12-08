// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE パック論理・整数演算・比較命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64, W128};

use super::super::state::{
    DATA_READ, Gpr, Xmm, eff_addr, eff_addr32, read64, sib_addr_scaled, write, write64, xmm_ref,
};
/// PXOR xmm1, xmm2。128ビット XOR する。
pub fn pxor_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let v = b.xor::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PAND xmm1, xmm2。128ビット AND する。
pub fn pand_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let v = b.and::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// ANDPD xmm,[RIP+disp] (66 0F 54 /r mod=00 rm=101)。128ビット AND.
pub fn andpd_xmm_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let v = b.and::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PCMPEQB xmm1, xmm2。バイト毎に等しければ 0xFF、異なれば 0x00.
pub fn pcmpeqb_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    // 8ビットずつ比較してマスクを作る。
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let eq = b.cmp::<W128>(Cmp::Eq, ab8, cb8);
        let one = b.konst::<W128>(0xFF);
        let zero = b.konst::<W128>(0);
        let byte = b.select::<W128>(eq, one, zero);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// POR xmm1, xmm2。128ビット OR する。
pub fn por_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let v = b.or::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PMOVMSKB r32,xmm。XMM各バイトの最上位を集めて16ビットマスクを作る。
pub fn pmovmskb_r32<B: Backend>(b: &mut B, dst: Gpr, src: Xmm) -> Flow<B> {
    let v: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W32> = b.konst::<W32>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>(i as u128 * 8 + 7);
        let bit = b.shr_l::<W128>(v, shift);
        let one = b.konst::<W128>(1);
        let b0 = b.and::<W128>(bit, one);
        let pos = b.konst::<W128>(i as u128);
        // b0 is 0/1 in W128; need to shift in W32 domain.
        let b032: B::V<W32> = b.trunc::<W128, W32>(b0);
        let p32 = b.konst::<W32>(i as u32);
        let s = b.shl::<W32>(b032, p32);
        acc = b.or::<W32>(acc, s);
        let _ = pos;
    }
    write(b, dst, acc);
    Ok(())
}

/// PMOVMSKB r64,xmm (REX.W)。上位32はゼロ。
pub fn pmovmskb_r64<B: Backend>(b: &mut B, dst: Gpr, src: Xmm) -> Flow<B> {
    let v: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W64> = b.konst::<W64>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>(i as u128 * 8 + 7);
        let bit = b.shr_l::<W128>(v, shift);
        let one = b.konst::<W128>(1);
        let b0 = b.and::<W128>(bit, one);
        let b064: B::V<W64> = b.trunc::<W128, W64>(b0);
        let p64 = b.konst::<W64>(i as u64);
        let s = b.shl::<W64>(b064, p64);
        acc = b.or::<W64>(acc, s);
    }
    write64(b, dst, acc);
    Ok(())
}

/// PCMPEQB xmm,[base] (66 0F 74 mod=00)。16Bロードして比較。
pub fn pcmpeqb_xmm_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>(i as u128 * 8);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let eq = b.cmp::<W128>(Cmp::Eq, ab8, cb8);
        let one = b.konst::<W128>(0xFF);
        let zero = b.konst::<W128>(0);
        let byte = b.select::<W128>(eq, one, zero);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PCMPEQB xmm,[base+disp8] (66 0F 74 mod=01)。
pub fn pcmpeqb_xmm_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>(i as u128 * 8);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let eq = b.cmp::<W128>(Cmp::Eq, ab8, cb8);
        let one = b.konst::<W128>(0xFF);
        let zero = b.konst::<W128>(0);
        let byte = b.select::<W128>(eq, one, zero);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PCMPEQB xmm,[base+disp32] (66 0F 74 mod=10)。
pub fn pcmpeqb_xmm_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>(i as u128 * 8);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let eq = b.cmp::<W128>(Cmp::Eq, ab8, cb8);
        let one = b.konst::<W128>(0xFF);
        let zero = b.konst::<W128>(0);
        let byte = b.select::<W128>(eq, one, zero);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PMINUB xmm,[base] (66 0F DA mod=00)。符号なしバイト毎に小さい方を選ぶ。
pub fn pminub_xmm_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let take_a = b.cmp::<W128>(Cmp::LtU, ab8, cb8);
        let byte = b.select::<W128>(take_a, ab8, cb8);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PMINUB xmm,[base+disp8] (66 0F DA mod=01)。
pub fn pminub_xmm_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let take_a = b.cmp::<W128>(Cmp::LtU, ab8, cb8);
        let byte = b.select::<W128>(take_a, ab8, cb8);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PMINUB xmm,[base+disp32] (66 0F DA mod=10)。
pub fn pminub_xmm_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let take_a = b.cmp::<W128>(Cmp::LtU, ab8, cb8);
        let byte = b.select::<W128>(take_a, ab8, cb8);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// POR xmm,[base] (66 0F EB mod=00)。
pub fn por_xmm_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let v = b.or::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// POR xmm,[base+disp8] (66 0F EB mod=01)。
pub fn por_xmm_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let v = b.or::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// POR xmm,[base+disp32] (66 0F EB mod=10)。
pub fn por_xmm_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let v = b.or::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// POR xmm,[base+index*scale+disp32] (66 0F EB SIB mod=10)。grep 0x43d15b 対応。
pub fn por_xmm_sibd32<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let c: B::V<W128> = b.load::<W128>(addr, DATA_READ)?;
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let v = b.or::<W128>(a, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PCMPEQD xmm1, xmm2。32ビット毎に等しければ 0xFFFFFFFF、異なれば 0x00.
pub fn pcmpeqd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..4 {
        let shift = b.konst::<W128>((i * 32) as u128);
        let mask = b.konst::<W128>(0xFFFF_FFFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab32 = b.and::<W128>(ab, mask);
        let cb32 = b.and::<W128>(cb, mask);
        let eq = b.cmp::<W128>(Cmp::Eq, ab32, cb32);
        let one = b.konst::<W128>(0xFFFF_FFFF);
        let zero = b.konst::<W128>(0);
        let dw = b.select::<W128>(eq, one, zero);
        let pos = b.shl::<W128>(dw, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PMINUB xmm1, xmm2。符号なしバイト毎に小さい方を選ぶ。
pub fn pminub_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let take_a = b.cmp::<W128>(Cmp::LtU, ab8, cb8);
        let byte = b.select::<W128>(take_a, ab8, cb8);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PMAXUB xmm1, xmm2。df 0x4d0bcd 対応。符号なしバイト毎に大きい方を選ぶ。
pub fn pmaxub_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let take_a = b.cmp::<W128>(Cmp::GtU, ab8, cb8);
        let byte = b.select::<W128>(take_a, ab8, cb8);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PSLLDQ xmm, imm8 (66 0F 73 /7 ib)。128ビット全体を imm バイト左シフト (imm*8ビット).
/// imm>16 ではゼロになる。
pub fn pslldq_xmm<B: Backend>(b: &mut B, dst: Xmm, imm: u8) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let n = (imm as u128).min(16) * 8;
    let shift = b.konst::<W128>(n);
    let v = b.shl::<W128>(a, shift);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PSRLDQ xmm, imm8 (66 0F 73 /3 ib)。128ビット全体を imm バイト右シフト (imm*8ビット).
/// imm>16 ではゼロになる。
pub fn psrldq_xmm<B: Backend>(b: &mut B, dst: Xmm, imm: u8) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let n = (imm as u128).min(16) * 8;
    let shift = b.konst::<W128>(n);
    let v = b.shr_l::<W128>(a, shift);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PSUBB xmm1, xmm2 (66 0F F8 /r)。バイト毎に wraparound 減算する。
pub fn psubb_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let d = b.sub::<W128>(ab8, cb8);
        let d8 = b.and::<W128>(d, mask);
        let pos = b.shl::<W128>(d8, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PADDB xmm1, xmm2 (66 0F FC /r)。バイト毎に wraparound 加算する。
pub fn paddb_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let d = b.add::<W128>(ab8, cb8);
        let d8 = b.and::<W128>(d, mask);
        let pos = b.shl::<W128>(d8, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PCMPGTB xmm1, xmm2 (66 0F 64 /r)。バイト毎に符号付き大于なら 0xFF、そうでなければ 0.
pub fn pcmpgtb_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..16 {
        let shift = b.konst::<W128>((i * 8) as u128);
        let mask = b.konst::<W128>(0xFF);
        let bias = b.konst::<W128>(0x80);
        let ab = b.shr_l::<W128>(a, shift);
        let cb = b.shr_l::<W128>(c, shift);
        // 符号付き比較は 0x80 バイアスで符号なし比較に直す。
        let ab8 = b.and::<W128>(ab, mask);
        let cb8 = b.and::<W128>(cb, mask);
        let au = b.xor::<W128>(ab8, bias);
        let cu = b.xor::<W128>(cb8, bias);
        let gt = b.cmp::<W128>(Cmp::GtU, au, cu);
        let zero = b.konst::<W128>(0);
        let byte = b.select::<W128>(gt, mask, zero);
        let pos = b.shl::<W128>(byte, shift);
        acc = b.or::<W128>(acc, pos);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PANDN xmm1, xmm2 (66 0F DF /r)。(~dst) & src の128ビット AND.
pub fn pandn_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let ones = b.konst::<W128>(u128::MAX);
    let na = b.xor::<W128>(a, ones);
    let v = b.and::<W128>(na, c);
    b.set(xmm_ref(dst), v);
    Ok(())
}
