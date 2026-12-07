// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE・SSE2 の整数 SIMD およびスカラ浮動小数点命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64, W128};

use super::state::{
    DATA_READ, DATA_WRITE, Gpr, Xmm, eff_addr, eff_addr32, eflags_ref, read, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write64, xmm_ref,
};

/// MOVD xmm, r/m32。GPR 下位32ビットを XMM 下位に移し、上位96を消す。
pub fn movd_xmm_gpr32<B: Backend>(b: &mut B, dst: Xmm, src: Gpr) -> Flow<B> {
    let v32 = read(b, src);
    let v = b.zext::<W32, W128>(v32);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVD xmm, m32 (mod=10 RBP+disp32)。32ビットを読んで上位96を消す。
pub fn movd_xmm_m32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.zext::<W32, W128>(v32);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVQ r64, xmm。XMM 下位64ビットを GPR に移す（REX.W）。
pub fn movq_r64_xmm<B: Backend>(b: &mut B, dst: Gpr, src: Xmm) -> Flow<B> {
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    write64(b, dst, v);
    Ok(())
}

/// MOVQ xmm, r64。GPR 64ビットを XMM 下位に移し、上位64を消す。
pub fn movq_xmm_r64<B: Backend>(b: &mut B, dst: Xmm, src: Gpr) -> Flow<B> {
    let v64 = read64(b, src);
    let v = b.zext::<W64, W128>(v64);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PUNPCKLBW xmm1, xmm2。下位8バイトずつを交互に挿す。
pub fn punpcklbw<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..8u32 {
        let sh_a = b.konst::<W128>((i * 8) as u128);
        let shifted_a = b.shr_l::<W128>(a, sh_a);
        let mask_ff = b.konst::<W128>(0xff);
        let byte_a = b.and::<W128>(shifted_a, mask_ff);
        let sh_b = b.konst::<W128>((i * 8) as u128);
        let shifted_c = b.shr_l::<W128>(c, sh_b);
        let mask_ff2 = b.konst::<W128>(0xff);
        let byte_c = b.and::<W128>(shifted_c, mask_ff2);
        let pos_a = b.konst::<W128>((i * 16) as u128);
        let part_a = b.shl::<W128>(byte_a, pos_a);
        let pos_c = b.konst::<W128>((i * 16 + 8) as u128);
        let part_c = b.shl::<W128>(byte_c, pos_c);
        acc = b.or::<W128>(acc, part_a);
        acc = b.or::<W128>(acc, part_c);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PUNPCKLWD xmm1, xmm2。下位4ワードずつを交互に挿す。
pub fn punpcklwd<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..4u32 {
        let sh_a = b.konst::<W128>((i * 16) as u128);
        let shifted_a = b.shr_l::<W128>(a, sh_a);
        let mask_ffff = b.konst::<W128>(0xffff);
        let word_a = b.and::<W128>(shifted_a, mask_ffff);
        let sh_c = b.konst::<W128>((i * 16) as u128);
        let shifted_c = b.shr_l::<W128>(c, sh_c);
        let mask_ffff2 = b.konst::<W128>(0xffff);
        let word_c = b.and::<W128>(shifted_c, mask_ffff2);
        let pos_a = b.konst::<W128>((i * 32) as u128);
        let part_a = b.shl::<W128>(word_a, pos_a);
        let pos_c = b.konst::<W128>((i * 32 + 16) as u128);
        let part_c = b.shl::<W128>(word_c, pos_c);
        acc = b.or::<W128>(acc, part_a);
        acc = b.or::<W128>(acc, part_c);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// PSHUFD xmm1, xmm2, imm8。32ビット単位で並べ替える。
pub fn pshufd<B: Backend>(b: &mut B, dst: Xmm, src: Xmm, imm: u8) -> Flow<B> {
    let v: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..4u32 {
        let sel = ((imm >> (i * 2)) & 3) as u128 * 32;
        let sh = b.konst::<W128>(sel);
        let shifted = b.shr_l::<W128>(v, sh);
        let mask_dw = b.konst::<W128>(0xffff_ffff);
        let dw = b.and::<W128>(shifted, mask_dw);
        let pos = b.konst::<W128>((i * 32) as u128);
        let part = b.shl::<W128>(dw, pos);
        acc = b.or::<W128>(acc, part);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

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

/// PUNPCKLQDQ xmm1, xmm2。下位64ビットずつを交互に挿す (dst_lo, src_lo).
pub fn punpcklqdq<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mask = b.konst::<W128>(0xffff_ffff_ffff_ffff);
    let lo_a = b.and::<W128>(a, mask);
    let lo_c = b.and::<W128>(c, mask);
    let pos = b.konst::<W128>(64);
    let hi = b.shl::<W128>(lo_c, pos);
    let v = b.or::<W128>(lo_a, hi);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVQ m64,xmm RIP (66 0F D6)。XMM 下位64を [RIP+disp] に格納する。
pub fn movq_m64_xmm_rip<B: Backend>(b: &mut B, src: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVQ [disp32],xmm (32ビット絶対番地、64ビットストア).
pub fn movq_m64_xmm_abs<B: Backend>(b: &mut B, src: Xmm, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVQ xmm,m64 RIP (F3 0F 7E)。[RIP+disp] の64ビットを XMM 下位に移し、上位64を消す。
pub fn movq_xmm_m64_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let v = b.zext::<W64, W128>(v64);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVQ xmm,[base+disp8] (F3 0F 7E /r mod=01)。64ビットを XMM 下位に移し、上位64を消す。
pub fn movq_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let v = b.zext::<W64, W128>(v64);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVHPS xmm,[base+disp8] (0F 16 /r mod=01)。64ビットを XMM 上位に移し、下位64は保持する。
pub fn movhps_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let lo_mask = b.konst::<W128>(0xFFFF_FFFF_FFFF_FFFFu128);
    let lo = b.and::<W128>(cur, lo_mask);
    let hi64 = b.zext::<W64, W128>(v64);
    let shift = b.konst::<W128>(64);
    let hi = b.shl::<W128>(hi64, shift);
    let v = b.or::<W128>(lo, hi);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVLPD xmm,[base] (66 0F 12 /r mod=00)。64ビットを XMM 下位に移し、上位64は保持する。
pub fn movlpd_xmm_m64_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo = b.zext::<W64, W128>(v64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVQ xmm,[disp32] (32ビット絶対番地、64ビットロード).
pub fn movq_xmm_m64_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let v = b.zext::<W64, W128>(v64);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// PUNPCKLDQ xmm1, xmm2。下位2ダブルワードずつを交互に挿す。
pub fn punpckldq<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let a: B::V<W128> = b.get(xmm_ref(dst));
    let c: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..2u32 {
        let sh_a = b.konst::<W128>((i * 32) as u128);
        let shifted_a = b.shr_l::<W128>(a, sh_a);
        let mask_dw = b.konst::<W128>(0xffff_ffff);
        let dw_a = b.and::<W128>(shifted_a, mask_dw);
        let sh_c = b.konst::<W128>((i * 32) as u128);
        let shifted_c = b.shr_l::<W128>(c, sh_c);
        let dw_c = b.and::<W128>(shifted_c, mask_dw);
        let pos_a = b.konst::<W128>((i * 64) as u128);
        let part_a = b.shl::<W128>(dw_a, pos_a);
        let pos_c = b.konst::<W128>((i * 64 + 32) as u128);
        let part_c = b.shl::<W128>(dw_c, pos_c);
        acc = b.or::<W128>(acc, part_a);
        acc = b.or::<W128>(acc, part_c);
    }
    b.set(xmm_ref(dst), acc);
    Ok(())
}

fn load128<B: Backend>(b: &mut B, addr: B::V<W64>) -> Result<B::V<W128>, B::Exit> {
    b.load::<W128>(addr, DATA_READ)
}

fn store128<B: Backend>(b: &mut B, addr: B::V<W64>, v: B::V<W128>) -> Result<(), B::Exit> {
    b.store::<W128>(addr, v, DATA_WRITE)
}

/// MOVUPS xmm, [base]。16バイト非整列読み出し。
pub fn movups_load_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base], xmm。16バイト非整列書き込み。
pub fn movups_store_memnd<B: Backend>(b: &mut B, src: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [base+disp8]。
pub fn movups_load_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base+disp8], xmm。
pub fn movups_store_mem8<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [base+disp32]。
pub fn movups_load_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base+disp32], xmm。
pub fn movups_store_mem32<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVAPS [base+disp32], xmm (0F 29 mod=10)。MOVUPS と等価のため意味論を共有する。
pub fn movaps_store_mem32<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [index*scale+disp32] (0F 10 SIB mod=00 base=101)。base は使わない。
pub fn movups_load_sibabs<B: Backend>(
    b: &mut B,
    dst: Xmm,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS xmm, [base+index*scale] (SIB mod=00)。
pub fn movups_load_sib<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base+index*scale], xmm (SIB mod=00)。
pub fn movups_store_sib<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [base+index*scale+disp8] (SIB mod=01)。
pub fn movups_load_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base+index*scale+disp8], xmm (SIB mod=01)。
pub fn movups_store_sibd<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [base+index*scale+disp32] (SIB mod=10)。
pub fn movups_load_sibd32<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [base+index*scale+disp32], xmm (SIB mod=10)。
pub fn movups_store_sibd32<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVUPS xmm, [RIP+disp32] (64ビット)。
pub fn movups_load_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = load128(b, addr)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [RIP+disp32], xmm (64ビット)。
pub fn movups_store_rip<B: Backend>(b: &mut B, src: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, addr, v)?;
    Ok(())
}

/// MOVSD 共通: 下位64を v64 で置き換え、上位64は保持する。
fn movsd_merge<B: Backend>(b: &mut B, dst: Xmm, v64: B::V<W64>) -> Flow<B> {
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo = b.zext::<W64, W128>(v64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVSD xmm,xmm (F2 0F 10/11 reg-direct)。下位64のみ転送し上位64は保持する。
pub fn movsd_xmm_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let s128: B::V<W128> = b.get(xmm_ref(src));
    let s64: B::V<W64> = b.trunc::<W128, W64>(s128);
    movsd_merge(b, dst, s64)
}

/// MOVSD xmm,m64 [base] (F2 0F 10 mod=00)。下位64のみ転送し上位64は保持する。
pub fn movsd_load_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base] (F2 0F 11 mod=00)。下位64のみ格納する。
pub fn movsd_store_memnd<B: Backend>(b: &mut B, src: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [base+disp8] (F2 0F 10 mod=01)。
pub fn movsd_load_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base+disp8] (F2 0F 11 mod=01)。
pub fn movsd_store_mem8<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [base+disp32] (F2 0F 10 mod=10)。
pub fn movsd_load_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base+disp32] (F2 0F 11 mod=10)。
pub fn movsd_store_mem32<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [base+index*scale] (F2 0F 10 SIB mod=00)。
pub fn movsd_load_sib<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base+index*scale] (F2 0F 11 SIB mod=00)。
pub fn movsd_store_sib<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [base+index*scale+disp8] (F2 0F 10 SIB mod=01)。
pub fn movsd_load_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base+index*scale+disp8] (F2 0F 11 SIB mod=01)。
pub fn movsd_store_sibd<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [index*scale+disp32] (F2 0F 10 SIB mod=00 base=101)。base は使わない。
pub fn movsd_load_sibabs<B: Backend>(
    b: &mut B,
    dst: Xmm,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD xmm,m64 [base+index*scale+disp32] (F2 0F 10 SIB mod=10)。
pub fn movsd_load_sibd32<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [base+index*scale+disp32] (F2 0F 11 SIB mod=10)。
pub fn movsd_store_sibd32<B: Backend>(
    b: &mut B,
    src: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,m64 [RIP+disp32] (F2 0F 10 RIP)。
pub fn movsd_load_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD m64,xmm [RIP+disp32] (F2 0F 11 RIP)。
pub fn movsd_store_rip<B: Backend>(b: &mut B, src: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVSD xmm,[disp32] (32ビット絶対番地)。
pub fn movsd_load_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    movsd_merge(b, dst, v64)
}

/// MOVSD [disp32],xmm (32ビット絶対番地)。
pub fn movsd_store_abs<B: Backend>(b: &mut B, src: Xmm, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVUPS xmm, [disp32] (32ビット絶対番地)。
pub fn movups_load_abs<B: Backend>(b: &mut B, dst: Xmm, addr: u32) -> Flow<B> {
    let a = b.konst::<W64>(addr as u64);
    let v = load128(b, a)?;
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVUPS [disp32], xmm (32ビット絶対番地)。
pub fn movups_store_abs<B: Backend>(b: &mut B, src: Xmm, addr: u32) -> Flow<B> {
    let a = b.konst::<W64>(addr as u64);
    let v: B::V<W128> = b.get(xmm_ref(src));
    store128(b, a, v)?;
    Ok(())
}

/// MOVUPS xmm1, xmm2。レジスタ間転送。
pub fn movups_xmm_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    let v: B::V<W128> = b.get(xmm_ref(src));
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

/// CVTSI2SD xmm, r64 (F2 REX.W 0F 2A /r reg-direct)。64ビット整数を倍精度に変換し
/// XMM 下位64に置く。上位64は保持する。丸めは最近接偶数 (rm=0) とする。
pub fn cvtsi2sd_r64<B: Backend>(b: &mut B, dst: Xmm, src: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let v64: B::V<W64> = read64(b, src);
    let f: B::V<F64> = b.fcvt_from_s64(v64, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m32 [base+disp8] (F2 0F 2A /r mod=01)。32ビット整数を倍精度に変換し
/// XMM 下位64に置く。上位64は保持する。丸めは最近接偶数 (rm=0) とする。
pub fn cvtsi2sd_xmm_m32_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = eff_addr(b, base, disp);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s32(v32, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m64 [base+disp8] (F2 REX.W 0F 2A /r mod=01)。
pub fn cvtsi2sd_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = eff_addr(b, base, disp);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s64(v64, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m32 [base+index*scale+disp8] (F2 0F 2A SIB mod=01)。
pub fn cvtsi2sd_xmm_m32_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s32(v32, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m64 [base+index*scale+disp8] (F2 REX.W 0F 2A SIB mod=01)。
pub fn cvtsi2sd_xmm_m64_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s64(v64, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m32 [base] (F2 0F 2A SIB mod=00, no_index)。
pub fn cvtsi2sd_xmm_m32_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = read64(b, base);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s32(v32, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m64 [base] (F2 REX.W 0F 2A SIB mod=00, no_index)。
pub fn cvtsi2sd_xmm_m64_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = read64(b, base);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s64(v64, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m32 [base+index*scale] (F2 0F 2A SIB mod=00)。
pub fn cvtsi2sd_xmm_m32_sib<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s32(v32, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// CVTSI2SD xmm, m64 [base+index*scale] (F2 REX.W 0F 2A SIB mod=00)。
pub fn cvtsi2sd_xmm_m64_sib<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let f: B::V<F64> = b.fcvt_from_s64(v64, 0);
    let cur: B::V<W128> = b.get(xmm_ref(dst));
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(cur, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let lo64: B::V<W64> = b.trunc::<F64, W64>(f);
    let lo = b.zext::<W64, W128>(lo64);
    let v = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// ADDSD xmm1, xmm2 (F2 0F 58 /r reg-direct)。下位64の倍精度加算。上位64は dst のまま。
pub fn addsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 [base+disp32] (F2 0F 58 mod=10)。上位64は dst のまま。
pub fn addsd_xmm_m64_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr32(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 [base] (F2 0F 58 mod=00)。[base] の倍精度を下位64に加える。上位64は dst のまま。
pub fn addsd_xmm_m64_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 [base+index*scale] (F2 0F 58 SIB mod=00)。
pub fn addsd_xmm_m64_sib<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 [base+disp8] (F2 0F 58 SIB mod=01, no_index)。seq 0x499253 対応。
pub fn addsd_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 [base+index*scale+disp8] (F2 0F 58 SIB mod=01)。
pub fn addsd_xmm_m64_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fadd(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,m64 RIP (F2 0F 58)。[RIP+disp] の倍精度を下位64に加える。上位64は dst のまま。
pub fn addsd_xmm_m64_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fadd(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// ADDSD xmm,[disp32] (32ビット絶対番地、倍精度ロード加算).
pub fn addsd_xmm_m64_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = b.konst::<W64>(addr32 as u64);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fadd(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,m64 RIP (F2 0F 5C)。[RIP+disp] の倍精度を下位64から引く。上位64は dst のまま。
pub fn subsd_xmm_m64_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fsub(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,m64 [base+disp8] (F2 0F 5C SIB mod=01, no_index)。上位64は dst のまま。
pub fn subsd_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fsub(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,m64 [base+index*scale+disp8] (F2 0F 5C SIB mod=01)。上位64は dst のまま。
pub fn subsd_xmm_m64_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fsub(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,m64 [base+index*scale+disp32] (F2 0F 5C SIB mod=10)。ntpd 0x42c207 対応。
pub fn subsd_xmm_m64_sibd32<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fsub(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,m64 [base+disp32] (F2 0F 5C mod=10)。上位64は dst のまま。
pub fn subsd_xmm_m64_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = eff_addr32(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fsub(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm,[disp32] (32ビット絶対番地)。下位64の倍精度減算。上位64は dst のまま。
pub fn subsd_xmm_m64_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = b.konst::<W64>(addr32 as u64);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fsub(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SUBSD xmm1, xmm2 (F2 0F 5C /r reg-direct)。下位64の倍精度減算。上位64は dst のまま。
pub fn subsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fsub(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// CVTSS2SD xmm,m32 (F3 0F 5A mod=00)。[base] の単精度を倍精度にして dst の下位64へ書く。上位64は dst のまま。
pub fn cvtss2sd_xmm_m32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::{F32, F64};
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let addr = read64(b, base);
    let m32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let s: B::V<F32> = b.trunc::<W32, F32>(m32);
    let d: B::V<F64> = b.fcvt_ff(s, 0);
    let d64: B::V<W64> = b.trunc::<F64, W64>(d);
    let lo = b.zext::<W64, W128>(d64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// CVTSD2SS xmm,m64 (F2 0F 5A mod=00)。[base] の倍精度を単精度にして dst の下位32へ書く。上位96は dst のまま。
pub fn cvtsd2ss_xmm_m64<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::{F32, F64};
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let s: B::V<F32> = b.fcvt_ff(c, 0);
    let s32: B::V<W32> = b.trunc::<F32, W32>(s);
    let lo = b.zext::<W32, W128>(s32);
    let keep = b.konst::<W128>(!0xFFFF_FFFFu128);
    let hi = b.and::<W128>(a128, keep);
    let res = b.or::<W128>(hi, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// CVTSD2SS xmm,xmm (F2 0F 5A /r)。src の下位64の倍精度を単精度にして dst の下位32へ書く。上位96は dst のまま。
pub fn cvtsd2ss_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::{F32, F64};
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let s: B::V<F32> = b.fcvt_ff(c, 0);
    let s32: B::V<W32> = b.trunc::<F32, W32>(s);
    let lo = b.zext::<W32, W128>(s32);
    let keep = b.konst::<W128>(!0xFFFF_FFFFu128);
    let hi = b.and::<W128>(a128, keep);
    let res = b.or::<W128>(hi, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// CVTSS2SD xmm,xmm (F3 0F 5A /r)。src の下位32の単精度を倍精度にして dst の下位64へ書く。上位64は dst のまま。
pub fn cvtss2sd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::{F32, F64};
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let clo32: B::V<W32> = b.trunc::<W128, W32>(c128);
    let c: B::V<F32> = b.trunc::<W32, F32>(clo32);
    let d: B::V<F64> = b.fcvt_ff(c, 0);
    let d64: B::V<W64> = b.trunc::<F64, W64>(d);
    let lo = b.zext::<W64, W128>(d64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// SQRTSD xmm,xmm (F2 0F 51 /r)。src の下位64の平方根を dst の下位64へ書く。上位64は dst のまま。
pub fn sqrtsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fsqrt(c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm1, xmm2 (F2 0F 59 /r reg-direct)。下位64の倍精度乗算。上位64は dst のまま。
pub fn mulsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fmul(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MINSD xmm,xmm (F2 0F 5D /r)。下位64の小さい方を dst に置く。上位64は dst のまま。ping 0x42e6d9 対応。
pub fn minsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fmin(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// DIVSD xmm,xmm (F2 0F 5E /r)。src の下位64で dst の下位64を割る。上位64は dst のまま。dd 0x492911 対応。
pub fn divsd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fdiv(a, c);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// DIVSD xmm,m64 RIP (F2 0F 5E)。[RIP+disp] の倍精度で下位64を割る。上位64は dst のまま。dd 0x4928e8 対応。
pub fn divsd_xmm_m64_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fdiv(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// DIVSD xmm,[disp32] (32ビット絶対番地、倍精度ロード除算).
pub fn divsd_xmm_m64_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = b.konst::<W64>(addr32 as u64);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fdiv(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 RIP (F2 0F 59)。[RIP+disp] の倍精度を下位64に掛ける。上位64は dst のまま。
pub fn mulsd_xmm_m64_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,[disp32] (32ビット絶対番地、倍精度ロード乗算).
pub fn mulsd_xmm_m64_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = b.konst::<W64>(addr32 as u64);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 [base+disp32] (F2 0F 59 mod=10)。上位64は dst のまま。
pub fn mulsd_xmm_m64_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr32(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 [base] (F2 0F 59 SIB mod=00、index なし)。上位64は dst のまま。
pub fn mulsd_xmm_m64_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 [base+index*scale] (F2 0F 59 SIB mod=00)。
pub fn mulsd_xmm_m64_sib<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 [base+disp8] (F2 0F 59 SIB mod=01, no_index)。seq 0x49924a 対応。
pub fn mulsd_xmm_m64_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// MULSD xmm,m64 [base+index*scale+disp8] (F2 0F 59 SIB mod=01)。
pub fn mulsd_xmm_m64_sibd<B: Backend>(
    b: &mut B,
    dst: Xmm,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let m: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fmul(a, m);
    let vlo64: B::V<W64> = b.trunc::<F64, W64>(v);
    let lo = b.zext::<W64, W128>(vlo64);
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(a128, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    let res = b.or::<W128>(hi_back, lo);
    b.set(xmm_ref(dst), res);
    Ok(())
}

/// COMISD xmm1, xmm2 (66 0F 2F /r reg-direct)。下位64の倍精度を比較し ZF/PF/CF を立てる。
/// OF/SF/AF は 0 にする。順序なし (NaN) では ZF=PF=CF=1。
pub fn comisd_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    // B 同士の論理演算はないため、0/1 に整数化して組み立てる。
    let aa = b.feq(a, a);
    let aa1 = b.select::<W32>(aa, one32, zero32);
    let cc = b.feq(c, c);
    let cc1 = b.select::<W32>(cc, one32, zero32);
    let both = b.and::<W32>(aa1, cc1);
    let u1 = b.xor::<W32>(both, one32);
    let eq = b.feq(a, c);
    let e1 = b.select::<W32>(eq, one32, zero32);
    let lt = b.flt(a, c);
    let l1 = b.select::<W32>(lt, one32, zero32);
    // ZF = unordered OR eq、PF = unordered、CF = unordered OR lt.
    let zf = b.or::<W32>(u1, e1);
    let cf = b.or::<W32>(u1, l1);
    let six = b.konst::<W32>(6);
    let two = b.konst::<W32>(2);
    let zf_sh = b.shl::<W32>(zf, six);
    let pf_sh = b.shl::<W32>(u1, two);
    let f: B::V<W32> = b.get(eflags_ref());
    let clear = b.konst::<W32>(!(0x800 | 0x80 | 0x10 | 0x40 | 0x4 | 0x1));
    let cleared = b.and::<W32>(f, clear);
    let v1 = b.or::<W32>(cleared, zf_sh);
    let v2 = b.or::<W32>(v1, pf_sh);
    let v3 = b.or::<W32>(v2, cf);
    b.set(eflags_ref(), v3);
    Ok(())
}

/// UCOMISD xmm,m64 [base] (66 0F 2E mod=00)。非順序時は ZF=PF=CF=1.
pub fn ucomisd_xmm_memnd<B: Backend>(b: &mut B, dst: Xmm, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let aa = b.feq(a, a);
    let aa1 = b.select::<W32>(aa, one32, zero32);
    let cc = b.feq(c, c);
    let cc1 = b.select::<W32>(cc, one32, zero32);
    let both = b.and::<W32>(aa1, cc1);
    let u1 = b.xor::<W32>(both, one32);
    let eq = b.feq(a, c);
    let e1 = b.select::<W32>(eq, one32, zero32);
    let lt = b.flt(a, c);
    let l1 = b.select::<W32>(lt, one32, zero32);
    let zf = b.or::<W32>(u1, e1);
    let cf = b.or::<W32>(u1, l1);
    let six = b.konst::<W32>(6);
    let two = b.konst::<W32>(2);
    let zf_sh = b.shl::<W32>(zf, six);
    let pf_sh = b.shl::<W32>(u1, two);
    let f: B::V<W32> = b.get(eflags_ref());
    let clear = b.konst::<W32>(!(0x800 | 0x80 | 0x10 | 0x40 | 0x4 | 0x1));
    let cleared = b.and::<W32>(f, clear);
    let v1 = b.or::<W32>(cleared, zf_sh);
    let v2 = b.or::<W32>(v1, pf_sh);
    let v3 = b.or::<W32>(v2, cf);
    b.set(eflags_ref(), v3);
    Ok(())
}

/// UCOMISD xmm,m64 [base+disp8] (66 0F 2E mod=01)。
pub fn ucomisd_xmm_mem8<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let aa = b.feq(a, a);
    let aa1 = b.select::<W32>(aa, one32, zero32);
    let cc = b.feq(c, c);
    let cc1 = b.select::<W32>(cc, one32, zero32);
    let both = b.and::<W32>(aa1, cc1);
    let u1 = b.xor::<W32>(both, one32);
    let eq = b.feq(a, c);
    let e1 = b.select::<W32>(eq, one32, zero32);
    let lt = b.flt(a, c);
    let l1 = b.select::<W32>(lt, one32, zero32);
    let zf = b.or::<W32>(u1, e1);
    let cf = b.or::<W32>(u1, l1);
    let six = b.konst::<W32>(6);
    let two = b.konst::<W32>(2);
    let zf_sh = b.shl::<W32>(zf, six);
    let pf_sh = b.shl::<W32>(u1, two);
    let f: B::V<W32> = b.get(eflags_ref());
    let clear = b.konst::<W32>(!(0x800 | 0x80 | 0x10 | 0x40 | 0x4 | 0x1));
    let cleared = b.and::<W32>(f, clear);
    let v1 = b.or::<W32>(cleared, zf_sh);
    let v2 = b.or::<W32>(v1, pf_sh);
    let v3 = b.or::<W32>(v2, cf);
    b.set(eflags_ref(), v3);
    Ok(())
}

/// UCOMISD xmm,m64 [base+disp32] (66 0F 2E mod=10)。
pub fn ucomisd_xmm_mem32<B: Backend>(b: &mut B, dst: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let addr = eff_addr32(b, base, disp);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let aa = b.feq(a, a);
    let aa1 = b.select::<W32>(aa, one32, zero32);
    let cc = b.feq(c, c);
    let cc1 = b.select::<W32>(cc, one32, zero32);
    let both = b.and::<W32>(aa1, cc1);
    let u1 = b.xor::<W32>(both, one32);
    let eq = b.feq(a, c);
    let e1 = b.select::<W32>(eq, one32, zero32);
    let lt = b.flt(a, c);
    let l1 = b.select::<W32>(lt, one32, zero32);
    let zf = b.or::<W32>(u1, e1);
    let cf = b.or::<W32>(u1, l1);
    let six = b.konst::<W32>(6);
    let two = b.konst::<W32>(2);
    let zf_sh = b.shl::<W32>(zf, six);
    let pf_sh = b.shl::<W32>(u1, two);
    let f: B::V<W32> = b.get(eflags_ref());
    let clear = b.konst::<W32>(!(0x800 | 0x80 | 0x10 | 0x40 | 0x4 | 0x1));
    let cleared = b.and::<W32>(f, clear);
    let v1 = b.or::<W32>(cleared, zf_sh);
    let v2 = b.or::<W32>(v1, pf_sh);
    let v3 = b.or::<W32>(v2, cf);
    b.set(eflags_ref(), v3);
    Ok(())
}

/// UCOMISD xmm,m64 [RIP+disp32] (66 0F 2E mod=00 rm=101)。
pub fn ucomisd_xmm_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::F64;
    let a128: B::V<W128> = b.get(xmm_ref(dst));
    let alo64: B::V<W64> = b.trunc::<W128, W64>(a128);
    let a: B::V<F64> = b.trunc::<W64, F64>(alo64);
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let aa = b.feq(a, a);
    let aa1 = b.select::<W32>(aa, one32, zero32);
    let cc = b.feq(c, c);
    let cc1 = b.select::<W32>(cc, one32, zero32);
    let both = b.and::<W32>(aa1, cc1);
    let u1 = b.xor::<W32>(both, one32);
    let eq = b.feq(a, c);
    let e1 = b.select::<W32>(eq, one32, zero32);
    let lt = b.flt(a, c);
    let l1 = b.select::<W32>(lt, one32, zero32);
    let zf = b.or::<W32>(u1, e1);
    let cf = b.or::<W32>(u1, l1);
    let six = b.konst::<W32>(6);
    let two = b.konst::<W32>(2);
    let zf_sh = b.shl::<W32>(zf, six);
    let pf_sh = b.shl::<W32>(u1, two);
    let f: B::V<W32> = b.get(eflags_ref());
    let clear = b.konst::<W32>(!(0x800 | 0x80 | 0x10 | 0x40 | 0x4 | 0x1));
    let cleared = b.and::<W32>(f, clear);
    let v1 = b.or::<W32>(cleared, zf_sh);
    let v2 = b.or::<W32>(v1, pf_sh);
    let v3 = b.or::<W32>(v2, cf);
    b.set(eflags_ref(), v3);
    Ok(())
}

/// CVTTSD2SI r64, m64 [base] (F2 REX.W 0F 2C /r SIB mod=00、index なし)。切り捨て変換。
pub fn cvttsd2si_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fcvt_s64(c, 1);
    write64(b, dst, v);
    Ok(())
}

/// CVTTSD2SI r32, m64 [base]。32ビット結果は上位を clear_hi が消す。
pub fn cvttsd2si_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = read64(b, base);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fcvt_s32(c, 1);
    write(b, dst, v);
    Ok(())
}

/// CVTTSD2SI r64, m64 [base+index*scale]。
pub fn cvttsd2si_r64_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fcvt_s64(c, 1);
    write64(b, dst, v);
    Ok(())
}

/// CVTTSD2SI r32, m64 [base+index*scale]。
pub fn cvttsd2si_r32_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::F64;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let m64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let c: B::V<F64> = b.trunc::<W64, F64>(m64);
    let v = b.fcvt_s32(c, 1);
    write(b, dst, v);
    Ok(())
}

/// CVTTSD2SI r64, xmm (F2 REX.W 0F 2C /r reg-direct)。倍精度を64ビット整数に切り捨て変換。
pub fn cvttsd2si_r64<B: Backend>(b: &mut B, dst: Gpr, src: Xmm) -> Flow<B> {
    use polyisa_sem::F64;
    let c128: B::V<W128> = b.get(xmm_ref(src));
    let clo64: B::V<W64> = b.trunc::<W128, W64>(c128);
    let c: B::V<F64> = b.trunc::<W64, F64>(clo64);
    let v = b.fcvt_s64(c, 1);
    write64(b, dst, v);
    Ok(())
}

/// PSHUFLW xmm1, xmm2, imm8 (F2 0F 70 /r ib)。下位 4 ワードを imm8 の 2bit 選択子で
/// 並べ替え、上位 64 ビットは src のまま移す。
pub fn pshuflw_xmm<B: Backend>(b: &mut B, dst: Xmm, src: Xmm, imm: u8) -> Flow<B> {
    let v: B::V<W128> = b.get(xmm_ref(src));
    let mut acc: B::V<W128> = b.konst::<W128>(0);
    for i in 0..4u32 {
        let sel = ((imm >> (i * 2)) & 3) as u128 * 16;
        let sh = b.konst::<W128>(sel);
        let shifted = b.shr_l::<W128>(v, sh);
        let mask_w = b.konst::<W128>(0xFFFF);
        let w = b.and::<W128>(shifted, mask_w);
        let pos = b.konst::<W128>((i * 16) as u128);
        let part = b.shl::<W128>(w, pos);
        acc = b.or::<W128>(acc, part);
    }
    // 上位 64 ビットは src のまま。
    let hi_shift = b.konst::<W128>(64);
    let hi = b.shr_l::<W128>(v, hi_shift);
    let hi_back = b.shl::<W128>(hi, hi_shift);
    acc = b.or::<W128>(acc, hi_back);
    b.set(xmm_ref(dst), acc);
    Ok(())
}

/// MOVQ [base],xmm (66 0F D6 /r mod=00)。XMM 下位64を書く。
pub fn movq_m64_xmm_memnd<B: Backend>(b: &mut B, src: Xmm, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVQ [base+disp8],xmm (66 0F D6 /r mod=01)。
pub fn movq_m64_xmm_mem8<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVQ [base+disp32],xmm (66 0F D6 /r mod=10)。
pub fn movq_m64_xmm_mem32<B: Backend>(b: &mut B, src: Xmm, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v128: B::V<W128> = b.get(xmm_ref(src));
    let v: B::V<W64> = b.trunc::<W128, W64>(v128);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVD xmm, m32 [RIP+disp32] (66 0F 6E /r mod=00)。32ビットを読んで上位96を消す。
pub fn movd_xmm_rip<B: Backend>(b: &mut B, dst: Xmm, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.zext::<W32, W128>(v32);
    b.set(xmm_ref(dst), v);
    Ok(())
}

/// MOVD xmm, m32 [disp32] abs (32ビット)。
pub fn movd_xmm_abs<B: Backend>(b: &mut B, dst: Xmm, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.zext::<W32, W128>(v32);
    b.set(xmm_ref(dst), v);
    Ok(())
}
