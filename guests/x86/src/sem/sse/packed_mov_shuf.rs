// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE パック転送・シャッフル命令の意味論である。

use polyisa_sem::{Backend, Flow, W32, W64, W128};

use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, Xmm, eff_addr, eff_addr32, read, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write64, xmm_ref,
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

pub(super) fn load128<B: Backend>(b: &mut B, addr: B::V<W64>) -> Result<B::V<W128>, B::Exit> {
    b.load::<W128>(addr, DATA_READ)
}

pub(super) fn store128<B: Backend>(
    b: &mut B,
    addr: B::V<W64>,
    v: B::V<W128>,
) -> Result<(), B::Exit> {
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
