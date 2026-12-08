// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE2 スカラ浮動小数点転送および型変換命令の意味論である。

use polyisa_sem::{Backend, Flow, W32, W64, W128};

use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, Xmm, eff_addr, eff_addr32, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write, write64, xmm_ref,
};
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
