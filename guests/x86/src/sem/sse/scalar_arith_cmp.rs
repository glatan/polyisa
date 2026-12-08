// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE2 スカラ浮動小数点算術および比較命令の意味論である。

use polyisa_sem::{Backend, Flow, W32, W64, W128};

use super::super::state::{
    DATA_READ, Gpr, Xmm, eff_addr, eff_addr32, eflags_ref, read64, sib_addr_scaled, xmm_ref,
};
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
