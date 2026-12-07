// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 乗算・除算命令（MUL・IMUL・DIV・IDIV）の意味論である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64, W128};

use super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write, write16, write64,
};

/// MUL EAX, ECX。符号なし積の下位32ビットを EAX、上位を EDX に置く。
/// EFLAGS 更新は本格実装で足す。
pub fn mul_rm32<B: Backend>(b: &mut B, rm: Gpr) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = read(b, rm);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// MUL RAX, r/m64 (REX.W F7 /4)。符号なし積の128ビットを RDX:RAX に置く。
pub fn mul_rm64<B: Backend>(b: &mut B, rm: Gpr) -> Flow<B> {
    let x = read64(b, Gpr(0));
    let y = read64(b, rm);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// MUL EAX, [base] (F7 /4 mod=00、32ビット)。SIB の index 欠落経路からも使う。
pub fn mul_rm32_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, Gpr(0));
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// MUL RAX, [base] (F7 /4 mod=00、REX.W)。
pub fn mul_rm64_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, Gpr(0));
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// MUL EAX, [base+index*scale] (F7 /4 SIB mod=00、32ビット)。i386 musl の mull (%esp)。
pub fn mul_rm32_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, Gpr(0));
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// MUL RAX, [base+index*scale] (F7 /4 SIB mod=00、REX.W)。
pub fn mul_rm64_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, Gpr(0));
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// MUL EAX, [disp32] (F7 25、i386 直接番地)。符号なし積の64ビットを EDX:EAX に置く。
/// i386 makemime 0x8103307 対応。
pub fn mul_rm32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, Gpr(0));
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// MUL EAX, [RIP+disp32] (F7 25、64ビット)。
pub fn mul_rm32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, Gpr(0));
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// MUL RAX, [RIP+disp32] (F7 25、REX.W)。符号なし積の128ビットを RDX:RAX に置く。
pub fn mul_rm64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, Gpr(0));
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// IMUL EAX, r/m32 (F7 /5)。符号付き積の64ビットを EDX:EAX に置く。
pub fn imul_rm32<B: Backend>(b: &mut B, rm: Gpr) -> Flow<B> {
    let y = read(b, rm);
    imul_rm32_v(b, y)
}

/// EAX に値を掛ける IMUL の共有部。EDX:EAX に64ビット積を置く。
fn imul_rm32_v<B: Backend>(b: &mut B, y: B::V<W32>) -> Flow<B> {
    let x = read(b, Gpr(0));
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p = b.mul::<W64>(x64, y64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    write(b, Gpr(0), lo32);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    write(b, Gpr(2), hi32);
    Ok(())
}

/// IMUL EAX, [base+disp8] (F7 /5 mod=01)。i386 musl。
pub fn imul_rm32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    imul_rm32_v(b, y)
}

/// IMUL EAX, [base+index*scale+disp8] (F7 /5 SIB mod=01)。i386 musl。
pub fn imul_rm32_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    imul_rm32_v(b, y)
}

/// IMUL RAX, [base+disp8] (REX.W F7 /5 mod=01)。
pub fn imul_rm64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    imul_rm64_v(b, y)
}

/// IMUL RAX, [base+index*scale+disp8] (REX.W F7 /5 SIB mod=01)。
pub fn imul_rm64_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    imul_rm64_v(b, y)
}

/// RAX に値を掛ける IMUL の共有部。RDX:RAX に128ビット積を置く。
fn imul_rm64_v<B: Backend>(b: &mut B, y: B::V<W64>) -> Flow<B> {
    let x = read64(b, Gpr(0));
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// IMUL RAX, r/m64 (REX.W F7 /5)。符号付き積の128ビットを RDX:RAX に置く。
pub fn imul_rm64<B: Backend>(b: &mut B, rm: Gpr) -> Flow<B> {
    let x = read64(b, Gpr(0));
    let y = read64(b, rm);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p = b.mul::<W128>(x128, y128);
    let lo64: B::V<W64> = b.trunc::<W128, W64>(p);
    write64(b, Gpr(0), lo64);
    let shift = b.konst::<W128>(64);
    let hi128 = b.shr_l::<W128>(p, shift);
    let hi64: B::V<W64> = b.trunc::<W128, W64>(hi128);
    write64(b, Gpr(2), hi64);
    Ok(())
}

/// DIV r/m8 (F6 /6)。AX を符号なしで割り、商を AL、剰余を AH に置く。上位は残す。
/// 0 除算と商あふれは実機の #DE に相当する DivZero で退出する。フラグは変えない。
pub fn div_rm8<B: Backend>(b: &mut B, eip: u32, rm: Gpr) -> Flow<B> {
    use polyisa_sem::{W8, W16};
    let ax = read16(b, Gpr(0));
    let src = read(b, rm);
    let src8: B::V<W8> = b.trunc::<W32, W8>(src);
    let dvd = b.zext::<W16, W64>(ax);
    let dvs = b.zext::<W8, W64>(src8);
    let zero = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let eight = b.konst::<W64>(8);
    let qhi = b.shr_l::<W64>(q64, eight);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let rem = b.shl::<W64>(r64, eight);
    let low = b.or::<W64>(rem, q64);
    let v16: B::V<W16> = b.trunc::<W64, W16>(low);
    write16(b, Gpr(0), v16);
    Ok(())
}

/// DIV EAX, ECX。EDX:EAX を符号なし除算し、商を EAX、剰余を EDX に置く。
/// 0 除算と商あふれは実機の #DE に相当する DivZero で退出する。
pub fn div_rm32<B: Backend>(b: &mut B, eip: u32, rm: Gpr) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let y = read(b, rm);
    let hi64 = b.zext::<W32, W64>(hi);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, shift);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let dvs = b.zext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let qhi = b.shr_l::<W64>(q64, shift);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// DIV EAX, m32 [base+disp8] (F7 /6 mod=01)。EDX:EAX を符号なし除算する。
pub fn div_rm32_mem8<B: Backend>(b: &mut B, eip: u32, base: Gpr, disp: i8) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let hi64 = b.zext::<W32, W64>(hi);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, shift);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let dvs = b.zext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let qhi = b.shr_l::<W64>(q64, shift);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// DIV EAX, m32 [base] (F7 /6 SIB mod=00, no_index)。EDX:EAX を符号なし除算する。
pub fn div_rm32_memnd<B: Backend>(b: &mut B, eip: u32, base: Gpr) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let hi64 = b.zext::<W32, W64>(hi);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, shift);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let dvs = b.zext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let qhi = b.shr_l::<W64>(q64, shift);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// DIV EAX, m32 [base+index*scale] (F7 /6 SIB mod=00)。xxd 0x473876 対応。
pub fn div_rm32_sib<B: Backend>(b: &mut B, eip: u32, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let hi64 = b.zext::<W32, W64>(hi);
    let sh = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, sh);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let dvs = b.zext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let qhi = b.shr_l::<W64>(q64, sh);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// DIV EAX, m32 [base+index*scale+disp8] (F7 /6 SIB mod=01)。EDX:EAX を符号なし除算する。
pub fn div_rm32_sibd<B: Backend>(
    b: &mut B,
    eip: u32,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let hi64 = b.zext::<W32, W64>(hi);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, shift);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let dvs = b.zext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, dvs, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.udiv::<W64>(dvd, dvs);
    let r64 = b.urem::<W64>(dvd, dvs);
    let qhi = b.shr_l::<W64>(q64, shift);
    let over = b.cmp::<W64>(Cmp::Ne, qhi, zero64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// IDIV EAX, ECX。EDX:EAX を符号付き除算し、商を EAX、剰余を EDX に置く。
/// 0 除算と INT_MIN/(-1) の商あふれは DivZero で退出する。
/// DIV r/m64 (REX.W + F7 /6)。RDX:RAX を符号なし除算し、商を RAX、剰余を RDX に置く。
pub fn div_rm64<B: Backend>(b: &mut B, eip: u32, rm: Gpr) -> Flow<B> {
    let lo = read64(b, Gpr(0));
    let hi = read64(b, Gpr(2));
    let y = read64(b, rm);
    let hi128 = b.zext::<W64, W128>(hi);
    let shift = b.konst::<W128>(64);
    let hi_sh = b.shl::<W128>(hi128, shift);
    let lo128 = b.zext::<W64, W128>(lo);
    let dvd = b.or::<W128>(hi_sh, lo128);
    let dvs = b.zext::<W64, W128>(y);
    let zero128 = b.konst::<W128>(0);
    let is_zero = b.cmp::<W128>(Cmp::Eq, dvs, zero128);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q = b.udiv::<W128>(dvd, dvs);
    let r = b.urem::<W128>(dvd, dvs);
    let n64 = b.konst::<W128>(64);
    let qhi = b.shr_l::<W128>(q, n64);
    let over = b.cmp::<W128>(Cmp::Ne, qhi, zero128);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let q64: B::V<W64> = b.trunc::<W128, W64>(q);
    let r64: B::V<W64> = b.trunc::<W128, W64>(r);
    write64(b, Gpr(0), q64);
    write64(b, Gpr(2), r64);
    Ok(())
}

pub fn idiv_rm32<B: Backend>(b: &mut B, eip: u32, rm: Gpr) -> Flow<B> {
    let lo = read(b, Gpr(0));
    let hi = read(b, Gpr(2));
    let y = read(b, rm);
    let hi64 = b.sext::<W32, W64>(hi);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi64, shift);
    let lo64 = b.zext::<W32, W64>(lo);
    let dvd = b.or::<W64>(hi_sh, lo64);
    let y64 = b.sext::<W32, W64>(y);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y64, zero64);
    b.if_then(is_zero, |b| Err(div0(b, eip)))?;
    let q64 = b.sdiv::<W64>(dvd, y64);
    // 商が 32 ビット符号付きに収まらなければ #DE と同じ扱いにする。
    // INT32_MIN / -1（商 +2^31）などがここに当たる。
    let q32x: B::V<W32> = b.trunc::<W64, W32>(q64);
    let qfull = b.sext::<W32, W64>(q32x);
    let over = b.cmp::<W64>(Cmp::Ne, qfull, q64);
    b.if_then(over, |b| Err(div0(b, eip)))?;
    let r64 = b.srem::<W64>(dvd, y64);
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    write(b, Gpr(0), q32);
    write(b, Gpr(2), r32);
    Ok(())
}

/// 実機の #DE（0 除算・商あふれ）に相当する退出。
pub(crate) fn div0<B: Backend>(b: &mut B, eip: u32) -> B::Exit {
    b.raise(GuestException {
        kind: ExceptionKind::DivZero,
        code: 0,
        addr: Some(eip as u64),
        in_delay_slot: false,
    })
}

/// IMUL r32, r/m32, imm32。符号付き積の下位32ビットを dst に置く。
pub fn imul_r32_imm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, src);
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, m32, imm32 SIB+disp8 (no_index)。積の下位32ビットを dst に置く。
pub fn imul_r32_imm_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, [base], imm32 (69 /r SIB mod=00、index なし)。積の下位32ビットを dst に置く。
pub fn imul_r32_imm_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [base], imm32 (69 /r SIB mod=00、index なし, REX.W)。imm32 は符号拡張する。dd 0x4067c3 対応。
pub fn imul_r64_imm_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [base+index*scale], imm32 (69 /r SIB mod=00)。
pub fn imul_r32_imm_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [base+index*scale], imm32 (69 /r SIB mod=00, REX.W)。imm32 は符号拡張する。
pub fn imul_r64_imm_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [base+disp8], imm32 (69 /r mod=01)。積の下位32ビットを dst に置く。ifplugd 0x4264b0 対応。
pub fn imul_r32_imm_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [base+disp8], imm32 (REX.W)。imm32 は符号拡張する。
pub fn imul_r64_imm_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r64, m64, imm32 SIB+disp8 (no_index, REX.W)。imm32 は符号拡張する。mktemp 0x4d85cf 対応。
pub fn imul_r64_imm_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r64, r/m64, imm32 (REX.W)。imm32 は符号拡張する。
pub fn imul_r64_imm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, src);
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32, imm32 RIP (69 /r id)。積の下位32ビットを dst に置く。フラグは変えない。
pub fn imul_r32_imm_rip<B: Backend>(
    b: &mut B,
    dst: Gpr,
    next_rip: u64,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64, imm32 RIP (REX.W + 69 /r id)。imm32 は符号拡張する。フラグは変えない。
pub fn imul_r64_imm_rip<B: Backend>(
    b: &mut B,
    dst: Gpr,
    next_rip: u64,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [disp32], imm32 (32ビット絶対番地)。フラグは変えない。
pub fn imul_r32_imm_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, m32, imm8 RIP (6B /r ib)。m32 と imm8 (符号拡張) の符号付き積の下位32ビットを dst に置く。
pub fn imul_r32_imm8_rip<B: Backend>(
    b: &mut B,
    dst: Gpr,
    next_rip: u64,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL [disp32], imm8 (32ビット絶対番地、m32 を読む).
pub fn imul_r32_imm8_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64, imm8 RIP (REX.W + 6B /r ib)。m64 と imm8 (符号拡張) の符号付き積の下位64ビットを dst に置く。
pub fn imul_r64_imm8_rip<B: Backend>(
    b: &mut B,
    dst: Gpr,
    next_rip: u64,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, r/m32 (0F AF /r reg-direct)。符号付き積の下位32ビット。
pub fn imul_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, r/m64 (0F AF /r reg-direct, REX.W)。
pub fn imul_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 [base] (0F AF mod=00)。
pub fn imul_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 [base] (0F AF mod=00, REX.W)。
pub fn imul_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 [base+disp8] (0F AF mod=01)。
pub fn imul_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 [base+disp8] (0F AF mod=01, REX.W)。
pub fn imul_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 SIB+disp8 (no_index)。hexdump 0x5c8ca2 対応。
pub fn imul_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 SIB+disp8 (no_index, REX.W)。
pub fn imul_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 [base+index*scale+disp8] (0F AF SIB mod=01)。
pub fn imul_r32_sibd_indexed<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 [base+index*scale+disp8] (0F AF SIB mod=01, REX.W)。
pub fn imul_r64_sibd_indexed<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 [base+disp32] (0F AF mod=10)。
pub fn imul_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 [base+disp32] (0F AF mod=10, REX.W)。
pub fn imul_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, m32 [RIP+disp32] (0F AF mod=00 rm=101)。
pub fn imul_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64 [RIP+disp32] (0F AF mod=00 rm=101, REX.W)。
pub fn imul_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [index*scale+disp32] (0F AF SIB mod=00 base=直接番地)。フラグは変えない。
pub fn imul_r32_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [index*scale+disp32] (0F AF SIB mod=00 base=直接番地, REX.W)。フラグは変えない。
pub fn imul_r64_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [disp32] (0F AF SIB mod=00 base=直接番地, no_index)。符号拡張した disp32。
pub fn imul_r32_dispabs<B: Backend>(b: &mut B, dst: Gpr, disp: i32) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [disp32] (0F AF SIB mod=00 base=直接番地, no_index, REX.W)。
pub fn imul_r64_dispabs<B: Backend>(b: &mut B, dst: Gpr, disp: i32) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [disp32] abs (32ビット)。
pub fn imul_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, r/m32, imm8 reg-direct (6B /r ib mod=11)。
pub fn imul_r32_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, src);
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, m32, imm8 SIB+disp8 (no_index)。imm8 は符号拡張する。フラグは変えない。
pub fn imul_r32_imm8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r32, [base+disp8], imm8 (6B /r mod=01)。imm8 は符号拡張する。フラグは変えない。
/// nmeter 0x44a5eb の `imul $0xa, 0x1c(%rax), %ecx` 対応。
pub fn imul_r32_imm8_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    imul_r32_imm8_sibd(b, dst, base, disp, imm)
}

/// IMUL r64, [base+disp8], imm8 (6B /r mod=01, REX.W)。imm8 は符号拡張する。
pub fn imul_r64_imm8_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    imul_r64_imm8_sibd(b, dst, base, disp, imm)
}

/// IMUL r32, m32, imm8 [base] (6B /r SIB mod=00, no_index)。imm8 は符号拡張する。フラグは変えない。
pub fn imul_r32_imm8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, m64, imm8 [base] (6B /r SIB mod=00, no_index, REX.W)。mpstat 0x449c01 対応。
pub fn imul_r64_imm8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r32, [base+disp32], imm8 (6B /r mod=10)。imm8 は符号拡張する。i386 iostat 0x808b648 対応。
pub fn imul_r32_imm8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let x64 = b.sext::<W32, W64>(x);
    let y64 = b.sext::<W32, W64>(y);
    let p64 = b.mul::<W64>(x64, y64);
    let v: B::V<W32> = b.trunc::<W64, W32>(p64);
    write(b, dst, v);
    Ok(())
}

/// IMUL r64, [base+disp32], imm8 (6B /r mod=10、REX.W)。imm8 は符号拡張する。
pub fn imul_r64_imm8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r64, m64, imm8 SIB+disp8 (no_index, REX.W)。imm8 は符号拡張する。iostat 0x44897d 対応。
pub fn imul_r64_imm8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}

/// IMUL r64, r/m64, imm8 reg-direct (6B /r ib mod=11, REX.W)。
pub fn imul_r64_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, src);
    let y = b.konst::<W64>(imm as i64 as u64);
    let x128 = b.sext::<W64, W128>(x);
    let y128 = b.sext::<W64, W128>(y);
    let p128 = b.mul::<W128>(x128, y128);
    let v: B::V<W64> = b.trunc::<W128, W64>(p128);
    write64(b, dst, v);
    Ok(())
}
