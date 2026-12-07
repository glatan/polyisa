// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 減算系整数演算（SUB・SBB・DEC・NEG）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128, Width};

use super::flags::{
    FLAG_CF, FLAG_OF, FLAG_OSZPCA, af_bit, cf_num, pick, szp_bits, update_sub_flags,
    update_subb_flags,
};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, eflags_ref, read, read8, read16, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write8, write64,
};

/// NEG r/m32。0 - x を計算し、6 旗を更新する。
pub fn neg_rm32<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let zero = b.konst::<W32>(0);
    let v = b.sub::<W32>(zero, x);
    write(b, dst, v);
    update_sub_flags(b, zero, x, v);
    Ok(())
}

/// NEG r/m64 (REX.W)。0 - x を計算し、6 旗を更新する。
pub fn neg_rm64<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let zero = b.konst::<W64>(0);
    let v = b.sub::<W64>(zero, x);
    write64(b, dst, v);
    update_sub_flags(b, zero, x, v);
    Ok(())
}

/// SUB m32,imm8 RIP (83 2D)。32ビット SUB し、6 旗を更新する。
pub fn sub_rm32_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB [disp32],imm8 (32ビット絶対番地).
pub fn sub_rm32_imm8_abs<B: Backend>(b: &mut B, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// DEC r32。32ビットで包む。CF 以外の 5 旗を更新する（CF は保存）。
/// DEC r8 (FE /1 mod=11)。CF は残し、残りの演算旗を 8 ビットで更新する。dc 0x40efa1 対応。
pub fn dec_r8<B: Backend>(b: &mut B, rd: Gpr, high: bool) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read8(b, rd, high);
    let one = b.konst::<W8>(1);
    let v = b.sub::<W8>(x, one);
    write8(b, rd, high, v);
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m8 [base] (FE /1 mod=00)。CF は残し、残りの演算旗を 8 ビットで更新する。
pub fn dec_m8_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let one = b.konst::<W8>(1);
    let v = b.sub::<W8>(x, one);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

pub fn dec_r32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read(b, rd);
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    write(b, rd, v);
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC EAX。32ビットで包む。
pub fn dec_eax<B: Backend>(b: &mut B) -> Flow<B> {
    dec_r32(b, Gpr::eax())
}

/// DEC m32 [RIP+disp32] (FF /1 mod=00 rm=101)。du -s 0x5a7fe7 対応。
pub fn dec_r32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [disp32] 絶対番地 (FF /1 mod=00 rm=101、32ビット)。CF 以外の 5 旗を更新する。
pub fn dec_r32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [base+disp8] (FF /1 mod=01)。CF 以外の 5 旗を更新する（CF は保存）。
pub fn dec_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [base+disp32] (FF /1 mod=10)。gzip 0x484714 対応。CF は保存する。
pub fn dec_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [base] (FF /1 SIB mod=00, no_index)。CF 以外の 5 旗を更新する。
pub fn dec_r32_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [base+index*scale] (FF /1 SIB mod=00)。xxd 0x4b2bee 対応。
pub fn dec_r32_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC m32 [base+index*scale+disp8] (FF /1 SIB mod=01)。
pub fn dec_r32_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// DEC r/m32 [base+index*scale+disp32] (FF /1 SIB mod=10)。CF は保持する。
pub fn dec_r32_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.sub::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// SUB EAX, imm32。結果を書き、6 旗を更新する。
pub fn sub_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    write(b, Gpr(0), v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r/m32, r32。結果を dst に書き、6 旗を更新する。
pub fn sub_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SBB m32, r32 [base+disp8] (19 /r mod=01)。CF を借りて 6 旗を更新する。
/// i386 musl の 64 ビット減算が連鎖して使う。
pub fn sbb_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t2 = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t2);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    let n32 = b.konst::<W64>(32);
    let borrow = b.shr_l::<W64>(t2, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, borrow, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, y1);
    let c2 = b.xor::<W32>(x, v);
    let s = b.and::<W32>(a, c2);
    let n31 = b.konst::<W32>(31);
    let s31 = b.shr_l::<W32>(s, n31);
    let zero = b.konst::<W32>(0);
    let of_take = b.cmp::<W32>(Cmp::Ne, s31, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SUB m32, imm8 [base+index*scale+disp32] (83 /5 SIB mod=10)。imm8 は符号拡張。
pub fn sub_m32_imm8_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SBB m32, r32 [base+index*scale+disp8] (19 /r SIB mod=01)。CF を借りて 6 旗を更新する。
pub fn sbb_m32_r32_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, i32::from(disp), base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t2 = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t2);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    let n32 = b.konst::<W64>(32);
    let borrow = b.shr_l::<W64>(t2, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, borrow, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, y1);
    let c2 = b.xor::<W32>(x, v);
    let s = b.and::<W32>(a, c2);
    let n31 = b.konst::<W32>(31);
    let s31 = b.shr_l::<W32>(s, n31);
    let zero = b.konst::<W32>(0);
    let of_take = b.cmp::<W32>(Cmp::Ne, s31, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB r/m32, imm8。CF を借りて 6 旗を更新する。
/// SBB m32, imm8 [base+disp8] (83 /3 SIB mod=01, no_index)。imm8 は符号拡張し、CF も引く。
pub fn sbb_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t2 = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t2);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    let n32 = b.konst::<W64>(32);
    let borrow = b.shr_l::<W64>(t2, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, borrow, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, y1);
    let c2 = b.xor::<W32>(x, v);
    let s = b.and::<W32>(a, c2);
    let n31 = b.konst::<W32>(31);
    let s31 = b.shr_l::<W32>(s, n31);
    let zero = b.konst::<W32>(0);
    let of_take = b.cmp::<W32>(Cmp::Ne, s31, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB m64, imm8 [base+disp8] (83 /3 SIB mod=01, no_index, REX.W)。
pub fn sbb_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.sub::<W128>(x128, y128);
    let t = b.sub::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    let n64 = b.konst::<W128>(64);
    let borrow = b.shr_l::<W128>(t, n64);
    let zero128 = b.konst::<W128>(W128::from_u128(0));
    let cf_take = b.cmp::<W128>(Cmp::Ne, borrow, zero128);
    let cf = pick(b, cf_take, FLAG_CF);
    let c64 = b.trunc::<W128, W64>(c128);
    let y1 = b.add::<W64>(y, c64);
    let a = b.xor::<W64>(x, y1);
    let c2 = b.xor::<W64>(x, v);
    let acc = b.and::<W64>(a, c2);
    let n63 = b.konst::<W64>(63);
    let s63 = b.shr_l::<W64>(acc, n63);
    let zero = b.konst::<W64>(0);
    let of_take = b.cmp::<W64>(Cmp::Ne, s63, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB m32, imm8 [base+index*scale+disp8] (83 /3 SIB mod=01)。
pub fn sbb_rm32_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t2 = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t2);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    let n32 = b.konst::<W64>(32);
    let borrow = b.shr_l::<W64>(t2, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, borrow, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, y1);
    let c2 = b.xor::<W32>(x, v);
    let s = b.and::<W32>(a, c2);
    let n31 = b.konst::<W32>(31);
    let s31 = b.shr_l::<W32>(s, n31);
    let zero = b.konst::<W32>(0);
    let of_take = b.cmp::<W32>(Cmp::Ne, s31, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB m64, imm8 [base+index*scale+disp8] (83 /3 SIB mod=01, REX.W)。
pub fn sbb_rm64_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.sub::<W128>(x128, y128);
    let t = b.sub::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    let n64 = b.konst::<W128>(64);
    let borrow = b.shr_l::<W128>(t, n64);
    let zero128 = b.konst::<W128>(W128::from_u128(0));
    let cf_take = b.cmp::<W128>(Cmp::Ne, borrow, zero128);
    let cf = pick(b, cf_take, FLAG_CF);
    let c64 = b.trunc::<W128, W64>(c128);
    let y1 = b.add::<W64>(y, c64);
    let a = b.xor::<W64>(x, y1);
    let c2 = b.xor::<W64>(x, v);
    let acc = b.and::<W64>(a, c2);
    let n63 = b.konst::<W64>(63);
    let s63 = b.shr_l::<W64>(acc, n63);
    let zero = b.konst::<W64>(0);
    let of_take = b.cmp::<W64>(Cmp::Ne, s63, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

pub fn sbb_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t2 = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t2);
    write(b, dst, v);
    let n32 = b.konst::<W64>(32);
    let borrow = b.shr_l::<W64>(t2, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, borrow, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, y1);
    let c2 = b.xor::<W32>(x, v);
    let s = b.and::<W32>(a, c2);
    let n31 = b.konst::<W32>(31);
    let s31 = b.shr_l::<W32>(s, n31);
    let zero = b.konst::<W32>(0);
    let of_take = b.cmp::<W32>(Cmp::Ne, s31, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB r/m64, imm8。CF を借りて 6 旗を更新する。
pub fn sbb_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.sub::<W128>(x128, y128);
    let t = b.sub::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    let n64 = b.konst::<W128>(64);
    let borrow = b.shr_l::<W128>(t, n64);
    let zero128 = b.konst::<W128>(W128::from_u128(0));
    let cf_take = b.cmp::<W128>(Cmp::Ne, borrow, zero128);
    let cf = pick(b, cf_take, FLAG_CF);
    let c64 = b.trunc::<W128, W64>(c128);
    let y1 = b.add::<W64>(y, c64);
    let a = b.xor::<W64>(x, y1);
    let c2 = b.xor::<W64>(x, v);
    let acc = b.and::<W64>(a, c2);
    let n63 = b.konst::<W64>(63);
    let s63 = b.shr_l::<W64>(acc, n63);
    let zero = b.konst::<W64>(0);
    let of_take = b.cmp::<W64>(Cmp::Ne, s63, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y1, v);
    let szp = szp_bits(b, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
    Ok(())
}

/// SBB r/m32, r32。CF を借りて 6 旗を更新する。
pub fn sbb_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let c = cf_num(b);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    write(b, dst, v);
    update_subb_flags(b, x, y, c, v);
    Ok(())
}

/// SBB r/m64, r64 (REX.W)。CF を借りて 6 旗を更新する。
pub fn sbb_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.sub::<W128>(x128, y128);
    let t = b.sub::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    let c64 = b.trunc::<W128, W64>(c128);
    update_subb_flags(b, x, y, c64, v);
    Ok(())
}

pub fn sub_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SBB r/m32, imm32。CF を借りて 6 旗を更新する。
pub fn sbb_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.sub::<W64>(x64, y64);
    let t = b.sub::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r/m64, imm32 (REX.W + 81 /3)。imm32 は符号拡張し、CF を借りる。
pub fn sbb_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.sub::<W128>(x128, y128);
    let t = b.sub::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

pub fn sub_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r/m64, imm32。imm32 は符号拡張する。6 旗を更新する。
pub fn sub_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r/m64, imm8。imm8 は符号拡張する。6 旗を更新する。
pub fn sub_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32, imm8 [base+disp8] (83 /5 mod=01)。
pub fn sub_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m16, r16 [base+disp8] (66 29 /r mod=01)。16ビットだけ引き、隣のバイトは残す。lpq 0x4c3385 対応。
pub fn sub_m16_r16_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.sub::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m16, imm8 [base+disp8] (66 83 /5 mod=01)。
pub fn sub_m16_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32, imm8 [base+index*scale+disp8] (83 /5 SIB mod=01)。
pub fn sub_rm32_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64, imm8 [base+index*scale+disp8] (83 /5 SIB mod=01, REX.W)。
pub fn sub_rm64_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m16, imm8 [base+index*scale+disp8] (66 83 /5 SIB mod=01)。
pub fn sub_m16_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64, imm8 [base+disp8] (83 /5 mod=01, REX.W)。
pub fn sub_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32, imm8 [base] (83 /5 mod=00)。
pub fn sub_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64, imm8 [base] (83 /5 mod=00, REX.W)。
pub fn sub_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32, imm8 [base+disp32] (83 /5 mod=10)。
pub fn sub_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64, imm8 [base+disp32] (83 /5 mod=10, REX.W)。
pub fn sub_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r/m64, r64 (REX.W + 29 /r)。6 旗を更新する。
pub fn sub_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [base+index*scale] (2B /r SIB mod=00)。basename 系 0x4898fc 対応。
pub fn sub_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [base+index*scale] (2B /r SIB mod=00, REX.W)。
pub fn sub_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [base] (2B /r mod=00)。
pub fn sub_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [base] (2B /r mod=00, REX.W)。
pub fn sub_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [base+disp8] (2B /r mod=01)。
pub fn sub_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, m32 SIB+disp8 (no_index)。dst から mem32 を引く。
pub fn sub_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, m64 SIB+disp8 (no_index, REX.W)。dst から mem64 を引く。
pub fn sub_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, m32 [base+index*scale+disp8] (2B /r SIB mod=01)。
pub fn sub_r32_sibd_indexed<B: Backend>(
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
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, m64 [base+index*scale+disp8] (2B /r SIB mod=01, REX.W)。
pub fn sub_r64_sibd_indexed<B: Backend>(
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
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [base+disp8] (2B /r mod=01, REX.W)。
pub fn sub_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [base+disp32] (2B /r mod=10)。
pub fn sub_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, m32 [base+index*scale+disp32] (2B /r SIB mod=10)。
pub fn sub_r32_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, m64 [base+index*scale+disp32] (2B /r SIB mod=10, REX.W)。iostat 0x448b8e 対応。
pub fn sub_r64_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [base+disp32] (2B /r mod=10, REX.W)。
pub fn sub_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SBB r32, [RIP+disp32] (1B /r RIP)。
pub fn sbb_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.sub::<W32>(x, y);
    let v = b.sub::<W32>(v0, cf);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r64, [RIP+disp32] (1B /r RIP, REX.W)。
pub fn sbb_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.sub::<W64>(x, y);
    let v = b.sub::<W64>(v0, c64);
    write64(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r32, [disp32] abs (32ビット)。
pub fn sbb_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.sub::<W32>(x, y);
    let v = b.sub::<W32>(v0, cf);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r32, [base] (1B /r mod=00)。
pub fn sbb_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.sub::<W32>(x, y);
    let v = b.sub::<W32>(v0, cf);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r64, [base] (1B /r mod=00, REX.W)。
pub fn sbb_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.sub::<W64>(x, y);
    let v = b.sub::<W64>(v0, c64);
    write64(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r32, [base+disp8] (1B /r mod=01)。
pub fn sbb_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.sub::<W32>(x, y);
    let v = b.sub::<W32>(v0, cf);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r64, [base+disp8] (1B /r mod=01, REX.W)。
pub fn sbb_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.sub::<W64>(x, y);
    let v = b.sub::<W64>(v0, c64);
    write64(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r32, [base+disp32] (1B /r mod=10)。
pub fn sbb_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.sub::<W32>(x, y);
    let v = b.sub::<W32>(v0, cf);
    write(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SBB r64, [base+disp32] (1B /r mod=10, REX.W)。
pub fn sbb_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.sub::<W64>(x, y);
    let v = b.sub::<W64>(v0, c64);
    write64(b, dst, v);
    update_sub_flags(b, x, y1, v);
    Ok(())
}

/// SUB r32, [RIP+disp32] (2B /r RIP)。
pub fn sub_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [RIP+disp32] (2B /r RIP, REX.W)。
pub fn sub_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [disp32] abs (32ビット)。
pub fn sub_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [disp32] abs (REX.W)。
pub fn sub_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, [index*scale+disp32] abs (2B SIB 直接番地、索引あり)。
pub fn sub_r32_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, [index*scale+disp32] abs (2B SIB 直接番地、索引あり、REX.W)。
pub fn sub_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r32, FS:[disp32] (FS + 2B SIB 直接番地)。
pub fn sub_r32_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    write(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB r64, FS:[disp32] (FS + 2B SIB 直接番地、REX.W)。
pub fn sub_r64_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    write64(b, dst, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// DEC r64 (REX.W + FF /1)。64ビットで包む。CF 以外の 5 旗を更新する（CF は保存）。
pub fn dec_r64<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read64(b, rd);
    let one = b.konst::<W64>(1);
    let v = b.sub::<W64>(x, one);
    write64(b, rd, v);
    update_sub_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// SUB r/m8, r8 reg-direct (28 /r mod=11)。dst rm から src reg を引いて書き戻す。
pub fn sub_m8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let y = read8(b, src, src_high);
    let v = b.sub::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB [base], r8 (28 /r SIB mod=00, no_index)。
pub fn sub_m8_r8_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB [base+index*scale], r8 (28 /r SIB mod=00)。
pub fn sub_m8_r8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32,r32 [base+disp8] (29 /r mod=01)。
pub fn sub_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32, r32 [base+disp32] (29 /r mod=10)。gzip 0x48473b 対応。
pub fn sub_m32_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64, r64 [base+disp32] (REX.W 29 /r mod=10)。
pub fn sub_m64_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32,r32 [base+index*scale+disp8] (29 /r SIB mod=01)。
pub fn sub_m32_r32_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64,r64 [base+index*scale+disp8] (29 /r SIB mod=01, REX.W)。
pub fn sub_m64_r64_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m32,r32 [base+index*scale+disp32] (29 /r SIB mod=10)。i386 deluser 0x804fce9 対応。
pub fn sub_m32_r32_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64,r64 [base+index*scale+disp32] (29 /r SIB mod=10, REX.W)。
pub fn sub_m64_r64_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// SUB m64,r64 [base+disp8] (29 /r mod=01, REX.W)。
pub fn sub_m64_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_sub_flags(b, x, y, v);
    Ok(())
}
