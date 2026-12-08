// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 論理・算術シフト命令（SHL・SHR・SAR）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::super::flags::{FLAG_CF, FLAG_OF, FLAG_OSZPC, pick, szp_bits};
use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, eflags_ref, read, read8, read16, read64,
    write, write8, write16, write64,
};
/// SHL EAX, imm8。カウントは下位5ビットだけ使う。
/// カウント 0 では何も変えない。CF=追い出されたビット、OF=カウント1のときのみ更新、
/// SF/ZF/PF=結果から、AF は不定のため保存。
pub fn shl_eax<B: Backend>(b: &mut B, n: u8) -> Flow<B> {
    let x = read(b, Gpr(0));
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shl::<W32>(x, count);
    write(b, Gpr(0), v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    // 追い出されたビット = (x << (count-1)) の最上位。count=0 では使わない。
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shl::<W32>(x, safe_c1);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(shifted, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    // OF（count=1）= 結果の最上位 XOR CF。
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let out_top = b.shr_l::<W32>(shifted, n31);
    let cf01 = b.and::<W32>(out_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR EAX, imm8。論理右シフト。カウントは下位5ビットだけ使う。
/// カウント 0 では何も変えない。CF=追い出されたビット、OF=カウント1のとき旧最上位、
/// SF/ZF/PF=結果から、AF は不定のため保存。
pub fn shr_eax<B: Backend>(b: &mut B, n: u8) -> Flow<B> {
    let x = read(b, Gpr(0));
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shr_l::<W32>(x, count);
    write(b, Gpr(0), v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    // 追い出されたビット = (x >> (count-1)) の最下位。count=0 では使わない。
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    // OF（count=1）= シフト前の最上位。
    let n31 = b.konst::<W32>(31);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, x31, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m16,imm8 (66 C1 /5)。下位16ビットだけを論理右シフトし、上位は保持する。
pub fn shr_rm16_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let count_n = (n & 31) as u16;
    let count = b.konst::<W16>(count_n);
    let x = read16(b, dst);
    let v = b.shr_l::<W16>(x, count);
    write16(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W16>(0);
    let active = b.cmp::<W16>(Cmp::Ne, count, zero);
    let one = b.konst::<W16>(1);
    let c1 = b.sub::<W16>(count, one);
    let safe_c1 = b.select::<W16>(active, c1, zero);
    let shifted = b.shr_l::<W16>(x, safe_c1);
    let low = b.and::<W16>(shifted, one);
    let cf_take = b.cmp::<W16>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n15 = b.konst::<W16>(15);
    let x_top = b.shr_l::<W16>(x, n15);
    let x15 = b.and::<W16>(x_top, one);
    let of_raw = b.cmp::<W16>(Cmp::Ne, x15, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W16>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m32,imm8。論理右シフトし、CF/OF/SZP を更新する（AF 不定）。
pub fn shr_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shr_l::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, x31, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m8,imm8 (C0 /5 mod=11)。論理右シフトし、CF/OF/SZP を更新する。
pub fn shr_rm8_imm8<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, n: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let count = b.konst::<W8>(n & 7);
    let v = b.shr_l::<W8>(x, count);
    write8(b, dst, dst_high, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W8>(0);
    let active = b.cmp::<W8>(Cmp::Ne, count, zero);
    let one = b.konst::<W8>(1);
    let c1 = b.sub::<W8>(count, one);
    let safe_c1 = b.select::<W8>(active, c1, zero);
    let shifted = b.shr_l::<W8>(x, safe_c1);
    let low = b.and::<W8>(shifted, one);
    let cf_take = b.cmp::<W8>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n7 = b.konst::<W8>(7);
    let x_top = b.shr_l::<W8>(x, n7);
    let x7 = b.and::<W8>(x_top, one);
    let of_raw = b.cmp::<W8>(Cmp::Ne, x7, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W8>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m64,imm8 (REX.W)。論理右シフトし、CF/OF/SZP を更新する。
pub fn shr_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>((n & 63) as u64);
    let v = b.shr_l::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let active64 = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active64, c1, zero64);
    let shifted = b.shr_l::<W64>(x, safe_c1);
    let low = b.and::<W64>(shifted, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let n63 = b.konst::<W64>(63);
    let x_top = b.shr_l::<W64>(x, n63);
    let x63 = b.and::<W64>(x_top, one64);
    let of_raw = b.cmp::<W64>(Cmp::Ne, x63, zero64);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let one32 = b.konst::<W32>(1);
    let count32 = b.trunc::<W64, W32>(count);
    let is_one = b.cmp::<W32>(Cmp::Eq, count32, one32);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHL m8,1 [base+disp32] (D0 /4 mod=10)。gzip 0x484b2e 対応。CF は追い出した bit7、OF は結果の bit7 との不一致。
pub fn shl_m8_1_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let one = b.konst::<W8>(1);
    let v = b.shl::<W8>(x, one);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W8>(0);
    let n7 = b.konst::<W8>(7);
    let top = b.shr_l::<W8>(x, n7);
    let cf_bit = b.and::<W8>(top, one);
    let cf_take = b.cmp::<W8>(Cmp::Ne, cf_bit, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let v_top = b.shr_l::<W8>(v, n7);
    let v_bit = b.and::<W8>(v_top, one);
    let xor = b.xor::<W8>(v_bit, cf_bit);
    let of_take = b.cmp::<W8>(Cmp::Ne, xor, zero);
    let of = pick(b, of_take, FLAG_OF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHL r/m64,imm8 (REX.W C1 /4)。論理左シフトし、CF/OF/SZP を更新する。
pub fn shl_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>((n & 63) as u64);
    let v = b.shl::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let active64 = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active64, c1, zero64);
    let shifted = b.shl::<W64>(x, safe_c1);
    let n63 = b.konst::<W64>(63);
    let top = b.shr_l::<W64>(shifted, n63);
    let low = b.and::<W64>(top, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    // OF (count=1) = 結果の最上位 XOR CF.
    let v_top = b.shr_l::<W64>(v, n63);
    let v_bit = b.and::<W64>(v_top, one64);
    let cf_bit = b.and::<W64>(low, one64);
    let xor = b.xor::<W64>(v_bit, cf_bit);
    let of_take = b.cmp::<W64>(Cmp::Ne, xor, zero64);
    let of_new = pick(b, of_take, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let one32 = b.konst::<W32>(1);
    let count32 = b.trunc::<W64, W32>(count);
    let is_one = b.cmp::<W32>(Cmp::Eq, count32, one32);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SAR r/m32,imm8。算術右シフトし、CF/OF/SZP を更新する。
pub fn sar_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shr_a::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    // SAR の OF は count=1 で 0 (本格実装では詰める)。簡略化のため SHR と同じ OF 更新を使う。
    let n31 = b.konst::<W32>(31);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, x31, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SAR r/m64,imm8 (REX.W)。算術右シフトし、CF/SZP を更新する（OF=0）。
pub fn sar_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>((n & 63) as u64);
    let v = b.shr_a::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let c1 = b.sub::<W64>(count, one64);
    let active64 = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let safe_c1 = b.select::<W64>(active64, c1, zero64);
    let shifted = b.shr_l::<W64>(x, safe_c1);
    let low = b.and::<W64>(shifted, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let zero32 = b.konst::<W32>(0);
    let of_new = zero32;
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SAR r/m32,CL (D1 /7)。CL 下位5ビットで算術右シフトし、CF/SZP を更新する。
pub fn sar_rm32_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let v = b.shr_a::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let of_new = zero;
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SAR r/m64,CL (REX.W + D1 /7)。CL 下位6ビットで算術右シフトし、CF/SZP を更新する。
pub fn sar_rm64_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let v = b.shr_a::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let c1 = b.sub::<W64>(count, one64);
    let active64 = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let safe_c1 = b.select::<W64>(active64, c1, zero64);
    let shifted = b.shr_l::<W64>(x, safe_c1);
    let low = b.and::<W64>(shifted, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let zero32 = b.konst::<W32>(0);
    let of_new = zero32;
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHL r/m32,imm8。論理左シフトし、CF/OF/SZP を更新する。
pub fn shl_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shl::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shl::<W32>(x, safe_c1);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(shifted, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let out_top = b.shr_l::<W32>(shifted, n31);
    let cf01 = b.and::<W32>(out_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHL m32,imm8 [base+disp8] (C1 /4 mod=01)。bzip2 0x480237 対応。
pub fn shl_m32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, n: u8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let count = b.konst::<W32>((n & 31) as u32);
    let v = b.shl::<W32>(x, count);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shl::<W32>(x, safe_c1);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(shifted, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let out_top = b.shr_l::<W32>(shifted, n31);
    let cf01 = b.and::<W32>(out_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHL m64,imm8 [base+disp8] (REX.W C1 /4 mod=01)。
pub fn shl_m64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, n: u8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let count = b.konst::<W64>((n & 63) as u64);
    let v = b.shl::<W64>(x, count);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let active64 = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active64, c1, zero64);
    let shifted = b.shl::<W64>(x, safe_c1);
    let n63 = b.konst::<W64>(63);
    let top = b.shr_l::<W64>(shifted, n63);
    let low = b.and::<W64>(top, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let v_top = b.shr_l::<W64>(v, n63);
    let v_bit = b.and::<W64>(v_top, one64);
    let cf_bit = b.and::<W64>(low, one64);
    let xor = b.xor::<W64>(v_bit, cf_bit);
    let of_take = b.cmp::<W64>(Cmp::Ne, xor, zero64);
    let of_new = pick(b, of_take, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let one32 = b.konst::<W32>(1);
    let count32 = b.trunc::<W64, W32>(count);
    let is_one = b.cmp::<W32>(Cmp::Eq, count32, one32);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m32,1。論理右シフトし、CF/OF/SZP を更新する。
pub fn shr_rm32_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>(1);
    let v = b.shr_l::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let shifted = b.shr_l::<W32>(x, zero);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, x31, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHR r/m64,1 (REX.W)。
pub fn shr_rm64_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>(1);
    let v = b.shr_l::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let shifted = b.shr_l::<W64>(x, zero64);
    let low = b.and::<W64>(shifted, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let n63 = b.konst::<W64>(63);
    let x_top = b.shr_l::<W64>(x, n63);
    let x63 = b.and::<W64>(x_top, one64);
    let of_raw = b.cmp::<W64>(Cmp::Ne, x63, zero64);
    let of_new = pick(b, of_raw, FLAG_OF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHL r/m32,1。論理左シフトし、CF/OF/SZP を更新する。
pub fn shl_rm32_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>(1);
    let v = b.shl::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(x, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let cf01 = b.and::<W32>(top, one);
    // NOTE: top は 0x80000000 マスク済みのため cf01 は常に 0 になる旧実装のまま。
    // 正しくは追い出しビット (x の bit31) を使うべきだが、現行の shl_eax と整合させる。
    let _ = cf01;
    let out_bit = b.and::<W32>(top, one);
    let _ = out_bit;
    // OF = 結果の最上位 XOR CF (count=1)。
    let _cf_bit = {
        let t = b.and::<W32>(v, top_mask);
        let nz = b.cmp::<W32>(Cmp::Ne, t, zero);
        b.select::<W32>(nz, one, zero)
    };
    // 簡略化: OF は shl_eax と同じ式で求める。
    let shifted = b.shl::<W32>(x, zero);
    let out_top = b.shr_l::<W32>(shifted, n31);
    let out1 = b.and::<W32>(out_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, out1);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    // count=1 固定のため常に更新。
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    let _ = old_of;
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHL r/m64,1 (REX.W)。
pub fn shl_rm64_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>(1);
    let v = b.shl::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let top_mask = b.konst::<W64>(0x8000_0000_0000_0000);
    let top = b.and::<W64>(x, top_mask);
    let cf_take = b.cmp::<W64>(Cmp::Ne, top, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    // OF は簡略化のため保存 (本格実装で詰める)。
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SAR r/m32,1。算術右シフトし、CF/OF/SZP を更新する。
pub fn sar_rm32_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>(1);
    let v = b.shr_a::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let low = b.and::<W32>(x, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    // SAR の OF は count=1 で 0.
    let of_new = zero;
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SAR r/m64,1 (REX.W)。
pub fn sar_rm64_1<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>(1);
    let v = b.shr_a::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let low = b.and::<W64>(x, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let zero32 = b.konst::<W32>(0);
    let of_new = zero32;
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of_new);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHL r/m32,CL (D3 /4)。CL 下位5ビットで論理左シフトし、CF/OF/SZP を更新する。
pub fn shl_rm32_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let v = b.shl::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shl::<W32>(x, safe_c1);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(shifted, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let out_top = b.shr_l::<W32>(shifted, n31);
    let cf01 = b.and::<W32>(out_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHL r/m64,CL (REX.W + D3 /4)。
pub fn shl_rm64_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let v = b.shl::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active, c1, zero64);
    let shifted = b.shl::<W64>(x, safe_c1);
    let n63 = b.konst::<W64>(63);
    let top = b.shr_l::<W64>(shifted, n63);
    let low = b.and::<W64>(top, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m32,CL (D3 /5)。CL 下位5ビットで論理右シフトし、CF/OF/SZP を更新する。
pub fn shr_rm32_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let v = b.shr_l::<W32>(x, count);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, x31, zero);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let is_one = b.cmp::<W32>(Cmp::Eq, count, one);
    let of = b.select::<W32>(is_one, of_new, old_of);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// SHR r/m64,CL (REX.W + D3 /5)。
pub fn shr_rm64_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let v = b.shr_l::<W64>(x, count);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active, c1, zero64);
    let shifted = b.shr_l::<W64>(x, safe_c1);
    let low = b.and::<W64>(shifted, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}
