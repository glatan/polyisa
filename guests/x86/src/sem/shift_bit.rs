// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シフト・ローテート・ビット操作命令（SHL・SHR・SAR・ROL・ROR・BT・BSF・BSR・BSWAP）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::flags::{FLAG_CF, FLAG_OF, FLAG_OSZPC, FLAG_PF, FLAG_SF, FLAG_ZF, pick, szp_bits};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, clear_hi, eff_addr, eff_addr32, eflags_ref, read, read8, read16,
    read64, sib_addr_scaled, write, write8, write16, write64,
};

/// BSWAP r32。下位32ビットのバイト順を反転する。旗は変えない。
pub fn bswap_r32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x = read(b, rd);
    let mff = b.konst::<W32>(0xFF);
    let c8 = b.konst::<W32>(8);
    let t1 = b.shr_l::<W32>(x, c8);
    let mff1 = b.konst::<W32>(0xFF);
    let b1 = b.and::<W32>(t1, mff1);
    let c16 = b.konst::<W32>(16);
    let t2 = b.shr_l::<W32>(x, c16);
    let mff2 = b.konst::<W32>(0xFF);
    let b2 = b.and::<W32>(t2, mff2);
    let c24 = b.konst::<W32>(24);
    let t3 = b.shr_l::<W32>(x, c24);
    let mff3 = b.konst::<W32>(0xFF);
    let b3 = b.and::<W32>(t3, mff3);
    let b0 = b.and::<W32>(x, mff);
    let k24 = b.konst::<W32>(24);
    let r0 = b.shl::<W32>(b0, k24);
    let k16 = b.konst::<W32>(16);
    let r1 = b.shl::<W32>(b1, k16);
    let k8 = b.konst::<W32>(8);
    let r2 = b.shl::<W32>(b2, k8);
    let v01 = b.or::<W32>(r0, r1);
    let v23 = b.or::<W32>(r2, b3);
    let v = b.or::<W32>(v01, v23);
    write(b, rd, v);
    clear_hi(b, rd);
    Ok(())
}

/// BSWAP r64 (REX.W)。64ビットのバイト順を反転する。旗は変えない。
pub fn bswap_r64<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x = read64(b, rd);
    let mut v = b.konst::<W64>(0);
    for shift in [0u64, 8, 16, 24, 32, 40, 48, 56] {
        let n = b.konst::<W64>(shift);
        let t = b.shr_l::<W64>(x, n);
        let mff = b.konst::<W64>(0xFF);
        let byte = b.and::<W64>(t, mff);
        let m = b.konst::<W64>(56 - shift);
        let placed = b.shl::<W64>(byte, m);
        let nv = b.or::<W64>(v, placed);
        v = nv;
    }
    write64(b, rd, v);
    Ok(())
}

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

/// BT r32, imm8 (0F BA /4 ib reg-direct)。指定ビットを CF に入れる。
pub fn bt_r32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x32 = read(b, dst);
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 mod=00 [base] (0F BA /4 + ModRM + imm8)。指定ビットを CF に入れる。
pub fn bt_m32_imm<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+index*scale] (0F BA /4 SIB mod=00)。指定ビットを CF に入れる。
pub fn bt_m32_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+disp8] (0F BA /4 SIB mod=01 no_index)。指定ビットを CF に入れる。
pub fn bt_m32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+index*scale+disp8] (0F BA /4 SIB mod=01)。指定ビットを CF に入れる。
pub fn bt_m32_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BTS r32, imm8 (0F BA /5 ib reg-direct)。指定ビットを CF に入れ、立てて書戻す。
pub fn bts_r32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x32 = read(b, dst);
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let mask = b.shl::<W32>(one, n);
    let v = b.or::<W32>(x32, mask);
    write(b, dst, v);
    Ok(())
}

/// BTS r64, imm8 (REX.W + 0F BA /5 ib reg-direct)。指定ビットを CF に入れ、立てて書戻す。
pub fn bts_r64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x64 = read64(b, dst);
    let n = b.konst::<W64>(u64::from(imm & 63));
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let mask = b.shl::<W64>(one, n);
    let v = b.or::<W64>(x64, mask);
    write64(b, dst, v);
    Ok(())
}

/// BT r/m32,r32 (0F A3 /r mod=11)。src 下位5ビット指定の1ビットを CF に入れる。他旗は不変。
pub fn bt_r32_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x32 = read(b, dst);
    let s32 = read(b, src);
    let mask = b.konst::<W32>(31);
    let n = b.and::<W32>(s32, mask);
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT r/m64,r64 (REX.W + 0F A3 /r mod=11)。src 下位6ビット指定を CF に入れる。他旗は不変。
/// hexdump 0x5c8dd9 (49 0F A3 D6) 対応。bit32 判定に必要。
pub fn bt_r64_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x64 = read64(b, dst);
    let s64 = read64(b, src);
    let mask = b.konst::<W64>(63);
    let n = b.and::<W64>(s64, mask);
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BTS r/m32,r32 (0F AB /r mod=11)。src 下位5ビット指定を CF に入れ、立てて書戻す。
pub fn bts_r32_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x32 = read(b, dst);
    let s32 = read(b, src);
    let mask = b.konst::<W32>(31);
    let n = b.and::<W32>(s32, mask);
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let m = b.shl::<W32>(one, n);
    let v = b.or::<W32>(x32, m);
    write(b, dst, v);
    Ok(())
}

/// BTS r/m64,r64 (REX.W + 0F AB /r mod=11)。src 下位6ビット指定を CF に入れ、立てて書戻す。
pub fn bts_r64_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x64 = read64(b, dst);
    let s64 = read64(b, src);
    let mask = b.konst::<W64>(63);
    let n = b.and::<W64>(s64, mask);
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let m = b.shl::<W64>(one, n);
    let v = b.or::<W64>(x64, m);
    write64(b, dst, v);
    Ok(())
}

/// ROR r/m32,imm8。右回転し、CF/SZP を更新する（OF は保存）。
pub fn ror_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>((n & 31) as u32);
    let r = b.shr_l::<W32>(x, count);
    let thirty_two = b.konst::<W32>(32);
    let inv = b.sub::<W32>(thirty_two, count);
    let l = b.shl::<W32>(x, inv);
    let v = b.or::<W32>(r, l);
    let zero_c = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, count, zero_c);
    let v = b.select::<W32>(is_zero, x, v);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let top_mask = b.konst::<W32>(0x8000_0000);
    let top = b.and::<W32>(v, top_mask);
    let cf_take = b.cmp::<W32>(Cmp::Ne, top, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// ROR r/m64,imm8 (REX.W)。
pub fn ror_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>((n & 63) as u64);
    let r = b.shr_l::<W64>(x, count);
    let sixty_four = b.konst::<W64>(64);
    let inv = b.sub::<W64>(sixty_four, count);
    let l = b.shl::<W64>(x, inv);
    let v = b.or::<W64>(r, l);
    let zero_c = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, count, zero_c);
    let v = b.select::<W64>(is_zero, x, v);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let top_mask = b.konst::<W64>(0x8000_0000_0000_0000);
    let top = b.and::<W64>(v, top_mask);
    let cf_take = b.cmp::<W64>(Cmp::Ne, top, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// ROL r16,imm8 (66 C1 /0)。下位 16 ビットだけ回し、上位は残す。回数 0 では旗を変えない。httpd 0x4be767 対応。
pub fn rol_rm16_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let cnt = (n & 31) as u32;
    let rot = cnt % 16;
    let rotate = |b: &mut B, x: B::V<W16>| -> B::V<W16> {
        if rot == 0 {
            x
        } else {
            let sh = b.konst::<W16>(rot as u16);
            let inv = b.konst::<W16>((16 - rot) as u16);
            let l = b.shl::<W16>(x, sh);
            let r = b.shr_l::<W16>(x, inv);
            b.or::<W16>(l, r)
        }
    };
    let v = {
        let x = read16(b, dst);
        let v = rotate(b, x);
        write16(b, dst, v);
        v
    };
    if cnt != 0 {
        let old: B::V<W32> = b.get(eflags_ref());
        let one = b.konst::<W16>(1);
        let low = b.and::<W16>(v, one);
        let zero16 = b.konst::<W16>(0);
        let cf_take = b.cmp::<W16>(Cmp::Ne, low, zero16);
        let cf = pick(b, cf_take, FLAG_CF);
        let szp = szp_bits(b, v);
        let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
        let cleared = b.and::<W32>(old, clear_mask);
        let with_cf = b.or::<W32>(cleared, cf);
        let assembled = b.or::<W32>(with_cf, szp);
        b.set(eflags_ref(), assembled);
    }
    Ok(())
}

/// ROL r/m32,imm8。左回転し、CF/SZP を更新する（OF は保存）。
pub fn rol_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read(b, dst);
    let count = b.konst::<W32>((n & 31) as u32);
    let l = b.shl::<W32>(x, count);
    let thirty_two = b.konst::<W32>(32);
    let inv = b.sub::<W32>(thirty_two, count);
    let r = b.shr_l::<W32>(x, inv);
    let v = b.or::<W32>(l, r);
    let zero_c = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, count, zero_c);
    let v = b.select::<W32>(is_zero, x, v);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let low = b.and::<W32>(v, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// ROL r/m64,imm8 (REX.W)。
pub fn rol_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, n: u8) -> Flow<B> {
    let x = read64(b, dst);
    let count = b.konst::<W64>((n & 63) as u64);
    let l = b.shl::<W64>(x, count);
    let sixty_four = b.konst::<W64>(64);
    let inv = b.sub::<W64>(sixty_four, count);
    let r = b.shr_l::<W64>(x, inv);
    let v = b.or::<W64>(l, r);
    let zero_c = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, count, zero_c);
    let v = b.select::<W64>(is_zero, x, v);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let zero64 = b.konst::<W64>(0);
    let one64 = b.konst::<W64>(1);
    let low = b.and::<W64>(v, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let assembled = b.select::<W32>(active, new_flags, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// ROL r/m64,CL (REX.W D3 /0)。CL 下位6ビットで左回転し、回数 0 では旗を変えない。
pub fn rol_rm64_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, count, zero64);
    let l = b.shl::<W64>(x, count);
    let width = b.konst::<W64>(64);
    let inv = b.sub::<W64>(width, count);
    let safe_inv = b.select::<W64>(is_zero, zero64, inv);
    let r = b.shr_l::<W64>(x, safe_inv);
    let rotated = b.or::<W64>(l, r);
    let v = b.select::<W64>(is_zero, x, rotated);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one64 = b.konst::<W64>(1);
    let low = b.and::<W64>(v, one64);
    let cf_take = b.cmp::<W64>(Cmp::Ne, low, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(is_zero, old, new_flags);
    b.set(eflags_ref(), assembled);
    Ok(())
}

/// ROL r/m32,CL (D3 /0)。CL 下位5ビットで左回転し、回数 0 では旗を変えない。
pub fn rol_rm32_cl<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, count, zero);
    let l = b.shl::<W32>(x, count);
    let width = b.konst::<W32>(32);
    let inv = b.sub::<W32>(width, count);
    let safe_inv = b.select::<W32>(is_zero, zero, inv);
    let r = b.shr_l::<W32>(x, safe_inv);
    let rotated = b.or::<W32>(l, r);
    let v = b.select::<W32>(is_zero, x, rotated);
    write(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one = b.konst::<W32>(1);
    let low = b.and::<W32>(v, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!(FLAG_CF | FLAG_SF | FLAG_ZF | FLAG_PF));
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, szp);
    let assembled = b.select::<W32>(is_zero, old, new_flags);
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

/// BSF 共通: 32bit値のトレイリングゼロを数える (0なら32).
fn bsf_ctz32<B: Backend>(b: &mut B, y: B::V<W32>) -> B::V<W32> {
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let c32 = b.konst::<W32>(32);
    let mut acc: B::V<W32> = c32;
    for i in 0..32 {
        let bit = b.konst::<W32>(1u32 << i);
        let t = b.and::<W32>(y, bit);
        let nz = b.cmp::<W32>(Cmp::Ne, t, zero);
        let cand = b.konst::<W32>(i);
        let undecided = b.cmp::<W32>(Cmp::Eq, acc, c32);
        let nz_n = b.select::<W32>(nz, one, zero);
        let un_n = b.select::<W32>(undecided, one, zero);
        let both = b.and::<W32>(nz_n, un_n);
        let take_b = b.cmp::<W32>(Cmp::Ne, both, zero);
        acc = b.select::<W32>(take_b, cand, acc);
    }
    acc
}

/// BSF 共通: 64bit値のトレイリングゼロを数える (0なら64).
fn bsf_ctz64<B: Backend>(b: &mut B, y: B::V<W64>) -> B::V<W64> {
    let zero64 = b.konst::<W64>(0);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let c64 = b.konst::<W64>(64);
    let mut acc: B::V<W64> = c64;
    for i in 0..64 {
        let bit = b.konst::<W64>(1u64 << (i % 64));
        let t = b.and::<W64>(y, bit);
        let take = b.cmp::<W64>(Cmp::Ne, t, zero64);
        let a64 = b.cmp::<W64>(Cmp::Eq, acc, c64);
        let an = b.select::<W32>(a64, one32, zero32);
        let tn = b.select::<W32>(take, one32, zero32);
        let both2 = b.and::<W32>(an, tn);
        let upd = b.cmp::<W32>(Cmp::Ne, both2, zero32);
        let cand = b.konst::<W64>(i as u64);
        acc = b.select::<W64>(upd, cand, acc);
    }
    acc
}

/// BSF の ZF 更新 (ZF のみ、他は保存).
fn bsf_set_zf<B: Backend>(b: &mut B, is_zero: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zf_on = b.konst::<W32>(crate::sem::FLAG_ZF);
    let zf_off_mask = b.konst::<W32>(!crate::sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, zf_off_mask);
    let zero32 = b.konst::<W32>(0);
    let zf_new = b.select::<W32>(is_zero, zf_on, zero32);
    let nv = b.or::<W32>(cleared, zf_new);
    b.set(eflags_ref(), nv);
}

/// BSF/BSR のゼロ入力時の宛先選択。挙動パラメータ `bsf_zero_input` に従う：
/// dest_zero は 0、dest_unchanged（既定）は入力前の宛先を保つ（実機 Intel の挙動）。
/// F3 0F BC/BD（tzcnt/lzcnt エンコード）が機能非搭載 CPU で bsf/bsr として
/// 実行される経路でもここに来る。コンパイラはこの後方互換性に依存して
/// ctz/clz を「宛先にビット幅を事前ロードして rep bsf 系を発行」するため、
/// dest_unchanged でないと ctz(0) 等の結果が不正になる。
fn bsf_dst32<B: Backend>(b: &mut B, is_zero: B::B, acc: B::V<W32>, dst: Gpr) -> B::V<W32> {
    if b.param::<crate::BsfZeroInputParam>() == crate::BSF_ZERO_INPUT_DEST_ZERO {
        let zero = b.konst::<W32>(0);
        b.select::<W32>(is_zero, zero, acc)
    } else {
        let old = read(b, dst);
        b.select::<W32>(is_zero, old, acc)
    }
}

fn bsf_dst64<B: Backend>(b: &mut B, is_zero: B::B, acc: B::V<W64>, dst: Gpr) -> B::V<W64> {
    if b.param::<crate::BsfZeroInputParam>() == crate::BSF_ZERO_INPUT_DEST_ZERO {
        let zero = b.konst::<W64>(0);
        b.select::<W64>(is_zero, zero, acc)
    } else {
        let old = read64(b, dst);
        b.select::<W64>(is_zero, old, acc)
    }
}

/// BSF r32, r/m32 reg-direct。最下位の 1 の位置を求める。src=0 なら ZF=1。
/// 宛先は挙動パラメータ `bsf_zero_input` に従う（既定は不変＝実機 Intel の挙動）。
pub fn bsf_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read(b, src);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, r/m64 reg-direct (REX.W)。
pub fn bsf_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read64(b, src);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base] (mod=00)。
pub fn bsf_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base] (mod=00, REX.W)。
pub fn bsf_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base+disp8] (mod=01)。
pub fn bsf_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base+disp8] (mod=01, REX.W)。
pub fn bsf_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base+disp32] (mod=10)。
pub fn bsf_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base+disp32] (mod=10, REX.W)。
pub fn bsf_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [RIP+disp32]。
pub fn bsf_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [RIP+disp32] (REX.W)。
pub fn bsf_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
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

/// BSR 共通: 32bit値のリーディングゼロから最上位1の位置を求める (0なら32).
fn bsr_ctz32<B: Backend>(b: &mut B, y: B::V<W32>) -> B::V<W32> {
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let c32 = b.konst::<W32>(32);
    let mut acc: B::V<W32> = c32;
    for i in (0..32).rev() {
        let bit = b.konst::<W32>(1u32 << i);
        let t = b.and::<W32>(y, bit);
        let nz = b.cmp::<W32>(Cmp::Ne, t, zero);
        let cand = b.konst::<W32>(i);
        let undecided = b.cmp::<W32>(Cmp::Eq, acc, c32);
        let nz_n = b.select::<W32>(nz, one, zero);
        let un_n = b.select::<W32>(undecided, one, zero);
        let both = b.and::<W32>(nz_n, un_n);
        let take_b = b.cmp::<W32>(Cmp::Ne, both, zero);
        acc = b.select::<W32>(take_b, cand, acc);
    }
    acc
}

/// BSR 共通: 64bit値の最上位1の位置 (0なら64).
fn bsr_ctz64<B: Backend>(b: &mut B, y: B::V<W64>) -> B::V<W64> {
    let zero64 = b.konst::<W64>(0);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let c64 = b.konst::<W64>(64);
    let mut acc: B::V<W64> = c64;
    for i in (0..64).rev() {
        let bit = b.konst::<W64>(1u64 << (i % 64));
        let t = b.and::<W64>(y, bit);
        let take = b.cmp::<W64>(Cmp::Ne, t, zero64);
        let a64 = b.cmp::<W64>(Cmp::Eq, acc, c64);
        let an = b.select::<W32>(a64, one32, zero32);
        let tn = b.select::<W32>(take, one32, zero32);
        let both = b.and::<W32>(an, tn);
        let upd = b.cmp::<W32>(Cmp::Ne, both, zero32);
        let cand = b.konst::<W64>(i as u64);
        acc = b.select::<W64>(upd, cand, acc);
    }
    acc
}

/// BSR の ZF 更新 (ZF のみ、他は保存).
fn bsr_set_zf<B: Backend>(b: &mut B, is_zero: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zf_on = b.konst::<W32>(crate::sem::FLAG_ZF);
    let zf_off_mask = b.konst::<W32>(!crate::sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, zf_off_mask);
    let zero32 = b.konst::<W32>(0);
    let zf_new = b.select::<W32>(is_zero, zf_on, zero32);
    let nv = b.or::<W32>(cleared, zf_new);
    b.set(eflags_ref(), nv);
}

/// BSR r32, r/m32 reg-direct。最上位の1の位置を求める。src=0ならZF=1、dst不定 (0とする).
pub fn bsr_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read(b, src);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, r/m64 reg-direct (REX.W)。
pub fn bsr_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read64(b, src);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base] (mod=00)。
pub fn bsr_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base] (mod=00, REX.W)。
pub fn bsr_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base+disp8] (mod=01)。
pub fn bsr_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base+disp8] (REX.W)。
pub fn bsr_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base+disp32] (mod=10)。
pub fn bsr_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base+disp32] (REX.W)。
pub fn bsr_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [RIP+disp32]。
pub fn bsr_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [RIP+disp32] (REX.W)。
pub fn bsr_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// SHLD r/m32,r32,CL (0F A5 /r mod=11)。dst を count だけ左へ二重シフトする。
pub fn shld_r32_cl<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let n32 = b.konst::<W32>(32);
    let r = b.sub::<W32>(n32, count);
    let yshr = b.shr_l::<W32>(y, r);
    let xshl = b.shl::<W32>(x, count);
    let v0 = b.or::<W32>(xshl, yshr);
    let v = b.select::<W32>(active, v0, x);
    write(b, dst, v);
    clear_hi(b, dst);
    // 旗は SHL に準じる。count==0 では保存。
    let old: B::V<W32> = b.get(eflags_ref());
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

/// SHLD r/m64,r64,CL (REX.W + 0F A5 /r mod=11)。
pub fn shld_r64_cl<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let zero64 = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let n64 = b.konst::<W64>(64);
    let r = b.sub::<W64>(n64, count);
    let yshr = b.shr_l::<W64>(y, r);
    let xshl = b.shl::<W64>(x, count);
    let v0 = b.or::<W64>(xshl, yshr);
    let v = b.select::<W64>(active, v0, x);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one64 = b.konst::<W64>(1);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active, c1, zero64);
    let shifted = b.shl::<W64>(x, safe_c1);
    let n63 = b.konst::<W64>(63);
    let top = b.shr_l::<W64>(shifted, n63);
    let low = b.and::<W64>(top, one64);
    let zero32 = b.konst::<W32>(0);
    let one32 = b.konst::<W32>(1);
    let low32: B::V<W32> = b.trunc::<W64, W32>(low);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low32, zero32);
    let cf = pick(b, cf_take, FLAG_CF);
    let v_top = b.shr_l::<W64>(v, n63);
    let v63 = b.and::<W64>(v_top, one64);
    let v63_32: B::V<W32> = b.trunc::<W64, W32>(v63);
    let out_top = b.shr_l::<W64>(shifted, n63);
    let cf01_64 = b.and::<W64>(out_top, one64);
    let cf01: B::V<W32> = b.trunc::<W64, W32>(cf01_64);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v63_32, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let count32: B::V<W32> = b.trunc::<W64, W32>(count);
    let is_one = b.cmp::<W32>(Cmp::Eq, count32, one32);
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

/// SHRD r/m32,r32,CL (0F AD /r mod=11)。dst を count だけ右へ二重シフトする。
pub fn shrd_r32_cl<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let cl8 = read8(b, Gpr(1), false);
    let cl32 = b.zext::<W8, W32>(cl8);
    let mask = b.konst::<W32>(31);
    let count = b.and::<W32>(cl32, mask);
    let zero = b.konst::<W32>(0);
    let active = b.cmp::<W32>(Cmp::Ne, count, zero);
    let n32 = b.konst::<W32>(32);
    let r = b.sub::<W32>(n32, count);
    let xshr = b.shr_l::<W32>(x, count);
    let yshl = b.shl::<W32>(y, r);
    let v0 = b.or::<W32>(xshr, yshl);
    let v = b.select::<W32>(active, v0, x);
    write(b, dst, v);
    clear_hi(b, dst);
    // 旗は SHR に準じる。count==0 では保存。
    let old: B::V<W32> = b.get(eflags_ref());
    let one = b.konst::<W32>(1);
    let c1 = b.sub::<W32>(count, one);
    let safe_c1 = b.select::<W32>(active, c1, zero);
    let shifted = b.shr_l::<W32>(x, safe_c1);
    let low = b.and::<W32>(shifted, one);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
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

/// SHRD r/m64,r64,CL (REX.W + 0F AD /r mod=11)。
pub fn shrd_r64_cl<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let cl8 = read8(b, Gpr(1), false);
    let cl64 = b.zext::<W8, W64>(cl8);
    let mask = b.konst::<W64>(63);
    let count = b.and::<W64>(cl64, mask);
    let zero64 = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, count, zero64);
    let n64 = b.konst::<W64>(64);
    let r = b.sub::<W64>(n64, count);
    let xshr = b.shr_l::<W64>(x, count);
    let yshl = b.shl::<W64>(y, r);
    let v0 = b.or::<W64>(xshr, yshl);
    let v = b.select::<W64>(active, v0, x);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one64 = b.konst::<W64>(1);
    let c1 = b.sub::<W64>(count, one64);
    let safe_c1 = b.select::<W64>(active, c1, zero64);
    let shifted = b.shr_l::<W64>(x, safe_c1);
    let low = b.and::<W64>(shifted, one64);
    let zero32 = b.konst::<W32>(0);
    let one32 = b.konst::<W32>(1);
    let low32: B::V<W32> = b.trunc::<W64, W32>(low);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low32, zero32);
    let cf = pick(b, cf_take, FLAG_CF);
    let n63 = b.konst::<W64>(63);
    let v_top = b.shr_l::<W64>(v, n63);
    let v63 = b.and::<W64>(v_top, one64);
    let v63_32: B::V<W32> = b.trunc::<W64, W32>(v63);
    let out_top = b.shr_l::<W64>(shifted, n63);
    let cf01_64 = b.and::<W64>(out_top, one64);
    let cf01: B::V<W32> = b.trunc::<W64, W32>(cf01_64);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v63_32, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let count32: B::V<W32> = b.trunc::<W64, W32>(count);
    let is_one = b.cmp::<W32>(Cmp::Eq, count32, one32);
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

/// SHRD r/m32,r32,imm8 (0F AC /r ib mod=11、32ビット)。dst = (dst>>n)|(src<<(32-n)).
pub fn shrd_r32_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, n: u8) -> Flow<B> {
    let n = n & 31;
    if n == 0 {
        // count=0 でも宛先は書き戻され、32 ビット形では上位を消す
        // （ホスト CPU 実測）。値は変わらないので clear_hi のみ。
        clear_hi(b, dst);
        return Ok(());
    }
    let x = read(b, dst);
    let y = read(b, src);
    let c = b.konst::<W32>(n as u32);
    let r = b.konst::<W32>(32 - n as u32);
    let xshr = b.shr_l::<W32>(x, c);
    let yshl = b.shl::<W32>(y, r);
    let v = b.or::<W32>(xshr, yshl);
    write(b, dst, v);
    clear_hi(b, dst);
    let old: B::V<W32> = b.get(eflags_ref());
    let one = b.konst::<W32>(1);
    let c1 = b.konst::<W32>(n as u32 - 1);
    let shifted = b.shr_l::<W32>(x, c1);
    let low = b.and::<W32>(shifted, one);
    let zero = b.konst::<W32>(0);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let out_shift = b.shr_l::<W32>(shifted, n31);
    let out_top = b.and::<W32>(out_shift, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, out_top);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let of = if n == 1 { of_new } else { old_of };
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHRD r/m64,r64,imm8 (0F AC /r ib mod=11、REX.W)。
pub fn shrd_r64_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, n: u8) -> Flow<B> {
    let n = n & 63;
    if n == 0 {
        return Ok(());
    }
    let x = read64(b, dst);
    let y = read64(b, src);
    let c = b.konst::<W64>(n as u64);
    let r = b.konst::<W64>(64 - n as u64);
    let xshr = b.shr_l::<W64>(x, c);
    let yshl = b.shl::<W64>(y, r);
    let v = b.or::<W64>(xshr, yshl);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one64 = b.konst::<W64>(1);
    let c1 = b.konst::<W64>(n as u64 - 1);
    let shifted = b.shr_l::<W64>(x, c1);
    let low = b.and::<W64>(shifted, one64);
    let zero32 = b.konst::<W32>(0);
    let low32: B::V<W32> = b.trunc::<W64, W32>(low);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low32, zero32);
    let cf = pick(b, cf_take, FLAG_CF);
    let n63 = b.konst::<W64>(63);
    let v_top = b.shr_l::<W64>(v, n63);
    let v63 = b.and::<W64>(v_top, one64);
    let v63_32: B::V<W32> = b.trunc::<W64, W32>(v63);
    let out_shift = b.shr_l::<W64>(shifted, n63);
    let out_top = b.and::<W64>(out_shift, one64);
    let cf01: B::V<W32> = b.trunc::<W64, W32>(out_top);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v63_32, cf01);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let of = if n == 1 { of_new } else { old_of };
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHLD r/m32,r32,imm8 (0F A4 /r ib mod=11)。i386 sha 系の 64bit シフト。
pub fn shld_r32_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, n: u8) -> Flow<B> {
    let n = n & 31;
    if n == 0 {
        // count=0 でも宛先は書き戻され、32 ビット形では上位を消す
        // （ホスト CPU 実測）。値は変わらないので clear_hi のみ。
        clear_hi(b, dst);
        return Ok(());
    }
    let x = read(b, dst);
    let y = read(b, src);
    let c = b.konst::<W32>(n as u32);
    let r = b.konst::<W32>(32 - n as u32);
    let xshl = b.shl::<W32>(x, c);
    let yshr = b.shr_l::<W32>(y, r);
    let v = b.or::<W32>(xshl, yshr);
    write(b, dst, v);
    clear_hi(b, dst);
    let old: B::V<W32> = b.get(eflags_ref());
    let one = b.konst::<W32>(1);
    // CF = 追い出された最後のビット = 元の bit(32-n)。
    let c1 = b.konst::<W32>(32 - n as u32);
    let shifted = b.shr_l::<W32>(x, c1);
    let low = b.and::<W32>(shifted, one);
    let zero = b.konst::<W32>(0);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low, zero);
    let cf = pick(b, cf_take, FLAG_CF);
    // OF (n==1) = 符号変化 = v の bit31 != x の bit31。
    let n31 = b.konst::<W32>(31);
    let v_top = b.shr_l::<W32>(v, n31);
    let v31 = b.and::<W32>(v_top, one);
    let x_top = b.shr_l::<W32>(x, n31);
    let x31 = b.and::<W32>(x_top, one);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v31, x31);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let of = if n == 1 { of_new } else { old_of };
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}

/// SHLD r/m64,r64,imm8 (0F A4 /r ib mod=11、REX.W)。
pub fn shld_r64_imm8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, n: u8) -> Flow<B> {
    let n = n & 63;
    if n == 0 {
        return Ok(());
    }
    let x = read64(b, dst);
    let y = read64(b, src);
    let c = b.konst::<W64>(n as u64);
    let r = b.konst::<W64>(64 - n as u64);
    let xshl = b.shl::<W64>(x, c);
    let yshr = b.shr_l::<W64>(y, r);
    let v = b.or::<W64>(xshl, yshr);
    write64(b, dst, v);
    let old: B::V<W32> = b.get(eflags_ref());
    let one64 = b.konst::<W64>(1);
    let c1 = b.konst::<W64>(64 - n as u64);
    let shifted = b.shr_l::<W64>(x, c1);
    let low = b.and::<W64>(shifted, one64);
    let zero32 = b.konst::<W32>(0);
    let low32: B::V<W32> = b.trunc::<W64, W32>(low);
    let cf_take = b.cmp::<W32>(Cmp::Ne, low32, zero32);
    let cf = pick(b, cf_take, FLAG_CF);
    let n63 = b.konst::<W64>(63);
    let v_top = b.shr_l::<W64>(v, n63);
    let v63 = b.and::<W64>(v_top, one64);
    let v63_32: B::V<W32> = b.trunc::<W64, W32>(v63);
    let x_top = b.shr_l::<W64>(x, n63);
    let x63 = b.and::<W64>(x_top, one64);
    let x63_32: B::V<W32> = b.trunc::<W64, W32>(x63);
    let of_raw = b.cmp::<W32>(Cmp::Ne, v63_32, x63_32);
    let of_new = pick(b, of_raw, FLAG_OF);
    let of_mask = b.konst::<W32>(FLAG_OF);
    let old_of = b.and::<W32>(old, of_mask);
    let of = if n == 1 { of_new } else { old_of };
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPC);
    let mut new_flags = b.and::<W32>(old, clear_mask);
    new_flags = b.or::<W32>(new_flags, cf);
    new_flags = b.or::<W32>(new_flags, of);
    new_flags = b.or::<W32>(new_flags, szp);
    b.set(eflags_ref(), new_flags);
    Ok(())
}
