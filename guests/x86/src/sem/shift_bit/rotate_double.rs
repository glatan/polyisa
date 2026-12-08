// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ローテート・倍長シフト・バイト順反転命令（ROL・ROR・SHLD・SHRD・BSWAP）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::super::flags::{
    FLAG_CF, FLAG_OF, FLAG_OSZPC, FLAG_PF, FLAG_SF, FLAG_ZF, pick, szp_bits,
};
use super::super::state::{
    Gpr, clear_hi, eflags_ref, read, read8, read16, read64, write, write16, write64,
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
