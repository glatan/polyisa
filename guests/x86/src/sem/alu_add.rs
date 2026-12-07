// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 加算系整数演算（ADD・ADC・INC・XADD）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128, Width};

use super::flags::{
    FLAG_CF, FLAG_OF, FLAG_OSZPCA, af_bit, cf_num, pick, szp_bits, update_add_flags,
    update_addc_flags,
};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, clear_hi, eff_addr, eff_addr32, eflags_ref, read, read8, read16,
    read64, sib_addr_scaled, sib_addr_scaled_abs, write, write8, write16, write64,
};

/// ADD r/m16,imm16 (66 81 /0 mod=11)。下位16ビットのみ書き換え、上位は保持. 6 旗を更新する。
pub fn add_rm16_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u16) -> Flow<B> {
    let y = b.konst::<W16>(imm);
    let x = read16(b, dst);
    let v = b.add::<W16>(x, y);
    write16(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD [base],imm8 (80 /0 SIB mod=00, no_index)。8ビット加算。
pub fn add_rm8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.add::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD [base+index*scale],imm8 (80 /0 SIB mod=00)。8ビット加算。
pub fn add_rm8_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.add::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD [base+disp8],imm8 (80 /0 mod=01)。8ビット加算。
pub fn add_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.add::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD [base+index*scale+disp8],imm8 (80 /0 SIB mod=01)。i386 sha3sum 0x80f0868 対応。
pub fn add_rm8_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.add::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// INC r32。32ビットで包む。CF 以外の 5 旗を更新する（CF は保存）。
pub fn inc_r32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read(b, rd);
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    write(b, rd, v);
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC EAX。32ビットで包む。CF 以外の 5 旗を更新する（CF は保存）。
pub fn inc_eax<B: Backend>(b: &mut B) -> Flow<B> {
    inc_r32(b, Gpr::eax())
}

/// INC r8 (FE /0 mod=11)。CF は残し、残りの演算旗を 8 ビットで更新する。
pub fn inc_r8<B: Backend>(b: &mut B, rd: Gpr, high: bool) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read8(b, rd, high);
    let one = b.konst::<W8>(1);
    let v = b.add::<W8>(x, one);
    write8(b, rd, high, v);
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m8 [RIP+disp32] (FE /0 mod=00 rm=101)。nologin 0x45972a 対応。
pub fn inc_m8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let one = b.konst::<W8>(1);
    let v = b.add::<W8>(x, one);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m8 [disp32] (FE /0 mod=00 rm=101)。i386 絶対番地形。CF は残す。
pub fn inc_m8_abs<B: Backend>(b: &mut B, disp: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = b.konst::<W64>(u64::from(disp));
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let one = b.konst::<W8>(1);
    let v = b.add::<W8>(x, one);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base] (FF /0 mod=00)。CF 以外の 5 旗を更新する（CF は保存）。
pub fn inc_r32_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base+disp8] (FF /0 mod=01)。
pub fn inc_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base+disp32] (FF /0 mod=10)。CF は保存する。
pub fn inc_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m16 [base+disp32] (66 FF /0 mod=10)。CF は保存する。
pub fn inc_r16_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let one = b.konst::<W16>(1);
    let v = b.add::<W16>(x, one);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m16 [base+index*scale+disp32] (66 FF /0 SIB mod=10)。gzip 0x484ac0 対応。CF は保存する。
pub fn inc_r16_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let one = b.konst::<W16>(1);
    let v = b.add::<W16>(x, one);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base+index*scale+disp32] (FF /0 SIB mod=10)。CF は保存する。
pub fn inc_r32_sibd32<B: Backend>(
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
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base+index*scale] (FF /0 SIB mod=00)。CF 以外の 5 旗を更新する。sed 0x4ca2c7 対応。
pub fn inc_r32_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [base+index*scale+disp8] (FF /0 SIB mod=01)。
pub fn inc_r32_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [RIP+disp32] (FF /0 mod=00 rm=101)。sed 0x5bdcc0 対応。
pub fn inc_r32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// INC m32 [disp32] 絶対番地 (FF /0 mod=00 rm=101、32ビット)。CF 以外の 5 旗を更新する。
pub fn inc_r32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let one = b.konst::<W32>(1);
    let v = b.add::<W32>(x, one);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// ADD EAX, imm32。32ビットで包み、6 旗を更新する。
pub fn add_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr::eax());
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    write(b, Gpr::eax(), v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r/m32, r32 (ModRM register-direct 01 /r、mod=11)。
/// 方向は dst=rm、src=reg。6 旗を更新する。
pub fn add_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r/m32, imm8。imm8 は符号拡張する。6 旗を更新する。
pub fn add_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r/m64, imm8。imm8 は符号拡張する。6 旗を更新する。
pub fn add_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32, imm8 [base+disp8] (83 /0 mod=01)。imm8 は符号拡張する。
pub fn add_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64, imm8 [base+disp8] (83 /0 mod=01, REX.W)。
pub fn add_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32, imm8 [base] (83 /0 mod=00)。
pub fn add_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64, imm8 [base] (83 /0 mod=00, REX.W)。
pub fn add_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32, imm8 [base+disp32] (83 /0 mod=10)。
pub fn add_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64, imm8 [base+disp32] (83 /0 mod=10, REX.W)。
pub fn add_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADC r/m32, imm8。CF を足し込んで 6 旗を更新する。
pub fn adc_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    write(b, dst, v);
    let n32 = b.konst::<W64>(32);
    let carry = b.shr_l::<W64>(t, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, carry, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, v);
    let c2 = b.xor::<W32>(y1, v);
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

/// ADC m32, r32 [base+disp8] (11 /r mod=01)。CF を足し込み 6 旗を更新する。
/// i386 musl の 64 ビット演算が連鎖して使う。
pub fn adc_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC m32, imm8 [base+disp8] (83 /2 mod=01)。imm8 は符号拡張し、CF も足す。
pub fn adc_m32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC m32, imm8 [base+index*scale+disp8] (83 /2 SIB mod=01)。i386 strings 0x806359d 対応。
pub fn adc_m32_imm8_sibd<B: Backend>(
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
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC m32, r32 [base+index*scale+disp8] (11 /r SIB mod=01)。CF を足し込み 6 旗を更新する。
pub fn adc_m32_r32_sibd<B: Backend>(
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
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC の旗更新。`t` は x+y+cf の 64 ビット和、`y1` は y+cf の 32 ビット値。
fn adc_flags32<B: Backend>(b: &mut B, t: B::V<W64>, x: B::V<W32>, y1: B::V<W32>, v: B::V<W32>) {
    let n32 = b.konst::<W64>(32);
    let carry = b.shr_l::<W64>(t, n32);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, carry, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W32>(x, v);
    let c2 = b.xor::<W32>(y1, v);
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
}

/// ADC AL, imm8 (14 ib)。CF を足し込み 6 旗を更新する。
pub fn adc_al_imm<B: Backend>(b: &mut B, imm: u8) -> Flow<B> {
    let x = read8(b, Gpr::eax(), false);
    let y = b.konst::<W8>(imm);
    let c32 = cf_num(b);
    let c: B::V<W8> = b.trunc::<W32, W8>(c32);
    let y1 = b.add::<W8>(y, c);
    let x64 = b.zext::<W8, W64>(x);
    let y64 = b.zext::<W8, W64>(y);
    let c64 = b.zext::<W8, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W8> = b.trunc::<W64, W8>(t);
    write8(b, Gpr::eax(), false, v);
    let n8 = b.konst::<W64>(8);
    let carry = b.shr_l::<W64>(t, n8);
    let zero64 = b.konst::<W64>(0);
    let cf_take = b.cmp::<W64>(Cmp::Ne, carry, zero64);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W8>(x, v);
    let c2 = b.xor::<W8>(y1, v);
    let s = b.and::<W8>(a, c2);
    let n7 = b.konst::<W8>(7);
    let s7 = b.shr_l::<W8>(s, n7);
    let zero = b.konst::<W8>(0);
    let of_take = b.cmp::<W8>(Cmp::Ne, s7, zero);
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

/// ADC r/m64, imm8。CF を足し込んで 6 旗を更新する。
pub fn adc_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.add::<W128>(x128, y128);
    let t = b.add::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    let n64 = b.konst::<W128>(64);
    let carry = b.shr_l::<W128>(t, n64);
    let zero128 = b.konst::<W128>(W128::from_u128(0));
    let cf_take = b.cmp::<W128>(Cmp::Ne, carry, zero128);
    let cf = pick(b, cf_take, FLAG_CF);
    let c64 = b.trunc::<W128, W64>(c128);
    let y1 = b.add::<W64>(y, c64);
    let a = b.xor::<W64>(x, v);
    let c2 = b.xor::<W64>(y1, v);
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

/// SUB r/m32, imm8。imm8 は符号拡張する。6 旗を更新する。
/// ADC r/m32, r32。CF を足し込んで 6 旗を更新する。
pub fn adc_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let c = cf_num(b);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    write(b, dst, v);
    update_addc_flags(b, x, y, c, v);
    Ok(())
}

/// ADC r/m64, r64 (REX.W)。CF を足し込んで 6 旗を更新する。
pub fn adc_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.add::<W128>(x128, y128);
    let t = b.add::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    let c64 = b.trunc::<W128, W64>(c128);
    update_addc_flags(b, x, y, c64, v);
    Ok(())
}

/// SUB r/m32, imm32。6 旗を更新する。
/// ADC r/m32, imm32。CF を足し込んで 6 旗を更新する。
pub fn adc_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADD r/m32, imm32。6 旗を更新する。
pub fn add_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r/m64, imm32 (REX.W)。imm32 は符号拡張し、6 旗を更新する。
pub fn add_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,imm32 [base+disp8] (81 /0 SIB mod=01、index なし)。
pub fn add_rm32_imm_disp8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,imm32 [base+disp8] (81 /0 SIB mod=01、REX.W、index なし)。imm32 は符号拡張する。
pub fn add_rm64_imm_disp8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,imm32 [base+index*scale+disp8] (81 /0 SIB mod=01)。
pub fn add_rm32_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,imm32 [base+index*scale+disp8] (81 /0 SIB mod=01、REX.W)。imm32 は符号拡張する。
pub fn add_rm64_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// OR r/m64, imm32 (REX.W)。imm32 は符号拡張し、5 旗を更新する。
/// ADC r/m64, imm32 (REX.W + 81 /2)。imm32 は符号拡張し、CF を足す。
pub fn adc_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let c = cf_num(b);
    let x128 = b.zext::<W64, W128>(x);
    let y128 = b.zext::<W64, W128>(y);
    let c128 = b.zext::<W32, W128>(c);
    let t1 = b.add::<W128>(x128, y128);
    let t = b.add::<W128>(t1, c128);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    write64(b, dst, v);
    // 旗は加算として更新（CF/OF の厳密化は本格実装で詰める）。
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r/m64, r64 (REX.W + 01 /r)。6 旗を更新する。
pub fn add_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [RIP+disp32]。32ビットで包み、6旗を更新する。
pub fn add_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [RIP+disp32] (REX.W)。64ビットで包み、6旗を更新する。
pub fn add_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [base] (mod=00)。32ビットで包み、6旗を更新する。
/// ADD r16, [base] (66 03 /r mod=00)。gzip 0x4847b9 の addw (%rcx), %ax。上位は残す。
pub fn add_r16_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let y: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let x = read16(b, dst);
    let v = b.add::<W16>(x, y);
    write16(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r16, [base+disp8] (66 03 /r mod=01)。i386 gzip 0x80c381f 対応。
pub fn add_r16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let y: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let x = read16(b, dst);
    let v = b.add::<W16>(x, y);
    write16(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

pub fn add_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [base] (mod=00, REX.W)。64ビットで包み、6旗を更新する。
pub fn add_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [base+disp8] (03 /r mod=01)。
pub fn add_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [base+disp8] (03 /r mod=01, REX.W)。
pub fn add_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, m32 SIB+disp8 (no_index)。dst に mem32 を足す。
pub fn add_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, m64 SIB+disp8 (no_index, REX.W)。dst に mem64 を足す。
pub fn add_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, m32 [base+index*scale+disp8] (03 /r SIB mod=01)。sha1sum 0x5cab68 対応。
pub fn add_r32_sibd_indexed<B: Backend>(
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
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, m32 [base+index*scale+disp32] (03 /r SIB mod=10)。
pub fn add_r32_sibd32<B: Backend>(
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
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, m64 [base+index*scale+disp32] (03 /r SIB mod=10, REX.W)。
pub fn add_r64_sibd32<B: Backend>(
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
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, m64 [base+index*scale+disp8] (03 /r SIB mod=01, REX.W)。
pub fn add_r64_sibd_indexed<B: Backend>(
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
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [index*scale+disp32] (01 /r SIB mod=00 base=直接番地)。
pub fn add_m32_r32_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [index*scale+disp32] (01 /r SIB mod=00 base=直接番地, REX.W)。
pub fn add_m64_r64_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [disp32] (01 /r SIB mod=00、index なし, REX.W)。
pub fn add_m64_r64_abs<B: Backend>(b: &mut B, disp: i32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base+index*scale] (01 /r SIB mod=00)。sort 0x4d2c0d 対応。
pub fn add_m32_r32_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [base+index*scale] (01 /r SIB mod=00, REX.W)。
pub fn add_m64_r64_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base+index*scale+disp8] (01 /r SIB mod=01)。
pub fn add_m32_r32_sibd<B: Backend>(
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
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base+index*scale+disp32] (01 /r SIB mod=10)。
/// ADD m16, r16 [base+disp32] (66 01 /r mod=10)。上位は触らない。
pub fn add_m16_r16_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.add::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m16, r16 [base+index*scale+disp32] (66 01 /r SIB mod=10)。gzip 0x484a11 対応。
pub fn add_m16_r16_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.add::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

pub fn add_m32_r32_sibd32<B: Backend>(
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
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [base+index*scale+disp32] (01 /r SIB mod=10, REX.W)。
pub fn add_m64_r64_sibd32<B: Backend>(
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
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m16,imm8 [base+index*scale] (66 83 /0 SIB mod=00)。
pub fn add_m16_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.add::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [base+disp32] (03 /r mod=10)。
pub fn add_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [base+disp32] (03 /r mod=10, REX.W)。
pub fn add_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADC r32, [RIP+disp32] (13 /r RIP)。
pub fn adc_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [RIP+disp32] (13 /r RIP, REX.W)。
pub fn adc_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [disp32] abs (32ビット)。
pub fn adc_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [base] (13 /r mod=00)。
pub fn adc_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [base] (13 /r mod=00, REX.W)。
pub fn adc_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [base+disp8] (13 /r mod=01)。
pub fn adc_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [base+disp8] (13 /r mod=01, REX.W)。
pub fn adc_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [base+index*scale+disp8] (13 /r SIB mod=01)。i386 musl の 64bit 演算。
pub fn adc_r32_sibd<B: Backend>(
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
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [base+index*scale+disp8] (13 /r SIB mod=01, REX.W)。
pub fn adc_r64_sibd<B: Backend>(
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
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [base+disp32] (13 /r mod=10)。
pub fn adc_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [base+disp32] (13 /r mod=10, REX.W)。
pub fn adc_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r32, [index*scale+disp32] (13 /r SIB mod=00 base=101)。i386 sha512sum 0x80effe5 対応。
pub fn adc_r32_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let cf = cf_num(b);
    let y1 = b.add::<W32>(y, cf);
    let v0 = b.add::<W32>(x, y);
    let v = b.add::<W32>(v0, cf);
    write(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [index*scale+disp32] (13 /r SIB mod=00 base=101、REX.W)。
pub fn adc_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC r64, [disp32] (13 /r 直接番地、REX.W)。
pub fn adc_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    write64(b, dst, v);
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADD r32, [disp32] (32ビット絶対番地).
pub fn add_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [disp32] abs (REX.W + SIB 直接番地)。64ビットで包み、6旗を更新する。
pub fn add_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, FS:[disp32] (FS 上書き + SIB 直接番地)。FS base からの32bit加算。
pub fn add_r32_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, FS:[disp32] (FS 上書き + SIB 直接番地、REX.W)。FS base からの64bit加算。
pub fn add_r64_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [idx*scale+disp32] abs (03 SIB 直接番地、索引あり)。32ビットで包む。
pub fn add_r32_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [idx*scale+disp32] abs (03 SIB 直接番地、索引あり、REX.W)。64ビットで包む。
pub fn add_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32, imm32 RIP (81 05)。32ビット ADD し、6 旗を更新する。
pub fn add_rm32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD [disp32], imm32 (32ビット絶対番地).
pub fn add_rm32_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base] (01 /r mod=00)。
pub fn add_m32_r32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [base] (01 /r mod=00, REX.W)。
pub fn add_m64_r64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base+disp8] (01 /r mod=01)。
pub fn add_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [base+disp8] (01 /r mod=01, REX.W)。
pub fn add_m64_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [base+disp32] (01 /r mod=10)。
pub fn add_m32_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [base+disp32] (01 /r mod=10, REX.W)。
pub fn add_m64_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [RIP+disp32] (01 /r RIP)。
pub fn add_m32_r32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,r64 [RIP+disp32] (01 /r RIP, REX.W)。
pub fn add_m64_r64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,r32 [disp32] abs (32ビット)。
pub fn add_m32_r32_abs<B: Backend>(b: &mut B, addr32: u32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,imm8 [RIP+disp32] (83 /0 RIP)。
pub fn add_rm32_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,imm8 [RIP+disp32] (83 /0 RIP, REX.W)。
pub fn add_rm64_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,imm8 [disp32] abs (32ビット)。
pub fn add_rm32_imm8_abs<B: Backend>(b: &mut B, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// INC r64 (REX.W + FF /0)。64ビットで包む。CF 以外の 5 旗を更新する（CF は保存）。
pub fn inc_r64<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let cf_mask = b.konst::<W32>(FLAG_CF);
    let all_flags = b.get(eflags_ref());
    let saved_cf = b.and::<W32>(all_flags, cf_mask);
    let x = read64(b, rd);
    let one = b.konst::<W64>(1);
    let v = b.add::<W64>(x, one);
    write64(b, rd, v);
    update_add_flags(b, x, one, v);
    let f = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, saved_cf);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// XADD r32, m32 [base] (0F C1 mod=00)。dst とメモリを交換加算し、ADD の旗を立てる。
pub fn xadd_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, x);
    clear_hi(b, dst);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// XADD r32, m32 [RIP+disp32] (0F C1 mod=00 rm=101)。LOCK は無視。
pub fn xadd_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, x);
    clear_hi(b, dst);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m32,imm8 [base+index*scale+disp8] (83 /0 SIB mod=01)。test 0x5b1d4e 対応。
pub fn add_rm32_imm8_sibd<B: Backend>(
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
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,imm8 [base+index*scale+disp8] (83 /0 SIB mod=01, REX.W)。test 0x5b1d4e 対応。
pub fn add_rm64_imm8_sibd<B: Backend>(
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
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r32, [base+index*scale] (03 /r SIB mod=00)。md5sum 0x5ca46d 対応。
pub fn add_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.add::<W32>(x, y);
    write(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD r64, [base+index*scale] (03 /r SIB mod=00, REX.W)。
pub fn add_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.add::<W64>(x, y);
    write64(b, dst, v);
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADC m32,r32 [base+index*scale+disp32] (11 /r SIB mod=10)。i386 iostat 0x808b68d 対応。
pub fn adc_m32_r32_sibd32<B: Backend>(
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
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC m64,r64 [base+index*scale+disp32] (11 /r SIB mod=10, REX.W)。
pub fn adc_m64_r64_sibd32<B: Backend>(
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
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let x64 = b.zext::<W64, W128>(x);
    let y164 = b.zext::<W64, W128>(y1);
    let t = b.add::<W128>(x64, y164);
    let v: B::V<W64> = b.trunc::<W128, W64>(t);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADC m32,r32 [base+disp32] (11 /r mod=10)。
pub fn adc_m32_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let c = cf_num(b);
    let y1 = b.add::<W32>(y, c);
    let x64 = b.zext::<W32, W64>(x);
    let y64 = b.zext::<W32, W64>(y);
    let c64 = b.zext::<W32, W64>(c);
    let t1 = b.add::<W64>(x64, y64);
    let t = b.add::<W64>(t1, c64);
    let v: B::V<W32> = b.trunc::<W64, W32>(t);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    adc_flags32(b, t, x, y1, v);
    Ok(())
}

/// ADC m64,r64 [base+disp32] (11 /r mod=10, REX.W)。
pub fn adc_m64_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let cf = cf_num(b);
    let c64 = b.zext::<W32, W64>(cf);
    let y1 = b.add::<W64>(y, c64);
    let v0 = b.add::<W64>(x, y);
    let v = b.add::<W64>(v0, c64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y1, v);
    Ok(())
}

/// ADD m32,imm32 [base+disp32] (81 /0 mod=10)。i386 script 0x80baae0 対応。
pub fn add_rm32_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.add::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}

/// ADD m64,imm32 [base+disp32] (81 /0 mod=10、REX.W)。imm32 は符号拡張する。
pub fn add_rm64_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.add::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_add_flags(b, x, y, v);
    Ok(())
}
