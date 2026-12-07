// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 論理演算（AND・OR・XOR・NOT）の意味論である。

use polyisa_sem::{Backend, Flow, W8, W16, W32, W64};

use super::flags::update_logic_flags;
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, read, read8, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write, write8, write16, write64,
};

/// OR AL,imm8。OR 結果で 5 旗を更新する（CF=0、OF=0）。
pub fn or_al_imm<B: Backend>(b: &mut B, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let x32 = read(b, Gpr(0));
    let x: B::V<W8> = b.trunc::<W32, W8>(x32);
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    // AL のみ書き換え、上位は保持。
    let mask = b.konst::<W32>(0xFFFF_FF00);
    let preserved = b.and::<W32>(x32, mask);
    let ext32 = b.zext::<W8, W32>(v);
    let nv = b.or::<W32>(preserved, ext32);
    write(b, Gpr(0), nv);
    update_logic_flags(b, v);
    Ok(())
}

/// AND AX,imm16 (66 25)。AX のみ書き換え、上位16ビットは保持. 5 旗を更新する。
pub fn and_ax_imm16<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let x = read16(b, Gpr(0));
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    // AX のみ書き換え、上位は保持。
    write16(b, Gpr(0), v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m16,imm16 (66 81 /4 mod=11)。下位16ビットのみ書き換え、上位は保持. 5 旗を更新する。
pub fn and_rm16_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u16) -> Flow<B> {
    let y = b.konst::<W16>(imm);
    let x = read16(b, dst);
    let v = b.and::<W16>(x, y);
    write16(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND m16,imm16 [base] (66 81 /4 mod=00)。mim 0x458c3a 対応。
pub fn and_rm16_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// NOT r/m32。ビット反転し、旗は変えない。
pub fn not_rm32<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let v = b.not::<W32>(x);
    write(b, dst, v);
    Ok(())
}

/// NOT r/m64 (REX.W)。ビット反転し、旗は変えない。
pub fn not_rm64<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let v = b.not::<W64>(x);
    write64(b, dst, v);
    Ok(())
}

/// OR m32,imm8 RIP (83 0D)。32ビット OR し、5 旗を更新する。
pub fn or_rm32_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [disp32],imm8 (32ビット絶対番地).
pub fn or_rm32_imm8_abs<B: Backend>(b: &mut B, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 RIP (83 25)。32ビット AND し、5 旗を更新する。
pub fn and_rm32_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND [disp32],imm8 (32ビット絶対番地).
pub fn and_rm32_imm8_abs<B: Backend>(b: &mut B, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8,imm8。AND 結果で 5 旗を更新する（CF=0、OF=0）。
pub fn and_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    write8(b, dst, high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m8,imm8。OR 結果で 5 旗を更新する（CF=0、OF=0）。
pub fn or_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    write8(b, dst, high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m8,imm8。XOR 結果で 5 旗を更新する（CF=0、OF=0）。
pub fn xor_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.xor::<W8>(x, y);
    write8(b, dst, high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m8,imm8 [base+disp32] (80 /1 mod=10、SIBなし)。メモリを読んで OR し、書き戻す。
pub fn or_rm8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m8,imm8 [base] (80 /1 mod=00、SIBなし)。
pub fn or_rm8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [base+index*scale],imm8 (80 /1 SIB mod=00)。8ビット OR.
pub fn or_rm8_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m8,imm8 [base+disp8] (80 /1 mod=01、SIBなし)。
pub fn or_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base+disp8],imm8 (80 /6 mod=01, no_index)。8ビット XOR し、書き戻す。iostat 0x448a1f 対応。
pub fn xor_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m8,imm8 [base+disp32] (80 /6 mod=10)。i386 iostat 0x808b743 対応。
pub fn xor_rm8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base+index*scale+disp8],imm8 (80 /6 SIB mod=01)。8ビット XOR.
pub fn xor_rm8_imm_sibd<B: Backend>(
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
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base],imm8 (80 /6 SIB mod=00, no_index)。8ビット XOR.
pub fn xor_rm8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base+index*scale],imm8 (80 /6 SIB mod=00)。8ビット XOR.
pub fn xor_rm8_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [base+index*scale+disp8],imm8 (80 /1 SIB mod=01)。8ビット OR.
pub fn or_rm8_imm_sibd<B: Backend>(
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
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8,imm8 [base+disp32] (80 /4 mod=10)。8ビット AND し、書き戻す。
pub fn and_rm8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8,imm8 [base+disp8] (80 /4 mod=01)。grep 0x442d1d 対応。
pub fn and_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8,imm8 SIB+disp8 (80 /4 SIB mod=01)。grep 0x434710 対応。
pub fn and_rm8_imm_sibd<B: Backend>(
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
    let v = b.and::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8,imm8 SIB+disp32 (80 /4 SIB mod=10)。nologin 0x454247 対応。
pub fn and_rm8_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND EAX, imm32。結果を書き、5 旗を更新する（CF=0、OF=0）。
pub fn and_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    write(b, Gpr(0), v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR AX,imm16 (66 0D)。AX のみ書き換え、上位16ビットは保持. seq 0x4d74c9 対応。
pub fn or_ax_imm16<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let x = read16(b, Gpr(0));
    let y = b.konst::<W16>(imm);
    let v = b.or::<W16>(x, y);
    write16(b, Gpr(0), v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR EAX, imm32。結果を書き、5 旗を更新する（CF=0、OF=0）。
pub fn or_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    write(b, Gpr(0), v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR EAX, imm32。結果を書き、5 旗を更新する（CF=0、OF=0）。
pub fn xor_imm<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.xor::<W32>(x, y);
    write(b, Gpr(0), v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m32, r32。結果を dst に書き、5 旗を更新する（CF=0、OF=0）。
pub fn and_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m64, r64 (REX.W)。
pub fn and_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m32, r32。結果を dst に書き、5 旗を更新する（CF=0、OF=0）。
pub fn or_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m64, r64 (REX.W)。
pub fn or_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r16, r16 (66 31 /r mod=11)。下位 16 ビットだけ排他的論理和し、上位は残す。pgrep 0x44b572 対応。
pub fn xor_rm16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read16(b, dst);
    let y = read16(b, src);
    let v = b.xor::<W16>(x, y);
    write16(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m32, r32。結果を dst に書き、5 旗を更新する（CF=0、OF=0）。
/// 31 C0（XOR EAX,EAX のゼロ化イディオム）はこの汎用形で扱う。
pub fn xor_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m64, r64 (REX.W)。
pub fn xor_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m32, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn and_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m32, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn or_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m64, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn or_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m32, imm32。5 旗を更新する（CF=0、OF=0）。
pub fn or_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

pub fn or_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m32, imm32。5 旗を更新する（CF=0、OF=0）。
pub fn and_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m64, imm32 (REX.W)。imm32 は符号拡張し、5 旗を更新する。
pub fn and_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m32, imm32。5 旗を更新する（CF=0、OF=0）。
pub fn xor_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m64, imm32 (REX.W)。imm32 は符号拡張し、5 旗を更新する。
pub fn xor_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m32, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn xor_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m64, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn xor_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32, imm8 [base+disp8] (83 /6 mod=01)。
pub fn xor_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64, imm8 [base+disp8] (83 /6 mod=01, REX.W)。
pub fn xor_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32, imm8 [base+index*scale+disp8] (83 /6 SIB mod=01)。
pub fn xor_rm32_imm8_sibd<B: Backend>(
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
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64, imm8 [base+index*scale+disp8] (83 /6 SIB mod=01, REX.W)。
pub fn xor_rm64_imm8_sibd<B: Backend>(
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
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32, imm8 [base] (83 /6 mod=00)。
pub fn xor_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64, imm8 [base] (83 /6 mod=00, REX.W)。
pub fn xor_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32, imm8 [base+disp32] (83 /6 mod=10)。
pub fn xor_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64, imm8 [base+disp32] (83 /6 mod=10, REX.W)。
pub fn xor_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m64, imm8。imm8 は符号拡張する。5 旗を更新する（CF=0、OF=0）。
pub fn and_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base] (33 /r mod=00)。
pub fn xor_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base] (33 /r mod=00, REX.W)。
pub fn xor_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base+disp8] (33 /r mod=01)。
pub fn xor_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base+disp8] (33 /r mod=01, REX.W)。
pub fn xor_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base+disp32] (33 /r mod=10)。
pub fn xor_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base+disp32] (33 /r mod=10, REX.W)。
pub fn xor_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [RIP+disp32] (33 /r RIP)。
pub fn xor_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [RIP+disp32] (33 /r RIP, REX.W)。
pub fn xor_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [disp32] abs (32ビット)。
pub fn xor_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [RIP+disp32] (23 /r RIP)。
pub fn and_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r64, [RIP+disp32] (23 /r RIP, REX.W)。
pub fn and_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [disp32] abs (32ビット)。
pub fn and_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [base] (23 /r mod=00)。
pub fn and_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r64, [base] (23 /r mod=00, REX.W)。
pub fn and_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [base+disp8] (23 /r mod=01)。
pub fn and_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r64, [base+disp8] (23 /r mod=01, REX.W)。
pub fn and_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [base+index*scale+disp8] (23 /r SIB mod=01)。seq 0x4d0d34 対応。
pub fn and_r32_sibd<B: Backend>(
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
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r64, [base+index*scale+disp8] (23 /r SIB mod=01, REX.W)。
pub fn and_r64_sibd<B: Backend>(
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
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r32, [base+index*scale] (23 /r SIB mod=00)。md5sum 0x9fd9e9 対応。
pub fn and_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    and_r32_sibd(b, dst, base, idx, shift, 0)
}

/// AND r64, [base+index*scale] (23 /r SIB mod=00、REX.W)。
pub fn and_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    and_r64_sibd(b, dst, base, idx, shift, 0)
}

/// AND r32, [base+disp32] (23 /r mod=10)。
pub fn and_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r16, [base+disp32] (66 23 /r mod=10)。下位 16 だけを更新し、上位は残す。
pub fn and_r16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let x = read16(b, dst);
    let v16 = b.and::<W16>(x, y);
    update_logic_flags(b, v16);
    write16(b, dst, v16);
    Ok(())
}

/// AND r32, [base+index*scale+disp32] (23 /r SIB mod=10)。
pub fn and_r32_sibd32<B: Backend>(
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
    let v = b.and::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r64, [base+index*scale+disp32] (23 /r SIB mod=10, REX.W)。
pub fn and_r64_sibd32<B: Backend>(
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
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r16, [base+index*scale+disp32] (66 23 /r SIB mod=10)。下位 16 だけを更新し、上位は残す。
pub fn and_r16_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let y: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let x = read16(b, dst);
    let v16 = b.and::<W16>(x, y);
    update_logic_flags(b, v16);
    write16(b, dst, v16);
    Ok(())
}

/// AND r64, [base+disp32] (23 /r mod=10, REX.W)。
pub fn and_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base] (0B /r mod=00)。
pub fn or_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base] (0B /r mod=00, REX.W)。
pub fn or_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base+index*scale] (0B /r SIB mod=00)。sed 0x5be0c9 対応。
pub fn or_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base+index*scale] (0B /r SIB mod=00, REX.W)。
pub fn or_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base+disp8] (0B /r mod=01)。
pub fn or_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base+index*scale+disp8] (0B /r SIB mod=01)。
pub fn or_r32_sibd_indexed<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base+index*scale+disp8] (0B /r SIB mod=01, REX.W)。
pub fn or_r64_sibd_indexed<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base+disp8] (0B /r mod=01, REX.W)。
pub fn or_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base+disp32] (0B /r mod=10)。
pub fn or_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base+disp32] (0B /r mod=10, REX.W)。
pub fn or_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [base+index*scale+disp32] (0B /r SIB mod=10)。
pub fn or_r32_sibd32<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [base+index*scale+disp32] (0B /r SIB mod=10, REX.W)。bzip2 0x480ec8 対応。
pub fn or_r64_sibd32<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND r8,m8 [base+disp32] (22 /r mod=10)。
pub fn and_r8_m8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.and::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,m8 [base+disp8] (0A /r mod=01)。8ビット OR し dst に書く。
pub fn or_r8_m8_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,m8 [base+disp32] (0A /r SIB mod=10, no_index)。
pub fn or_r8_m8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,m8 [base+index*scale+disp32] (0A /r SIB mod=10)。
pub fn or_r8_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,m8 [base+index*scale+disp8] (0A /r SIB mod=01)。
pub fn or_r8_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,r/m8 reg-direct (0A /r mod=11)。8ビット OR し dst に書く。
pub fn or_r8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let y: B::V<W8> = read8(b, src, src_high);
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8,m8 RIP (0A 05 + disp32)。find 0x5c44a7 対応。
pub fn or_r8_m8_rip<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    next_rip: u64,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r8, [disp32] (0A /r、i386 直接番地)。i386 find 0x80ea86e の or [abs],al 対応。
pub fn or_r8_m8_abs<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, addr32: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32, r32 RIP (09 05)。32ビット OR し、5 旗を更新する。
pub fn or_m32_r32_rip<B: Backend>(b: &mut B, src: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [disp32], r32 (32ビット絶対番地).
pub fn or_m32_r32_abs<B: Backend>(b: &mut B, src: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, m32 RIP (0B 15)。32ビット OR し、5 旗を更新する。
pub fn or_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [RIP+disp32] (0B /r RIP, REX.W)。
pub fn or_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [index*scale+disp32] (0B /r SIB mod=00 base=直接番地)。
pub fn or_r32_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [index*scale+disp32] (0B /r SIB mod=00 base=直接番地, REX.W)。
pub fn or_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r64, [disp32] (0B /r SIB mod=00 base=直接番地, no_index, REX.W)。
pub fn or_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.or::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR r32, [disp32] (32ビット絶対番地).
pub fn or_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.or::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32, imm32 RIP (81 0D)。32ビット OR し、5 旗を更新する。
pub fn or_rm32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [disp32], imm32 (32ビット絶対番地).
pub fn or_rm32_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32, imm32 RIP (81 25)。32ビット AND し、5 旗を更新する。
pub fn and_rm32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND [disp32], imm32 (32ビット絶対番地).
pub fn and_rm32_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r8,[base] (32 /r mod=00)。cksum 0x5c7fc7 対応。
pub fn xor_r8_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let x = read8(b, dst, dst_high);
    let v = b.xor::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR [base+disp8], r8 (08 /r SIB mod=01, no_index)。sed 0x4a87dd 対応。
pub fn or_m8_r8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [base+disp32], r8 (08 /r mod=10)。udhcpc 0x44426d 対応。
pub fn or_m8_r8_mem32<B: Backend>(
    b: &mut B,
    base: Gpr,
    disp: i32,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [base+index*scale+disp8], r8 (08 /r SIB mod=01)。
pub fn or_m8_r8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [rip+disp32], r8 (08 /r mod=00 rm=101)。hdparm 0x417721 対応。
pub fn or_m8_r8_rip<B: Backend>(
    b: &mut B,
    next_rip: u64,
    disp: i32,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR [disp32], r8 (08 /r mod=00 rm=101、32ビット)。
pub fn or_m8_r8_abs<B: Backend>(b: &mut B, addr32: u32, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.or::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR r/m8, r8 reg-direct (08 /r mod=11)。dst rm と src reg の OR で 5 旗を更新する。
pub fn or_m8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let y = read8(b, src, src_high);
    let v = b.or::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r/m8, r8 reg-direct (30 /r mod=11)。dst rm と src reg の XOR で 5 旗を更新する。
pub fn xor_m8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let y = read8(b, src, src_high);
    let v = b.xor::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base], r8 (30 /r SIB mod=00, no_index)。
pub fn xor_m8_r8_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR [base+index*scale], r8 (30 /r SIB mod=00)。
pub fn xor_m8_r8_sib<B: Backend>(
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
    let v = b.xor::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND r/m8, r8 reg-direct (20 /r mod=11)。dst rm と src reg の AND で 5 旗を更新する。
pub fn and_m8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let y = read8(b, src, src_high);
    let v = b.and::<W8>(x, y);
    write8(b, dst, dst_high, v);
    update_logic_flags(b, v);
    Ok(())
}

/// AND [base+disp8], r8 (20 /r mod=01)。nologin 0x45a07d の and %al,-0x1(%rdi)。
pub fn and_m8_r8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.and::<W8>(x, y);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 [base] (83 /4 mod=00)。
pub fn and_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm8 [base] (83 /4 mod=00, REX.W)。
pub fn and_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 [base+disp8] (83 /4 mod=01)。
pub fn and_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm8 [base+disp8] (83 /4 mod=01, REX.W)。
pub fn and_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m16,imm8 [base+disp8] (66 83 /4 mod=01)。16ビット AND で書戻す。
pub fn and_m16_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.and::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m16,imm8 [base+index*scale+disp8] (66 83 /4 SIB mod=01)。
pub fn and_m16_imm8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: i8,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.and::<W16>(x, y);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 [base+index*scale+disp8] (83 /4 SIB mod=01)。
pub fn and_rm32_imm8_sibd<B: Backend>(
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
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm8 [base+index*scale+disp8] (83 /4 SIB mod=01, REX.W)。
pub fn and_rm64_imm8_sibd<B: Backend>(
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
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm8 [base+index*scale+disp8] (83 /1 SIB mod=01)。
pub fn or_rm32_imm8_sibd<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm8 [base+index*scale+disp8] (83 /1 SIB mod=01, REX.W)。
pub fn or_rm64_imm8_sibd<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm8 [base+index*scale] (83 /1 SIB mod=00)。awk 0x4a1704 対応。
pub fn or_rm32_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm8 [base+index*scale] (83 /1 SIB mod=00, REX.W)。
pub fn or_rm64_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 [base+index*scale] (83 /4 SIB mod=00)。
pub fn and_rm32_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm8 [base+index*scale] (83 /4 SIB mod=00, REX.W)。
pub fn and_rm64_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm8 [base+disp32] (83 /4 mod=10)。
pub fn and_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm8 [base+disp32] (83 /4 mod=10, REX.W)。
pub fn and_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base+index*scale] (33 /r SIB mod=00)。
pub fn xor_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base+index*scale] (33 /r SIB mod=00, REX.W)。
pub fn xor_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base+index*scale+disp8] (33 /r SIB mod=01)。
pub fn xor_r32_sibd<B: Backend>(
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
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base+index*scale+disp8] (33 /r SIB mod=01, REX.W)。
pub fn xor_r64_sibd<B: Backend>(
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
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r32, [base+index*scale+disp32] (33 /r SIB mod=10)。
pub fn xor_r32_sibd32<B: Backend>(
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
    let v = b.xor::<W32>(x, y);
    write(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// XOR r64, [base+index*scale+disp32] (33 /r SIB mod=10, REX.W)。
pub fn xor_r64_sibd32<B: Backend>(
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
    let v = b.xor::<W64>(x, y);
    write64(b, dst, v);
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base] (09 /r mod=00)。
pub fn or_m32_r32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base] (09 /r mod=00, REX.W)。
pub fn or_m64_r64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base+disp8] (09 /r mod=01)。
pub fn or_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base+disp8] (09 /r mod=01, REX.W)。
pub fn or_m64_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,r32 [base+index*scale+disp8] (21 /r SIB mod=01)。i386 nologin 0x80968e5 対応。
pub fn and_m32_r32_sibd<B: Backend>(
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
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,r64 [base+index*scale+disp8] (21 /r SIB mod=01, REX.W)。
pub fn and_m64_r64_sibd<B: Backend>(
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
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,r32 [base+disp8] (21 /r mod=01)。
pub fn and_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,r64 [base+disp8] (21 /r mod=01, REX.W)。
pub fn and_m64_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base+disp32] (09 /r mod=10)。
pub fn or_m32_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base+index*scale+disp8] (09 /r SIB mod=01)。sed 0x400d55 対応。
pub fn or_m32_r32_sibd<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base+index*scale+disp8] (09 /r SIB mod=01, REX.W)。
pub fn or_m64_r64_sibd<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base+index*scale+disp32] (09 /r SIB mod=10)。
pub fn or_m32_r32_sibd32<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base+index*scale+disp32] (09 /r SIB mod=10, REX.W)。
pub fn or_m64_r64_sibd32<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,r32 [base+index*scale] (09 /r SIB mod=00)。
/// XOR m32,r32 [base] (31 /r mod=00)。
pub fn xor_m32_r32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,r64 [base] (REX.W 31 /r mod=00)。
pub fn xor_m64_r64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32,r32 [base+disp8] (31 /r mod=01)。
pub fn xor_m32_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32,r32 [base+index*scale+disp8] (31 /r SIB mod=01)。
pub fn xor_m32_r32_sibd<B: Backend>(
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
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,r64 [base+index*scale+disp8] (REX.W 31 /r SIB mod=01)。
pub fn xor_m64_r64_sibd<B: Backend>(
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
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,r64 [base+disp8] (REX.W 31 /r mod=01)。
pub fn xor_m64_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32,r32 [base+disp32] (31 /r mod=10)。
pub fn xor_m32_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,r64 [base+disp32] (REX.W 31 /r mod=10)。
pub fn xor_m64_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,r32 [base] (21 /r SIB mod=00 no_index)。
pub fn and_m32_r32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,r64 [base] (REX.W 21 /r SIB mod=00 no_index)。
pub fn and_m64_r64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,r32 [base+index*scale] (21 /r SIB mod=00)。bzip2 0x47f93d 対応。
pub fn and_m32_r32_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,r64 [base+index*scale] (REX.W 21 /r SIB mod=00)。
pub fn and_m64_r64_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

pub fn or_m32_r32_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, src: Gpr) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32, r32 [index*scale+disp32] (09 /r SIB mod=00、base なし)。
pub fn or_m32_r32_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64, r64 [index*scale+disp32] (09 /r SIB mod=00、base なし, REX.W)。dd 0x4cde65 対応。
pub fn or_m64_r64_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64, r64 [disp32] (09 /r SIB mod=00、index なし, REX.W)。
pub fn or_m64_r64_abs<B: Backend>(b: &mut B, disp: i32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base+index*scale] (09 /r SIB mod=00, REX.W)。
pub fn or_m64_r64_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, src: Gpr) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,r64 [base+disp32] (09 /r mod=10, REX.W)。
pub fn or_m64_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm8 [base] (83 /1 mod=00)。
pub fn or_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm32 [base+index*scale] (81 /1 SIB mod=00)。awk 0x4a4354 対応。
pub fn or_rm32_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm32 [base+index*scale] (81 /1 SIB mod=00, REX.W)。imm32 は符号拡張する。
pub fn or_rm64_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm32 [base] (81 /1 mod=00)。
pub fn or_rm32_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm32 [base+disp8] (81 /1 mod=01)。メモリを読み書きする。
pub fn or_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm32 [base+index*scale+disp8] (81 /1 SIB mod=01)。
pub fn or_rm32_imm_sibd<B: Backend>(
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
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm32 [base+index*scale+disp8] (81 /1 SIB mod=01, REX.W)。imm32 は符号拡張する。
pub fn or_rm64_imm_sibd<B: Backend>(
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
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm32 [base] (81 /4 mod=00)。
pub fn and_rm32_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm32 [base] (81 /4 mod=00, REX.W)。imm32 は符号拡張する。
pub fn and_rm64_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm32 [base+disp8] (81 /4 mod=01)。
pub fn and_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32,imm32 [base+disp8] (81 /6 mod=01)。mim 0x45a165 の no_index 経路。
pub fn xor_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,imm32 [base+disp8] (81 /6 mod=01、REX.W)。imm32 は符号拡張する。
pub fn xor_rm64_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m32,imm32 [base+index*scale+disp8] (81 /6 SIB mod=01)。
pub fn xor_rm32_imm_sibd<B: Backend>(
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
    let v = b.xor::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// XOR m64,imm32 [base+index*scale+disp8] (81 /6 SIB mod=01, REX.W)。imm32 は符号拡張する。
pub fn xor_rm64_imm_sibd<B: Backend>(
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
    let v = b.xor::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm32 [base+disp8] (81 /4 mod=01、REX.W)。imm32 は符号拡張する。
pub fn and_rm64_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm32 [base+index*scale+disp8] (81 /4 SIB mod=01)。
pub fn and_rm32_imm_sibd<B: Backend>(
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
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm32 [base+index*scale+disp8] (81 /4 SIB mod=01, REX.W)。imm32 は符号拡張する。
pub fn and_rm64_imm_sibd<B: Backend>(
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
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m32,imm32 [base+disp32] (81 /4 mod=10)。i386 script 0x80baad6 対応。
pub fn and_rm32_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// AND m64,imm32 [base+disp32] (81 /4 mod=10、REX.W)。imm32 は符号拡張する。
pub fn and_rm64_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm32 [base+disp8] (81 /1 mod=01、REX.W)。imm32 は符号拡張する。
pub fn or_rm64_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm32 [base] (81 /1 mod=00, REX.W)。imm32 は符号拡張する。
pub fn or_rm64_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm8 [base] (83 /1 mod=00, REX.W)。
pub fn or_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm8 [base+disp8] (83 /1 mod=01)。
pub fn or_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm8 [base+disp8] (83 /1 mod=01, REX.W)。
pub fn or_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m32,imm8 [base+disp32] (83 /1 mod=10)。
pub fn or_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.or::<W32>(x, y);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}

/// OR m64,imm8 [base+disp32] (83 /1 mod=10, REX.W)。
pub fn or_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.or::<W64>(x, y);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    update_logic_flags(b, v);
    Ok(())
}
