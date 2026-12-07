// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 比較・ビット検査演算（CMP・TEST）の意味論である。

use polyisa_sem::{Backend, Flow, W8, W16, W32, W64};

use super::flags::{update_logic_flags, update_sub_flags};
use super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read8, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs,
};

/// CMP EAX, imm32。EAX は変えず 6 旗を更新する。
pub fn cmp_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP AL,imm8。AL と imm8 を比較し 6 旗を更新する (dst 不変).
pub fn cmp_al_imm<B: Backend>(b: &mut B, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let x32 = read(b, Gpr(0));
    let x: B::V<W8> = b.trunc::<W32, W8>(x32);
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m16,imm16 (66 81 /7 mod=11)。下位16ビットを比較し 6 旗を更新する (dst 不変).
pub fn cmp_rm16_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u16) -> Flow<B> {
    let y = b.konst::<W16>(imm);
    let x = read16(b, dst);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r16,imm8 (66 83 /7 mod=11)。imm8 は符号拡張する。レジスタは変えない。iostat 0x4bea1d 対応。
pub fn cmp_rm16_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let y = b.konst::<W16>(imm as i16 as u16);
    let x = read16(b, dst);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP AX,imm16 (66 3D)。AX と imm16 を比較し 6 旗を更新する (dst 不変).
pub fn cmp_ax_imm16<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let x = read16(b, Gpr(0));
    let y = b.konst::<W16>(imm);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// TEST r/m32,r32。AND 結果で 5 旗を更新する（CF=0、OF=0）。dst/src は変えない。
pub fn test_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r/m64, r64 (REX.W)。AND 結果で 5 旗を更新する。dst は変えない。
pub fn test_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base+disp8] (85 /r mod=01)。AND 結果で 5 旗を更新する。
pub fn test_r32_m32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base] (85 /r mod=00, REX.W)。
pub fn test_r64_m64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base+index*scale] (85 /r SIB mod=00)。awk 0x4a1c82 対応。
pub fn test_r32_m32_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32, [index*scale+disp32] (85 /r SIB mod=00 base=5)。lsattr 対応。
pub fn test_r32_m32_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64, [index*scale+disp32] (85 /r SIB mod=00 base=5, REX.W)。
pub fn test_r64_m64_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32, [disp32] (85 /r SIB mod=00 base=5、index なし)。
pub fn test_r32_abs<B: Backend>(b: &mut B, disp: i32, dst: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64, [disp32] (85 /r SIB mod=00 base=5、index なし, REX.W)。
pub fn test_r64_abs<B: Backend>(b: &mut B, disp: i32, dst: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base+index*scale] (85 /r SIB mod=00, REX.W)。
pub fn test_r64_m64_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base] (85 /r mod=00)。find 0x5d17f7 対応。
pub fn test_r32_m32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base+disp8] (85 /r mod=01, REX.W)。
pub fn test_r64_m64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base+disp32] (85 /r mod=10)。grep 0x43d250 no_index 対応。
pub fn test_r32_m32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base+disp32] (85 /r mod=10, REX.W)。grep 0x43d250 no_index 対応。
pub fn test_r64_m64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base+index*scale+disp8] (85 /r SIB mod=01)。dst は変えず 5 旗を更新。
pub fn test_r32_m32_sibd<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base+index*scale+disp8] (85 /r SIB mod=01, REX.W)。
pub fn test_r64_m64_sibd<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r32,m32 [base+index*scale+disp32] (85 /r SIB mod=10)。grep 0x43d250 対応。
pub fn test_r32_m32_sibd32<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r64,m64 [base+index*scale+disp32] (85 /r SIB mod=10, REX.W)。grep 0x43d250 対応。
pub fn test_r64_m64_sibd32<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r/m32,imm32。AND 結果で 5 旗を更新する（CF=0、OF=0）。dst は変えない。
pub fn test_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r/m64,imm32 (REX.W)。imm32 は符号拡張する。dst は変えない。
pub fn test_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 [base] (F7 /0 mod=00)。tac 0x5b0ca8 対応。
pub fn test_rm32_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 [base+disp8] (F7 /0 mod=01)。
pub fn test_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m64,imm32 [base+disp8] (F7 /0 mod=01, REX.W)。imm32 は符号拡張する。
pub fn test_rm64_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m64,imm32 [base] (F7 /0 mod=00, REX.W)。imm32 は符号拡張する。
pub fn test_rm64_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 [base+index*scale] (F7 /0 SIB mod=00)。i386 ls 0x80d11e0 対応。
pub fn test_rm32_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m64,imm32 [base+index*scale] (F7 /0 SIB mod=00, REX.W)。imm32 は符号拡張する。
pub fn test_rm64_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 [base+index*scale+disp8] (F7 /0 SIB mod=01)。i386 musl 0x80fe3a9 対応。
pub fn test_rm32_imm_sibd<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m64,imm32 [base+index*scale+disp8] (F7 /0 SIB mod=01, REX.W)。imm32 は符号拡張する。
pub fn test_rm64_imm_sibd<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r/m8,imm8。AND 結果で 5 旗を更新する（CF=0、OF=0）。dst は変えない。
/// TEST AL,imm8。AND 結果で 5 旗を更新する。
pub fn test_al_imm<B: Backend>(b: &mut B, imm: u8) -> Flow<B> {
    let x32 = read(b, Gpr(0));
    let x: B::V<W8> = b.trunc::<W32, W8>(x32);
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST EAX,imm32。AND 結果で 5 旗を更新する。
pub fn test_eax_imm<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST AX,imm16 (66 A9)。下位16の AND で旗を更新し、レジスタは変えない。
pub fn test_ax_imm16<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let x = read16(b, Gpr(0));
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 RIP (F6 05)。8ビットを読んで AND し、5 旗を更新する。
pub fn test_m8_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST [disp32],imm8 (32ビット絶対番地).
pub fn test_m8_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 [base] (F6 /0 mod=00)。
pub fn test_m8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 [base+disp8] (F6 /0 mod=01)。
pub fn test_m8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 [base+disp32] (F6 /0 mod=10)。
pub fn test_m8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// CMP [RIP+disp32], r8 (38 /r mod=00 rm=101)。grep 0x4aec6d 対応。
pub fn cmp_m8_r8_rip<B: Backend>(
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
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [disp32], r8 (38 /r mod=00 rm=101、32ビット)。
pub fn cmp_m8_r8_abs<B: Backend>(b: &mut B, addr32: u32, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMPB m8,imm8 RIP (80 3D)。8ビットを読んで比較し、6 旗を更新する。
pub fn cmp_rm8_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMPB [disp32],imm8 (32ビット絶対番地).
pub fn cmp_rm8_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

pub fn test_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// CMP r/m8,imm8。メモリを読まずレジスタを比較し、6 旗を更新する。
pub fn cmp_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// TEST r/m8, r8 reg-direct (84 /r mod=11)。AND して5旗を更新、dstは変えない。
pub fn test_r8_r8<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST [base], r8 (84 /r mod=00)。
pub fn test_m8_r8_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST [base+disp8], r8 (84 /r mod=01)。
pub fn test_m8_r8_mem8<B: Backend>(
    b: &mut B,
    base: Gpr,
    disp: i8,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST [base+index*scale+disp8], r8 (84 /r SIB mod=01)。メモリは変えない。
pub fn test_m8_r8_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, i32::from(disp), base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST [base+disp32], r8 (84 /r mod=10)。
pub fn test_m8_r8_mem32<B: Backend>(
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
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// CMP r/m8,imm8 SIB+disp8 (80 /7 mod=01)。メモリを読んで比較する。
pub fn cmp_rm8_imm_sibd<B: Backend>(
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
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m8,imm8 SIB+disp32 (80 /7 mod=10)。stat 0x429875 対応。
pub fn cmp_rm8_imm_sibd32<B: Backend>(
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
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m8,imm8 [base+disp8] (80 /7 mod=01、SIBなし)。メモリを読んで比較する。
pub fn cmp_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m8,imm8 [base+disp32] (80 /7 mod=10)。メモリを読んで比較する。
pub fn cmp_rm8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// TEST EAX, EAX。AND 結果で 5 旗を更新する（CF=0、OF=0）。
/// EAX 自身は変えない。
pub fn test_eax<B: Backend>(b: &mut B) -> Flow<B> {
    let x = read(b, Gpr(0));
    let v = b.and::<W32>(x, x);
    update_logic_flags(b, v);
    Ok(())
}

pub fn cmp_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m16, r16 (66 39 /r mod=11)。下位16ビットを比較し 6 旗を更新する。レジスタは変えない。fgrep 0x401227 対応。
pub fn cmp_rm16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read16(b, dst);
    let y = read16(b, src);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, r32 [base+disp32] (mod=10)。dstメモリとsrcレジスタを比較する。
pub fn cmp_rm32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 [base+disp32] (mod=10, REX.W)。dstメモリとsrcレジスタを比較する。
pub fn cmp_rm64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, r32 [base+disp8] (mod=01)。dstメモリとsrcレジスタを比較する。
pub fn cmp_rm32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 [base+disp8] (mod=01, REX.W)。
pub fn cmp_rm64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16, r16 [base+index*scale] (66 39 /r SIB mod=00)。gzip 0x4845a8 対応。
pub fn cmp_m16_r16_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32, r32 [base+index*scale] (39 /r SIB mod=00)。paste 0x5ad26b 対応。
pub fn cmp_m32_r32_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64, r64 [base+index*scale] (39 /r SIB mod=00, REX.W)。
pub fn cmp_m64_r64_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32, r32 [base+index*scale+disp8] (39 /r SIB mod=01)。
pub fn cmp_m32_r32_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32, r32 [base+index*scale+disp32] (39 /r SIB mod=10)。
pub fn cmp_m32_r32_sibd32<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64, r64 [base+index*scale+disp32] (39 /r SIB mod=10, REX.W)。
pub fn cmp_m64_r64_sibd32<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64, r64 [base+index*scale+disp8] (39 /r SIB mod=01, REX.W)。
pub fn cmp_m64_r64_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16, r16 [base] (66 39 /r mod=00)。gzip 0x4845d8 の cmpw %r8w, (%r11)。
pub fn cmp_m16_r16_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, r32 [base] (mod=00)。dstメモリとsrcレジスタを比較する。
pub fn cmp_rm32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 [base] (mod=00, REX.W)。
pub fn cmp_rm64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [base] (3B /r mod=00)。reg - mem で6旗を更新。
pub fn cmp_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base] (3B /r mod=00, REX.W)。
pub fn cmp_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [base+disp8] (3B /r mod=01)。
pub fn cmp_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base+disp8] (3B /r mod=01, REX.W)。
pub fn cmp_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [base+disp32] (3B /r mod=10)。
pub fn cmp_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base+disp32] (3B /r mod=10, REX.W)。
pub fn cmp_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [RIP+disp32] (3B /r mod=00 rm=101)。
pub fn cmp_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [RIP+disp32] (3B /r mod=00 rm=101, REX.W)。
pub fn cmp_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [disp32] abs (32ビット)。
pub fn cmp_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, r32 RIP (39 05 + disp32)。dst=mem [RIP], src=reg.
pub fn cmp_rm32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 RIP (39 05 + disp32, REX.W)。
pub fn cmp_rm64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,r32 [index*scale+disp32] (39 /r SIB mod=00 base=直接番地)。
pub fn cmp_m32_r32_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,r64 [index*scale+disp32] (39 /r SIB mod=00 base=直接番地, REX.W)。
pub fn cmp_m64_r64_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 [disp32] abs (64ビット)。
pub fn cmp_rm64_abs<B: Backend>(b: &mut B, disp: i32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, r32 [disp32] abs (32ビット)。
pub fn cmp_rm32_abs<B: Backend>(b: &mut B, addr32: u32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, imm32。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, imm32。imm32 は符号拡張し、dst は変えず 6 旗を更新する。
pub fn cmp_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, imm8。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read(b, dst);
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, [base+disp8], imm8 (mod=01)。メモリ値を読んで比較する。
pub fn cmp_rm32_imm8m8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, [base+disp8], imm8 (mod=01)。メモリ値を読んで比較する。
pub fn cmp_rm64_imm8m8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m32, [base], imm8 (mod=00)。メモリ値を読んで比較する。
pub fn cmp_rm32_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base] (REX.W 83 /7 mod=00)。dst は変えず 6 旗を更新する。
pub fn cmp_rm64_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [base+index*scale] (83 /7 SIB mod=00)。
pub fn cmp_rm32_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base+index*scale] (66 83 /7 SIB mod=00)。gzip 0x4846ab 対応。
pub fn cmp_m16_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base+index*scale+disp32] (66 83 /7 SIB mod=10)。gzip 0x485212 対応。
pub fn cmp_m16_imm8_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base+disp8] (66 83 /7 SIB mod=01, no_index)。メモリは変えない。rdev 0x4b3703 対応。
pub fn cmp_m16_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base+index*scale+disp8] (66 83 /7 SIB mod=01)。
pub fn cmp_m16_imm8_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base+disp32] (66 83 /7 mod=10 no_index)。
pub fn cmp_m16_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16,imm8 [base] (66 83 /7 SIB mod=00 no_index)。
pub fn cmp_m16_imm8_memnd<B: Backend>(b: &mut B, base: Gpr, imm: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm as i16 as u16);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base+index*scale] (REX.W 83 /7 SIB mod=00)。
pub fn cmp_rm64_imm8_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, imm8 (REX.W + 83 /7)。dst は変えず 6 旗を更新する。
pub fn cmp_rm64_imm8<B: Backend>(b: &mut B, dst: Gpr, imm: i8) -> Flow<B> {
    let x = read64(b, dst);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m64, r64 (REX.W + 39 /r)。dst は変えず 6 旗を更新する。
pub fn cmp_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read64(b, dst);
    let y = read64(b, src);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [RIP+disp32], imm8 (64ビット)。メモリ値を読んで比較する。
pub fn cmp_rm32_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32, imm32 RIP (81 3D)。dst は変えず 6 旗を更新する。udhcpd 0x445747 対応。
pub fn cmp_rm32_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [disp32], imm32 (32ビット絶対番地).
pub fn cmp_rm32_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16, imm16 [base+disp8] (66 81 /7 mod=01)。blkid 0x47d6bf 対応。
pub fn cmp_rm16_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.sub::<W16>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m16, imm8 (66 83 /7, RIP相対)。16ビットを読んで比較する。
pub fn cmp_rm16_imm8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let x = b.zext::<W16, W32>(x16);
    // imm8 は16ビットに符号拡張してから比較するが、旗計算は下位16で十分。
    // 簡略化のため32ビットに拡張して比較する（上位は0のため等価）。
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    // 16ビットの SZP のため上位を消してから旗更新する。
    let mask = b.konst::<W32>(0xffff);
    let xv = b.and::<W32>(x, mask);
    let yv = b.and::<W32>(y, mask);
    let vv = b.and::<W32>(v, mask);
    update_sub_flags(b, xv, yv, vv);
    Ok(())
}

/// CMP [disp32], imm8 (32ビット絶対番地)。
pub fn cmp_rm32_imm8_abs<B: Backend>(b: &mut B, addr32: u32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, [index*scale+disp32] abs (3B SIB 直接番地、索引あり)。
pub fn cmp_r32_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, [index*scale+disp32] abs (3B SIB 直接番地、索引あり、REX.W)。
pub fn cmp_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, FS:[disp32] (FS + 3B SIB 直接番地)。
pub fn cmp_r32_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, FS:[disp32] (FS + 3B SIB 直接番地、REX.W)。
pub fn cmp_r64_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [disp32] abs (REX.W)。
pub fn cmp_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMPB m8,imm8 [base] (80 /7 mod=00)。8ビットを比較し、6 旗を更新する。
pub fn cmp_rm8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMPB m8,imm8 [base+index*scale] (80 /7 SIB mod=00 indexed)。grep 0x43e0e4 対応。
pub fn cmp_rm8_imm_sib_idx<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r/m8, r8 reg-direct (38 /r mod=11)。mem役=dst rm を src reg と比較。
pub fn cmp_m8_r8<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base], r8 (38 /r mod=00)。
pub fn cmp_m8_r8_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base+disp8], r8 (38 /r mod=01)。
pub fn cmp_m8_r8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base+disp32], r8 (38 /r mod=10)。
pub fn cmp_m8_r8_mem32<B: Backend>(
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
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base+index*scale], r8 (38 /r SIB mod=00)。
pub fn cmp_m8_r8_sib<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base+index*scale+disp8], r8 (38 /r SIB mod=01)。
pub fn cmp_m8_r8_sibd<B: Backend>(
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
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP [base+index*scale+disp32], r8 (38 /r SIB mod=10)。
pub fn cmp_m8_r8_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    src: Gpr,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = read8(b, src, high);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, r/m8 reg-direct (3A /r mod=11)。
pub fn cmp_r8_m8<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base] (3A /r mod=00)。
pub fn cmp_r8_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = read64(b, base);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base+disp8] (3A /r mod=01)。
pub fn cmp_r8_m8_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = eff_addr(b, base, disp);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base+disp32] (3A /r mod=10)。
pub fn cmp_r8_m8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base+index*scale] (3A /r SIB mod=00)。
pub fn cmp_r8_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base+index*scale+disp8] (3A /r SIB mod=01)。
pub fn cmp_r8_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r8, [base+index*scale+disp32] (3A /r SIB mod=10)。
pub fn cmp_r8_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, dst_high);
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let y: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [base+disp8] (83 /7 mod=01)。
pub fn cmp_rm32_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base+disp8] (83 /7 mod=01, REX.W)。
pub fn cmp_rm64_imm8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [base+index*scale+disp8] (83 /7 SIB mod=01)。seq 10 の停止点 0x45bbd8 対応。
pub fn cmp_rm32_imm8_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [base+index*scale+disp32] (83 /7 SIB mod=10)。
pub fn cmp_rm32_imm8_sibd32<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [index*scale+disp32] (83 /7 SIB mod=00 base=直接番地)。
pub fn cmp_rm32_imm8_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [index*scale+disp32] (83 /7 SIB mod=00 base=直接番地, REX.W)。
pub fn cmp_rm64_imm8_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [disp32] (83 /7 SIB mod=00、index なし, REX.W)。
pub fn cmp_rm64_imm8_abs<B: Backend>(b: &mut B, disp: i32, imm: i8) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base+index*scale+disp32] (83 /7 SIB mod=10, REX.W)。
pub fn cmp_rm64_imm8_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base+index*scale+disp8] (83 /7 SIB mod=01, REX.W)。seq 10 の停止点 0x45bbd8 対応。
pub fn cmp_rm64_imm8_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm8 [base+disp32] (83 /7 mod=10)。
pub fn cmp_rm32_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm as i32 as u32);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm8 [base+disp32] (83 /7 mod=10, REX.W)。
pub fn cmp_rm64_imm8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: i8) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// TEST r16,imm16 (66 F7 /0 mod=11)。16ビット AND の結果で 5 旗を更新する（CF=0、OF=0）。レジスタは変えない。
pub fn test_rm16_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let x = read16(b, dst);
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST r16,r16 (66 85 /r reg-direct)。AND 結果で 5 旗を更新する（CF=0、OF=0）。
pub fn test_rm16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read16(b, dst);
    let y = read16(b, src);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,r16 [base] (66 85 /r mod=00)。
pub fn test_m16_r16_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,imm16 [base] (66 F7 /0 mod=00)。16ビット AND の結果で 5 旗を更新する（CF=0、OF=0）。
pub fn test_m16_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,imm16 [base+disp8] (66 F7 /0 mod=01)。hexdump 0x5c8822 対応。
pub fn test_m16_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 RIP (F7 05 + disp32 + imm32)。[RIP+disp] の32ビット AND で 5 旗を更新する。
pub fn test_rm32_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m64,imm32 RIP (REX.W F7 05)。imm32 は符号拡張する。
pub fn test_rm64_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.and::<W64>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m32,imm32 [disp32] (32ビット絶対番地).
pub fn test_rm32_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.and::<W32>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,imm16 RIP (66 F7 05 + disp32 + imm16)。[RIP+disp] の16ビット AND で 5 旗を更新する。
pub fn test_m16_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,imm16 [disp32] (32ビット絶対番地).
pub fn test_m16_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = b.konst::<W64>(addr32 as u64);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = b.konst::<W16>(imm);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,r16 [base+disp8] (66 85 /r mod=01)。
pub fn test_m16_r16_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m16,r16 [base+disp32] (66 85 /r mod=10)。
pub fn test_m16_r16_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let y = read16(b, src);
    let v = b.and::<W16>(x, y);
    update_logic_flags(b, v);
    Ok(())
}

/// CMP r32, m32 [base+index*scale] (3B /r SIB mod=00)。
pub fn cmp_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let x = read(b, dst);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base+index*scale] (3B /r SIB mod=00, REX.W)。
pub fn cmp_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let x = read64(b, dst);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base+index*scale+disp32] (3B /r SIB mod=10、REX.W)。
pub fn cmp_r64_sibd32<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [base+index*scale+disp32] (3B /r SIB mod=10)。
pub fn cmp_r32_sibd32<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r32, m32 [base+index*scale+disp8] (3B /r SIB mod=01)。
pub fn cmp_r32_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP r64, m64 [base+index*scale+disp8] (3B /r SIB mod=01, REX.W)。
pub fn cmp_r64_sibd<B: Backend>(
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
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base+index*scale] (81 /7 SIB mod=00)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm32 [base+index*scale] (81 /7 SIB mod=00、REX.W)。imm32 は符号拡張する。
pub fn cmp_rm64_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base] (81 /7 mod=00)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base+index*scale+disp8] (81 /7 SIB mod=01)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_sibd<B: Backend>(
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
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base+index*scale+disp32] (81 /7 SIB mod=10)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base+disp8] (81 /7 mod=01)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m32,imm32 [base+disp32] (81 /7 mod=10)。dst は変えず 6 旗を更新する。
pub fn cmp_rm32_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// CMP m64,imm32 [base] (81 /7 mod=00、REX.W)。imm32 は符号拡張する。
pub fn cmp_rm64_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let x: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let y = b.konst::<W64>(imm as i32 as u64);
    let v = b.sub::<W64>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

/// TEST m8,imm8 [base+index*scale+disp32] (F6 /0 SIB mod=10)。メモリは変えない。
pub fn test_m8_imm_sibd32<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 [base+index*scale+disp8] (F6 /0 SIB mod=01)。
pub fn test_m8_imm_sibd<B: Backend>(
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
    update_logic_flags(b, v);
    Ok(())
}

/// TEST m8,imm8 [base+index*scale] (F6 /0 SIB mod=00)。ls -l 0x40e342 対応。
pub fn test_m8_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
    Ok(())
}
