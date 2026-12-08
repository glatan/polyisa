// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ビット検査演算（TEST）の意味論である。

use polyisa_sem::{Backend, Flow, W8, W16, W32, W64};

use super::super::flags::update_logic_flags;
use super::super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read8, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs,
};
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

pub fn test_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.and::<W8>(x, y);
    update_logic_flags(b, v);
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

/// TEST EAX, EAX。AND 結果で 5 旗を更新する（CF=0、OF=0）。
/// EAX 自身は変えない。
pub fn test_eax<B: Backend>(b: &mut B) -> Flow<B> {
    let x = read(b, Gpr(0));
    let v = b.and::<W32>(x, x);
    update_logic_flags(b, v);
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
