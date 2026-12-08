// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 8・16 ビットデータ転送命令（MOV）の意味論である。

use polyisa_sem::{Backend, Flow, W64};

use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, read8, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write8, write16,
};
/// MOV [disp32], r8 (88 /r SIB 直接番地、mod=00)。絶対番地へ8bit格納。
pub fn mov_m8_r8_abs<B: Backend>(b: &mut B, src: Gpr, addr: u32, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let a = b.konst::<W64>(addr as u64);
    let x = read8(b, src, high);
    b.store::<W8>(a, x, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[disp32], r8 (88 /r SIB 直接番地、mod=00)。FS base へ8bit格納。
pub fn mov_m8_r8_fs_abs<B: Backend>(
    b: &mut B,
    src: Gpr,
    fs_base: u64,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [idx*scale+disp32], r8 (88 /r SIB 直接番地、索引あり)。8bit格納。
pub fn mov_m8_r8_sibabs<B: Backend>(
    b: &mut B,
    src: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base], r8 (88 /r mod=00)。8bit格納。
pub fn mov_m8_r8_memnd<B: Backend>(b: &mut B, src: Gpr, base: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+index*scale], r8 (88 /r SIB mod=00)。8bit格納。
pub fn mov_m8_r8_sib<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+disp8], r8 (88 /r mod=01)。8bit格納。
pub fn mov_m8_r8_mem8<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i8, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+disp32], r8 (88 /r mod=10)。8bit格納。
pub fn mov_m8_r8_mem32<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+index*scale+disp32], r8 (88 /r SIB mod=10)。8bit格納。
pub fn mov_m8_r8_sibd32<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+index*scale+disp8], r8 (88 /r SIB mod=01)。8bit格納。
pub fn mov_m8_r8_sibd<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV [RIP+disp32], r8 (88 /r RIP)。8bit格納。
pub fn mov_m8_r8_rip<B: Backend>(
    b: &mut B,
    src: Gpr,
    next_rip: u64,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV r/m8, r8 reg-direct (88 /r mod=11)。8bit転送。
pub fn mov_r8_r8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    src: Gpr,
    src_high: bool,
) -> Flow<B> {
    let x = read8(b, src, src_high);
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV FS:[idx*scale+disp32], r8 (88 /r SIB 直接番地、索引あり)。FS base からの8bit格納。
pub fn mov_m8_r8_fs_sibabs<B: Backend>(
    b: &mut B,
    src: Gpr,
    fs_base: u64,
    idx: Gpr,
    shift: u32,
    disp: i32,
    high: bool,
) -> Flow<B> {
    use polyisa_sem::W8;
    let rel = sib_addr_scaled_abs(b, shift, disp, idx);
    let base = b.konst::<W64>(fs_base);
    let addr = b.add::<W64>(base, rel);
    let x = read8(b, src, high);
    b.store::<W8>(addr, x, DATA_WRITE)?;
    Ok(())
}

/// MOV r/m8,imm8 [base+disp8] (C6 /0 mod=01、SIBなし)。メモリに1バイト書く。
pub fn mov_rm8_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r/m8,imm8 [base] (C6 /0 mod=00、SIBなし)。
pub fn mov_rm8_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r/m8,imm8 [base+disp32] (C6 /0 mod=10、SIBなし)。メモリに1バイト書く。
pub fn mov_rm8_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVB [base+index*scale+disp8],imm8 (C6 /0 SIB mod=01)。メモリに1バイト書く。
pub fn mov_rm8_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVB [base+index*scale+disp32],imm8 (C6 /0 SIB mod=10)。メモリに1バイト書く。
pub fn mov_rm8_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVB [base+index*scale],imm8 (C6 /0 SIB mod=00)。メモリに1バイト書く。
pub fn mov_rm8_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r8, [disp32] 絶対番地 (A0 相当)。8bitロード。
pub fn mov_r8_m8_abs<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, addr: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let a = b.konst::<W64>(addr as u64);
    let x: B::V<W8> = b.load::<W8>(a, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV m32, imm32 (C7 /0 mod=10 RBP+disp32)。
/// MOV m16, imm16 (66 C7 /0 mod=10 RBP+disp32).
pub fn mov_rm16_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [base+disp8] (66 C7 /0 mod=01)。stat 0x5af402 対応。
pub fn mov_m16_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [RIP+disp32] (66 C7 05 + disp32 + imm16)。od 0x5ac863 対応。
pub fn mov_rm16_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [disp32] (66 C7 /0 32ビット絶対番地).
pub fn mov_rm16_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = b.konst::<W64>(addr32 as u64);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [base+index*scale+disp8] (66 C7 /0 SIB mod=01)。stat 0x5af402 対応。
pub fn mov_m16_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u16,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [base+index*scale+disp32] (66 C7 /0 SIB mod=10)。gzip 0x485910 対応。
pub fn mov_m16_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u16,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [base] (66 C7 /0 SIB mod=00 no_index)。hexdump 0x5c82dd 対応。
pub fn mov_m16_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u16) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m16,imm16 [base+index*scale] (66 C7 /0 SIB mod=00)。hexdump 0x5c82dd 索引対応。
pub fn mov_m16_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u16,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v = b.konst::<W16>(imm);
    b.store::<W16>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV [RIP+disp32], r16 (66 89, 16ビット)。上位は保存する。
pub fn mov_rip_r16<B: Backend>(b: &mut B, src: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV r16, [RIP+disp32] (66 8B, 16ビット)。上位は保存する。
pub fn mov_r16_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r8,[base] (8A /r mod=00)。8ビットロード。
pub fn mov_r8_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,[base+disp8] (8A /r mod=01)。
pub fn mov_r8_m8_mem8<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,[base+disp32] (8A /r mod=10)。
pub fn mov_r8_m8_mem32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,[RIP+disp32] (8A /r RIP)。
pub fn mov_r8_m8_rip<B: Backend>(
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
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV [base+index*scale+disp8],r16 (66 89 SIB mod=01)。16ビットストア。
pub fn mov_m16_r16_sibd<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV r16,[base+index*scale+disp8] (66 8B SIB mod=01)。上位は保存。
pub fn mov_r16_m16_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV [base+disp8],r16 (66 89 mod=01)。16ビットストア。
pub fn mov_m16_r16_mem8<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+disp32],r16 (66 89 mod=10)。16ビットストア。
pub fn mov_m16_r16_mem32<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV r16,[base+disp8] (66 8B mod=01)。上位は保存。
pub fn mov_r16_m16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r8,[base+index*scale] (8A /r SIB mod=00)。8ビットロード。
pub fn mov_r8_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    dst_high: bool,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,[base+index*scale+disp8] (8A /r SIB mod=01)。
pub fn mov_r8_m8_sibd<B: Backend>(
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
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,[base+index*scale+disp32] (8A /r SIB mod=10)。
pub fn mov_r8_m8_sibd32<B: Backend>(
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
    let x: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    write8(b, dst, dst_high, x);
    Ok(())
}

/// MOV r8,imm8 (B0+r ib)。8ビット即値を書く。
pub fn mov_r8_imm<B: Backend>(b: &mut B, dst: Gpr, high: bool, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let v = b.konst::<W8>(imm);
    write8(b, dst, high, v);
    Ok(())
}

/// MOV [base],r16 (66 89 mod=00)。16ビットストア。
pub fn mov_m16_r16_memnd<B: Backend>(b: &mut B, src: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+index*scale+disp32],r16 (66 89 SIB mod=10)。gzip 0x4859e4 対応。
pub fn mov_m16_r16_sibd32<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+index*scale],r16 (66 89 SIB mod=00)。16ビットストア。
pub fn mov_m16_r16_sib<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOV r16,[base] (66 8B mod=00)。上位は保存。
pub fn mov_r16_m16_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r16,[base+index*scale] (66 8B SIB mod=00)。上位は保存。
pub fn mov_r16_m16_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r16,[base+disp32] (66 8B mod=10)。上位は保存。
pub fn mov_r16_m16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r16,[base+index*scale+disp32] (66 8B SIB mod=10)。上位は保存。
pub fn mov_r16_m16_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV r16,[disp32] (66 8B の i386 絶対番地形)。上位は保存。
pub fn mov_r16_m16_abs<B: Backend>(b: &mut B, dst: Gpr, disp: u32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = b.konst::<W64>(u64::from(disp));
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    write16(b, dst, v16);
    Ok(())
}

/// MOV [disp32],r16 (66 89 の i386 絶対番地形).
pub fn mov_m16_r16_abs<B: Backend>(b: &mut B, src: Gpr, disp: u32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = b.konst::<W64>(u64::from(disp));
    let v16 = read16(b, src);
    b.store::<W16>(addr, v16, DATA_WRITE)?;
    Ok(())
}

/// MOVB [RIP+disp32],imm8 (C6 05 + disp32 + imm8)。1バイト書く。
pub fn mov_rm8_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOVB [disp32],imm8 (32ビット絶対番地)。
pub fn mov_rm8_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let v = b.konst::<W8>(imm);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}
