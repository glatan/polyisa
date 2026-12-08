// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 8・16 ビット比較演算（CMP）の意味論である。

use polyisa_sem::{Backend, Flow, W16, W32, W64};

use super::super::flags::update_sub_flags;
use super::super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read8, read16, read64, sib_addr_scaled,
};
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

/// CMP r/m8,imm8。メモリを読まずレジスタを比較し、6 旗を更新する。
pub fn cmp_rm8_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let x = read8(b, dst, high);
    let y = b.konst::<W8>(imm);
    let v = b.sub::<W8>(x, y);
    update_sub_flags(b, x, y, v);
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

/// CMP r/m16, r16 (66 39 /r mod=11)。下位16ビットを比較し 6 旗を更新する。レジスタは変えない。fgrep 0x401227 対応。
pub fn cmp_rm16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read16(b, dst);
    let y = read16(b, src);
    let v = b.sub::<W16>(x, y);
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
