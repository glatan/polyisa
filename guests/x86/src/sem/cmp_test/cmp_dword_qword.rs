// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 32・64 ビット比較演算（CMP）の意味論である。

use polyisa_sem::{Backend, Flow, W32, W64};

use super::super::flags::update_sub_flags;
use super::super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read64, sib_addr_scaled, sib_addr_scaled_abs,
};
/// CMP EAX, imm32。EAX は変えず 6 旗を更新する。
pub fn cmp_eax<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let x = read(b, Gpr(0));
    let y = b.konst::<W32>(imm);
    let v = b.sub::<W32>(x, y);
    update_sub_flags(b, x, y, v);
    Ok(())
}

pub fn cmp_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x = read(b, dst);
    let y = read(b, src);
    let v = b.sub::<W32>(x, y);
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
