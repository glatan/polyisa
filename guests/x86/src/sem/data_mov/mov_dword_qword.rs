// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 32・64 ビットデータ転送命令（MOV）の意味論である。

use polyisa_sem::{Backend, Flow, W32, W64};

use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, clear_hi, eff_addr, eff_addr32, read, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write, write64,
};
/// MOV r32, r/m32 (ModRM register-direct 8B /r、mod=11)。
/// 方向は dst=reg、src=rm。
pub fn mov_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v = read(b, src);
    write(b, dst, v);
    Ok(())
}

/// MOV r32, [base+disp8] (ModRM mod=01)。base/dst は実行側で抽出する。
pub fn mov_eax_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV r32, [base+index*scale] (SIB mod=00)。scale/disp なし形を含む。
pub fn mov_eax_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale], r32 (SIB mod=00)。
pub fn mov_sib_eax<B: Backend>(b: &mut B, src: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, [base+index*scale+disp8] (SIB mod=01)。
pub fn mov_eax_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale+disp8], r32 (SIB mod=01)。
pub fn mov_sibd_eax<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV EAX, [base+index*scale+disp32] (SIB mod=10)。
pub fn mov_eax_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale+disp32], EAX (SIB mod=10)。
pub fn mov_sibd32_eax<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, [index*scale+disp32] (SIB mod=00 base=直接番地)。
pub fn mov_eax_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [index*scale+disp32], r32 (SIB mod=00 base=直接番地)。
pub fn mov_sibabs_eax<B: Backend>(b: &mut B, src: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV [base+disp8], r32 (ModRM mod=01)。
pub fn mov_mem_eax8<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV EAX, [EBX] (ModRM mod=00 rm=011 の最小形)。
/// gas は disp8=0 を mod=00 に畳むため実バイナリで頻出する。
pub fn mov_eax_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [base], r32 (ModRM mod=00)。
pub fn mov_memnd_eax<B: Backend>(b: &mut B, src: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, [base+disp32] (ModRM mod=10)。
pub fn mov_eax_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [base+disp32], r32 (ModRM mod=10)。
pub fn mov_mem_eax32<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base] (mod=00, REX.W)。64ビットロード。
pub fn mov_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base], r64 (mod=00, REX.W)。64ビットストア。
pub fn mov_m64_memnd<B: Backend>(b: &mut B, src: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base+disp8] (mod=01, REX.W)。
pub fn mov_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base+disp8], r64 (mod=01, REX.W)。
pub fn mov_m64_mem8<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base+disp32] (mod=10, REX.W)。
pub fn mov_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base+disp32], r64 (mod=10, REX.W)。
pub fn mov_m64_mem32<B: Backend>(b: &mut B, src: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [RIP+disp32] (REX.W)。
pub fn mov_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [RIP+disp32], r64 (REX.W)。
pub fn mov_m64_rip<B: Backend>(b: &mut B, src: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [disp32] abs (REX.W)。
pub fn mov_r64_abs<B: Backend>(b: &mut B, dst: Gpr, addr: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr as u64);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [disp32], r64 abs (REX.W)。
pub fn mov_m64_abs<B: Backend>(b: &mut B, src: Gpr, addr: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr as u64);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base+index*scale] (SIB mod=00, REX.W)。
pub fn mov_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale], r64 (SIB mod=00, REX.W)。
pub fn mov_m64_sib<B: Backend>(b: &mut B, src: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base+index*scale+disp8] (SIB mod=01, REX.W)。
pub fn mov_r64_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale+disp8], r64 (SIB mod=01, REX.W)。
pub fn mov_m64_sibd<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [base+index*scale+disp32] (SIB mod=10, REX.W)。
pub fn mov_r64_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [base+index*scale+disp32], r64 (SIB mod=10, REX.W)。
pub fn mov_m64_sibd32<B: Backend>(
    b: &mut B,
    src: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r64, [index*scale+disp32] abs (SIB mod=00 base=101, REX.W)。
pub fn mov_r64_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [index*scale+disp32], r64 abs (SIB mod=00 base=101, REX.W)。
pub fn mov_m64_sibabs<B: Backend>(b: &mut B, src: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, [disp32] (絶対番地、mod=00 rm=101)。
pub fn mov_eax_abs<B: Backend>(b: &mut B, dst: Gpr, addr: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr as u64);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV r32, FS:[disp32] (FS 上書き + SIB 直接番地)。FS base からの32bitロード。
pub fn mov_r32_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV r64, FS:[disp32] (FS 上書き + SIB 直接番地、REX.W)。FS base からの64bitロード。
pub fn mov_r64_fs_abs<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV [disp32], r32 (絶対番地、mod=00 rm=101)。
pub fn mov_abs_eax<B: Backend>(b: &mut B, src: Gpr, addr: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr as u64);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[disp32], r32 (FS 上書き + SIB 直接番地ストア)。FS base へ32bit格納。
pub fn mov_m32_fs_abs<B: Backend>(b: &mut B, src: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[disp32], r64 (FS 上書き + SIB 直接番地ストア、REX.W)。FS base へ64bit格納。
pub fn mov_m64_fs_abs<B: Backend>(b: &mut B, src: Gpr, fs_base: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r/m32, r32 (ModRM register-direct 89 /r、mod=11)。
/// 方向は dst=rm、src=reg。89 E5（MOV EBP,ESP）はこの汎用形で扱う。
pub fn mov_mr32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v = read(b, src);
    write(b, dst, v);
    Ok(())
}

/// MOV r/m64, imm32 (REX.W + C7 /0)。imm32 は符号拡張する。
pub fn mov_rm64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let y = b.konst::<W32>(imm);
    let v = b.sext::<W32, W64>(y);
    write64(b, dst, v);
    Ok(())
}

/// MOV r64, r/m64 (REX.W + 8B /r)。方向は dst=reg、src=rm。
pub fn mov_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v = read64(b, src);
    write64(b, dst, v);
    Ok(())
}

/// MOV r/m64, r64 (REX.W + 89 /r)。方向は dst=rm、src=reg。
pub fn mov_mr64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v = read64(b, src);
    write64(b, dst, v);
    Ok(())
}

/// MOV r/m32, imm32 (C7 /0)。フラグは変えない。
pub fn mov_rm32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    let v = b.konst::<W32>(imm);
    write(b, dst, v);
    Ok(())
}

/// MOV r32, [RIP+disp32] (64ビットの mod=00 rm=101)。
pub fn mov_eax_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV [RIP+disp32], r32 (64ビットの mod=00 rm=101)。
pub fn mov_rip_eax<B: Backend>(b: &mut B, src: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, imm32。32ビットで包む。
/// MOV r64, imm64。64ビットで包む。
pub fn mov_r64_imm64<B: Backend>(b: &mut B, dst: Gpr, imm: u64) -> Flow<B> {
    let v = b.konst::<W64>(imm);
    write64(b, dst, v);
    Ok(())
}

pub fn mov_r32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u32) -> Flow<B> {
    // 64ビットモードでは 32ビット書き込みが上位を消す。残すと nproc の
    // movl $0x80, %esi の長さが壊れる。
    let v = b.konst::<W32>(imm);
    write(b, dst, v);
    clear_hi(b, dst);
    Ok(())
}

pub fn mov_rm32_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32,imm32 [base+disp8] (C7 /0 mod=01)。32bit格納。
pub fn mov_rm32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64,imm32 [base+disp8] (C7 /0 mod=01, REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u32) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32,imm32 [base] (C7 /0 mod=00)。32bit格納。
pub fn mov_rm32_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64,imm32 [base] (C7 /0 mod=00, REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_memnd<B: Backend>(b: &mut B, base: Gpr, imm: u32) -> Flow<B> {
    let addr = read64(b, base);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32,imm32 FS:[base+disp8] (FS + C7 mod=01)。FS base からの32bit格納。
pub fn mov_rm32_imm_fs_mem8<B: Backend>(
    b: &mut B,
    fs_base: u64,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let ea = eff_addr(b, base, disp);
    let addr = b.add::<W64>(f, ea);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64,imm32 FS:[base+disp8] (FS + C7 mod=01, REX.W)。FS base からの64bit格納。
pub fn mov_rm64_imm_fs_mem8<B: Backend>(
    b: &mut B,
    fs_base: u64,
    base: Gpr,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let ea = eff_addr(b, base, disp);
    let addr = b.add::<W64>(f, ea);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32,imm32 FS:[base] (FS + C7 mod=00)。FS base からの32bit格納。
pub fn mov_rm32_imm_fs_memnd<B: Backend>(b: &mut B, fs_base: u64, base: Gpr, imm: u32) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64,imm32 FS:[base] (FS + C7 mod=00, REX.W)。FS base からの64bit格納。
pub fn mov_rm64_imm_fs_memnd<B: Backend>(b: &mut B, fs_base: u64, base: Gpr, imm: u32) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, imm32 FS:[disp32] (FS 上書き + C7 SIB 直接番地)。FS base へ32bit格納。
pub fn mov_rm32_imm_fs_abs<B: Backend>(b: &mut B, fs_base: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 FS:[disp32] (FS 上書き + C7 SIB 直接番地、REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_fs_abs<B: Backend>(b: &mut B, fs_base: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(fs_base);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 (C7 /0 mod=10 RBP+disp32, REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, imm: u32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, imm32 (C7 /0 SIB+disp32)。
pub fn mov_rm32_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 (C7 /0 SIB+disp32, REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, [idx*scale+disp32] abs (C7 /0 SIB 直接番地、索引あり)。
pub fn mov_rm32_imm_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, [idx*scale+disp32] abs (C7 /0 SIB 直接番地、索引あり、REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_sibabs<B: Backend>(
    b: &mut B,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[idx*scale+disp32] (C7 SIB 直接番地、索引あり)。FS base からの32bit格納。
pub fn mov_rm32_imm_fs_sibabs<B: Backend>(
    b: &mut B,
    fs_base: u64,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let rel = sib_addr_scaled_abs(b, shift, disp, idx);
    let base = b.konst::<W64>(fs_base);
    let addr = b.add::<W64>(base, rel);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[idx*scale+disp32] (C7 SIB 直接番地、索引あり、REX.W)。FS base からの64bit格納。
pub fn mov_rm64_imm_fs_sibabs<B: Backend>(
    b: &mut B,
    fs_base: u64,
    idx: Gpr,
    shift: u32,
    disp: i32,
    imm: u32,
) -> Flow<B> {
    let rel = sib_addr_scaled_abs(b, shift, disp, idx);
    let base = b.konst::<W64>(fs_base);
    let addr = b.add::<W64>(base, rel);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, imm32 RIP (C7 05)。32ビットストア。
pub fn mov_rm32_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 RIP (C7 05 + REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, imm: u32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV [disp32], imm32 (C7 05, 32ビット絶対番地).
pub fn mov_rm32_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, [disp32] abs (C7 SIB 直接番地、REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_abs<B: Backend>(b: &mut B, addr32: u32, imm: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, imm32 (C7 /0 SIB mod=00 [base+index*scale])。
pub fn mov_rm32_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 (C7 /0 SIB mod=00, REX.W)。imm32 は符号拡張する。
pub fn mov_rm64_imm_sib<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m32, imm32 (C7 /0 SIB mod=01 [base+index*scale+disp8])。
pub fn mov_rm32_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v = b.konst::<W32>(imm);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV m64, imm32 (C7 /0 SIB mod=01, REX.W)。
pub fn mov_rm64_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v = b.konst::<W64>(imm as i32 as u64);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV r32, FS:[base] (FS + 8B mod=00)。FS base + base レジスタから32bit読む。
pub fn mov_r32_fs_memnd<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, base: Gpr) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOV r64, FS:[base] (FS + REX.W 8B mod=00)。
pub fn mov_r64_fs_memnd<B: Backend>(b: &mut B, dst: Gpr, fs_base: u64, base: Gpr) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write64(b, dst, v);
    Ok(())
}

/// MOV FS:[base], r32 (FS + 89 mod=00)。FS base + base レジスタへ32bit格納。
pub fn mov_m32_fs_memnd<B: Backend>(b: &mut B, src: Gpr, fs_base: u64, base: Gpr) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v: B::V<W32> = read(b, src);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// MOV FS:[base], r64 (FS + REX.W 89 mod=00)。
pub fn mov_m64_fs_memnd<B: Backend>(b: &mut B, src: Gpr, fs_base: u64, base: Gpr) -> Flow<B> {
    let f = b.konst::<W64>(fs_base);
    let r = read64(b, base);
    let addr = b.add::<W64>(f, r);
    let v: B::V<W64> = read64(b, src);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}
