// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! データ転送・アドレス計算・交換命令（MOV・LEA・XCHG・CMPXCHG）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::flags::{read_zf, update_sub_flags};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, clear_hi, eff_addr, eff_addr32, read, read8, read16, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write8, write16, write64,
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

/// MOV r8, [disp32] 絶対番地 (A0 相当)。8bitロード。
pub fn mov_r8_m8_abs<B: Backend>(b: &mut B, dst: Gpr, dst_high: bool, addr: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let a = b.konst::<W64>(addr as u64);
    let x: B::V<W8> = b.load::<W8>(a, DATA_READ)?;
    write8(b, dst, dst_high, x);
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

/// LEA r32, [base+disp8]。メモリに触れず実効アドレスを dst に入れる。
pub fn lea_m8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [base+disp32]。
pub fn lea_m32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [base] (disp なし)。
pub fn lea_mnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [disp32] (絶対番地)。
pub fn lea_abs<B: Backend>(b: &mut B, dst: Gpr, addr: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr as u64);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [base+index*scale] (SIB mod=00)。
pub fn lea_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [base+index*scale+disp8] (SIB mod=01)。
pub fn lea_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [base+index*scale+disp32] (SIB mod=10)。
pub fn lea_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// LEA r32, [index*scale+disp32] (SIB mod=00 base=直接番地)。
pub fn lea_sibabs<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let addr32: B::V<W32> = b.trunc::<W64, W32>(addr);
    write(b, dst, addr32);
    Ok(())
}

/// CMP r/m32, r32。dst は変えず 6 旗を更新する。
/// 方向は x=rm、y=reg。
/// LEA r64, [base+disp8] (REX.W)。
pub fn lea_m8_64<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [base+disp32] (REX.W)。
pub fn lea_m32_64<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [base] (REX.W)。
pub fn lea_mnd_64<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [base+index*scale] (REX.W, SIB mod=00)。
pub fn lea_sib_64<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [base+index*scale+disp8] (REX.W, SIB mod=01)。
pub fn lea_sibd_64<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [base+index*scale+disp32] (REX.W, SIB mod=10)。
pub fn lea_sibd32_64<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    write64(b, dst, addr);
    Ok(())
}

/// LEA r64, [index*scale+disp32] (REX.W, SIB mod=00 base=直接番地)。
pub fn lea_sibabs_64<B: Backend>(b: &mut B, dst: Gpr, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    write64(b, dst, addr);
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

/// LEA r64, [RIP+disp32] (REX.W + 8D 05)。RIP は次命令先頭を指す。
pub fn lea_rip64<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    write64(b, dst, addr);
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

/// XCHG r32,r/m32 reg-direct。dst=reg, src=rm を交換。
/// XCHG r8, r8 (86 /r mod=11)。フラグは変えない。同じレジスタの上下バイトも交換できる。
pub fn xchg_r8<B: Backend>(b: &mut B, a: Gpr, a_high: bool, c: Gpr, c_high: bool) -> Flow<B> {
    let av = read8(b, a, a_high);
    let cv = read8(b, c, c_high);
    write8(b, a, a_high, cv);
    write8(b, c, c_high, av);
    Ok(())
}

pub fn xchg_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let a = read(b, dst);
    let c = read(b, src);
    write(b, dst, c);
    write(b, src, a);
    Ok(())
}

/// XCHG r64,r/m64 reg-direct (REX.W)。
pub fn xchg_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let a = read64(b, dst);
    let c = read64(b, src);
    write64(b, dst, c);
    write64(b, src, a);
    Ok(())
}

/// XCHG r32,[base] (87 /r mod=00)。
pub fn xchg_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let r = read(b, dst);
    b.store::<W32>(addr, r, DATA_WRITE)?;
    write(b, dst, m);
    Ok(())
}

/// XCHG r64,[base] (87 /r mod=00, REX.W)。
pub fn xchg_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let r = read64(b, dst);
    b.store::<W64>(addr, r, DATA_WRITE)?;
    write64(b, dst, m);
    Ok(())
}

/// XCHG r32,[base+disp8] (87 /r mod=01)。
pub fn xchg_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let r = read(b, dst);
    b.store::<W32>(addr, r, DATA_WRITE)?;
    write(b, dst, m);
    Ok(())
}

/// XCHG r64,[base+disp8] (87 /r mod=01, REX.W)。
pub fn xchg_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let r = read64(b, dst);
    b.store::<W64>(addr, r, DATA_WRITE)?;
    write64(b, dst, m);
    Ok(())
}

/// XCHG r32,[base+disp32] (87 /r mod=10)。
pub fn xchg_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let r = read(b, dst);
    b.store::<W32>(addr, r, DATA_WRITE)?;
    write(b, dst, m);
    Ok(())
}

/// XCHG r64,[base+disp32] (87 /r mod=10, REX.W)。
pub fn xchg_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let r = read64(b, dst);
    b.store::<W64>(addr, r, DATA_WRITE)?;
    write64(b, dst, m);
    Ok(())
}

/// XCHG r32,[RIP+disp32] (87 /r RIP)。
pub fn xchg_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let r = read(b, dst);
    b.store::<W32>(addr, r, DATA_WRITE)?;
    write(b, dst, m);
    Ok(())
}

/// XCHG r64,[RIP+disp32] (87 /r RIP, REX.W)。
pub fn xchg_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let r = read64(b, dst);
    b.store::<W64>(addr, r, DATA_WRITE)?;
    write64(b, dst, m);
    Ok(())
}

/// CMPXCHG r32, r/m32 reg-direct。RAXと比較し、等しければdst=src、異なればdst=RAX.
pub fn cmpxchg_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let acc = read(b, Gpr(0));
    let m = read(b, dst);
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let is_eq = {
        let zf = read_zf(b);
        let one = b.konst::<W32>(1);
        let zero = b.konst::<W32>(0);
        let n = b.select::<W32>(zf, one, zero);
        b.cmp::<W32>(Cmp::Ne, n, zero)
    };
    // is_eq が真なら dst=r、偽なら dst=acc? 実際は mem/reg 交換だが reg-direct では dst が mem 役。
    // dst(mem役)= is_eq ? r : m (m はそのまま)、RAX = is_eq ? acc : m.
    // 等価時は宛先のみ、非等価時はアキュムレータのみ書く（書かれない
    // 側の上位 32 ビットは消えない。ホスト CPU 実測）。
    b.if_then_else(
        is_eq,
        |b| {
            write(b, dst, r);
            clear_hi(b, dst);
            Ok(())
        },
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG r64, r/m64 reg-direct (REX.W)。
pub fn cmpxchg_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let acc = read64(b, Gpr(0));
    let m = read64(b, dst);
    let r = read64(b, src);
    let v = b.sub::<W64>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let n = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, n, zero);
    b.if_then_else(
        is_eq,
        |b| {
            write64(b, dst, r);
            Ok(())
        },
        |b| {
            write64(b, Gpr(0), m);
            Ok(())
        },
    )
}

/// CMPXCHG [base],r32 (0F B1 mod=00)。
pub fn cmpxchg_r32_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let acc = read(b, Gpr(0));
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let n = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, n, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W32>(addr, r, DATA_WRITE),
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG [base],r64 (0F B1 mod=00, REX.W)。
pub fn cmpxchg_r64_memnd<B: Backend>(b: &mut B, base: Gpr, src: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let acc = read64(b, Gpr(0));
    let r = read64(b, src);
    let v = b.sub::<W64>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let n = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, n, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W64>(addr, r, DATA_WRITE),
        |b| {
            write64(b, Gpr(0), m);
            Ok(())
        },
    )
}

/// CMPXCHG [base+disp8],r32 (0F B1 mod=01)。
pub fn cmpxchg_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let acc = read(b, Gpr(0));
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W32>(addr, r, DATA_WRITE),
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG [base+disp8],r64 (REX.W)。
pub fn cmpxchg_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, src: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let acc = read64(b, Gpr(0));
    let r = read64(b, src);
    let v = b.sub::<W64>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W64>(addr, r, DATA_WRITE),
        |b| {
            write64(b, Gpr(0), m);
            Ok(())
        },
    )
}

/// CMPXCHG [base+disp32],r32 (0F B1 mod=10)。
pub fn cmpxchg_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let acc = read(b, Gpr(0));
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W32>(addr, r, DATA_WRITE),
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG [base+disp32],r64 (REX.W)。
pub fn cmpxchg_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32, src: Gpr) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let acc = read64(b, Gpr(0));
    let r = read64(b, src);
    let v = b.sub::<W64>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W64>(addr, r, DATA_WRITE),
        |b| {
            write64(b, Gpr(0), m);
            Ok(())
        },
    )
}

/// CMPXCHG [RIP+disp32],r32。
pub fn cmpxchg_r32_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let acc = read(b, Gpr(0));
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W32>(addr, r, DATA_WRITE),
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG [disp32],r32。i386 の mod=00 rm=101 絶対番地形（LOCK cmpxchg も同じ）。
pub fn cmpxchg_r32_abs<B: Backend>(b: &mut B, disp: i32, src: Gpr) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64 & 0xffff_ffff);
    let m: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let acc = read(b, Gpr(0));
    let r = read(b, src);
    let v = b.sub::<W32>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W32>(addr, r, DATA_WRITE),
        |b| {
            write(b, Gpr(0), m);
            clear_hi(b, Gpr(0));
            Ok(())
        },
    )
}

/// CMPXCHG [RIP+disp32],r64 (REX.W)。
pub fn cmpxchg_r64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32, src: Gpr) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let m: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let acc = read64(b, Gpr(0));
    let r = read64(b, src);
    let v = b.sub::<W64>(acc, m);
    update_sub_flags(b, acc, m, v);
    let zf = read_zf(b);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let zn = b.select::<W32>(zf, one, zero);
    let is_eq = b.cmp::<W32>(Cmp::Ne, zn, zero);
    b.if_then_else(
        is_eq,
        |b| b.store::<W64>(addr, r, DATA_WRITE),
        |b| {
            write64(b, Gpr(0), m);
            Ok(())
        },
    )
}

/// XCHG r32, RAX (91-97)。dst と RAX を交換。
pub fn xchg_r32_ax<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let a = read(b, dst);
    let c = read(b, Gpr(0));
    write(b, dst, c);
    write(b, Gpr(0), a);
    Ok(())
}

/// XCHG r64, RAX (REX.W + 91-97)。
pub fn xchg_r64_ax<B: Backend>(b: &mut B, dst: Gpr) -> Flow<B> {
    let a = read64(b, dst);
    let c = read64(b, Gpr(0));
    write64(b, dst, c);
    write64(b, Gpr(0), a);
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
