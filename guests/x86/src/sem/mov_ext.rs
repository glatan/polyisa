// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゼロ拡張・符号拡張転送命令（MOVZX・MOVSX・MOVSXD・CWDE・CDQE・CDQ・CQO）の意味論である。

use polyisa_sem::{Backend, Flow, W16, W32, W64};

use super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, read, read8, read16, read64, sib_addr_scaled,
    sib_addr_scaled_abs, write, write64,
};

/// MOVSXD r32, r/m32 (63 /r)。32ビット符号拡張（同幅のため転送と等価）。
pub fn movsxd_rm32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v = read(b, src);
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, r/m32 (REX.W + 63 /r)。32ビット値を符号拡張する。
pub fn movsxd_rm64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let v32 = read(b, src);
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// CWDE (0x98)。AX を符号拡張して EAX に置く。
pub fn cwde<B: Backend>(b: &mut B) -> Flow<B> {
    use polyisa_sem::W16;
    let x = read16(b, Gpr(0));
    let v = b.sext::<W16, W32>(x);
    write(b, Gpr(0), v);
    Ok(())
}

/// CDQE (REX.W + 0x98)。EAX を符号拡張して RAX に置く。
pub fn cdqe<B: Backend>(b: &mut B) -> Flow<B> {
    let x = read(b, Gpr(0));
    let v = b.sext::<W32, W64>(x);
    write64(b, Gpr(0), v);
    Ok(())
}

/// CDQ (0x99)。EAX の符号で EDX を埋める。旗は変えない。
pub fn cdq<B: Backend>(b: &mut B) -> Flow<B> {
    let x = read(b, Gpr(0));
    let n31 = b.konst::<W32>(31);
    let top = b.shr_l::<W32>(x, n31);
    let one = b.konst::<W32>(1);
    let sign = b.and::<W32>(top, one);
    let zero = b.konst::<W32>(0);
    let v = b.sub::<W32>(zero, sign);
    write(b, Gpr(2), v);
    Ok(())
}

/// CQO (REX.W + 0x99)。RAX の符号で RDX を埋める。旗は変えない。
pub fn cqo<B: Backend>(b: &mut B) -> Flow<B> {
    let x = read64(b, Gpr(0));
    let n63 = b.konst::<W64>(63);
    let top = b.shr_l::<W64>(x, n63);
    let one = b.konst::<W64>(1);
    let sign = b.and::<W64>(top, one);
    let zero = b.konst::<W64>(0);
    let v = b.sub::<W64>(zero, sign);
    write64(b, Gpr(2), v);
    Ok(())
}

/// MOVZX r32,m16 RIP相対。16ビットを読んでゼロ拡張する。
pub fn movzx_r32_m16_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [index*scale+disp32] (0F B7 SIB mod=00 base=5)。16ビットをゼロ拡張する。
pub fn movzx_r32_m16_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [index*scale+disp32] (0F B7 SIB mod=00 base=5, REX.W)。
pub fn movzx_r64_m16_sibabs<B: Backend>(
    b: &mut B,
    dst: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 絶対番地 (32ビット)。
pub fn movzx_r32_m16_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = b.konst::<W64>(addr32 as u64);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 RIP相対。8ビットを読んでゼロ拡張する。
pub fn movzx_r32_m8_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 RIP (0F BE 05 + disp32)。8ビットを読んで符号拡張。
pub fn movsx_r32_m8_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 絶対番地 (32ビット)。
pub fn movsx_r32_m8_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 絶対番地 (32ビット)。
pub fn movzx_r32_m8_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,r/m8 reg-direct (0F B6)。8ビットを読んでゼロ拡張する。
pub fn movzx_r32_r8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let v8 = read8(b, src, high);
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,r/m8 reg-direct (0F BE /r mod=11)。8ビットを符号拡張する。
pub fn movsx_r32_r8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let v8 = read8(b, src, high);
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,r16 reg-direct (0F BF)。16ビットを符号拡張する。32ビット書込みは上位を消す。
pub fn movsx_r32_r16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let v16 = read16(b, src);
    let v = b.sext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,r16 reg-direct (0F BF, REX.W)。16ビットを符号拡張する。
pub fn movsx_r64_r16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let v16 = read16(b, src);
    let v = b.sext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,r16 reg-direct (0F B7)。16ビットを読んでゼロ拡張する。
pub fn movzx_r32_r16<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let v16 = read16(b, src);
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base] (0F B6 mod=00)。8ビットを読んでゼロ拡張。
pub fn movzx_r32_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base] (0F B6 mod=00, REX.W)。
pub fn movzx_r64_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base] (0F BE mod=00)。8ビットを読んで符号拡張。
pub fn movsx_r32_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base] (0F BE mod=00, REX.W)。
pub fn movsx_r64_m8_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = read64(b, base);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base+disp8] (0F BE mod=01)。
pub fn movsx_r32_m8_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base+disp32] (0F BE mod=10)。
pub fn movsx_r32_m8_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base+disp32] (0F BE mod=10, REX.W)。
pub fn movsx_r64_m8_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base+disp8] (0F BE mod=01, REX.W)。
pub fn movsx_r64_m8_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base+disp8] (0F B6 mod=01)。
pub fn movzx_r32_m8_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base+disp8] (0F B6 mod=01, REX.W)。
pub fn movzx_r64_m8_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base+disp32] (0F B6 mod=10)。
pub fn movzx_r32_m8_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base+disp32] (0F B6 mod=10, REX.W)。
pub fn movzx_r64_m8_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base+index*scale] (0F B6 SIB mod=00)。
pub fn movzx_r32_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base+index*scale] (0F B6 SIB mod=00, REX.W)。
pub fn movzx_r64_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base+index*scale+disp8] (0F B6 SIB mod=01)。
pub fn movzx_r32_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base+index*scale+disp8] (0F B6 SIB mod=01, REX.W)。
pub fn movzx_r64_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m8 [base+index*scale+disp32] (0F B6 SIB mod=10)。
pub fn movzx_r32_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [base+index*scale+disp32] (0F B7 SIB mod=10)。
pub fn movzx_r32_m16_sibd32<B: Backend>(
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
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base+index*scale+disp32] (0F B7 SIB mod=10, REX.W)。
pub fn movzx_r64_m16_sibd32<B: Backend>(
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
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r64,m8 [base+index*scale+disp32] (0F B6 SIB mod=10, REX.W)。
pub fn movzx_r64_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m16 [base+disp32] (0F BF SIB mod=10, no_index)。16ビットを符号拡張する。
pub fn movsx_r32_m16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r32,m16 [base+disp8] (0F BF mod=01)。16ビットを符号拡張する。
pub fn movsx_r32_m16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m16 [base+disp8] (0F BF mod=01, REX.W)。lpq 0x4c336d 対応。
pub fn movsx_r64_m16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r64,m16 [base+disp32] (0F BF SIB mod=10, no_index, REX.W)。
pub fn movsx_r64_m16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m16 [base+index*scale+disp32] (0F BF SIB mod=10)。
pub fn movsx_r32_m16_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m16 [base+index*scale+disp32] (0F BF SIB mod=10, REX.W)。iostat 0x4be9fb 対応。
pub fn movsx_r64_m16_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.sext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base+index*scale] (0F BE SIB mod=00)。
pub fn movsx_r32_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base+index*scale] (0F BE SIB mod=00, REX.W)。
pub fn movsx_r64_m8_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base+index*scale+disp32] (0F BE SIB mod=10)。
pub fn movsx_r32_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base+index*scale+disp32] (0F BE SIB mod=10, REX.W)。
pub fn movsx_r64_m8_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r32,m8 [base+index*scale+disp8] (0F BE SIB mod=01)。
pub fn movsx_r32_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W32>(v8);
    write(b, dst, v);
    Ok(())
}

/// MOVSX r64,m8 [base+index*scale+disp8] (0F BE SIB mod=01, REX.W)。
pub fn movsx_r64_m8_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v8: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r64,r/m8 reg-direct (REX.W + 0F B6)。8ビットを読んでゼロ拡張する。
pub fn movzx_r64_r8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let v8 = read8(b, src, high);
    let v = b.zext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVSX r64,r/m8 reg-direct (0F BE /r mod=11、REX.W)。8ビットを符号拡張する。
pub fn movsx_r64_r8<B: Backend>(b: &mut B, dst: Gpr, src: Gpr, high: bool) -> Flow<B> {
    use polyisa_sem::W8;
    let v8 = read8(b, src, high);
    let v = b.sext::<W8, W64>(v8);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32, r/m16 (RBP+disp32)。16ビットを読んでゼロ拡張する。
pub fn movzx_r32_m16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [base+index*scale+disp8] (0F B7 SIB mod=01)。
pub fn movzx_r32_m16_sibd<B: Backend>(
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
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base+index*scale+disp8] (0F B7 SIB mod=01, REX.W)。
pub fn movzx_r64_m16_sibd<B: Backend>(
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
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [base+disp8] (0F B7 mod=01)。
pub fn movzx_r32_m16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base+disp8] (0F B7 mod=01, REX.W)。
pub fn movzx_r64_m16_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base+disp32] (0F B7 mod=10, REX.W)。
pub fn movzx_r64_m16_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = eff_addr32(b, base, disp);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base] (63 /r mod=00)。32ビット転送と等価。
pub fn movsxd_rm32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, m32 [base] (REX.W + 63 /r mod=00)。符号拡張する。
pub fn movsxd_rm64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base+disp8] (63 /r mod=01)。
pub fn movsxd_rm32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, m32 [base+disp8] (REX.W)。
pub fn movsxd_rm64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base+disp32] (63 /r mod=10)。
pub fn movsxd_rm32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, m32 [base+disp32] (REX.W)。
pub fn movsxd_rm64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base+index*scale] (63 /r SIB mod=00)。
pub fn movsxd_rm32_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, m32 [base+index*scale] (REX.W)。
pub fn movsxd_rm64_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base+index*scale+disp8] (SIB mod=01)。
pub fn movsxd_rm32_sibd<B: Backend>(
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

/// MOVSXD r64, m32 [base+index*scale+disp8] (REX.W)。
pub fn movsxd_rm64_sibd<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [base+index*scale+disp32] (SIB mod=10)。
pub fn movsxd_rm32_sibd32<B: Backend>(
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

/// MOVSXD r64, m32 [base+index*scale+disp32] (REX.W)。
pub fn movsxd_rm64_sibd32<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [base+index*scale] (0F B7 SIB mod=00)。
pub fn movzx_r32_m16_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base+index*scale] (0F B7 SIB mod=00, REX.W)。
pub fn movzx_r64_m16_sib<B: Backend>(
    b: &mut B,
    dst: Gpr,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVZX r32,m16 [base] (0F B7 mod=00)。
pub fn movzx_r32_m16_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W32>(v16);
    write(b, dst, v);
    Ok(())
}

/// MOVZX r64,m16 [base] (0F B7 mod=00, REX.W)。
pub fn movzx_r64_m16_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    use polyisa_sem::W16;
    let addr = read64(b, base);
    let v16: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
    let v = b.zext::<W16, W64>(v16);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [RIP+disp32] (63 /r RIP)。32ビット転送と等価。
pub fn movsxd_rm32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}

/// MOVSXD r64, m32 [RIP+disp32] (REX.W + 63 /r RIP)。符号拡張する。
pub fn movsxd_rm64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let v = b.sext::<W32, W64>(v32);
    write64(b, dst, v);
    Ok(())
}

/// MOVSXD r32, m32 [disp32] abs (32ビット)。
pub fn movsxd_rm32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    write(b, dst, v);
    Ok(())
}
