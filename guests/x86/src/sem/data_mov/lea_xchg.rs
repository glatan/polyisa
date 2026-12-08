// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 実効アドレス計算および交換命令（LEA・XCHG・CMPXCHG）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::super::flags::{read_zf, update_sub_flags};
use super::super::state::{
    DATA_READ, DATA_WRITE, Gpr, clear_hi, eff_addr, eff_addr32, read, read8, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write8, write64,
};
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

/// LEA r64, [RIP+disp32] (REX.W + 8D 05)。RIP は次命令先頭を指す。
pub fn lea_rip64<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    write64(b, dst, addr);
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
