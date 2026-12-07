// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS32/R2/R6 の整数算術・論理・乗除算・ビット操作命令である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64, Width};

use super::state::{
    Gpr, add_overflow, div_zero_result, hi_ref, keep_w, lo_ref, mask32, read, set01, sext_w,
    sext32, sub_overflow, write, zext_w, zext32,
};

/// ADDU。32ビットで包む（trap なし。ADD/SUB の trap は本格実装で足す）。
pub fn addu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let s = b.add::<W64>(x, y);
    let masked = mask32(b, s);
    write(b, rd, masked);
    Ok(())
}

/// SUBU。32ビットで包む（trap なし）。
pub fn subu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let s = b.sub::<W64>(x, y);
    let masked = mask32(b, s);
    write(b, rd, masked);
    Ok(())
}

/// AND。
pub fn and<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.and::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// OR。
pub fn or<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.or::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// SLL。shamt は下位5ビットだけ使う。
pub fn sll<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, shamt: u32) -> Flow<B> {
    let y = read(b, rt);
    let n = b.konst::<W64>((shamt & 31) as u64);
    let v = b.shl::<W64>(y, n);
    let masked = mask32(b, v);
    write(b, rd, masked);
    Ok(())
}

/// MULT。32ビット符号付き積の64ビット結果を HI:LO に置く。
pub fn mult<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let y32: B::V<W32> = b.trunc::<W64, W32>(y);
    let a: B::V<W64> = b.sext::<W32, W64>(x32);
    let c: B::V<W64> = b.sext::<W32, W64>(y32);
    let p = b.mul::<W64>(a, c);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    let hi = {
        let t = b.zext::<W32, W64>(hi32);
        mask32(b, t)
    };
    let lo = {
        let t = b.zext::<W32, W64>(lo32);
        mask32(b, t)
    };
    b.set(hi_ref(), hi);
    b.set(lo_ref(), lo);
    Ok(())
}

/// MULTU。32ビット符号なし積の64ビット結果を HI:LO に置く。
pub fn multu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let y32: B::V<W32> = b.trunc::<W64, W32>(y);
    let a: B::V<W64> = b.zext::<W32, W64>(x32);
    let c: B::V<W64> = b.zext::<W32, W64>(y32);
    let p = b.mul::<W64>(a, c);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(p, shift);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(hi64);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(p);
    let hi = {
        let t = b.zext::<W32, W64>(hi32);
        mask32(b, t)
    };
    let lo = {
        let t = b.zext::<W32, W64>(lo32);
        mask32(b, t)
    };
    b.set(hi_ref(), hi);
    b.set(lo_ref(), lo);
    Ok(())
}

/// DIV。LO=商、HI=剰余。0 除算は `div_zero_writes_zero` が 0 なら HI/LO を保ち、
/// 0 以外なら HI と LO に 0 を書く。
pub fn div<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let y32: B::V<W32> = b.trunc::<W64, W32>(y);
    let zero32 = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y32, zero32);
    let one32 = b.konst::<W32>(1);
    let safe = b.select::<W32>(is_zero, one32, y32);
    let a: B::V<W64> = b.sext::<W32, W64>(x32);
    let c: B::V<W64> = b.sext::<W32, W64>(safe);
    let q64 = b.sdiv::<W64>(a, c);
    let r64 = b.srem::<W64>(a, c);
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    let new_lo = {
        let t = b.zext::<W32, W64>(q32);
        mask32(b, t)
    };
    let new_hi = {
        let t = b.zext::<W32, W64>(r32);
        mask32(b, t)
    };
    let old_lo: B::V<W64> = b.get(lo_ref());
    let old_hi: B::V<W64> = b.get(hi_ref());
    let (fin_lo, fin_hi) = div_zero_result(b, is_zero, old_lo, old_hi, new_lo, new_hi);
    b.set(lo_ref(), fin_lo);
    b.set(hi_ref(), fin_hi);
    Ok(())
}

/// DIVU。LO=商、HI=剰余。0 除算は `div_zero_writes_zero` に従う。
pub fn divu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let y32: B::V<W32> = b.trunc::<W64, W32>(y);
    let zero32 = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y32, zero32);
    let one32 = b.konst::<W32>(1);
    let safe = b.select::<W32>(is_zero, one32, y32);
    let a: B::V<W64> = b.zext::<W32, W64>(x32);
    let c: B::V<W64> = b.zext::<W32, W64>(safe);
    let q64 = b.udiv::<W64>(a, c);
    let r64 = b.urem::<W64>(a, c);
    let q32: B::V<W32> = b.trunc::<W64, W32>(q64);
    let r32: B::V<W32> = b.trunc::<W64, W32>(r64);
    let new_lo = {
        let t = b.zext::<W32, W64>(q32);
        mask32(b, t)
    };
    let new_hi = {
        let t = b.zext::<W32, W64>(r32);
        mask32(b, t)
    };
    let old_lo: B::V<W64> = b.get(lo_ref());
    let old_hi: B::V<W64> = b.get(hi_ref());
    let (fin_lo, fin_hi) = div_zero_result(b, is_zero, old_lo, old_hi, new_lo, new_hi);
    b.set(lo_ref(), fin_lo);
    b.set(hi_ref(), fin_hi);
    Ok(())
}

/// MFHI。HI の下位32ビットを rd に書く。
pub fn mfhi<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let v: B::V<W64> = b.get(hi_ref());
    write(b, rd, v);
    Ok(())
}

/// MFLO。LO の下位32ビットを rd に書く。
pub fn mflo<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let v: B::V<W64> = b.get(lo_ref());
    write(b, rd, v);
    Ok(())
}

/// MTHI。rs の下位32ビットを HI に書く。
pub fn mthi<B: Backend>(b: &mut B, rs: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let v = b.zext::<W32, W64>(x32);
    b.set(hi_ref(), v);
    Ok(())
}

/// MTLO。rs の下位32ビットを LO に書く。
pub fn mtlo<B: Backend>(b: &mut B, rs: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x32: B::V<W32> = b.trunc::<W64, W32>(x);
    let v = b.zext::<W32, W64>(x32);
    b.set(lo_ref(), v);
    Ok(())
}

/// ADDI。32ビットで包む（trap は WRAP で代用し本格実装で足す）。
pub fn addi<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let s = b.add::<W64>(base, off);
    let masked = mask32(b, s);
    write(b, rt, masked);
    Ok(())
}

/// ADDIU。trap なしで 32 ビットに包む。R6 でも有効である。
pub fn addiu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let s = b.add::<W64>(base, off);
    let masked = mask32(b, s);
    write(b, rt, masked);
    Ok(())
}

/// ADD。符号付き 32 ビットの溢れはトラップし、宛先は変えない。
pub fn add<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x = mask32(b, x);
    let y = read(b, rt);
    let y = mask32(b, y);
    let sum = b.add::<W64>(x, y);
    let sum = mask32(b, sum);
    add_overflow(b, x, y, sum)?;
    write(b, rd, sum);
    Ok(())
}

/// SUB。符号付き 32 ビットの溢れはトラップする。
pub fn sub<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x = mask32(b, x);
    let y = read(b, rt);
    let y = mask32(b, y);
    let diff = b.sub::<W64>(x, y);
    let diff = mask32(b, diff);
    sub_overflow(b, x, y, diff)?;
    write(b, rd, diff);
    Ok(())
}

/// XOR。
pub fn xor<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.xor::<W64>(x, y);
    let v = keep_w(b, v);
    write(b, rd, v);
    Ok(())
}

/// NOR。
pub fn nor<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let either = b.or::<W64>(x, y);
    let v = b.not::<W64>(either);
    let v = keep_w(b, v);
    write(b, rd, v);
    Ok(())
}

/// SLT。真なら 1。
pub fn slt<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x = sext_w(b, x);
    let y = read(b, rt);
    let y = sext_w(b, y);
    let cond = b.cmp::<W64>(Cmp::LtS, x, y);
    set01(b, rd, cond);
    Ok(())
}

/// SLTU。
pub fn sltu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let x = zext_w(b, x);
    let y = read(b, rt);
    let y = zext_w(b, y);
    let cond = b.cmp::<W64>(Cmp::LtU, x, y);
    set01(b, rd, cond);
    Ok(())
}

/// SRL。論理右シフト。shamt の下位 5 ビット。
pub fn srl<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, shamt: u32) -> Flow<B> {
    let y = read(b, rt);
    let y = zext32(b, y);
    let n = b.konst::<W64>((shamt & 31) as u64);
    let v = b.shr_l::<W64>(y, n);
    let v = mask32(b, v);
    write(b, rd, v);
    Ok(())
}

/// SRA。算術右シフト。32 ビットで符号を伸ばす。
pub fn sra<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, shamt: u32) -> Flow<B> {
    let y = read(b, rt);
    let y: B::V<W32> = b.trunc::<W64, W32>(y);
    let n = b.konst::<W32>(shamt & 31);
    let shifted: B::V<W32> = b.shr_a::<W32>(y, n);
    let v = {
        let t = b.zext::<W32, W64>(shifted);
        mask32(b, t)
    };
    write(b, rd, v);
    Ok(())
}

fn shift_var<B: Backend>(b: &mut B, rs: Gpr) -> B::V<W64> {
    let amount = read(b, rs);
    let amount = mask32(b, amount);
    let five = b.konst::<W64>(31);
    b.and::<W64>(amount, five)
}

/// SLLV。
pub fn sllv<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let y = mask32(b, y);
    let n = shift_var(b, rs);
    let v = b.shl::<W64>(y, n);
    let v = mask32(b, v);
    write(b, rd, v);
    Ok(())
}

/// SRLV。
pub fn srlv<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let y = zext32(b, y);
    let n = shift_var(b, rs);
    let v = b.shr_l::<W64>(y, n);
    let v = mask32(b, v);
    write(b, rd, v);
    Ok(())
}

/// SRAV。
pub fn srav<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let y: B::V<W32> = b.trunc::<W64, W32>(y);
    let n = shift_var(b, rs);
    let n: B::V<W32> = b.trunc::<W64, W32>(n);
    let shifted: B::V<W32> = b.shr_a::<W32>(y, n);
    let v = {
        let t = b.zext::<W32, W64>(shifted);
        mask32(b, t)
    };
    write(b, rd, v);
    Ok(())
}

pub fn slti<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let x = sext_w(b, x);
    let imm_v = b.konst::<W64>(imm as i64 as u64);
    let imm_v = sext_w(b, imm_v);
    let cond = b.cmp::<W64>(Cmp::LtS, x, imm_v);
    set01(b, rt, cond);
    Ok(())
}

/// SLTIU。即値は符号拡張してから、モデル幅の符号なしで比べる。
pub fn sltiu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let x = zext_w(b, x);
    let imm_v = b.konst::<W64>(imm as i64 as u64);
    let imm_v = zext_w(b, imm_v);
    let cond = b.cmp::<W64>(Cmp::LtU, x, imm_v);
    set01(b, rt, cond);
    Ok(())
}

/// ANDI。即値はゼロ拡張。
pub fn andi<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, uimm: u32) -> Flow<B> {
    let x = read(b, rs);
    let imm = b.konst::<W64>(u64::from(uimm & 0xffff));
    let v = b.and::<W64>(x, imm);
    write(b, rt, v);
    Ok(())
}

/// ORI。即値はゼロ拡張。
pub fn ori<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, uimm: u32) -> Flow<B> {
    let x = read(b, rs);
    let imm = b.konst::<W64>(u64::from(uimm & 0xffff));
    let v = b.or::<W64>(x, imm);
    write(b, rt, v);
    Ok(())
}

/// XORI。即値はゼロ拡張。
pub fn xori<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, uimm: u32) -> Flow<B> {
    let x = read(b, rs);
    let imm = b.konst::<W64>(u64::from(uimm & 0xffff));
    let v = b.xor::<W64>(x, imm);
    let v = keep_w(b, v);
    write(b, rt, v);
    Ok(())
}

/// LUI。即値を 16 ビット左へ置く。rs は見ない。
pub fn lui<B: Backend>(b: &mut B, rt: Gpr, uimm: u32) -> Flow<B> {
    let v = b.konst::<W64>(u64::from(uimm & 0xffff) << 16);
    let v = mask32(b, v);
    write(b, rt, v);
    Ok(())
}

// ---- MIPS32r2 / MIPS64 / Release 6 の追加命令 ----
// 符号化の根拠は SPEC-MIPS32R2・SPEC-MIPS64・SPEC-MIPS-R6。
// 32 ビット命令の結果は MIPS64 の規則どおり符号拡張する。
// Ref: SPEC-MIPS-IV (Rev 3.2).
// Ref: SPEC-MIPS-R6 (Rev 6.06).

/// NOP。
pub fn nop<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// MOVZ rd,rs,rt。
pub fn movz<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Eq, y, zero);
    let x = read(b, rs);
    let old = read(b, rd);
    let v = b.select::<W64>(take, x, old);
    write(b, rd, v);
    Ok(())
}

/// MOVN rd,rs,rt。
pub fn movn<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Ne, y, zero);
    let x = read(b, rs);
    let old = read(b, rd);
    let v = b.select::<W64>(take, x, old);
    write(b, rd, v);
    Ok(())
}

/// MUL rd,rs,rt（SPECIAL2/R6 共通）。下位 32 ビットを符号拡張。HI/LO は変えない。
pub fn mul<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let p = b.mul::<W64>(x, y);
    let v = mask32(b, p);
    write(b, rd, v);
    Ok(())
}

/// MADD rs,rt。
pub fn madd<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    madd_inner(b, rs, rt, false, false)
}

/// MADDU。
pub fn maddu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    madd_inner(b, rs, rt, false, true)
}

/// MSUB。
pub fn msub<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    madd_inner(b, rs, rt, true, false)
}

/// MSUBU。
pub fn msubu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    madd_inner(b, rs, rt, true, true)
}

fn madd_inner<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, negate: bool, unsigned: bool) -> Flow<B> {
    let xr = read(b, rs);
    let xw: B::V<W32> = b.trunc::<W64, W32>(xr);
    let x: B::V<W64> = if unsigned {
        b.zext::<W32, W64>(xw)
    } else {
        b.sext::<W32, W64>(xw)
    };
    let yr = read(b, rt);
    let yw: B::V<W32> = b.trunc::<W64, W32>(yr);
    let y: B::V<W64> = if unsigned {
        b.zext::<W32, W64>(yw)
    } else {
        b.sext::<W32, W64>(yw)
    };
    let p = b.mul::<W64>(x, y);
    let hi: B::V<W64> = b.get(hi_ref());
    let lo: B::V<W64> = b.get(lo_ref());
    let k32 = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi, k32);
    let lo_w: B::V<W32> = b.trunc::<W64, W32>(lo);
    let lo_z = b.zext::<W32, W64>(lo_w);
    let acc = b.or::<W64>(hi_sh, lo_z);
    let sum = if negate {
        b.sub::<W64>(acc, p)
    } else {
        b.add::<W64>(acc, p)
    };
    let new_hi_raw = b.shr_l::<W64>(sum, k32);
    let new_lo_w: B::V<W32> = b.trunc::<W64, W32>(sum);
    let new_hi = mask32(b, new_hi_raw);
    let new_lo = {
        let t = b.zext::<W32, W64>(new_lo_w);
        mask32(b, t)
    };
    b.set(hi_ref(), new_hi);
    b.set(lo_ref(), new_lo);
    Ok(())
}

/// CLZ rd,rs。
pub fn clz<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr) -> Flow<B> {
    cl_inner(b, rd, rs, true, false)
}

/// CLO rd,rs。
pub fn clo<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr) -> Flow<B> {
    cl_inner(b, rd, rs, false, false)
}

/// DCLZ rd,rs。
pub fn dclz<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr) -> Flow<B> {
    cl_inner(b, rd, rs, true, true)
}

/// DCLO rd,rs。
pub fn dclo<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr) -> Flow<B> {
    cl_inner(b, rd, rs, false, true)
}

fn cl_inner<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, zeros: bool, wide: bool) -> Flow<B> {
    if wide {
        let v = read(b, rs);
        let src = if zeros { v } else { b.not::<W64>(v) };
        let c = clz_count::<B, W64>(b, src);
        write(b, rd, c);
    } else {
        let v = read(b, rs);
        let w: B::V<W32> = b.trunc::<W64, W32>(v);
        let src = if zeros { w } else { b.not::<W32>(w) };
        let c = clz_count::<B, W32>(b, src);
        let z = b.zext::<W32, W64>(c);
        write(b, rd, z);
    }
    Ok(())
}

/// 先頭の連続する 0 ビット数を二分探索で数える。src==0 のとき語幅を返す。
fn clz_count<B: Backend, W: Width>(b: &mut B, x0: B::V<W>) -> B::V<W> {
    let bits = (core::mem::size_of::<W::Repr>() * 8) as u64;
    let mut x = x0;
    let zero = b.konst::<W>(W::from_u128(0));
    let mut c = zero;
    let mut sh = bits / 2;
    while sh > 0 {
        let mask = (!0u128) << (bits - sh);
        let m = b.konst::<W>(W::from_u128(mask));
        let top = b.and::<W>(x, m);
        let isz = b.cmp::<W>(Cmp::Eq, top, zero);
        let k = b.konst::<W>(W::from_u128(u128::from(sh)));
        let shifted = b.shl::<W>(x, k);
        x = b.select::<W>(isz, shifted, x);
        let c2 = b.add::<W>(c, k);
        c = b.select::<W>(isz, c2, c);
        sh /= 2;
    }
    c
}

/// SEB rd,rt。
pub fn seb<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    let k8 = b.konst::<W32>(0xff);
    let byte = b.and::<W32>(w, k8);
    let k24 = b.konst::<W32>(24);
    let e = b.shl::<W32>(byte, k24);
    let s = b.shr_a::<W32>(e, k24);
    let z = {
        let t = b.zext::<W32, W64>(s);
        mask32(b, t)
    };
    write(b, rd, z);
    Ok(())
}

/// SEH rd,rt。
pub fn seh<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    let m = b.konst::<W32>(0xffff);
    let h = b.and::<W32>(w, m);
    let k16 = b.konst::<W32>(16);
    let e = b.shl::<W32>(h, k16);
    let s = b.shr_a::<W32>(e, k16);
    let z = {
        let t = b.zext::<W32, W64>(s);
        mask32(b, t)
    };
    write(b, rd, z);
    Ok(())
}

/// WSBH rd,rt。各半語内のバイトを入れ替える。
pub fn wsbh<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    let m = b.konst::<W32>(0x00ff_00ff);
    let k8 = b.konst::<W32>(8);
    let lo = b.and::<W32>(w, m);
    let up = b.shl::<W32>(lo, k8);
    let down = b.shr_l::<W32>(w, k8);
    let dn = b.and::<W32>(down, m);
    let r = b.or::<W32>(up, dn);
    let z = {
        let t = b.zext::<W32, W64>(r);
        mask32(b, t)
    };
    write(b, rd, z);
    Ok(())
}

/// EXT rt,rs,pos,size。`lsb`=位置(10:6)、`msbd`=size-1(15:11)。
pub fn ext<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, lsb: u32, msbd: u32) -> Flow<B> {
    let size = u64::from(msbd) + 1;
    let mask: u64 = if size >= 32 {
        0xffff_ffff
    } else {
        (1u64 << size) - 1
    };
    let v = read(b, rs);
    let n = b.konst::<W64>(u64::from(lsb));
    let sh = b.shr_l::<W64>(v, n);
    let mk = b.konst::<W64>(mask);
    let m = b.and::<W64>(sh, mk);
    let z = mask32(b, m);
    write(b, rt, z);
    Ok(())
}

/// INS rt,rs,pos,size。`lsb`=位置(10:6)、`msb`=pos+size-1(15:11)。
pub fn ins<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, lsb: u32, msb: u32) -> Flow<B> {
    let size = u64::from(msb) + 1 - u64::from(lsb);
    let mask: u64 = if size >= 32 {
        0xffff_ffff
    } else {
        (1u64 << size) - 1
    };
    let src = read(b, rs);
    let mk = b.konst::<W64>(mask);
    let field = b.and::<W64>(src, mk);
    let n = b.konst::<W64>(u64::from(lsb));
    let shifted = b.shl::<W64>(field, n);
    let keep: u64 = !(mask << lsb) & 0xffff_ffff;
    let old = read(b, rt);
    let kk = b.konst::<W64>(keep);
    let kept = b.and::<W64>(old, kk);
    let merged = b.or::<W64>(kept, shifted);
    let z = mask32(b, merged);
    write(b, rt, z);
    Ok(())
}

// ---- Release 6 ----

/// SELEQZ rd,rs,rt。
pub fn seleqz<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Eq, y, zero);
    let x = read(b, rs);
    let z = b.konst::<W64>(0);
    let v = b.select::<W64>(take, x, z);
    write(b, rd, v);
    Ok(())
}

/// SELNEZ。
pub fn selnez<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Ne, y, zero);
    let x = read(b, rs);
    let z = b.konst::<W64>(0);
    let v = b.select::<W64>(take, x, z);
    write(b, rd, v);
    Ok(())
}

/// MULU（R6）。
pub fn mulu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    mul(b, rd, rs, rt)
}

/// MUH rd,rs,rt。符号付き積の上位 32 ビット。
pub fn muh<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    muh_inner(b, rd, rs, rt, false, false)
}

/// MUHU。
pub fn muhu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    muh_inner(b, rd, rs, rt, false, true)
}

/// DMUL。
pub fn dmul<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.mul::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// DMULU。
pub fn dmulu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    dmul(b, rd, rs, rt)
}

/// DMUH。
pub fn dmuh<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.mulh::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// DMUHU。
pub fn dmuhu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.mulhu::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

fn muh_inner<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs: Gpr,
    rt: Gpr,
    wide: bool,
    unsigned: bool,
) -> Flow<B> {
    let xr = read(b, rs);
    let xw: B::V<W32> = b.trunc::<W64, W32>(xr);
    let x: B::V<W64> = if wide { xr } else { b.sext::<W32, W64>(xw) };
    let yr = read(b, rt);
    let yw: B::V<W32> = b.trunc::<W64, W32>(yr);
    let y: B::V<W64> = if wide { yr } else { b.sext::<W32, W64>(yw) };
    let hi = if unsigned {
        b.mulhu::<W64>(x, y)
    } else {
        b.mulh::<W64>(x, y)
    };
    let r = if wide { hi } else { sext32(b, hi) };
    write(b, rd, r);
    Ok(())
}

/// DIV（R6）rd,rs,rt。0 除算の結果は未定義（アーキテクチャが結果を規定しない）。
pub fn div_r6<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, false, false, false)
}

/// MOD。
pub fn mod_<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, true, false, false)
}

/// DIVU（R6）。
pub fn divu_r6<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, false, true, false)
}

/// MODU。
pub fn modu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, true, true, false)
}

/// DDIV（R6）。
pub fn ddiv_r6<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, false, false, true)
}

/// DMOD。
pub fn dmod<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, true, false, true)
}

/// DDIVU（R6）。
pub fn ddivu_r6<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, false, true, true)
}

/// DMODU。
pub fn dmodu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    r6_div(b, rd, rs, rt, true, true, true)
}

fn r6_div<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs: Gpr,
    rt: Gpr,
    rem: bool,
    unsigned: bool,
    wide: bool,
) -> Flow<B> {
    let xr = read(b, rs);
    let xw: B::V<W32> = b.trunc::<W64, W32>(xr);
    let x: B::V<W64> = if wide { xr } else { b.sext::<W32, W64>(xw) };
    let yr = read(b, rt);
    let yw: B::V<W32> = b.trunc::<W64, W32>(yr);
    let y: B::V<W64> = if wide { yr } else { b.sext::<W32, W64>(yw) };
    let r = match (rem, unsigned) {
        (false, false) => b.sdiv::<W64>(x, y),
        (true, false) => b.srem::<W64>(x, y),
        (false, true) => b.udiv::<W64>(x, y),
        (true, true) => b.urem::<W64>(x, y),
    };
    let out = if wide { r } else { sext32(b, r) };
    write(b, rd, out);
    Ok(())
}
