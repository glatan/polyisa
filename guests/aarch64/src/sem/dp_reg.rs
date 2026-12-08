// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 のレジスタ間データ処理命令（シフト・拡張・条件選択・乗除算・ビット計数）である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::dp_imm::{ror32, ror64};
use super::state::{
    Gpr, cond_eval, false_b, k16, k32, k64, nzcv_bits, nzcv_ref, read, read_w, set_nzcv_arith,
    set_nzcv_logic, true_b, write, write_w,
};

// ---- データ処理（レジスタ）----

fn shifted64<B: Backend>(b: &mut B, rm: Gpr, shift: u32, imm6: u32) -> B::V<W64> {
    let v = read(b, rm, false);
    let n = k64(b, u64::from(imm6));
    match shift {
        1 => b.shr_l(v, n),
        2 => b.shr_a(v, n),
        3 => ror64(b, v, imm6),
        _ => b.shl(v, n),
    }
}

fn shifted32<B: Backend>(b: &mut B, rm: Gpr, shift: u32, imm6: u32) -> B::V<W32> {
    let v = read_w(b, rm, false);
    let n = k32(b, imm6);
    match shift {
        1 => b.shr_l(v, n),
        2 => b.shr_a(v, n),
        3 => ror32(b, v, imm6),
        _ => b.shl(v, n),
    }
}

/// 論理シフト。`opc`: 0=and,1=orr,2=eor,3=ands。`neg` は N（bic/orn/eon/bics）。
#[allow(clippy::too_many_arguments)]
pub fn log_sh<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    rm: Gpr,
    shift: u32,
    imm6: u32,
    opc: u32,
    neg: bool,
    is64: bool,
) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let y0 = shifted64(b, rm, shift, imm6);
        let y = if neg { b.not(y0) } else { y0 };
        let res = match opc {
            0 | 3 => b.and(x, y),
            1 => b.or(x, y),
            _ => b.xor(x, y),
        };
        if opc == 3 {
            set_nzcv_logic::<B, W64>(b, res);
        }
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let y0 = shifted32(b, rm, shift, imm6);
        let y = if neg { b.not(y0) } else { y0 };
        let res = match opc {
            0 | 3 => b.and(x, y),
            1 => b.or(x, y),
            _ => b.xor(x, y),
        };
        if opc == 3 {
            set_nzcv_logic::<B, W32>(b, res);
        }
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// 加減算シフト。rn/rd は ZR 文脈（SP ではない）。
#[allow(clippy::too_many_arguments)]
pub fn add_sh<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    rm: Gpr,
    shift: u32,
    imm6: u32,
    is64: bool,
    sub: bool,
    flags: bool,
) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let y0 = shifted64(b, rm, shift, imm6);
        let (res, cry, ovf) = if sub {
            let y = b.not(y0);
            let c = true_b(b);
            b.add_with_carry(x, y, c)
        } else {
            let c = false_b(b);
            b.add_with_carry(x, y0, c)
        };
        if flags {
            set_nzcv_arith::<B, W64>(b, res, cry, ovf);
        }
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let y0 = shifted32(b, rm, shift, imm6);
        let (res, cry, ovf) = if sub {
            let y = b.not(y0);
            let c = true_b(b);
            b.add_with_carry(x, y, c)
        } else {
            let c = false_b(b);
            b.add_with_carry(x, y0, c)
        };
        if flags {
            set_nzcv_arith::<B, W32>(b, res, cry, ovf);
        }
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// 拡張したオペランド 2。option: 0=uxtb,1=uxth,2=uxtw,3=uxtx(sf),
/// 4=sxtb,5=sxth,6=sxtw,7=sxtx。W 形式では option>=4 は 32 ビット符号。
fn extend64<B: Backend>(b: &mut B, rm: Gpr, option: u32, imm3: u32) -> B::V<W64> {
    let v = read(b, rm, false);
    let e = match option {
        0 => {
            let t = b.trunc::<W64, W8>(v);
            b.zext::<W8, W64>(t)
        }
        1 => {
            let t = b.trunc::<W64, W16>(v);
            b.zext::<W16, W64>(t)
        }
        2 => {
            let t = b.trunc::<W64, W32>(v);
            b.zext::<W32, W64>(t)
        }
        3 => v,
        4 => {
            let t = b.trunc::<W64, W8>(v);
            b.sext::<W8, W64>(t)
        }
        5 => {
            let t = b.trunc::<W64, W16>(v);
            b.sext::<W16, W64>(t)
        }
        6 => {
            let t = b.trunc::<W64, W32>(v);
            b.sext::<W32, W64>(t)
        }
        _ => v,
    };
    if imm3 == 0 {
        e
    } else {
        let s = k64(b, u64::from(imm3));
        b.shl(e, s)
    }
}

/// 加減算拡張。rn/rd は SP 文脈。
#[allow(clippy::too_many_arguments)]
pub fn add_ext<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    rm: Gpr,
    option: u32,
    imm3: u32,
    is64: bool,
    sub: bool,
    flags: bool,
) -> Flow<B> {
    let y = extend64(b, rm, option, imm3);
    // 拡張レジスタ形式では rn は常に SP 文脈（S ビットと無関係）。
    // rd は非 S 形式のみ SP 文脈（S 形式は ZR=捨てる）。
    if is64 {
        let x = read(b, rn, true);
        let (res, cry, ovf) = if sub {
            let ny = b.not(y);
            let c = true_b(b);
            b.add_with_carry(x, ny, c)
        } else {
            let c = false_b(b);
            b.add_with_carry(x, y, c)
        };
        if flags {
            set_nzcv_arith::<B, W64>(b, res, cry, ovf);
        }
        write(b, rd, res, !flags);
    } else {
        let x = read_w(b, rn, true);
        let yw = b.trunc::<W64, W32>(y);
        let (res, cry, ovf) = if sub {
            let ny = b.not(yw);
            let c = true_b(b);
            b.add_with_carry(x, ny, c)
        } else {
            let c = false_b(b);
            b.add_with_carry(x, yw, c)
        };
        if flags {
            set_nzcv_arith::<B, W32>(b, res, cry, ovf);
        }
        write_w(b, rd, res, !flags);
    }
    Ok(())
}

/// 条件選択。op2: 0=csel,1=csinc,2=csinv,3=csneg。
pub fn csel<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    rm: Gpr,
    cond: u32,
    op2: u32,
    is64: bool,
) -> Flow<B> {
    let c = cond_eval(b, cond);
    if is64 {
        let x = read(b, rn, false);
        let y = read(b, rm, false);
        let one = k64(b, 1);
        let y2 = match op2 {
            1 => b.add(y, one),
            2 => b.not(y),
            3 => {
                let n = b.not(y);
                b.add(n, one)
            }
            _ => y,
        };
        let res = b.select::<W64>(c, x, y2);
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let y = read_w(b, rm, false);
        let one = k32(b, 1);
        let y2 = match op2 {
            1 => b.add(y, one),
            2 => b.not(y),
            3 => {
                let n = b.not(y);
                b.add(n, one)
            }
            _ => y,
        };
        let res = b.select::<W32>(c, x, y2);
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// 条件比較。op: ccmn=false（加算）/ccmp=true（減算）。
#[allow(clippy::too_many_arguments)]
pub fn ccmp<B: Backend>(
    b: &mut B,
    rn: Gpr,
    rm: Gpr,
    imm: u64,
    nzcv: u32,
    cond: u32,
    is64: bool,
    is_imm: bool,
    cmp_sub: bool,
) -> Flow<B> {
    let c = cond_eval(b, cond);
    let taken = k64(b, u64::from(nzcv));
    if is64 {
        let x = read(b, rn, false);
        let y = if is_imm {
            k64(b, imm)
        } else {
            read(b, rm, false)
        };
        let (res, cry, ovf) = if cmp_sub {
            let ny = b.not(y);
            let i = true_b(b);
            b.add_with_carry(x, ny, i)
        } else {
            let i = false_b(b);
            b.add_with_carry(x, y, i)
        };
        let msb = k64(b, 1u64 << 63);
        let zero = k64(b, 0);
        let masked = b.and(res, msb);
        let n = b.cmp::<W64>(Cmp::Ne, masked, zero);
        let z = b.cmp::<W64>(Cmp::Eq, res, zero);
        let bits = nzcv_bits(b, n, z, cry, ovf);
        let out = b.select::<W64>(c, bits, taken);
        b.set(nzcv_ref(), out);
    } else {
        let x = read_w(b, rn, false);
        let y = if is_imm {
            k32(b, imm as u32)
        } else {
            read_w(b, rm, false)
        };
        let (res, cry, ovf) = if cmp_sub {
            let ny = b.not(y);
            let i = true_b(b);
            b.add_with_carry(x, ny, i)
        } else {
            let i = false_b(b);
            b.add_with_carry(x, y, i)
        };
        let msb = k32(b, 1u32 << 31);
        let zero = k32(b, 0);
        let masked = b.and(res, msb);
        let n = b.cmp::<W32>(Cmp::Ne, masked, zero);
        let z = b.cmp::<W32>(Cmp::Eq, res, zero);
        let bits = nzcv_bits(b, n, z, cry, ovf);
        let out = b.select::<W64>(c, bits, taken);
        b.set(nzcv_ref(), out);
    }
    Ok(())
}

// ---- 2/1/3 オペランド ----

/// 2 オペランド。op: 0=udiv,1=sdiv,2=lslv,3=lsrv,4=asrv,5=rorv。
pub fn dp2<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, rm: Gpr, op: u32, is64: bool) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let y = read(b, rm, false);
        let res = match op {
            0 => {
                let zero = k64(b, 0);
                let z = b.cmp::<W64>(Cmp::Eq, y, zero);
                let q = b.udiv(x, y);
                b.select::<W64>(z, zero, q)
            }
            1 => {
                let zero = k64(b, 0);
                let z = b.cmp::<W64>(Cmp::Eq, y, zero);
                let q = b.sdiv(x, y);
                b.select::<W64>(z, zero, q)
            }
            2 => {
                let m = k64(b, 63);
                let n = b.and(y, m);
                b.shl(x, n)
            }
            3 => {
                let m = k64(b, 63);
                let n = b.and(y, m);
                b.shr_l(x, n)
            }
            4 => {
                let m = k64(b, 63);
                let n = b.and(y, m);
                b.shr_a(x, n)
            }
            _ => {
                let m = k64(b, 63);
                let n = b.and(y, m);
                let lo = b.shr_l(x, n);
                let w = k64(b, 64);
                let r = b.sub(w, n);
                let hi = b.shl(x, r);
                let rr = b.or(lo, hi);
                let zero = k64(b, 0);
                let z0 = b.cmp::<W64>(Cmp::Eq, n, zero);
                b.select::<W64>(z0, x, rr)
            }
        };
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let y = read_w(b, rm, false);
        let res = match op {
            0 => {
                let zero = k32(b, 0);
                let z = b.cmp::<W32>(Cmp::Eq, y, zero);
                let q = b.udiv(x, y);
                b.select::<W32>(z, zero, q)
            }
            1 => {
                let zero = k32(b, 0);
                let z = b.cmp::<W32>(Cmp::Eq, y, zero);
                let q = b.sdiv(x, y);
                b.select::<W32>(z, zero, q)
            }
            2 => {
                let m = k32(b, 31);
                let n = b.and(y, m);
                b.shl(x, n)
            }
            3 => {
                let m = k32(b, 31);
                let n = b.and(y, m);
                b.shr_l(x, n)
            }
            4 => {
                let m = k32(b, 31);
                let n = b.and(y, m);
                b.shr_a(x, n)
            }
            _ => {
                let m = k32(b, 31);
                let n = b.and(y, m);
                let lo = b.shr_l(x, n);
                let w = k32(b, 32);
                let r = b.sub(w, n);
                let hi = b.shl(x, r);
                let rr = b.or(lo, hi);
                let zero = k32(b, 0);
                let z0 = b.cmp::<W32>(Cmp::Eq, n, zero);
                b.select::<W32>(z0, x, rr)
            }
        };
        write_w(b, rd, res, false);
    }
    Ok(())
}

fn bswap32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let m0 = k32(b, 0xff);
    let m1 = k32(b, 0xff00);
    let m2 = k32(b, 0x00ff_0000);
    let b0 = b.and(v, m0);
    let b1 = b.and(v, m1);
    let b2 = b.and(v, m2);
    let s24 = k32(b, 24);
    let s8 = k32(b, 8);
    let b3 = b.shr_l(v, s24);
    let t0 = b.shl(b0, s24);
    let t1 = b.shl(b1, s8);
    let t2 = b.shr_l(b2, s8);
    let a = b.or(t0, t1);
    let c = b.or(t2, b3);
    b.or(a, c)
}

fn bswap64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let lo = b.trunc::<W64, W32>(v);
    let s32 = k64(b, 32);
    let hiv = b.shr_l(v, s32);
    let hi = b.trunc::<W64, W32>(hiv);
    let lo_s = bswap32(b, lo);
    let hi_s = bswap32(b, hi);
    let lo64 = b.zext::<W32, W64>(lo_s);
    let hi64 = b.zext::<W32, W64>(hi_s);
    let top = b.shl(lo64, s32);
    b.or(top, hi64)
}

fn bitrev64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut x = v;
    for &(s, m) in &[
        (1u64, 0x5555_5555_5555_5555u64),
        (2, 0x3333_3333_3333_3333),
        (4, 0x0f0f_0f0f_0f0f_0f0f),
        (8, 0x00ff_00ff_00ff_00ff),
        (16, 0x0000_ffff_0000_ffff),
        (32, 0x0000_0000_ffff_ffff),
    ] {
        let mm = k64(b, m);
        let ss = k64(b, s);
        let lo = b.and(x, mm);
        let h = b.shr_l(x, ss);
        let hi = b.and(h, mm);
        let l2 = b.shl(lo, ss);
        x = b.or(l2, hi);
    }
    x
}

fn bitrev32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let mut x = v;
    for &(s, m) in &[
        (1u32, 0x5555_5555u32),
        (2, 0x3333_3333),
        (4, 0x0f0f_0f0f),
        (8, 0x00ff_00ff),
        (16, 0x0000_ffff),
    ] {
        let mm = k32(b, m);
        let ss = k32(b, s);
        let lo = b.and(x, mm);
        let h = b.shr_l(x, ss);
        let hi = b.and(h, mm);
        let l2 = b.shl(lo, ss);
        x = b.or(l2, hi);
    }
    x
}

fn clz64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut count = k64(b, 64);
    let mut rem = v;
    for w in [32u64, 16, 8, 4, 2] {
        let wv = k64(b, w);
        let hi = b.shr_l(rem, wv);
        let zero = k64(b, 0);
        let nz = b.cmp::<W64>(Cmp::Ne, hi, zero);
        let sub = b.sub(count, wv);
        count = b.select::<W64>(nz, sub, count);
        rem = b.select::<W64>(nz, hi, rem);
    }
    // 残り 2 ビットの最終段は別扱い：rem>>1≠0 なら count-2、
    // そうでなければ count-rem（rem は 0 か 1）。
    let one = k64(b, 1);
    let hi = b.shr_l(rem, one);
    let zero = k64(b, 0);
    let nz = b.cmp::<W64>(Cmp::Ne, hi, zero);
    let two = k64(b, 2);
    let a = b.sub(count, two);
    let e = b.sub(count, rem);
    b.select::<W64>(nz, a, e)
}

fn clz32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let mut count = k32(b, 32);
    let mut rem = v;
    for w in [16u32, 8, 4, 2] {
        let wv = k32(b, w);
        let hi = b.shr_l(rem, wv);
        let zero = k32(b, 0);
        let nz = b.cmp::<W32>(Cmp::Ne, hi, zero);
        let sub = b.sub(count, wv);
        count = b.select::<W32>(nz, sub, count);
        rem = b.select::<W32>(nz, hi, rem);
    }
    let one = k32(b, 1);
    let hi = b.shr_l(rem, one);
    let zero = k32(b, 0);
    let nz = b.cmp::<W32>(Cmp::Ne, hi, zero);
    let two = k32(b, 2);
    let a = b.sub(count, two);
    let e = b.sub(count, rem);
    b.select::<W32>(nz, a, e)
}

fn cls64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let s63 = k64(b, 63);
    let sign = b.shr_a(v, s63);
    let m1 = k64(b, -1i64 as u64);
    let m = b.cmp::<W64>(Cmp::Eq, sign, m1);
    let nv = b.not(v);
    let x = b.select::<W64>(m, nv, v);
    let c = clz64(b, x);
    let one = k64(b, 1);
    b.sub(c, one)
}

fn cls32<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W32> {
    let s31 = k32(b, 31);
    let sign = b.shr_a(v, s31);
    let m1 = k32(b, -1i32 as u32);
    let m = b.cmp::<W32>(Cmp::Eq, sign, m1);
    let nv = b.not(v);
    let x = b.select::<W32>(m, nv, v);
    let c = clz32(b, x);
    let one = k32(b, 1);
    b.sub(c, one)
}

/// 1 オペランド。op: 0=rbit,1=rev16,2=rev/rev32,3=rev64,4=clz,5=cls。
/// W 形式の `rev`（全バイト反転）は op=2 と is64=false の組み合わせ。
pub fn dp1<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, op: u32, is64: bool) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let res = match op {
            0 => bitrev64(b, x),
            1 => {
                // REV16: 各半語内でバイトを反転。
                let lo = b.trunc::<W64, W16>(x);
                let m8 = k16(b, 0xff);
                let s8 = k16(b, 8);
                let b0 = b.and(lo, m8);
                let b1 = b.shr_l(lo, s8);
                let bl = b.shl(b0, s8);
                let sw0 = b.or(bl, b1);
                let s16 = k64(b, 16);
                let hiv = b.shr_l(x, s16);
                let h16 = b.trunc::<W64, W16>(hiv);
                let h0 = b.and(h16, m8);
                let h1 = b.shr_l(h16, s8);
                let hl = b.shl(h0, s8);
                let sw1 = b.or(hl, h1);
                let lo64 = b.zext::<W16, W64>(sw0);
                let hi64 = b.zext::<W16, W64>(sw1);
                let top = b.shl(hi64, s16);
                b.or(lo64, top)
            }
            2 => {
                // REV32: 各 32 ビット内でバイトを反転。
                let v = b.trunc::<W64, W32>(x);
                let r = bswap32(b, v);
                let lo = b.zext::<W32, W64>(r);
                let s32 = k64(b, 32);
                let hiv = b.shr_l(x, s32);
                let hv = b.trunc::<W64, W32>(hiv);
                let hr = bswap32(b, hv);
                let hi = b.zext::<W32, W64>(hr);
                let top = b.shl(hi, s32);
                b.or(lo, top)
            }
            3 => bswap64(b, x),
            4 => clz64(b, x),
            _ => cls64(b, x),
        };
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let res = match op {
            0 => bitrev32(b, x),
            1 => {
                // W の REV16。
                let m8 = k32(b, 0xff);
                let m8h = k32(b, 0xff00);
                let s8 = k32(b, 8);
                let s16 = k32(b, 16);
                let b0 = b.and(x, m8);
                let b1 = b.and(x, m8h);
                let bl = b.shl(b0, s8);
                let br = b.shr_l(b1, s8);
                let lo16 = b.or(bl, br);
                let hiv = b.shr_l(x, s16);
                let h0 = b.and(hiv, m8);
                let h1 = b.and(hiv, m8h);
                let hl = b.shl(h0, s8);
                let hr = b.shr_l(h1, s8);
                let hi16 = b.or(hl, hr);
                let mf = k32(b, 0xffff);
                let lo32 = b.and(lo16, mf);
                let hi32 = b.shl(hi16, s16);
                b.or(lo32, hi32)
            }
            2 => bswap32(b, x),
            4 => clz32(b, x),
            _ => cls32(b, x),
        };
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// 3 オペランド（積和）。sub: msub。
pub fn madd<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    rm: Gpr,
    ra: Gpr,
    sub: bool,
    is64: bool,
) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let y = read(b, rm, false);
        let p = b.mul(x, y);
        let a = read(b, ra, false);
        let res = if sub { b.sub(a, p) } else { b.add(a, p) };
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let y = read_w(b, rm, false);
        let p = b.mul(x, y);
        let a = read_w(b, ra, false);
        let res = if sub { b.sub(a, p) } else { b.add(a, p) };
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// 64x32 の積和。op: 0=smaddl,1=smsubl,2=umaddl,3=umsubl。
pub fn maddl<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, rm: Gpr, ra: Gpr, op: u32) -> Flow<B> {
    let x = read_w(b, rn, false);
    let y = read_w(b, rm, false);
    let (px, py) = if op < 2 {
        (b.sext::<W32, W64>(x), b.sext::<W32, W64>(y))
    } else {
        (b.zext::<W32, W64>(x), b.zext::<W32, W64>(y))
    };
    let p = b.mul(px, py);
    let a = read(b, ra, false);
    let res = if op % 2 == 1 {
        b.sub(a, p)
    } else {
        b.add(a, p)
    };
    write(b, rd, res, false);
    Ok(())
}

/// 上位積。signed: smulh=true で符号付き。
pub fn mulh<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, rm: Gpr, signed: bool) -> Flow<B> {
    let x = read(b, rn, false);
    let y = read(b, rm, false);
    let res = if signed { b.mulh(x, y) } else { b.mulhu(x, y) };
    write(b, rd, res, false);
    Ok(())
}
