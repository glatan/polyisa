// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の整数演算（加減算・論理・シフト・乗除算・SETHI・POPC）である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::state::{
    Gpr, Src2, emask, false_b, icc_bit, inv_b, read, set_cc, src2, tt_ref, wmask, write, y_ref,
    zmask,
};

/// 加算の共通処理。`carry` が立っていれば ICC の C を足す（ADDX 系）。
/// `cc` が立っていれば N,Z,V,C を ICC に書く。V9 では XCC も更新
/// する（V/C は 64 ビット側で計算する）。
/// Ref: SPEC-SPARC-V8 (Version 8) §ADD, §ADDcc, §ADDX, §ADDXcc.
fn add_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, cc: bool, carry: bool) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let cin = if carry { icc_bit(b, 20) } else { false_b(b) };
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    let cv = b.select::<W64>(cin, one, zero);
    let t = b.add::<W64>(x, y);
    let sum = b.add::<W64>(t, cv);
    let v = wmask(b, sum);
    write(b, rd, v);
    if cc {
        let x32 = b.trunc::<W64, W32>(x);
        let y32 = b.trunc::<W64, W32>(y);
        let (_r, cry, ovf) = b.add_with_carry::<W32>(x32, y32, cin);
        // XCC の V/C はオペランド全 64 ビットで計算する。
        let (_r, cry64, ovf64) = b.add_with_carry::<W64>(x, y, cin);
        set_cc(b, sum, ovf, cry, ovf64, cry64);
    }
    Ok(())
}

/// 減算の共通処理。`carry` が立っていれば ICC の C を借りる（SUBX 系）。
/// 旗は `x + !y + !C` の繰り上がりで求める。
/// Ref: SPEC-SPARC-V8 (Version 8) §SUB, §SUBcc, §SUBX, §SUBXcc.
fn sub_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, cc: bool, carry: bool) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let bin = if carry { icc_bit(b, 20) } else { false_b(b) };
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    let bv = b.select::<W64>(bin, one, zero);
    let d = b.sub::<W64>(x, y);
    let diff = b.sub::<W64>(d, bv);
    let v = wmask(b, diff);
    write(b, rd, v);
    if cc {
        let nb = inv_b(b, bin);
        let x32 = b.trunc::<W64, W32>(x);
        let y32 = b.trunc::<W64, W32>(y);
        let iy = b.not::<W32>(y32);
        let (_r, cry, ovf) = b.add_with_carry::<W32>(x32, iy, nb);
        let borrow = inv_b(b, cry);
        // XCC の V/C はオペランド全 64 ビットで計算する。
        let iy64 = b.not::<W64>(y);
        let (_r, cry64, ovf64) = b.add_with_carry::<W64>(x, iy64, nb);
        let borrow64 = inv_b(b, cry64);
        set_cc(b, diff, ovf, borrow, ovf64, borrow64);
    }
    Ok(())
}

/// 論理演算の共通処理。`cc` 形は V,C を 0 にして N,Z を更新する。
/// Ref: SPEC-SPARC-V8 (Version 8) §AND, §ANDcc, §ANDN, §ANDNcc,
/// §OR, §ORcc, §ORN, §ORNcc, §XOR, §XORcc, §XNOR, §XNORcc.
#[derive(Clone, Copy)]
enum LOp {
    And,
    Andn,
    Or,
    Orn,
    Xor,
    Xnor,
}

fn logic_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, op: LOp, cc: bool) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let ny = b.not::<W64>(y);
    let t = match op {
        LOp::And => b.and::<W64>(x, y),
        LOp::Andn => b.and::<W64>(x, ny),
        LOp::Or => b.or::<W64>(x, y),
        LOp::Orn => b.or::<W64>(x, ny),
        LOp::Xor => b.xor::<W64>(x, y),
        LOp::Xnor => {
            let t = b.xor::<W64>(x, y);
            b.not::<W64>(t)
        }
    };
    let v = wmask(b, t);
    write(b, rd, v);
    if cc {
        let f = false_b(b);
        set_cc(b, t, f, f, f, f);
    }
    Ok(())
}

/// シフトの共通処理。rs1 の 32 ビットを下位 5 ビットの量で動かす。
/// レジスタ形・即値形のどちらでも量は 5 ビット。V9 でも 32 ビット
/// シフトはこの動作で、bit12 の x 桁は 0 に固定している。
/// Ref: SPEC-SPARC-V8 (Version 8) §SLL, §SRL, §SRA.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Sh {
    Ll,
    Rl,
    Ra,
}

fn shift_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, sh: Sh) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let x32 = b.trunc::<W64, W32>(x);
    let m = b.konst::<W64>(31);
    let n = b.and::<W64>(y, m);
    let n32 = b.trunc::<W64, W32>(n);
    let r = match sh {
        Sh::Ll => b.shl::<W32>(x32, n32),
        Sh::Rl => b.shr_l::<W32>(x32, n32),
        Sh::Ra => b.shr_a::<W32>(x32, n32),
    };
    // V9 でも 32 ビットシフトは 32 ビット結果。sll/srl は上位
    // 32 ビットを 0 に（ゼロ拡張）、sra は bit31 を上位 32 ビットへ
    // 複製する（符号拡張）。Ref: SPEC-SPARC-V9 §Shift (SLL/SRL/SRA).
    let e = if sh == Sh::Ra {
        b.sext::<W32, W64>(r)
    } else {
        b.zext::<W32, W64>(r)
    };
    let v = wmask(b, e);
    write(b, rd, v);
    Ok(())
}

/// 64 ビットシフトの共通処理（V9 の SLLX/SRLX/SRAX）。シフト量は
/// 下位 6 ビットで、即値形は shcnt6 桁がそのまま量になる。
/// Ref: SPEC-SPARC-V9 §Shift Instructions.
pub(super) fn shiftx_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, sh: Sh) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let m = b.konst::<W64>(63);
    let n = b.and::<W64>(y, m);
    let r = match sh {
        Sh::Ll => b.shl::<W64>(x, n),
        Sh::Rl => b.shr_l::<W64>(x, n),
        Sh::Ra => b.shr_a::<W64>(x, n),
    };
    let v = wmask(b, r);
    write(b, rd, v);
    Ok(())
}

/// 乗算の共通処理。積の下位 32 ビットを rd、上位 32 ビットを Y に書く。
/// `signed` で SMUL/UMUL を分ける。`cc` 形は N,Z を更新し V,C を 0 にする。
/// Ref: SPEC-SPARC-V8 (Version 8) §UMUL, §SMUL, §UMULcc, §SMULcc.
fn mul_common<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    s: Src2,
    signed: bool,
    cc: bool,
) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    if b.param::<super::super::Word64Param>() {
        // V9: rd には全 64 ビット積、Y には積の bit63-32 が入る。
        // Ref: SPEC-SPARC-V9 §Multiply (32-bit) (UMUL/SMUL).
        let x32 = b.trunc::<W64, W32>(x);
        let y32 = b.trunc::<W64, W32>(y);
        let (xe, ye) = if signed {
            (b.sext::<W32, W64>(x32), b.sext::<W32, W64>(y32))
        } else {
            (b.zext::<W32, W64>(x32), b.zext::<W32, W64>(y32))
        };
        let p = b.mul::<W64>(xe, ye);
        write(b, rd, p);
        let sh = b.konst::<W64>(32);
        let yv = b.shr_l::<W64>(p, sh);
        b.set(y_ref(), yv);
        if cc {
            let f = false_b(b);
            set_cc(b, p, f, f, f, f);
        }
        return Ok(());
    }
    let x32 = b.trunc::<W64, W32>(x);
    let y32 = b.trunc::<W64, W32>(y);
    let lo = b.mul::<W32>(x32, y32);
    let hi = if signed {
        b.mulh::<W32>(x32, y32)
    } else {
        b.mulhu::<W32>(x32, y32)
    };
    let e = b.sext::<W32, W64>(lo);
    let v = wmask(b, e);
    write(b, rd, v);
    let h64 = b.zext::<W32, W64>(hi);
    let hv = wmask(b, h64);
    b.set(y_ref(), hv);
    if cc {
        // XCC の N,Z は積全体（64 ビット）から取る。
        let l64 = b.zext::<W32, W64>(lo);
        let sh32 = b.konst::<W64>(32);
        let hs = b.shl::<W64>(h64, sh32);
        let p64 = b.or::<W64>(hs, l64);
        let f = false_b(b);
        set_cc(b, p64, f, f, f, f);
    }
    Ok(())
}

/// 除算の共通処理。被除数は {Y, rs1} の 64 ビット。商を rd に書く。
/// 仕様では除算後の Y は不定だが、本実装は剰余を格納する実装任意の
/// 選択肢を取る。`signed` で SDIV/UDIV を分ける。0 除算は division by
/// zero トラップ（V8 の 0x2a、V9 の 0x28）。`cc` 形は N,Z を商から、V を商の
/// オーバーフローから更新し、C を 0 にする。
/// Ref: SPEC-SPARC-V8 (Version 8) §UDIV, §SDIV, §UDIVcc, §SDIVcc.
fn div_common<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    s: Src2,
    signed: bool,
    cc: bool,
) -> Flow<B> {
    let yv = src2(b, s);
    let dv = b.trunc::<W64, W32>(yv);
    let zero = b.konst::<W32>(0);
    let isz = b.cmp::<W32>(Cmp::Eq, dv, zero);
    let v9 = b.param::<super::super::Word64Param>();
    let code = if v9 { 0x28 } else { 0x2a };
    b.if_then(isz, |bb| {
        // division_by_zero。tt は V8 の 0x2a、V9 の 0x28。
        let tt = bb.konst::<W64>(code);
        bb.set(tt_ref(), tt);
        Err(bb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Trap,
            code,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let x = read(b, rs1);
    let x32 = b.trunc::<W64, W32>(x);
    let yw = b.get(y_ref());
    let y32 = b.trunc::<W64, W32>(yw);
    let d64 = if signed {
        b.sext::<W32, W64>(dv)
    } else {
        b.zext::<W32, W64>(dv)
    };
    let x64 = b.zext::<W32, W64>(x32);
    let hi = if signed {
        b.sext::<W32, W64>(y32)
    } else {
        b.zext::<W32, W64>(y32)
    };
    let sh = b.konst::<W64>(32);
    let hi64 = b.shl::<W64>(hi, sh);
    let dvd = b.or::<W64>(hi64, x64);
    let (q, r) = if signed {
        (b.sdiv::<W64>(dvd, d64), b.srem::<W64>(dvd, d64))
    } else {
        (b.udiv::<W64>(dvd, d64), b.urem::<W64>(dvd, d64))
    };
    // 商が 32 ビットを超えるときは飽和させる。INT64_MIN / -1 は
    // バックエンドでは最小値に折り返すので、飽和方向は商の符号
    // （被除数と除数の符号が同じなら正）で決める。
    // Ref: SPEC-SPARC-V8 (Version 8) §SDIV §UDIV (overflow).
    let q32 = b.trunc::<W64, W32>(q);
    let back = if signed {
        b.sext::<W32, W64>(q32)
    } else {
        b.zext::<W32, W64>(q32)
    };
    let fits = b.cmp::<W64>(Cmp::Eq, q, back);
    let sat = if signed {
        let sh63 = b.konst::<W64>(63);
        let sd = b.shr_l::<W64>(dvd, sh63);
        let sr = b.shr_l::<W64>(d64, sh63);
        let same = b.cmp::<W64>(Cmp::Eq, sd, sr);
        let pos = b.konst::<W64>(0x7fff_ffff);
        let neg = b.konst::<W64>(0xffff_ffff_8000_0000);
        b.select::<W64>(same, pos, neg)
    } else {
        b.konst::<W64>(0xffff_ffff)
    };
    let qsat = b.select::<W64>(fits, q, sat);
    let v = if signed {
        emask(b, qsat)
    } else {
        zmask(b, qsat)
    };
    write(b, rd, v);
    let rm = wmask(b, r);
    b.set(y_ref(), rm);
    if cc {
        // V は商が 32 ビットに収まらないとき立つ。N,Z は格納した
        // （飽和後の）商から取る。
        let ovf = inv_b(b, fits);
        let f = false_b(b);
        set_cc(b, v, ovf, f, ovf, f);
    }
    Ok(())
}

/// MULScc。ソフトウェア乗算の 1 ステップ。op1 は rs1 を右に 1 シフトし
/// 最上位に (N xor V) を挿入したもの、op2 は Y<0> が立っていれば
/// operand2、そうでなければ 0。rd は op1 + op2。Y は rs1<0> を最上位に
/// 入れて右に 1 シフトしたもの。ICC は N,Z を結果から、V を加算の
/// オーバーフロー、C を繰り上がりから更新する。
/// Ref: SPEC-SPARC-V8 (Version 8) §MULScc.
pub fn mulscc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let x32 = b.trunc::<W64, W32>(x);
    let y32 = b.trunc::<W64, W32>(y);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let sh31 = b.konst::<W32>(31);
    // op1 = r[rs1]<31:1> concat... ではなく (n XOR v) CONCAT r[rs1]<31:1>。
    let n = icc_bit(b, 23);
    let v = icc_bit(b, 21);
    let nb = b.select::<W32>(n, one, zero);
    let vb = b.select::<W32>(v, one, zero);
    let nv = b.xor::<W32>(nb, vb);
    let top = b.shl::<W32>(nv, sh31);
    let half = b.shr_l::<W32>(x32, one);
    let op1 = b.or::<W32>(half, top);
    // op2 = Y<0> が立っていれば operand2。
    let yw = b.get(y_ref());
    let yw32 = b.trunc::<W64, W32>(yw);
    let yl = b.and::<W32>(yw32, one);
    let useop = b.cmp::<W32>(Cmp::Ne, yl, zero);
    let op2 = b.select::<W32>(useop, y32, zero);
    let f0 = false_b(b);
    let (res, cry, ovf) = b.add_with_carry::<W32>(op1, op2, f0);
    let e = b.sext::<W32, W64>(res);
    let res64 = wmask(b, e);
    write(b, rd, res64);
    // Y = r[rs1]<0> CONCAT Y<31:1>
    let lsb = b.and::<W32>(x32, one);
    let top2 = b.shl::<W32>(lsb, sh31);
    let rest = b.shr_l::<W32>(yw32, one);
    let ny = b.or::<W32>(top2, rest);
    let ny64 = b.zext::<W32, W64>(ny);
    let nyv = wmask(b, ny64);
    b.set(y_ref(), nyv);
    set_cc(b, res64, ovf, cry, ovf, cry);
    Ok(())
}

/// ADD。
pub fn add<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    add_common(b, rd, rs1, s, false, false)
}

/// ADDcc。
pub fn addcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    add_common(b, rd, rs1, s, true, false)
}

/// ADDX（キャリーイン付き加算）。
pub fn addx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    add_common(b, rd, rs1, s, false, true)
}

/// ADDXcc。
pub fn addxcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    add_common(b, rd, rs1, s, true, true)
}

/// SUB。
pub fn sub<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    sub_common(b, rd, rs1, s, false, false)
}

/// SUBcc。
pub fn subcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    sub_common(b, rd, rs1, s, true, false)
}

/// SUBX（キャリーイン付き減算）。
pub fn subx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    sub_common(b, rd, rs1, s, false, true)
}

/// SUBXcc。
pub fn subxcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    sub_common(b, rd, rs1, s, true, true)
}

/// AND。
pub fn and<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::And, false)
}

/// ANDcc。
pub fn andcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::And, true)
}

/// ANDN。
pub fn andn<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Andn, false)
}

/// ANDNcc。
pub fn andncc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Andn, true)
}

/// OR。
pub fn or<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Or, false)
}

/// ORcc。
pub fn orcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Or, true)
}

/// ORN。
pub fn orn<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Orn, false)
}

/// ORNcc。
pub fn orncc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Orn, true)
}

/// XOR。
pub fn xor<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Xor, false)
}

/// XORcc。
pub fn xorcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Xor, true)
}

/// XNOR。
pub fn xnor<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Xnor, false)
}

/// XNORcc。
pub fn xnorcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    logic_common(b, rd, rs1, s, LOp::Xnor, true)
}

/// UMUL（V8）。積の上位 32 ビットを Y に書く。
pub fn umul<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    mul_common(b, rd, rs1, s, false, false)
}

/// UMULcc（V8）。
pub fn umulcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    mul_common(b, rd, rs1, s, false, true)
}

/// SMUL（V8）。積の上位 32 ビットを Y に書く。
pub fn smul<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    mul_common(b, rd, rs1, s, true, false)
}

/// SMULcc（V8）。
pub fn smulcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    mul_common(b, rd, rs1, s, true, true)
}

/// UDIV（V8）。被除数は {Y, rs1}。剰余を Y に書く。
pub fn udiv<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    div_common(b, rd, rs1, s, false, false)
}

/// UDIVcc（V8）。
pub fn udivcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    div_common(b, rd, rs1, s, false, true)
}

/// SDIV（V8）。被除数は {Y, rs1}。剰余を Y に書く。
pub fn sdiv<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    div_common(b, rd, rs1, s, true, false)
}

/// SDIVcc（V8）。
pub fn sdivcc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    div_common(b, rd, rs1, s, true, true)
}

/// SLL。
pub fn sll<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    shift_common(b, rd, rs1, s, Sh::Ll)
}

/// SRL。
pub fn srl<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    shift_common(b, rd, rs1, s, Sh::Rl)
}

/// SRA。
pub fn sra<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    shift_common(b, rd, rs1, s, Sh::Ra)
}

/// SETHI。imm22 を上位に置く（rd = imm22 << 10）。V9 は 32 ビット目の
/// imm22 << 10 を書き、上位 32 ビットは 0 で埋める。分岐の
/// disp22 と違い sethi の定数は符号拡張しない。ゼロ拡張しないと
/// `sethi %hi(x)` で上位ビットを持つ 32 ビット定数を作れない。
/// Ref: SPEC-SPARC-V8 (Version 8) §SETHI.
/// Ref: SPEC-SPARC-V9 §SETHI.
pub fn sethi<B: Backend>(b: &mut B, rd: Gpr, imm22: u64) -> Flow<B> {
    let v32 = b.konst::<W32>((imm22 << 10) as u32);
    let s = b.zext::<W32, W64>(v32);
    let v = wmask(b, s);
    write(b, rd, v);
    Ok(())
}

/// MULX。64 ビット積の下位 64 ビットを rd に書く。Y は使わない。
/// Ref: SPEC-SPARC-V9 §MULX.
pub fn mulx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let p = b.mul::<W64>(x, y);
    let v = wmask(b, p);
    write(b, rd, v);
    Ok(())
}

/// V9 の 64 ビット除算。被除数は rs1（Y は使わない）。0 除算は
/// division_by_zero=0x28。`signed` で SDIVX/UDIVX を分ける。
/// Ref: SPEC-SPARC-V9 §UDIVX, §SDIVX.
fn divx_common<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, signed: bool) -> Flow<B> {
    let dv = src2(b, s);
    let zero = b.konst::<W64>(0);
    let isz = b.cmp::<W64>(Cmp::Eq, dv, zero);
    b.if_then(isz, |bb| {
        let tt = bb.konst::<W64>(0x28);
        bb.set(tt_ref(), tt);
        Err(bb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Trap,
            code: 0x28,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let x = read(b, rs1);
    let q = if signed {
        b.sdiv::<W64>(x, dv)
    } else {
        b.udiv::<W64>(x, dv)
    };
    let v = wmask(b, q);
    write(b, rd, v);
    Ok(())
}

/// UDIVX。
pub fn udivx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    divx_common(b, rd, rs1, s, false)
}

/// SDIVX。オーバーフロー時（2^63 / -1）の商はバックエンドの
/// 折り返し（2^63）がそのまま効く。
pub fn sdivx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    divx_common(b, rd, rs1, s, true)
}

/// POPC。被演算子の立っているビット数を数える。
/// Ref: SPEC-SPARC-V9 §POPC.
pub(super) fn popc<B: Backend>(b: &mut B, rd: Gpr, s: Src2) -> Flow<B> {
    let mut x = src2(b, s);
    // SWAR で 64 ビットを数える。
    let m55 = b.konst::<W64>(0x5555_5555_5555_5555);
    let one = b.konst::<W64>(1);
    let sh1 = b.shr_l::<W64>(x, one);
    let a = b.and::<W64>(sh1, m55);
    x = b.sub::<W64>(x, a);
    let m33 = b.konst::<W64>(0x3333_3333_3333_3333);
    let two = b.konst::<W64>(2);
    let sh2 = b.shr_l::<W64>(x, two);
    let lo = b.and::<W64>(x, m33);
    let hi = b.and::<W64>(sh2, m33);
    x = b.add::<W64>(lo, hi);
    let four = b.konst::<W64>(4);
    let sh4 = b.shr_l::<W64>(x, four);
    let s = b.add::<W64>(x, sh4);
    let m0f = b.konst::<W64>(0x0f0f_0f0f_0f0f_0f0f);
    x = b.and::<W64>(s, m0f);
    let mul = b.konst::<W64>(0x0101_0101_0101_0101);
    let p = b.mul::<W64>(x, mul);
    let s56 = b.konst::<W64>(56);
    let cnt = b.shr_l::<W64>(p, s56);
    write(b, rd, cnt);
    Ok(())
}
