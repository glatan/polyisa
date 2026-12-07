// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k の加減算・比較・CAS 命令である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::super::ea::{self, Ea};
use super::state::{
    D, areg, ccr_ref, ext_reg, get_dx, illegal, mask, read_ea, set_areg, sr_bit, write_ea, x_flag,
};

// ---- C2: 加減算・比較系 ----

/// `size` バイトのマスク値。
const fn size_mask(size: u32) -> u32 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    }
}

/// 加減算・比較の旗を更新する。`d`・`s`・`r` は W32 の生値で、
/// ここで `size` にマスクしてから判定する。
/// `sub`: 減算なら真（C は借り、V の式が変わる）。
/// `acc_z`: 真なら Z は「結果非零でクリア、零で保持」（BCD 系の複数語連鎖用）。
/// `set_x`: 真なら X も C に同期する（cmp 系以外）。
// Ref: SPEC-M68K-PRM (Rev 1) §Condition Codes.
#[allow(clippy::too_many_arguments)]
fn set_arith_flags<B: Backend>(
    b: &mut B,
    d: B::V<W32>,
    s: B::V<W32>,
    r: B::V<W32>,
    size: u32,
    sub: bool,
    acc_z: bool,
    set_x: bool,
) {
    let m = b.konst::<W32>(size_mask(size));
    let dm = b.and(d, m);
    let sm = b.and(s, m);
    let rm = b.and(r, m);
    let sign = b.konst::<W32>(1u32 << (size * 8 - 1));
    let zero = b.konst::<W32>(0);
    let ds = b.xor(dm, sm);
    let dr = b.xor(dm, rm);
    // V: 減算は被演算子の符号が違い結果が被減数と違う、加算は
    // 被演算子の符号が同じで結果と違う。
    let v_bits = if sub {
        b.and(ds, dr)
    } else {
        let nds = b.not(ds);
        b.and(nds, dr)
    };
    let v_at = b.and(v_bits, sign);
    let is_v = b.cmp(Cmp::Ne, v_at, zero);
    // C: 減算は dm < sm（借り）、加算は rm < dm（繰り上がり）。
    let is_c = if sub {
        b.cmp(Cmp::LtU, dm, sm)
    } else {
        b.cmp(Cmp::LtU, rm, dm)
    };
    let n_at = b.and(rm, sign);
    let is_n = b.cmp(Cmp::Ne, n_at, zero);
    let is_z = b.cmp(Cmp::Eq, rm, zero);
    let ccr = b.get(ccr_ref());
    let km = b.konst::<W8>(0xE0 | u8::from(!set_x) << sr_bit::X);
    let keep = b.and(ccr, km);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let ck = b.konst::<W8>(1 << sr_bit::C);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let v8 = b.select(is_v, vk, z8);
    let c8 = b.select(is_c, ck, z8);
    // acc_z なら結果零のとき Z は旧値を保持する。
    let zsel = if acc_z { b.and(ccr, zk) } else { zk };
    let zf = b.select(is_z, zsel, z8);
    let nv = b.or(n8, v8);
    let nvc = b.or(nv, c8);
    let nvcz = b.or(nvc, zf);
    let out0 = b.or(keep, nvcz);
    // X は C に同期する（set_x のときだけ）。
    let x8 = if set_x {
        let xk = b.konst::<W8>(1 << sr_bit::X);
        b.select(is_c, xk, z8)
    } else {
        z8
    };
    let out = b.or(out0, x8);
    b.set(ccr_ref(), out);
}

/// add/sub（opm 0-2: <ea> op Dn、opm 3/7: <ea> op An、opm 4-6:
/// Dn op <ea>）。宛先 An は旗を更新しない。
// Ref: SPEC-M68K-PRM (Rev 1) §ADD/SUB.
pub(super) fn arith<B: Backend>(b: &mut B, w: u64, pc: u64, sub: bool) -> Flow<B> {
    let opm = ea::dest_mode(w);
    let reg = ea::dest_reg(w);
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    match opm {
        0..=2 => {
            let size = 1u32 << opm;
            // byte サイズの An オペランドは未割当。
            if emode == 1 && size == 1 {
                return Err(illegal(b));
            }
            let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
            let s = read_ea(b, &e, size)?;
            let d = b.get(D(reg).state());
            let r = if sub { b.sub(d, s) } else { b.add(d, s) };
            set_arith_flags(b, d, s, r, size, sub, false, true);
            write_ea(b, &Ea::D(reg), size, r)
        }
        3 | 7 => {
            // adda/suba: word オペランドは32ビットに符号拡張。旗は不変。
            let size = if opm == 3 { 2 } else { 4 };
            let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
            let s0 = read_ea(b, &e, size)?;
            let s = if opm == 3 {
                let lo = b.trunc::<W32, W16>(s0);
                b.sext::<W16, W32>(lo)
            } else {
                s0
            };
            let a = areg(b, reg);
            let r = if sub { b.sub(a, s) } else { b.add(a, s) };
            set_areg(b, reg, r)
        }
        _ => {
            // Dn op <ea>。宛先は alterable（An 直・PC 相対・即値は不可。
            // emode 0/1 は addx/subx の空間として decode で弾かれる）。
            let size = 1u32 << (opm - 4);
            if emode == 1 || (emode == 7 && ereg >= 2) {
                return Err(illegal(b));
            }
            let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
            let s = read_ea(b, &e, size)?;
            let d0 = b.get(D(reg).state());
            let d = mask(b, d0, size);
            // sub は <ea> - Dn（被減数は EA 側）。
            let r = if sub { b.sub(s, d) } else { b.add(s, d) };
            set_arith_flags(b, s, d, r, size, sub, false, true);
            write_ea(b, &e, size, r)
        }
    }
}

/// cmp/cmpa（Dn - <ea> または An - <ea>）。旗は N/Z/V/C、
/// Z は累積、X は不変。
// Ref: SPEC-M68K-PRM (Rev 1) §CMP/CMPA.
pub(super) fn cmp_<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let opm = ea::dest_mode(w);
    let reg = ea::dest_reg(w);
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if opm == 3 || opm == 7 {
        // cmpa: word オペランドは32ビットに符号拡張。
        let size = if opm == 3 { 2 } else { 4 };
        let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
        let s0 = read_ea(b, &e, size)?;
        let s = if opm == 3 {
            let lo = b.trunc::<W32, W16>(s0);
            b.sext::<W16, W32>(lo)
        } else {
            s0
        };
        let d = areg(b, reg);
        let r = b.sub(d, s);
        set_arith_flags(b, d, s, r, 4, true, false, false);
        return Ok(());
    }
    let size = 1u32 << opm;
    if emode == 1 && size == 1 {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
    let s = read_ea(b, &e, size)?;
    let d0 = b.get(D(reg).state());
    let d = mask(b, d0, size);
    let r = b.sub(d, s);
    set_arith_flags(b, d, s, r, size, true, false, false);
    Ok(())
}

/// cmpm: (Ay)+ - (Ax)+。両方 postincrement で進む。
// Ref: SPEC-M68K-PRM (Rev 1) §CMPM.
pub(super) fn cmpm<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let size = 1u32 << ea::qsz(w);
    let xr = ea::dest_reg(w);
    let yr = ea::ea_reg(w);
    let (es, _n) = ea::eval(b, 3, yr, size, 0)?;
    let s = read_ea(b, &es, size)?;
    let (ed, _n) = ea::eval(b, 3, xr, size, 0)?;
    let d = read_ea(b, &ed, size)?;
    let r = b.sub(d, s);
    set_arith_flags(b, d, s, r, size, true, false, false);
    Ok(())
}

/// addx/subx: X 込みの多倍長加減。Dn↔Dn（emode=0）と
/// -(Ay),-(Ax)（emode=1）の2形式。借り・桁上げは X 込みの
/// 演算から出る（s+x が W32 を溢れる角があるため W64 で求める）。
/// Z は結果零なら旧値を保持する累積更新。X は C に同期する。
// Ref: SPEC-M68K-PRM (Rev 1) §ADDX/SUBX.
pub(super) fn addx_subx<B: Backend>(b: &mut B, w: u64, pc: u64, sub: bool) -> Flow<B> {
    let size = 1u32 << ea::qsz(w);
    let dx = ea::dest_reg(w);
    let dy = ea::ea_reg(w);
    let (es, ed) = if ea::ea_mode(w) == 1 {
        let (es, _n1) = ea::eval(b, 4, dy, size, pc + 2)?;
        let (ed, _n2) = ea::eval(b, 4, dx, size, pc + 2)?;
        (es, ed)
    } else {
        (Ea::D(dy), Ea::D(dx))
    };
    let s = read_ea(b, &es, size)?;
    let d = read_ea(b, &ed, size)?;
    let x = x_flag(b);
    let mk = b.konst::<W32>(size_mask(size));
    let dm = b.and(d, mk);
    let sm = b.and(s, mk);
    let dm64 = b.zext::<W32, W64>(dm);
    let sm64 = b.zext::<W32, W64>(sm);
    let x64 = b.zext::<W32, W64>(x);
    let (r64, is_c) = if sub {
        let t = b.add(sm64, x64);
        let is_c = b.cmp(Cmp::LtU, dm64, t);
        (b.sub(dm64, t), is_c)
    } else {
        let t0 = b.add(dm64, sm64);
        let t = b.add(t0, x64);
        let m64 = b.konst::<W64>(u64::from(size_mask(size)));
        let is_c = b.cmp(Cmp::GtU, t, m64);
        (t, is_c)
    };
    let r = b.trunc::<W64, W32>(r64);
    // N/Z/V は set_arith_flags と同じ式だが、C は X 込みで外部
    // 計算した値を使い X にも写すので自前で組み立てる。
    let rm = b.and(r, mk);
    let sign = b.konst::<W32>(1u32 << (size * 8 - 1));
    let zero = b.konst::<W32>(0);
    let ds = b.xor(dm, sm);
    let dr = b.xor(dm, rm);
    let v_bits = if sub {
        b.and(ds, dr)
    } else {
        let nds = b.not(ds);
        b.and(nds, dr)
    };
    let v_at = b.and(v_bits, sign);
    let is_v = b.cmp(Cmp::Ne, v_at, zero);
    let n_at = b.and(rm, sign);
    let is_n = b.cmp(Cmp::Ne, n_at, zero);
    let is_z = b.cmp(Cmp::Eq, rm, zero);
    let ccr = b.get(ccr_ref());
    let km = b.konst::<W8>(0xE0);
    let keep = b.and(ccr, km);
    let z8 = b.konst::<W8>(0);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let ck = b.konst::<W8>(1 << sr_bit::C);
    let xk = b.konst::<W8>(1 << sr_bit::X);
    let n8 = b.select(is_n, nk, z8);
    // 累積 Z: 結果が零なら旧値を維持、非零ならクリア。
    let zsel = b.and(ccr, zk);
    let zf = b.select(is_z, zsel, z8);
    let v8 = b.select(is_v, vk, z8);
    let c8 = b.select(is_c, ck, z8);
    let x8 = b.select(is_c, xk, z8);
    let o1 = b.or(n8, zf);
    let o2 = b.or(v8, c8);
    let o3 = b.or(x8, keep);
    let o12 = b.or(o1, o2);
    let out = b.or(o12, o3);
    b.set(ccr_ref(), out);
    write_ea(b, &ed, size, r)
}

/// cas: アトミックな比較交換（68020+）。Dc と <ea> を比較し、
/// 等しければ Du を <ea> に書き、違えば <ea> の値を Dc に入れる。
/// 旗は Dc - <ea> の cmp 相当（X は不変）。拡張語は
/// bits[8:6]=Du、bits[2:0]=Dc。
// Ref: SPEC-M68K-PRM (Rev 1) §CAS.
pub(super) fn cas<B: Backend>(b: &mut B, w: u64, pc: u64, size: u32) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    // <ea> はメモリの control alterable。Dn/An 直・PC 相対・即値は不可。
    if !(matches!(emode, 2..=6) || (emode == 7 && ereg <= 1)) {
        return Err(illegal(b));
    }
    let ext = ea::ext_w16(b, pc + 2)?;
    let e32 = b.zext::<W16, W32>(ext);
    let du_n = ext_reg(b, e32, 6);
    let dc_n = ext_reg(b, e32, 0);
    let (e, _n) = ea::eval(b, emode, ereg, size, pc + 4)?;
    let mem = read_ea(b, &e, size)?;
    let dcv = get_dx(b, dc_n);
    let dc = mask(b, dcv, size);
    let du = get_dx(b, du_n);
    // <ea> - Dc の比較旗（PRM: destination operand minus compare
    // operand。cmp と同じ N/Z/V/C だが被減数はメモリ側、X 不変）。
    let r = b.sub(mem, dc);
    set_arith_flags(b, mem, dc, r, size, true, false, false);
    let eq = b.cmp(Cmp::Eq, dc, mem);
    b.if_then_else(
        eq,
        |bb| write_ea(bb, &e, size, du),
        |bb| {
            // Dc のオペランドサイズ分だけ <ea> の値で置き換える
            // （上位ビットは保持）。
            let full = get_dx(bb, dc_n);
            let km = bb.konst::<W32>(size_mask(size));
            let nm = bb.not(km);
            let hi = bb.and(full, nm);
            let lo = bb.and(mem, km);
            let merged = bb.or(hi, lo);
            bb.set_indexed(ea::d_array(), dc_n, merged);
            Ok(())
        },
    )
}

/// addq/subq: 3ビット即値（0 は 8）を EA に加減する。
/// 宛先 An は旗を更新せず 32 ビット全体を書き換える。
// Ref: SPEC-M68K-PRM (Rev 1) §ADDQ/SUBQ.
pub(super) fn addq<B: Backend>(b: &mut B, w: u64, pc: u64, sub: bool) -> Flow<B> {
    let size = 1u32 << ea::qsz(w);
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let q = ea::dest_reg(w);
    let v = if q == 0 { 8 } else { u32::from(q) };
    let s = b.konst::<W32>(v);
    // byte の An 宛ては未割当。PC 相対・即値宛ては不可。
    if emode == 1 && size == 1 {
        return Err(illegal(b));
    }
    if emode == 7 && ereg >= 2 {
        return Err(illegal(b));
    }
    if emode == 1 {
        // An 宛て: 旗は不変、サイズに関係なく32ビット全体。
        let a = areg(b, ereg);
        let r = if sub { b.sub(a, s) } else { b.add(a, s) };
        return set_areg(b, ereg, r);
    }
    let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
    let d = read_ea(b, &e, size)?;
    let r = if sub { b.sub(d, s) } else { b.add(d, s) };
    set_arith_flags(b, d, s, r, size, sub, false, true);
    write_ea(b, &e, size, r)
}

/// 即値系の演算種別。
pub(super) enum ImmOp {
    Add,
    Sub,
    Cmp,
}

/// addi/subi/cmpi: 拡張語の即値と EA の演算。cmpi は書き戻さない。
// Ref: SPEC-M68K-PRM (Rev 1) §ADDI/SUBI/CMPI.
pub(super) fn imm_arith<B: Backend>(b: &mut B, w: u64, pc: u64, op: ImmOp) -> Flow<B> {
    let size = 1u32 << ea::qsz(w);
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    // 宛先の合法性: 68000 は即値系の EA を宛先オペランドとして厳密に
    // デコードするため、cmpi でも An 直・PC 相対・即値はすべて illegal
    // （68020+ で緩和された制約）。
    if emode == 1 || (emode == 7 && ereg >= 2) {
        return Err(illegal(b));
    }
    let (imm_e, ni) = ea::eval(b, 7, 4, size, pc + 2)?;
    let s = match imm_e {
        Ea::Imm(v) => v,
        _ => unreachable!("mode7 reg4 は Imm"),
    };
    let ext = pc + 2 + u64::from(ni) * 2;
    let (e, _n) = ea::eval(b, emode, ereg, size, ext)?;
    let d = read_ea(b, &e, size)?;
    match op {
        ImmOp::Cmp => {
            let r = b.sub(d, s);
            set_arith_flags(b, d, s, r, size, true, false, false);
            Ok(())
        }
        ImmOp::Add | ImmOp::Sub => {
            let sub = matches!(op, ImmOp::Sub);
            let r = if sub { b.sub(d, s) } else { b.add(d, s) };
            set_arith_flags(b, d, s, r, size, sub, false, true);
            write_ea(b, &e, size, r)
        }
    }
}

/// neg/negx <ea>。0 - dst または 0 - dst - X。
/// NEG の C は dst≠0、NEGX の borrow は dst≠0 または X=1
/// （被減数 d|x ≠ 0）。Z は NEGX で累積、X は NEGX で C と同値。
// Ref: SPEC-M68K-PRM (Rev 1) §NEG/NEGX.
pub(super) fn neg_<B: Backend>(b: &mut B, w: u64, pc: u64, with_x: bool) -> Flow<B> {
    let size = 1u32 << ea::qsz(w);
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 || (emode == 7 && ereg >= 2) {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, size, pc + 2)?;
    let d = read_ea(b, &e, size)?;
    let m = b.konst::<W32>(size_mask(size));
    let dm = b.and(d, m);
    let x = if with_x { x_flag(b) } else { b.konst::<W32>(0) };
    let z = b.konst::<W32>(0);
    let r0 = b.sub(z, dm);
    let r = b.sub(r0, x);
    let rm = b.and(r, m);
    write_ea(b, &e, size, rm)?;
    // flags
    let sign = b.konst::<W32>(1u32 << (size * 8 - 1));
    let zero = b.konst::<W32>(0);
    // borrow: (d | x) != 0。d=0xFF.. で x=1 の境界でも borrow
    // が残る点に注意（masked 比較）。
    let dx = b.or(dm, x);
    let is_c = b.cmp(Cmp::Ne, dx, zero);
    let n_at = b.and(rm, sign);
    let is_n = b.cmp(Cmp::Ne, n_at, zero);
    let is_z = b.cmp(Cmp::Eq, rm, zero);
    // V: Dm ∧ Rm（オペランドと結果がともに最小負数）。negx では
    // X=1 のとき 0x7F.. から 0x80.. になり得るがそれは非溢出。
    let v_at = {
        let t = b.and(dm, rm);
        b.and(t, sign)
    };
    let is_v = b.cmp(Cmp::Ne, v_at, zero);
    let ccr = b.get(ccr_ref());
    let km0 = b.konst::<W8>(0xE0);
    let keep = b.and(ccr, km0);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let vk = b.konst::<W8>(1 << sr_bit::V);
    let ck = b.konst::<W8>(1 << sr_bit::C);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let v8 = b.select(is_v, vk, z8);
    let c8 = b.select(is_c, ck, z8);
    // NEGX では Z は累積（結果非零ならクリア、零なら保持）。
    let zsel = if with_x { b.and(ccr, zk) } else { zk };
    let zf = b.select(is_z, zsel, z8);
    let nv = b.or(n8, v8);
    let nvc = b.or(nv, c8);
    let nvcz = b.or(nvc, zf);
    let out0 = b.or(keep, nvcz);
    // X は C と同値（NEG・NEGX 共通。SST が裏付け）。
    let x8 = {
        let xk = b.konst::<W8>(1 << sr_bit::X);
        b.select(is_c, xk, z8)
    };
    let out = b.or(out0, x8);
    b.set(ccr_ref(), out);
    Ok(())
}
