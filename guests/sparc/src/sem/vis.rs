// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC V9 の VIS 拡張（IMPDEP1）命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::fp::{fget_single, fgetw64, fp_check, fput_slot, fputw64};
use super::state::{Gpr, amask, false_b, gsr_ref, inv_b, read, set_cc, write};

/// EDGE8/EDGE16/EDGE32 系。s1 の要素位置から s2 の要素位置までの
/// マスクを作る。同じアライン 8 バイト内なら left & right、
/// さもなくば left だけ。cc 形は s1-s2 で ICC/XCC を更新する。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（op3=110110 = IMPDEP1 空間）の意味論は実装依存で、
///      一次資料に根拠のない設計判断。
pub(super) fn edge<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    rs2: Gpr,
    sz: u8,
    little: bool,
    cc: bool,
) -> Flow<B> {
    let a = read(b, rs1);
    let c = read(b, rs2);
    // 要素内位置 l と右端までの距離 r。
    let (l, r, m) = match sz {
        16 => {
            let one = b.konst::<W64>(1);
            let m3 = b.konst::<W64>(3);
            let lt = b.shr_l::<W64>(a, one);
            let l = b.and::<W64>(lt, m3);
            let rt = b.shr_l::<W64>(c, one);
            let rt = b.and::<W64>(rt, m3);
            let r = b.xor::<W64>(rt, m3);
            (l, r, 0xfu64)
        }
        32 => {
            let two = b.konst::<W64>(2);
            let m1 = b.konst::<W64>(1);
            let lt = b.shr_l::<W64>(a, two);
            let l = b.and::<W64>(lt, m1);
            let rt = b.shr_l::<W64>(c, two);
            let rt = b.and::<W64>(rt, m1);
            let r = b.xor::<W64>(rt, m1);
            (l, r, 0x3)
        }
        _ => {
            let m7 = b.konst::<W64>(7);
            let l = b.and::<W64>(a, m7);
            let rt = b.and::<W64>(c, m7);
            let r = b.xor::<W64>(rt, m7);
            (l, r, 0xff)
        }
    };
    let mk = b.konst::<W64>(m);
    let (left, right) = if little {
        let t = b.shl::<W64>(mk, l);
        let left = b.and::<W64>(t, mk);
        let right = b.shr_l::<W64>(mk, r);
        (left, right)
    } else {
        let left = b.shr_l::<W64>(mk, l);
        let t = b.shl::<W64>(mk, r);
        let right = b.and::<W64>(t, mk);
        (left, right)
    };
    let comb = b.and::<W64>(left, right);
    // s1 と s2 が同じ 8 バイトブロック内か。PSTATE.AM=1 では
    // アドレスの上位 32 ビットが 0 扱いになるので、比較マスクにも
    // AM を適用する（V9 §PSTATE.AM の規則を EDGE の比較に
    // 広げる設計判断）。
    let x = b.xor::<W64>(a, c);
    let am = b.konst::<W64>(!7u64);
    let am = amask(b, am);
    let t = b.and::<W64>(x, am);
    let zero = b.konst::<W64>(0);
    let same = b.cmp::<W64>(Cmp::Eq, t, zero);
    let v = b.select::<W64>(same, comb, left);
    write(b, rd, v);
    if cc {
        // s1 - s2 で ICC/XCC を更新する（subcc 相当）。
        let diff = b.sub::<W64>(a, c);
        let fb = false_b(b);
        let tb = inv_b(b, fb);
        let a32 = b.trunc::<W64, W32>(a);
        let c32 = b.trunc::<W64, W32>(c);
        let ic = b.not::<W32>(c32);
        let (_r, cry, ovf) = b.add_with_carry::<W32>(a32, ic, tb);
        let borrow = inv_b(b, cry);
        let ic64 = b.not::<W64>(c);
        let (_r, cry64, ovf64) = b.add_with_carry::<W64>(a, ic64, tb);
        let borrow64 = inv_b(b, cry64);
        set_cc(b, diff, ovf, borrow, ovf64, borrow64);
    }
    Ok(())
}

/// ARRAY8/ARRAY16/ARRAY32。rs1 のアドレスフィールドを並べ替えて
/// 要素サイズ（1/2/4 = `elem_log` だけ左シフト）を掛ける。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn array<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, elem_log: u64) -> Flow<B> {
    let a = read(b, rs1);
    let c = read(b, rs2);
    // n = min(rs2 & 7, 5)。6/7 は 5 に畳むのが慣行。
    let m7 = b.konst::<W64>(7);
    let n7 = b.and::<W64>(c, m7);
    let five = b.konst::<W64>(5);
    let small = b.cmp::<W64>(Cmp::LtU, n7, five);
    let n = b.select::<W64>(small, n7, five);
    let m7ff = b.konst::<W64>(0x7ff);
    let s11 = b.konst::<W64>(11);
    let s33 = b.konst::<W64>(33);
    let s55 = b.konst::<W64>(55);
    let xt = b.shr_l::<W64>(a, s11);
    let x = b.and::<W64>(xt, m7ff);
    let yt = b.shr_l::<W64>(a, s33);
    let y = b.and::<W64>(yt, m7ff);
    let z = b.shr_l::<W64>(a, s55);
    let m3 = b.konst::<W64>(3);
    let m1 = b.konst::<W64>(1);
    let mf = b.konst::<W64>(15);
    let two = b.konst::<W64>(2);
    let lx = b.and::<W64>(x, m3);
    let ly = b.and::<W64>(y, m3);
    let lz = b.and::<W64>(z, m1);
    let xt2 = b.shr_l::<W64>(x, two);
    let mx = b.and::<W64>(xt2, mf);
    let yt2 = b.shr_l::<W64>(y, two);
    let my = b.and::<W64>(yt2, mf);
    let zt = b.shr_l::<W64>(z, m1);
    let mz = b.and::<W64>(zt, mf);
    let one = b.konst::<W64>(1);
    let pow = b.shl::<W64>(one, n);
    let unm = b.sub::<W64>(pow, one);
    let six = b.konst::<W64>(6);
    let xt6 = b.shr_l::<W64>(x, six);
    let ux = b.and::<W64>(xt6, unm);
    let yt6 = b.shr_l::<W64>(y, six);
    let uy = b.and::<W64>(yt6, unm);
    let uz = b.shr_l::<W64>(z, five);
    // シフト量 17、17+n、17+2n は n に依存するので可変シフト。
    let s17 = b.konst::<W64>(17);
    let sh_y = b.add::<W64>(s17, n);
    let sh_z = b.add::<W64>(sh_y, n);
    let uz_p = b.shl::<W64>(uz, sh_z);
    let uy_p = b.shl::<W64>(uy, sh_y);
    let ux_p = b.shl::<W64>(ux, s17);
    let s13 = b.konst::<W64>(13);
    let s9 = b.konst::<W64>(9);
    let s5 = b.konst::<W64>(5);
    let s4 = b.konst::<W64>(4);
    let s2k = b.konst::<W64>(2);
    let mz_p = b.shl::<W64>(mz, s13);
    let my_p = b.shl::<W64>(my, s9);
    let mx_p = b.shl::<W64>(mx, s5);
    let lz_p = b.shl::<W64>(lz, s4);
    let ly_p = b.shl::<W64>(ly, s2k);
    let v0 = b.or::<W64>(uz_p, uy_p);
    let v1 = b.or::<W64>(v0, ux_p);
    let v2 = b.or::<W64>(v1, mz_p);
    let v3 = b.or::<W64>(v2, my_p);
    let v4 = b.or::<W64>(v3, mx_p);
    let v5 = b.or::<W64>(v4, lz_p);
    let v6 = b.or::<W64>(v5, ly_p);
    let v7 = b.or::<W64>(v6, lx);
    let esh = b.konst::<W64>(elem_log);
    let v = b.shl::<W64>(v7, esh);
    write(b, rd, v);
    Ok(())
}

/// ALIGNADDR/ALIGNADDRL。rd = (rs1+rs2) & ~8、GSR.align =
/// （little なら反転した）和の下位 3 ビット。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn alignaddr<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    rs2: Gpr,
    little: bool,
) -> Flow<B> {
    let a = read(b, rs1);
    let c = read(b, rs2);
    let t = b.add::<W64>(a, c);
    let m8 = b.konst::<W64>(!7u64);
    let v = b.and::<W64>(t, m8);
    write(b, rd, v);
    let al = if little {
        let z = b.konst::<W64>(0);
        b.sub::<W64>(z, t)
    } else {
        t
    };
    let m7 = b.konst::<W64>(7);
    let bits = b.and::<W64>(al, m7);
    let g = b.get(gsr_ref());
    let nm = b.konst::<W64>(!7u64);
    let g1 = b.and::<W64>(g, nm);
    let g2 = b.or::<W64>(g1, bits);
    b.set(gsr_ref(), g2);
    Ok(())
}

/// BMASK（VIS2）。rd = rs1+rs2、GSR[63:32] に和の下位 32 ビット。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn bmask<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let a = read(b, rs1);
    let c = read(b, rs2);
    let t = b.add::<W64>(a, c);
    write(b, rd, t);
    let m32 = b.konst::<W64>(0xffff_ffff);
    let low = b.and::<W64>(t, m32);
    let s32 = b.konst::<W64>(32);
    let hi = b.shl::<W64>(low, s32);
    let g = b.get(gsr_ref());
    let g1 = b.and::<W64>(g, m32);
    let g2 = b.or::<W64>(g1, hi);
    b.set(gsr_ref(), g2);
    Ok(())
}

/// レーン抽出して符号拡張。`w` はレーン幅（8/16/32）。
fn lane_s<B: Backend>(b: &mut B, v: B::V<W64>, w: u8, i: u8) -> B::V<W64> {
    let sh = b.konst::<W64>((w * i) as u64);
    let t = b.shr_l::<W64>(v, sh);
    let up = b.konst::<W64>((64 - w) as u64);
    let t = b.shl::<W64>(t, up);
    b.shr_a::<W64>(t, up)
}

/// FPCMP 系。レーンごとの符号付き比較の結果を整数 rd の
/// ビットマスクにする（ビット i = レーン i）。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fpcmp<B: Backend>(b: &mut B, rd: Gpr, rs1: u8, rs2: u8, w: u8, op: Cmp) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let nlanes = 64 / w;
    let mut acc = b.konst::<W64>(0);
    for i in 0..nlanes {
        let la = lane_s::<B>(b, a, w, i);
        let lc = lane_s::<B>(b, c, w, i);
        let t = b.cmp::<W64>(op, la, lc);
        let one = b.konst::<W64>(1);
        let zero = b.konst::<W64>(0);
        let bit0 = b.select::<W64>(t, one, zero);
        let sh = b.konst::<W64>(i as u64);
        let bit = b.shl::<W64>(bit0, sh);
        acc = b.or::<W64>(acc, bit);
    }
    write(b, rd, acc);
    Ok(())
}

/// FMUL8x16。rs1 の下位 32 ビット中の 4 個の符号なしバイトと
/// rs2 の 4 個の符号付き 16 ビットの積を (x + 0x80) >> 8 する。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fmul8x16<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fget_single::<B>(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u8 {
        let u = lane_s::<B>(b, a, 8, i);
        let m8 = b.konst::<W64>(0xff);
        let u = b.and::<W64>(u, m8);
        let w = lane_s::<B>(b, c, 16, i);
        let p = b.mul::<W64>(u, w);
        let r = b.konst::<W64>(0x80);
        let p = b.add::<W64>(p, r);
        let s8 = b.konst::<W64>(8);
        let p = b.shr_a::<W64>(p, s8);
        let m16 = b.konst::<W64>(0xffff);
        let p = b.and::<W64>(p, m16);
        let sh = b.konst::<W64>(16 * i as u64);
        let p = b.shl::<W64>(p, sh);
        acc = b.or::<W64>(acc, p);
    }
    fputw64(b, rd, acc)
}

/// FMUL8x16AU/AL。rs1（32 ビット）の 4 バイトに、rs2 の上位
/// （au）または下位（al）16 ビットの定数を掛ける。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fmul8x16a<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8, upper: bool) -> Flow<B> {
    fp_check(b)?;
    let a = fget_single::<B>(b, rs1)?;
    let s2 = fget_single::<B>(b, rs2)?;
    let t = if upper {
        // AU は 32 ビット値の上位半分を符号付きで使う。VIS の
        // 意味論は V9 範囲外なので、s2[31:16] の符号拡張は
        // 設計判断。
        let s32 = b.konst::<W64>(32);
        let t = b.shl::<W64>(s2, s32);
        let s48 = b.konst::<W64>(48);
        b.shr_a::<W64>(t, s48)
    } else {
        let s48 = b.konst::<W64>(48);
        let t = b.shl::<W64>(s2, s48);
        b.shr_a::<W64>(t, s48)
    };
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u8 {
        let u = lane_s::<B>(b, a, 8, i);
        let m8 = b.konst::<W64>(0xff);
        let u = b.and::<W64>(u, m8);
        let p = b.mul::<W64>(u, t);
        let r = b.konst::<W64>(0x80);
        let p = b.add::<W64>(p, r);
        let s8 = b.konst::<W64>(8);
        let p = b.shr_a::<W64>(p, s8);
        let m16 = b.konst::<W64>(0xffff);
        let p = b.and::<W64>(p, m16);
        let sh = b.konst::<W64>(16 * i as u64);
        let p = b.shl::<W64>(p, sh);
        acc = b.or::<W64>(acc, p);
    }
    fputw64(b, rd, acc)
}

/// FMUL8SUx16 / FMUL8ULx16。rs1 の各 16 ビット語の上位バイト
/// （su = 符号付き）または下位バイト（ul = 符号なし）と rs2 の
/// 符号付き 16 ビットの積。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fmul8sux16<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8, upper: bool) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u8 {
        let bo = if upper { 16 * i + 8 } else { 16 * i };
        let sh = b.konst::<W64>(bo as u64);
        let bt = b.shr_l::<W64>(a, sh);
        let m8 = b.konst::<W64>(0xff);
        let bt = b.and::<W64>(bt, m8);
        // su はバイトを符号拡張。
        let u = if upper {
            let s56 = b.konst::<W64>(56);
            let t = b.shl::<W64>(bt, s56);
            b.shr_a::<W64>(t, s56)
        } else {
            bt
        };
        let w = lane_s::<B>(b, c, 16, i);
        let p = b.mul::<W64>(u, w);
        let (add, shv) = if upper { (0x80u64, 8u64) } else { (0x8000, 16) };
        let r = b.konst::<W64>(add);
        let p = b.add::<W64>(p, r);
        let sk = b.konst::<W64>(shv);
        let p = b.shr_a::<W64>(p, sk);
        let m16 = b.konst::<W64>(0xffff);
        let p = b.and::<W64>(p, m16);
        let sk2 = b.konst::<W64>(16 * i as u64);
        let p = b.shl::<W64>(p, sk2);
        acc = b.or::<W64>(acc, p);
    }
    fputw64(b, rd, acc)
}

/// FMULD8SUx16 / FMULD8ULx16。rs1（32 ビット）の各 16 ビット語の
/// 上位（su = 符号付きで左 8 シフト相当）または下位（ul = 符号
/// なし）バイトと rs2 の符号付き 16 ビットの積。結果は 32 ビット
/// レーンに入る。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fmuld8x16<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8, upper: bool) -> Flow<B> {
    fp_check(b)?;
    let a = fget_single::<B>(b, rs1)?;
    let s2 = fget_single::<B>(b, rs2)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..2u8 {
        let w0 = lane_s::<B>(b, a, 16, i);
        let w1 = lane_s::<B>(b, s2, 16, i);
        let u = if upper {
            // 上位バイトの符号付き積の <<8 は、下位バイトを消すのと
            // 等しい（(sext16 & ~0xff) = 上位バイト << 8）。
            let m = b.konst::<W64>(!0xffu64);
            b.and::<W64>(w0, m)
        } else {
            let m8 = b.konst::<W64>(0xff);
            b.and::<W64>(w0, m8)
        };
        let p = b.mul::<W64>(u, w1);
        let m32 = b.konst::<W64>(0xffff_ffff);
        let p = b.and::<W64>(p, m32);
        let sh = b.konst::<W64>(32 * i as u64);
        let p = b.shl::<W64>(p, sh);
        acc = b.or::<W64>(acc, p);
    }
    fputw64(b, rd, acc)
}

/// パック用のクリップ。`v`（符号付き）を [lo, hi] に飽和する。
fn clip64<B: Backend>(b: &mut B, v: B::V<W64>, lo: i64, hi: i64) -> B::V<W64> {
    let lv = b.konst::<W64>(lo as u64);
    let hv = b.konst::<W64>(hi as u64);
    let t = b.cmp::<W64>(Cmp::LtS, v, lv);
    let v = b.select::<W64>(t, lv, v);
    let t = b.cmp::<W64>(Cmp::GtS, v, hv);
    b.select::<W64>(t, hv, v)
}

/// FPACK16。rs2 の 4 個の符号付き 16 ビットを GSR.scale でスケール
/// し、>> 7 のあと符号なし 8 ビットに飽和する。結果は 32 ビット。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fpack16<B: Backend>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let c = fgetw64(b, rs2)?;
    let g = b.get(gsr_ref());
    let s3 = b.konst::<W64>(3);
    let sc = b.shr_l::<W64>(g, s3);
    let mf = b.konst::<W64>(0xf);
    let scale = b.and::<W64>(sc, mf);
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u8 {
        let w = lane_s::<B>(b, c, 16, i);
        let t = b.shl::<W64>(w, scale);
        let s7 = b.konst::<W64>(7);
        let t = b.shr_a::<W64>(t, s7);
        let t = clip64::<B>(b, t, 0, 255);
        let sh = b.konst::<W64>(8 * i as u64);
        let t = b.shl::<W64>(t, sh);
        acc = b.or::<W64>(acc, t);
    }
    // 結果は 32 ビットの単精度スロット。
    fput_slot(b, rd, acc);
    Ok(())
}

/// FPACK32。rd[63:32] = rs1 << 8（新バイトを残す）、rs2 の 2 個の
/// 符号付き 32 ビットをスケール → >> 23 → 符号なし 8 ビット飽和で
/// 各ワードの最下位バイトに入れる。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fpack32<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let s8 = b.konst::<W64>(8);
    let t = b.shl::<W64>(a, s8);
    let km = b.konst::<W64>(!0x0000_00ff_0000_00ffu64);
    let mut acc = b.and::<W64>(t, km);
    let g = b.get(gsr_ref());
    let s3 = b.konst::<W64>(3);
    let sc = b.shr_l::<W64>(g, s3);
    let m1f = b.konst::<W64>(0x1f);
    let scale = b.and::<W64>(sc, m1f);
    for i in 0..2u8 {
        let w = lane_s::<B>(b, c, 32, i);
        let t = b.shl::<W64>(w, scale);
        let s23 = b.konst::<W64>(23);
        let t = b.shr_a::<W64>(t, s23);
        let t = clip64::<B>(b, t, 0, 255);
        let sh = b.konst::<W64>(32 * i as u64);
        let t = b.shl::<W64>(t, sh);
        acc = b.or::<W64>(acc, t);
    }
    fputw64(b, rd, acc)
}

/// FPACKFIX。rs2 の 2 個の符号付き 32 ビットをスケール → >> 16
/// → 符号付き 16 ビット飽和。結果は 32 ビット。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fpackfix<B: Backend>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let c = fgetw64(b, rs2)?;
    let g = b.get(gsr_ref());
    let s3 = b.konst::<W64>(3);
    let sc = b.shr_l::<W64>(g, s3);
    let m1f = b.konst::<W64>(0x1f);
    let scale = b.and::<W64>(sc, m1f);
    let mut acc = b.konst::<W64>(0);
    for i in 0..2u8 {
        let w = lane_s::<B>(b, c, 32, i);
        let t = b.shl::<W64>(w, scale);
        let s16 = b.konst::<W64>(16);
        let t = b.shr_a::<W64>(t, s16);
        let t = clip64::<B>(b, t, -32768, 32767);
        let m16 = b.konst::<W64>(0xffff);
        let t = b.and::<W64>(t, m16);
        let sh = b.konst::<W64>(16 * i as u64);
        let t = b.shl::<W64>(t, sh);
        acc = b.or::<W64>(acc, t);
    }
    fput_slot(b, rd, acc);
    Ok(())
}

/// PDIST。rs1 と rs2 の対応する 8 バイトの絶対差の和を rd（累積
/// レジスタ）に加える。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn pdist<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let mut sum = fgetw64(b, rd)?;
    for i in 0..8u8 {
        let ua = lane_s::<B>(b, a, 8, i);
        let m8 = b.konst::<W64>(0xff);
        let ua = b.and::<W64>(ua, m8);
        let uc = lane_s::<B>(b, c, 8, i);
        let uc = b.and::<W64>(uc, m8);
        let d = b.sub::<W64>(ua, uc);
        let z = b.konst::<W64>(0);
        let neg = b.cmp::<W64>(Cmp::LtS, d, z);
        let nd = b.sub::<W64>(z, d);
        let d = b.select::<W64>(neg, nd, d);
        sum = b.add::<W64>(sum, d);
    }
    fputw64(b, rd, sum)
}

/// FALIGNDATA。GSR.align × 8 ビットだけ (rs1:rs2) の連結をずらす。
/// align=0 なら rs1。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn faligndata<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let g = b.get(gsr_ref());
    let m7 = b.konst::<W64>(7);
    let al = b.and::<W64>(g, m7);
    let s3 = b.konst::<W64>(3);
    let sh = b.shl::<W64>(al, s3);
    let t1 = b.shl::<W64>(a, sh);
    // 右側は s2 >> (64 - sh)。sh=0 のとき s1 を選ぶ。
    let s64 = b.konst::<W64>(64);
    let rsh = b.sub::<W64>(s64, sh);
    let m63 = b.konst::<W64>(63);
    let rsh = b.and::<W64>(rsh, m63);
    // sh=0 のとき rsh は 0 ではなく 64→63 に畳むと s2>>63 が残る。
    // sh==0 は a を返すので、ここでは (sh!=0) の値だけ正確でよい。
    let t2 = b.shr_l::<W64>(c, rsh);
    let zk = b.konst::<W64>(0);
    let is0 = b.cmp::<W64>(Cmp::Eq, sh, zk);
    let comb = b.or::<W64>(t1, t2);
    let v = b.select::<W64>(is0, a, comb);
    fputw64(b, rd, v)
}

/// FPMERGE。rs1・rs2 の下位 32 ビットのバイトを交互に連結する。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fpmerge<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fget_single::<B>(b, rs1)?;
    let c = fget_single::<B>(b, rs2)?;
    let mut acc = b.konst::<W64>(0);
    // 結果の上位から s1.b3, s2.b3, s1.b2, s2.b2, s1.b1, s2.b1,
    // s1.b0, s2.b0。バイト位置 8i はレーン i（下位から）に対応。
    for i in 0..4u8 {
        // 結果のバイト (2i) = s2 のバイト i、バイト (2i+1) = s1 のバイト i。
        let sh = b.konst::<W64>(8 * i as u64);
        let m8 = b.konst::<W64>(0xff);
        let t = b.shr_l::<W64>(a, sh);
        let b1 = b.and::<W64>(t, m8);
        let t = b.shr_l::<W64>(c, sh);
        let b2 = b.and::<W64>(t, m8);
        let sh2 = b.konst::<W64>(8 * (2 * i) as u64);
        let b2p = b.shl::<W64>(b2, sh2);
        acc = b.or::<W64>(acc, b2p);
        let sh1 = b.konst::<W64>(8 * (2 * i + 1) as u64);
        let b1p = b.shl::<W64>(b1, sh1);
        acc = b.or::<W64>(acc, b1p);
    }
    fputw64(b, rd, acc)
}

/// FEXPAND。rs2 の下位 32 ビットの各バイトを <<4 した 16 ビットに
/// 展開する。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn fexpand<B: Backend>(b: &mut B, rd: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let c = fget_single::<B>(b, rs2)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..4u8 {
        let sh = b.konst::<W64>(8 * i as u64);
        let t = b.shr_l::<W64>(c, sh);
        let m8 = b.konst::<W64>(0xff);
        let t = b.and::<W64>(t, m8);
        let s4 = b.konst::<W64>(4);
        let t = b.shl::<W64>(t, s4);
        let sh2 = b.konst::<W64>(16 * i as u64);
        let t = b.shl::<W64>(t, sh2);
        acc = b.or::<W64>(acc, t);
    }
    fputw64(b, rd, acc)
}

/// BSHUFFLE（VIS2）。GSR[63:32] のニブルが選ぶバイトを並べる。
/// ニブル 0-7 は rs2 のバイト、8-15 は rs1 のバイト。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn bshuffle<B: Backend>(b: &mut B, rd: u8, rs1: u8, rs2: u8) -> Flow<B> {
    fp_check(b)?;
    let a = fgetw64(b, rs1)?;
    let c = fgetw64(b, rs2)?;
    let g = b.get(gsr_ref());
    let s32 = b.konst::<W64>(32);
    let mask = b.shr_l::<W64>(g, s32);
    let mut acc = b.konst::<W64>(0);
    for i in 0..8u8 {
        // 結果のバイト i（下位から）に入るのは、マスクの上位側から
        // 数えたニブル e = mask[31-4i : 28-4i]。e < 8 は rs1 の
        // バイト (7-e)、e >= 8 は rs2 のバイト (15-e) を選ぶ。
        let sh = b.konst::<W64>((28 - 4 * i) as u64);
        let t = b.shr_l::<W64>(mask, sh);
        let mf = b.konst::<W64>(0xf);
        let e = b.and::<W64>(t, mf);
        let e7 = b.konst::<W64>(7);
        let e3 = b.and::<W64>(e, e7);
        let seven = b.konst::<W64>(7);
        let idx = b.sub::<W64>(seven, e3);
        let s8 = b.konst::<W64>(8);
        let bsh = b.mul::<W64>(idx, s8);
        let t = b.shr_l::<W64>(a, bsh);
        let m8 = b.konst::<W64>(0xff);
        let from1 = b.and::<W64>(t, m8);
        let t = b.shr_l::<W64>(c, bsh);
        let from2 = b.and::<W64>(t, m8);
        let e8 = b.and::<W64>(e, s8);
        let z = b.konst::<W64>(0);
        let upper = b.cmp::<W64>(Cmp::Ne, e8, z);
        let byte = b.select::<W64>(upper, from2, from1);
        let sh2 = b.konst::<W64>(8 * i as u64);
        let byte = b.shl::<W64>(byte, sh2);
        acc = b.or::<W64>(acc, byte);
    }
    fputw64(b, rd, acc)
}

/// レーン幅 `w` の並列加減算（mod 2^w）。`single` ならスロットの
/// 下位 32 ビットだけを読み書きする（s 形）。
/// 加算: (a&lo)+(c&lo) に符号ビットを xor で加える。
/// 減算: d=(a|hi)-(c&lo) の下位と、bit(w-1)=~(a^c^d) を合成する。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn vparith<B: Backend>(
    b: &mut B,
    rd: u8,
    rs1: u8,
    rs2: u8,
    w: u8,
    sub: bool,
    single: bool,
) -> Flow<B> {
    fp_check(b)?;
    let (a, c) = if single {
        (fget_single::<B>(b, rs1)?, fget_single::<B>(b, rs2)?)
    } else {
        (fgetw64(b, rs1)?, fgetw64(b, rs2)?)
    };
    let (hi, lo) = if w == 16 {
        (0x8000_8000_8000_8000u64, 0x7fff_7fff_7fff_7fffu64)
    } else {
        (0x8000_0000_8000_0000u64, 0x7fff_ffff_7fff_ffffu64)
    };
    let hk = b.konst::<W64>(hi);
    let lk = b.konst::<W64>(lo);
    let v = if sub {
        let ah = b.or::<W64>(a, hk);
        let cl = b.and::<W64>(c, lk);
        let d = b.sub::<W64>(ah, cl);
        let x = b.xor::<W64>(a, c);
        let x2 = b.xor::<W64>(x, d);
        let nx = b.not::<W64>(x2);
        let sign = b.and::<W64>(nx, hk);
        let dl = b.and::<W64>(d, lk);
        b.or::<W64>(dl, sign)
    } else {
        let al = b.and::<W64>(a, lk);
        let cl = b.and::<W64>(c, lk);
        let s = b.add::<W64>(al, cl);
        let x = b.xor::<W64>(a, c);
        let sn = b.and::<W64>(x, hk);
        b.xor::<W64>(s, sn)
    };
    if single {
        let m32 = b.konst::<W64>(0xffff_ffff);
        let v = b.and::<W64>(v, m32);
        fput_slot(b, rd, v);
        Ok(())
    } else {
        fputw64(b, rd, v)
    }
}

/// VIS の論理演算の選択肢。
#[derive(Clone, Copy)]
pub(super) enum VLog {
    And,
    Or,
    Xor,
    Nor,
    Nand,
    Xnor,
    /// ~rs1 & rs2
    AndNot1,
    /// rs1 & ~rs2
    AndNot2,
    /// ~rs1 | rs2
    OrNot1,
    /// rs1 | ~rs2
    OrNot2,
}

/// VIS の論理演算。d 形は 64 ビットペア、s 形は下位 32 ビット。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn vlogic<B: Backend>(
    b: &mut B,
    rd: u8,
    rs1: u8,
    rs2: u8,
    op: VLog,
    single: bool,
) -> Flow<B> {
    fp_check(b)?;
    let (a, c) = if single {
        let x = fget_single::<B>(b, rs1)?;
        let y = fget_single::<B>(b, rs2)?;
        (x, y)
    } else {
        (fgetw64(b, rs1)?, fgetw64(b, rs2)?)
    };
    let v = match op {
        VLog::And => b.and::<W64>(a, c),
        VLog::Or => b.or::<W64>(a, c),
        VLog::Xor => b.xor::<W64>(a, c),
        VLog::Nor => {
            let t = b.or::<W64>(a, c);
            b.not::<W64>(t)
        }
        VLog::Nand => {
            let t = b.and::<W64>(a, c);
            b.not::<W64>(t)
        }
        VLog::Xnor => {
            let t = b.xor::<W64>(a, c);
            b.not::<W64>(t)
        }
        VLog::AndNot1 => {
            let t = b.not::<W64>(a);
            b.and::<W64>(t, c)
        }
        VLog::AndNot2 => {
            let t = b.not::<W64>(c);
            b.and::<W64>(a, t)
        }
        VLog::OrNot1 => {
            let t = b.not::<W64>(a);
            b.or::<W64>(t, c)
        }
        VLog::OrNot2 => {
            let t = b.not::<W64>(c);
            b.or::<W64>(a, t)
        }
    };
    if single {
        let m32 = b.konst::<W64>(0xffff_ffff);
        let v = b.and::<W64>(v, m32);
        fput_slot(b, rd, v);
        Ok(())
    } else {
        fputw64(b, rd, v)
    }
}

/// FSRC1/FNOT1。rs1 桁の値をそのまま／反転して写す。
/// Ref: SPEC-SPARC-V9 §Implementation-Dependent Instructions.
///      VIS（IMPDEP1 空間）の意味論は実装依存で、一次資料に
///      根拠のない設計判断。
pub(super) fn vunary1<B: Backend>(b: &mut B, rd: u8, rs1: u8, neg: bool, single: bool) -> Flow<B> {
    fp_check(b)?;
    let a = if single {
        fget_single::<B>(b, rs1)?
    } else {
        fgetw64(b, rs1)?
    };
    let v = if neg { b.not::<W64>(a) } else { a };
    if single {
        let m32 = b.konst::<W64>(0xffff_ffff);
        let v = b.and::<W64>(v, m32);
        fput_slot(b, rd, v);
        Ok(())
    } else {
        fputw64(b, rd, v)
    }
}

/// FSRC2/FNOT2。rs2 桁の値をそのまま／反転して写す。
pub(super) fn vunary2<B: Backend>(b: &mut B, rd: u8, rs2: u8, neg: bool, single: bool) -> Flow<B> {
    vunary1(b, rd, rs2, neg, single)
}

/// FZERO/FONE。
pub(super) fn vconst<B: Backend>(b: &mut B, rd: u8, one: bool, single: bool) -> Flow<B> {
    fp_check(b)?;
    let v = b.konst::<W64>(if one { !0u64 } else { 0 });
    if single {
        let m32 = b.konst::<W64>(0xffff_ffff);
        let v = b.and::<W64>(v, m32);
        fput_slot(b, rd, v);
        Ok(())
    } else {
        fputw64(b, rd, v)
    }
}
