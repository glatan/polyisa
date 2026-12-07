// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32 のメディア（並列 SIMD・飽和・ビットフィールド・除算）命令群である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::dp::sh_imm;
use super::state::{Gpr, band, bor, cpsr, fb, flag_c, k32, k64, rd, set_ge, set_q, unimpl, wr};

// ---- メディア領域（011, bit4=1）----

/// 並列加減算。`kind`: 0=S, 1=U, 2=SH, 3=UH。
/// opc2=[7:5]：0=add16, 1=asx, 2=sax, 3=sub16, 4=add8, 7=sub8。
/// GE：signed → 結果が非負、unsigned → 繰り上がり（add）/借りなし（sub）。
/// halving は GE を書かない。
fn parl<B: Backend>(b: &mut B, word: u32, pc: u64, kind: u32) -> Flow<B> {
    let opc2 = (word >> 5) & 7;
    let rn = ((word >> 16) & 0xf) as u8;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rn, pc);
    let c = rd(b, rm, pc);
    if opc2 < 4 {
        let __h11 = k32(b, 0xffff);

        let alo = b.and(a, __h11);
        let __h12 = k32(b, 16);

        let ahi = b.shr_l(a, __h12);
        let __h13 = k32(b, 0xffff);

        let clo = b.and(c, __h13);
        let __h14 = k32(b, 16);

        let chi = b.shr_l(c, __h14);
        // 0=add16, 1=asx（lo=Rn.lo-Rm.hi, hi=Rn.hi+Rm.lo）,
        // 2=sax（lo=Rn.lo+Rm.hi, hi=Rn.hi-Rm.lo）, 3=sub16。
        let (x_lo, y_lo, sub_lo) = match opc2 {
            0 => (alo, clo, false),
            1 => (alo, chi, true),
            2 => (alo, chi, false),
            _ => (alo, clo, true),
        };
        let (x_hi, y_hi, sub_hi) = match opc2 {
            0 => (ahi, chi, false),
            1 => (ahi, clo, false),
            2 => (ahi, clo, true),
            _ => (ahi, chi, true),
        };
        let rlo = lane(b, x_lo, y_lo, sub_lo, kind, 16);
        let rhi = lane(b, x_hi, y_hi, sub_hi, kind, 16);
        let __h15 = k32(b, 16);
        let __h16 = b.shl(rhi, __h15);

        let r = b.or(rlo, __h16);
        wr(b, rdn, r);
        if kind < 2 {
            let gl = ge_lane(b, x_lo, y_lo, rlo, sub_lo, kind, 16);
            let gh = ge_lane(b, x_hi, y_hi, rhi, sub_hi, kind, 16);
            // 16 ビット演算は GE を 2 ビットずつ立てる。
            let one = k32(b, 1);
            let two = k32(b, 2);
            let three = k32(b, 3);
            let g1 = b.shl(gl, one);
            let g2 = b.shl(gh, two);
            let g3 = b.shl(gh, three);
            let lo2 = b.or(gl, g1);
            let hi2 = b.or(g2, g3);
            let g = b.or(lo2, hi2);
            set_ge(b, g);
        }
        return Ok(());
    }
    // 8 ビット ×4（opc2: 4=add8, 7=sub8）。
    if opc2 != 4 && opc2 != 7 {
        return Err(unimpl(b));
    }
    let sub = opc2 == 7;
    let mut r = k32(b, 0);
    let mut ge = k32(b, 0);
    for i in 0..4u32 {
        let sh = k32(b, i * 8);
        let m = k32(b, 0xff);
        let __h17 = b.shr_l(a, sh);

        let av = b.and(__h17, m);
        let __h18 = b.shr_l(c, sh);

        let cv = b.and(__h18, m);
        let res = lane(b, av, cv, sub, kind, 8);
        let __h19 = b.shl(res, sh);

        r = b.or(r, __h19);
        if kind < 2 {
            let g = ge_lane(b, av, cv, res, sub, kind, 8);
            let gsh = k32(b, i);
            let gs = b.shl(g, gsh);
            ge = b.or(ge, gs);
        }
    }
    wr(b, rdn, r);
    if kind < 2 {
        set_ge(b, ge);
    }
    Ok(())
}

/// レーン加減。結果は `w`（8 または 16）ビットにマスクして返す。
/// `kind`: 0=S,1=U,2=SH,3=UH。halving はレーンを種別どおりに
/// 拡張してから加減し、算術 1 ビット右シフトする。
fn lane<B: Backend>(
    b: &mut B,
    x: B::V<W32>,
    y: B::V<W32>,
    sub: bool,
    kind: u32,
    w: u32,
) -> B::V<W32> {
    let mask = if w == 8 { 0xff } else { 0xffff };
    let m = k32(b, mask);
    if kind < 2 {
        let r = if sub { b.sub(x, y) } else { b.add(x, y) };
        b.and(r, m)
    } else {
        // halving。SH はレーンを符号拡張、UH はゼロ拡張のまま。
        let ext = |v: B::V<W32>, b: &mut B| {
            if kind == 2 {
                if w == 8 {
                    let t = b.trunc::<W32, polyisa_sem::W8>(v);
                    b.sext::<polyisa_sem::W8, W32>(t)
                } else {
                    let t = b.trunc::<W32, polyisa_sem::W16>(v);
                    b.sext::<polyisa_sem::W16, W32>(t)
                }
            } else {
                v
            }
        };
        let xw = ext(x, b);
        let yw = ext(y, b);
        let d = if sub { b.sub(xw, yw) } else { b.add(xw, yw) };
        let one = k32(b, 1);
        let h = b.shr_a(d, one);
        b.and(h, m)
    }
}

/// 1 レーンの GE（0 または 1）。`w`: 8 or 16。`kind`: 0=S,1=U。
/// S は結果の符号ビットが 0、U は add が繰り上がり・sub が借りなし。
fn ge_lane<B: Backend>(
    b: &mut B,
    x: B::V<W32>,
    y: B::V<W32>,
    res: B::V<W32>,
    sub: bool,
    kind: u32,
    w: u32,
) -> B::V<W32> {
    let (mask, sign) = if w == 8 {
        (0xffu32, 0x80u32)
    } else {
        (0xffff, 0x8000)
    };
    let z = k32(b, 0);
    let cond = if kind == 0 {
        // signed: 結果 >= 0 ⇔ 符号ビットなし。
        let sign_k = k32(b, sign);
        let s = b.and(res, sign_k);
        b.cmp::<W32>(Cmp::Eq, s, z)
    } else if sub {
        b.cmp::<W32>(Cmp::GeU, x, y)
    } else {
        let sum = b.add(x, y);
        let mask_k = k32(b, mask);
        b.cmp::<W32>(Cmp::GtU, sum, mask_k)
    };
    let one = k32(b, 1);
    b.select(cond, one, z)
}

/// 拡張命令。`ty`: 0=B16, 2=B, 3=H。`sgn`：signed か。
/// Rn=[19:16] は 0xf で加算なし。
fn extend<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let sgn = (word >> 22) & 1 == 0;
    let acc = (word >> 16) & 0xf != 0xf;
    let ty = (word >> 20) & 3;
    let rot = ((word >> 10) & 3) * 8;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let rn = ((word >> 16) & 0xf) as u8;
    let v = rd(b, rm, pc);
    let __h23 = flag_c(b);

    // ローテート量 0 は「回転なし」（シフタの RRX とは違う）。
    let vr = if rot == 0 {
        v
    } else {
        sh_imm(b, v, 3, rot, __h23).0
    };
    let base = if acc { rd(b, rn, pc) } else { k32(b, 0) };
    match ty {
        // 16 ビットペア拡張（sxtab16/uxtab16/sxtb16/uxtb16）。
        0 => {
            let __h24 = k32(b, 0xffff);

            let lo = b.and(vr, __h24);
            let __h25 = k32(b, 16);

            let hi = b.shr_l(vr, __h25);
            let (elo, ehi) = if sgn {
                let __h26 = b.trunc::<W32, polyisa_sem::W16>(lo);
                let __h27 = b.trunc::<W32, polyisa_sem::W16>(hi);

                (
                    b.sext::<polyisa_sem::W16, W32>(__h26),
                    b.sext::<polyisa_sem::W16, W32>(__h27),
                )
            } else {
                (lo, hi)
            };
            let r = if acc {
                let __h28 = k32(b, 0xffff);

                // acc を 2 レーン加算（16 ビットごとに独立）。
                let base_lo = b.and(base, __h28);
                let __h29 = k32(b, 16);

                let base_hi = b.shr_l(base, __h29);
                let __h30 = b.add(elo, base_lo);
                let __h31 = k32(b, 0xffff);

                let alo = b.and(__h30, __h31);
                let __h32 = b.add(ehi, base_hi);
                let __h33 = k32(b, 0xffff);

                let ahi = b.and(__h32, __h33);
                let __h34 = k32(b, 16);
                let __h35 = b.shl(ahi, __h34);

                b.or(alo, __h35)
            } else {
                let __h36 = k32(b, 0xffff);
                let __h37 = b.and(elo, __h36);
                let __h38 = k32(b, 0xffff);
                let __h39 = b.and(ehi, __h38);
                let __h40 = k32(b, 16);
                let __h41 = b.shl(__h39, __h40);

                b.or(__h37, __h41)
            };
            wr(b, rdn, r);
        }
        // バイト拡張（sxtb/uxtb/sxtab/uxtab）。
        2 => {
            let e = if sgn {
                let __h42 = b.trunc::<W32, polyisa_sem::W8>(vr);

                b.sext::<polyisa_sem::W8, W32>(__h42)
            } else {
                let __h43 = k32(b, 0xff);

                b.and(vr, __h43)
            };
            let r = if acc { b.add(e, base) } else { e };
            wr(b, rdn, r);
        }
        // ハーフ拡張（sxth/uxth/sxtah/uxtah）。
        3 => {
            let e = if sgn {
                let __h44 = b.trunc::<W32, polyisa_sem::W16>(vr);

                b.sext::<polyisa_sem::W16, W32>(__h44)
            } else {
                let __h45 = k32(b, 0xffff);

                b.and(vr, __h45)
            };
            let r = if acc { b.add(e, base) } else { e };
            wr(b, rdn, r);
        }
        _ => return Err(unimpl(b)),
    }
    Ok(())
}

/// REV 系。`top`: 0=rev,1=rev16,2=rbit,3=revsh。
fn revop<B: Backend>(b: &mut B, word: u32, pc: u64, top: u32) -> Flow<B> {
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let v = rd(b, rm, pc);
    let __h46 = k32(b, 24);
    let __h47 = b.shr_l(v, __h46);
    let __h48 = k32(b, 0xff);

    let b3 = b.and(__h47, __h48);
    let __h49 = k32(b, 16);
    let __h50 = b.shr_l(v, __h49);
    let __h51 = k32(b, 0xff);

    let b2 = b.and(__h50, __h51);
    let __h52 = k32(b, 8);
    let __h53 = b.shr_l(v, __h52);
    let __h54 = k32(b, 0xff);

    let b1 = b.and(__h53, __h54);
    let __h55 = k32(b, 0xff);

    let b0 = b.and(v, __h55);
    let r = match top {
        // rev：バイト順全体を逆。
        0 => {
            let __h0 = k32(b, 24);

            let t0 = b.shl(b0, __h0);
            let __h1 = k32(b, 16);

            let t1 = b.shl(b1, __h1);
            let __h2 = k32(b, 8);

            let t2 = b.shl(b2, __h2);
            let __h3 = b.or(t0, t1);
            let __h4 = b.or(t2, b3);

            b.or(__h3, __h4)
        }
        // rev16：各ハーフ内でバイト交換（b3b2b1b0 → b2b3b0b1）。
        1 => {
            let __h5 = k32(b, 24);

            let t0 = b.shl(b2, __h5);
            let __h6 = k32(b, 16);

            let t1 = b.shl(b3, __h6);
            let __h7 = k32(b, 8);

            let t2 = b.shl(b0, __h7);
            let __h8 = b.or(t0, t1);
            let __h9 = b.or(t2, b1);

            b.or(__h8, __h9)
        }
        // revsh：下位ハーフのバイト交換を符号拡張。
        3 => {
            let __h10 = k32(b, 8);
            let __h11 = b.shl(b0, __h10);

            let lo16 = b.or(__h11, b1);
            let __h12 = b.trunc::<W32, polyisa_sem::W16>(lo16);

            b.sext::<polyisa_sem::W16, W32>(__h12)
        }
        // rbit：ビット反転。
        _ => {
            let mut r = k32(b, 0);
            for i in 0..32u32 {
                let __h13 = k32(b, i);
                let __h14 = b.shr_l(v, __h13);
                let __h15 = k32(b, 1);

                let bit = b.and(__h14, __h15);
                let __h16 = k32(b, 31 - i);
                let __h17 = b.shl(bit, __h16);

                r = b.or(r, __h17);
            }
            r
        }
    };
    wr(b, rdn, r);
    Ok(())
}

/// PKHBT/PKHTB。bit6 が真なら PKHTB。
fn pkh<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let t = (word >> 6) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let amt = (word >> 7) & 31;
    let a = rd(b, rn, pc);
    let m = rd(b, rm, pc);
    let c_in = flag_c(b);
    if t {
        // pkhtb：lo=rn[15:0]、hi=(rm asr n)[31:16]。n=0 は asr#32。
        let (sm, _c) = sh_imm(b, m, 2, amt, c_in);
        let __h18 = k32(b, 0xffff);

        let lo = b.and(a, __h18);
        let __h19 = k32(b, 0xffff_0000);

        let hi = b.and(sm, __h19);
        let __h20 = b.or(lo, hi);

        wr(b, rdn, __h20);
    } else {
        // pkhbt：hi=rn[31:16]、lo=(rm lsl n)[15:0]。
        let (sm, _c) = sh_imm(b, m, 0, amt, c_in);
        let __h21 = k32(b, 0xffff);

        let lo = b.and(sm, __h21);
        let __h22 = k32(b, 0xffff_0000);

        let hi = b.and(a, __h22);
        let __h23 = b.or(lo, hi);

        wr(b, rdn, __h23);
    }
    Ok(())
}

/// SEL。GE[i] で各バイトを rn/ge?1:rm から選ぶ。
fn sel<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let rn = ((word >> 16) & 0xf) as u8;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rn, pc);
    let m = rd(b, rm, pc);
    let cs = cpsr(b);
    let __h24 = k32(b, 16);
    let __h25 = b.shr_l(cs, __h24);
    let __h26 = k32(b, 0xf);

    let ge = b.and(__h25, __h26);
    let mut r = k32(b, 0);
    for i in 0..4u32 {
        let __h27 = k32(b, i);
        let __h28 = b.shr_l(ge, __h27);
        let __h29 = k32(b, 1);

        let gi = b.and(__h28, __h29);
        let __h30 = k32(b, 0);

        let use_rn = b.cmp::<W32>(Cmp::Ne, gi, __h30);
        let sh = k32(b, i * 8);
        let msk = k32(b, 0xff);
        let __h31 = b.shr_l(a, sh);

        let av = b.and(__h31, msk);
        let __h32 = b.shr_l(m, sh);

        let mv = b.and(__h32, msk);
        let v = b.select::<W32>(use_rn, av, mv);
        let __h33 = b.shl(v, sh);

        r = b.or(r, __h33);
    }
    wr(b, rdn, r);
    Ok(())
}

/// SSAT/USAT（[7:4] の bit5 が 0 は 32 ビット、1 は 16 ビットペア）。
/// SSAT は sat = imm+1（signed 幅）、USAT は sat = imm（unsigned 幅）。
fn sat<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let uns = (word >> 22) & 1 != 0;
    let pair = (word >> 5) & 1 != 0;
    let imm = (word >> 16) & 0x1f;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let shamt = (word >> 7) & 31;
    let asr = (word >> 6) & 1 != 0;
    let v = rd(b, rm, pc);
    if pair {
        // ssat16/usat16 にはシフト面がない（bits[11:4] は固定パターン）。
        let sv = v;
        // 16 ビットペア。usat16 は imm ビット、ssat16 は imm+1。
        let sat_bits = if uns { imm } else { imm + 1 };
        let __h34 = k32(b, 0xffff);
        let lo = b.and(sv, __h34);
        let __h35 = k32(b, 16);

        let hi = b.shr_l(sv, __h35);
        let mut out = k32(b, 0);
        let mut sat_any = fb(b);
        for (idx, h) in [(0u32, lo), (16u32, hi)] {
            let h32 = if uns {
                let __h36 = b.trunc::<W32, polyisa_sem::W16>(h);

                b.zext::<polyisa_sem::W16, W32>(__h36)
            } else {
                let __h37 = b.trunc::<W32, polyisa_sem::W16>(h);

                b.sext::<polyisa_sem::W16, W32>(__h37)
            };
            let (clipped, s) = sat_val(b, h32, sat_bits, uns);
            let m = if idx == 0 {
                clipped
            } else {
                let __h38 = k32(b, idx);
                b.shl(clipped, __h38)
            };
            out = b.or(out, m);
            sat_any = bor(b, sat_any, s);
        }
        set_q(b, sat_any);
        wr(b, rdn, out);
    } else {
        // 32 ビット。ssat は sat = imm+1（imm>=1 のはずだが素直に +1）。
        let sat_bits = if uns { imm } else { imm + 1 };
        let c_in = flag_c(b);
        let (sv, _c) = sh_imm(b, v, if asr { 2 } else { 0 }, shamt, c_in);
        let (clipped, s) = sat_val(b, sv, sat_bits, uns);
        set_q(b, s);
        wr(b, rdn, clipped);
    }
    Ok(())
}

/// 値を飽和させる。`bits` は有効幅（ssat は符号つき bits ビット、usat は
/// 符号なし bits ビット）。返り値は (クリップ済み値, 飽和が起きたか)。
fn sat_val<B: Backend>(b: &mut B, v: B::V<W32>, bits: u32, uns: bool) -> (B::V<W32>, B::B) {
    if uns {
        // 0 <= x <= 2^bits-1
        let max = if bits >= 32 {
            0xffff_ffff
        } else {
            (1u32 << bits) - 1
        };
        let __h39 = k32(b, 0);

        let lts = b.cmp::<W32>(Cmp::LtS, v, __h39);
        let __h40 = k32(b, max);

        let gtu = b.cmp::<W32>(Cmp::GtU, v, __h40);
        let s = bor(b, lts, gtu);
        let __h41 = k32(b, 0);
        let __h42 = k32(b, max);

        let cl = b.select::<W32>(lts, __h41, __h42);
        (b.select::<W32>(s, cl, v), s)
    } else {
        // -2^(bits-1) <= x <= 2^(bits-1)-1（bits>=1 想定）
        let lo = k32(b, (0u32.wrapping_sub(1)) << (bits - 1));
        let hi = k32(b, (1u32 << (bits - 1)) - 1);
        let lts = b.cmp::<W32>(Cmp::LtS, v, lo);
        let gts = b.cmp::<W32>(Cmp::GtS, v, hi);
        let s = bor(b, lts, gts);
        let cl = b.select::<W32>(lts, lo, hi);
        (b.select::<W32>(s, cl, v), s)
    }
}

/// USAD8/USADA8。Rd=[19:16]、Rn=[3:0]、Rs=[11:8]、Ra=[15:12]。
fn usad8<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let rdn = ((word >> 16) & 0xf) as u8;
    let ra = ((word >> 12) & 0xf) as u8;
    let rs = ((word >> 8) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rm, pc);
    let c = rd(b, rs, pc);
    let mut sum = k32(b, 0);
    for i in 0..4u32 {
        let sh = k32(b, i * 8);
        let m = k32(b, 0xff);
        let __h43 = b.shr_l(a, sh);

        let av = b.and(__h43, m);
        let __h44 = b.shr_l(c, sh);

        let cv = b.and(__h44, m);
        let d = b.sub(av, cv);
        let __h45 = k32(b, 0);

        let neg = b.cmp::<W32>(Cmp::LtS, d, __h45);
        let __h46 = k32(b, 0);

        let nd = b.sub(__h46, d);
        let ad = b.select::<W32>(neg, nd, d);
        sum = b.add(sum, ad);
    }
    let r = if ra != 0xf {
        let acc = rd(b, ra, pc);
        b.add(sum, acc)
    } else {
        sum
    };
    wr(b, rdn, r);
    Ok(())
}

/// UBFX/SBFX。rdn=[15:12]、rm=[3:0]、lsb=[11:7]、widthm1=[20:16]。
fn bfx<B: Backend>(b: &mut B, word: u32, pc: u64, signed: bool) -> Flow<B> {
    let widthm1 = ((word >> 16) & 0x1f) + 1;
    let lsb = (word >> 7) & 0x1f;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rn = (word & 0xf) as u8;
    let v = rd(b, rn, pc);
    let width = widthm1;
    if lsb + width > 32 {
        return Err(unimpl(b));
    }
    let __h47 = k32(b, lsb);

    let shifted = b.shr_l(v, __h47);
    let mask = if width == 32 {
        k32(b, 0xffff_ffff)
    } else {
        k32(b, (1u32 << width) - 1)
    };
    let field = b.and(shifted, mask);
    let r = if signed {
        let __h48 = k32(b, width - 1);
        let __h49 = b.shr_l(field, __h48);
        let __h50 = k32(b, 1);

        // 先頭ビットで符号拡張。
        let sign_bit = b.and(__h49, __h50);
        let __h51 = k32(b, 0);

        let neg = b.cmp::<W32>(Cmp::Ne, sign_bit, __h51);
        let fill = if width == 32 {
            k32(b, 0xffff_ffff)
        } else {
            k32(b, 0xffff_ffff << width)
        };
        let __h52 = b.or(field, fill);

        b.select::<W32>(neg, __h52, field)
    } else {
        field
    };
    wr(b, rdn, r);
    Ok(())
}

/// BFI/BFC。msb=[20:16]（最上位ビット位置）、rd=[15:12]、lsb=[11:7]、
/// rn=[3:0]（0xf なら BFC）。width = msb - lsb + 1。
fn bfi<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let msb = (word >> 16) & 0x1f;
    let lsb = (word >> 7) & 0x1f;
    let rdn = ((word >> 12) & 0xf) as u8;
    let rnf = word & 0xf;
    let v = if rnf == 0xf {
        k32(b, 0)
    } else {
        rd(b, rnf as u8, pc)
    };
    if msb < lsb {
        return Err(unimpl(b));
    }
    let width = msb - lsb + 1;
    // lsb から width ビットを v の下位から入れる。
    let mask = if width == 32 {
        k32(b, 0xffff_ffff)
    } else {
        k32(b, ((1u32 << width) - 1) << lsb)
    };
    let d = rd(b, rdn, pc);
    let __h53 = k32(b, lsb);
    let __h54 = b.shl(v, __h53);

    let ins = b.and(__h54, mask);
    let __h55 = b.not(mask);

    let kept = b.and(d, __h55);
    let __h56 = b.or(kept, ins);

    wr(b, rdn, __h56);
    Ok(())
}

/// SDIV/UDIV。Rd=[19:16]、Rm(divisor)=[3:0]、Rn=[11:8] ではなく
/// 実際の符号化は Rd=[19:16]、Rn=[11:8]? — 検証済み：
/// sdiv r4,r5,r6 = e714f615 → Rd=4[19:16]、Rs=6[11:8]、Rm=5[3:0]。
/// つまり Rn（被除数）は [11:8] ではなく [3:0]。
fn sdiv<B: Backend>(b: &mut B, word: u32, pc: u64, signed: bool) -> Flow<B> {
    let rdn = ((word >> 16) & 0xf) as u8;
    let rs = ((word >> 8) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let a = rd(b, rm, pc);
    let c = rd(b, rs, pc);
    let z = k32(b, 0);
    let dz = b.cmp::<W32>(Cmp::Eq, c, z);
    let q = if signed {
        // INT_MIN/-1 は ARM では INT_MIN に戻る。
        let is_min = {
            let min = k32(b, 0x8000_0000);
            let eq_a = b.cmp::<W32>(Cmp::Eq, a, min);
            let m1 = k32(b, 0xffff_ffff);
            let eq_c = b.cmp::<W32>(Cmp::Eq, c, m1);
            band(b, eq_a, eq_c)
        };
        let q = b.sdiv::<W32>(a, c);
        let __h57 = k32(b, 0x8000_0000);

        b.select::<W32>(is_min, __h57, q)
    } else {
        b.udiv::<W32>(a, c)
    };
    let r = b.select::<W32>(dz, z, q);
    wr(b, rdn, r);
    Ok(())
}

/// 並列積算の 2 項版（SMLAD/SMUAD/SMLSD/SMUSD、SMLALD/SMLSLD、SMMUL/SMMLA）。
/// top8: 0x70 = smlad/smlsd 系（Ra=[19:16]、0xf で累算なし）
///       0x74 = smlald/smlsld 系（RdLo=[19:16]、RdHi=[15:12]）
///       0x75 = smmul/smmla 系（Rd=[19:16]、Ra=[15:12]、0xf で累算なし）
/// [7:4] の bit6 が sub、bit5 が swap（X）または round（R）。
fn pmul2<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    let sub = (word >> 6) & 1 != 0;
    let x = (word >> 5) & 1 != 0;
    let f_hi = ((word >> 16) & 0xf) as u8;
    let f_lo = ((word >> 12) & 0xf) as u8;
    let f_118 = ((word >> 8) & 0xf) as u8;
    let f_30 = (word & 0xf) as u8;
    let n = rd(b, f_30, pc);
    let s = rd(b, f_118, pc);
    let __h58 = b.trunc::<W32, polyisa_sem::W16>(n);

    let nlo = b.sext::<polyisa_sem::W16, W32>(__h58);
    let __h59 = k32(b, 16);
    let __h60 = b.shr_l(n, __h59);
    let __h61 = b.trunc::<W32, polyisa_sem::W16>(__h60);

    let nhi = b.sext::<polyisa_sem::W16, W32>(__h61);
    let __h62 = b.trunc::<W32, polyisa_sem::W16>(s);

    let slo = b.sext::<polyisa_sem::W16, W32>(__h62);
    let __h63 = k32(b, 16);
    let __h64 = b.shr_l(s, __h63);
    let __h65 = b.trunc::<W32, polyisa_sem::W16>(__h64);

    let shi = b.sext::<polyisa_sem::W16, W32>(__h65);
    // X 版は Rn の半部を入れ替える。
    let (nlo, nhi) = if x { (nhi, nlo) } else { (nlo, nhi) };
    let plo = b.mul::<W32>(nlo, slo);
    let phi = b.mul::<W32>(nhi, shi);
    match top8 {
        // smlad/smusd/smld 系：Rd = Ra + plo ± phi（sub で差、Ra=f で累算なし）。
        0x70 => {
            let acc = if f_hi == 0xf {
                k32(b, 0)
            } else {
                rd(b, f_hi, pc)
            };
            let body = if sub {
                b.sub(plo, phi)
            } else {
                b.add(plo, phi)
            };
            let r = b.add(acc, body);
            wr(b, f_lo, r);
        }
        // smlald/smlsld 系：RdHi:RdLo += plo ± phi（64 ビット）。
        0x74 => {
            let body = if sub {
                b.sub(plo, phi)
            } else {
                b.add(plo, phi)
            };
            let body64 = b.sext::<W32, W64>(body);
            let lo = rd(b, f_hi, pc);
            let hi = rd(b, f_lo, pc);
            let acc = {
                let lo64 = b.zext::<W32, W64>(lo);
                let hi64 = b.zext::<W32, W64>(hi);
                let __h66 = k64(b, 32);
                let __h67 = b.shl(hi64, __h66);

                b.or(lo64, __h67)
            };
            let r = b.add(body64, acc);
            let __h68 = b.trunc::<W64, W32>(r);

            b.set(Gpr(f_hi).state(), __h68);
            let __h69 = k64(b, 32);
            let __h70 = b.shr_l(r, __h69);
            let __h71 = b.trunc::<W64, W32>(__h70);

            b.set(Gpr(f_lo).state(), __h71);
        }
        // smmul/smmla 系：Rd = Ra + ((n*s) >> 32)。x=1 は rounding。
        0x75 => {
            let __h72 = b.sext::<W32, W64>(n);
            let __h73 = b.sext::<W32, W64>(s);

            let p64 = b.mul::<W64>(__h72, __h73);
            let p64 = if x {
                let __h74 = k64(b, 0x8000_0000);

                // round：+0x80000000 してから >>32。
                b.add(p64, __h74)
            } else {
                p64
            };
            let __h75 = k64(b, 32);
            let __h76 = b.shr_l(p64, __h75);

            let ph = b.trunc::<W64, W32>(__h76);
            let r = if f_lo == 0xf {
                ph
            } else {
                let __h77 = rd(b, f_lo, pc);

                b.add(__h77, ph)
            };
            wr(b, f_hi, r);
        }
        _ => return Err(unimpl(b)),
    }
    Ok(())
}

/// メディア領域の入口。bits[27:20] と bits[7:4] で振り分ける。
pub fn media<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    let b74 = (word >> 4) & 0xf;
    match top8 {
        // 並列加減算（signed）
        0x61 if b74 & 1 != 0 => parl(b, word, pc, 0),
        // 並列加減算（unsigned）
        0x65 if b74 & 1 != 0 => parl(b, word, pc, 1),
        // 半値化並列（signed halving）
        0x63 if b74 & 1 != 0 => parl(b, word, pc, 2),
        // 半値化並列（unsigned halving）
        0x67 if b74 & 1 != 0 => parl(b, word, pc, 3),
        // pkh / sel / sxtab16 / uxtab16
        0x68 => match b74 {
            1 | 5 => pkh(b, word, pc),
            7 => extend(b, word, pc),
            0xb => sel(b, word, pc),
            _ => Err(unimpl(b)),
        },
        // ssat / ssat16 / sxtab / sxtb
        0x6a => match b74 & 7 {
            7 => extend(b, word, pc),
            _ => sat(b, word, pc),
        },
        // rev / rev16 / sxtah / sxth
        0x6b => match b74 {
            3 => revop(b, word, pc, 0),
            7 => extend(b, word, pc),
            0xb => revop(b, word, pc, 1),
            _ => Err(unimpl(b)),
        },
        // uxtab16
        0x6c if b74 == 7 => extend(b, word, pc),
        // usat / usat16 / uxtab / uxtb
        0x6e => match b74 & 7 {
            7 => extend(b, word, pc),
            _ => sat(b, word, pc),
        },
        // rbit / revsh / uxtah / uxth
        0x6f => match b74 {
            3 => revop(b, word, pc, 2),
            7 => extend(b, word, pc),
            0xb => revop(b, word, pc, 3),
            _ => Err(unimpl(b)),
        },
        // smlad/smusd/smlsd 系
        0x70 if b74 & 1 != 0 => pmul2(b, word, pc),
        // sdiv（[7:4]=0001 かつ [15:12]=0xf）
        0x71 if b74 == 1 && (word >> 12) & 0xf == 0xf => sdiv(b, word, pc, true),
        // udiv
        0x73 if b74 == 1 && (word >> 12) & 0xf == 0xf => sdiv(b, word, pc, false),
        // smlald/smlsld 系
        0x74 if b74 & 1 != 0 => pmul2(b, word, pc),
        // smmul/smmla 系
        0x75 if b74 & 1 != 0 => pmul2(b, word, pc),
        // usad8/usada8
        0x78 if b74 == 1 => usad8(b, word, pc),
        // sbfx（msb[4] が top8 の bit0 に入るので 0x7a/0x7b）
        0x7a | 0x7b if b74 & 0b0101 == 0b0101 => bfx(b, word, pc, true),
        // bfi/bfc（[7:4]=0001、同様に 0x7c/0x7d）
        0x7c | 0x7d if b74 == 1 => bfi(b, word, pc),
        // ubfx（0x7e/0x7f）
        0x7e | 0x7f if b74 & 0b0101 == 0b0101 => bfx(b, word, pc, false),
        // udf
        0x7f if b74 == 0xf => Err(b.raise(GuestException {
            kind: ExceptionKind::Undefined,
            code: 0,
            addr: None,
            in_delay_slot: false,
        })),
        _ => Err(unimpl(b)),
    }
}
