// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）のロード・ストア・原子操作・文字列転送命令の意味論である。

use polyisa_mem::Access;
use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128};

use super::state::*;

// ---------------- ロード・ストア ----------------

/// D 形式ロード。
#[allow(clippy::too_many_arguments)]
fn ld_d<B: Backend>(
    b: &mut B,
    rt: u8,
    r: u8,
    imm: i64,
    size: u32,
    sign: bool,
    upd: bool,
    le: bool,
) -> Flow<B> {
    let a = ra(b, r);
    let off = k(b, imm as u64);
    let ea = b.add(a, off);
    let acc = data_acc(le, true);
    let v: B::V<W64> = match size {
        1 => {
            let w = b.load::<W8>(ea, acc)?;
            b.zext::<W8, W64>(w)
        }
        2 => {
            let w = b.load::<W16>(ea, acc)?;
            if sign {
                b.sext::<W16, W64>(w)
            } else {
                b.zext::<W16, W64>(w)
            }
        }
        4 => {
            let w = b.load::<W32>(ea, acc)?;
            if sign {
                b.sext::<W32, W64>(w)
            } else {
                b.zext::<W32, W64>(w)
            }
        }
        _ => b.load::<W64>(ea, acc)?,
    };
    s(b, rt, v);
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// D 形式ストア。
fn st_d<B: Backend>(b: &mut B, rs: u8, r: u8, imm: i64, size: u32, upd: bool, le: bool) -> Flow<B> {
    let a = ra(b, r);
    let off = k(b, imm as u64);
    let ea = b.add(a, off);
    let acc = data_acc(le, false);
    let v = g(b, rs);
    match size {
        1 => {
            let w = b.trunc::<W64, W8>(v);
            b.store::<W8>(ea, w, acc)?;
        }
        2 => {
            let w = b.trunc::<W64, W16>(v);
            b.store::<W16>(ea, w, acc)?;
        }
        4 => {
            let w = b.trunc::<W64, W32>(v);
            b.store::<W32>(ea, w, acc)?;
        }
        _ => b.store::<W64>(ea, v, acc)?,
    }
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// lmw。rT から r31 まで連続した 4 バイトを転送。
fn lmw_i<B: Backend>(b: &mut B, rt: u8, r: u8, imm: i64, le: bool) -> Flow<B> {
    let base = ra(b, r);
    let off = k(b, imm as u64);
    let ea0 = b.add(base, off);
    let acc = data_acc(le, true);
    for (n, i) in (rt..32).enumerate() {
        let __h41 = k(b, (n as u64) * 4);
        let a = b.add(ea0, __h41);
        let w = b.load::<W32>(a, acc)?;
        let v = b.zext::<W32, W64>(w);
        s(b, i, v);
    }
    Ok(())
}

/// stmw。
fn stmw_i<B: Backend>(b: &mut B, rs: u8, r: u8, imm: i64, le: bool) -> Flow<B> {
    let base = ra(b, r);
    let off = k(b, imm as u64);
    let ea0 = b.add(base, off);
    let acc = data_acc(le, false);
    for (n, i) in (rs..32).enumerate() {
        let __h42 = k(b, (n as u64) * 4);
        let a = b.add(ea0, __h42);
        let v = g(b, i);
        let w = b.trunc::<W64, W32>(v);
        b.store::<W32>(a, w, acc)?;
    }
    Ok(())
}

/// X-indexed ロード。
pub(super) fn x31_ldx<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, le: bool) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, true);
    let v: B::V<W64> = match xo {
        87 | 119 => {
            let w = b.load::<W8>(ea, acc)?;
            b.zext::<W8, W64>(w)
        }
        279 | 311 => {
            let w = b.load::<W16>(ea, acc)?;
            b.zext::<W16, W64>(w)
        }
        343 | 375 => {
            let w = b.load::<W16>(ea, acc)?;
            b.sext::<W16, W64>(w)
        }
        23 | 55 => {
            let w = b.load::<W32>(ea, acc)?;
            b.zext::<W32, W64>(w)
        }
        341 | 373 => {
            let w = b.load::<W32>(ea, acc)?;
            b.sext::<W32, W64>(w)
        }
        _ => b.load::<W64>(ea, acc)?,
    };
    s(b, t, v);
    if matches!(xo, 119 | 311 | 375 | 55 | 373 | 53) {
        s(b, a, ea);
    }
    Ok(())
}

/// X-indexed ストア。
pub(super) fn x31_stx<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, le: bool) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, false);
    let v = g(b, t);
    match xo {
        215 | 247 => {
            let w = b.trunc::<W64, W8>(v);
            b.store::<W8>(ea, w, acc)?;
        }
        407 | 439 => {
            let w = b.trunc::<W64, W16>(v);
            b.store::<W16>(ea, w, acc)?;
        }
        151 | 183 => {
            let w = b.trunc::<W64, W32>(v);
            b.store::<W32>(ea, w, acc)?;
        }
        _ => b.store::<W64>(ea, v, acc)?,
    }
    if matches!(xo, 247 | 439 | 183 | 181) {
        s(b, a, ea);
    }
    Ok(())
}

/// バイト反転ロード・ストア。
pub(super) fn x31_bswap_ls<B: Backend>(
    b: &mut B,
    xo: u32,
    t: u8,
    a: u8,
    bb: u8,
    le: bool,
) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, true);
    let accw = data_acc(le, false);
    match xo {
        534 => {
            let v = b.load::<W32>(ea, acc)?;
            let w = bswap32(b, v);
            let v2 = b.zext::<W32, W64>(w);
            s(b, t, v2);
        }
        790 => {
            let v = b.load::<W16>(ea, acc)?;
            let w = bswap16(b, v);
            let v2 = b.zext::<W16, W64>(w);
            s(b, t, v2);
        }
        532 => {
            let v = b.load::<W64>(ea, acc)?;
            let w = bswap64(b, v);
            s(b, t, w);
        }
        662 => {
            let v = g(b, t);
            let w = b.trunc::<W64, W32>(v);
            let r = bswap32(b, w);
            b.store::<W32>(ea, r, accw)?;
        }
        918 => {
            let v = g(b, t);
            let w = b.trunc::<W64, W16>(v);
            let r = bswap16(b, w);
            b.store::<W16>(ea, r, accw)?;
        }
        _ => {
            let v = g(b, t);
            let r = bswap64(b, v);
            b.store::<W64>(ea, r, accw)?;
        }
    }
    Ok(())
}

/// 予約ロード。
pub(super) fn x31_larx<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, le: bool) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, true);
    let v: B::V<W64> = match xo {
        20 => {
            let w = b.load_reserved::<W32>(ea, acc)?;
            b.zext::<W32, W64>(w)
        }
        84 => b.load_reserved::<W64>(ea, acc)?,
        52 => {
            let w = b.load_reserved::<W8>(ea, acc)?;
            b.zext::<W8, W64>(w)
        }
        _ => {
            let w = b.load_reserved::<W16>(ea, acc)?;
            b.zext::<W16, W64>(w)
        }
    };
    s(b, t, v);
    Ok(())
}

/// 条件付きストア。成功で CR0.EQ。
pub(super) fn x31_stcx<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, le: bool) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, false);
    let v = g(b, t);
    let ok = match xo {
        150 => {
            let w = b.trunc::<W64, W32>(v);
            b.store_conditional::<W32>(ea, w, acc)?
        }
        214 => b.store_conditional::<W64>(ea, v, acc)?,
        694 => {
            let w = b.trunc::<W64, W8>(v);
            b.store_conditional::<W8>(ea, w, acc)?
        }
        _ => {
            let w = b.trunc::<W64, W16>(v);
            b.store_conditional::<W16>(ea, w, acc)?
        }
    };
    let f1 = bsel64(b, ok, CR_EQ, 0);
    let __h146 = xer_so(b);
    let f = b.or(f1, __h146);
    set_crf(b, 0, f);
    Ok(())
}

/// ベクタ要素ロード・ストア（lvebx/lvehx/lvewx/stvebx/stvehx/stvewx）と
/// lvsl/lvsr。要素の IBM 番号は EA mod 要素サイズで、要素内部の
/// バイト順は常に BE 規約（Ref: SPEC-POWER-ISA）。
pub(super) fn x31_velem_ls<B: Backend>(
    b: &mut B,
    xo: u32,
    t: u8,
    a: u8,
    bb: u8,
    _le: bool,
) -> Flow<B> {
    // Altivec の VR 番号は VSR[t+32]（lvx/stvx と同じく VSX 拡張なし）。
    let t = t + 32;
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    match xo {
        // lvsl: byte[i] = c+i。lvsr: byte[i] = (16-c+i)&15。c = EA mod 16。
        6 | 38 => {
            let m15 = k(b, 15);
            let c64 = b.and(ea, m15);
            let c = b.zext::<W64, W128>(c64);
            let ones = k128(b, 0x0101_0101_0101_0101_0101_0101_0101_0101);
            let seq = k128(b, 0x0001_0203_0405_0607_0809_0A0B_0C0D_0E0F);
            let v = if xo == 6 {
                let cc = b.mul(c, ones);
                b.add(cc, seq)
            } else {
                let c16 = k128(b, 16);
                let bc = b.sub(c16, c);
                let cc = b.mul(bc, ones);
                let sum = b.add(cc, seq);
                let m = k128(b, 0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F);
                b.and(sum, m)
            };
            set_vsr(b, t, v);
        }
        // lvebx/lvehx/lvewx。mem[EA] を IBM 要素 (EA mod 16)/sz に置く。
        7 | 39 | 71 => {
            let (sz, msk): (u128, u64) = match xo {
                7 => (8, 15),
                39 => (16, 14),
                _ => (32, 12),
            };
            let acc = data_acc(false, true);
            let eidx = {
                let mm = k(b, msk);
                let m = b.and(ea, mm);
                // (EA mod 16)/sz = 要素番号。byte=そのまま、h=>>1、w=>>2。
                if sz == 8 {
                    m
                } else {
                    let sk = k(b, if sz == 16 { 1 } else { 2 });
                    b.shr_l(m, sk)
                }
            };
            let old = vsr(b, t);
            // 要素内部は BE。IBM 要素 i は値ビット (elems-1-i)*sz。
            let elems = 128 / sz;
            let v: B::V<W128> = match sz {
                8 => {
                    let w = b.load::<W8>(ea, acc)?;
                    b.zext::<W8, W128>(w)
                }
                16 => {
                    let w = b.load::<W16>(ea, acc)?;
                    b.zext::<W16, W128>(w)
                }
                _ => {
                    let w = b.load::<W32>(ea, acc)?;
                    b.zext::<W32, W128>(w)
                }
            };
            let e128 = b.zext::<W64, W128>(eidx);
            let esz = k128(b, elems - 1);
            let pos = b.sub(esz, e128);
            let szk = k128(b, sz);
            let off = b.mul(pos, szk);
            let mask = if sz == 128 {
                u128::MAX
            } else {
                (1u128 << sz) - 1
            };
            let mk = k128(b, mask);
            let mshift = b.shl(mk, off);
            let nm = b.not(mshift);
            let kept = b.and(old, nm);
            let em = b.and(v, mk);
            let put = b.shl(em, off);
            let nv = b.or(kept, put);
            set_vsr(b, t, nv);
        }
        // stvebx/stvehx/stvewx。
        _ => {
            let (sz, msk): (u128, u64) = match xo {
                135 => (8, 15),
                167 => (16, 14),
                _ => (32, 12),
            };
            let acc = data_acc(false, false);
            let eidx = {
                let mm = k(b, msk);
                let m = b.and(ea, mm);
                if sz == 8 {
                    m
                } else {
                    let sk = k(b, if sz == 16 { 1 } else { 2 });
                    b.shr_l(m, sk)
                }
            };
            let cur = vsr(b, t);
            let elems = 128 / sz;
            let e128 = b.zext::<W64, W128>(eidx);
            let esz = k128(b, elems - 1);
            let pos = b.sub(esz, e128);
            let szk = k128(b, sz);
            let off = b.mul(pos, szk);
            let shifted = b.shr_l(cur, off);
            match sz {
                8 => {
                    let w = b.trunc::<W128, W8>(shifted);
                    b.store::<W8>(ea, w, acc)?;
                }
                16 => {
                    let w = b.trunc::<W128, W16>(shifted);
                    b.store::<W16>(ea, w, acc)?;
                }
                _ => {
                    let w = b.trunc::<W128, W32>(shifted);
                    b.store::<W32>(ea, w, acc)?;
                }
            }
        }
    }
    Ok(())
}

/// FP ロード・ストア（X-indexed）。
pub(super) fn x31_fls<B: Backend>(b: &mut B, xo: u32, t: u8, a: u8, bb: u8, le: bool) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, true);
    let accw = data_acc(le, false);
    match xo {
        535 | 567 => {
            // lfsx/lfsux: f32→f64 変換して FPR へ。
            let w = b.load::<W32>(ea, acc)?;
            let v = b.fcvt_ff::<W32, W64>(w, 0);
            set_fpr(b, t, v);
            if xo == 567 {
                s(b, a, ea);
            }
        }
        599 | 631 => {
            let v = b.load::<W64>(ea, acc)?;
            set_fpr(b, t, v);
            if xo == 631 {
                s(b, a, ea);
            }
        }
        663 | 695 => {
            let v = fpr(b, t);
            let w = b.fcvt_ff::<W64, W32>(v, 0);
            b.store::<W32>(ea, w, accw)?;
            if xo == 695 {
                s(b, a, ea);
            }
        }
        727 | 759 => {
            let v = fpr(b, t);
            b.store::<W64>(ea, v, accw)?;
            if xo == 759 {
                s(b, a, ea);
            }
        }
        855 => {
            // lfiwax: 符号付きワードをロードして FPR へ（整数のまま）。
            let w = b.load::<W32>(ea, acc)?;
            let v = b.sext::<W32, W64>(w);
            set_fpr(b, t, v);
        }
        887 => {
            // lfiwzx。
            let w = b.load::<W32>(ea, acc)?;
            let v = b.zext::<W32, W64>(w);
            set_fpr(b, t, v);
        }
        _ => {
            // stfiwx。
            let v = fpr(b, t);
            let w = b.trunc::<W64, W32>(v);
            b.store::<W32>(ea, w, accw)?;
        }
    }
    Ok(())
}

/// VSX/AltiVec ロード・ストア（X-indexed、VX 形式）。
#[allow(clippy::too_many_lines)]
pub(super) fn x31_vsx_ls<B: Backend>(
    b: &mut B,
    word: u32,
    xo: u32,
    t: u8,
    a: u8,
    bb: u8,
    le: bool,
) -> Flow<B> {
    let base = ra(b, a);
    let idx = g(b, bb);
    let ea = b.add(base, idx);
    let acc = data_acc(le, true);
    let accw = data_acc(le, false);
    // VX 形式の拡張ビット。T = RT(5) | TX(bit0)。
    let xt = (u64::from(t) | (u64::from(word & 1) << 5)) as u8;
    match xo {
        588 => {
            // lxsdx: 8B を VSR[dw0] へ。
            let v = b.load::<W64>(ea, acc)?;
            let w = put_dw0(b, v);
            set_vsr(b, xt, w);
        }
        716 => {
            // stxsdx。
            let v = vsr_hi(b, xt);
            b.store::<W64>(ea, v, accw)?;
        }
        844 => {
            // lxvd2x: LE は各 dw が LE ロード。dw0=mem[ea], dw1=mem[ea+8]。
            let hi = b.load::<W64>(ea, acc)?;
            let __h147 = k(b, 8);
            let ea2 = b.add(ea, __h147);
            let lo = b.load::<W64>(ea2, acc)?;
            let v = vsr_pack(b, hi, lo);
            set_vsr(b, xt, v);
        }
        972 => {
            // stxvd2x。
            let hi = vsr_hi(b, xt);
            let lo = vsr_lo(b, xt);
            b.store::<W64>(ea, hi, accw)?;
            let __h148 = k(b, 8);
            let ea2 = b.add(ea, __h148);
            b.store::<W64>(ea2, lo, accw)?;
        }
        332 => {
            // lxvdsx: 8B を両 dw に複製。
            let v = b.load::<W64>(ea, acc)?;
            let w = vsr_pack(b, v, v);
            set_vsr(b, xt, w);
        }
        364 => {
            // lxvwsx: 4B を全ワードに複製。
            let w = b.load::<W32>(ea, acc)?;
            let wz = b.zext::<W32, W128>(w);
            let __h500 = k128(b, 32);
            let s1 = b.shl(wz, __h500);
            let __h501 = k128(b, 64);
            let s2 = b.shl(wz, __h501);
            let __h502 = k128(b, 96);
            let s3 = b.shl(wz, __h502);
            let m01 = b.or(wz, s1);
            let m23 = b.or(s2, s3);
            let v = b.or(m01, m23);
            set_vsr(b, xt, v);
        }
        103 => {
            // lvx: 16B。Altivec の VR 番号は VSR[t+32]（VSX 拡張なし）。
            // LE モードは要素順が IBM 逆。全バイト反転で近似。
            let v = b.load::<W128>(ea, acc)?;
            let w = bswap128(b, v);
            set_vsr(b, t + 32, w);
        }
        231 => {
            // stvx: ソースも VSR[t+32]。
            let v = vsr(b, t + 32);
            let w = bswap128(b, v);
            b.store::<W128>(ea, w, accw)?;
        }
        268 => {
            // lxvx: 16B をそのまま（VSX は LE の要素順のまま）。
            let v = b.load::<W128>(ea, acc)?;
            set_vsr(b, xt, v);
        }
        396 => {
            let v = vsr(b, xt);
            b.store::<W128>(ea, v, accw)?;
        }
        780 => {
            // lxvw4x: 4 ワード。各ワードは LE ロード、IBM word0 が最上位。
            let mut vv = k128(b, 0);
            for i in 0..4u128 {
                let __h149 = k(b, i as u64 * 4);
                let ea2 = b.add(ea, __h149);
                let w = b.load::<W32>(ea2, acc)?;
                let wz = b.zext::<W32, W128>(w);
                let sh = k128(b, 96 - i * 32);
                let put = b.shl(wz, sh);
                vv = b.or(vv, put);
            }
            set_vsr(b, xt, vv);
        }
        908 => {
            for i in 0..4u128 {
                let v = vsr(b, xt);
                let sh = k128(b, 96 - i * 32);
                let w = b.shr_l(v, sh);
                let w32 = b.trunc::<W128, W32>(w);
                let __h150 = k(b, i as u64 * 4);
                let ea2 = b.add(ea, __h150);
                b.store::<W32>(ea2, w32, accw)?;
            }
        }
        812 => {
            // lxvh8x: 8 ハーフ。要素 i を IBM 位置 i へ。
            let mut vv = k128(b, 0);
            for i in 0..8u128 {
                let __h151 = k(b, i as u64 * 2);
                let ea2 = b.add(ea, __h151);
                let w = b.load::<W16>(ea2, acc)?;
                let wz = b.zext::<W16, W128>(w);
                let sh = k128(b, 112 - i * 16);
                let put = b.shl(wz, sh);
                vv = b.or(vv, put);
            }
            set_vsr(b, xt, vv);
        }
        940 => {
            // stxvh8x。
            let v = vsr(b, xt);
            for i in 0..8u128 {
                let sh = k128(b, 112 - i * 16);
                let w0 = b.shr_l(v, sh);
                let w = b.trunc::<W128, W16>(w0);
                let __h152 = k(b, i as u64 * 2);
                let ea2 = b.add(ea, __h152);
                b.store::<W16>(ea2, w, accw)?;
            }
        }
        876 => {
            // lxvb16x: バイト i を IBM 位置 i へ（要素は反転しない）。
            let mut vv = k128(b, 0);
            for i in 0..16u128 {
                let __h153 = k(b, i as u64);
                let ea2 = b.add(ea, __h153);
                let w = b.load::<W8>(ea2, acc)?;
                let wz = b.zext::<W8, W128>(w);
                let sh = k128(b, 120 - i * 8);
                let put = b.shl(wz, sh);
                vv = b.or(vv, put);
            }
            set_vsr(b, xt, vv);
        }
        1004 => {
            // stxvb16x。
            let v = vsr(b, xt);
            for i in 0..16u128 {
                let sh = k128(b, 120 - i * 8);
                let w0 = b.shr_l(v, sh);
                let w = b.trunc::<W128, W8>(w0);
                let __h154 = k(b, i as u64);
                let ea2 = b.add(ea, __h154);
                b.store::<W8>(ea2, w, accw)?;
            }
        }
        269 | 301 => {
            // lxvl/lxvll: EA = ra(A)、長 = g(bb) を 16 バイトに丸める。
            // IBM バイト i へ mem[EA+i] を置く（条件付きロード）。
            let n0 = g(b, bb);
            let __h155 = k(b, 0xff);
            let n = b.and(n0, __h155);
            let accb = data_acc(le, true);
            let __h156 = k128(b, 0);
            set_vsr(b, xt, __h156);
            for i in 0..16u128 {
                let __h157 = k(b, i as u64);
                let ea2 = b.add(base, __h157);
                let __h158 = k(b, i as u64);
                let have = b.cmp(Cmp::LtU, __h158, n);
                b.if_then(have, |b| {
                    let w = b.load::<W8>(ea2, accb)?;
                    let wz = b.zext::<W8, W128>(w);
                    let __h159 = k128(b, 120 - i * 8);
                    let put = b.shl(wz, __h159);
                    let cur = vsr(b, xt);
                    let nv = b.or(cur, put);
                    set_vsr(b, xt, nv);
                    Ok(())
                })?;
            }
        }
        397 | 429 => {
            // stxvl/stxvll: 左詰め nb バイトを書く（条件付きストア）。
            let n0 = g(b, bb);
            let __h160 = k(b, 0xff);
            let n = b.and(n0, __h160);
            let accb = data_acc(le, false);
            let v = vsr(b, xt);
            for i in 0..16u128 {
                let sh = k128(b, 120 - i * 8);
                let w0 = b.shr_l(v, sh);
                let w = b.trunc::<W128, W8>(w0);
                let __h161 = k(b, i as u64);
                let ea2 = b.add(base, __h161);
                let __h162 = k(b, i as u64);
                let have = b.cmp(Cmp::LtU, __h162, n);
                b.if_then(have, |b| b.store::<W8>(ea2, w, accb))?;
            }
        }
        13 | 45 | 77 | 109 => {
            // lxvr*x: 要素を右端（IBM 最終要素=LSB 側）へ。残りは 0。
            let v: B::V<W128> = match xo {
                13 => {
                    let w = b.load::<W8>(ea, acc)?;
                    b.zext::<W8, W128>(w)
                }
                45 => {
                    let w = b.load::<W16>(ea, acc)?;
                    b.zext::<W16, W128>(w)
                }
                77 => {
                    let w = b.load::<W32>(ea, acc)?;
                    b.zext::<W32, W128>(w)
                }
                _ => {
                    let w = b.load::<W64>(ea, acc)?;
                    b.zext::<W64, W128>(w)
                }
            };
            set_vsr(b, xt, v);
        }
        141 | 173 | 205 | 237 => {
            // stxvr*x: 右端の要素を書く。
            let v = vsr(b, xt);
            match xo {
                141 => {
                    let w = b.trunc::<W128, W8>(v);
                    b.store::<W8>(ea, w, accw)?;
                }
                173 => {
                    let w = b.trunc::<W128, W16>(v);
                    b.store::<W16>(ea, w, accw)?;
                }
                205 => {
                    let w = b.trunc::<W128, W32>(v);
                    b.store::<W32>(ea, w, accw)?;
                }
                _ => {
                    let w = b.trunc::<W128, W64>(v);
                    b.store::<W64>(ea, w, accw)?;
                }
            }
        }
        524 => {
            // lxsspx: 4B を VSR 先頭ワードへ。
            let w = b.load::<W32>(ea, acc)?;
            let wz = b.zext::<W32, W128>(w);
            let __h163 = k128(b, 96);
            let put = b.shl(wz, __h163);
            set_vsr(b, xt, put);
        }
        652 => {
            let v = vsr(b, xt);
            let sh = k128(b, 96);
            let w = b.shr_l(v, sh);
            let w32 = b.trunc::<W128, W32>(w);
            b.store::<W32>(ea, w32, accw)?;
        }
        140 => {
            // stxsiwx: VSR 先頭ワードを 4B ストア。
            let v = vsr(b, xt);
            let sh = k128(b, 96);
            let w = b.shr_l(v, sh);
            let w32 = b.trunc::<W128, W32>(w);
            b.store::<W32>(ea, w32, accw)?;
        }
        76 => {
            // lxsiwax: 符号付きワードを dw0 へ。
            let w = b.load::<W32>(ea, acc)?;
            let v = b.sext::<W32, W64>(w);
            let wide = put_dw0(b, v);
            set_vsr(b, xt, wide);
        }
        12 => {
            // lxsiwzx。
            let w = b.load::<W32>(ea, acc)?;
            let v = b.zext::<W32, W64>(w);
            let wide = put_dw0(b, v);
            set_vsr(b, xt, wide);
        }
        _ => return unimp(b, u64::from(xo)),
    }
    Ok(())
}

/// lswi/stswi（NB フィールド）と lswx/stswx（XER のバイト数）の
/// 文字列転送。バイト列をレジスタ列（低 32 ビット・MSB ファースト）へ
/// 転送する。i 番目のバイトは `r[(t + i/4) & 31]` の位置 `3 - (i%4)`
/// に置かれる。lswx/stswx の個数は実行時の XER[0:6]（0–127）なので、
/// 全バイトを個数との比較で条件実行する（lxvl と同じ形）。
// Ref: SPEC-POWER-ISA (v3.1C) — lswi/stswi/lswx/stswx。
pub(super) fn x31_string_ls<B: Backend>(
    b: &mut B,
    word: u32,
    xo: u32,
    t: u8,
    a: u8,
    bb: u8,
    le: bool,
) -> Flow<B> {
    let indexed = matches!(xo, 533 | 661);
    let load = matches!(xo, 597 | 533);
    let ea = if indexed {
        let base = ra(b, a);
        let idx = g(b, bb);
        b.add(base, idx)
    } else {
        ra(b, a)
    };
    let accr = data_acc(le, true);
    let accw = data_acc(le, false);
    // lswx/stswx の個数は XER バイト数（値 bits 0–6 = 0–127）。
    let n_dyn: Option<B::V<W64>> = if indexed {
        let x = b.get(xer_ref());
        let __h = k(b, 0x7f);
        Some(b.and(x, __h))
    } else {
        None
    };
    let nb = (word >> 11) & 31;
    let total: u64 = if indexed {
        128
    } else if nb == 0 {
        32
    } else {
        u64::from(nb)
    };
    for i in 0..total {
        let r = (t.wrapping_add((i / 4) as u8)) & 31;
        let shift = (3 - (i % 4)) * 8;
        if let Some(nd) = &n_dyn {
            let __i = k(b, i);
            let have = b.cmp(Cmp::LtU, __i, *nd);
            if load {
                b.if_then(have, |b| {
                    let off = k(b, i);
                    let ad = b.add(ea, off);
                    let w = b.load::<W8>(ad, accr)?;
                    let wz = b.zext::<W8, W64>(w);
                    let sh = k(b, shift);
                    let put = b.shl(wz, sh);
                    let cur = g(b, r);
                    let mk = k(b, !(0xffu64 << shift));
                    let keep = b.and(cur, mk);
                    let nv = b.or(keep, put);
                    s(b, r, nv);
                    Ok(())
                })?;
            } else {
                b.if_then(have, |b| {
                    let cur = g(b, r);
                    let sh = k(b, shift);
                    let v0 = b.shr_l(cur, sh);
                    let w = b.trunc::<W64, W8>(v0);
                    let off = k(b, i);
                    let ad = b.add(ea, off);
                    b.store::<W8>(ad, w, accw)
                })?;
            }
        } else if load {
            let off = k(b, i);
            let ad = b.add(ea, off);
            let w = b.load::<W8>(ad, accr)?;
            let wz = b.zext::<W8, W64>(w);
            let sh = k(b, shift);
            let put = b.shl(wz, sh);
            let cur = g(b, r);
            let mk = k(b, !(0xffu64 << shift));
            let keep = b.and(cur, mk);
            let nv = b.or(keep, put);
            s(b, r, nv);
        } else {
            let cur = g(b, r);
            let sh = k(b, shift);
            let v0 = b.shr_l(cur, sh);
            let w = b.trunc::<W64, W8>(v0);
            let off = k(b, i);
            let ad = b.add(ea, off);
            b.store::<W8>(ad, w, accw)?;
        }
    }
    Ok(())
}

// ---------------- DS 形式（op58/62） ----------------

/// ld/ldu/lwa（op58）と std/stdu（op62）。DS 形式の即値は
/// imm14 << 2（下位 2 ビットが XO）。
fn ds_i<B: Backend>(b: &mut B, word: u32, load: bool, le: bool) -> Flow<B> {
    let xo = word & 3;
    let t = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    let imm = (((word >> 2) & 0x3fff) as i32) << 18 >> 18;
    let d = i64::from(imm) << 2;
    if load {
        match xo {
            0 | 1 => ld_d(b, t, r, d, 8, false, xo == 1, le),
            2 => ld_d(b, t, r, d, 4, true, false, le),
            _ => unimp(b, u64::from(xo)),
        }
    } else {
        match xo {
            0 | 1 => st_d(b, t, r, d, 8, xo == 1, le),
            _ => unimp(b, u64::from(xo)),
        }
    }
}

/// op61: lxv/stxv（DQ 形式）。即値は DQ(12bit)<<4、TX は bit3。
fn dq_i<B: Backend>(b: &mut B, word: u32, le: bool) -> Flow<B> {
    let xo3 = word & 7;
    let tx = ((word >> 3) & 1) as u64;
    let t = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    let xt = (u64::from(t) | (tx << 5)) as u8;
    let imm = (((word >> 4) & 0xfff) as i32) << 20 >> 20;
    let a = ra(b, r);
    let off = k(b, ((i64::from(imm)) << 4) as u64);
    let ea = b.add(a, off);
    match xo3 {
        1 => {
            let acc = data_acc(le, true);
            let v = b.load::<W128>(ea, acc)?;
            set_vsr(b, xt, v);
        }
        5 => {
            let accw = data_acc(le, false);
            let v = vsr(b, xt);
            b.store::<W128>(ea, v, accw)?;
        }
        _ => return unimp(b, u64::from(xo3)),
    }
    Ok(())
}

/// op32/33: lwz/lwzu（4 バイトゼロ拡張）。
pub fn lwz<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 4, false, false, le)
}

/// lwzu（更新あり）。
pub fn lwzu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 4, false, true, le)
}

/// op34/35: lbz/lbzu。
pub fn lbz<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 1, false, false, le)
}

/// lbzu。
pub fn lbzu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 1, false, true, le)
}

/// op36/37: stw/stwu。
pub fn stw<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 4, false, le)
}

/// stwu。
pub fn stwu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 4, true, le)
}

/// op38/39: stb/stbu。
pub fn stb<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 1, false, le)
}

/// stbu。
pub fn stbu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 1, true, le)
}

/// op40/41: lhz/lhzu。
pub fn lhz<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 2, false, false, le)
}

/// lhzu。
pub fn lhzu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 2, false, true, le)
}

/// op42/43: lha/lhau（2 バイト符号拡張）。
pub fn lha<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 2, true, false, le)
}

/// lhau。
pub fn lhau<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    ld_d(b, t, r, d, 2, true, true, le)
}

/// op44/45: sth/sthu。
pub fn sth<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 2, false, le)
}

/// sthu。
pub fn sthu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    st_d(b, t, r, d, 2, true, le)
}

/// op46/47: lmw/stmw。
pub fn lmw<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    lmw_i(b, t, r, d, le)
}

/// stmw。
pub fn stmw<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    stmw_i(b, t, r, d, le)
}

/// FP 単精度ロード: f32 → f64 に変換して dw0 へ。
fn fp_ld32<B: Backend>(b: &mut B, t: u8, ea: B::V<W64>, acc: Access) -> Flow<B> {
    let w = b.load::<W32>(ea, acc)?;
    let d = b.fcvt_ff::<W32, W64>(w, 0);
    set_fpr(b, t, d);
    Ok(())
}

/// FP 倍精度ロード。
fn fp_ld64<B: Backend>(b: &mut B, t: u8, ea: B::V<W64>, acc: Access) -> Flow<B> {
    let v = b.load::<W64>(ea, acc)?;
    set_fpr(b, t, v);
    Ok(())
}

/// lfs/lfsu の共通（upd で rA 更新）。
fn lfs_i<B: Backend>(b: &mut B, word: u32, upd: bool, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    let a = ra(b, r);
    let off = k(b, d as u64);
    let ea = b.add(a, off);
    fp_ld32(b, t, ea, data_acc(le, true))?;
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// lfd/lfdu の共通。
fn lfd_i<B: Backend>(b: &mut B, word: u32, upd: bool, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    let a = ra(b, r);
    let off = k(b, d as u64);
    let ea = b.add(a, off);
    fp_ld64(b, t, ea, data_acc(le, true))?;
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// stfs/stfsu の共通（dw0 の f64 を f32 に変換して 4B 書き）。
fn stfs_i<B: Backend>(b: &mut B, word: u32, upd: bool, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    let a = ra(b, r);
    let off = k(b, d as u64);
    let ea = b.add(a, off);
    let v = fpr(b, t);
    let w = b.fcvt_ff::<W64, W32>(v, 0);
    b.store::<W32>(ea, w, data_acc(le, false))?;
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// stfd/stfdu の共通。
fn stfd_i<B: Backend>(b: &mut B, word: u32, upd: bool, le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    let a = ra(b, r);
    let off = k(b, d as u64);
    let ea = b.add(a, off);
    let v = fpr(b, t);
    b.store::<W64>(ea, v, data_acc(le, false))?;
    if upd {
        s(b, r, ea);
    }
    Ok(())
}

/// op48/49: lfs/lfsu。
pub fn lfs<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    lfs_i(b, word, false, le)
}

/// lfsu。
pub fn lfsu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    lfs_i(b, word, true, le)
}

/// op50/51: lfd/lfdu。
pub fn lfd<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    lfd_i(b, word, false, le)
}

/// lfdu。
pub fn lfdu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    lfd_i(b, word, true, le)
}

/// op52/53: stfs/stfsu。
pub fn stfs<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    stfs_i(b, word, false, le)
}

/// stfsu。
pub fn stfsu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    stfs_i(b, word, true, le)
}

/// op54/55: stfd/stfdu。
pub fn stfd<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    stfd_i(b, word, false, le)
}

/// stfdu。
pub fn stfdu<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    stfd_i(b, word, true, le)
}

/// op56: lq（128 ビットロード。rT=下位側、rT+1=上位側、rT は偶数）。
pub fn x56<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    let t = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    let dq = i64::from(((word >> 4) & 0xfff) as i32) << 20 >> 16;
    let a = ra(b, r);
    let off = k(b, dq as u64);
    let ea = b.add(a, off);
    let acc = data_acc(le, true);
    let lo = b.load::<W64>(ea, acc)?;
    let __h503 = k(b, 8);
    let ea2 = b.add(ea, __h503);
    let hi = b.load::<W64>(ea2, acc)?;
    let tt = t & !1;
    s(b, tt, lo);
    s(b, tt + 1, hi);
    Ok(())
}

/// op58: ld/ldu/lwa（DS 形式、xo = bits1:0）。
pub fn x58<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    ds_i(b, word, true, le)
}

/// op61: lxv/stxv（DQ 形式）。
pub fn x61<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    dq_i(b, word, le)
}

/// op62: std/stdu（DS 形式）。
pub fn x62<B: Backend>(b: &mut B, word: u32, _pc: u64, le: bool) -> Flow<B> {
    ds_i(b, word, false, le)
}
