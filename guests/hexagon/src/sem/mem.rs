// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon のスカラロード・ストア・LL/SC・memop・new-value ストアである。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{Backend as _, W8, W16, W32, W64};

use super::state::{
    Ctx, DRD, DWR, TRAP_ILL, c_ref, get32, mu, nv_src, pkt_pw, pkt_w, pkt_w64, r_get, r64, sext,
    trap,
};
use crate::{Insn, cnum, packet};

// ---- HX6: ロード/ストアの共用ヘルパ ----

/// sz3 のバイト数 log2（ロード 0-4,6・ストア 0,2,3,4,6 で共通。
/// 0=b/ub 1=h/uh 2=w 3=d）。フィールド値ではなく実サイズの表。
fn sc3(sz: u64) -> u32 {
    match sz {
        0 | 1 => 0,
        2 | 3 => 1,
        4 => 2,
        6 => 3,
        _ => 0,
    }
}

/// sz2/sz2i/sz2r のバイト数 log2（0=b 1=h 2=w で値そのもの）。
fn sc2(sz: u64) -> u32 {
    (sz as u32) & 3
}

/// 符号付きスケール即値。拡張時は apply_ext の生値（バイト
/// オフセットそのもの）、非拡張時は `符号拡張(bits) << scale`。
fn offi(cx: &Ctx, raw: u64, bits: u32, scale: u32) -> u32 {
    match cx.ext {
        Some(e) => packet::apply_ext(e, raw as u32 & 0x3f),
        None => sext(raw, bits) << scale,
    }
}

/// 符号なしスケール即値（GP 相対・u6 オフセット・abs）。
fn offu(cx: &Ctx, raw: u64, scale: u32) -> u32 {
    match cx.ext {
        Some(e) => packet::apply_ext(e, raw as u32 & 0x3f),
        None => (raw as u32) << scale,
    }
}

/// 円環バッファ開始レジスタの値（mu 選択に追随する cs0/cs1）。
fn cs(b: &InterpBackend, sel: u64) -> u32 {
    get32(b, c_ref(u64::from(cnum::CS0) + sel).expect("cs"))
}

/// Mu の I フィールド（bits{31:28}=I[10:7] + bits{23:17}=I[6:0]
/// の 10 ビット符号なし。`Rx++I:circ(Mu)` の増分量）。
/// Ref: SPEC-HEXAGON-PRM (V79) modifier registers.
fn mu_i(b: &InterpBackend, sel: u64) -> u32 {
    let m = mu(b, sel);
    ((m >> 17) & 0x7f) | ((m >> 21) & 0x780)
}

/// circ_add: 円環バッファ内で rx + inc を折り返す。境界は
/// [cs, cs+length)。length=0 は折り返しなし。inc が length を
/// 超える入力も剰余で収める。
/// Ref: SPEC-HEXAGON-PRM (V79) circular addressing.
fn circ_add(b: &InterpBackend, rx: u32, inc: u32, sel: u64) -> u32 {
    let len = i64::from(mu(b, sel) & 0x1_ffff);
    let n = rx.wrapping_add(inc) as i64;
    if len == 0 {
        return n as u32;
    }
    let lo = i64::from(cs(b, sel));
    (lo + (n - lo).rem_euclid(len)) as u32
}

/// brev EA の下位 16 ビットのビット反転。
/// `EA = Rx.H + bit_reverse(Rx.L)`。
fn brev16(v: u32) -> u32 {
    u32::from((v as u16).reverse_bits())
}

/// ロード実行（sz3: 0=memb 1=memub 2=memh 3=memuh 4=memw
/// 6=memd（対レジスタ。偶数側が下位））。
fn do_ld(b: &mut InterpBackend, d: u32, ea: u32, sz: u64) -> Result<(), InterpExit> {
    let ea = u64::from(ea);
    match sz {
        0 => {
            let v = sext(u64::from(b.load::<W8>(ea, DRD)?), 8);
            pkt_w(b, d, v);
        }
        1 => {
            let v = u32::from(b.load::<W8>(ea, DRD)?);
            pkt_w(b, d, v);
        }
        2 => {
            let v = sext(u64::from(b.load::<W16>(ea, DRD)?), 16);
            pkt_w(b, d, v);
        }
        3 => {
            let v = u32::from(b.load::<W16>(ea, DRD)?);
            pkt_w(b, d, v);
        }
        4 => {
            let v = b.load::<W32>(ea, DRD)?;
            pkt_w(b, d, v);
        }
        6 => {
            let v = b.load::<W64>(ea, DRD)?;
            pkt_w64(b, d & !1, v);
        }
        _ => return Err(trap(TRAP_ILL)),
    }
    Ok(())
}

/// ストア実行（sz3: 0=memb 2=memh 3=memh（Rt.H 上位半語）
/// 4=memw 6=memd）。
fn do_st(b: &mut InterpBackend, ea: u32, sz: u64, v: u64) -> Result<(), InterpExit> {
    let ea = u64::from(ea);
    match sz {
        0 => b.store::<W8>(ea, v as u8, DWR)?,
        2 => b.store::<W16>(ea, v as u16, DWR)?,
        3 => b.store::<W16>(ea, (v >> 16) as u16, DWR)?,
        4 => b.store::<W32>(ea, v as u32, DWR)?,
        6 => b.store::<W64>(ea, v, DWR)?,
        _ => return Err(trap(TRAP_ILL)),
    }
    Ok(())
}

/// sz2 ストア（ストア即値形・memop・`.new` 値形。0=b 1=h 2=w）。
fn do_st2(b: &mut InterpBackend, ea: u32, sz: u64, v: u64) -> Result<(), InterpExit> {
    let ea = u64::from(ea);
    match sz {
        0 => b.store::<W8>(ea, v as u8, DWR)?,
        1 => b.store::<W16>(ea, v as u16, DWR)?,
        2 => b.store::<W32>(ea, v as u32, DWR)?,
        _ => return Err(trap(TRAP_ILL)),
    }
    Ok(())
}

/// sz2i ロード（memop の RMW 読み側。ゼロ拡張）。
fn do_ld2(b: &mut InterpBackend, ea: u32, sz: u64) -> Result<u32, InterpExit> {
    let ea = u64::from(ea);
    Ok(match sz {
        0 => u32::from(b.load::<W8>(ea, DRD)?),
        1 => u32::from(b.load::<W16>(ea, DRD)?),
        2 => b.load::<W32>(ea, DRD)?,
        _ => return Err(trap(TRAP_ILL)),
    })
}

/// ストア値。sz3=6（memd）のときソースは対レジスタ
/// r(t+1):r(t) の 64 ビット、それ以外は r_t の 32 ビット。
fn st_val(b: &InterpBackend, t: u32, sz: u64) -> u64 {
    if sz == 6 {
        r64(b, t)
    } else {
        u64::from(r_get(b, t))
    }
}

pub(super) fn exec_mem(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
    cx: &Ctx,
) -> Result<(), InterpExit> {
    match insn {
        // ---- HX6: ロード ----
        Insn::LdRi => {
            let ea = r_get(b, ops[1] as u32).wrapping_add(offi(cx, ops[3], 11, sc3(ops[2])));
            do_ld(b, ops[0] as u32, ea, ops[2])?;
        }
        Insn::LdPi => {
            let ea = r_get(b, ops[1] as u32);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            pkt_w(
                b,
                ops[1] as u32,
                ea.wrapping_add(offi(cx, ops[3], 4, sc3(ops[2]))),
            );
        }
        Insn::LdPr => {
            let ea = r_get(b, ops[1] as u32);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            pkt_w(b, ops[1] as u32, ea.wrapping_add(mu(b, ops[3])));
        }
        Insn::LdPbr => {
            let rx = r_get(b, ops[1] as u32);
            let ea = (rx & 0xffff_0000) | brev16(rx);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            pkt_w(b, ops[1] as u32, rx.wrapping_add(mu(b, ops[3])));
        }
        Insn::LdPci => {
            let ea = r_get(b, ops[1] as u32);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            let inc = offi(cx, ops[4], 4, sc3(ops[2]));
            pkt_w(b, ops[1] as u32, circ_add(b, ea, inc, ops[3]));
        }
        Insn::LdPcr => {
            let ea = r_get(b, ops[1] as u32);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            let inc = mu_i(b, ops[3]) << sc3(ops[2]);
            pkt_w(b, ops[1] as u32, circ_add(b, ea, inc, ops[3]));
        }
        Insn::LdGp => {
            // 非拡張は gp+#{u16<<scale}、extender 付きは ## 絶対。
            let ea = match cx.ext {
                Some(e) => packet::apply_ext(e, ops[2] as u32 & 0x3f),
                None => get32(b, c_ref(u64::from(cnum::GP)).expect("gp"))
                    .wrapping_add((ops[2] as u32) << sc3(ops[1])),
            };
            do_ld(b, ops[0] as u32, ea, ops[1])?;
        }
        Insn::LdAs => {
            // sa6 は ##imm の下位 6 ビット（バイトアドレスその
            // もの。scale しない）。
            let ea = offu(cx, ops[3], 0);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            pkt_w(b, ops[1] as u32, ea);
        }
        Insn::LdSa => {
            let ea = offu(cx, ops[4], 0).wrapping_add(r_get(b, ops[1] as u32) << ops[3]);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
        }
        Insn::LdRro => {
            let ea = r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32) << ops[4]);
            do_ld(b, ops[0] as u32, ea, ops[3])?;
        }
        Insn::LdPq => {
            let ea = r_get(b, ops[1] as u32).wrapping_add(offu(cx, ops[3], sc3(ops[2])));
            do_ld(b, ops[0] as u32, ea, ops[2])?;
        }
        Insn::LdPqPi => {
            let ea = r_get(b, ops[1] as u32);
            do_ld(b, ops[0] as u32, ea, ops[2])?;
            pkt_w(
                b,
                ops[1] as u32,
                ea.wrapping_add(offi(cx, ops[3], 4, sc3(ops[2]))),
            );
        }
        Insn::LdPqRo => {
            let ea = r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32) << ops[4]);
            do_ld(b, ops[0] as u32, ea, ops[3])?;
        }
        Insn::LdPqAbs => {
            // u6a はバイトアドレスそのもの（scale しない）。
            let ea = offu(cx, ops[2], 0);
            do_ld(b, ops[0] as u32, ea, ops[1])?;
        }
        // ---- HX6: ストア ----
        Insn::StRi => {
            let ea = r_get(b, ops[0] as u32).wrapping_add(offi(cx, ops[3], 11, sc3(ops[2])));
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
        }
        Insn::StPi => {
            let ea = r_get(b, ops[0] as u32);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            pkt_w(
                b,
                ops[0] as u32,
                ea.wrapping_add(offi(cx, ops[3], 4, sc3(ops[2]))),
            );
        }
        Insn::StPr => {
            let ea = r_get(b, ops[0] as u32);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            pkt_w(b, ops[0] as u32, ea.wrapping_add(mu(b, ops[3])));
        }
        Insn::StPbr => {
            let rx = r_get(b, ops[0] as u32);
            let ea = (rx & 0xffff_0000) | brev16(rx);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            pkt_w(b, ops[0] as u32, rx.wrapping_add(mu(b, ops[3])));
        }
        Insn::StPci => {
            let ea = r_get(b, ops[0] as u32);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            let inc = offi(cx, ops[4], 4, sc3(ops[2]));
            pkt_w(b, ops[0] as u32, circ_add(b, ea, inc, ops[3]));
        }
        Insn::StPcr => {
            let ea = r_get(b, ops[0] as u32);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            let inc = mu_i(b, ops[3]) << sc3(ops[2]);
            pkt_w(b, ops[0] as u32, circ_add(b, ea, inc, ops[3]));
        }
        Insn::StGp => {
            let ea = match cx.ext {
                Some(e) => packet::apply_ext(e, ops[2] as u32 & 0x3f),
                None => get32(b, c_ref(u64::from(cnum::GP)).expect("gp"))
                    .wrapping_add((ops[2] as u32) << sc3(ops[1])),
            };
            do_st(b, ea, ops[1], st_val(b, ops[0] as u32, ops[1]))?;
        }
        Insn::StAs => {
            let ea = offu(cx, ops[3], 0);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            pkt_w(b, ops[0] as u32, ea);
        }
        Insn::StSa => {
            let ea = offu(cx, ops[4], 0).wrapping_add(r_get(b, ops[0] as u32) << ops[3]);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
        }
        Insn::StRro => {
            let ea = r_get(b, ops[0] as u32).wrapping_add(r_get(b, ops[1] as u32) << ops[4]);
            do_st(b, ea, ops[3], st_val(b, ops[2] as u32, ops[3]))?;
        }
        Insn::StPq => {
            let ea = r_get(b, ops[0] as u32).wrapping_add(offu(cx, ops[3], sc3(ops[2])));
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
        }
        Insn::StPqPi => {
            let ea = r_get(b, ops[0] as u32);
            do_st(b, ea, ops[2], st_val(b, ops[1] as u32, ops[2]))?;
            pkt_w(
                b,
                ops[0] as u32,
                ea.wrapping_add(offi(cx, ops[3], 4, sc3(ops[2]))),
            );
        }
        Insn::StPqRo => {
            let ea = r_get(b, ops[0] as u32).wrapping_add(r_get(b, ops[1] as u32) << ops[4]);
            do_st(b, ea, ops[3], st_val(b, ops[2] as u32, ops[3]))?;
        }
        Insn::StPqAbs => {
            let ea = offu(cx, ops[2], 0);
            do_st(b, ea, ops[1], st_val(b, ops[0] as u32, ops[1]))?;
        }
        // ---- HX11: LL/SC（memw_locked）----
        Insn::LdLocked => {
            let ea = u64::from(r_get(b, ops[1] as u32));
            let v = b.load_reserved::<W32>(ea, DRD)?;
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::StLocked => {
            let ea = u64::from(r_get(b, ops[0] as u32));
            let ok = b.store_conditional::<W32>(ea, r_get(b, ops[1] as u32), DWR)?;
            pkt_pw(b, ops[2] as u32, u8::from(ok));
        }
        // ---- HX6: ストア即値形・memop ----
        // stiu6 のオフセットは符号なし（#u6:scale）。
        Insn::StI => {
            // ## の extender は値側（si8）にだけ付く。オフセット
            // u6 は非拡張（HX11: musl ldso の `memw(r+#0)=##0x1505`
            // が r+0x1500 に書いていた実測バグ）。
            let ea = r_get(b, ops[0] as u32).wrapping_add((ops[2] as u32) << sc2(ops[1]));
            let v = super::state::ximm(cx.ext, ops[3], 0, 8);
            do_st2(b, ea, ops[1], u64::from(v))?;
        }
        Insn::StIp => {
            let ea = r_get(b, ops[0] as u32).wrapping_add((ops[2] as u32) << sc2(ops[1]));
            let v = super::state::ximm(cx.ext, ops[3], 0, 6);
            do_st2(b, ea, ops[1], u64::from(v))?;
        }
        Insn::MopI | Insn::MopR => {
            let ea = r_get(b, ops[0] as u32).wrapping_add(offu(cx, ops[2], sc2(ops[1])));
            let old = do_ld2(b, ea, ops[1])?;
            // 即値形の演算子は {+=, -=, clrbit, setbit}、
            // レジスタ形は {+=, -=, &=, |=}。
            let v = if insn == Insn::MopI {
                // u5 は常に 5 ビット符号なし（extender は
                // アドレスの stiu6 側にだけ併合する）。
                let u = ops[4] as u32;
                match ops[3] {
                    0 => old.wrapping_add(u),
                    1 => old.wrapping_sub(u),
                    2 => old & !(1u32.wrapping_shl(u)),
                    _ => old | 1u32.wrapping_shl(u),
                }
            } else {
                let u = r_get(b, ops[4] as u32);
                match ops[3] {
                    0 => old.wrapping_add(u),
                    1 => old.wrapping_sub(u),
                    2 => old & u,
                    _ => old | u,
                }
            };
            do_st2(b, ea, ops[1], u64::from(v))?;
        }
        // ---- HX6: `.new` ストア値 ----
        Insn::StNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32).wrapping_add(offi(cx, ops[4], 11, sc2(ops[2])));
            do_st2(b, ea, ops[2], u64::from(v))?;
        }
        Insn::StPiNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32);
            do_st2(b, ea, ops[2], u64::from(v))?;
            pkt_w(
                b,
                ops[0] as u32,
                ea.wrapping_add(offi(cx, ops[4], 4, sc2(ops[2]))),
            );
        }
        Insn::StPrNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32);
            do_st2(b, ea, ops[2], u64::from(v))?;
            pkt_w(b, ops[0] as u32, ea.wrapping_add(mu(b, ops[4])));
        }
        Insn::StPbrNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let rx = r_get(b, ops[0] as u32);
            let ea = (rx & 0xffff_0000) | brev16(rx);
            do_st2(b, ea, ops[2], u64::from(v))?;
            pkt_w(b, ops[0] as u32, rx.wrapping_add(mu(b, ops[4])));
        }
        Insn::StPciNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32);
            do_st2(b, ea, ops[2], u64::from(v))?;
            let inc = offi(cx, ops[5], 4, sc2(ops[2]));
            pkt_w(b, ops[0] as u32, circ_add(b, ea, inc, ops[4]));
        }
        Insn::StPcrNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32);
            do_st2(b, ea, ops[2], u64::from(v))?;
            let inc = mu_i(b, ops[4]) << sc2(ops[2]);
            pkt_w(b, ops[0] as u32, circ_add(b, ea, inc, ops[4]));
        }
        Insn::StGpNt => {
            let v = nv_src(b, cx.pos, ops[2])?;
            let ea = match cx.ext {
                Some(e) => packet::apply_ext(e, ops[3] as u32 & 0x3f),
                None => get32(b, c_ref(u64::from(cnum::GP)).expect("gp"))
                    .wrapping_add((ops[3] as u32) << sc2(ops[1])),
            };
            do_st2(b, ea, ops[1], u64::from(v))?;
        }
        Insn::StPqNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32).wrapping_add(offu(cx, ops[4], sc2(ops[2])));
            do_st2(b, ea, ops[2], u64::from(v))?;
        }
        Insn::StPqPiNt => {
            let v = nv_src(b, cx.pos, ops[3])?;
            let ea = r_get(b, ops[0] as u32);
            do_st2(b, ea, ops[2], u64::from(v))?;
            pkt_w(
                b,
                ops[0] as u32,
                ea.wrapping_add(offi(cx, ops[4], 4, sc2(ops[2]))),
            );
        }
        Insn::StRoNt => {
            let v = nv_src(b, cx.pos, ops[4])?;
            let ea = r_get(b, ops[0] as u32).wrapping_add(r_get(b, ops[1] as u32) << ops[5]);
            do_st2(b, ea, ops[3], u64::from(v))?;
        }
        Insn::StPqRoNt => {
            let v = nv_src(b, cx.pos, ops[4])?;
            let ea = r_get(b, ops[0] as u32).wrapping_add(r_get(b, ops[1] as u32) << ops[5]);
            do_st2(b, ea, ops[3], u64::from(v))?;
        }
        Insn::StPqAbsNt => {
            let v = nv_src(b, cx.pos, ops[2])?;
            let ea = offu(cx, ops[3], 0);
            do_st2(b, ea, ops[1], u64::from(v))?;
        }
        _ => unreachable!(),
    }
    Ok(())
}
