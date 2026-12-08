// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon の 32 ビット ALU・乗算・半語ベクトル・比較・述語演算である。

use polyisa_engine::interp::InterpBackend;

use super::state::{
    Ctx, p_get, pkt_pw, pkt_w, pkt_w64, pred, pval, r_get, r64, sat32, satn, sext, sh, sx32, uh,
    usatn, ximm,
};
use crate::Insn;

/// HX11: mpy(Rs.{h,l},Rt.{h,l}) 系の共用部。`sh`/`th` は
/// 被乗数・乗数の半語選択（0=.l / 1=.h）。積は符号付きで、
/// 対レジスタ形は符号拡張して 64 ビット、Rd 形は下位 32
/// ビットを書く。
fn mpyh(b: &mut InterpBackend, insn: Insn, ops: &[u64], sh_i: u32, th_i: u32) {
    let s = sh(r_get(b, ops[1] as u32), sh_i);
    let t = sh(r_get(b, ops[2] as u32), th_i);
    let prod = s.wrapping_mul(t) as u64;
    match insn {
        Insn::Mpyll | Insn::Mpylh | Insn::Mpyhl | Insn::Mpyhh => pkt_w64(b, ops[0] as u32, prod),
        Insn::MpyllA | Insn::MpylhA | Insn::MpyhlA | Insn::MpyhhA => {
            pkt_w64(b, ops[0] as u32, r64(b, ops[0] as u32).wrapping_add(prod))
        }
        Insn::MpyllNa | Insn::MpylhNa | Insn::MpyhlNa | Insn::MpyhhNa => {
            pkt_w64(b, ops[0] as u32, r64(b, ops[0] as u32).wrapping_sub(prod))
        }
        _ => pkt_w(b, ops[0] as u32, prod as u32),
    }
}

pub(super) fn exec_alu32(b: &mut InterpBackend, insn: Insn, ops: &[u64], cx: &Ctx) {
    match insn {
        Insn::AddRi => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_add(ximm(cx.ext, ops[2], 0, 16)),
        ),
        Insn::AddRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32)),
        ),
        Insn::EqS16 => pkt_w(b, ops[0] as u32, ximm(cx.ext, ops[1], 0, 16)),
        Insn::MovRr => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32)),
        Insn::Immlo => {
            let x = ops[0] as u32;
            let v = (r_get(b, x) & 0xffff_0000) | (ximm(cx.ext, ops[1], 0, 16) & 0xffff);
            pkt_w(b, x, v);
        }
        Insn::Immhi => {
            let x = ops[0] as u32;
            let v = (r_get(b, x) & 0xffff) | (ximm(cx.ext, ops[1], 0, 16) << 16);
            pkt_w(b, x, v);
        }
        Insn::CmpeqRr => {
            let v = r_get(b, ops[1] as u32) == r_get(b, ops[2] as u32);
            pkt_pw(b, ops[0] as u32, if v { 0xff } else { 0 });
        }
        Insn::CmpgtRr => {
            let v = (r_get(b, ops[1] as u32) as i32) > (r_get(b, ops[2] as u32) as i32);
            pkt_pw(b, ops[0] as u32, if v { 0xff } else { 0 });
        }
        // ---- HX5: ALU32 算術・論理 ----
        Insn::AddSatRr => {
            let v = sx32(r_get(b, ops[1] as u32)) + sx32(r_get(b, ops[2] as u32));
            let v = sat32(b, v);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::AndRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32),
        ),
        Insn::AndnRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) & !r_get(b, ops[2] as u32),
        ),
        Insn::Andn2Rr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32) & !r_get(b, ops[1] as u32),
        ),
        Insn::OrRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) | r_get(b, ops[2] as u32),
        ),
        Insn::OrnRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) | !r_get(b, ops[2] as u32),
        ),
        Insn::Orn2Rr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32) | !r_get(b, ops[1] as u32),
        ),
        Insn::XorRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) ^ r_get(b, ops[2] as u32),
        ),
        Insn::SubRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32).wrapping_sub(r_get(b, ops[1] as u32)),
        ),
        Insn::SubSatRr => {
            let v = sx32(r_get(b, ops[2] as u32)) - sx32(r_get(b, ops[1] as u32));
            let v = sat32(b, v);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::AndRi => {
            let v = r_get(b, ops[1] as u32) & ximm(cx.ext, ops[2], 0, 10);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::OrRi => {
            let v = r_get(b, ops[1] as u32) | ximm(cx.ext, ops[2], 0, 10);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::SubIr => {
            let v = ximm(cx.ext, ops[2], 0, 10).wrapping_sub(r_get(b, ops[1] as u32));
            pkt_w(b, ops[0] as u32, v);
        }
        // ---- 符号/ゼロ拡張・半語シフト ----
        Insn::Aslh => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, v << 16);
        }
        Insn::Asrh => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, ((v as i32) >> 16) as u32);
        }
        Insn::Sxtb => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, sext(u64::from(v), 8));
        }
        Insn::Sxth => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, sext(u64::from(v), 16));
        }
        Insn::Zxth => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, v & 0xffff);
        }
        // ---- HX13: `if ([!]Pu[.new]) Rd = *(Rs)`（条件は exec
        // 冒頭の DotIf が裁く）。----
        Insn::Csxtb => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, sext(u64::from(v), 8));
        }
        Insn::Csxth => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, sext(u64::from(v), 16));
        }
        Insn::Czxtb => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, v & 0xff);
        }
        Insn::Czxth => {
            let v = r_get(b, ops[1] as u32);
            pkt_w(b, ops[0] as u32, v & 0xffff);
        }
        // ---- 半語ベクトル（32 ビット）----
        Insn::VaddhRr
        | Insn::VaddhSatRr
        | Insn::VadduhSatRr
        | Insn::VavghRr
        | Insn::VavghRndRr
        | Insn::VnavghRr
        | Insn::VsubhRr
        | Insn::VsubhSatRr
        | Insn::VsubuhSatRr => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let mut r = 0u32;
            for i in 0..2 {
                let v = match insn {
                    Insn::VaddhRr => sh(s, i).wrapping_add(sh(t, i)) & 0xffff,
                    Insn::VaddhSatRr => {
                        i64::from(satn(b, sh(s, i) + sh(t, i), 16) as u32 as i32) & 0xffff
                    }
                    Insn::VadduhSatRr => {
                        i64::from(usatn(b, uh(s, i) + uh(t, i), 16) as u32) & 0xffff
                    }
                    Insn::VavghRr => ((sh(s, i) + sh(t, i)) >> 1) & 0xffff,
                    Insn::VavghRndRr => ((sh(s, i) + sh(t, i) + 1) >> 1) & 0xffff,
                    Insn::VnavghRr => ((sh(t, i) - sh(s, i)) >> 1) & 0xffff,
                    Insn::VsubhRr => sh(t, i).wrapping_sub(sh(s, i)) & 0xffff,
                    Insn::VsubhSatRr => {
                        i64::from(satn(b, sh(t, i) - sh(s, i), 16) as u32 as i32) & 0xffff
                    }
                    Insn::VsubuhSatRr => {
                        i64::from(usatn(b, uh(t, i) - uh(s, i), 16) as u32) & 0xffff
                    }
                    _ => unreachable!(),
                };
                r |= ((v as u32) & 0xffff) << (16 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        // ---- combine・packhl・mux ----
        Insn::CombineRr => {
            let v = u64::from(r_get(b, ops[2] as u32)) | (u64::from(r_get(b, ops[1] as u32)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::CombHh | Insn::CombHl | Insn::CombLh | Insn::CombLl => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let (th, sl) = match insn {
                Insn::CombHh => (t >> 16, s >> 16),
                Insn::CombHl => (t >> 16, s & 0xffff),
                Insn::CombLh => (t & 0xffff, s >> 16),
                _ => (t & 0xffff, s & 0xffff),
            };
            pkt_w(b, ops[0] as u32, (th << 16) | sl);
        }
        Insn::CombRi => {
            let v =
                u64::from(ximm(cx.ext, ops[2], 0, 8)) | (u64::from(r_get(b, ops[1] as u32)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::CombIr => {
            let v =
                u64::from(r_get(b, ops[1] as u32)) | (u64::from(ximm(cx.ext, ops[2], 0, 8)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::CombIi => {
            let v = u64::from(ximm(cx.ext, ops[2], 0, 8))
                | (u64::from(ximm(cx.ext, ops[1], 0, 8)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::CombIu6 => {
            let v = u64::from(ops[2] as u32) | (u64::from(ximm(cx.ext, ops[1], 0, 8)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::Packhl => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let lo = (t & 0xffff) | ((s & 0xffff) << 16);
            let hi = (t >> 16) | (s & 0xffff_0000);
            pkt_w64(b, ops[0] as u32, (u64::from(hi) << 32) | u64::from(lo));
        }
        // ---- HX11: `if ([!]Pu[.new])` 条件付き ALU ----
        // 条件は exec 冒頭の DotIf が裁く（偽ならここに来ない）。
        Insn::CandRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32),
        ),
        Insn::CorRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) | r_get(b, ops[2] as u32),
        ),
        Insn::CxorRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) ^ r_get(b, ops[2] as u32),
        ),
        Insn::CaddRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32)),
        ),
        Insn::CsubRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32).wrapping_sub(r_get(b, ops[1] as u32)),
        ),
        Insn::CcombRr => {
            let v = u64::from(r_get(b, ops[2] as u32)) | (u64::from(r_get(b, ops[1] as u32)) << 32);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::CaddRi => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_add(ximm(cx.ext, ops[2], 0, 8)),
        ),
        Insn::CmovI => pkt_w(b, ops[0] as u32, ximm(cx.ext, ops[1], 0, 12)),
        // ---- HX11: mpy 系 ----
        // 半語積（符号付き s16×s16 → s64 で対レジスタへ）。
        Insn::Mpyi => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_mul(ximm(cx.ext, ops[2], 0, 8)),
        ),
        Insn::Mpyin => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32)
                .wrapping_mul(ximm(cx.ext, ops[2], 0, 8))
                .wrapping_neg(),
        ),
        Insn::Mpyia => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_mul(ximm(cx.ext, ops[2], 0, 8))),
        ),
        Insn::Mpyina => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_sub(r_get(b, ops[1] as u32).wrapping_mul(ximm(cx.ext, ops[2], 0, 8))),
        ),
        // Rd = add(#s6,mpyi(Rs,Rt))（複合積和）。
        Insn::AddMpyi => pkt_w(
            b,
            ops[0] as u32,
            ximm(cx.ext, ops[3], 0, 6)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_mul(r_get(b, ops[2] as u32))),
        ),
        // Rd = add(#s6,mpyi(Rs,#s6))（HX13: mpyi 側即値形）。
        Insn::AddMpyii => pkt_w(
            b,
            ops[0] as u32,
            ximm(cx.ext, ops[2], 0, 6)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_mul(sext(ops[3], 6))),
        ),
        Insn::Mpy => pkt_w64(
            b,
            ops[0] as u32,
            (r_get(b, ops[1] as u32) as i32 as i64)
                .wrapping_mul(r_get(b, ops[2] as u32) as i32 as i64) as u64,
        ),
        Insn::Mpyu => pkt_w64(
            b,
            ops[0] as u32,
            u64::from(r_get(b, ops[1] as u32)) * u64::from(r_get(b, ops[2] as u32)),
        ),
        Insn::MpyA => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[0] as u32).wrapping_add(
                (r_get(b, ops[1] as u32) as i32 as i64)
                    .wrapping_mul(r_get(b, ops[2] as u32) as i32 as i64) as u64,
            ),
        ),
        Insn::MpyNa => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[0] as u32).wrapping_sub(
                (r_get(b, ops[1] as u32) as i32 as i64)
                    .wrapping_mul(r_get(b, ops[2] as u32) as i32 as i64) as u64,
            ),
        ),
        Insn::MpyuA => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[0] as u32).wrapping_add(
                u64::from(r_get(b, ops[1] as u32)) * u64::from(r_get(b, ops[2] as u32)),
            ),
        ),
        Insn::MpyuNa => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[0] as u32).wrapping_sub(
                u64::from(r_get(b, ops[1] as u32)) * u64::from(r_get(b, ops[2] as u32)),
            ),
        ),
        Insn::Mpy32 | Insn::MpyiRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).wrapping_mul(r_get(b, ops[2] as u32)),
        ),
        // mpyu Rd = 積の上位 32 ビット（musl の除算定数展開
        // `r1 = mpyu(r0,##0xCCCCCCCD); lsr r1,#3` が証拠。
        // mpyi/mpy の Rd 形は下位 32 ビット）。Ref:
        // SPEC-HEXAGON-PRM — ALU32/MULT mpyu。
        Insn::Mpyu32 => pkt_w(
            b,
            ops[0] as u32,
            ((u64::from(r_get(b, ops[1] as u32)) * u64::from(r_get(b, ops[2] as u32))) >> 32)
                as u32,
        ),
        // Rx ±= mpyi(Rs,Rt)（積の下位 32 ビットの累積/減算）。
        Insn::MpyiaRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_mul(r_get(b, ops[2] as u32))),
        ),
        Insn::MpyinaRr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_sub(r_get(b, ops[1] as u32).wrapping_mul(r_get(b, ops[2] as u32))),
        ),
        Insn::Mpyll | Insn::MpyllA | Insn::MpyllNa | Insn::Mpy32ll => mpyh(b, insn, ops, 0, 0),
        Insn::Mpylh | Insn::MpylhA | Insn::MpylhNa | Insn::Mpy32lh => mpyh(b, insn, ops, 0, 1),
        Insn::Mpyhl | Insn::MpyhlA | Insn::MpyhlNa | Insn::Mpy32hl => mpyh(b, insn, ops, 1, 0),
        Insn::Mpyhh | Insn::MpyhhA | Insn::MpyhhNa | Insn::Mpy32hh => mpyh(b, insn, ops, 1, 1),
        Insn::MuxRr => {
            let v = if pred(b, ops[1] as u32) {
                r_get(b, ops[2] as u32)
            } else {
                r_get(b, ops[3] as u32)
            };
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::MuxRi => {
            let v = if pred(b, ops[1] as u32) {
                r_get(b, ops[2] as u32)
            } else {
                ximm(cx.ext, ops[3], 0, 8)
            };
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::MuxIr => {
            let v = if pred(b, ops[1] as u32) {
                ximm(cx.ext, ops[3], 0, 8)
            } else {
                r_get(b, ops[2] as u32)
            };
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::MuxIi => {
            let v = if pred(b, ops[1] as u32) {
                ximm(cx.ext, ops[2], 0, 8)
            } else {
                ximm(cx.ext, ops[3], 0, 8)
            };
            pkt_w(b, ops[0] as u32, v);
        }
        // ---- 比較 → 述語 ----
        Insn::CmpgtuRr => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) > r_get(b, ops[2] as u32)),
        ),
        Insn::CmpeqnRr => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) != r_get(b, ops[2] as u32)),
        ),
        Insn::CmpgtnRr => pkt_pw(
            b,
            ops[0] as u32,
            pval((r_get(b, ops[1] as u32) as i32) <= (r_get(b, ops[2] as u32) as i32)),
        ),
        Insn::CmpgtunRr => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) <= r_get(b, ops[2] as u32)),
        ),
        Insn::CmpeqI => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) == ximm(cx.ext, ops[2], 0, 10)),
        ),
        Insn::CmpgtI => pkt_pw(
            b,
            ops[0] as u32,
            pval((r_get(b, ops[1] as u32) as i32) > (ximm(cx.ext, ops[2], 0, 10) as i32)),
        ),
        Insn::CmpgtuI => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) > ximm(cx.ext, ops[2], 0, 9)),
        ),
        Insn::CmpeqnI => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) != ximm(cx.ext, ops[2], 0, 10)),
        ),
        Insn::CmpgtnI => pkt_pw(
            b,
            ops[0] as u32,
            pval((r_get(b, ops[1] as u32) as i32) <= (ximm(cx.ext, ops[2], 0, 10) as i32)),
        ),
        Insn::CmpgtunI => pkt_pw(
            b,
            ops[0] as u32,
            pval(r_get(b, ops[1] as u32) <= ximm(cx.ext, ops[2], 0, 9)),
        ),
        Insn::CmpeqRdRr => pkt_w(
            b,
            ops[0] as u32,
            u32::from(r_get(b, ops[1] as u32) == r_get(b, ops[2] as u32)),
        ),
        Insn::CmpeqnRdRr => pkt_w(
            b,
            ops[0] as u32,
            u32::from(r_get(b, ops[1] as u32) != r_get(b, ops[2] as u32)),
        ),
        Insn::CmpeqRdI => pkt_w(
            b,
            ops[0] as u32,
            u32::from(r_get(b, ops[1] as u32) == ximm(cx.ext, ops[2], 0, 8)),
        ),
        Insn::CmpeqnRdI => pkt_w(
            b,
            ops[0] as u32,
            u32::from(r_get(b, ops[1] as u32) != ximm(cx.ext, ops[2], 0, 8)),
        ),
        // ---- バイト・半語比較 ----
        Insn::CmpbEq
        | Insn::CmpbGt
        | Insn::CmpbGtu
        | Insn::CmphEq
        | Insn::CmphGt
        | Insn::CmphGtu => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let v = match insn {
                Insn::CmpbEq => s & 0xff == t & 0xff,
                Insn::CmpbGt => (s & 0xff) as u8 as i8 > (t & 0xff) as u8 as i8,
                Insn::CmpbGtu => s & 0xff > t & 0xff,
                Insn::CmphEq => s & 0xffff == t & 0xffff,
                Insn::CmphGt => (s & 0xffff) as u16 as i16 > (t & 0xffff) as u16 as i16,
                _ => s & 0xffff > t & 0xffff,
            };
            pkt_pw(b, ops[0] as u32, pval(v));
        }
        Insn::CmpbEqI
        | Insn::CmpbGtI
        | Insn::CmpbGtuI
        | Insn::CmphEqI
        | Insn::CmphGtI
        | Insn::CmphGtuI => {
            let s = r_get(b, ops[1] as u32);
            let imm8 = ops[2] as u32;
            let v = match insn {
                Insn::CmpbEqI => s & 0xff == imm8 & 0xff,
                Insn::CmpbGtI => (s & 0xff) as u8 as i8 > (sext(ops[2], 8) & 0xff) as u8 as i8,
                Insn::CmpbGtuI => s & 0xff > imm8 & 0x7f,
                Insn::CmphEqI => s & 0xffff == imm8 & 0xffff,
                Insn::CmphGtI => {
                    (s & 0xffff) as u16 as i16 > (sext(ops[2], 8) & 0xffff) as u16 as i16
                }
                _ => s & 0xffff > imm8 & 0x7f,
            };
            pkt_pw(b, ops[0] as u32, pval(v));
        }
        // ---- 述語演算・転送 ----
        Insn::Pand => pkt_pw(
            b,
            ops[0] as u32,
            p_get(b, ops[2] as u32) & p_get(b, ops[1] as u32),
        ),
        Insn::Por => pkt_pw(
            b,
            ops[0] as u32,
            p_get(b, ops[2] as u32) | p_get(b, ops[1] as u32),
        ),
        Insn::Pxor => pkt_pw(
            b,
            ops[0] as u32,
            p_get(b, ops[1] as u32) ^ p_get(b, ops[2] as u32),
        ),
        Insn::Pandn => pkt_pw(
            b,
            ops[0] as u32,
            p_get(b, ops[2] as u32) & !p_get(b, ops[1] as u32),
        ),
        Insn::Porn => pkt_pw(
            b,
            ops[0] as u32,
            p_get(b, ops[2] as u32) | !p_get(b, ops[1] as u32),
        ),
        Insn::Pnot => pkt_pw(b, ops[0] as u32, !p_get(b, ops[1] as u32)),
        Insn::Pfc9 | Insn::Pfc9n => {
            // tmp.h[0]=tmp.h[1]=(Ps<<8)|Pt; 9 回の AND 縮退で
            // 「9 連続ビットが立つか」を検出する。
            let v = ((u64::from(p_get(b, ops[1] as u32)) << 8)
                | u64::from(p_get(b, ops[2] as u32)))
                * 0x1_0001;
            let mut v = v;
            for _ in 1..9 {
                v &= v >> 1;
            }
            pkt_pw(b, ops[0] as u32, pval((v != 0) ^ (insn == Insn::Pfc9n)));
        }
        Insn::Pany8 => pkt_pw(b, ops[0] as u32, pval(p_get(b, ops[1] as u32) != 0)),
        Insn::Pall8 => pkt_pw(b, ops[0] as u32, pval(p_get(b, ops[1] as u32) == 0xff)),
        Insn::PandA
        | Insn::PandO
        | Insn::PorA
        | Insn::PorO
        | Insn::PandAn
        | Insn::PandOn
        | Insn::PorAn
        | Insn::PorOn => {
            let (s, t, u) = (
                p_get(b, ops[1] as u32),
                p_get(b, ops[2] as u32),
                p_get(b, ops[3] as u32),
            );
            let un = matches!(
                insn,
                Insn::PandAn | Insn::PandOn | Insn::PorAn | Insn::PorOn
            );
            let u2 = if un { !u } else { u };
            let inner = if matches!(insn, Insn::PandA | Insn::PandAn | Insn::PorA | Insn::PorAn) {
                t & u2
            } else {
                t | u2
            };
            let outer = if matches!(
                insn,
                Insn::PandA | Insn::PandO | Insn::PandAn | Insn::PandOn
            ) {
                s & inner
            } else {
                s | inner
            };
            pkt_pw(b, ops[0] as u32, outer);
        }
        Insn::RdPs => pkt_w(b, ops[0] as u32, u32::from(p_get(b, ops[1] as u32))),
        Insn::PdRs => pkt_pw(b, ops[0] as u32, r_get(b, ops[1] as u32) as u8),
        _ => unreachable!(),
    }
}
