// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon のビット操作・ビットフィールド・飽和丸め・64 ビットベクトル演算である。

use polyisa_engine::interp::InterpBackend;

use super::state::{
    Ctx, ovf, p_get, pkt_pw, pkt_w, pkt_w64, pval, r_get, r64, sat16, sat32, satn, satq, sext, sh,
    shamt, sx32, usatn, ximm,
};
use super::xtype::{f_crnd, f_rnd};
use crate::Insn;

/// 64 ビット値の i 番目の符号付き半語。
fn sh64(v: u64, i: u32) -> i64 {
    i64::from(((v >> (16 * i)) & 0xffff) as u16 as i16)
}

/// 64 ビット値の i 番目の符号付きバイト。
fn sb64(v: u64, i: u32) -> i64 {
    i64::from(((v >> (8 * i)) & 0xff) as u8 as i8)
}

/// 64 ビット値の i 番目の符号なしバイト。
fn ub64(v: u64, i: u32) -> u64 {
    (v >> (8 * i)) & 0xff
}

/// 64 ビット値の i 番目の符号付きワード。
fn sw64(v: u64, i: u32) -> i64 {
    i64::from(((v >> (32 * i)) & 0xffff_ffff) as u32 as i32)
}

/// 64 ビット値の i 番目の符号なしワード。
fn uw64(v: u64, i: u32) -> u64 {
    (v >> (32 * i)) & 0xffff_ffff
}

/// 4 バイトをまとめて u32 にする。
fn pack4(b0: u64, b1: u64, b2: u64, b3: u64) -> u32 {
    (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | ((b3 as u32) << 24)
}

/// ビット interleave（Rdd = interleave(hi,lo)、out[2i]=lo[i]、
/// out[2i+1]=hi[i]）。
fn f_interleave(v: u64) -> u64 {
    let lo = v & 0xffff_ffff;
    let hi = v >> 32;
    let mut r = 0u64;
    for i in 0..32 {
        r |= ((lo >> i) & 1) << (2 * i);
        r |= ((hi >> i) & 1) << (2 * i + 1);
    }
    r
}

/// ビット deinterleave（偶数ビットを下位ワードに、奇数ビットを
/// 上位ワードに詰める）。
fn f_deinterleave(v: u64) -> u64 {
    let mut lo = 0u64;
    let mut hi = 0u64;
    for i in 0..32 {
        lo |= ((v >> (2 * i)) & 1) << i;
        hi |= ((v >> (2 * i + 1)) & 1) << i;
    }
    (hi << 32) | lo
}

pub(super) fn exec_vec_bit(b: &mut InterpBackend, insn: Insn, ops: &[u64], cx: &Ctx) {
    match insn {
        // ---- ビット計数 ----
        Insn::Cl0 => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).leading_zeros()),
        Insn::Cl1 => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).leading_ones()),
        Insn::Clb => {
            let v = r_get(b, ops[1] as u32);
            let n = if (v as i32) < 0 {
                v.leading_ones()
            } else {
                v.leading_zeros()
            };
            pkt_w(b, ops[0] as u32, n);
        }
        Insn::Cl064 => pkt_w(b, ops[0] as u32, r64(b, ops[1] as u32).leading_zeros()),
        Insn::Cl164 => pkt_w(b, ops[0] as u32, r64(b, ops[1] as u32).leading_ones()),
        Insn::Clb64 => {
            let v = r64(b, ops[1] as u32);
            let n = if (v as i64) < 0 {
                v.leading_ones()
            } else {
                v.leading_zeros()
            };
            pkt_w(b, ops[0] as u32, n);
        }
        Insn::Normamt => {
            let v = r_get(b, ops[1] as u32);
            let n = if v == 0 {
                0
            } else {
                v.leading_zeros().max(v.leading_ones()) - 1
            };
            pkt_w(b, ops[0] as u32, n);
        }
        Insn::Normamt64 => {
            let v = r64(b, ops[1] as u32);
            let n = if v == 0 {
                0
            } else {
                v.leading_zeros().max(v.leading_ones()) - 1
            };
            pkt_w(b, ops[0] as u32, n);
        }
        Insn::Clbadd => {
            let v = r_get(b, ops[1] as u32);
            let n = v.leading_zeros().max(v.leading_ones());
            pkt_w(b, ops[0] as u32, n.wrapping_add(ximm(cx.ext, ops[2], 0, 6)));
        }
        Insn::Clbadd64 => {
            let v = r64(b, ops[1] as u32);
            let n = v.leading_zeros().max(v.leading_ones());
            pkt_w(b, ops[0] as u32, n.wrapping_add(ximm(cx.ext, ops[2], 0, 6)));
        }
        Insn::Ct0 => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).trailing_zeros()),
        Insn::Ct1 => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).trailing_ones()),
        Insn::Ct064 => pkt_w(b, ops[0] as u32, r64(b, ops[1] as u32).trailing_zeros()),
        Insn::Ct164 => pkt_w(b, ops[0] as u32, r64(b, ops[1] as u32).trailing_ones()),
        Insn::Popcount => pkt_w(b, ops[0] as u32, r64(b, ops[1] as u32).count_ones()),
        // ---- パリティ・ビット反転 ----
        Insn::Parity => pkt_w(
            b,
            ops[0] as u32,
            (r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32)).count_ones() & 1,
        ),
        Insn::Parity64 => pkt_w(
            b,
            ops[0] as u32,
            (r64(b, ops[1] as u32) & r64(b, ops[2] as u32)).count_ones() & 1,
        ),
        Insn::Brev => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).reverse_bits()),
        Insn::Brev64 => pkt_w64(b, ops[0] as u32, r64(b, ops[1] as u32).reverse_bits()),
        Insn::Swiz => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32).swap_bytes()),
        // ---- ビット検査・操作 ----
        Insn::TstbitI | Insn::TstbitnI => {
            let v = r_get(b, ops[1] as u32) & (1u32 << ops[2]) != 0;
            pkt_pw(b, ops[0] as u32, pval(v ^ (insn == Insn::TstbitnI)));
        }
        Insn::TstbitR | Insn::TstbitnR => {
            let sh = shamt(r_get(b, ops[2] as u32)).unsigned_abs().min(63);
            let v = (u64::from(r_get(b, ops[1] as u32)) & (1u64 << sh)) != 0;
            pkt_pw(b, ops[0] as u32, pval(v ^ (insn == Insn::TstbitnR)));
        }
        Insn::SetbitI => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32) | (1u32 << ops[2])),
        Insn::ClrbitI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) & !(1u32 << ops[2]),
        ),
        Insn::TogglebitI => pkt_w(b, ops[0] as u32, r_get(b, ops[1] as u32) ^ (1u32 << ops[2])),
        Insn::SetbitR | Insn::ClrbitR | Insn::TogglebitR => {
            let sh = shamt(r_get(b, ops[2] as u32)).unsigned_abs().min(63);
            let bit = 1u64 << sh;
            let s = u64::from(r_get(b, ops[1] as u32));
            let v = match insn {
                Insn::SetbitR => s | bit,
                Insn::ClrbitR => s & !bit,
                _ => s ^ bit,
            };
            pkt_w(b, ops[0] as u32, v as u32);
        }
        Insn::BitsclrR | Insn::BitsclrnR | Insn::BitssetR | Insn::BitssetnR => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let set = matches!(insn, Insn::BitssetR | Insn::BitssetnR);
            let neg = matches!(insn, Insn::BitsclrnR | Insn::BitssetnR);
            let v = if set { s & t == t } else { s & t == 0 };
            pkt_pw(b, ops[0] as u32, pval(v ^ neg));
        }
        Insn::BitsclrI | Insn::BitsclrnI => {
            let v = r_get(b, ops[1] as u32) & (ops[2] as u32) == 0;
            pkt_pw(b, ops[0] as u32, pval(v ^ (insn == Insn::BitsclrnI)));
        }
        // ---- ビットフィールド ----
        Insn::Extract | Insn::Extractu => {
            let s = r_get(b, ops[1] as u32);
            let width = ops[2].min(32);
            let off = ops[3] as u32;
            let v = if width == 0 {
                0
            } else {
                (u64::from(s) >> off.min(32)) & ((1u64 << width) - 1)
            };
            let v = if insn == Insn::Extract {
                if width >= 32 {
                    v as u32
                } else {
                    sext(v, width as u32)
                }
            } else {
                v as u32
            };
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Extract64 | Insn::Extractu64 => {
            let s = r64(b, ops[1] as u32);
            let width = ops[2].min(64);
            let off = ops[3].min(64) as u32;
            let v = if width == 0 {
                0
            } else {
                (s >> off)
                    & if width >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << width) - 1
                    }
            };
            let v = if insn == Insn::Extract64 && width < 64 {
                let sh = 64 - width as u32;
                (((v << sh) as i64) >> sh) as u64
            } else {
                v
            };
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::ExtractR | Insn::ExtractuR | Insn::Extract64R | Insn::Extractu64R => {
            let s = r64(b, ops[1] as u32);
            let tt = r64(b, ops[2] as u32);
            let width = (tt >> 32) & 0x3f;
            let off = shamt(tt as u32);
            let is64 = matches!(insn, Insn::Extract64R | Insn::Extractu64R);
            let signed = matches!(insn, Insn::ExtractR | Insn::Extract64R);
            let s = if is64 { s } else { s & 0xffff_ffff };
            let v = if off > 0 {
                s >> off.min(63)
            } else {
                s << (-off).min(63)
            };
            let v = if width == 0 {
                0
            } else if width >= 64 {
                v
            } else {
                v & ((1u64 << width) - 1)
            };
            let v = if signed && width < 64 && width > 0 {
                let sh = 64 - width as u32;
                (((v << sh) as i64) >> sh) as u64
            } else {
                v
            };
            if is64 {
                pkt_w64(b, ops[0] as u32, v);
            } else {
                pkt_w(b, ops[0] as u32, v as u32);
            }
        }
        Insn::Insert | Insn::Insert64 => {
            let is64 = insn == Insn::Insert64;
            let s = if is64 {
                r64(b, ops[1] as u32)
            } else {
                u64::from(r_get(b, ops[1] as u32))
            };
            let x = ops[0] as u32;
            let old = if is64 {
                r64(b, x)
            } else {
                u64::from(r_get(b, x))
            };
            let width = ops[2].min(64);
            let off = ops[3].min(64) as u32;
            let v = if width == 0 {
                old
            } else {
                let mask = if width >= 64 {
                    u64::MAX
                } else {
                    ((1u64 << width) - 1) << off.min(63)
                };
                // (Rs & ((1<<width)-1)) << off
                let fmask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                (old & !mask) | ((s & fmask) << off.min(63))
            };
            if is64 {
                pkt_w64(b, x, v);
            } else {
                pkt_w(b, x, v as u32);
            }
        }
        Insn::InsertR | Insn::Insert64R => {
            let is64 = insn == Insn::Insert64R;
            let s = if is64 {
                r64(b, ops[1] as u32)
            } else {
                u64::from(r_get(b, ops[1] as u32))
            };
            let tt = r64(b, ops[2] as u32);
            let width = (tt >> 32) & 0x3f;
            let off = shamt(tt as u32);
            let x = ops[0] as u32;
            let old = if is64 {
                r64(b, x)
            } else {
                u64::from(r_get(b, x))
            };
            let v = if off < 0 {
                0
            } else {
                let fmask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let off = off as u32;
                let mask = if off >= 63 { 0 } else { fmask << off.min(63) };
                (old & !mask) | ((s & fmask) << off.min(63))
            };
            if is64 {
                pkt_w64(b, x, v);
            } else {
                pkt_w(b, x, v as u32);
            }
        }
        Insn::BitsplitI | Insn::BitsplitR => {
            let s = r_get(b, ops[1] as u32);
            let n = if insn == Insn::BitsplitI {
                ops[2] as u32 & 0x1f
            } else {
                r_get(b, ops[2] as u32) & 0x1f
            };
            let hi = s >> n;
            let lo = s & ((1u32 << n) - 1);
            pkt_w64(b, ops[0] as u32, (u64::from(hi) << 32) | u64::from(lo));
        }
        Insn::Tableidxb | Insn::Tableidxh | Insn::Tableidxw | Insn::Tableidxd => {
            let x = ops[0] as u32;
            let s = r_get(b, ops[1] as u32);
            let width = ops[2] as u32;
            let adj = match insn {
                Insn::Tableidxb => 0,
                Insn::Tableidxh => 1,
                Insn::Tableidxw => 2,
                _ => 3,
            };
            let off = (sext(ops[3], 6) as i32 + adj).clamp(0, 31) as u32;
            let field = if width == 0 {
                0
            } else {
                (u64::from(s) >> off.min(31)) & ((1u64 << width.min(32)) - 1)
            };
            let mask = ((1u64 << width.min(32)) - 1) << adj;
            let v =
                (u64::from(r_get(b, x)) & !mask) | ((field & ((1u64 << width.min(32)) - 1)) << adj);
            pkt_w(b, x, v as u32);
        }
        // ---- 飽和・丸め・パック ----
        Insn::Sat => {
            let v = sat32(b, r64(b, ops[1] as u32) as i64);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Sath => {
            // sat_16 の結果は 32 ビットに符号拡張して書き込む。
            let v = sext(u64::from(sat16(b, sx32(r_get(b, ops[1] as u32)))), 16);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Satuh => {
            let v = usatn(b, sx32(r_get(b, ops[1] as u32)), 16) as u32;
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Satb => {
            let v = sext(satn(b, sx32(r_get(b, ops[1] as u32)), 8), 8);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Satub => {
            let v = usatn(b, sx32(r_get(b, ops[1] as u32)), 8) as u32;
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::RoundSat => {
            // tmp = sat64(Rss + 0x080000000); Rd = tmp.w[1]。
            let v = (r64(b, ops[1] as u32) as i64 as i128) + 0x8000_0000i128;
            let v = if v > i64::MAX as i128 {
                ovf(b);
                i64::MAX
            } else if v < i64::MIN as i128 {
                ovf(b);
                i64::MIN
            } else {
                v as i64
            };
            pkt_w(b, ops[0] as u32, (v >> 32) as u32);
        }
        Insn::RoundI | Insn::RoundR => {
            let s = sx32(r_get(b, ops[1] as u32));
            let n = if insn == Insn::RoundI {
                ops[2] as u32 & 0x1f
            } else {
                r_get(b, ops[2] as u32) & 0x1f
            };
            pkt_w(b, ops[0] as u32, f_rnd(s, n) as u32);
        }
        Insn::RoundISat | Insn::RoundRSat => {
            let s = sx32(r_get(b, ops[1] as u32));
            let n = if insn == Insn::RoundISat {
                ops[2] as u32 & 0x1f
            } else {
                r_get(b, ops[2] as u32) & 0x1f
            };
            let v = if n == 0 {
                s
            } else {
                sat32(b, s + (1i64 << (n - 1))) as i32 as i64
            };
            pkt_w(b, ops[0] as u32, (v >> n) as u32);
        }
        Insn::CroundI | Insn::CroundR => {
            let s = sx32(r_get(b, ops[1] as u32));
            let n = if insn == Insn::CroundI {
                ops[2] as u32 & 0x1f
            } else {
                r_get(b, ops[2] as u32) & 0x1f
            };
            pkt_w(b, ops[0] as u32, f_crnd(s, n) as u32);
        }
        Insn::Vsathub => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u32;
            for i in 0..4 {
                r |= ((usatn(b, sh64(s, i), 8) as u32) & 0xff) << (8 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::Vsathb => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u32;
            for i in 0..4 {
                r |= ((satn(b, sh64(s, i), 8) as u32) & 0xff) << (8 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::VsathubRs => {
            let s = r_get(b, ops[1] as u32);
            let r = (usatn(b, sh(s, 0), 8) as u32 & 0xff)
                | ((usatn(b, sh(s, 1), 8) as u32 & 0xff) << 8);
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::VsathbRs => {
            let s = r_get(b, ops[1] as u32);
            let r =
                (satn(b, sh(s, 0), 8) as u32 & 0xff) | ((satn(b, sh(s, 1), 8) as u32 & 0xff) << 8);
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::Vsatwh | Insn::Vsatwuh => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u32;
            for i in 0..2 {
                let v = if insn == Insn::Vsatwh {
                    satn(b, sw64(s, i), 16)
                } else {
                    usatn(b, sw64(s, i), 16)
                };
                r |= ((v as u32) & 0xffff) << (16 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::VsatwhP | Insn::VsatwuhP => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..2 {
                let v = if insn == Insn::VsatwhP {
                    satn(b, sw64(s, i), 16)
                } else {
                    usatn(b, sw64(s, i), 16)
                };
                r |= (v & 0xffff_ffff) << (32 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::VsathubP | Insn::VsathbP => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..4 {
                let v = if insn == Insn::VsathubP {
                    usatn(b, sh64(s, i), 8)
                } else {
                    satn(b, sh64(s, i), 8)
                };
                r |= (v & 0xffff) << (16 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vrndwh | Insn::VrndwhSat => {
            let s = r64(b, ops[1] as u32);
            let mut r = 0u32;
            for i in 0..2 {
                let v = sw64(s, i) + 0x8000;
                let v = if insn == Insn::VrndwhSat {
                    sat32(b, v) as i64
                } else {
                    v
                };
                r |= (((v >> 16) as u32) & 0xffff) << (16 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::VaddhubSat => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let mut r = 0u32;
            for i in 0..4 {
                r |= ((usatn(b, sh64(s, i) + sh64(t, i), 8) as u32) & 0xff) << (8 * i);
            }
            pkt_w(b, ops[0] as u32, r);
        }
        // ---- 64 ビットベクトル加減算・平均・min/max ----
        Insn::Vaddub64
        | Insn::Vaddub64Sat
        | Insn::Vaddh64
        | Insn::Vaddh64Sat
        | Insn::Vadduh64Sat
        | Insn::Vaddw64
        | Insn::Vaddw64Sat
        | Insn::Vsubub64
        | Insn::Vsubub64Sat
        | Insn::Vsubh64
        | Insn::Vsubh64Sat
        | Insn::Vsubuh64Sat
        | Insn::Vsubw64
        | Insn::Vsubw64Sat => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            // t - s は vsub* 系（Rtt が被減数）、vadd は s + t。
            let mut r = 0u64;
            let byte = matches!(
                insn,
                Insn::Vaddub64 | Insn::Vaddub64Sat | Insn::Vsubub64 | Insn::Vsubub64Sat
            );
            let half = !byte
                && !matches!(
                    insn,
                    Insn::Vaddw64 | Insn::Vaddw64Sat | Insn::Vsubw64 | Insn::Vsubw64Sat
                );
            let n = if byte {
                8
            } else if half {
                4
            } else {
                2
            };
            for i in 0..n {
                let (av, bv, bits) = if byte {
                    (ub64(t, i) as i64, ub64(s, i) as i64, 8)
                } else if half {
                    (sh64(t, i), sh64(s, i), 16)
                } else {
                    (sw64(t, i), sw64(s, i), 32)
                };
                let is_sub = matches!(
                    insn,
                    Insn::Vsubub64
                        | Insn::Vsubub64Sat
                        | Insn::Vsubh64
                        | Insn::Vsubh64Sat
                        | Insn::Vsubuh64Sat
                        | Insn::Vsubw64
                        | Insn::Vsubw64Sat
                );
                let v = if is_sub { av - bv } else { bv + av };
                let sat = matches!(
                    insn,
                    Insn::Vaddub64Sat
                        | Insn::Vaddh64Sat
                        | Insn::Vadduh64Sat
                        | Insn::Vaddw64Sat
                        | Insn::Vsubub64Sat
                        | Insn::Vsubh64Sat
                        | Insn::Vsubuh64Sat
                        | Insn::Vsubw64Sat
                );
                let unsigned = matches!(
                    insn,
                    Insn::Vaddub64Sat | Insn::Vadduh64Sat | Insn::Vsubub64Sat | Insn::Vsubuh64Sat
                );
                let v = if sat {
                    if unsigned {
                        usatn(b, v, bits)
                    } else {
                        satn(b, v, bits)
                    }
                } else {
                    (v as u64) & ((1u64 << bits) - 1)
                };
                r |= (v & ((1u64 << bits) - 1)) << (bits * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vavgub64
        | Insn::Vavgub64Rnd
        | Insn::Vavguh64
        | Insn::Vavguh64Rnd
        | Insn::Vavgh64
        | Insn::Vavgh64Rnd
        | Insn::Vavgh64Crnd
        | Insn::Vavgw64
        | Insn::Vavgw64Rnd
        | Insn::Vavgw64Crnd
        | Insn::Vavguw64
        | Insn::Vavguw64Rnd
        | Insn::Vnavgh64
        | Insn::Vnavgh64RndSat
        | Insn::Vnavgh64CrndSat
        | Insn::Vnavgw64
        | Insn::Vnavgw64RndSat
        | Insn::Vnavgw64CrndSat => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let mut r = 0u64;
            let navg = matches!(
                insn,
                Insn::Vnavgh64
                    | Insn::Vnavgh64RndSat
                    | Insn::Vnavgh64CrndSat
                    | Insn::Vnavgw64
                    | Insn::Vnavgw64RndSat
                    | Insn::Vnavgw64CrndSat
            );
            let (n, bits, unsigned) = if matches!(
                insn,
                Insn::Vavgw64
                    | Insn::Vavgw64Rnd
                    | Insn::Vavgw64Crnd
                    | Insn::Vavguw64
                    | Insn::Vavguw64Rnd
                    | Insn::Vnavgw64
                    | Insn::Vnavgw64RndSat
                    | Insn::Vnavgw64CrndSat
            ) {
                (2, 32, matches!(insn, Insn::Vavguw64 | Insn::Vavguw64Rnd))
            } else if matches!(insn, Insn::Vavgub64 | Insn::Vavgub64Rnd) {
                (8, 8, true)
            } else {
                (4, 16, matches!(insn, Insn::Vavguh64 | Insn::Vavguh64Rnd))
            };
            let rnd = matches!(
                insn,
                Insn::Vavgub64Rnd
                    | Insn::Vavguh64Rnd
                    | Insn::Vavgh64Rnd
                    | Insn::Vavgw64Rnd
                    | Insn::Vavguw64Rnd
                    | Insn::Vnavgh64RndSat
                    | Insn::Vnavgw64RndSat
            );
            let crnd = matches!(
                insn,
                Insn::Vavgh64Crnd
                    | Insn::Vavgw64Crnd
                    | Insn::Vnavgh64CrndSat
                    | Insn::Vnavgw64CrndSat
            );
            let sat = matches!(
                insn,
                Insn::Vnavgh64RndSat
                    | Insn::Vnavgh64CrndSat
                    | Insn::Vnavgw64RndSat
                    | Insn::Vnavgw64CrndSat
            );
            for i in 0..n {
                let (av, bv) = if bits == 32 {
                    (
                        if unsigned {
                            uw64(t, i) as i64
                        } else {
                            sw64(t, i)
                        },
                        if unsigned {
                            uw64(s, i) as i64
                        } else {
                            sw64(s, i)
                        },
                    )
                } else if bits == 16 {
                    (
                        if unsigned {
                            (t >> (16 * i)) as u16 as i64
                        } else {
                            sh64(t, i)
                        },
                        if unsigned {
                            (s >> (16 * i)) as u16 as i64
                        } else {
                            sh64(s, i)
                        },
                    )
                } else {
                    (ub64(t, i) as i64, ub64(s, i) as i64)
                };
                let mut v = if navg { av - bv } else { av + bv };
                v = if crnd {
                    f_crnd(v, 1)
                } else {
                    (v + i64::from(rnd)) >> 1
                };
                let v = if sat {
                    satn(b, v, bits)
                } else {
                    v as u64 & ((1u64 << bits) - 1)
                };
                r |= (v & ((1u64 << bits) - 1)) << (bits * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vmaxub64
        | Insn::Vmaxb64
        | Insn::Vmaxuh64
        | Insn::Vmaxh64
        | Insn::Vmaxw64
        | Insn::Vmaxuw64
        | Insn::Vminub64
        | Insn::Vminb64
        | Insn::Vminuh64
        | Insn::Vminh64
        | Insn::Vminw64
        | Insn::Vminuw64 => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let mut r = 0u64;
            let (n, bits, unsigned, ismax) = match insn {
                Insn::Vmaxub64 => (8, 8, true, true),
                Insn::Vmaxb64 => (8, 8, false, true),
                Insn::Vmaxuh64 => (4, 16, true, true),
                Insn::Vmaxh64 => (4, 16, false, true),
                Insn::Vmaxw64 => (2, 32, false, true),
                Insn::Vmaxuw64 => (2, 32, true, true),
                Insn::Vminub64 => (8, 8, true, false),
                Insn::Vminb64 => (8, 8, false, false),
                Insn::Vminuh64 => (4, 16, true, false),
                Insn::Vminh64 => (4, 16, false, false),
                Insn::Vminw64 => (2, 32, false, false),
                _ => (2, 32, true, false),
            };
            for i in 0..n {
                let (av, bv) = if unsigned {
                    (
                        if bits == 8 {
                            ub64(t, i)
                        } else if bits == 16 {
                            (sh64(t, i) as u16) as u64
                        } else {
                            uw64(t, i)
                        },
                        if bits == 8 {
                            ub64(s, i)
                        } else if bits == 16 {
                            (sh64(s, i) as u16) as u64
                        } else {
                            uw64(s, i)
                        },
                    )
                } else {
                    (
                        if bits == 8 {
                            sb64(t, i) as u64
                        } else if bits == 16 {
                            sh64(t, i) as u64
                        } else {
                            sw64(t, i) as u64
                        },
                        if bits == 8 {
                            sb64(s, i) as u64
                        } else if bits == 16 {
                            sh64(s, i) as u64
                        } else {
                            sw64(s, i) as u64
                        },
                    )
                };
                let v = if unsigned {
                    if ismax { av.max(bv) } else { av.min(bv) }
                } else if ismax {
                    (av as i64).max(bv as i64) as u64
                } else {
                    (av as i64).min(bv as i64) as u64
                };
                r |= (v & ((1u64 << bits) - 1)) << (bits * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        // ---- 整列・交差・複製 ----
        Insn::Vmux => {
            let p = p_get(b, ops[1] as u32);
            let s = r64(b, ops[2] as u32);
            let t = r64(b, ops[3] as u32);
            let mut r = 0u64;
            for i in 0..8 {
                r |= (if p >> i & 1 != 0 {
                    ub64(s, i)
                } else {
                    ub64(t, i)
                }) << (8 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::ValignbI => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let u = ops[3] as u32 & 7;
            let v = (s >> (u * 8)) | (t << ((8 - u) * 8));
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::ValignbP => {
            let s = r64(b, ops[2] as u32);
            let t = r64(b, ops[3] as u32);
            let u = u32::from(p_get(b, ops[1] as u32) & 7);
            let v = (s >> (u * 8)) | (t << ((8 - u) * 8));
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::VsplicebI => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let u = ops[3] as u32 & 7;
            let v = (t << (u * 8)) | (s & if u == 0 { 0 } else { (1u64 << (u * 8)) - 1 });
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::VsplicebP => {
            let s = r64(b, ops[2] as u32);
            let t = r64(b, ops[3] as u32);
            let u = u32::from(p_get(b, ops[1] as u32) & 7);
            let v = (t << (u * 8)) | (s & if u == 0 { 0 } else { (1u64 << (u * 8)) - 1 });
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::Vcnegh => {
            let s = r64(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let mut r = 0u64;
            for i in 0..4 {
                let v = if t >> i & 1 != 0 {
                    satq(-sh64(s, i), 16)
                } else {
                    sh64(s, i) as u64 & 0xffff
                };
                r |= (v & 0xffff) << (16 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vrcnegh => {
            let x = ops[0] as u32;
            let s = r64(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let mut r = r64(b, x);
            for i in 0..4 {
                let v = if t >> i & 1 != 0 {
                    -sh64(s, i)
                } else {
                    sh64(s, i)
                };
                r = r.wrapping_add(v as u64);
            }
            pkt_w64(b, x, r);
        }
        Insn::Interleave => pkt_w64(b, ops[0] as u32, f_interleave(r64(b, ops[1] as u32))),
        Insn::Deinterleave => pkt_w64(b, ops[0] as u32, f_deinterleave(r64(b, ops[1] as u32))),
        Insn::Lfs => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let v = (s >> 1) | (u64::from((s & t).count_ones() & 1) << 63);
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::Vtrunehb => {
            let s = r64(b, ops[1] as u32);
            let r = pack4(ub64(s, 0), ub64(s, 2), ub64(s, 4), ub64(s, 6));
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::Vtrunohb => {
            let s = r64(b, ops[1] as u32);
            let r = pack4(ub64(s, 1), ub64(s, 3), ub64(s, 5), ub64(s, 7));
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::Vtrunewh => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let r = (t & 0xffff)
                | ((t >> 16) & 0xffff_0000_0000)
                | ((s & 0xffff) << 32)
                | ((s >> 16) & 0xffff_0000_0000_0000);
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vtrunowh => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let r = ((t >> 16) & 0xffff)
                | ((t >> 32) & 0xffff_0000)
                | ((s >> 16) & 0xffff_0000_0000)
                | ((s >> 48) & 0xffff) << 48;
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::VtrunehbP => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let lo = pack4(ub64(t, 0), ub64(t, 2), ub64(t, 4), ub64(t, 6));
            let hi = pack4(ub64(s, 0), ub64(s, 2), ub64(s, 4), ub64(s, 6));
            pkt_w64(b, ops[0] as u32, (u64::from(hi) << 32) | u64::from(lo));
        }
        Insn::VtrunohbP => {
            let s = r64(b, ops[1] as u32);
            let t = r64(b, ops[2] as u32);
            let lo = pack4(ub64(t, 1), ub64(t, 3), ub64(t, 5), ub64(t, 7));
            let hi = pack4(ub64(s, 1), ub64(s, 3), ub64(s, 5), ub64(s, 7));
            pkt_w64(b, ops[0] as u32, (u64::from(hi) << 32) | u64::from(lo));
        }
        Insn::Vsplatb => {
            let v = r_get(b, ops[1] as u32) & 0xff;
            pkt_w(b, ops[0] as u32, v * 0x0101_0101);
        }
        Insn::VsplatbP => {
            let v = r_get(b, ops[1] as u32) & 0xff;
            pkt_w64(b, ops[0] as u32, v as u64 * 0x0101_0101_0101_0101);
        }
        Insn::Vsplath => {
            let v = u64::from(r_get(b, ops[1] as u32) & 0xffff);
            pkt_w64(b, ops[0] as u32, v * 0x0001_0001_0001_0001);
        }
        Insn::Vsxtbh => {
            let s = r_get(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..4 {
                r |= ((i64::from((s >> (8 * i)) as u8 as i8) as u64) & 0xffff) << (16 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vsxthw => {
            let s = r_get(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..2 {
                r |= ((i64::from(((s >> (16 * i)) & 0xffff) as u16 as i16) as u64) & 0xffff_ffff)
                    << (32 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vzxtbh => {
            let s = r_get(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..4 {
                r |= (u64::from((s >> (8 * i)) & 0xff)) << (16 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        Insn::Vzxthw => {
            let s = r_get(b, ops[1] as u32);
            let mut r = 0u64;
            for i in 0..2 {
                r |= (u64::from((s >> (16 * i)) & 0xffff)) << (32 * i);
            }
            pkt_w64(b, ops[0] as u32, r);
        }
        _ => unreachable!(),
    }
}
