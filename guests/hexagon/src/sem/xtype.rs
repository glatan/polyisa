// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon の XTYPE 64 ビット対演算・シフト・累積・min/max である。

use polyisa_engine::interp::InterpBackend;

use super::state::{
    Ctx, ovf, p_get, pkt_pw, pkt_w, pkt_w64, pval, r_get, r64, sat32, sext, sh, shamt, sx32, ximm,
};
use crate::Insn;

/// 32 ビット asr（shamt>0 は算術右、それ以外は符号拡張しつつ左）。
fn f_asr32(v: u32, sh: i32) -> u32 {
    let x = i64::from(v as i32);
    if sh > 0 {
        (x >> sh.min(63)) as u32
    } else {
        (x << (-sh).min(63)) as u32
    }
}

/// 32 ビット asl（shamt>0 は符号拡張しつつ左、それ以外は算術右）。
fn f_asl32(v: u32, sh: i32) -> u32 {
    f_asr32(v, -sh)
}

/// 32 ビット lsr（shamt>0 は論理右、それ以外は論理左）。
fn f_lsr32(v: u32, sh: i32) -> u32 {
    let x = u64::from(v);
    if sh > 0 {
        (x >> sh.min(63)) as u32
    } else {
        (x << (-sh).min(63)) as u32
    }
}

/// 32 ビット lsl（shamt>0 は論理左、それ以外は論理右）。
fn f_lsl32(v: u32, sh: i32) -> u32 {
    f_lsr32(v, -sh)
}

/// 64 ビット asr（対レジスタ）。
fn f_asr64(v: u64, sh: i32) -> u64 {
    let x = v as i64;
    if sh > 0 {
        (x >> sh.min(63)) as u64
    } else {
        (x << (-sh).min(63)) as u64
    }
}

/// 64 ビット asl（対レジスタ）。
fn f_asl64(v: u64, sh: i32) -> u64 {
    f_asr64(v, -sh)
}

/// 64 ビット lsr（対レジスタ）。
fn f_lsr64(v: u64, sh: i32) -> u64 {
    if sh > 0 {
        v >> sh.min(63)
    } else {
        v << (-sh).min(63)
    }
}

/// 64 ビット lsl（対レジスタ）。
fn f_lsl64(v: u64, sh: i32) -> u64 {
    f_lsr64(v, -sh)
}

/// asr の :rnd（v + 2^(n-1)）>>n の算術シフト。n=0 は v そのまま。
pub(super) fn f_rnd(v: i64, n: u32) -> i64 {
    if n == 0 {
        v
    } else {
        (v + (1i64 << (n - 1))) >> n
    }
}

/// cround 系の half-to-even 丸め。v を n ビット右へ、半端は偶数側。
pub(super) fn f_crnd(v: i64, n: u32) -> i64 {
    if n == 0 {
        return v;
    }
    let r = f_rnd(v, n);
    let mask = (1i64 << n) - 1;
    let dropped = v & mask;
    if dropped == (1i64 << (n - 1)) && r & 1 == 1 {
        r - 1
    } else {
        r
    }
}

pub(super) fn exec_xtype(b: &mut InterpBackend, insn: Insn, ops: &[u64], cx: &Ctx) {
    match insn {
        // ---- HX5: XTYPE 64 ビット対レジスタ演算 ----
        Insn::Add64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32).wrapping_add(r64(b, ops[2] as u32)),
        ),
        Insn::Add64Sat => {
            let v = (r64(b, ops[1] as u32) as i64 as i128) + (r64(b, ops[2] as u32) as i64 as i128);
            let v = if v > i64::MAX as i128 {
                ovf(b);
                i64::MAX as u64
            } else if v < i64::MIN as i128 {
                ovf(b);
                i64::MIN as u64
            } else {
                v as u64
            };
            pkt_w64(b, ops[0] as u32, v);
        }
        Insn::Add64RawLo => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32).wrapping_add(r64(b, ops[2] as u32)) & 0xffff_ffff,
        ),
        Insn::Add64RawHi => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32).wrapping_add(r64(b, ops[2] as u32)) & 0xffff_ffff_0000_0000,
        ),
        Insn::Sub64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[2] as u32).wrapping_sub(r64(b, ops[1] as u32)),
        ),
        Insn::And64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32) & r64(b, ops[2] as u32),
        ),
        Insn::Andn64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[2] as u32) & !r64(b, ops[1] as u32),
        ),
        Insn::Or64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32) | r64(b, ops[2] as u32),
        ),
        Insn::Orn64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[2] as u32) | !r64(b, ops[1] as u32),
        ),
        Insn::Xor64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32) ^ r64(b, ops[2] as u32),
        ),
        Insn::Not64 => pkt_w64(b, ops[0] as u32, !r64(b, ops[1] as u32)),
        Insn::Neg64 => pkt_w64(
            b,
            ops[0] as u32,
            (r64(b, ops[1] as u32) as i64).wrapping_neg() as u64,
        ),
        Insn::Abs64 => {
            let v = r64(b, ops[1] as u32) as i64;
            pkt_w64(b, ops[0] as u32, v.unsigned_abs());
        }
        Insn::Abs => {
            let v = r_get(b, ops[1] as u32) as i32;
            pkt_w(b, ops[0] as u32, v.unsigned_abs());
        }
        Insn::AbsSat | Insn::NegSat => {
            let v = r_get(b, ops[1] as u32) as i32;
            let v = if v == i32::MIN {
                ovf(b);
                i32::MAX
            } else if insn == Insn::AbsSat {
                v.abs()
            } else {
                -v
            };
            pkt_w(b, ops[0] as u32, v as u32);
        }
        Insn::Sxtw => pkt_w64(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) as i32 as i64 as u64,
        ),
        Insn::Modwrap => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            let v = if (s as i32) < 0 {
                s.wrapping_add(t)
            } else if s >= t {
                s - t
            } else {
                s
            };
            pkt_w(b, ops[0] as u32, v);
        }
        // ---- キャリー付き加減算 ----
        Insn::AddCarry | Insn::SubCarry => {
            let p = ops[1] as u32;
            let s = r64(b, ops[2] as u32);
            let t = r64(b, ops[3] as u32);
            let c = u64::from(p_get(b, p) & 1);
            let (v, carry) = if insn == Insn::AddCarry {
                let (v, c1) = s.overflowing_add(t);
                let (v, c2) = v.overflowing_add(c);
                (v, c1 | c2)
            } else {
                let t = !t;
                let (v, c1) = s.overflowing_add(t);
                let (v, c2) = v.overflowing_add(c);
                (v, c1 | c2)
            };
            pkt_w64(b, ops[0] as u32, v);
            pkt_pw(b, p, pval(carry));
        }
        // ---- min/max ----
        Insn::Max => pkt_w(
            b,
            ops[0] as u32,
            (r_get(b, ops[1] as u32) as i32).max(r_get(b, ops[2] as u32) as i32) as u32,
        ),
        Insn::Maxu => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).max(r_get(b, ops[2] as u32)),
        ),
        Insn::Min => pkt_w(
            b,
            ops[0] as u32,
            (r_get(b, ops[2] as u32) as i32).min(r_get(b, ops[1] as u32) as i32) as u32,
        ),
        Insn::Minu => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32).min(r_get(b, ops[1] as u32)),
        ),
        Insn::Max64 => pkt_w64(
            b,
            ops[0] as u32,
            (r64(b, ops[1] as u32) as i64).max(r64(b, ops[2] as u32) as i64) as u64,
        ),
        Insn::Maxu64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32).max(r64(b, ops[2] as u32)),
        ),
        Insn::Min64 => pkt_w64(
            b,
            ops[0] as u32,
            (r64(b, ops[2] as u32) as i64).min(r64(b, ops[1] as u32) as i64) as u64,
        ),
        Insn::Minu64 => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[2] as u32).min(r64(b, ops[1] as u32)),
        ),
        // ---- 64 ビット比較 ----
        Insn::Cmp64Eq => pkt_pw(
            b,
            ops[0] as u32,
            pval(r64(b, ops[1] as u32) == r64(b, ops[2] as u32)),
        ),
        Insn::Cmp64Gt => pkt_pw(
            b,
            ops[0] as u32,
            pval((r64(b, ops[1] as u32) as i64) > (r64(b, ops[2] as u32) as i64)),
        ),
        Insn::Cmp64Gtu => pkt_pw(
            b,
            ops[0] as u32,
            pval(r64(b, ops[1] as u32) > r64(b, ops[2] as u32)),
        ),
        // ---- 半語加減算 ----
        Insn::AddLl
        | Insn::AddLh
        | Insn::AddLlSat
        | Insn::AddLhSat
        | Insn::AddLlS16
        | Insn::AddLhS16
        | Insn::AddHlS16
        | Insn::AddHhS16
        | Insn::AddLlSatS16
        | Insn::AddLhSatS16
        | Insn::AddHlSatS16
        | Insn::AddHhSatS16
        | Insn::SubLl
        | Insn::SubLh
        | Insn::SubLlSat
        | Insn::SubLhSat
        | Insn::SubLlS16
        | Insn::SubLhS16
        | Insn::SubHlS16
        | Insn::SubHhS16
        | Insn::SubLlSatS16
        | Insn::SubLhSatS16
        | Insn::SubHlSatS16
        | Insn::SubHhSatS16 => {
            let s = r_get(b, ops[1] as u32);
            let t = r_get(b, ops[2] as u32);
            // 半語選択: {t_half, s_half, shift16, sat}。s の H 選択は
            // *_lh/_hh 系のみ（t は L の _l_ 系と H の _h_ 系）。
            let (th, sh_, s16, is_sat, is_sub) = match insn {
                Insn::AddLl | Insn::AddLlSat | Insn::AddLlS16 | Insn::AddLlSatS16 => (
                    0,
                    0,
                    insn != Insn::AddLl && insn != Insn::AddLlSat,
                    insn != Insn::AddLl && insn != Insn::AddLlS16,
                    false,
                ),
                Insn::AddLh | Insn::AddLhSat | Insn::AddLhS16 | Insn::AddLhSatS16 => (
                    0,
                    1,
                    insn != Insn::AddLh && insn != Insn::AddLhSat,
                    insn != Insn::AddLh && insn != Insn::AddLhS16,
                    false,
                ),
                Insn::AddHlS16 => (1, 0, true, false, false),
                Insn::AddHhS16 => (1, 1, true, false, false),
                Insn::AddHlSatS16 => (1, 0, true, true, false),
                Insn::AddHhSatS16 => (1, 1, true, true, false),
                Insn::SubLl | Insn::SubLlSat | Insn::SubLlS16 | Insn::SubLlSatS16 => (
                    0,
                    0,
                    insn != Insn::SubLl && insn != Insn::SubLlSat,
                    insn != Insn::SubLl && insn != Insn::SubLlS16,
                    true,
                ),
                Insn::SubLh | Insn::SubLhSat | Insn::SubLhS16 | Insn::SubLhSatS16 => (
                    0,
                    1,
                    insn != Insn::SubLh && insn != Insn::SubLhSat,
                    insn != Insn::SubLh && insn != Insn::SubLhS16,
                    true,
                ),
                Insn::SubHlS16 => (1, 0, true, false, true),
                Insn::SubHhS16 => (1, 1, true, false, true),
                Insn::SubHlSatS16 => (1, 0, true, true, true),
                _ => (1, 1, true, true, true),
            };
            let a = sh(t, th);
            let b_ = sh(s, sh_);
            let v = if is_sub { a - b_ } else { a + b_ };
            let v = if is_sat {
                let c = v.clamp(-0x8000, 0x7fff);
                if c != v {
                    ovf(b);
                }
                c
            } else {
                v
            };
            let v = if s16 { (v as u32) << 16 } else { v as u32 };
            let v = if !s16 {
                sext(u64::from(v & 0xffff), 16)
            } else {
                v
            };
            pkt_w(b, ops[0] as u32, v);
        }
        // ---- シフト（即値形）----
        Insn::AsrI => pkt_w(
            b,
            ops[0] as u32,
            f_asr32(r_get(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::LsrI => pkt_w(
            b,
            ops[0] as u32,
            f_lsr32(r_get(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::AslI => pkt_w(
            b,
            ops[0] as u32,
            f_asl32(r_get(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::AslISat => {
            let v = sx32(r_get(b, ops[1] as u32)) << (ops[2] as u32);
            let v = sat32(b, v);
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::RolI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32).rotate_left(ops[2] as u32),
        ),
        Insn::AsrIRnd => {
            let v = f_rnd(sx32(r_get(b, ops[1] as u32)), ops[2] as u32);
            pkt_w(b, ops[0] as u32, v as u32);
        }
        Insn::Asr64I => pkt_w64(
            b,
            ops[0] as u32,
            f_asr64(r64(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::Lsr64I => pkt_w64(
            b,
            ops[0] as u32,
            f_lsr64(r64(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::Asl64I => pkt_w64(
            b,
            ops[0] as u32,
            f_asl64(r64(b, ops[1] as u32), ops[2] as u32 as i32),
        ),
        Insn::Rol64I => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[1] as u32).rotate_left(ops[2] as u32),
        ),
        // ベクトル即値シフト。w 形は各 32 ビット要素、
        // h 形は各 16 ビット要素を imm だけ独立にシフト。
        Insn::VasrwI | Insn::VlsrwI | Insn::VaslwI => {
            let ss = r64(b, ops[1] as u32);
            let sh = ops[2] as u32 & 31;
            let lo = (ss & 0xffff_ffff) as u32;
            let hi = (ss >> 32) as u32;
            let f: fn(u32, u32) -> u32 = match insn {
                Insn::VasrwI => |v, s| ((v as i32) >> s.min(31)) as u32,
                Insn::VlsrwI => |v, s| v >> s,
                Insn::VaslwI => |v, s| v.wrapping_shl(s),
                _ => unreachable!(),
            };
            pkt_w64(
                b,
                ops[0] as u32,
                u64::from(f(hi, sh)) << 32 | u64::from(f(lo, sh)),
            );
        }
        Insn::VasrhI | Insn::VlsrhI | Insn::VaslhI => {
            let ss = r64(b, ops[1] as u32);
            let sh = ops[2] as u32 & 15;
            let f: fn(u16, u32) -> u16 = match insn {
                Insn::VasrhI => |v, s| ((v as i16) >> s.min(15)) as u16,
                Insn::VlsrhI => |v, s| v >> s,
                Insn::VaslhI => |v, s| v.wrapping_shl(s),
                _ => unreachable!(),
            };
            let mut out = 0u64;
            for i in 0..4 {
                out |= u64::from(f((ss >> (i * 16)) as u16, sh)) << (i * 16);
            }
            pkt_w64(b, ops[0] as u32, out);
        }
        Insn::Asr64IRnd => {
            let v = f_rnd(r64(b, ops[1] as u32) as i64, ops[2] as u32);
            pkt_w64(b, ops[0] as u32, v as u64);
        }
        // ---- シフト（レジスタ形）----
        Insn::AsrRr => pkt_w(
            b,
            ops[0] as u32,
            f_asr32(r_get(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::AslRr => pkt_w(
            b,
            ops[0] as u32,
            f_asl32(r_get(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::LsrRr => pkt_w(
            b,
            ops[0] as u32,
            f_lsr32(r_get(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::LslRr => pkt_w(
            b,
            ops[0] as u32,
            f_lsl32(r_get(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::AslRrSat | Insn::AsrRrSat => {
            let v = r_get(b, ops[1] as u32);
            let sh = shamt(r_get(b, ops[2] as u32));
            let r = if insn == Insn::AslRrSat {
                if sh > 0 {
                    sat32(b, sx32(v) << sh)
                } else {
                    f_asl32(v, sh)
                }
            } else if sh > 0 {
                f_asr32(v, sh)
            } else {
                sat32(b, sx32(v) << (-sh))
            };
            pkt_w(b, ops[0] as u32, r);
        }
        Insn::Asr64Rr => pkt_w64(
            b,
            ops[0] as u32,
            f_asr64(r64(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::Asl64Rr => pkt_w64(
            b,
            ops[0] as u32,
            f_asl64(r64(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::Lsr64Rr => pkt_w64(
            b,
            ops[0] as u32,
            f_lsr64(r64(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        Insn::Lsl64Rr => pkt_w64(
            b,
            ops[0] as u32,
            f_lsl64(r64(b, ops[1] as u32), shamt(r_get(b, ops[2] as u32))),
        ),
        // ---- ベクトルシフト（ワード/ハーフ要素、レジスタシフト量）----
        // vlslw/vlsrw/vasrw: 各 32 ビット要素を Rt[4:0] だけ独立に
        // シフト。vlslh/vlsrh/vasrh: 各 16 ビット要素を Rt[3:0] だけ。
        // vasl* は算術左シフト（飽和あり、HX11 実機値照合は未検証で
        // 飽和は行わず単純シフトとする）。
        Insn::Vasrw | Insn::Vlsrw | Insn::Vaslw | Insn::Vlslw => {
            let ss = r64(b, ops[1] as u32);
            let sh = r_get(b, ops[2] as u32) & 31;
            let lo = (ss & 0xffff_ffff) as u32;
            let hi = (ss >> 32) as u32;
            let f: fn(u32, u32) -> u32 = match insn {
                Insn::Vasrw => |v, s| ((v as i32) >> s.min(31)) as u32,
                Insn::Vlsrw => |v, s| v >> s,
                Insn::Vaslw | Insn::Vlslw => |v, s| v.wrapping_shl(s),
                _ => unreachable!(),
            };
            pkt_w64(
                b,
                ops[0] as u32,
                u64::from(f(hi, sh)) << 32 | u64::from(f(lo, sh)),
            );
        }
        Insn::Vasrh | Insn::Vlsrh | Insn::Vaslh | Insn::Vlslh => {
            let ss = r64(b, ops[1] as u32);
            let sh = r_get(b, ops[2] as u32) & 15;
            let f: fn(u16, u32) -> u16 = match insn {
                Insn::Vasrh => |v, s| ((v as i16) >> s.min(15)) as u16,
                Insn::Vlsrh => |v, s| v >> s,
                Insn::Vaslh | Insn::Vlslh => |v, s| v.wrapping_shl(s),
                _ => unreachable!(),
            };
            let mut out = 0u64;
            for i in 0..4 {
                out |= u64::from(f((ss >> (i * 16)) as u16, sh)) << (i * 16);
            }
            pkt_w64(b, ops[0] as u32, out);
        }
        Insn::LslIr => {
            // s は 32 ビット値として zxt してから論理シフトする。
            let s = u64::from(sext(ops[1], 6));
            let sh = shamt(r_get(b, ops[2] as u32));
            let v = if sh > 0 {
                (s << sh.min(63)) as u32
            } else {
                (s >> (-sh).min(63)) as u32
            };
            pkt_w(b, ops[0] as u32, v);
        }
        Insn::Addasl => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[2] as u32)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_shl(ops[3] as u32)),
        ),
        // ---- シフト累積（32/64、即値/レジスタ）----
        Insn::AddAsrI
        | Insn::AddLsrI
        | Insn::AddAslI
        | Insn::AddRolI
        | Insn::SubAsrI
        | Insn::SubLsrI
        | Insn::SubAslI
        | Insn::SubRolI
        | Insn::AndAsrI
        | Insn::AndLsrI
        | Insn::AndAslI
        | Insn::AndRolI
        | Insn::OrAsrI
        | Insn::OrLsrI
        | Insn::OrAslI
        | Insn::OrRolI
        | Insn::XorLsrI
        | Insn::XorAslI
        | Insn::XorRolI => {
            let x = ops[0] as u32;
            let s = r_get(b, ops[1] as u32);
            let n = ops[2] as u32 as i32;
            let v = match insn {
                Insn::AddAsrI | Insn::SubAsrI | Insn::AndAsrI | Insn::OrAsrI => f_asr32(s, n),
                Insn::AddLsrI | Insn::SubLsrI | Insn::AndLsrI | Insn::OrLsrI | Insn::XorLsrI => {
                    f_lsr32(s, n)
                }
                Insn::AddAslI | Insn::SubAslI | Insn::AndAslI | Insn::OrAslI | Insn::XorAslI => {
                    f_asl32(s, n)
                }
                _ => s.rotate_left(n as u32),
            };
            let old = r_get(b, x);
            let r = match insn {
                Insn::AddAsrI | Insn::AddLsrI | Insn::AddAslI | Insn::AddRolI => {
                    old.wrapping_add(v)
                }
                Insn::SubAsrI | Insn::SubLsrI | Insn::SubAslI | Insn::SubRolI => {
                    old.wrapping_sub(v)
                }
                Insn::AndAsrI | Insn::AndLsrI | Insn::AndAslI | Insn::AndRolI => old & v,
                Insn::OrAsrI | Insn::OrLsrI | Insn::OrAslI | Insn::OrRolI => old | v,
                _ => old ^ v,
            };
            pkt_w(b, x, r);
        }
        Insn::Add64AsrI
        | Insn::Add64LsrI
        | Insn::Add64AslI
        | Insn::Add64RolI
        | Insn::Sub64AsrI
        | Insn::Sub64LsrI
        | Insn::Sub64AslI
        | Insn::Sub64RolI
        | Insn::And64AsrI
        | Insn::And64LsrI
        | Insn::And64AslI
        | Insn::And64RolI
        | Insn::Or64AsrI
        | Insn::Or64LsrI
        | Insn::Or64AslI
        | Insn::Or64RolI
        | Insn::Xor64LsrI
        | Insn::Xor64AslI
        | Insn::Xor64RolI => {
            let x = ops[0] as u32;
            let s = r64(b, ops[1] as u32);
            let n = ops[2] as u32 as i32;
            let v = match insn {
                Insn::Add64AsrI | Insn::Sub64AsrI | Insn::And64AsrI | Insn::Or64AsrI => {
                    f_asr64(s, n)
                }
                Insn::Add64LsrI
                | Insn::Sub64LsrI
                | Insn::And64LsrI
                | Insn::Or64LsrI
                | Insn::Xor64LsrI => f_lsr64(s, n),
                Insn::Add64AslI
                | Insn::Sub64AslI
                | Insn::And64AslI
                | Insn::Or64AslI
                | Insn::Xor64AslI => f_asl64(s, n),
                _ => s.rotate_left(n as u32),
            };
            let old = r64(b, x);
            let r = match insn {
                Insn::Add64AsrI | Insn::Add64LsrI | Insn::Add64AslI | Insn::Add64RolI => {
                    old.wrapping_add(v)
                }
                Insn::Sub64AsrI | Insn::Sub64LsrI | Insn::Sub64AslI | Insn::Sub64RolI => {
                    old.wrapping_sub(v)
                }
                Insn::And64AsrI | Insn::And64LsrI | Insn::And64AslI | Insn::And64RolI => old & v,
                Insn::Or64AsrI | Insn::Or64LsrI | Insn::Or64AslI | Insn::Or64RolI => old | v,
                _ => old ^ v,
            };
            pkt_w64(b, x, r);
        }
        Insn::AddAsr
        | Insn::AddLsr
        | Insn::AddAsl
        | Insn::AddLsl
        | Insn::SubAsr
        | Insn::SubLsr
        | Insn::SubAsl
        | Insn::SubLsl
        | Insn::OrAsr
        | Insn::OrLsr
        | Insn::OrAsl
        | Insn::OrLsl
        | Insn::AndAsr
        | Insn::AndLsr
        | Insn::AndAsl
        | Insn::AndRol => {
            let x = ops[0] as u32;
            let s = r_get(b, ops[1] as u32);
            let sh = shamt(r_get(b, ops[2] as u32));
            let v = match insn {
                Insn::AddAsr | Insn::SubAsr | Insn::OrAsr | Insn::AndAsr => f_asr32(s, sh),
                Insn::AddLsr | Insn::SubLsr | Insn::OrLsr | Insn::AndLsr => f_lsr32(s, sh),
                Insn::AddAsl | Insn::SubAsl | Insn::OrAsl | Insn::AndAsl => f_asl32(s, sh),
                Insn::AndRol => s.rotate_left((sh & 31) as u32),
                _ => f_lsl32(s, sh),
            };
            let old = r_get(b, x);
            let r = if matches!(
                insn,
                Insn::AddAsr | Insn::AddLsr | Insn::AddAsl | Insn::AddLsl
            ) {
                old.wrapping_add(v)
            } else if matches!(
                insn,
                Insn::SubAsr | Insn::SubLsr | Insn::SubAsl | Insn::SubLsl
            ) {
                old.wrapping_sub(v)
            } else if matches!(
                insn,
                Insn::AndAsr | Insn::AndLsr | Insn::AndAsl | Insn::AndRol
            ) {
                old & v
            } else {
                old | v
            };
            pkt_w(b, x, r);
        }
        Insn::Add64Asr
        | Insn::Add64Lsr
        | Insn::Add64Asl
        | Insn::Add64Lsl
        | Insn::Sub64Asr
        | Insn::Sub64Lsr
        | Insn::Sub64Asl
        | Insn::Sub64Lsl
        | Insn::Or64Asr
        | Insn::Or64Lsr
        | Insn::Or64Asl
        | Insn::Or64Lsl => {
            let x = ops[0] as u32;
            let s = r64(b, ops[1] as u32);
            let sh = shamt(r_get(b, ops[2] as u32));
            let v = match insn {
                Insn::Add64Asr | Insn::Sub64Asr | Insn::Or64Asr => f_asr64(s, sh),
                Insn::Add64Lsr | Insn::Sub64Lsr | Insn::Or64Lsr => f_lsr64(s, sh),
                Insn::Add64Asl | Insn::Sub64Asl | Insn::Or64Asl => f_asl64(s, sh),
                _ => f_lsl64(s, sh),
            };
            let old = r64(b, x);
            let r = if matches!(
                insn,
                Insn::Add64Asr | Insn::Add64Lsr | Insn::Add64Asl | Insn::Add64Lsl
            ) {
                old.wrapping_add(v)
            } else if matches!(
                insn,
                Insn::Sub64Asr | Insn::Sub64Lsr | Insn::Sub64Asl | Insn::Sub64Lsl
            ) {
                old.wrapping_sub(v)
            } else {
                old | v
            };
            pkt_w64(b, x, r);
        }
        // ---- 加減算・論理の累積 ----
        Insn::AddAcc => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32))),
        ),
        Insn::SubAcc => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_sub(r_get(b, ops[1] as u32).wrapping_add(r_get(b, ops[2] as u32))),
        ),
        Insn::AddsubAcc => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_add(r_get(b, ops[2] as u32).wrapping_sub(r_get(b, ops[1] as u32))),
        ),
        Insn::AddAccI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_add(r_get(b, ops[1] as u32).wrapping_add(ximm(cx.ext, ops[2], 0, 8))),
        ),
        Insn::SubAccI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32)
                .wrapping_sub(r_get(b, ops[1] as u32).wrapping_add(ximm(cx.ext, ops[2], 0, 8))),
        ),
        Insn::AndAnd => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) & (r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32)),
        ),
        Insn::AndAndn => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) & (r_get(b, ops[1] as u32) & !r_get(b, ops[2] as u32)),
        ),
        Insn::AndOr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) & (r_get(b, ops[1] as u32) | r_get(b, ops[2] as u32)),
        ),
        Insn::AndXor => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) & (r_get(b, ops[1] as u32) ^ r_get(b, ops[2] as u32)),
        ),
        Insn::OrAnd => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32)),
        ),
        Insn::OrAndn => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) & !r_get(b, ops[2] as u32)),
        ),
        Insn::OrOr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) | r_get(b, ops[2] as u32)),
        ),
        Insn::OrXor => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) ^ r_get(b, ops[2] as u32)),
        ),
        Insn::XorAnd => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) ^ (r_get(b, ops[1] as u32) & r_get(b, ops[2] as u32)),
        ),
        Insn::XorOr => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) ^ (r_get(b, ops[1] as u32) | r_get(b, ops[2] as u32)),
        ),
        Insn::XorXor => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) ^ (r_get(b, ops[1] as u32) ^ r_get(b, ops[2] as u32)),
        ),
        Insn::XorAndn => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) ^ (r_get(b, ops[1] as u32) & !r_get(b, ops[2] as u32)),
        ),
        Insn::Xor64Xor => pkt_w64(
            b,
            ops[0] as u32,
            r64(b, ops[0] as u32) ^ (r64(b, ops[1] as u32) ^ r64(b, ops[2] as u32)),
        ),
        Insn::OrAndI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) & ximm(cx.ext, ops[2], 0, 10)),
        ),
        Insn::OrOrI => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[0] as u32) | (r_get(b, ops[1] as u32) | ximm(cx.ext, ops[2], 0, 10)),
        ),
        Insn::OrAc => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32) | (r_get(b, ops[0] as u32) & ximm(cx.ext, ops[2], 0, 10)),
        ),
        // ---- 3 入力加算 ----
        Insn::Add3 => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32)
                .wrapping_add(r_get(b, ops[2] as u32))
                .wrapping_add(ximm(cx.ext, ops[3], 0, 6)),
        ),
        Insn::Sub3 => pkt_w(
            b,
            ops[0] as u32,
            r_get(b, ops[1] as u32)
                .wrapping_sub(r_get(b, ops[2] as u32))
                .wrapping_add(ximm(cx.ext, ops[3], 0, 6)),
        ),
        // ---- 複合シフト即値形（Rx = op(#u8,{asl,lsr}(Rx,#U5))）----
        Insn::CaddAsl
        | Insn::CsubAsl
        | Insn::CandAsl
        | Insn::CorAsl
        | Insn::CaddLsr
        | Insn::CsubLsr
        | Insn::CandLsr
        | Insn::CorLsr => {
            let x = ops[0] as u32;
            let n = ops[1] as u32;
            let v = if matches!(
                insn,
                Insn::CaddAsl | Insn::CsubAsl | Insn::CandAsl | Insn::CorAsl
            ) {
                r_get(b, x).wrapping_shl(n)
            } else {
                r_get(b, x).wrapping_shr(n)
            };
            let imm = ops[2] as u32;
            let r = match insn {
                Insn::CaddAsl | Insn::CaddLsr => imm.wrapping_add(v),
                Insn::CsubAsl | Insn::CsubLsr => imm.wrapping_sub(v),
                Insn::CandAsl | Insn::CandLsr => imm & v,
                _ => imm | v,
            };
            pkt_w(b, x, r);
        }
        Insn::Addpc => pkt_w(
            b,
            ops[0] as u32,
            cx.pc.wrapping_add(ximm(cx.ext, ops[1], 0, 6)),
        ),
        _ => unreachable!(),
    }
}
