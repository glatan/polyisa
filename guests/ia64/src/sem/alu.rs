// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 の整数 ALU・マルチメディア並列演算・シフト/ビット操作命令である。

use polyisa_engine::interp::{InterpBackend, InterpExit};

use crate::Insn;

use super::state::{TRAP_ILL, gr_get, mask, nat_get, nat2, sext, trap, wr_gr};

// ---- 並列要素演算の下ごしらえ ----

/// 要素 e（幅 bits、LSB 側が 0 番）を取り出す。
fn elem(v: u64, bits: u32, e: u32) -> u64 {
    (v >> (e * bits)) & mask(bits)
}

/// 幅 bits の並列写像。各要素に f(x_elem, y_elem) を適用する
/// （結果は要素幅に切る）。
fn pelem(x: u64, y: u64, bits: u32, f: impl Fn(u64, u64) -> u64) -> u64 {
    let mut out = 0u64;
    let mut i = 0u32;
    while i < 64 {
        out |= (f(elem(x, bits, i / bits), elem(y, bits, i / bits)) & mask(bits)) << i;
        i += bits;
    }
    out
}

/// 要素値を符号つきで読む。
fn selem(v: u64, bits: u32, e: u32) -> i64 {
    sext(elem(v, bits, e), bits) as i64
}

/// 幅 bits の符号つき飽和。
fn sat(v: i64, bits: u32) -> u64 {
    let (lo, hi) = (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1);
    v.clamp(lo, hi) as u64 & mask(bits)
}

/// 幅 bits の符号なし飽和。
fn sat_u(v: i64, bits: u32) -> u64 {
    v.clamp(0, mask(bits) as i64) as u64
}

/// pack 用の飽和選択（.uss は符号なし、それ以外は符号つき）。
fn sat_or(v: i64, bits: u32, unsigned: bool) -> u64 {
    if unsigned {
        sat_u(v, bits)
    } else {
        sat(v, bits)
    }
}

/// mix: 幅 bits で x/y の奇数（.l、MSB 側ペア）・偶数（.r、LSB 側ペア）
/// 要素を y→x の順に交互に並べる。
fn pmix(x: u64, y: u64, bits: u32, odd: bool) -> u64 {
    let n = 64 / bits;
    let mut out = 0u64;
    for j in 0..n / 2 {
        let e = 2 * j + u32::from(odd);
        out |= elem(y, bits, e) << (bits * 2 * j);
        out |= elem(x, bits, e) << (bits * (2 * j + 1));
    }
    out
}

/// unpack: x/y の上半分（.h）または下半分（.l）の要素を交互に
/// 並べる。
fn punpack(x: u64, y: u64, bits: u32, hi: bool) -> u64 {
    let n = 64 / bits;
    let base = if hi { n / 2 } else { 0 };
    let mut out = 0u64;
    for j in 0..n / 2 {
        out |= elem(y, bits, base + j) << (bits * 2 * j);
        out |= elem(x, bits, base + j) << (bits * (2 * j + 1));
    }
    out
}

/// czx のスキャン方向のゼロ要素番号。左（MSB 側）から数えるか。
fn czx(v: u64, bits: u32, from_msb: bool) -> u64 {
    let n = 64 / bits;
    for j in 0..n {
        let e = if from_msb { n - 1 - j } else { j };
        if elem(v, bits, e) == 0 {
            return u64::from(j);
        }
    }
    u64::from(n)
}

/// addp4/shladdp4 の上位合成。下位 32 ビットに切り、r3 の
/// {31:30} を {62:61} に移す。
fn addp4_res(tmp: u64, r3: u64) -> u64 {
    (tmp & 0xffff_ffff) | ((r3 >> 30 & 3) << 61)
}

/// 整数 ALU・マルチメディア・ビット/シフト命令を実行する。処理したら `Ok(true)` を返す。
pub(super) fn try_exec_alu(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
) -> Result<bool, InterpExit> {
    match insn {
        // ---- A1: 3 項 ALU・addp4。
        Insn::Add | Insn::Add1 | Insn::Sub | Insn::Sub1 | Insn::Addp4 => {
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let v = match insn {
                Insn::Add => x.wrapping_add(y),
                Insn::Add1 => x.wrapping_add(y).wrapping_add(1),
                Insn::Sub => x.wrapping_sub(y),
                Insn::Sub1 => x.wrapping_sub(y).wrapping_sub(1),
                _ => addp4_res(x.wrapping_add(y), y),
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::And | Insn::Andcm | Insn::Or | Insn::Xor => {
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let v = match insn {
                Insn::And => x & y,
                Insn::Andcm => x & !y,
                Insn::Or => x | y,
                _ => x ^ y,
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // ---- A2: imm8 2 項。
        Insn::SubImm8 | Insn::AndImm8 | Insn::AndcmImm8 | Insn::OrImm8 | Insn::XorImm8 => {
            let x = sext(ops[2], 8);
            let y = gr_get(b, ops[3] as u32);
            let v = match insn {
                Insn::SubImm8 => x.wrapping_sub(y),
                Insn::AndImm8 => x & y,
                Insn::AndcmImm8 => x & !y,
                Insn::OrImm8 => x | y,
                _ => x ^ y,
            };
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[3] as u32));
        }
        // ---- A3/A5: imm14/imm22 加算。
        Insn::Adds | Insn::Addl => {
            let bits = if insn == Insn::Adds { 14 } else { 22 };
            let v = sext(ops[2], bits).wrapping_add(gr_get(b, ops[3] as u32));
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[3] as u32));
        }
        Insn::Addp4I => {
            let y = gr_get(b, ops[3] as u32);
            let v = addp4_res(sext(ops[2], 14).wrapping_add(y), y);
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[3] as u32));
        }
        // ---- A8: shladd / shladdp4。count2a は field+1。
        Insn::Shladd | Insn::Shladdp4 => {
            let x = gr_get(b, ops[2] as u32);
            let y = gr_get(b, ops[4] as u32);
            let t = (x << (ops[3] + 1)).wrapping_add(y);
            let v = if insn == Insn::Shladdp4 {
                addp4_res(t, y)
            } else {
                t
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[4] as u32));
        }
        // ---- A9: multimedia ALU（並列加減算・平均・比較）。
        Insn::Padd1 | Insn::Padd2 | Insn::Padd4 | Insn::Psub1 | Insn::Psub2 | Insn::Psub4 => {
            let (bits, sub) = match insn {
                Insn::Padd1 => (8, false),
                Insn::Padd2 => (16, false),
                Insn::Padd4 => (32, false),
                Insn::Psub1 => (8, true),
                Insn::Psub2 => (16, true),
                _ => (32, true),
            };
            let f: fn(u64, u64) -> u64 = if sub {
                |a, c| a.wrapping_sub(c)
            } else {
                |a, c| a.wrapping_add(c)
            };
            let v = pelem(gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32), bits, f);
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pavg1 | Insn::Pavg2 | Insn::Pavg1Raz | Insn::Pavg2Raz => {
            let (bits, raz) = match insn {
                Insn::Pavg1 => (8, false),
                Insn::Pavg2 => (16, false),
                Insn::Pavg1Raz => (8, true),
                _ => (16, true),
            };
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                bits,
                move |a, c| {
                    if raz {
                        (a + c + 1) >> 1
                    } else {
                        ((a + c) >> 1) | ((a + c) & 1)
                    }
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pavgsub1 | Insn::Pavgsub2 => {
            let bits = if insn == Insn::Pavgsub1 { 8 } else { 16 };
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                bits,
                move |a, c| {
                    // 要素幅+1 ビットの符号つき差を半分にする。
                    let d = a.wrapping_sub(c) & mask(bits + 1);
                    (d >> 1) | (d & 1)
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pcmp1Eq
        | Insn::Pcmp2Eq
        | Insn::Pcmp4Eq
        | Insn::Pcmp1Gt
        | Insn::Pcmp2Gt
        | Insn::Pcmp4Gt => {
            let (bits, gt) = match insn {
                Insn::Pcmp1Eq => (8, false),
                Insn::Pcmp2Eq => (16, false),
                Insn::Pcmp4Eq => (32, false),
                Insn::Pcmp1Gt => (8, true),
                Insn::Pcmp2Gt => (16, true),
                _ => (32, true),
            };
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                bits,
                move |a, c| {
                    let hit = if gt {
                        (sext(a, bits) as i64) > (sext(c, bits) as i64)
                    } else {
                        a == c
                    };
                    if hit { u64::MAX } else { 0 }
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // ---- A11: pshladd2/pshradd2（符号飽和つき。count2b=3 は
        // ReservedQP → 不正命令）。
        Insn::Pshladd2 | Insn::Pshradd2 => {
            if ops[3] == 3 {
                return Err(trap(TRAP_ILL));
            }
            let cnt = (ops[3] + 1) as i64;
            let left = insn == Insn::Pshladd2;
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[4] as u32),
                16,
                move |a, c| {
                    let x = sext(a, 16) as i64;
                    let t = if left {
                        // シフト結果をまず 16 ビット符号つき飽和。
                        sext(sat(x << cnt, 16), 16) as i64
                    } else {
                        x >> cnt
                    };
                    sat(t + sext(c, 16) as i64, 16)
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[4] as u32));
        }
        // ---- I 系: 拡張・桁操作。
        Insn::Zxt1 | Insn::Zxt2 | Insn::Zxt4 | Insn::Sxt1 | Insn::Sxt2 | Insn::Sxt4 => {
            let bits = match insn {
                Insn::Zxt1 | Insn::Sxt1 => 8,
                Insn::Zxt2 | Insn::Sxt2 => 16,
                _ => 32,
            };
            let v = gr_get(b, ops[2] as u32);
            let v = if matches!(insn, Insn::Zxt1 | Insn::Zxt2 | Insn::Zxt4) {
                v & mask(bits)
            } else {
                sext(v, bits)
            };
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        Insn::Czx1L | Insn::Czx2L | Insn::Czx1R | Insn::Czx2R => {
            let (bits, msb) = match insn {
                Insn::Czx1L => (8, true),
                Insn::Czx2L => (16, true),
                Insn::Czx1R => (8, false),
                _ => (16, false),
            };
            let v = czx(gr_get(b, ops[2] as u32), bits, msb);
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        Insn::Clz => {
            let v = gr_get(b, ops[2] as u32);
            wr_gr(
                b,
                ops[1] as u32,
                u64::from(v.leading_zeros()),
                nat_get(b, ops[2] as u32),
            );
        }
        Insn::Popcnt => {
            let v = gr_get(b, ops[2] as u32);
            wr_gr(
                b,
                ops[1] as u32,
                u64::from(v.count_ones()),
                nat_get(b, ops[2] as u32),
            );
        }
        // ---- I3/I4: mux。
        Insn::Mux1 | Insn::Mux2 => {
            let x = gr_get(b, ops[2] as u32);
            let sel = ops[3];
            let v = if insn == Insn::Mux1 {
                // mbtype4 は 5 種類の固定置換を選ぶ（それ以外は予約）。
                // 出力バイト番号は LSB→MSB 順（SDM Table 2-41）。
                const PERMS: [[u32; 8]; 5] = [
                    [0, 0, 0, 0, 0, 0, 0, 0], // 0x0 @brcst
                    [0, 4, 2, 6, 1, 5, 3, 7], // 0x8 @mix
                    [0, 4, 1, 5, 2, 6, 3, 7], // 0x9 @shuf
                    [0, 2, 4, 6, 1, 3, 5, 7], // 0xa @alt
                    [7, 6, 5, 4, 3, 2, 1, 0], // 0xb @rev
                ];
                let p = match sel {
                    0 => &PERMS[0],
                    8 => &PERMS[1],
                    9 => &PERMS[2],
                    0xa => &PERMS[3],
                    0xb => &PERMS[4],
                    _ => return Err(trap(TRAP_ILL)),
                };
                let mut out = 0u64;
                for (i, &e) in p.iter().enumerate() {
                    out |= elem(x, 8, e) << (8 * i as u32);
                }
                out
            } else {
                let mut out = 0u64;
                for i in 0..4u32 {
                    let e = (sel >> (2 * i)) & 3;
                    out |= elem(x, 16, e as u32) << (16 * i);
                }
                out
            };
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        // ---- I1/I2: MM mix/pack/unpack/min/max/psad/mpy。
        Insn::Mix1R | Insn::Mix1L | Insn::Mix2R | Insn::Mix2L | Insn::Mix4R | Insn::Mix4L => {
            let (bits, odd) = match insn {
                Insn::Mix1R => (8, false),
                Insn::Mix1L => (8, true),
                Insn::Mix2R => (16, false),
                Insn::Mix2L => (16, true),
                Insn::Mix4R => (32, false),
                _ => (32, true),
            };
            let v = pmix(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                bits,
                odd,
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pack2Uss | Insn::Pack2Sss | Insn::Pack4Sss => {
            // pack2 は r2/r3 の符号つき 16 ビット要素を 8 ビットに
            // 飽和、pack4 は符号つき 32 ビット要素を 16 ビットに飽和。
            // 下位半分が r3 側、上位半分が r2 側（concat は MSB 先頭）。
            let (sbits, dbits, unsigned) = match insn {
                Insn::Pack2Uss => (16, 8, true),
                Insn::Pack2Sss => (16, 8, false),
                _ => (32, 16, false),
            };
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let n = 64 / (2 * dbits);
            let mut v = 0u64;
            for j in 0..n {
                let lo = sat_or(selem(y, sbits, j), dbits, unsigned);
                let hi = sat_or(selem(x, sbits, j), dbits, unsigned);
                v |= lo << (dbits * j) | hi << (dbits * (j + n));
            }
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Unpack1H
        | Insn::Unpack1L
        | Insn::Unpack2H
        | Insn::Unpack2L
        | Insn::Unpack4H
        | Insn::Unpack4L => {
            let (bits, hi) = match insn {
                Insn::Unpack1H => (8, true),
                Insn::Unpack1L => (8, false),
                Insn::Unpack2H => (16, true),
                Insn::Unpack2L => (16, false),
                Insn::Unpack4H => (32, true),
                _ => (32, false),
            };
            let v = punpack(gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32), bits, hi);
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pmin1U | Insn::Pmax1U | Insn::Pmin2 | Insn::Pmax2 => {
            let (bits, signed, max) = match insn {
                Insn::Pmin1U => (8, false, false),
                Insn::Pmax1U => (8, false, true),
                Insn::Pmin2 => (16, true, false),
                _ => (16, true, true),
            };
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                bits,
                move |a, c| {
                    let take_a = if signed {
                        let (sa, sc) = (sext(a, bits) as i64, sext(c, bits) as i64);
                        if max { sa >= sc } else { sa <= sc }
                    } else if max {
                        a >= c
                    } else {
                        a <= c
                    };
                    if take_a { a } else { c }
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Psad1 => {
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let mut v = 0u64;
            for i in 0..8u32 {
                v += elem(x, 8, i).abs_diff(elem(y, 8, i));
            }
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // pmpy2: 16 ビット要素 2 個の符号つき積を 32 ビットのまま
        // 置く（.r は要素 0/2、.l は要素 1/3）。
        Insn::Pmpy2R | Insn::Pmpy2L => {
            let base = if insn == Insn::Pmpy2R { 0 } else { 1 };
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let lo = selem(x, 16, base) * selem(y, 16, base);
            let hi = selem(x, 16, base + 2) * selem(y, 16, base + 2);
            let v = (lo as u64 & 0xffff_ffff) | ((hi as u64 & 0xffff_ffff) << 32);
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // pmpyshr2: 16 ビット要素 4 個の積の {count+15:count} を
        // 詰める。count2 選択子は {0,7,15,16}。
        Insn::Pmpyshr2 | Insn::Pmpyshr2U => {
            const COUNTS: [u32; 4] = [0, 7, 15, 16];
            let cnt = COUNTS[ops[4] as usize & 3];
            let signed = insn == Insn::Pmpyshr2;
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let mut v = 0u64;
            for i in 0..4u32 {
                let p = if signed {
                    (selem(x, 16, i) * selem(y, 16, i)) as u32
                } else {
                    (elem(x, 16, i) * elem(y, 16, i)) as u32
                };
                v |= u64::from((p >> cnt) & 0xffff) << (16 * i);
            }
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // mpy4/mpyshl4 は Poulson 追加（Rev 2.3 未収録）。
        Insn::Mpy4 | Insn::Mpyshl4 => {
            let v = pelem(
                gr_get(b, ops[2] as u32),
                gr_get(b, ops[3] as u32),
                32,
                |a, c| {
                    let p = a.wrapping_mul(c);
                    if insn == Insn::Mpyshl4 { p & !3 } else { p }
                },
            );
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        // ---- I5-I8: シフト（可変・即値）。
        Insn::Shl => {
            let cnt = gr_get(b, ops[3] as u32);
            let v = if cnt > 63 {
                0
            } else {
                gr_get(b, ops[2] as u32) << cnt
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Shr | Insn::ShrU => {
            let cnt = gr_get(b, ops[2] as u32);
            let x = gr_get(b, ops[3] as u32);
            let v = if insn == Insn::Shr {
                ((x as i64) >> cnt.min(63)) as u64
            } else if cnt > 63 {
                0
            } else {
                x >> cnt
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pshl2 | Insn::Pshl4 => {
            let bits = if insn == Insn::Pshl2 { 16 } else { 32 };
            let cnt = gr_get(b, ops[3] as u32).min(bits.into());
            let v = pelem(gr_get(b, ops[2] as u32), 0, bits, move |a, _| a << cnt);
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pshr2 | Insn::Pshr4 | Insn::Pshr2U | Insn::Pshr4U => {
            let (bits, signed) = match insn {
                Insn::Pshr2 => (16, true),
                Insn::Pshr4 => (32, true),
                Insn::Pshr2U => (16, false),
                _ => (32, false),
            };
            let cnt = gr_get(b, ops[2] as u32).min(bits.into());
            let v = pelem(gr_get(b, ops[3] as u32), 0, bits, move |a, _| {
                if signed {
                    ((sext(a, bits) as i64) >> cnt) as u64
                } else {
                    a >> cnt
                }
            });
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Pshl2I | Insn::Pshl4I => {
            let bits = if insn == Insn::Pshl2I { 16 } else { 32 };
            let cnt = 31 - ops[3];
            let v = pelem(gr_get(b, ops[2] as u32), 0, bits, move |a, _| a << cnt);
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        Insn::Pshr2I | Insn::Pshr4I | Insn::Pshr2UI | Insn::Pshr4UI => {
            let (bits, signed) = match insn {
                Insn::Pshr2I => (16, true),
                Insn::Pshr4I => (32, true),
                Insn::Pshr2UI => (16, false),
                _ => (32, false),
            };
            let cnt = ops[3];
            let v = pelem(gr_get(b, ops[2] as u32), 0, bits, move |a, _| {
                if signed {
                    ((sext(a, bits) as i64) >> cnt) as u64
                } else {
                    a >> cnt
                }
            });
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        // ---- I10-I15: shrp・extr・dep。
        Insn::Shrp => {
            let (x, y) = (gr_get(b, ops[2] as u32), gr_get(b, ops[3] as u32));
            let cnt = ops[4];
            let v = if cnt == 0 {
                y
            } else {
                (y >> cnt) | (x << (64 - cnt))
            };
            wr_gr(b, ops[1] as u32, v, nat2(b, ops[2] as u32, ops[3] as u32));
        }
        Insn::Extr | Insn::ExtrU => {
            let pos = ops[3];
            let len = (ops[4] + 1).min(64 - pos);
            let t = (gr_get(b, ops[2] as u32) >> pos) & mask(len as u32);
            let v = if insn == Insn::Extr {
                sext(t, len as u32)
            } else {
                t
            };
            wr_gr(b, ops[1] as u32, v, nat_get(b, ops[2] as u32));
        }
        Insn::DepZ | Insn::DepZImm => {
            let (src, nat) = if insn == Insn::DepZ {
                (gr_get(b, ops[2] as u32), nat_get(b, ops[2] as u32))
            } else {
                (sext(ops[2], 8), false)
            };
            let pos = 63 - ops[3];
            let len = (ops[4] + 1).min(64 - pos);
            let v = (src & mask(len as u32)) << pos;
            wr_gr(b, ops[1] as u32, v, nat);
        }
        Insn::Dep | Insn::DepImm => {
            let (src, len_f, nat) = if insn == Insn::Dep {
                (
                    gr_get(b, ops[2] as u32),
                    ops[5],
                    nat2(b, ops[2] as u32, ops[3] as u32),
                )
            } else {
                (sext(ops[2], 1), ops[5], nat_get(b, ops[3] as u32))
            };
            let pos = 63 - ops[4];
            let len = (len_f + 1).min(64 - pos);
            let m = mask(len as u32);
            let v = (gr_get(b, ops[3] as u32) & !(m << pos)) | ((src & m) << pos);
            wr_gr(b, ops[1] as u32, v, nat);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
