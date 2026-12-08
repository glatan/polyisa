// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の論理演算・ビット操作・シフトおよびローテート命令である。

use polyisa_mem::Endian;
use polyisa_sem::{Backend, Cmp};

use crate::Insn;

use super::state::{
    R, add_n, and_n, gbr_ref, get_t, k, load_s, or_n, rget, rset, selv, set_t, set_t_cmp, shl_n,
    shr_n, sra_n, store_s,
};

pub(super) fn exec_logic_shift<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    endian: Endian,
) -> Result<(), B::Exit> {
    match insn {
        // ---- 論理 ----
        Insn::And => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.and(x, y);
            rset(b, ops[0], v);
        }
        Insn::AndImm => {
            let x = R(0).get(b);
            let v = and_n(b, x, ops[0] as u32);
            R(0).set(b, v);
        }
        Insn::AndBImm | Insn::OrBImm | Insn::XorBImm | Insn::TstBImm => {
            let g = b.get(gbr_ref());
            let r0 = R(0).get(b);
            let ea = b.add(g, r0);
            let v = load_s(b, ea, 1, false, endian)?;
            let imm = k(b, ops[0]);
            if insn == Insn::TstBImm {
                let x = b.and(v, imm);
                let zz = k(b, 0);
                let c = b.cmp(Cmp::Eq, x, zz);
                set_t_cmp(b, c);
            } else {
                let nv = match insn {
                    Insn::AndBImm => b.and(v, imm),
                    Insn::OrBImm => b.or(v, imm),
                    _ => b.xor(v, imm),
                };
                store_s(b, ea, nv, 1, endian)?;
            }
        }
        Insn::Not => {
            let x = rget(b, ops[1]);
            let v = b.not(x);
            rset(b, ops[0], v);
        }
        Insn::Or => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.or(x, y);
            rset(b, ops[0], v);
        }
        Insn::OrImm => {
            let x = R(0).get(b);
            let v = or_n(b, x, ops[0] as u32);
            R(0).set(b, v);
        }
        Insn::Xor => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.xor(x, y);
            rset(b, ops[0], v);
        }
        Insn::XorImm => {
            let x = R(0).get(b);
            let imm = k(b, ops[0]);
            let v = b.xor(x, imm);
            R(0).set(b, v);
        }
        Insn::TasB => {
            let ea = rget(b, ops[0]);
            let v = load_s(b, ea, 1, false, endian)?;
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Eq, v, zz);
            let nv = or_n(b, v, 0x80);
            store_s(b, ea, nv, 1, endian)?;
            set_t_cmp(b, c);
        }
        Insn::Tst => {
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let v = b.and(x, y);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Eq, v, zz);
            set_t_cmp(b, c);
        }
        Insn::TstImm => {
            let x = R(0).get(b);
            let v = and_n(b, x, ops[0] as u32);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Eq, v, zz);
            set_t_cmp(b, c);
        }
        // ---- ビット命令（レジスタ形式） ----
        // 対象は Rn の LSB 8 ビット（imm3=0-7）。
        // Ref: SPEC-SUPERH-SH2A §6.3.8/§6.3.9/§6.3.4/§6.3.2.
        Insn::BclrReg | Insn::BsetReg | Insn::BstReg | Insn::BldReg => {
            let n = ops[0] as u8;
            let bit = ops[1] as u32;
            let x = R(n).get(b);
            let one = k(b, 1);
            let bc = k(b, u64::from(bit));
            let bmask = b.shl(one, bc);
            match insn {
                Insn::BclrReg => {
                    let inv = b.not(bmask);
                    let v = b.and(x, inv);
                    R(n).set(b, v);
                }
                Insn::BsetReg => {
                    let v = b.or(x, bmask);
                    R(n).set(b, v);
                }
                Insn::BstReg => {
                    // T を対象ビットへ書き込む。T=0 ならクリア、
                    // T=1 ならセット（セットだけでは T=0 の
                    // 書き込みにならない）。
                    let t = get_t(b);
                    let tb = shl_n(b, t, bit);
                    let inv = b.not(bmask);
                    let keep = b.and(x, inv);
                    let v = b.or(keep, tb);
                    R(n).set(b, v);
                }
                _ => {
                    // BLD: T = (Rn >> bit) & 1。
                    let s = shr_n(b, x, bit);
                    let v = and_n(b, s, 1);
                    set_t(b, v);
                }
            }
        }
        // ---- ビット命令（メモリ形式・SH-2A） ----
        // `0011nnnn0iii1001` + 下位語。バイトを読み、T との間で
        // ビットをやり取りする。
        // Ref: SPEC-SUPERH-SH2A §5, §6.3.1-§6.3.10.
        Insn::BclrD12
        | Insn::BsetD12
        | Insn::BstD12
        | Insn::BldD12
        | Insn::BandD12
        | Insn::BorD12
        | Insn::BxorD12
        | Insn::BldnotD12
        | Insn::BandnotD12
        | Insn::BornotD12 => {
            let base = rget(b, ops[0]);
            let ea = add_n(b, base, ops[2] as u32);
            let bit = ops[1] as u32;
            let v = load_s(b, ea, 1, false, endian)?;
            let sv = shr_n(b, v, bit);
            let bsel = and_n(b, sv, 1);
            match insn {
                Insn::BclrD12 => {
                    let one = k(b, 1);
                    let bc = k(b, u64::from(bit));
                    let m = b.shl(one, bc);
                    let inv = b.not(m);
                    let nv = b.and(v, inv);
                    store_s(b, ea, nv, 1, endian)?;
                }
                Insn::BsetD12 => {
                    let one = k(b, 1);
                    let bc = k(b, u64::from(bit));
                    let m = b.shl(one, bc);
                    let nv = b.or(v, m);
                    store_s(b, ea, nv, 1, endian)?;
                }
                Insn::BstD12 => {
                    let t = get_t(b);
                    let m = shl_n(b, t, bit);
                    let keep = and_n(b, v, !(1u32 << bit));
                    let nv = b.or(keep, m);
                    store_s(b, ea, nv, 1, endian)?;
                }
                Insn::BldD12 | Insn::BldnotD12 => {
                    let vv = if insn == Insn::BldD12 {
                        bsel
                    } else {
                        let one = k(b, 1);
                        b.xor(bsel, one)
                    };
                    set_t(b, vv);
                }
                Insn::BandD12 | Insn::BandnotD12 => {
                    let t = get_t(b);
                    let vv = if insn == Insn::BandD12 {
                        bsel
                    } else {
                        let one = k(b, 1);
                        b.xor(bsel, one)
                    };
                    let nv = b.and(t, vv);
                    set_t(b, nv);
                }
                Insn::BorD12 | Insn::BornotD12 => {
                    let t = get_t(b);
                    let vv = if insn == Insn::BorD12 {
                        bsel
                    } else {
                        let one = k(b, 1);
                        b.xor(bsel, one)
                    };
                    let nv = b.or(t, vv);
                    set_t(b, nv);
                }
                _ => {
                    // BXOR: T = T ^ bit。
                    let t = get_t(b);
                    let nv = b.xor(t, bsel);
                    set_t(b, nv);
                }
            }
        }
        // ---- シフト・ローテート ----
        Insn::Shal | Insn::Shll => {
            let x = rget(b, ops[0]);
            let hb = and_n(b, x, 0x8000_0000);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, hb, zz);
            let v = shl_n(b, x, 1);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Shar => {
            let x = rget(b, ops[0]);
            let lb = and_n(b, x, 1);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, lb, zz);
            let v = sra_n(b, x, 1);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Shlr => {
            let x = rget(b, ops[0]);
            let lb = and_n(b, x, 1);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, lb, zz);
            let v = shr_n(b, x, 1);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Shll2 | Insn::Shll8 | Insn::Shll16 => {
            let n = match insn {
                Insn::Shll2 => 2,
                Insn::Shll8 => 8,
                _ => 16,
            };
            let shx = rget(b, ops[0]);
            let v = shl_n(b, shx, n);
            rset(b, ops[0], v);
        }
        Insn::Shlr2 | Insn::Shlr8 | Insn::Shlr16 => {
            let n = match insn {
                Insn::Shlr2 => 2,
                Insn::Shlr8 => 8,
                _ => 16,
            };
            let shx = rget(b, ops[0]);
            let v = shr_n(b, shx, n);
            rset(b, ops[0], v);
        }
        Insn::Rotl => {
            let x = rget(b, ops[0]);
            let hb = and_n(b, x, 0x8000_0000);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, hb, zz);
            let l = shl_n(b, x, 1);
            let h = shr_n(b, x, 31);
            let v = b.or(l, h);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Rotr => {
            let x = rget(b, ops[0]);
            let lb = and_n(b, x, 1);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, lb, zz);
            let r = shr_n(b, x, 1);
            let l = shl_n(b, x, 31);
            let v = b.or(r, l);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Rotcl => {
            let x = rget(b, ops[0]);
            let t = get_t(b);
            let hb = and_n(b, x, 0x8000_0000);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, hb, zz);
            let l = shl_n(b, x, 1);
            let v = b.or(l, t);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Rotcr => {
            let x = rget(b, ops[0]);
            let t = get_t(b);
            let lb = and_n(b, x, 1);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, lb, zz);
            let r = shr_n(b, x, 1);
            let ts = shl_n(b, t, 31);
            let v = b.or(r, ts);
            rset(b, ops[0], v);
            set_t_cmp(b, c);
        }
        Insn::Shad | Insn::Shld => {
            // 動的シフト。Rm の下位 6 ビットを符号付き量として
            // 正なら左、負なら右（shad=算術、shld=論理）。
            // Ref: SPEC-SUPERH-SH3 §7.12.
            let x = rget(b, ops[0]);
            let m = rget(b, ops[1]);
            let cnt = and_n(b, m, 0x1f);
            let nb = and_n(b, m, 0x20);
            let zz = k(b, 0);
            let neg = b.cmp(Cmp::Ne, nb, zz);
            let left = b.shl(x, cnt);
            // 右側: cnt==0 のときシフト量 32 → shad は全符号、
            // shld は 0。
            let isz = b.cmp(Cmp::Eq, cnt, zz);
            let c32 = k(b, 32);
            let csh = b.sub(c32, cnt);
            let shifted = if insn == Insn::Shad {
                b.shr_a(x, csh)
            } else {
                b.shr_l(x, csh)
            };
            let fill = if insn == Insn::Shad {
                sra_n(b, x, 31)
            } else {
                k(b, 0)
            };
            let rz = selv(b, isz, fill, shifted);
            let v = selv(b, neg, rz, left);
            rset(b, ops[0], v);
        }
        _ => unreachable!(),
    }
    Ok(())
}
