// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH のデータ転送命令（基本 `mov` 系および SH-2A 拡張転送）である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, W32};

use crate::Insn;

use super::state::{
    R, add_n, and_n, ea64, gbr_ref, get_t, k, load_s, pr_ref, rget, rset, set_t, sext, sext_bits,
    shl_n, shr_n, store_s, sub_n,
};

pub(super) fn exec_mov<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    pc: u64,
    endian: Endian,
) -> Result<(), B::Exit> {
    match insn {
        // ---- 転送 ----
        Insn::MovImm => {
            let v = k(b, sext(ops[1], 8) as u64 & 0xffff_ffff);
            rset(b, ops[0], v);
        }
        Insn::MovReg => {
            let v = rget(b, ops[1]);
            rset(b, ops[0], v);
        }
        Insn::MovWPcl | Insn::MovLPcl => {
            let size = if insn == Insn::MovWPcl { 2 } else { 4 };
            let base = if size == 2 {
                pc.wrapping_add(4)
            } else {
                pc.wrapping_add(4) & !3
            };
            let ea = k(b, base.wrapping_add(ops[1] * u64::from(size)) & 0xffff_ffff);
            let v = load_s(b, ea, size, true, endian)?;
            rset(b, ops[0], v);
        }
        Insn::MovBLd | Insn::MovWLd | Insn::MovLLd => {
            let size = match insn {
                Insn::MovBLd => 1,
                Insn::MovWLd => 2,
                _ => 4,
            };
            let ea = rget(b, ops[1]);
            let v = load_s(b, ea, size, true, endian)?;
            rset(b, ops[0], v);
        }
        Insn::MovBLdp | Insn::MovWLdp | Insn::MovLLdp => {
            let size = match insn {
                Insn::MovBLdp => 1,
                Insn::MovWLdp => 2,
                _ => 4,
            };
            let m = ops[1] as u8;
            let ea = R(m).get(b);
            let v = load_s(b, ea, size, true, endian)?;
            // @Rm+,Rn の事後更新。m==n のときロード結果が優先される
            // （SH の規約）。Ref: SPEC-SUPERH-SH2 §6.2.
            if ops[0] as u8 != m {
                let inc = add_n(b, ea, size);
                R(m).set(b, inc);
            }
            rset(b, ops[0], v);
        }
        Insn::MovBSt | Insn::MovWSt | Insn::MovLSt => {
            let size = match insn {
                Insn::MovBSt => 1,
                Insn::MovWSt => 2,
                _ => 4,
            };
            let ea = rget(b, ops[0]);
            let v = rget(b, ops[1]);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBStp | Insn::MovWStp | Insn::MovLStp => {
            let size = match insn {
                Insn::MovBStp => 1,
                Insn::MovWStp => 2,
                _ => 4,
            };
            let n = ops[0] as u8;
            let ea_src = R(n).get(b);
            let ea = sub_n(b, ea_src, size);
            R(n).set(b, ea);
            let v = rget(b, ops[1]);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBIdxLd | Insn::MovWIdxLd | Insn::MovLIdxLd => {
            let size = match insn {
                Insn::MovBIdxLd => 1,
                Insn::MovWIdxLd => 2,
                _ => 4,
            };
            let base = rget(b, ops[1]);
            let i0 = R(0).get(b);
            let ea = b.add(base, i0);
            let v = load_s(b, ea, size, true, endian)?;
            rset(b, ops[0], v);
        }
        Insn::MovBIdxSt | Insn::MovWIdxSt | Insn::MovLIdxSt => {
            let size = match insn {
                Insn::MovBIdxSt => 1,
                Insn::MovWIdxSt => 2,
                _ => 4,
            };
            let base = rget(b, ops[0]);
            let i0 = R(0).get(b);
            let ea = b.add(base, i0);
            let v = rget(b, ops[1]);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBR0St | Insn::MovWR0St => {
            let size = if insn == Insn::MovBR0St { 1 } else { 2 };
            let base = rget(b, ops[0]);
            let ea = add_n(b, base, ops[1] as u32 * size);
            let v = R(0).get(b);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBR0Ld | Insn::MovWR0Ld => {
            let size = if insn == Insn::MovBR0Ld { 1 } else { 2 };
            let base = rget(b, ops[0]);
            let ea = add_n(b, base, ops[1] as u32 * size);
            let v = load_s(b, ea, size, true, endian)?;
            R(0).set(b, v);
        }
        Insn::MovLStD | Insn::MovLLdD => {
            let base_i = if insn == Insn::MovLStD { 0 } else { 1 };
            let base = rget(b, ops[base_i]);
            let ea = add_n(b, base, ops[2] as u32 * 4);
            if insn == Insn::MovLStD {
                let v = rget(b, ops[1]);
                store_s(b, ea, v, 4, endian)?;
            } else {
                let v = load_s(b, ea, 4, true, endian)?;
                rset(b, ops[0], v);
            }
        }
        Insn::MovBGbrSt | Insn::MovWGbrSt | Insn::MovLGbrSt => {
            let size = match insn {
                Insn::MovBGbrSt => 1,
                Insn::MovWGbrSt => 2,
                _ => 4,
            };
            let g = b.get(gbr_ref());
            let ea = add_n(b, g, ops[0] as u32 * size);
            let v = R(0).get(b);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBGbrLd | Insn::MovWGbrLd | Insn::MovLGbrLd => {
            let size = match insn {
                Insn::MovBGbrLd => 1,
                Insn::MovWGbrLd => 2,
                _ => 4,
            };
            let g = b.get(gbr_ref());
            let ea = add_n(b, g, ops[0] as u32 * size);
            let v = load_s(b, ea, size, true, endian)?;
            R(0).set(b, v);
        }
        Insn::Mova => {
            // R0 = (PC+4)&~3 + imm*4。
            let v = k(
                b,
                (pc.wrapping_add(4) & !3).wrapping_add(ops[0] * 4) & 0xffff_ffff,
            );
            R(0).set(b, v);
        }
        Insn::Movt => {
            let t = get_t(b);
            rset(b, ops[0], t);
        }
        Insn::Movrt => {
            let t = get_t(b);
            let one = k(b, 1);
            let v = b.xor(t, one);
            rset(b, ops[0], v);
        }
        Insn::Nott => {
            let t = get_t(b);
            let one = k(b, 1);
            let v = b.xor(t, one);
            set_t(b, v);
        }
        Insn::SwapB => {
            let x = rget(b, ops[1]);
            let hi = and_n(b, x, 0xffff_0000);
            let lo0 = and_n(b, x, 0xff);
            let lo = shl_n(b, lo0, 8);
            let md0 = and_n(b, x, 0xff00);
            let md = shr_n(b, md0, 8);
            let t1 = b.or(hi, lo);
            let v = b.or(t1, md);
            rset(b, ops[0], v);
        }
        Insn::SwapW => {
            let x = rget(b, ops[1]);
            let lo = shl_n(b, x, 16);
            let hi = shr_n(b, x, 16);
            let v = b.or(lo, hi);
            rset(b, ops[0], v);
        }
        Insn::Xtrct => {
            let m0 = rget(b, ops[1]);
            let n0 = rget(b, ops[0]);
            let lo = shl_n(b, m0, 16);
            let hi = shr_n(b, n0, 16);
            let v = b.or(lo, hi);
            rset(b, ops[0], v);
        }
        Insn::ExtuB | Insn::ExtuW | Insn::ExtsB | Insn::ExtsW => {
            let x = rget(b, ops[1]);
            let bits = if matches!(insn, Insn::ExtuB | Insn::ExtsB) {
                8
            } else {
                16
            };
            let v = if matches!(insn, Insn::ExtuB | Insn::ExtuW) {
                and_n(b, x, if bits == 8 { 0xff } else { 0xffff })
            } else {
                sext_bits(b, x, bits)
            };
            rset(b, ops[0], v);
        }
        // ---- SH-2A の転送追加 ----
        Insn::MovBR0Stp | Insn::MovWR0Stp | Insn::MovLR0Stp => {
            let size = match insn {
                Insn::MovBR0Stp => 1,
                Insn::MovWR0Stp => 2,
                _ => 4,
            };
            let n = ops[0] as u8;
            let ea = R(n).get(b);
            let v = R(0).get(b);
            store_s(b, ea, v, size, endian)?;
            let inc = add_n(b, ea, size);
            R(n).set(b, inc);
        }
        Insn::MovBR0Ldp | Insn::MovWR0Ldp | Insn::MovLR0Ldp => {
            let size = match insn {
                Insn::MovBR0Ldp => 1,
                Insn::MovWR0Ldp => 2,
                _ => 4,
            };
            let m = ops[0] as u8;
            let ea_src = R(m).get(b);
            let ea = sub_n(b, ea_src, size);
            R(m).set(b, ea);
            let v = load_s(b, ea, size, true, endian)?;
            R(0).set(b, v);
        }
        Insn::MovBD12St | Insn::MovWD12St | Insn::MovLD12St => {
            let size = match insn {
                Insn::MovBD12St => 1,
                Insn::MovWD12St => 2,
                _ => 4,
            };
            let base = rget(b, ops[0]);
            let ea = add_n(b, base, ops[2] as u32 * size);
            let v = rget(b, ops[1]);
            store_s(b, ea, v, size, endian)?;
        }
        Insn::MovBD12Ld | Insn::MovWD12Ld | Insn::MovLD12Ld => {
            let size = match insn {
                Insn::MovBD12Ld => 1,
                Insn::MovWD12Ld => 2,
                _ => 4,
            };
            let base = rget(b, ops[1]);
            let ea = add_n(b, base, ops[2] as u32 * size);
            let v = load_s(b, ea, size, true, endian)?;
            rset(b, ops[0], v);
        }
        Insn::MovuBD12 | Insn::MovuWD12 => {
            let size = if insn == Insn::MovuBD12 { 1 } else { 2 };
            let base = rget(b, ops[1]);
            let ea = add_n(b, base, ops[2] as u32 * size);
            let v = load_s(b, ea, size, false, endian)?;
            rset(b, ops[0], v);
        }
        Insn::MovuaL | Insn::MovuaLPost => {
            // MOVUA.L はアライン無しの 32 ビットロード。
            // Ref: SPEC-SUPERH-SH2A §5（MOVUA）.
            let m = ops[0] as u8;
            let ea = R(m).get(b);
            let a = ea64(b, ea);
            let acc = Access {
                endian,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            };
            let v: B::V<W32> = b.load(a, acc)?;
            R(0).set(b, v);
            if insn == Insn::MovuaLPost {
                let inc = add_n(b, ea, 4);
                R(m).set(b, inc);
            }
        }
        Insn::Movi20 => {
            let v = k(b, sext((ops[1] << 16) | ops[2], 20) as u64 & 0xffff_ffff);
            rset(b, ops[0], v);
        }
        Insn::Movi20s => {
            let v = k(
                b,
                (sext((ops[1] << 16) | ops[2], 20) << 8) as u64 & 0xffff_ffff,
            );
            rset(b, ops[0], v);
        }
        Insn::MovmlSt => {
            // for i=m down to 0: R15-=4; mem[R15] = (i==15 ? PR : R[i])。
            // Ref: SPEC-SUPERH-SH2A §6.3.23.
            for i in (0..=ops[0]).rev() {
                let ea_src = R(15).get(b);
                let ea = sub_n(b, ea_src, 4);
                let v = if i == 15 {
                    b.get(pr_ref())
                } else {
                    R(i as u8).get(b)
                };
                store_s(b, ea, v, 4, endian)?;
                R(15).set(b, ea);
            }
        }
        Insn::MovmlLd => {
            // for i=0 to n: (i==15 ? PR : R[i]) = mem[R15]; R15+=4。
            for i in 0..=ops[0] {
                let ea = R(15).get(b);
                let v = load_s(b, ea, 4, true, endian)?;
                if i == 15 {
                    b.set(pr_ref(), v);
                } else {
                    R(i as u8).set(b, v);
                }
                let inc = add_n(b, ea, 4);
                R(15).set(b, inc);
            }
        }
        Insn::MovmuSt => {
            // mem[R15-4] = PR; R15-=4; for i=14 down to m: 同じ。
            let ea_src = R(15).get(b);
            let ea = sub_n(b, ea_src, 4);
            let pr = b.get(pr_ref());
            store_s(b, ea, pr, 4, endian)?;
            R(15).set(b, ea);
            for i in (ops[0]..=14).rev() {
                let ea_src = R(15).get(b);
                let ea = sub_n(b, ea_src, 4);
                let v = R(i as u8).get(b);
                store_s(b, ea, v, 4, endian)?;
                R(15).set(b, ea);
            }
        }
        Insn::MovmuLd => {
            // for i=n to 14: R[i] = mem[R15]; R15+=4; PR = mem[R15]; R15+=4。
            for i in ops[0]..=14 {
                let ea = R(15).get(b);
                let v = load_s(b, ea, 4, true, endian)?;
                R(i as u8).set(b, v);
                let inc = add_n(b, ea, 4);
                R(15).set(b, inc);
            }
            let ea = R(15).get(b);
            let v = load_s(b, ea, 4, true, endian)?;
            b.set(pr_ref(), v);
            let inc = add_n(b, ea, 4);
            R(15).set(b, inc);
        }
        _ => unreachable!(),
    }
    Ok(())
}
