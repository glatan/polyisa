// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の分岐・トラップ・制御レジスタ・キャッシュ/同期命令である。

use polyisa_mem::Endian;
use polyisa_sem::{Backend, Cmp, ExceptionKind, StateArray, W32};

use crate::{CpuState, Insn};

use super::state::{
    R, SR_S, TRAP_PRIV, add_n, and_n, atomic_rw, bval, dbr_ref, ea64, fpscr_ref, fpul_ref, gbr_ref,
    get_sr, get_t, if_then_w, jump32, k, load_s, mach_ref, macl_ref, pr_ref, raise, rbank_ref,
    rel_target, rget, rset, selv, set_flag, set_sr, set_t, sext, sgr_ref, shr_n, spc_ref, ssr_ref,
    store_s, sub_n, tbr_ref, vbr_ref,
};

pub(super) fn exec_branch_sys<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    pc: u64,
    endian: Endian,
) -> Result<(), B::Exit> {
    match insn {
        // ---- 分岐（遅延スロットの実行は run_superh 側） ----
        Insn::Bra => {
            let t = rel_target(pc, sext(ops[0], 12));
            let tv = k(b, t);
            jump32(b, tv);
        }
        Insn::Bsr => {
            let t = rel_target(pc, sext(ops[0], 12));
            let pr = k(b, (pc + 4) & 0xffff_ffff);
            b.set(pr_ref(), pr);
            let tv = k(b, t);
            jump32(b, tv);
        }
        Insn::Braf => {
            let base = k(b, (pc + 4) & 0xffff_ffff);
            let off = rget(b, ops[0]);
            let t = b.add(base, off);
            jump32(b, t);
        }
        Insn::Bsrf => {
            let base = k(b, (pc + 4) & 0xffff_ffff);
            b.set(pr_ref(), base);
            let off = rget(b, ops[0]);
            let t = b.add(base, off);
            jump32(b, t);
        }
        Insn::Bf | Insn::Bfs => {
            let t = get_t(b);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Eq, t, zz);
            b.branch(c, rel_target(pc, sext(ops[0], 8)));
        }
        Insn::Bt | Insn::Bts => {
            let t = get_t(b);
            let zz = k(b, 0);
            let c = b.cmp(Cmp::Ne, t, zz);
            b.branch(c, rel_target(pc, sext(ops[0], 8)));
        }
        Insn::Jmp => {
            let t = rget(b, ops[0]);
            jump32(b, t);
        }
        Insn::Jsr => {
            let pr = k(b, (pc + 4) & 0xffff_ffff);
            b.set(pr_ref(), pr);
            let t = rget(b, ops[0]);
            jump32(b, t);
        }
        Insn::Rts => {
            let t = b.get(pr_ref());
            jump32(b, t);
        }
        Insn::Rtsn => {
            let t = b.get(pr_ref());
            jump32(b, t);
        }
        Insn::Rtvn => {
            // RTV/N Rm: PC = PR、R0 = Rm。
            let v = rget(b, ops[0]);
            R(0).set(b, v);
            let t = b.get(pr_ref());
            jump32(b, t);
        }
        Insn::JsrnMem => {
            let pr = k(b, (pc + 2) & 0xffff_ffff);
            b.set(pr_ref(), pr);
            let t = rget(b, ops[0]);
            jump32(b, t);
        }
        Insn::JsrnTbr => {
            // JSR/N @@(disp8,TBR): ターゲットは mem32[TBR+disp*4]。
            let pr = k(b, (pc + 2) & 0xffff_ffff);
            b.set(pr_ref(), pr);
            let tbr = b.get(tbr_ref());
            let ea = add_n(b, tbr, ops[0] as u32 * 4);
            let t = load_s(b, ea, 4, false, endian)?;
            jump32(b, t);
        }
        // ---- トラップ・制御 ----
        Insn::Trapa => {
            return Err(raise::<B>(b, ExceptionKind::Trap, ops[0]));
        }
        Insn::Nop => {}
        Insn::Clrt => {
            let z = k(b, 0);
            set_t(b, z);
        }
        Insn::Sett => {
            let z = k(b, 1);
            set_t(b, z);
        }
        Insn::Clrs => {
            let z = k(b, 0);
            set_flag(b, SR_S, z);
        }
        Insn::Sets => {
            let z = k(b, 1);
            set_flag(b, SR_S, z);
        }
        Insn::Rte | Insn::Sleep | Insn::Ldtlb | Insn::Resbank => {
            return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_PRIV));
        }
        // ---- 制御レジスタ ----
        Insn::StcSr
        | Insn::StcGbr
        | Insn::StcVbr
        | Insn::StcSsr
        | Insn::StcSpc
        | Insn::StcSgr
        | Insn::StcDbr
        | Insn::StcTbr => {
            let v = match insn {
                Insn::StcSr => get_sr(b),
                Insn::StcGbr => b.get(gbr_ref()),
                Insn::StcVbr => b.get(vbr_ref()),
                Insn::StcSsr => b.get(ssr_ref()),
                Insn::StcSpc => b.get(spc_ref()),
                Insn::StcSgr => b.get(sgr_ref()),
                Insn::StcDbr => b.get(dbr_ref()),
                _ => b.get(tbr_ref()),
            };
            rset(b, ops[0], v);
        }
        Insn::StcRbank => {
            let v = b.get(rbank_ref(ops[1] as u8));
            rset(b, ops[0], v);
        }
        Insn::StsMach | Insn::StsMacl | Insn::StsPr | Insn::StsFpscr | Insn::StsFpul => {
            let v = match insn {
                Insn::StsMach => b.get(mach_ref()),
                Insn::StsMacl => b.get(macl_ref()),
                Insn::StsPr => b.get(pr_ref()),
                Insn::StsFpscr => b.get(fpscr_ref()),
                _ => b.get(fpul_ref()),
            };
            rset(b, ops[0], v);
        }
        Insn::LdcSr
        | Insn::LdcGbr
        | Insn::LdcVbr
        | Insn::LdcSsr
        | Insn::LdcSpc
        | Insn::LdcSgr
        | Insn::LdcDbr
        | Insn::LdcTbr => {
            let v = rget(b, ops[0]);
            match insn {
                Insn::LdcSr => set_sr(b, v),
                Insn::LdcGbr => b.set(gbr_ref(), v),
                Insn::LdcVbr => b.set(vbr_ref(), v),
                Insn::LdcSsr => b.set(ssr_ref(), v),
                Insn::LdcSpc => b.set(spc_ref(), v),
                Insn::LdcSgr => b.set(sgr_ref(), v),
                Insn::LdcDbr => b.set(dbr_ref(), v),
                _ => b.set(tbr_ref(), v),
            }
        }
        Insn::LdcRbank => {
            let v = rget(b, ops[0]);
            b.set(rbank_ref(ops[1] as u8), v);
        }
        Insn::LdsMach | Insn::LdsMacl | Insn::LdsPr | Insn::LdsFpscr | Insn::LdsFpul => {
            let v = rget(b, ops[0]);
            match insn {
                Insn::LdsMach => b.set(mach_ref(), v),
                Insn::LdsMacl => b.set(macl_ref(), v),
                Insn::LdsPr => b.set(pr_ref(), v),
                Insn::LdsFpscr => b.set(fpscr_ref(), v),
                _ => b.set(fpul_ref(), v),
            }
        }
        Insn::StcmSr
        | Insn::StcmGbr
        | Insn::StcmVbr
        | Insn::StcmSsr
        | Insn::StcmSpc
        | Insn::StcmSgr
        | Insn::StcmDbr => {
            let v = match insn {
                Insn::StcmSr => get_sr(b),
                Insn::StcmGbr => b.get(gbr_ref()),
                Insn::StcmVbr => b.get(vbr_ref()),
                Insn::StcmSsr => b.get(ssr_ref()),
                Insn::StcmSpc => b.get(spc_ref()),
                Insn::StcmSgr => b.get(sgr_ref()),
                _ => b.get(dbr_ref()),
            };
            let n = ops[0] as u8;
            let ea_src = R(n).get(b);
            let ea = sub_n(b, ea_src, 4);
            R(n).set(b, ea);
            store_s(b, ea, v, 4, endian)?;
        }
        Insn::StcmRbank => {
            let v = b.get(rbank_ref(ops[1] as u8));
            let n = ops[0] as u8;
            let ea_src = R(n).get(b);
            let ea = sub_n(b, ea_src, 4);
            R(n).set(b, ea);
            store_s(b, ea, v, 4, endian)?;
        }
        Insn::StsmMach | Insn::StsmMacl | Insn::StsmPr | Insn::StsmFpscr | Insn::StsmFpul => {
            let v = match insn {
                Insn::StsmMach => b.get(mach_ref()),
                Insn::StsmMacl => b.get(macl_ref()),
                Insn::StsmPr => b.get(pr_ref()),
                Insn::StsmFpscr => b.get(fpscr_ref()),
                _ => b.get(fpul_ref()),
            };
            let n = ops[0] as u8;
            let ea_src = R(n).get(b);
            let ea = sub_n(b, ea_src, 4);
            R(n).set(b, ea);
            store_s(b, ea, v, 4, endian)?;
        }
        Insn::LdcmSr
        | Insn::LdcmGbr
        | Insn::LdcmVbr
        | Insn::LdcmSsr
        | Insn::LdcmSpc
        | Insn::LdcmSgr
        | Insn::LdcmDbr => {
            let m = ops[0] as u8;
            let ea = R(m).get(b);
            let v = load_s(b, ea, 4, true, endian)?;
            let inc = add_n(b, ea, 4);
            R(m).set(b, inc);
            match insn {
                Insn::LdcmSr => set_sr(b, v),
                Insn::LdcmGbr => b.set(gbr_ref(), v),
                Insn::LdcmVbr => b.set(vbr_ref(), v),
                Insn::LdcmSsr => b.set(ssr_ref(), v),
                Insn::LdcmSpc => b.set(spc_ref(), v),
                Insn::LdcmSgr => b.set(sgr_ref(), v),
                _ => b.set(dbr_ref(), v),
            }
        }
        Insn::LdcmRbank => {
            let m = ops[0] as u8;
            let ea = R(m).get(b);
            let v = load_s(b, ea, 4, true, endian)?;
            let inc = add_n(b, ea, 4);
            R(m).set(b, inc);
            b.set(rbank_ref(ops[1] as u8), v);
        }
        Insn::LdsmMach | Insn::LdsmMacl | Insn::LdsmPr | Insn::LdsmFpscr | Insn::LdsmFpul => {
            let m = ops[0] as u8;
            let ea = R(m).get(b);
            let v = load_s(b, ea, 4, true, endian)?;
            let inc = add_n(b, ea, 4);
            R(m).set(b, inc);
            match insn {
                Insn::LdsmMach => b.set(mach_ref(), v),
                Insn::LdsmMacl => b.set(macl_ref(), v),
                Insn::LdsmPr => b.set(pr_ref(), v),
                Insn::LdsmFpscr => b.set(fpscr_ref(), v),
                _ => b.set(fpul_ref(), v),
            }
        }
        // ---- キャッシュ・特権近似 ----
        Insn::Pref
        | Insn::Ocbi
        | Insn::Ocbp
        | Insn::Ocbwb
        | Insn::Icbi
        | Insn::Prefi
        | Insn::Synco => {}
        Insn::Movca => {
            // R0 を (Rn & ~31) に書くキャッシュ行割当。データを
            // 32 バイトアラインで書くだけの近似。
            let x = rget(b, ops[0]);
            let ea = and_n(b, x, !31);
            let v = R(0).get(b);
            store_s(b, ea, v, 4, endian)?;
        }
        Insn::Movli => {
            let ea = rget(b, ops[0]);
            let a = ea64(b, ea);
            let v: B::V<W32> = b.load_reserved(a, atomic_rw(endian))?;
            R(0).set(b, v);
        }
        Insn::Movco => {
            let ea = rget(b, ops[0]);
            let a = ea64(b, ea);
            let v = R(0).get(b);
            let ok = b.store_conditional(a, v, atomic_rw(endian))?;
            let tv = bval(b, ok);
            set_t(b, tv);
        }
        Insn::CasL => {
            // CAS.L Rm,Rn,@R0: *Rn と R0 を比較し、等しければ *Rn=Rm、
            // 異なれば R0=読み値。T=成功か。
            // Ref: SPEC-SUPERH-JCORE.
            let ea = rget(b, ops[0]);
            let a = ea64(b, ea);
            let old: B::V<W32> = b.load(a, atomic_rw(endian))?;
            let expect = R(0).get(b);
            let eq = b.cmp(Cmp::Eq, old, expect);
            let newv = rget(b, ops[1]);
            // 等しければ newv を書き、異なれば R0 に読み値を戻す。
            let r0v = selv(b, eq, expect, old);
            let write = bval(b, eq);
            b.if_then(eq, |b| store_s(b, ea, newv, 4, endian))?;
            R(0).set(b, r0v);
            set_t(b, write);
        }
        Insn::Ldbank | Insn::Stbank => {
            // SH-2A の LDBANK/STBANK。Rm/Rn の「値」がバンクエントリを
            // 指す（bank = Rn[15:7]、entry = Rn[6:2]。entry は
            // R0_BANK–R14_BANK・GBR・MACH・MACL・PR・VTO）で、
            // 転送されるのは R0 の 1 語だけ（メモリアクセスではない）。
            // 本モデルのバンク記憶は `rbank`（bank0 の R0_BANK–
            // R7_BANK 相当）だけなので bank=0 かつ entry<8 のみ意味を
            // 持ち、それ以外のエントリは読めば 0・書き込みは捨てる
            // 近似とする（バンクファイル全体・IBNR/BO/BE・割込の
            // 自動退避はモデルしない）。
            // Ref: SPEC-SUPERH-SH2A §6.3.17/§6.3.35, §7.4.2.
            let a = rget(b, ops[0]);
            let b7 = shr_n(b, a, 7);
            let bank = and_n(b, b7, 0x1ff);
            let e2 = shr_n(b, a, 2);
            let entry = and_n(b, e2, 0x1f);
            let zz = k(b, 0);
            let in_bank = b.cmp(Cmp::Eq, bank, zz);
            let arr = StateArray::<W32>::from_layout(core::mem::offset_of!(CpuState, rbank), 4);
            let r0v = R(0).get(b);
            if insn == Insn::Stbank {
                // STBANK: R0 → エントリ。bank=0 かつ entry<8 のみ書く
                // （entry は実行時値なので if_then で守る）。
                b.if_then(in_bank, |b| {
                    let idx = and_n(b, entry, 7);
                    b.set_indexed(arr, idx, r0v);
                    Ok(())
                })?;
            } else {
                // LDBANK: エントリ → R0（範囲外は 0）。
                let idx = and_n(b, entry, 7);
                let v = if_then_w(b, in_bank, |b| b.get_indexed(arr, idx), |b| k(b, 0));
                R(0).set(b, v);
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}
