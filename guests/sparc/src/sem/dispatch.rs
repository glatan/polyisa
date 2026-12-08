// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC 命令デコード結果から各意味論関数への振り分けである。

use polyisa_sem::{Backend, Cmp, F32, F64, Flow};

use super::super::Insn;
use super::alu::{
    Sh, add, addcc, addx, addxcc, and, andcc, andn, andncc, mulscc, mulx, or, orcc, orn, orncc,
    popc, sdiv, sdivcc, sdivx, sethi, shiftx_common, sll, smul, smulcc, sra, srl, sub, subcc, subx,
    subxcc, udiv, udivcc, udivx, umul, umulcc, xnor, xnorcc, xor, xorcc,
};
use super::control::{
    asi_priv_check, bicc, bpcc, bpr, call, fbfcc, fbpfcc, jmpl, movcc, movfcc, movr, nop,
    privileged, rdasi, rdccr, rdfprs, rdgsr, rdpc, rdy, restore, ret, save, ticc, unimp, wrasi,
    wrccr, wrfprs, wrgsr, wry,
};
use super::fp::{
    Fp3, f2f_common, f2i_common, fcmp_common, fmovcc_common, fmovd, fmovfcc_common, fmovr_common,
    fmovs, fp3, fsgn, fsmuld, fsqrt, i2f_common, lddf, ldf, ldfsr, stdf, stf, stfsr,
};
use super::mem::{
    asi_access, cas_common, fasi_access, ld, ldd, ldsb, ldsh, ldstub, ldsw, ldub, lduh, ldx, st,
    stb, std, sth, stx, swap,
};
use super::state::{Gpr, Src2, asi_ref, const_w64, sext, sext13};
use super::vis::{
    VLog, alignaddr, array, bmask, bshuffle, edge, faligndata, fexpand, fmul8sux16, fmul8x16,
    fmul8x16a, fmuld8x16, fpack16, fpack32, fpackfix, fpcmp, fpmerge, pdist, vconst, vlogic,
    vparith, vunary1, vunary2,
};

/// デコードした命令の意味論。実行ループは `extract_ops` で得た
/// オペランド値を `exec` が語から取り出し、個別の意味論に振る。
/// `pc` は命令自身の pc（JMPL の戻りと分岐の基準）。
/// Ref: SPEC-SPARC-V8 (Version 8) §Instruction Descriptions.
pub fn exec<B: Backend>(b: &mut B, insn: Insn, word: u32, pc: u64) -> Flow<B> {
    let o = super::super::extract_ops(insn, u128::from(word));
    match insn {
        Insn::Add
        | Insn::Addcc
        | Insn::Addx
        | Insn::Addxcc
        | Insn::And
        | Insn::Andcc
        | Insn::Andn
        | Insn::Andncc
        | Insn::Or
        | Insn::Orcc
        | Insn::Orn
        | Insn::Orncc
        | Insn::Xor
        | Insn::Xorcc
        | Insn::Xnor
        | Insn::Xnorcc
        | Insn::Sub
        | Insn::Subcc
        | Insn::Subx
        | Insn::Subxcc
        | Insn::Umul
        | Insn::Umulcc
        | Insn::Smul
        | Insn::Smulcc
        | Insn::Udiv
        | Insn::Udivcc
        | Insn::Sdiv
        | Insn::Sdivcc
        | Insn::Mulscc
        | Insn::Sll
        | Insn::Srl
        | Insn::Sra
        | Insn::Mulx
        | Insn::Udivx
        | Insn::Sdivx
        | Insn::Sllx
        | Insn::Srlx
        | Insn::Srax
        | Insn::Jmpl
        | Insn::Save
        | Insn::Restore
        | Insn::Ld
        | Insn::Ldub
        | Insn::Ldsb
        | Insn::Lduh
        | Insn::Ldsh
        | Insn::Ldd
        | Insn::Ldstub
        | Insn::Swap
        | Insn::Ldsw
        | Insn::Ldx
        | Insn::Stx
        | Insn::St
        | Insn::Stb
        | Insn::Sth
        | Insn::Std => dispatch3(
            b,
            insn,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Src2::Reg(Gpr(o[2] as u8)),
            pc,
        ),
        Insn::AddI
        | Insn::AddccI
        | Insn::AddxI
        | Insn::AddxccI
        | Insn::AndI
        | Insn::AndccI
        | Insn::AndnI
        | Insn::AndnccI
        | Insn::OrI
        | Insn::OrccI
        | Insn::OrnI
        | Insn::OrnccI
        | Insn::XorI
        | Insn::XorccI
        | Insn::XnorI
        | Insn::XnorccI
        | Insn::SubI
        | Insn::SubccI
        | Insn::SubxI
        | Insn::SubxccI
        | Insn::UmulI
        | Insn::UmulccI
        | Insn::SmulI
        | Insn::SmulccI
        | Insn::UdivI
        | Insn::UdivccI
        | Insn::SdivI
        | Insn::SdivccI
        | Insn::MulsccI
        | Insn::SllI
        | Insn::SrlI
        | Insn::SraI
        | Insn::MulxI
        | Insn::UdivxI
        | Insn::SdivxI
        | Insn::SllxI
        | Insn::SrlxI
        | Insn::SraxI
        | Insn::JmplI
        | Insn::SaveI
        | Insn::RestoreI
        | Insn::LdI
        | Insn::LdubI
        | Insn::LdsbI
        | Insn::LduhI
        | Insn::LdshI
        | Insn::LddI
        | Insn::LdstubI
        | Insn::SwapI
        | Insn::LdswI
        | Insn::LdxI
        | Insn::StxI
        | Insn::StI
        | Insn::StbI
        | Insn::SthI
        | Insn::StdI => dispatch3(
            b,
            insn,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Src2::Imm(sext13(o[2])),
            pc,
        ),
        Insn::Sethi => sethi(b, Gpr(o[0] as u8), o[1]),
        Insn::Call => {
            // disp30 は符号拡張して <<2 の PC 相対。
            let disp = ((o[0] as i64) << 34) >> 34;
            let target = pc.wrapping_add((disp << 2) as u64);
            call(b, pc, target)
        }
        Insn::Bicc => {
            let a = o[0] as u8;
            let cond = o[1] as u8;
            let disp22 = ((o[2] as i64) << 42) >> 42;
            let target = pc.wrapping_add((disp22 << 2) as u64);
            bicc(b, a, cond, pc, target)
        }
        Insn::Bpcc => {
            // オペランドは (a, cond, cc, disp19)。
            let a = o[0] as u8;
            let cond = o[1] as u8;
            let cc = o[2] as u8;
            let disp19 = ((o[3] as i64) << 45) >> 45;
            let target = pc.wrapping_add((disp19 << 2) as u64);
            bpcc(b, a, cond, cc, pc, target)
        }
        Insn::Bpr => {
            // オペランドは (a, rcond, d16hi, rs1, d16lo)。
            let a = o[0] as u8;
            let rcond = o[1] as u8;
            let d16 = ((o[2] << 14) | o[4]) as i64;
            let disp16 = (d16 << 48) >> 48;
            let target = pc.wrapping_add((disp16 << 2) as u64);
            bpr(b, a, rcond, Gpr(o[3] as u8), pc, target)
        }
        Insn::Fbfcc => {
            let a = o[0] as u8;
            let cond = o[1] as u8;
            let disp22 = ((o[2] as i64) << 42) >> 42;
            let target = pc.wrapping_add((disp22 << 2) as u64);
            fbfcc(b, a, cond, pc, target)
        }
        Insn::Fbpfcc => {
            // オペランドは (a, cond, bfcc, disp19)。
            let a = o[0] as u8;
            let cond = o[1] as u8;
            let fcc = o[2] as u8;
            let disp19 = ((o[3] as i64) << 45) >> 45;
            let target = pc.wrapping_add((disp19 << 2) as u64);
            fbpfcc(b, a, cond, fcc, pc, target)
        }
        // ASI 指定形。オペランドは (rd, rs1, asi, rs2)。V8 では特権
        // 命令、V9 は ASI が 0x80 未満のときだけ特権が要る。
        // アドレス空間の選択は後続ステップで扱うため、ここでは
        // 通常空間へのアクセスに畳み込む。
        Insn::Lda
        | Insn::Lduba
        | Insn::Lduha
        | Insn::Ldda
        | Insn::Ldsba
        | Insn::Ldsha
        | Insn::Ldstuba
        | Insn::Ldswa
        | Insn::Ldxa
        | Insn::Stxa
        | Insn::Prefetch
        | Insn::Sta
        | Insn::Stba
        | Insn::Stha
        | Insn::Stda
        | Insn::Swapa => {
            let rd = Gpr(o[0] as u8);
            let rs1 = Gpr(o[1] as u8);
            let s = Src2::Reg(Gpr(o[3] as u8));
            let asi = const_w64(b, o[2]);
            asi_access(b, insn, rd, rs1, s, asi)
        }
        // FPU の ASI 指定形。rd は f レジスタ番号。
        Insn::Ldfa | Insn::Ldqfa | Insn::Lddfa | Insn::Stfa | Insn::Stqfa | Insn::Stdfa => {
            let fd = o[0] as u8;
            let rs1 = Gpr(o[1] as u8);
            let s = Src2::Reg(Gpr(o[3] as u8));
            let asi = const_w64(b, o[2]);
            fasi_access(b, insn, fd, rs1, s, asi)
        }
        // V9 の %asi 指定形（i=1。ASI は %asi レジスタから読む）。
        Insn::LdaI
        | Insn::LdubaI
        | Insn::LduhaI
        | Insn::LddaI
        | Insn::LdsbaI
        | Insn::LdshaI
        | Insn::LdstubaI
        | Insn::LdswaI
        | Insn::LdxaI
        | Insn::StxaI
        | Insn::PrefetchI
        | Insn::StaI
        | Insn::StbaI
        | Insn::SthaI
        | Insn::StdaI
        | Insn::SwapaI => {
            let rd = Gpr(o[0] as u8);
            let rs1 = Gpr(o[1] as u8);
            let s = Src2::Imm(sext13(o[2]));
            let asi = b.get(asi_ref());
            asi_access(b, insn, rd, rs1, s, asi)
        }
        // FPU の %asi 指定形。rd は f レジスタ番号。
        Insn::LdfaI | Insn::LdqfaI | Insn::LddfaI | Insn::StfaI | Insn::StqfaI | Insn::StdfaI => {
            let fd = o[0] as u8;
            let rs1 = Gpr(o[1] as u8);
            let s = Src2::Imm(sext13(o[2]));
            let asi = b.get(asi_ref());
            fasi_access(b, insn, fd, rs1, s, asi)
        }
        // Ticc/Tcc。オペランドは (cond, rs1, src2)。xcc 桁で
        // V9 の XCC を選ぶ形を分ける。
        Insn::Ticc => ticc(
            b,
            o[0] as u8,
            false,
            Gpr(o[1] as u8),
            Src2::Reg(Gpr(o[2] as u8)),
        ),
        Insn::TiccI => ticc(
            b,
            o[0] as u8,
            false,
            Gpr(o[1] as u8),
            Src2::Imm(sext(o[2], 7)),
        ),
        Insn::TccI => ticc(
            b,
            o[0] as u8,
            false,
            Gpr(o[1] as u8),
            Src2::Imm(sext(o[2], 7)),
        ),
        Insn::Tccx => ticc(
            b,
            o[0] as u8,
            true,
            Gpr(o[1] as u8),
            Src2::Reg(Gpr(o[2] as u8)),
        ),
        Insn::TccxI => ticc(
            b,
            o[0] as u8,
            true,
            Gpr(o[1] as u8),
            Src2::Imm(sext(o[2], 8)),
        ),
        // MOVcc（cc で ICC/XCC）と MOVfcc（fcc0-3）。
        // オペランドは (rd, cond, cc, src)。
        Insn::Movcc => movcc(
            b,
            Gpr(o[0] as u8),
            o[1] as u8,
            o[2] as u8,
            Src2::Reg(Gpr(o[3] as u8)),
        ),
        Insn::MovccI => movcc(
            b,
            Gpr(o[0] as u8),
            o[1] as u8,
            o[2] as u8,
            Src2::Imm(sext(o[3], 11)),
        ),
        Insn::Movfcc => movfcc(
            b,
            Gpr(o[0] as u8),
            o[1] as u8,
            o[2] as u8,
            Src2::Reg(Gpr(o[3] as u8)),
        ),
        Insn::MovfccI => movfcc(
            b,
            Gpr(o[0] as u8),
            o[1] as u8,
            o[2] as u8,
            Src2::Imm(sext(o[3], 11)),
        ),
        // MOVr。オペランドは (rd, rs1, rcond, src)。rcond 0/4 は
        // 予約で illegal instruction トラップ。
        Insn::Movr | Insn::MovrI => {
            let rcond = o[2] as u8;
            if !matches!(rcond, 1 | 2 | 3 | 5 | 6 | 7) {
                return Err(unimp(b, 0));
            }
            let s = if matches!(insn, Insn::MovrI) {
                Src2::Imm(sext(o[3], 10))
            } else {
                Src2::Reg(Gpr(o[3] as u8))
            };
            movr(b, Gpr(o[0] as u8), Gpr(o[1] as u8), rcond, s)
        }
        // POPC。被演算子は rs2 または simm13（rs1 桁は 0 固定）。
        Insn::Popc => popc(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::PopcI => popc(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        // CASA/CASXA。レジスタ形のオペランドは (rd, rs1, asi, rs2)、
        // %asi 形は (rd, rs1, rs2)。
        Insn::Casa => {
            let asi = const_w64(b, o[2]);
            asi_priv_check(b, asi)?;
            cas_common(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[3] as u8), false)
        }
        Insn::CasaI => {
            let asi = b.get(asi_ref());
            asi_priv_check(b, asi)?;
            cas_common(
                b,
                Gpr(o[0] as u8),
                Gpr(o[1] as u8),
                Gpr((o[2] & 0x1f) as u8),
                false,
            )
        }
        Insn::Casxa => {
            let asi = const_w64(b, o[2]);
            asi_priv_check(b, asi)?;
            cas_common(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[3] as u8), true)
        }
        Insn::CasxaI => {
            let asi = b.get(asi_ref());
            asi_priv_check(b, asi)?;
            cas_common(
                b,
                Gpr(o[0] as u8),
                Gpr(o[1] as u8),
                Gpr((o[2] & 0x1f) as u8),
                true,
            )
        }
        // V9 の RETURN。オペランドは (rs1, src2)。
        Insn::Return => ret(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::ReturnI => ret(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        // 観測可能な効果のない命令群。
        Insn::Stbar | Insn::Membar | Insn::Flush | Insn::FlushI => nop(b),
        // FLUSHW（命令）は V9 では特権。ユーザーモードで使う
        // flushw は `ta 3`（ST_FLUSH_WINDOWS トラップ）で、
        // パーソナリティが退避を再現する。
        Insn::Flushw => Err(privileged(b)),
        // SAVED/RESTORED は V9 では特権命令。ユーザーモードでは
        // privileged_opcode（0x11）。パーソナリティは `saved`/
        // `restored` を直接呼んで窓カウンタを戻す。
        Insn::Saved | Insn::Restored => Err(privileged(b)),
        // FP ロード/ストア。オペランドは (fd, rs1, src2)。
        Insn::Ldf => ldf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Reg(Gpr(o[2] as u8))),
        Insn::LdfI => ldf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Imm(sext13(o[2]))),
        Insn::Lddf => lddf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Reg(Gpr(o[2] as u8))),
        Insn::LddfI => lddf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Imm(sext13(o[2]))),
        Insn::Stf => stf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Reg(Gpr(o[2] as u8))),
        Insn::StfI => stf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Imm(sext13(o[2]))),
        Insn::Stdf => stdf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Reg(Gpr(o[2] as u8))),
        Insn::StdfI => stdf(b, o[0] as u8, Gpr(o[1] as u8), Src2::Imm(sext13(o[2]))),
        // FSR のロード/ストア。オペランドは (rs1, src2)。
        Insn::Ldfsr => ldfsr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8)), false),
        Insn::LdfsrI => ldfsr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1])), false),
        Insn::Ldxfsr => ldfsr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8)), true),
        Insn::LdxfsrI => ldfsr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1])), true),
        Insn::Stfsr => stfsr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8)), false),
        Insn::StfsrI => stfsr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1])), false),
        Insn::Stxfsr => stfsr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8)), true),
        Insn::StxfsrI => stfsr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1])), true),
        // FPop1 単項形。オペランドは (fd, fs2)。
        Insn::Fmovs => fmovs(b, o[0] as u8, o[1] as u8),
        Insn::Fmovd => fmovd(b, o[0] as u8, o[1] as u8),
        Insn::Fnegs => fsgn(b, o[0] as u8, o[1] as u8, true, false),
        Insn::Fnegd => fsgn(b, o[0] as u8, o[1] as u8, true, true),
        Insn::Fabss => fsgn(b, o[0] as u8, o[1] as u8, false, false),
        Insn::Fabsd => fsgn(b, o[0] as u8, o[1] as u8, false, true),
        Insn::Fsqrts => fsqrt::<B, F32>(b, o[0] as u8, o[1] as u8),
        Insn::Fsqrtd => fsqrt::<B, F64>(b, o[0] as u8, o[1] as u8),
        Insn::Fitos => i2f_common::<B, F32>(b, o[0] as u8, o[1] as u8, false),
        Insn::Fitod => i2f_common::<B, F64>(b, o[0] as u8, o[1] as u8, false),
        Insn::Fxtos => i2f_common::<B, F32>(b, o[0] as u8, o[1] as u8, true),
        Insn::Fxtod => i2f_common::<B, F64>(b, o[0] as u8, o[1] as u8, true),
        Insn::Fstoi => f2i_common::<B, F32>(b, o[0] as u8, o[1] as u8, false),
        Insn::Fdtoi => f2i_common::<B, F64>(b, o[0] as u8, o[1] as u8, false),
        Insn::Fstox => f2i_common::<B, F32>(b, o[0] as u8, o[1] as u8, true),
        Insn::Fdtox => f2i_common::<B, F64>(b, o[0] as u8, o[1] as u8, true),
        Insn::Fstod => f2f_common::<B, F32, F64>(b, o[0] as u8, o[1] as u8),
        Insn::Fdtos => f2f_common::<B, F64, F32>(b, o[0] as u8, o[1] as u8),
        // FPop1 二項形。オペランドは (fd, fs1, fs2)。
        Insn::Fadds => fp3::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Add),
        Insn::Faddd => fp3::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Add),
        Insn::Fsubs => fp3::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Sub),
        Insn::Fsubd => fp3::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Sub),
        Insn::Fmuls => fp3::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Mul),
        Insn::Fmuld => fp3::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Mul),
        Insn::Fdivs => fp3::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Div),
        Insn::Fdivd => fp3::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, Fp3::Div),
        Insn::Fsmuld => fsmuld(b, o[0] as u8, o[1] as u8, o[2] as u8),
        // FCMP。オペランドは (fccn, fs1, fs2)。fcmpE も fcc を書くだけ。
        Insn::Fcmps | Insn::Fcmpes => fcmp_common::<B, F32>(b, o[1] as u8, o[2] as u8, o[0] as u8),
        Insn::Fcmpd | Insn::Fcmped => fcmp_common::<B, F64>(b, o[1] as u8, o[2] as u8, o[0] as u8),
        // V9 の FMOVcc/FMOVfcc。オペランドは (fd, cond, cc, fs2)。
        Insn::Fmovscc => fmovcc_common::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, o[3] as u8),
        Insn::Fmovdcc => fmovcc_common::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, o[3] as u8),
        Insn::Fmovsfcc => {
            fmovfcc_common::<B, F32>(b, o[0] as u8, o[1] as u8, o[2] as u8, o[3] as u8)
        }
        Insn::Fmovdfcc => {
            fmovfcc_common::<B, F64>(b, o[0] as u8, o[1] as u8, o[2] as u8, o[3] as u8)
        }
        // FMOVr。オペランドは (fd, rs1, rcond, fs2)。rcond 0/4 は予約。
        Insn::Fmovrs | Insn::Fmovrd => {
            let rcond = o[2] as u8;
            if !matches!(rcond, 1 | 2 | 3 | 5 | 6 | 7) {
                return Err(unimp(b, 0));
            }
            if matches!(insn, Insn::Fmovrs) {
                fmovr_common::<B, F32>(b, o[0] as u8, o[1] as u8, rcond, o[3] as u8)
            } else {
                fmovr_common::<B, F64>(b, o[0] as u8, o[1] as u8, rcond, o[3] as u8)
            }
        }
        // ---- VIS: 整数 3 項形（edge/array/alignaddr/bmask）。
        Insn::Edge8cc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            8,
            false,
            true,
        ),
        Insn::Edge8lcc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            8,
            true,
            true,
        ),
        Insn::Edge16cc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            16,
            false,
            true,
        ),
        Insn::Edge16lcc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            16,
            true,
            true,
        ),
        Insn::Edge32cc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            32,
            false,
            true,
        ),
        Insn::Edge32lcc => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            32,
            true,
            true,
        ),
        Insn::Edge8n => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            8,
            false,
            false,
        ),
        Insn::Edge8ln => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            8,
            true,
            false,
        ),
        Insn::Edge16n => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            16,
            false,
            false,
        ),
        Insn::Edge16ln => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            16,
            true,
            false,
        ),
        Insn::Edge32n => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            32,
            false,
            false,
        ),
        Insn::Edge32ln => edge(
            b,
            Gpr(o[0] as u8),
            Gpr(o[1] as u8),
            Gpr(o[2] as u8),
            32,
            true,
            false,
        ),
        Insn::Array8 => array(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8), 0),
        Insn::Array16 => array(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8), 1),
        Insn::Array32 => array(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8), 2),
        Insn::Alignaddr => alignaddr(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8), false),
        Insn::Alignaddrl => alignaddr(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8), true),
        Insn::Bmask => bmask(b, Gpr(o[0] as u8), Gpr(o[1] as u8), Gpr(o[2] as u8)),
        // ピクセル比較。オペランドは (gpr rd, f rs1, f rs2)。
        Insn::Fpcmple16 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 16, Cmp::LeS),
        Insn::Fpcmpne16 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 16, Cmp::Ne),
        Insn::Fpcmple32 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 32, Cmp::LeS),
        Insn::Fpcmpne32 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 32, Cmp::Ne),
        Insn::Fpcmpgt16 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 16, Cmp::GtS),
        Insn::Fpcmpeq16 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 16, Cmp::Eq),
        Insn::Fpcmpgt32 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 32, Cmp::GtS),
        Insn::Fpcmpeq32 => fpcmp(b, Gpr(o[0] as u8), o[1] as u8, o[2] as u8, 32, Cmp::Eq),
        // 乗算・パック・その他。オペランドはすべて f 番号。
        Insn::Fmul8x16 => fmul8x16(b, o[0] as u8, o[1] as u8, o[2] as u8),
        Insn::Fmul8x16au => fmul8x16a(b, o[0] as u8, o[1] as u8, o[2] as u8, true),
        Insn::Fmul8x16al => fmul8x16a(b, o[0] as u8, o[1] as u8, o[2] as u8, false),
        Insn::Fmul8sux16 => fmul8sux16(b, o[0] as u8, o[1] as u8, o[2] as u8, true),
        Insn::Fmul8ulx16 => fmul8sux16(b, o[0] as u8, o[1] as u8, o[2] as u8, false),
        Insn::Fmuld8sux16 => fmuld8x16(b, o[0] as u8, o[1] as u8, o[2] as u8, true),
        Insn::Fmuld8ulx16 => fmuld8x16(b, o[0] as u8, o[1] as u8, o[2] as u8, false),
        Insn::Fpack32 => fpack32(b, o[0] as u8, o[1] as u8, o[2] as u8),
        Insn::Fpack16 => fpack16(b, o[0] as u8, o[1] as u8),
        Insn::Fpackfix => fpackfix(b, o[0] as u8, o[1] as u8),
        Insn::Pdist => pdist(b, o[0] as u8, o[1] as u8, o[2] as u8),
        Insn::Faligndata => faligndata(b, o[0] as u8, o[1] as u8, o[2] as u8),
        Insn::Fpmerge => fpmerge(b, o[0] as u8, o[1] as u8, o[2] as u8),
        Insn::Fexpand => fexpand(b, o[0] as u8, o[1] as u8),
        Insn::Bshuffle => bshuffle(b, o[0] as u8, o[1] as u8, o[2] as u8),
        // 並列加減算。
        Insn::Fpadd16 => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 16, false, false),
        Insn::Fpadd16s => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 16, false, true),
        Insn::Fpadd32 => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 32, false, false),
        Insn::Fpadd32s => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 32, false, true),
        Insn::Fpsub16 => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 16, true, false),
        Insn::Fpsub16s => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 16, true, true),
        Insn::Fpsub32 => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 32, true, false),
        Insn::Fpsub32s => vparith(b, o[0] as u8, o[1] as u8, o[2] as u8, 32, true, true),
        // 論理演算・単項・定数。
        Insn::Fzero => vconst(b, o[0] as u8, false, false),
        Insn::Fzeros => vconst(b, o[0] as u8, false, true),
        Insn::Fone => vconst(b, o[0] as u8, true, false),
        Insn::Fones => vconst(b, o[0] as u8, true, true),
        Insn::Fsrc1 => vunary1(b, o[0] as u8, o[1] as u8, false, false),
        Insn::Fsrc1s => vunary1(b, o[0] as u8, o[1] as u8, false, true),
        Insn::Fnot1 => vunary1(b, o[0] as u8, o[1] as u8, true, false),
        Insn::Fnot1s => vunary1(b, o[0] as u8, o[1] as u8, true, true),
        Insn::Fsrc2 => vunary2(b, o[0] as u8, o[1] as u8, false, false),
        Insn::Fsrc2s => vunary2(b, o[0] as u8, o[1] as u8, false, true),
        Insn::Fnot2 => vunary2(b, o[0] as u8, o[1] as u8, true, false),
        Insn::Fnot2s => vunary2(b, o[0] as u8, o[1] as u8, true, true),
        Insn::Fnor => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Nor, false),
        Insn::Fnors => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Nor, true),
        Insn::Fandnot2 => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::AndNot2, false),
        Insn::Fandnot2s => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::AndNot2, true),
        Insn::Fandnot1 => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::AndNot1, false),
        Insn::Fandnot1s => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::AndNot1, true),
        Insn::Fxor => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Xor, false),
        Insn::Fxors => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Xor, true),
        Insn::Fnand => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Nand, false),
        Insn::Fnands => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Nand, true),
        Insn::Fand => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::And, false),
        Insn::Fands => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::And, true),
        Insn::Fxnor => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Xnor, false),
        Insn::Fxnors => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Xnor, true),
        Insn::Fornot2 => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::OrNot2, false),
        Insn::Fornot2s => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::OrNot2, true),
        Insn::Fornot1 => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::OrNot1, false),
        Insn::Fornot1s => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::OrNot1, true),
        Insn::For => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Or, false),
        Insn::Fors => vlogic(b, o[0] as u8, o[1] as u8, o[2] as u8, VLog::Or, true),
        // ASR。読み出し形のオペランドは rd、書き込み形は (rs1, src2)。
        Insn::Rdy => rdy(b, Gpr(o[0] as u8)),
        Insn::Wry => wry(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::WryI => wry(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        Insn::Wrasi => wrasi(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::WrasiI => wrasi(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        Insn::Wrfprs => wrfprs(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::WrfprsI => wrfprs(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        Insn::Wrgsr => wrgsr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::WrgsrI => wrgsr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        Insn::Rdasi => rdasi(b, Gpr(o[0] as u8)),
        Insn::Rdfprs => rdfprs(b, Gpr(o[0] as u8)),
        Insn::Rdgsr => rdgsr(b, Gpr(o[0] as u8)),
        Insn::Rdccr => rdccr(b, Gpr(o[0] as u8)),
        Insn::Wrccr => wrccr(b, Gpr(o[0] as u8), Src2::Reg(Gpr(o[1] as u8))),
        Insn::WrccrI => wrccr(b, Gpr(o[0] as u8), Src2::Imm(sext13(o[1]))),
        Insn::Rdpc => rdpc(b, Gpr(o[0] as u8), pc),
        // 特権命令はユーザーモードでは privileged_instruction トラップ。
        Insn::Rdpsr
        | Insn::Rdwim
        | Insn::Rdtbr
        | Insn::Wrpsr
        | Insn::WrpsrI
        | Insn::Wrwim
        | Insn::WrwimI
        | Insn::Wrtbr
        | Insn::WrtbrI
        | Insn::Rett
        | Insn::RettI
        | Insn::Done
        | Insn::Retry
        | Insn::Allclean
        | Insn::Otherw
        | Insn::Normalw
        | Insn::Invalw
        | Insn::Rdpr
        | Insn::Wrpr
        | Insn::WrprI => Err(privileged(b)),
        Insn::Unimp => Err(unimp(b, o[0])),
    }
}

fn dispatch3<B: Backend>(b: &mut B, insn: Insn, rd: Gpr, rs1: Gpr, s: Src2, pc: u64) -> Flow<B> {
    match insn {
        Insn::Add | Insn::AddI => add(b, rd, rs1, s),
        Insn::Addcc | Insn::AddccI => addcc(b, rd, rs1, s),
        Insn::Addx | Insn::AddxI => addx(b, rd, rs1, s),
        Insn::Addxcc | Insn::AddxccI => addxcc(b, rd, rs1, s),
        Insn::And | Insn::AndI => and(b, rd, rs1, s),
        Insn::Andcc | Insn::AndccI => andcc(b, rd, rs1, s),
        Insn::Andn | Insn::AndnI => andn(b, rd, rs1, s),
        Insn::Andncc | Insn::AndnccI => andncc(b, rd, rs1, s),
        Insn::Or | Insn::OrI => or(b, rd, rs1, s),
        Insn::Orcc | Insn::OrccI => orcc(b, rd, rs1, s),
        Insn::Orn | Insn::OrnI => orn(b, rd, rs1, s),
        Insn::Orncc | Insn::OrnccI => orncc(b, rd, rs1, s),
        Insn::Xor | Insn::XorI => xor(b, rd, rs1, s),
        Insn::Xorcc | Insn::XorccI => xorcc(b, rd, rs1, s),
        Insn::Xnor | Insn::XnorI => xnor(b, rd, rs1, s),
        Insn::Xnorcc | Insn::XnorccI => xnorcc(b, rd, rs1, s),
        Insn::Sub | Insn::SubI => sub(b, rd, rs1, s),
        Insn::Subcc | Insn::SubccI => subcc(b, rd, rs1, s),
        Insn::Subx | Insn::SubxI => subx(b, rd, rs1, s),
        Insn::Subxcc | Insn::SubxccI => subxcc(b, rd, rs1, s),
        Insn::Umul | Insn::UmulI => umul(b, rd, rs1, s),
        Insn::Umulcc | Insn::UmulccI => umulcc(b, rd, rs1, s),
        Insn::Smul | Insn::SmulI => smul(b, rd, rs1, s),
        Insn::Smulcc | Insn::SmulccI => smulcc(b, rd, rs1, s),
        Insn::Udiv | Insn::UdivI => udiv(b, rd, rs1, s),
        Insn::Udivcc | Insn::UdivccI => udivcc(b, rd, rs1, s),
        Insn::Sdiv | Insn::SdivI => sdiv(b, rd, rs1, s),
        Insn::Sdivcc | Insn::SdivccI => sdivcc(b, rd, rs1, s),
        Insn::Mulscc | Insn::MulsccI => mulscc(b, rd, rs1, s),
        Insn::Sll | Insn::SllI => sll(b, rd, rs1, s),
        Insn::Srl | Insn::SrlI => srl(b, rd, rs1, s),
        Insn::Sra | Insn::SraI => sra(b, rd, rs1, s),
        Insn::Mulx | Insn::MulxI => mulx(b, rd, rs1, s),
        Insn::Udivx | Insn::UdivxI => udivx(b, rd, rs1, s),
        Insn::Sdivx | Insn::SdivxI => sdivx(b, rd, rs1, s),
        Insn::Sllx | Insn::SllxI => shiftx_common(b, rd, rs1, s, Sh::Ll),
        Insn::Srlx | Insn::SrlxI => shiftx_common(b, rd, rs1, s, Sh::Rl),
        Insn::Srax | Insn::SraxI => shiftx_common(b, rd, rs1, s, Sh::Ra),
        Insn::Jmpl | Insn::JmplI => jmpl(b, rd, rs1, s, pc),
        Insn::Save | Insn::SaveI => save(b, rd, rs1, s),
        Insn::Restore | Insn::RestoreI => restore(b, rd, rs1, s),
        Insn::Ld | Insn::LdI => ld(b, rd, rs1, s),
        Insn::Ldub | Insn::LdubI => ldub(b, rd, rs1, s),
        Insn::Ldsb | Insn::LdsbI => ldsb(b, rd, rs1, s),
        Insn::Lduh | Insn::LduhI => lduh(b, rd, rs1, s),
        Insn::Ldsh | Insn::LdshI => ldsh(b, rd, rs1, s),
        Insn::Ldd | Insn::LddI => {
            let rd2 = Gpr(rd.0.wrapping_add(1) & 31);
            ldd(b, rd, rd2, rs1, s)
        }
        Insn::Ldsw | Insn::LdswI => ldsw(b, rd, rs1, s),
        Insn::Ldx | Insn::LdxI => ldx(b, rd, rs1, s),
        Insn::Stx | Insn::StxI => stx(b, rd, rs1, s),
        Insn::Ldstub | Insn::LdstubI => ldstub(b, rd, rs1, s),
        Insn::Swap | Insn::SwapI => swap(b, rd, rs1, s),
        Insn::St | Insn::StI => st(b, rd, rs1, s),
        Insn::Stb | Insn::StbI => stb(b, rd, rs1, s),
        Insn::Sth | Insn::SthI => sth(b, rd, rs1, s),
        Insn::Std | Insn::StdI => {
            let rd2 = Gpr(rd.0.wrapping_add(1) & 31);
            std(b, rd, rd2, rs1, s)
        }
        _ => unreachable!(),
    }
}
