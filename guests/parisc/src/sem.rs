// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の命令意味論。
//!
//! 段階17-2 は骨格のみ。段階17-4 で実行ループ（PR4）が必要とする
//! 最小集合を実装した:
//! - 定数形成: `ldil`/`addil`/`ldo`
//! - 整数算術・論理: `add`/`add,l`/`add,tsv`/`add,c`/`sub` 系、
//!   `addi`/`subi`/`cmpiclr` 系、`and`/`andcm`/`or`/`xor`/`uxor`/
//!   `uaddcm`/`cmpclr`（条件完語つき。`,`l` 以外はキャリを PSW の
//!   内部ビットに保存する）
//! - オフセット・短即値・インデックス形式の整数 load/store と
//!   `ldcw`（非分割の load+store0 で近似）
//! - 分岐: `b`/`bl`/`gate`/`bl,push`/`bl.long`/`blr`/`bv`/`bve` と
//!   `be`/`ble`（間接）と条件分岐 `comb`/`comib`/`addb`/`addib`/
//!   `movb`/`movib`/`bb` 系。`,`n` 完語と条件成立時の無効化
//!   （PSW.N）を扱う
//! - 特権系のうちユーザが使えるもの: `mfctl`/`mtctl`（SAR 等）・
//!   `mfsp`/`mtsp`/`mtsm`/`mtsarcm`/`mfia`/`ldsid`・`sync` と
//!   `fdc`/`fic`/`pdc` 系の nop 化。それ以外の特権命令は Trap。
//! - `ble` は gateway アドレスへの普通の間接分岐として実行し、
//!   ゲートウェイ判定（trap 化）はフェッチ側（`run_parisc`）で
//!   行う。これは Linux ABI の合意に基づく設計判断で、分岐遅延
//!   スロット中の `ldi %r20` が syscall 番号を置けるように
//!   するためである。
//!
//! - シフト・抽出・挿入: `shrp`（SHRPW/SHRPD = VSHD/SHD、SAR/
//!   即値、32/64 ビット）、`extr`（EXTR*/EXTRD、SAR/即値、
//!   符号拡張選択）、`dep`/`depi`（DEP/DEPI/ZDEP/ZDEPI と
//!   DEPD/DEPW/DEPDI、SAR/即値、併合・零置換選択）。位置は
//!   HP の左端起算記法を LSB シフト量に換算して評価する。
//!
//! - 十進補正・除算ステップ: `dcor`/`dcor,i`（PSW[C/B] の桁
//!   キャリに従う BCD 訂正。桁キャリ列は `cb` 状態に保持）と
//!   `ds`（非回復除算の 1 ビットステップ。PSW.V と語の桁
//!   キャリ C/B{8} を更新する）。
//!
//! 条件コードは 32 ビット（d=0）と 64 ビット（d=1）の両方を
//! 評価する。段階17-9a で FPSR（f[0] の上位 32 ビット）と
//! FP class0/3 演算（fcpy/fabs/fsqrt/frnd/fneg/fnegabs、
//! fadd/fsub/fmpy/fdiv、0C/0E 両形式）を実装し、段階17-9b
//! で class1 変換（fcnv 全形式・T 完語・PA 2.0 の符号なし
//! 形式）、fcmp/ftest（C/CQ・CA 更新）、多重演算
//! （fmpyadd/fmpysub）と融合演算 fmpyfadd/fmpynfadd、
//! xmpyu を実装した。例外はフラグ集約のみ（トラップ配送
//! 経路なし。GAP-0057）。段階17-9c で MAX-1/MAX-2 の半語
//! 並列演算（hadd/havg/hsub・`,ss`/`,us` 飽和、hshladd/
//! hshradd、hshl/hshr）と再配置（permh/mixh/mixw）を
//! 実装した。
//!
//! 出典は SPEC-PARISC-11・SPEC-PARISC-20 の一次資料のみ。
//! 条件評価は SPEC-PARISC-11 §5 Table 5-3 〜 5-7 および
//! SPEC-PARISC-20 付録 D Table D-3 〜 D-15 に従う。
//! Ref: SPEC-PARISC-11, SPEC-PARISC-20.

mod alu;
mod cond;
mod control;
mod fp;
mod fp_conv;
mod mem;
mod shift_max;
mod state;

use polyisa_sem::Backend;

use super::{Insn, extract_ops};

pub use fp::{
    FPSR_C, FPSR_CA, FPSR_CQ, FPSR_D, FPSR_ENA, FPSR_FLAG_I, FPSR_FLAG_O, FPSR_FLAG_U, FPSR_FLAG_V,
    FPSR_FLAG_Z, FPSR_FLAGS, FPSR_RM, FPSR_T,
};
pub use state::{
    Cr, Fpr, Gr, PSW_B, PSW_N, PSW_V, PSW_W, Sr, TRAP_COND, TRAP_ILL, TRAP_OVERFLOW, TRAP_PRIV,
    cb_ref, iaoq_b_ref, iaoq_f_ref, iasq_b_ref, iasq_f_ref, psw_ref,
};

/// 命令 1 個の実行。`Ok(true)` = 実行した、`Ok(false)` = 未実装
/// （現在全バリアントを網羅するため返らない。呼び出し側の
/// 未実装検知経路のため bool は残す）。
/// 呼び出し側は `pc` に `iaoq_f`（priv ビット込み）を渡す。
pub fn exec<B: Backend>(b: &mut B, insn: Insn, word: u32, pc: u64) -> Result<bool, B::Exit> {
    let ops = extract_ops(insn, u128::from(word));
    match insn {
        Insn::Ldil
        | Insn::Addil
        | Insn::Ldo
        | Insn::Addi
        | Insn::AddiTsv
        | Insn::AddiTc
        | Insn::AddiTcTsv
        | Insn::Subi
        | Insn::SubiTsv
        | Insn::Cmpiclr
        | Insn::Andcm
        | Insn::And
        | Insn::Or
        | Insn::Xor
        | Insn::Uxor
        | Insn::Cmpclr
        | Insn::Uaddcm
        | Insn::UaddcmTc
        | Insn::Ds
        | Insn::Dcor
        | Insn::DcorI
        | Insn::Sub
        | Insn::SubTsv
        | Insn::SubTc
        | Insn::SubTsvTc
        | Insn::Add
        | Insn::AddL
        | Insn::AddTsv
        | Insn::AddC
        | Insn::AddCTsv
        | Insn::SubB
        | Insn::SubBTsv => alu::exec_alu(b, insn, &ops)?,

        Insn::Be
        | Insn::Ble
        | Insn::Bl
        | Insn::BlPush
        | Insn::Gate
        | Insn::BlLong
        | Insn::Blr
        | Insn::Bv
        | Insn::Bve
        | Insn::BveL
        | Insn::Cmpb
        | Insn::CmpbF
        | Insn::CmpbD
        | Insn::CmpbDf
        | Insn::Cmpbi
        | Insn::CmpbiF
        | Insn::CmpbiD
        | Insn::Movb
        | Insn::Movbi
        | Insn::Addb
        | Insn::AddbF
        | Insn::Addbi
        | Insn::AddbiF
        | Insn::BbSar
        | Insn::BbImm
        | Insn::Sync
        | Insn::Fdc
        | Insn::Fdcx
        | Insn::Fdce
        | Insn::Fic
        | Insn::Fic4f
        | Insn::Fice
        | Insn::Pdc
        | Insn::Ldsid
        | Insn::Mfia
        | Insn::Mfsp
        | Insn::Mtsp
        | Insn::Mtsm
        | Insn::Mtsarcm
        | Insn::Mfctl
        | Insn::Mtctl
        | Insn::Probe
        | Insn::Break
        | Insn::Rsm
        | Insn::Ssm
        | Insn::Rfi
        | Insn::RfiR
        | Insn::IxtlbxD
        | Insn::IxtlbxI
        | Insn::Ixtlbt
        | Insn::Pxtlb
        | Insn::PxtlbS
        | Insn::PxtlbL
        | Insn::PxtlbLs
        | Insn::Pxtlbe
        | Insn::PxtlbeS
        | Insn::Lpa
        | Insn::Lci
        | Insn::Diag => control::exec_control(b, insn, &ops, pc)?,

        Insn::Ldb
        | Insn::Ldh
        | Insn::Ldw
        | Insn::Ldd
        | Insn::Ldwm
        | Insn::Ldwm2
        | Insn::Stb
        | Insn::Sth
        | Insn::Stw
        | Insn::Std
        | Insn::Stwm
        | Insn::Stwm2
        | Insn::Ldi
        | Insn::LdiD
        | Insn::Ldcw
        | Insn::Ldcd
        | Insn::Ldaw
        | Insn::Ldda
        | Insn::Ldx
        | Insn::LdxD
        | Insn::Ldcwx
        | Insn::Ldcdx
        | Insn::Ldawx
        | Insn::Lddax
        | Insn::Sti
        | Insn::StiD
        | Insn::Staw
        | Insn::Stda
        | Insn::Stby
        | Insn::Stdby
        | Insn::Fldwx
        | Insn::Fstwx
        | Insn::Flddx
        | Insn::FstdIdx
        | Insn::Fldwi
        | Insn::Fstwi
        | Insn::Flddi
        | Insn::FstdIm5
        | Insn::Fldd
        | Insn::Fstd
        | Insn::FldwO
        | Insn::FldwO0
        | Insn::FstwO
        | Insn::FstwO0 => mem::exec_mem(b, insn, &ops, word)?,

        Insn::FidF
        | Insn::FcpyF
        | Insn::FcpyFw
        | Insn::FabsF
        | Insn::FabsFw
        | Insn::FsqrtF
        | Insn::FsqrtFw
        | Insn::FrndF
        | Insn::FrndFw
        | Insn::FnegF
        | Insn::FnegFw
        | Insn::FnegabsF
        | Insn::FnegabsFw
        | Insn::FcpyD
        | Insn::FcpyDw
        | Insn::FabsD
        | Insn::FabsDw
        | Insn::FsqrtD
        | Insn::FsqrtDw
        | Insn::FrndD
        | Insn::FrndDw
        | Insn::FnegD
        | Insn::FnegDw
        | Insn::FnegabsD
        | Insn::FnegabsDw
        | Insn::FaddF
        | Insn::FaddFw
        | Insn::FsubF
        | Insn::FsubFw
        | Insn::FmpyF
        | Insn::FmpyFw
        | Insn::FdivF
        | Insn::FdivFw
        | Insn::FaddD
        | Insn::FaddDw
        | Insn::FsubD
        | Insn::FsubDw
        | Insn::FmpyD
        | Insn::FmpyDw
        | Insn::FdivD
        | Insn::FdivDw => fp::exec_fp_arith(b, insn, &ops)?,

        Insn::FcnvDF
        | Insn::FcnvDFw
        | Insn::FcnvFD
        | Insn::FcnvFDw
        | Insn::FcnvWF
        | Insn::FcnvWFw
        | Insn::FcnvQF
        | Insn::FcnvQFw
        | Insn::FcnvWD
        | Insn::FcnvWDw
        | Insn::FcnvQD
        | Insn::FcnvQDw
        | Insn::FcnvUwF
        | Insn::FcnvUwFw
        | Insn::FcnvUqF
        | Insn::FcnvUqFw
        | Insn::FcnvUwD
        | Insn::FcnvUwDw
        | Insn::FcnvUqD
        | Insn::FcnvUqDw
        | Insn::FcnvFW
        | Insn::FcnvFWw
        | Insn::FcnvDW
        | Insn::FcnvDWw
        | Insn::FcnvFQ
        | Insn::FcnvFQw
        | Insn::FcnvDQ
        | Insn::FcnvDQw
        | Insn::FcnvTFW
        | Insn::FcnvTFWw
        | Insn::FcnvTDW
        | Insn::FcnvTDWw
        | Insn::FcnvTFQ
        | Insn::FcnvTFQw
        | Insn::FcnvTDQ
        | Insn::FcnvTDQw
        | Insn::FcnvFUw
        | Insn::FcnvFUww
        | Insn::FcnvDUw
        | Insn::FcnvDUww
        | Insn::FcnvFUq
        | Insn::FcnvFUqw
        | Insn::FcnvDUq
        | Insn::FcnvDUqw
        | Insn::FcnvTFUw
        | Insn::FcnvTFUww
        | Insn::FcnvTDUw
        | Insn::FcnvTDUww
        | Insn::FcnvTFUq
        | Insn::FcnvTFUqw
        | Insn::FcnvTDUq
        | Insn::FcnvTDUqw
        | Insn::FcmpF
        | Insn::FcmpFw
        | Insn::FcmpD
        | Insn::FcmpDw
        | Insn::Ftest
        | Insn::FmpyaddF
        | Insn::FmpysubF
        | Insn::FmpyaddD
        | Insn::FmpysubD
        | Insn::FmpyfaddF
        | Insn::FmpyfaddD
        | Insn::Xmpyu => fp_conv::exec_fp_conv(b, insn, &ops)?,

        Insn::ShrpSar
        | Insn::ShrpImm
        | Insn::ShrpImmD
        | Insn::ExtrSar
        | Insn::ExtrSarD
        | Insn::ExtrImm
        | Insn::ExtrImmD
        | Insn::DepSar
        | Insn::DepSarD
        | Insn::DepImm
        | Insn::DepImmD
        | Insn::DepiSar
        | Insn::DepiImm
        | Insn::DepiImmD
        | Insn::Hadd
        | Insn::HaddSs
        | Insn::HaddUs
        | Insn::Hsub
        | Insn::HsubSs
        | Insn::HsubUs
        | Insn::Havg
        | Insn::Hshladd
        | Insn::Hshradd
        | Insn::Hshl
        | Insn::HshrS
        | Insn::HshrU
        | Insn::MixhL
        | Insn::MixhR
        | Insn::MixwL
        | Insn::MixwR
        | Insn::Permh => shift_max::exec_shift_max(b, insn, &ops)?,
    }
    Ok(true)
}
