// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 の命令意味論（段階21 IA5 + IA6）。
//!
//! 具体値インタプリタ（`InterpBackend`）上で動く。IA5 は整数・
//! 比較・シフト・multimedia・述語テスト・レジスタ転送系を実装し、
//! IA6 は M 系整数ロードストア（完了子・ベース更新・NaT 消費・
//! ALAT・chk.s/chk.a・単一スレッドセマフォ）を入れた。残るは
//! FP・分岐（`br.cond.sptk.few` 以外）・RSE 系で後段の段階。
//! 対象は Linux ユーザモード。単一スレッド・コヒーレントモデル
//! なので `mf`/`srlz`/`sync.i`/`fc`/`fwb` は実効のない no-op として
//! 扱う。
//! Ref: SPEC-IA64-SDM (Rev 2.3).

mod alu;
mod branch;
mod cmp;
mod fp;
mod mem_alat;
mod rse;
mod state;

pub use fp::{fpsr_ref, fr_get, fr_set};
pub use state::{
    TRAP_ILL, TRAP_NAT, br_ref, cfm_ref, gr_get, gr_ref, gr_set, ip_ref, nat_get, nat_set, out_get,
    pr_get, pr_ref, pr_set, pred, psr_um_ref,
};

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{StateRef, W64};

use crate::{CpuState, INSNS, Insn, extract_ops};

use branch::{exec_loop_br, is_loop_br};
use cmp::is_unc;
use mem_alat::{exec_chk, exec_mem, ld_post_inc};
use state::{ar_read, ar_write, get64, pr_bit, set64, sext, trap, wr_gr};

/// 1 スロットぶんの意味論。`ip` はこの命令の命令ポインタ（下位
/// 4 ビットがスロット番号）、`word` はスロット語（41 ビット。
/// X 系は 82 ビット）。修飾述語 qp（word[5:0]）が偽なら意味論を
/// 実行せず `Ok(false)` で進む。ただし .unc 型の比較・テスト系は
/// qp 偽でも p1=p2=0 に沈める（p1==p2 は不正命令）。
/// `Ok(true)` は意味論を実行したこと。
pub fn exec(b: &mut InterpBackend, insn: Insn, word: u128, ip: u64) -> Result<bool, InterpExit> {
    let ops = extract_ops(insn, word);
    // ループ分岐は qp で副作用が抑制されない特別系（LC/EC/RRB/
    // PR[63] は qp に関わらず書かれる。SPEC-IA64-SDM Vol3 br）。
    if is_loop_br(insn) {
        exec_loop_br(b, insn, &ops, ip)?;
        return Ok(true);
    }
    // br.ia は非述語命令（符号化上 qp=0）で IA-32 モードへの
    // 移行を行う。IA-32 は Linux ia64 ユーザーモードの対象外
    // （docs/guests/ia64.md）なので、qp 場の真偽に関わらず常に不正命令。
    if insn == Insn::BrIa {
        return Err(trap(TRAP_ILL));
    }
    if !pred(b, (word & 0x3f) as u32) {
        if is_unc(insn) {
            let (p1, p2) = (ops[1] as u32, ops[2] as u32);
            if p1 == p2 {
                return Err(trap(TRAP_ILL));
            }
            pr_bit(b, p1, false);
            pr_bit(b, p2, false);
            return Ok(true);
        }
        return Ok(false);
    }
    // M 系整数ロードストア・セマフォは word の拡張場で一意に
    // 分岐できる（生成列挙子は x6a ごとに 3-9 バリアントあるので
    // 一括処理。SPEC-IA64-SDM 3.1.6-3.1.8）。
    if INSNS[insn as usize].timing == "mem" {
        exec_mem(b, word as u64)?;
        return Ok(true);
    }
    match insn {
        Insn::NopI
        | Insn::NopF
        | Insn::NopM
        | Insn::NopB
        | Insn::NopX
        | Insn::HintI
        | Insn::HintF
        | Insn::HintM
        | Insn::HintB
        | Insn::HintX => {}
        Insn::BreakI | Insn::BreakF | Insn::BreakM | Insn::BreakB | Insn::BreakX => {
            // code は即値。0x100000（__IA64_BREAK_SYSCALL）の意味は
            // OS パーソナリティ側（IA10/IA11）が解釈する。
            return Err(trap(ops[1]));
        }
        // ---- lfetch（M13-M15）。プリフェッチは性能ヒントのみだが、
        // r3.NaT の消費規則とポストインクリメントは残る。
        Insn::Lfetch | Insn::LfetchExcl | Insn::LfetchFault | Insn::LfetchR | Insn::LfetchI => {
            // 形式は FM3/FLFR/FLFI で r3 は ops[1]。
            if nat_get(b, ops[1] as u32) {
                return Err(trap(TRAP_NAT));
            }
            if matches!(insn, Insn::LfetchR | Insn::LfetchI) {
                ld_post_inc(b, word as u64);
            }
        }
        _ => {
            if cmp::try_exec_cmp(b, insn, &ops)?
                || alu::try_exec_alu(b, insn, &ops)?
                || branch::try_exec_br(b, insn, &ops, ip)?
                || rse::try_exec_rse(b, insn, &ops)?
                || fp::try_exec_fp(b, insn, &ops, word, ip)?
            {
                return Ok(true);
            }
            match insn {
                // ---- レジスタ転送。
                Insn::MovIp => {
                    // 建築の IP はバンドルアドレス（下位 4 ビットは常に 0）。
                    wr_gr(b, ops[1] as u32, ip & !0xf, false);
                }
                Insn::MovPr => {
                    wr_gr(b, ops[1] as u32, pr_get(b), false);
                }
                Insn::MovFromBr => {
                    wr_gr(b, ops[1] as u32, get64(b, br_ref(ops[2] as u32)), false);
                }
                Insn::MovBr | Insn::MovRet => {
                    if nat_get(b, ops[2] as u32) {
                        return Err(trap(TRAP_NAT));
                    }
                    set64(b, br_ref(ops[1] as u32), gr_get(b, ops[2] as u32));
                }
                Insn::MovIToAr | Insn::MovIArImm | Insn::MovMToAr | Insn::MovMArImm => {
                    let i_form = matches!(insn, Insn::MovIToAr | Insn::MovIArImm);
                    let v = if matches!(insn, Insn::MovIArImm | Insn::MovMArImm) {
                        sext(ops[2], 8)
                    } else {
                        if nat_get(b, ops[2] as u32) {
                            return Err(trap(TRAP_NAT));
                        }
                        gr_get(b, ops[2] as u32)
                    };
                    ar_write(b, ops[1], v, i_form)?;
                }
                Insn::MovIFromAr | Insn::MovMFromAr => {
                    let i_form = insn == Insn::MovIFromAr;
                    let v = ar_read(b, ops[2], i_form)?;
                    wr_gr(b, ops[1] as u32, v, false);
                }
                Insn::MovToPr => {
                    if nat_get(b, ops[1] as u32) {
                        return Err(trap(TRAP_NAT));
                    }
                    let src = gr_get(b, ops[1] as u32);
                    let m = sext(ops[2], 17);
                    for i in 1..64u32 {
                        if (m >> i) & 1 != 0 {
                            pr_bit(b, i, (src >> i) & 1 != 0);
                        }
                    }
                }
                Insn::MovPrRot => {
                    let src = sext(ops[1], 44);
                    for i in 16..64u32 {
                        pr_bit(b, i, (src >> i) & 1 != 0);
                    }
                }
                Insn::MovPsrUm => {
                    // PSR{5:0}（ユーザマスク）のゼロ拡張。
                    wr_gr(b, ops[1] as u32, get64(b, psr_um_ref()) & 0x3f, false);
                }
                Insn::MovCpuid => {
                    // cpuid 表は未持ち。tf が読む features 32-63 と同じく
                    // 0 の最小構成とする実装選択（NaT は r3 から伝播）。
                    wr_gr(b, ops[1] as u32, 0, nat_get(b, ops[2] as u32));
                }
                Insn::Sum | Insn::Rum => {
                    // ユーザマスクは PSR{5:0}。immu24 の下位 6 ビットが効く。
                    let m = ops[1] & 0x3f;
                    let r = psr_um_ref();
                    let v = get64(b, r);
                    set64(b, r, if insn == Insn::Sum { v | m } else { v & !m } & 0x3f);
                }
                // ---- シリアライズ・キャッシュ系。単一スレッド・コヒーレント
                // モデルでは実効なし（invala だけ ALAT を空にする）。
                Insn::Invala => {
                    set64(
                        b,
                        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, alat_valid)),
                        0,
                    );
                }
                Insn::Fwb
                | Insn::Mf
                | Insn::MfA
                | Insn::SrlzD
                | Insn::SrlzI
                | Insn::SyncI
                | Insn::Fc
                | Insn::FcI => {}
                // ---- 投機検査（IA6）。回復先はバンドル基準 IP 相対。
                Insn::ChkANc
                | Insn::ChkAClr
                | Insn::ChkANcF
                | Insn::ChkAClrF
                | Insn::ChkSM
                | Insn::ChkSI
                | Insn::ChkS => exec_chk(b, insn, &ops, ip),
                // ---- X 系。
                Insn::Movl => {
                    wr_gr(b, ops[1] as u32, ops[2], false);
                }
                _ => return Err(InterpExit::Unimplemented(format!("{insn:?}"))),
            }
        }
    }
    Ok(true)
}
