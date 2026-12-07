// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 の比較（cmp）・ビット/NaT テスト・述語更新命令である。

use polyisa_engine::interp::{InterpBackend, InterpExit};

use crate::Insn;

use super::fp::fcmp_kind;
use super::state::{TRAP_ILL, gr_get, nat_get, nat2, pr_bit, sext, trap};

// ---- cmp/tbit/tnat/tf の述語更新 ----

/// 比較・テスト系の ctype（述語更新種別）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CTy {
    /// 通常形（p1=rel, p2=!rel）。
    Norm,
    /// .unc（qp 偽でも p1=p2=0）。
    Unc,
    /// .and（rel 偽・NaT で両方 0、真で変更なし）。
    And,
    /// .or（rel 真で両方 1、偽・NaT で変更なし）。
    Or,
    /// .or.andcm（rel 真で p1=1,p2=0、偽・NaT で変更なし）。
    OrAndcm,
}

/// 整数比較の関係。leu/gtu/geu は建築に命令がなく
/// （leu ⇔ geu の入れ替え疑似形）、宣言もないため置かない。
#[derive(Clone, Copy)]
enum Rel {
    Eq,
    Ne,
    Lt,
    Ltu,
    Le,
    Gt,
    Ge,
}

/// 比較のソース形。
#[derive(Clone, Copy)]
enum CmpSrc {
    /// r2 対 r3。
    Reg,
    /// imm8 対 r3。
    Imm,
    /// r3 対 0（並列不等号形。関係名は正本 Table2-17 の
    /// 「a rel 0」疑似形式。例 `cmp.lt.and p1,p2 = r3, r0` は
    /// r3<0 を試す）。
    Zero,
}

fn rel_eval(rel: Rel, a: u64, b: u64, w4: bool) -> bool {
    if w4 {
        let (x, y) = (a as u32, b as u32);
        let (sx, sy) = (x as i32, y as i32);
        match rel {
            Rel::Eq => x == y,
            Rel::Ne => x != y,
            Rel::Lt => sx < sy,
            Rel::Ltu => x < y,
            Rel::Le => sx <= sy,
            Rel::Gt => sx > sy,
            Rel::Ge => sx >= sy,
        }
    } else {
        match rel {
            Rel::Eq => a == b,
            Rel::Ne => a != b,
            Rel::Lt => (a as i64) < (b as i64),
            Rel::Ltu => a < b,
            Rel::Le => (a as i64) <= (b as i64),
            Rel::Gt => (a as i64) > (b as i64),
            Rel::Ge => (a as i64) >= (b as i64),
        }
    }
}

/// cmp/cmp4 の（cmp4 か, 関係, ctype, ソース形）。
fn cmp_kind(i: Insn) -> Option<(bool, Rel, CTy, CmpSrc)> {
    use CmpSrc::*;
    use Insn::*;
    use Rel::*;
    Some(match i {
        // ---- op C: lt 系・.and 型。
        CmpLt => (false, Lt, CTy::Norm, Reg),
        CmpLtUnc => (false, Lt, CTy::Unc, Reg),
        CmpEqAnd => (false, Eq, CTy::And, Reg),
        CmpNeAnd => (false, Ne, CTy::And, Reg),
        CmpLtI => (false, Lt, CTy::Norm, Imm),
        CmpLtUncI => (false, Lt, CTy::Unc, Imm),
        CmpEqAndI => (false, Eq, CTy::And, Imm),
        CmpNeAndI => (false, Ne, CTy::And, Imm),
        Cmp4Lt => (true, Lt, CTy::Norm, Reg),
        Cmp4LtUnc => (true, Lt, CTy::Unc, Reg),
        Cmp4EqAnd => (true, Eq, CTy::And, Reg),
        Cmp4NeAnd => (true, Ne, CTy::And, Reg),
        Cmp4LtI => (true, Lt, CTy::Norm, Imm),
        Cmp4LtUncI => (true, Lt, CTy::Unc, Imm),
        Cmp4EqAndI => (true, Eq, CTy::And, Imm),
        Cmp4NeAndI => (true, Ne, CTy::And, Imm),
        // ---- op D: ltu 系・.or 型。
        CmpLtu => (false, Ltu, CTy::Norm, Reg),
        CmpLtuUnc => (false, Ltu, CTy::Unc, Reg),
        CmpEqOr => (false, Eq, CTy::Or, Reg),
        CmpNeOr => (false, Ne, CTy::Or, Reg),
        CmpLtuI => (false, Ltu, CTy::Norm, Imm),
        CmpLtuUncI => (false, Ltu, CTy::Unc, Imm),
        CmpEqOrI => (false, Eq, CTy::Or, Imm),
        CmpNeOrI => (false, Ne, CTy::Or, Imm),
        Cmp4Ltu => (true, Ltu, CTy::Norm, Reg),
        Cmp4LtuUnc => (true, Ltu, CTy::Unc, Reg),
        Cmp4EqOr => (true, Eq, CTy::Or, Reg),
        Cmp4NeOr => (true, Ne, CTy::Or, Reg),
        Cmp4LtuI => (true, Ltu, CTy::Norm, Imm),
        Cmp4LtuUncI => (true, Ltu, CTy::Unc, Imm),
        Cmp4EqOrI => (true, Eq, CTy::Or, Imm),
        Cmp4NeOrI => (true, Ne, CTy::Or, Imm),
        // ---- op E: eq 系・.or.andcm 型。
        CmpEq => (false, Eq, CTy::Norm, Reg),
        CmpEqUnc => (false, Eq, CTy::Unc, Reg),
        CmpEqOrAndcm => (false, Eq, CTy::OrAndcm, Reg),
        CmpNeOrAndcm => (false, Ne, CTy::OrAndcm, Reg),
        CmpEqI => (false, Eq, CTy::Norm, Imm),
        CmpEqUncI => (false, Eq, CTy::Unc, Imm),
        CmpEqOrAndcmI => (false, Eq, CTy::OrAndcm, Imm),
        CmpNeOrAndcmI => (false, Ne, CTy::OrAndcm, Imm),
        Cmp4Eq => (true, Eq, CTy::Norm, Reg),
        Cmp4EqUnc => (true, Eq, CTy::Unc, Reg),
        Cmp4EqOrAndcm => (true, Eq, CTy::OrAndcm, Reg),
        Cmp4NeOrAndcm => (true, Ne, CTy::OrAndcm, Reg),
        Cmp4EqI => (true, Eq, CTy::Norm, Imm),
        Cmp4EqUncI => (true, Eq, CTy::Unc, Imm),
        Cmp4EqOrAndcmI => (true, Eq, CTy::OrAndcm, Imm),
        Cmp4NeOrAndcmI => (true, Ne, CTy::OrAndcm, Imm),
        // ---- 並列形（r2=0 固定、「a rel 0」疑似形式の関係名）。
        CmpLtAnd => (false, Lt, CTy::And, Zero),
        CmpGeAnd => (false, Ge, CTy::And, Zero),
        CmpLeAnd => (false, Le, CTy::And, Zero),
        CmpGtAnd => (false, Gt, CTy::And, Zero),
        CmpLtOr => (false, Lt, CTy::Or, Zero),
        CmpGeOr => (false, Ge, CTy::Or, Zero),
        CmpLeOr => (false, Le, CTy::Or, Zero),
        CmpGtOr => (false, Gt, CTy::Or, Zero),
        CmpLtOrAndcm => (false, Lt, CTy::OrAndcm, Zero),
        CmpGeOrAndcm => (false, Ge, CTy::OrAndcm, Zero),
        CmpLeOrAndcm => (false, Le, CTy::OrAndcm, Zero),
        CmpGtOrAndcm => (false, Gt, CTy::OrAndcm, Zero),
        Cmp4LtAnd => (true, Lt, CTy::And, Zero),
        Cmp4GeAnd => (true, Ge, CTy::And, Zero),
        Cmp4LeAnd => (true, Le, CTy::And, Zero),
        Cmp4GtAnd => (true, Gt, CTy::And, Zero),
        Cmp4LtOr => (true, Lt, CTy::Or, Zero),
        Cmp4GeOr => (true, Ge, CTy::Or, Zero),
        Cmp4LeOr => (true, Le, CTy::Or, Zero),
        Cmp4GtOr => (true, Gt, CTy::Or, Zero),
        Cmp4LtOrAndcm => (true, Lt, CTy::OrAndcm, Zero),
        Cmp4GeOrAndcm => (true, Ge, CTy::OrAndcm, Zero),
        Cmp4LeOrAndcm => (true, Le, CTy::OrAndcm, Zero),
        Cmp4GtOrAndcm => (true, Gt, CTy::OrAndcm, Zero),
        _ => return None,
    })
}

/// テストビット系の対象。
#[derive(Clone, Copy)]
enum TKind {
    /// GR の指定位。
    Tbit,
    /// GR の NaT ビット。
    Tnat,
    /// cpuid[4] の feature ビット（32-63 は現状未定義で 0）。
    Tf,
}

/// tbit/tnat/tf の（対象, nz 極性, ctype）。非並列の z/.unc 形は
/// 極性 false で、並列形は c が z/nz。
fn test_kind(i: Insn) -> Option<(TKind, bool, CTy)> {
    use Insn::*;
    use TKind::*;
    Some(match i {
        TbitZ => (Tbit, false, CTy::Norm),
        TbitZUnc => (Tbit, false, CTy::Unc),
        TbitZAnd => (Tbit, false, CTy::And),
        TbitNzAnd => (Tbit, true, CTy::And),
        TbitZOr => (Tbit, false, CTy::Or),
        TbitNzOr => (Tbit, true, CTy::Or),
        TbitZOrAndcm => (Tbit, false, CTy::OrAndcm),
        TbitNzOrAndcm => (Tbit, true, CTy::OrAndcm),
        TnatZ => (Tnat, false, CTy::Norm),
        TnatZUnc => (Tnat, false, CTy::Unc),
        TnatZAnd => (Tnat, false, CTy::And),
        TnatNzAnd => (Tnat, true, CTy::And),
        TnatZOr => (Tnat, false, CTy::Or),
        TnatNzOr => (Tnat, true, CTy::Or),
        TnatZOrAndcm => (Tnat, false, CTy::OrAndcm),
        TnatNzOrAndcm => (Tnat, true, CTy::OrAndcm),
        TfZ => (Tf, false, CTy::Norm),
        TfZUnc => (Tf, false, CTy::Unc),
        TfZAnd => (Tf, false, CTy::And),
        TfNzAnd => (Tf, true, CTy::And),
        TfZOr => (Tf, false, CTy::Or),
        TfNzOr => (Tf, true, CTy::Or),
        TfZOrAndcm => (Tf, false, CTy::OrAndcm),
        TfNzOrAndcm => (Tf, true, CTy::OrAndcm),
        _ => return None,
    })
}

/// qp 偽でも p1=p2=0 に沈める .unc 型か。
pub(super) fn is_unc(i: Insn) -> bool {
    matches!(
        i,
        Insn::CmpLtUnc
            | Insn::CmpLtuUnc
            | Insn::CmpEqUnc
            | Insn::Cmp4LtUnc
            | Insn::Cmp4LtuUnc
            | Insn::Cmp4EqUnc
            | Insn::CmpLtUncI
            | Insn::CmpLtuUncI
            | Insn::CmpEqUncI
            | Insn::Cmp4LtUncI
            | Insn::Cmp4LtuUncI
            | Insn::Cmp4EqUncI
            | Insn::TbitZUnc
            | Insn::TnatZUnc
            | Insn::TfZUnc
            | Insn::FclassMUnc
    ) || fcmp_kind(i).is_some_and(|(_, unc, _)| unc)
}

/// cmp/tbit/tnat/tf の PR 対更新。`rel` は評価した関係の真偽、
/// `nat` はオペランドの NaT（and/or/or.andcm では結果を留める
/// 条件に入る）。
pub(super) fn pr_pair_update(
    b: &mut InterpBackend,
    p1: u32,
    p2: u32,
    ty: CTy,
    rel: bool,
    nat: bool,
) {
    match ty {
        CTy::And => {
            if nat || !rel {
                pr_bit(b, p1, false);
                pr_bit(b, p2, false);
            }
        }
        CTy::Or => {
            if !nat && rel {
                pr_bit(b, p1, true);
                pr_bit(b, p2, true);
            }
        }
        CTy::OrAndcm => {
            if !nat && rel {
                pr_bit(b, p1, true);
                pr_bit(b, p2, false);
            }
        }
        CTy::Norm | CTy::Unc => {
            if nat {
                pr_bit(b, p1, false);
                pr_bit(b, p2, false);
            } else {
                pr_bit(b, p1, rel);
                pr_bit(b, p2, !rel);
            }
        }
    }
}

/// cmp/cmp4 の実行。ops は extract_ops の結果
/// （[qp, p1, p2, ソース…]）。
fn exec_cmp(
    b: &mut InterpBackend,
    k: (bool, Rel, CTy, CmpSrc),
    ops: &[u64],
) -> Result<(), InterpExit> {
    let (w4, rel, ty, src) = k;
    let (p1, p2) = (ops[1] as u32, ops[2] as u32);
    if p1 == p2 {
        return Err(trap(TRAP_ILL));
    }
    let (a, bv, nat) = match src {
        CmpSrc::Reg => (
            gr_get(b, ops[3] as u32),
            gr_get(b, ops[4] as u32),
            nat2(b, ops[3] as u32, ops[4] as u32),
        ),
        CmpSrc::Imm => (
            sext(ops[3], 8),
            gr_get(b, ops[4] as u32),
            nat_get(b, ops[4] as u32),
        ),
        CmpSrc::Zero => (gr_get(b, ops[3] as u32), 0, nat_get(b, ops[3] as u32)),
    };
    let r = rel_eval(rel, a, bv, w4);
    pr_pair_update(b, p1, p2, ty, r, nat);
    Ok(())
}

/// tbit/tnat/tf の実行。tbit は pos6 即値のビット、tnat は r3 の
/// NaT、tf は cpuid[4] の feature（32-63 は未定義で常に 0）。
fn exec_test(b: &mut InterpBackend, k: (TKind, bool, CTy), ops: &[u64]) -> Result<(), InterpExit> {
    let (kind, nz, ty) = k;
    let (p1, p2) = (ops[1] as u32, ops[2] as u32);
    if p1 == p2 {
        return Err(trap(TRAP_ILL));
    }
    let r3 = ops[3] as u32;
    let (bit, nat) = match kind {
        TKind::Tbit => ((gr_get(b, r3) >> ops[4]) & 1 != 0, nat_get(b, r3)),
        TKind::Tnat => (nat_get(b, r3), false),
        TKind::Tf => (false, false),
    };
    let r = if nz { bit } else { !bit };
    pr_pair_update(b, p1, p2, ty, r, nat);
    Ok(())
}

/// `cmp` / `tbit` / `tnat` / `tf` 命令を実行する。処理したら `Ok(true)` を返す。
pub(super) fn try_exec_cmp(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
) -> Result<bool, InterpExit> {
    if let Some(k) = cmp_kind(insn) {
        exec_cmp(b, k, ops)?;
        return Ok(true);
    }
    if let Some(k) = test_kind(insn) {
        exec_test(b, k, ops)?;
        return Ok(true);
    }
    Ok(false)
}
