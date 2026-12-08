// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon の分岐・ハードウェアループ・フレーム・システム命令である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{Backend as _, W64};

use super::state::{
    Ctx, DRD, DWR, TRAP_ILL, c_get, c_set, dxr, dxr_get, get32, hwt_ref, jump, nv_src, pkt_pw,
    pkt_w, pkt_w64, pq, pval, r_get, set32, trap, ximm,
};
use crate::{Insn, cnum};

// ---- HX7: 分岐・frame の共用ヘルパ ----

/// frame 記録の読み出し。Rs が指す 8 バイトを読み（下位ワードが
/// 保存 FP、上位ワードが保存 LR）、SP を Rs+8 に戻す。返値は
/// {LR,FP} の対（下位=FP、上位=LR）。FRAMEKEY による LR の
/// XOR スクランブルは、ユーザ空間の既定値 0 で省略する。
/// Ref: SPEC-HEXAGON-PRM (V79) software stack.
fn dealloc(b: &mut InterpBackend, s: u32) -> Result<u64, InterpExit> {
    let ea = r_get(b, s);
    let frame = b.load::<W64>(u64::from(ea), DRD)?;
    pkt_w(b, 29, ea.wrapping_add(8));
    Ok(frame)
}

/// deallocframe/dealloc_return の共通部。`dd` は書き込み先の
/// 対レジスタ（偶数側の番号）。`ret` なら復元 LR への分岐を
/// 記録する。
pub(super) fn dealloc_to(
    b: &mut InterpBackend,
    dd: u32,
    s: u32,
    ret: bool,
) -> Result<(), InterpExit> {
    let frame = dealloc(b, s)?;
    pkt_w64(b, dd & !1, frame);
    if ret {
        jump(b, (frame >> 32) as u32);
    }
    Ok(())
}

/// `masked`（dual jump の先勝ち）でまるごと無視される分岐系
/// 命令か。call の LR 書き込み・dealloc_return の frame 復帰・
/// compare-jump の述語書き込みを抑止するために使う。
/// Ref: SPEC-HEXAGON-PRM (V79) Section 9.7.
pub(super) fn branch_insn(insn: Insn) -> bool {
    matches!(
        insn,
        Insn::JumpPcrel
            | Insn::JumpPq
            | Insn::JumpPqn
            | Insn::CallPcrel
            | Insn::CallPq
            | Insn::Jumpr
            | Insn::JumprPq
            | Insn::JumprPqn
            | Insn::Callr
            | Insn::CallrPq
            | Insn::RcjNe
            | Insn::RcjGe
            | Insn::RcjEq
            | Insn::RcjLe
            | Insn::CjEqi
            | Insn::CjGti
            | Insn::CjGtui
            | Insn::CjEqi1
            | Insn::CjGti1
            | Insn::CjTst
            | Insn::CjEqr
            | Insn::CjGtr
            | Insn::CjGtur
            | Insn::NvjEqr
            | Insn::NvjGtr
            | Insn::NvjGtur
            | Insn::NvjGtrr
            | Insn::NvjGturr
            | Insn::NvjEqi
            | Insn::NvjGti
            | Insn::NvjGtui
            | Insn::NvjTst
            | Insn::NvjEqi1
            | Insn::NvjGti1
            | Insn::TjI
            | Insn::TjR
            | Insn::Deallocret
            | Insn::DeallocretPq
            | Insn::DeallocretPqn
            | Insn::DxL2Jumpr
            | Insn::DxL2Deallocret
    )
}

pub(super) fn exec_control(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
    cx: &Ctx,
) -> Result<(), InterpExit> {
    let jump_off = |raw: u64, shift: u32, bits: u32| -> u32 { ximm(cx.ext, raw, shift, bits) };
    match insn {
        Insn::JumpPcrel => {
            let off = jump_off(ops[0], 2, 24);
            jump(b, cx.pc.wrapping_add(off));
        }
        Insn::CallPcrel => {
            pkt_w(b, 31, cx.next);
            let off = jump_off(ops[0], 2, 24);
            jump(b, cx.pc.wrapping_add(off));
        }
        Insn::Jumpr => jump(b, r_get(b, ops[0] as u32)),
        Insn::Callr => {
            pkt_w(b, 31, cx.next);
            jump(b, r_get(b, ops[0] as u32));
        }
        // hintjr は予測ヒントで建築状態を変えない。
        Insn::Hintjr => {}
        // pause(#u) は休眠要求を hwt に残すだけで建築状態を
        // 変えない（単スレッド経路では発行モデルが要求を見ない
        // ので no-op と同じ効果）。
        // Ref: SPEC-HEXAGON-PRM (V79) pause.
        Insn::Pause => {
            let h = get32(b, hwt_ref()) & !crate::threads::hwt::TID;
            set32(
                b,
                hwt_ref(),
                h | crate::threads::hwt::PAUSE | ((ops[0] as u32) << crate::threads::hwt::COUNT),
            );
        }
        // barrier/syncht はメモリ順序フェンス。逐次実行の単一
        // エンジンでは建築状態を変えない。
        Insn::Barrier | Insn::Syncht => {}
        // ---- HX7: 述語条件分岐 ----
        // `if ([!]Pu[.new]) jump/call`（ops = target, p, 否定）。
        // :t/:nt の予測桁は建築状態を変えない。
        Insn::JumpPq | Insn::JumpPqn => {
            let new = matches!(insn, Insn::JumpPqn);
            if pq(b, ops[1], ops[2], new) {
                let off = jump_off(ops[0], 2, 17);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        Insn::CallPq => {
            if pq(b, ops[1], ops[2], false) {
                pkt_w(b, 31, cx.next);
                let off = jump_off(ops[0], 2, 17);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        Insn::JumprPq | Insn::JumprPqn => {
            let new = matches!(insn, Insn::JumprPqn);
            if pq(b, ops[1], ops[2], new) {
                jump(b, r_get(b, ops[0] as u32));
            }
        }
        Insn::CallrPq => {
            if pq(b, ops[1], ops[2], false) {
                pkt_w(b, 31, cx.next);
                jump(b, r_get(b, ops[0] as u32));
            }
        }
        // `if (Rs {!=,>=,==,<=} #0) jump`（ops = s, target）。
        Insn::RcjNe => {
            if r_get(b, ops[0] as u32) != 0 {
                let off = jump_off(ops[1], 2, 15);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        Insn::RcjGe => {
            if r_get(b, ops[0] as u32) as i32 >= 0 {
                let off = jump_off(ops[1], 2, 15);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        Insn::RcjEq => {
            if r_get(b, ops[0] as u32) == 0 {
                let off = jump_off(ops[1], 2, 15);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        Insn::RcjLe => {
            if r_get(b, ops[0] as u32) as i32 <= 0 {
                let off = jump_off(ops[1], 2, 15);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        // 複合 compare-jump。比較結果の述語を書き、条件成立で
        // 分岐する（ops = s, 即値, pd, 否定, target）。
        Insn::CjEqi | Insn::CjGti | Insn::CjGtui => {
            // j4/j4t は部分集合符号（r0-7/r16-23）。
            let rs = dxr_get(b, ops[0]);
            let u = ops[1] as u32;
            let v = match insn {
                Insn::CjEqi => rs == u,
                Insn::CjGti => (rs as i32) > (u as i32),
                _ => rs > u,
            };
            pkt_pw(b, ops[2] as u32, pval(v));
            if v != (ops[3] != 0) {
                let off = jump_off(ops[4], 2, 11);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        // 固定即値形（ops = s, pd, 否定, target）。
        Insn::CjEqi1 | Insn::CjGti1 | Insn::CjTst => {
            let rs = dxr_get(b, ops[0]);
            let v = match insn {
                Insn::CjEqi1 => rs == u32::MAX,
                Insn::CjGti1 => (rs as i32) > -1,
                _ => rs & 1 != 0,
            };
            pkt_pw(b, ops[1] as u32, pval(v));
            if v != (ops[2] != 0) {
                let off = jump_off(ops[3], 2, 11);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        // レジスタ形（ops = s, t, pd, 否定, target）。
        Insn::CjEqr | Insn::CjGtr | Insn::CjGtur => {
            let rs = dxr_get(b, ops[0]);
            let rt = dxr_get(b, ops[1]);
            let v = match insn {
                Insn::CjEqr => rs == rt,
                Insn::CjGtr => (rs as i32) > (rt as i32),
                _ => rs > rt,
            };
            pkt_pw(b, ops[2] as u32, pval(v));
            if v != (ops[3] != 0) {
                let off = jump_off(ops[4], 2, 11);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        // new-value compare-jump（ops = nt3, t, 否定, target。
        // nt3 は生産距離の 2 倍）。述語は書かず比較だけで分岐する。
        Insn::NvjEqr
        | Insn::NvjGtr
        | Insn::NvjGtur
        | Insn::NvjGtrr
        | Insn::NvjGturr
        | Insn::NvjEqi
        | Insn::NvjGti
        | Insn::NvjGtui
        | Insn::NvjTst
        | Insn::NvjEqi1
        | Insn::NvjGti1 => {
            let nt3 = ops[0];
            if nt3 == 0 || nt3 & 1 != 0 {
                return Err(trap(TRAP_ILL));
            }
            let ns = nv_src(b, cx.pos, nt3 >> 1)?;
            let t = ops[1] as u32;
            let v = match insn {
                Insn::NvjEqr => ns == r_get(b, t),
                Insn::NvjGtr => (ns as i32) > (r_get(b, t) as i32),
                Insn::NvjGtur => ns > r_get(b, t),
                Insn::NvjGtrr => (r_get(b, t) as i32) > (ns as i32),
                Insn::NvjGturr => r_get(b, t) > ns,
                Insn::NvjEqi => ns == t,
                Insn::NvjGti => (ns as i32) > (t as i32),
                Insn::NvjGtui => ns > t,
                Insn::NvjTst => ns & 1 != 0,
                Insn::NvjEqi1 => ns == u32::MAX,
                _ => (ns as i32) > -1,
            };
            if v != (ops[2] != 0) {
                let off = jump_off(ops[3], 2, 11);
                jump(b, cx.pc.wrapping_add(off));
            }
        }
        // 転送ジャンプ（`Rd=#U6; jump` / `Rd=Rs; jump`）。
        Insn::TjI => {
            pkt_w(b, dxr(ops[0]), ops[1] as u32);
            let off = jump_off(ops[2], 2, 11);
            jump(b, cx.pc.wrapping_add(off));
        }
        Insn::TjR => {
            pkt_w(b, dxr(ops[1]), dxr_get(b, ops[0]));
            let off = jump_off(ops[2], 2, 11);
            jump(b, cx.pc.wrapping_add(off));
        }
        // ---- HX8: ハードウェアループ宣言 ----
        // loopN(start,count): SAn = 宣言パケット先頭 +
        // PC 相対オフセット（extender 併合時も 32 ビット
        // PC 相対のまま。jump と同じ規則）、LCn = U10 即値
        // または Rs。loop0 が内側、loop1 が外側。反復の進行
        // （LC 減算・SA 復帰）は終端パケットの commit が担う。
        // Ref: SPEC-HEXAGON-PRM (V79) hw loops.
        Insn::Loop0i | Insn::Loop1i | Insn::Loop0r | Insn::Loop1r => {
            let sa = cx.pc.wrapping_add(ximm(cx.ext, ops[0], 2, 9));
            let lc = if matches!(insn, Insn::Loop0i | Insn::Loop1i) {
                ops[1] as u32
            } else {
                r_get(b, ops[1] as u32)
            };
            let (s, l) = if matches!(insn, Insn::Loop0i | Insn::Loop0r) {
                (cnum::SA0, cnum::LC0)
            } else {
                (cnum::SA1, cnum::LC1)
            };
            c_set(b, u64::from(s), sa)?;
            c_set(b, u64::from(l), lc)?;
        }
        // frame の構築・解除・復帰。`masked` は冒頭で裁く。
        Insn::Allocframe => {
            let x = ops[0] as u32;
            let frame = ops[1] as u32;
            let ea = r_get(b, x).wrapping_sub(8);
            let pair = u64::from(r_get(b, 30)) | (u64::from(r_get(b, 31)) << 32);
            b.store::<W64>(u64::from(ea), pair, DWR)?;
            pkt_w(b, 30, ea);
            pkt_w(b, x, ea.wrapping_sub(frame));
        }
        Insn::Deallocframe => dealloc_to(b, ops[0] as u32, ops[1] as u32, false)?,
        Insn::Deallocret => dealloc_to(b, ops[0] as u32, ops[1] as u32, true)?,
        Insn::DeallocretPq | Insn::DeallocretPqn => {
            let new = matches!(insn, Insn::DeallocretPqn);
            if pq(b, ops[2], ops[3], new) {
                dealloc_to(b, ops[0] as u32, ops[1] as u32, true)?;
            }
        }
        Insn::Trap0 => return Err(trap(ops[0])),
        // trap1 は monitor 系のトラップ。ユーザモードでは例外と
        // して OS パーソナリティに委ねる（code = 0x100|u で
        // trap0 と区別。trap2 は PRM に存在しない）。
        Insn::Trap1 => return Err(trap(0x100 | ops[1])),
        Insn::Rdcr => pkt_w(b, ops[0] as u32, c_get(b, ops[1])?),
        Insn::Wrcr => c_set(b, ops[0], r_get(b, ops[1] as u32))?,
        // extender はフェッチ層で対結合済み。単独では来ない。
        Insn::Immext => return Err(trap(TRAP_ILL)),
        _ => unreachable!(),
    }
    Ok(())
}
