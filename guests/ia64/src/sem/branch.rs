// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 の分岐命令（通常分岐・コール/リターン・ループ分岐）である。

use polyisa_engine::interp::{Ctrl, InterpBackend, InterpExit};

use crate::{Insn, ar, cfm_bit};

use super::rse::{base_idx, gr_bot, gr_bot_ref, rse_load, rse_move};
use super::state::{
    TRAP_ILL, ar_ref, br_ref, cf, cf_put, cfm_ref, get64, gr_base_ref, mask, pr_bit, pred, set64,
    sext, trap,
};

/// LC/EC/RRB/PR[63] を qp に関わらず書き、wtop/wexit は EC/
/// RRB/PR[63] を同じく書く）。
pub(super) fn is_loop_br(insn: Insn) -> bool {
    matches!(
        insn,
        Insn::BrCloop | Insn::BrCtop | Insn::BrCexit | Insn::BrWtop | Insn::BrWexit
    )
}

/// rotate_regs(): 各 RRB を対応回転域の大きさを法に 1 減らす
/// （GR: 8·sor（sor==0 なら据え置き）、FR: 96、PR: 48）。
/// Ref: SPEC-IA64-SDM (Rev 2.3) Vol3 疑似コード関数表。
fn rotate_regs(b: &mut InterpBackend) {
    let mut cfm = get64(b, cfm_ref());
    let sor = cf(cfm, cfm_bit::SOR, 4);
    if sor != 0 {
        let n = 8 * sor;
        let v = (cf(cfm, cfm_bit::RRB_GR, 7) + n - 1) % n;
        cfm = cf_put(cfm, cfm_bit::RRB_GR, 7, v);
    }
    let v = (cf(cfm, cfm_bit::RRB_FR, 7) + 95) % 96;
    cfm = cf_put(cfm, cfm_bit::RRB_FR, 7, v);
    let v = (cf(cfm, cfm_bit::RRB_PR, 6) + 47) % 48;
    cfm = cf_put(cfm, cfm_bit::RRB_PR, 6, v);
    set64(b, cfm_ref(), cfm);
}

/// ループ分岐（B2）の意味論。`ip` の下位 4 ビットはスロット番号
/// で、2 以外なら Illegal Operation fault（成立の有無に関わら
/// ず）。戻り値のエラーは TRAP_ILL のみ。
/// Ref: SPEC-IA64-SDM (Rev 2.3) Vol3 br。
pub(super) fn exec_loop_br(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
    ip: u64,
) -> Result<(), InterpExit> {
    if ip & 0xf != 2 {
        return Err(trap(TRAP_ILL));
    }
    let lc_ref = ar_ref(ar::LC as u64).expect("lc");
    let ec_ref = ar_ref(ar::EC as u64).expect("ec");
    let (lc, ec) = (get64(b, lc_ref), get64(b, ec_ref));
    let qp = ops[0] as u32;
    let taken = match insn {
        // cloop: LC!=0 なら LC-- で成立。LC==0 では据え置き。
        Insn::BrCloop => {
            if lc != 0 {
                set64(b, lc_ref, lc - 1);
                true
            } else {
                false
            }
        }
        // ctop/cexit: LC!=0（prolog/kernel）は LC--・PR63=1・回転。
        // LC==0 && EC!=0（epilog）は EC--・PR63=0・回転。LC==EC==0
        // では PR63=0 のみ（回転停止）。
        // PR[63] は仮想（改名済み）p63 への書き込みで、rrb.pr 回転と
        // 対になって「次周の仮想 p16 に立つ」仕組みを作る。物理固定
        // ビットに書くと 3 周目以降の段述語が揃わない。
        Insn::BrCtop | Insn::BrCexit => {
            if lc != 0 {
                set64(b, lc_ref, lc - 1);
                pr_bit(b, 63, true);
                rotate_regs(b);
            } else if ec != 0 {
                set64(b, ec_ref, ec - 1);
                pr_bit(b, 63, false);
                rotate_regs(b);
            } else {
                pr_bit(b, 63, false);
            }
            let t = lc != 0 || ec > 1;
            (insn == Insn::BrCtop) == t
        }
        // wtop/wexit: qp が条件。qp==1 では回転のみ（EC 据え置き
        // kernel/prolog）、qp==0 && EC!=0 では EC--・回転、
        // qp==EC==0 では停止。PR63 は常に 0。
        _ => {
            let q = pred(b, qp);
            if q {
                pr_bit(b, 63, false);
                rotate_regs(b);
            } else if ec != 0 {
                set64(b, ec_ref, ec - 1);
                pr_bit(b, 63, false);
                rotate_regs(b);
            } else {
                pr_bit(b, 63, false);
            }
            let t = q || ec > 1;
            (insn == Insn::BrWtop) == t
        }
    };
    if taken {
        let target = (ip & !0xf).wrapping_add(sext(ops[1], 25));
        b.ctrl = Ctrl::Jump(target);
    }
    Ok(())
}

/// br.call/brl.call の共通動作。リンク（次バンドル先頭 = IP+16）
/// を b_link に置き、現 CFM を pfs.pfm、EC を pfs.pec に退避する
/// （ppl はユーザーモードで観測しない）。被呼び出し側の新規
/// フレームは呼び出し側 out 域（sof-sol、sol=sor=0、rrb=0）。
/// ar.bsp は呼び出し側 out 域の先頭＝被呼び出し側フレームの
/// 基底なので sol 個分進める（駐在域の大きさは変わらない。
/// rse_preserve_frame 相当の dirty 化は bsp の移動で表れる）。
/// Ref: SPEC-IA64-SDM (Rev 2.3) Vol3 br/brl。
fn br_call_common(b: &mut InterpBackend, link: u32, target: u64, ip: u64) {
    set64(b, br_ref(link), (ip & !0xf).wrapping_add(16));
    let cfm = get64(b, cfm_ref());
    let ec = get64(b, ar_ref(ar::EC as u64).expect("ec"));
    let pfs = (cfm & mask(38)) | ((ec & mask(6)) << 58);
    set64(b, ar_ref(ar::PFS as u64).expect("pfs"), pfs);
    let sol = cf(cfm, cfm_bit::SOL, 7);
    let sof = cf(cfm, cfm_bit::SOF, 7);
    let gb = get64(b, gr_base_ref());
    set64(b, gr_base_ref(), (gb + sol) % 96);
    let bsp = get64(b, ar_ref(ar::BSP as u64).expect("bsp"));
    set64(
        b,
        ar_ref(ar::BSP as u64).expect("bsp"),
        rse_move(bsp, sol as i64),
    );
    let mut n = cfm;
    // sol > sof の不整合 CFM（pfs 経由でしか起きない）でも
    // ホスト側で panic しないよう saturating にする。
    n = cf_put(n, cfm_bit::SOF, 7, sof.saturating_sub(sol));
    n = cf_put(n, cfm_bit::SOL, 7, 0);
    n = cf_put(n, cfm_bit::SOR, 4, 0);
    n = cf_put(n, cfm_bit::RRB_GR, 7, 0);
    n = cf_put(n, cfm_bit::RRB_FR, 7, 0);
    n = cf_put(n, cfm_bit::RRB_PR, 6, 0);
    set64(b, cfm_ref(), n);
    b.ctrl = Ctrl::Jump(target);
}

/// br.ret の共通動作。pfs.pfm/pec で CFM/EC を戻し、ar.bsp と
/// gr_base を退避時の sol 分だけ戻す。復帰フレームの基底 idx
/// が負（呼び出し側 reg が駐在域の下を回って退避済み）なら、
/// その分をバッキングストアから読み戻す強制フィルを行う
/// （rse_restore_frame + mandatory RSE loads 相当）。
/// Ref: SPEC-IA64-SDM (Rev 2.3) Vol3 br。
fn br_ret_common(b: &mut InterpBackend, target: u64) -> Result<(), InterpExit> {
    let pfs = get64(b, ar_ref(ar::PFS as u64).expect("pfs"));
    let pfm = pfs & mask(38);
    let sol = cf(pfm, cfm_bit::SOL, 7) as i64;
    let bsp_old = get64(b, ar_ref(ar::BSP as u64).expect("bsp"));
    let bsp = rse_move(bsp_old, -sol);
    let nbase = base_idx(b) as i64 - sol;
    if nbase < 0 {
        let bot = gr_bot(b) as i64;
        for j in nbase..0 {
            let off = (bot + j).rem_euclid(96) as u64;
            let a = rse_move(bsp, j - nbase);
            rse_load(b, off, a)?;
        }
        set64(b, gr_bot_ref(), (bot + nbase).rem_euclid(96) as u64);
    }
    let gb = get64(b, gr_base_ref());
    set64(b, gr_base_ref(), (gb + 96 - sol as u64 % 96) % 96);
    set64(b, ar_ref(ar::BSP as u64).expect("bsp"), bsp);
    set64(b, cfm_ref(), pfm);
    set64(b, ar_ref(ar::EC as u64).expect("ec"), (pfs >> 58) & mask(6));
    b.ctrl = Ctrl::Jump(target);
    Ok(())
}

/// B 系分岐命令を実行する。処理したら `Ok(true)` を返す。
pub(super) fn try_exec_br(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
    ip: u64,
) -> Result<bool, InterpExit> {
    match insn {
        // ---- B 系分岐（IA7）。ターゲットはバンドル基準 IP 相対
        // （tgt25c/tgt60 は <<4 済み）または BR 間接。Itanium 分岐
        // は下位 4 ビットを捨てる。予測ヒント（bwh/ih/dh/p）は
        // 受理するが無視する（docs/guests/ia64.md）。
        Insn::BrCond => {
            b.ctrl = Ctrl::Jump((ip & !0xf).wrapping_add(sext(ops[1], 25)));
        }
        Insn::BrCondInd => {
            b.ctrl = Ctrl::Jump(get64(b, br_ref(ops[1] as u32)) & !0xf);
        }
        Insn::BrCall => {
            let t = (ip & !0xf).wrapping_add(sext(ops[2], 25));
            br_call_common(b, ops[1] as u32, t, ip);
        }
        Insn::BrCallInd => {
            let t = get64(b, br_ref(ops[2] as u32)) & !0xf;
            br_call_common(b, ops[1] as u32, t, ip);
        }
        Insn::BrRet => {
            let t = get64(b, br_ref(ops[1] as u32)) & !0xf;
            br_ret_common(b, t)?;
        }
        // 分岐予測ヒント。建築状態に影響しない（nop 同値。
        // SPEC-IA64-SDM Vol3 brp）。
        Insn::Brp | Insn::BrpInd | Insn::BrpRet => {}
        Insn::BrlCond => {
            // tgt60 は <<4 済みの 64 ビット変位（bit63 が符号）。
            b.ctrl = Ctrl::Jump((ip & !0xf).wrapping_add(ops[1]));
        }
        Insn::BrlCall => {
            let t = (ip & !0xf).wrapping_add(ops[2]);
            br_call_common(b, ops[1] as u32, t, ip);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
