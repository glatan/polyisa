// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 分岐・ループ分岐・述語実行・レジスタフレーム（alloc/cover/clrrrb）のテストである（IA7）。

use super::harness::{
    CFM_OFF, CPU, GB_OFF, PFS_OFF, arv, cff, env2, gr, set_arv, slot_roundtrip, x, xerr,
};
use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::{Ctrl, InterpExit};
use polyisa_guest_ia64::bundle::Unit;
use polyisa_guest_ia64::*;
use polyisa_sem::Backend as _;

// ---- 段階21 IA7: 分岐・ループ分岐・述語実行・フレーム最小モデル ----
// br/brl 系の全形式・call/ret のリンクと pfs/cfm/gr_base・ループの
// lc/ec/rrb/PR63・回転改名・qp 規則を確かめる。exec の ip 引数は
// バンドルアドレス|スロット番号（ループ分岐はスロット 2 = 0x1002）。
// Ref: SPEC-IA64-SDM (Rev 2.3).

const LC_OFF: usize = core::mem::offset_of!(CpuState, lc);
const EC_OFF: usize = core::mem::offset_of!(CpuState, ec);

/// exec をスロット `s` の ip で呼ぶ。
fn xs(env: &mut BareEnv, insn: Insn, w: u128, s: u64) -> bool {
    sem::exec(&mut env.backend, insn, w, 0x1000 | s).unwrap()
}

fn xs_err(env: &mut BareEnv, insn: Insn, w: u128, s: u64) -> u64 {
    match sem::exec(&mut env.backend, insn, w, 0x1000 | s).unwrap_err() {
        InterpExit::Exception(e) => e.code,
        e => panic!("trap 以外の退出: {e:?}"),
    }
}

fn taken(env: &BareEnv) -> Option<u64> {
    match env.backend.ctrl {
        Ctrl::Jump(t) => Some(t),
        _ => None,
    }
}

#[test]
fn ia7_branch_forms_decode() {
    // IP 相対・間接・call・ret・ループ・予測・長分岐の各形式を
    // エンコード→デコード→逆アセンブルで往復する。
    slot_roundtrip(
        Unit::B,
        encode_br_cond_ind(&[0, 3]),
        Insn::BrCondInd,
        "br.cond b3",
    );
    slot_roundtrip(
        Unit::B,
        encode_br_call(&[0, 1, 0x40]),
        Insn::BrCall,
        "br.call b1",
    );
    slot_roundtrip(
        Unit::B,
        encode_br_call_ind(&[0, 6, 2]),
        Insn::BrCallInd,
        "br.call b6 = b2",
    );
    slot_roundtrip(Unit::B, encode_br_ret(&[0, 5]), Insn::BrRet, "br.ret b5");
    slot_roundtrip(Unit::B, encode_br_ia(&[0, 2]), Insn::BrIa, "br.ia b2");
    slot_roundtrip(
        Unit::B,
        encode_br_cloop(&[0, 0x40]),
        Insn::BrCloop,
        "br.cloop",
    );
    slot_roundtrip(Unit::B, encode_br_ctop(&[0, 0x40]), Insn::BrCtop, "br.ctop");
    slot_roundtrip(
        Unit::B,
        encode_br_cexit(&[0, 0x40]),
        Insn::BrCexit,
        "br.cexit",
    );
    slot_roundtrip(Unit::B, encode_br_wtop(&[0, 0x40]), Insn::BrWtop, "br.wtop");
    slot_roundtrip(
        Unit::B,
        encode_br_wexit(&[0, 0x40]),
        Insn::BrWexit,
        "br.wexit",
    );
    slot_roundtrip(Unit::B, encode_brp(&[0, 0x40, 0x1230]), Insn::Brp, "brp");
    slot_roundtrip(Unit::B, encode_brp_ind(&[2, 0x1230]), Insn::BrpInd, "brp");
    slot_roundtrip(
        Unit::B,
        encode_brp_ret(&[6, 0x1230]),
        Insn::BrpRet,
        "brp.ret",
    );
    // ヒント桁は受理される（無視する近似）。
    let w = encode_br_cond(&[0, 0x40]).unwrap();
    assert_eq!(
        bundle::decode_slot(Unit::B, w | (0b110u128 << 33), CPU),
        Some(Insn::BrCond)
    );
    // X 系: brl.cond / brl.call（82 ビット語、Unit::X 文脈）。
    slot_roundtrip(
        Unit::X,
        encode_brl_cond(&[0, 0x4000]),
        Insn::BrlCond,
        "brl.cond",
    );
    slot_roundtrip(
        Unit::X,
        encode_brl_call(&[0, 1, 0x4000]),
        Insn::BrlCall,
        "brl.call",
    );
}

#[test]
fn ia7_indirect_branch() {
    let mut env = env2();
    // BR 間接。ターゲットの下位 4 ビットは捨てる。
    env.backend.set(sem::br_ref(2), 0x2043);
    x(
        &mut env,
        Insn::BrCondInd,
        encode_br_cond_ind(&[0, 2]).unwrap(),
    );
    assert_eq!(taken(&env), Some(0x2040));
    // qp 偽では飛ばない。
    env.backend.ctrl = Ctrl::Fallthrough;
    let ok = x(
        &mut env,
        Insn::BrCondInd,
        encode_br_cond_ind(&[6, 2]).unwrap(),
    );
    assert!(!ok);
    assert_eq!(taken(&env), None);
}

#[test]
fn ia7_call_link_and_frame() {
    let mut env = env2();
    // 呼び出し側フレーム sof=10, sol=4, sor=0, EC=3。
    let cfm0 = 10 | (4 << 7);
    env.backend.set(sem::cfm_ref(), cfm0);
    set_arv(&mut env, EC_OFF, 3);
    x(
        &mut env,
        Insn::BrCall,
        encode_br_call(&[0, 1, 0x40]).unwrap(),
    );
    assert_eq!(taken(&env), Some(0x1040));
    // リンク値 = 次バンドル先頭（IP+16）。
    assert_eq!(env.backend.get(sem::br_ref(1)), 0x1010);
    // pfs = 旧 cfm（pfm）| ec<<58（pec）。
    assert_eq!(arv(&mut env, PFS_OFF), cfm0 | (3u64 << 58));
    // 新 CFM: sof=sof-sol=6、sol=sor=0、rrb 全クリア。
    assert_eq!(arv(&mut env, CFM_OFF), 6);
    // フレーム基底が sol 分進む。
    assert_eq!(arv(&mut env, GB_OFF), 4);
    // qp 偽の call はリンクもフレームも書かない。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), cfm0);
    let ok = x(
        &mut env,
        Insn::BrCall,
        encode_br_call(&[6, 1, 0x40]).unwrap(),
    );
    assert!(!ok);
    assert_eq!(env.backend.get(sem::br_ref(1)), 0);
    assert_eq!(arv(&mut env, CFM_OFF), cfm0);
    assert_eq!(arv(&mut env, GB_OFF), 0);
}

#[test]
fn ia7_indirect_call_and_ret() {
    let mut env = env2();
    let cfm0 = 10 | (4 << 7);
    env.backend.set(sem::cfm_ref(), cfm0);
    set_arv(&mut env, EC_OFF, 5);
    env.backend.set(sem::br_ref(3), 0x5007);
    x(
        &mut env,
        Insn::BrCallInd,
        encode_br_call_ind(&[0, 6, 3]).unwrap(),
    );
    // ターゲットの下位 4 ビットは捨てる。
    assert_eq!(taken(&env), Some(0x5000));
    assert_eq!(env.backend.get(sem::br_ref(6)), 0x1010);
    assert_eq!(arv(&mut env, GB_OFF), 4);
    // ret: pfs に戻すフレームを仕込み、b0 経由で戻る。
    let mut env = env2();
    let pfm = 20 | (6 << 7) | (1 << 14); // sof=20 sol=6 sor=1
    set_arv(&mut env, PFS_OFF, pfm | (7u64 << 58));
    env.backend.set(sem::cfm_ref(), 5);
    set_arv(&mut env, GB_OFF, 6);
    env.backend.set(sem::br_ref(0), 0x8003);
    x(&mut env, Insn::BrRet, encode_br_ret(&[0, 0]).unwrap());
    assert_eq!(taken(&env), Some(0x8000));
    assert_eq!(arv(&mut env, CFM_OFF), pfm);
    assert_eq!(arv(&mut env, EC_OFF), 7);
    // gr_base が sol 分戻る（6-6=0）。
    assert_eq!(arv(&mut env, GB_OFF), 0);
}

#[test]
fn ia7_cloop() {
    let mut env = env2();
    // LC!=0 → LC-- で成立。ターゲットはバンドル基準 IP 相対。
    set_arv(&mut env, LC_OFF, 3);
    xs(
        &mut env,
        Insn::BrCloop,
        encode_br_cloop(&[0, 0x40]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1040));
    assert_eq!(arv(&mut env, LC_OFF), 2);
    // LC==0 → 不成立、LC 据え置き。
    env.backend.ctrl = Ctrl::Fallthrough;
    set_arv(&mut env, LC_OFF, 0);
    xs(
        &mut env,
        Insn::BrCloop,
        encode_br_cloop(&[0, 0x40]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), None);
    assert_eq!(arv(&mut env, LC_OFF), 0);
    // qp 場が偽の述語を指しても LC は書かれ、LC!=0 なら成立する
    // （cloop は qp を条件にも抑制にも使わない）。
    env.backend.ctrl = Ctrl::Fallthrough;
    set_arv(&mut env, LC_OFF, 3);
    xs(
        &mut env,
        Insn::BrCloop,
        encode_br_cloop(&[6, 0x40]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1040));
    assert_eq!(arv(&mut env, LC_OFF), 2);
    // スロット 2 限定。0/1 は成立の有無に関わらず TRAP_ILL。
    let w = encode_br_cloop(&[0, 0x40]).unwrap();
    assert_eq!(xs_err(&mut env, Insn::BrCloop, w, 0), sem::TRAP_ILL);
    assert_eq!(xs_err(&mut env, Insn::BrCloop, w, 1), sem::TRAP_ILL);
    // qp 偽の述語を指してもスロット規則は同じ。
    let w = encode_br_cloop(&[6, 0x40]).unwrap();
    assert_eq!(xs_err(&mut env, Insn::BrCloop, w, 0), sem::TRAP_ILL);
}

#[test]
fn ia7_ctop_cexit() {
    let mut env = env2();
    // sof=16, sor=4（回転域 32）。LC=5 → prolog/kernel:
    // LC--・PR63=1・RRB--、ctop は成立。
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, LC_OFF, 5);
    xs(
        &mut env,
        Insn::BrCtop,
        encode_br_ctop(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    assert_eq!(arv(&mut env, LC_OFF), 4);
    // PR[63]=1 は仮想 p63 への書き込み（rrb.pr=0 では物理 63 に一致）。
    // 回転後は物理 63 が仮想 p16=次段 kernel 述語として読める。
    assert_ne!(env.backend.get(sem::pr_ref()) & (1 << 63), 0);
    assert!(sem::pred(&env.backend, 16));
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    assert_eq!(cff(&mut env, cfm_bit::RRB_FR, 7), 95);
    assert_eq!(cff(&mut env, cfm_bit::RRB_PR, 6), 47);
    // 2 周目: rrb.pr=47 のまま仮想 p63 に書くと物理 62 に落ち、
    // 回転で rrb.pr=46 になり仮想 p16 は再び 1（段述語が継続）。
    // 物理固定ビットに書く実装だと 3 周目以降が揃わない。
    set_arv(&mut env, LC_OFF, 5);
    xs(
        &mut env,
        Insn::BrCtop,
        encode_br_ctop(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(cff(&mut env, cfm_bit::RRB_PR, 6), 46);
    assert!(sem::pred(&env.backend, 16));
    assert!(sem::pred(&env.backend, 17));
    // epilog: LC=0, EC=3 → EC>1 で ctop 成立・EC--・RRB--・PR63=0。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 3);
    xs(
        &mut env,
        Insn::BrCtop,
        encode_br_ctop(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    assert_eq!(arv(&mut env, EC_OFF), 2);
    // PR[63]=0 は仮想 p63 への書き込み（rrb.pr=0 で物理 63 と一致）。
    assert_eq!(env.backend.get(sem::pr_ref()) & (1 << 63), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    // 最終周: LC=0, EC=1 → ctop 不成立だが EC--・最終回転は走る。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 1);
    xs(
        &mut env,
        Insn::BrCtop,
        encode_br_ctop(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), None);
    assert_eq!(arv(&mut env, EC_OFF), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    // cexit: LC=0, EC=1 → 成立（出口）。LC=5 では不成立。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 1);
    xs(
        &mut env,
        Insn::BrCexit,
        encode_br_cexit(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    assert_eq!(arv(&mut env, EC_OFF), 0);
    let mut env = env2();
    set_arv(&mut env, LC_OFF, 5);
    xs(
        &mut env,
        Insn::BrCexit,
        encode_br_cexit(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), None);
    assert_eq!(arv(&mut env, LC_OFF), 4);
    // sor=0 では rrb.gr は動かない（回転域なし）。
    let mut env = env2();
    env.backend
        .set(sem::cfm_ref(), 16 | (2 << 18) | (3 << 25) | (7 << 32));
    set_arv(&mut env, LC_OFF, 5);
    xs(
        &mut env,
        Insn::BrCtop,
        encode_br_ctop(&[0, 0x80]).unwrap(),
        2,
    );
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 2);
    assert_eq!(cff(&mut env, cfm_bit::RRB_FR, 7), 2); // (3+95)%96
    assert_eq!(cff(&mut env, cfm_bit::RRB_PR, 6), 6); // (7+47)%48
}

#[test]
fn ia7_wtop_wexit() {
    // wtop: qp=1 → kernel。成立・EC 据え置き・RRB--・PR63=0。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    sem::pr_set(&mut env.backend, 1 << 6);
    set_arv(&mut env, EC_OFF, 3);
    xs(
        &mut env,
        Insn::BrWtop,
        encode_br_wtop(&[6, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    assert_eq!(arv(&mut env, EC_OFF), 3);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    // wtop: qp=0, EC=3 → EC>1 で成立・EC--・回転。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 3);
    xs(
        &mut env,
        Insn::BrWtop,
        encode_br_wtop(&[6, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    assert_eq!(arv(&mut env, EC_OFF), 2);
    // wtop: qp=0, EC=1 → 不成立だが EC--・最終回転は走る。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 1);
    xs(
        &mut env,
        Insn::BrWtop,
        encode_br_wtop(&[6, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), None);
    assert_eq!(arv(&mut env, EC_OFF), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    // wexit: qp=0, EC=1 → 成立（出口）。qp=1 では不成立だが
    // 回転は走る（kernel 継続の副作用）。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    set_arv(&mut env, EC_OFF, 1);
    xs(
        &mut env,
        Insn::BrWexit,
        encode_br_wexit(&[6, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), Some(0x1080));
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 14));
    sem::pr_set(&mut env.backend, 1 << 6);
    xs(
        &mut env,
        Insn::BrWexit,
        encode_br_wexit(&[6, 0x80]).unwrap(),
        2,
    );
    assert_eq!(taken(&env), None);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 31);
    // スロット 0 では qp 真偽に関わらず TRAP_ILL。
    let w = encode_br_wtop(&[6, 0x80]).unwrap();
    assert_eq!(xs_err(&mut env, Insn::BrWtop, w, 0), sem::TRAP_ILL);
}

#[test]
fn ia7_rotation_renames() {
    let mut env = env2();
    // cfm: sof=16, sol=4, sor=1（末尾 8 個が回転域）, rrb.gr=2。
    // 仮想 r40（回転域先頭 off=8）→ 物理 32+((8+2)%8+0)= r42。
    // 回転域外の r36（off=4）は素通りで物理 32+4=r36。
    env.backend
        .set(sem::cfm_ref(), 16 | (4 << 7) | (1 << 14) | (2 << 18));
    env.backend.set(sem::gr_ref(42), 0x1234);
    env.backend.set(sem::gr_ref(36), 0x5678);
    assert_eq!(sem::gr_get(&env.backend, 40), 0x1234);
    assert_eq!(sem::gr_get(&env.backend, 36), 0x5678);
    // 書き込みも同じ改名を通る。
    sem::gr_set(&mut env.backend, 47, 0x9abc); // off=15 → 32+((15-8+2)%8+8)=32+9=41
    assert_eq!(env.backend.get(sem::gr_ref(41)), 0x9abc);
    // rrb.pr: 仮想 p16 → 物理 16+((16-16+5)%48)=21。
    env.backend.set(sem::cfm_ref(), 16 | (5 << 32));
    env.backend.set(sem::pr_ref(), 1 << 21);
    assert!(sem::pred(&env.backend, 16));
    assert!(!sem::pred(&env.backend, 21)); // 仮想 21→物理 26
    // gr_base: フレーム基底がずれると写先もずれる。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 16 | (4 << 7));
    set_arv(&mut env, GB_OFF, 10);
    env.backend.set(sem::gr_ref(42), 0x77); // 32+((10+0)%96)
    assert_eq!(sem::gr_get(&env.backend, 32), 0x77);
}

#[test]
fn ia7_brl() {
    let mut env = env2();
    // tgt60 は <<4 済み変位。正・負の両方でバンドル基準 IP 相対。
    x(
        &mut env,
        Insn::BrlCond,
        encode_brl_cond(&[0, 0x4000]).unwrap(),
    );
    assert_eq!(taken(&env), Some(0x5000));
    env.backend.ctrl = Ctrl::Fallthrough;
    x(
        &mut env,
        Insn::BrlCond,
        encode_brl_cond(&[0, (-0x20i64) as u64]).unwrap(),
    );
    assert_eq!(taken(&env), Some(0x0fe0));
    // brl.call もリンクとフレーム効果を持つ。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 10 | (4 << 7));
    x(
        &mut env,
        Insn::BrlCall,
        encode_brl_call(&[0, 1, 0x4000]).unwrap(),
    );
    assert_eq!(taken(&env), Some(0x5000));
    assert_eq!(env.backend.get(sem::br_ref(1)), 0x1010);
    assert_eq!(arv(&mut env, CFM_OFF), 6);
    // Itanium 2 専用。itanium のみではデコードしない。
    let w = encode_brl_cond(&[0, 0x100]).unwrap();
    assert_eq!(bundle::decode_slot(Unit::X, w, FEAT_ITANIUM), None);
    assert_eq!(bundle::decode_slot(Unit::X, w, CPU), Some(Insn::BrlCond));
}

#[test]
fn ia7_brp_is_noop() {
    let mut env = env2();
    set_arv(&mut env, LC_OFF, 5);
    set_arv(&mut env, EC_OFF, 3);
    x(&mut env, Insn::Brp, encode_brp(&[0, 0x40, 0x1230]).unwrap());
    x(
        &mut env,
        Insn::BrpInd,
        encode_brp_ind(&[2, 0x1230]).unwrap(),
    );
    x(
        &mut env,
        Insn::BrpRet,
        encode_brp_ret(&[6, 0x1230]).unwrap(),
    );
    // 建築状態に影響しない。
    assert_eq!(arv(&mut env, LC_OFF), 5);
    assert_eq!(arv(&mut env, EC_OFF), 3);
    assert_eq!(taken(&env), None);
}

#[test]
fn ia7_br_ia_traps() {
    let mut env = env2();
    // br.ia は IA-32 モード遷移。ユーザーモード範囲外なので
    // qp 場の真偽に関わらず常に TRAP_ILL。
    assert_eq!(
        xerr(&mut env, Insn::BrIa, encode_br_ia(&[0, 2]).unwrap()),
        sem::TRAP_ILL
    );
    assert_eq!(
        xerr(&mut env, Insn::BrIa, encode_br_ia(&[6, 2]).unwrap()),
        sem::TRAP_ILL
    );
}

#[test]
fn ia7_alloc() {
    let mut env = env2();
    set_arv(&mut env, PFS_OFF, 0xdead);
    x(
        &mut env,
        Insn::Alloc,
        encode_alloc(&[33, 20, 8, 2]).unwrap(),
    );
    // r1 = 旧 ar.pfs、CFM は即時更新。
    assert_eq!(gr(&env, 33), 0xdead);
    assert_eq!(cff(&mut env, cfm_bit::SOF, 7), 20);
    assert_eq!(cff(&mut env, cfm_bit::SOL, 7), 8);
    assert_eq!(cff(&mut env, cfm_bit::SOR, 4), 2);
    // sof>96 / sol>sof / sor*8>sof は不正命令。
    assert_eq!(
        xerr(
            &mut env,
            Insn::Alloc,
            encode_alloc(&[33, 97, 0, 0]).unwrap()
        ),
        sem::TRAP_ILL
    );
    assert_eq!(
        xerr(
            &mut env,
            Insn::Alloc,
            encode_alloc(&[33, 10, 20, 0]).unwrap()
        ),
        sem::TRAP_ILL
    );
    assert_eq!(
        xerr(
            &mut env,
            Insn::Alloc,
            encode_alloc(&[33, 10, 0, 2]).unwrap()
        ),
        sem::TRAP_ILL
    );
    // sor を変えるとき rrb が残っていれば予約場フォールト。
    let mut env = env2();
    env.backend.set(sem::cfm_ref(), 20 | (1 << 18));
    assert_eq!(
        xerr(
            &mut env,
            Insn::Alloc,
            encode_alloc(&[33, 20, 0, 2]).unwrap()
        ),
        sem::TRAP_ILL
    );
}

#[test]
fn ia7_cover_and_clrrrb() {
    let mut env = env2();
    // cover: 旧フレーム（sof=12）を丸ごと保存域にして CFM=0。
    env.backend.set(sem::cfm_ref(), 12 | (5 << 7) | (1 << 14));
    x(&mut env, Insn::Cover, encode_cover(&[]).unwrap());
    assert_eq!(arv(&mut env, CFM_OFF), 0);
    assert_eq!(arv(&mut env, GB_OFF), 12);
    // clrrrb は全 rrb を、clrrrb.pr は rrb.pr だけをクリアする。
    let mut env = env2();
    let cfm0 = 16 | (4 << 7) | (1 << 14) | (3 << 18) | (7 << 25) | (9 << 32);
    env.backend.set(sem::cfm_ref(), cfm0);
    x(&mut env, Insn::ClrrrbPr, encode_clrrrb_pr(&[]).unwrap());
    assert_eq!(cff(&mut env, cfm_bit::RRB_PR, 6), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 3);
    assert_eq!(cff(&mut env, cfm_bit::RRB_FR, 7), 7);
    assert_eq!(cff(&mut env, cfm_bit::SOF, 7), 16);
    env.backend.set(sem::cfm_ref(), cfm0);
    x(&mut env, Insn::Clrrrb, encode_clrrrb(&[]).unwrap());
    assert_eq!(cff(&mut env, cfm_bit::RRB_GR, 7), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_FR, 7), 0);
    assert_eq!(cff(&mut env, cfm_bit::RRB_PR, 6), 0);
    assert_eq!(cff(&mut env, cfm_bit::SOF, 7), 16);
}
