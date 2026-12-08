// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC V8／V9 浮動小数点演算および VIS／VIS2 マルチメディア命令の実行テストである。

use crate::harness::{
    V9_FEATS, VIS_FEATS, dec_v8, dec_v9, dec_vis, dec_vis2, env, fget_d, fget_s, fp_env, fset_d,
    fset_s, g, v9_fp_env,
};
use polyisa_guest_sparc::sem::{self, Fpr, Gpr, Src2};
use polyisa_sem::Backend as _;

#[test]
fn fp_disabled_traps_when_ef_clear() {
    let mut env = env();
    env.backend.set(Fpr(1).state(), 0x3fc0_0000);
    // fadds %f1, %f2, %f3。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110100 << 19) | (1 << 14) | (0x41 << 5) | 2;
    let insn = dec_v8(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fadds);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x04);
}

#[test]
fn fadds_computes_single_sum() {
    let mut env = fp_env();
    fset_s(&mut env, 1, 0x3fc0_0000); // 1.5f
    fset_s(&mut env, 2, 0x4010_0000); // 2.25f
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110100 << 19) | (1 << 14) | (0x41 << 5) | 2;
    env.step(|b| sem::exec(b, dec_v8(word), word, 0)).unwrap();
    // 3.75f。
    assert_eq!(fget_s(&mut env, 3), 0x4070_0000);
}

#[test]
fn fcmpd_writes_fcc() {
    let mut env = fp_env();
    // %d2 = 1.0、%d4 = 2.0。2.0 > 1.0 なので lt=1。
    fset_d(&mut env, 2, 0x3ff0_0000_0000_0000);
    fset_d(&mut env, 4, 0x4000_0000_0000_0000);
    let word: u32 = (0b10 << 30) | (0b110101 << 19) | (2 << 14) | (0x52 << 5) | 4;
    env.step(|b| sem::exec(b, dec_v8(word), word, 0)).unwrap();
    assert_eq!(env.backend.get(sem::fsr_ref()) & (0b11 << 10), 1 << 10);
}

#[test]
fn fp_conversions() {
    let mut env = fp_env();
    // fstoi %f2(-1.5f), %f3 → -1。
    fset_s(&mut env, 2, 0xbfc0_0000);
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110100 << 19) | (0xd1 << 5) | 2;
    env.step(|b| sem::exec(b, dec_v8(word), word, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 3), (-1i32) as u32 as u64);
    // fitos %f4(42), %f5 → 42.0f。
    fset_s(&mut env, 4, 42);
    let word2: u32 = (0b10 << 30) | (5 << 25) | (0b110100 << 19) | (0xc4 << 5) | 4;
    env.step(|b| sem::exec(b, dec_v8(word2), word2, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 5), 0x4228_0000);
}

#[test]
fn ldf_stf_roundtrip() {
    let mut env = fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    fset_s(&mut env, 1, 0xdead_beef);
    // stf %f1, [%g1 + 0]。
    let word: u32 = (0b11 << 30) | (1 << 25) | (0b100100 << 19) | (1 << 14) | (1 << 13);
    env.step(|b| sem::exec(b, dec_v8(word), word, 0)).unwrap();
    // ldf [%g1 + 0], %f5。
    let word2: u32 = (0b11 << 30) | (5 << 25) | (0b100000 << 19) | (1 << 14) | (1 << 13);
    env.step(|b| sem::exec(b, dec_v8(word2), word2, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 5), 0xdead_beef);
}

#[test]
fn v9_fmovscc_moves_on_icc() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::tstate_ref(), 1 << 12); // PSTATE.PEF
    env.backend.set(sem::fprs_ref(), 0b100); // FPRS.FEF
    env.backend.set(sem::ccr_ref(), 0b0100); // icc.z=1
    fset_s(&mut env, 5, 0xdead_beef);
    // fmovscc %icc, e(cond=1), %f5, %f3。bit18=0, bit13=1, cc=0。
    let word: u32 =
        (0b10 << 30) | (3 << 25) | (0b110101 << 19) | (1 << 14) | (1 << 13) | (1 << 5) | 5;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fmovscc);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 3), 0xdead_beef);
}

#[test]
fn v9_fcmp_selects_fccn() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::tstate_ref(), 1 << 12); // PSTATE.PEF
    env.backend.set(sem::fprs_ref(), 0b100); // FPRS.FEF
    fset_s(&mut env, 2, 0x4000_0000); // 2.0f
    fset_s(&mut env, 4, 0x3f80_0000); // 1.0f
    // fcmps %fcc1, %f2, %f4 → gt=2 を fcc1（FSR bit32-33）へ。
    let word: u32 = (0b10 << 30) | (1 << 25) | (0b110101 << 19) | (2 << 14) | (0x51 << 5) | 4;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fcmps);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(env.backend.get(sem::fsr_ref()) & (0b11 << 32), 2 << 32);
    // fcc0 は動かない。
    assert_eq!(env.backend.get(sem::fsr_ref()) & (0b11 << 10), 0);
}

#[test]
fn v9_fstox_converts_single_to_i64() {
    let mut env = v9_fp_env();
    // fstox の opf は 0x81（fdtox は 0x82）。
    let word: u32 = (0b10 << 30) | (4 << 25) | (0b110100 << 19) | (0x81 << 5) | 2;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fstox);
    let word2: u32 = (0b10 << 30) | (4 << 25) | (0b110100 << 19) | (0x82 << 5) | 2;
    assert_eq!(dec_v9(word2), polyisa_guest_sparc::Insn::Fdtox);
    fset_s(&mut env, 2, 0xbfc0_0000); // -1.5f
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // -1 を 64 ビットで %d4 に書く。
    assert_eq!(fget_d(&mut env, 4), 0xffff_ffff_ffff_ffff);
}

#[test]
fn v9_odd_d_field_uses_upper_bank() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    env.backend.set(Gpr(2).state(), 0x0123_4567_89ab_cdef);
    env.step(|b| sem::stx(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // lddf [%g1 + 0], %f31 — V9 では奇数桁は上位バンクを指し、
    // フィールド 31 は %d62（スロット 31）。合法。
    let word: u32 = (0b11 << 30) | (31 << 25) | (0b100011 << 19) | (1 << 14) | (1 << 13);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::LddfI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(env.backend.get(Fpr(31).state()), 0x0123_4567_89ab_cdef);
}

#[test]
fn v8_odd_d_field_aligns_to_even() {
    let mut env = fp_env();
    fset_d(&mut env, 2, 0x3ff0_0000_0000_0000); // %d2 = 1.0
    fset_d(&mut env, 4, 0x4000_0000_0000_0000); // %d4 = 2.0
    // faddd %d2, %d4, %d31 → V8 では %d30 に畳む。
    let word: u32 = (0b10 << 30) | (31 << 25) | (0b110100 << 19) | (2 << 14) | (0x42 << 5) | 4;
    let insn = dec_v8(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Faddd);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // 3.0 = 0x40080000_00000000。
    assert_eq!(fget_d(&mut env, 30), 0x4008_0000_0000_0000);
}

#[test]
fn v9_ldfsr_preserves_fcc1_3() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    // fcc1 = gt（2）を FSR bit32-33 に置く。
    env.backend.set(sem::fsr_ref(), 2u64 << 32);
    // stf でメモリに 0x0000_0c00（fcc0=3 だけの値）を置く。
    fset_s(&mut env, 6, 0x0000_0c00);
    let st: u32 = (0b11 << 30) | (6 << 25) | (0b100100 << 19) | (1 << 14) | (1 << 13);
    env.step(|b| sem::exec(b, dec_v9(st), st, 0)).unwrap();
    // ldfsr [%g1]。
    let word: u32 = (0b11 << 30) | (0b100001 << 19) | (1 << 14) | (1 << 13);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::LdfsrI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    let fsr = env.backend.get(sem::fsr_ref());
    assert_eq!(fsr & 0xffff_ffff, 0x0c00);
    // fcc1-3 は保存される。
    assert_eq!(fsr >> 32, 2);
}

#[test]
fn v9_rdwrasi_roundtrip() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x80);
    // wrasi %g1, %g0, %asi。
    let wr: u32 = (0b10 << 30) | (3 << 25) | (0b110000 << 19) | (1 << 14);
    let insn = dec_v9(wr);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Wrasi);
    env.step(|b| sem::exec(b, insn, wr, 0)).unwrap();
    assert_eq!(env.backend.get(sem::asi_ref()), 0x80);
    // rdasi %g3。
    let rd: u32 = (0b10 << 30) | (3 << 25) | (0b101000 << 19) | (3 << 14);
    let insn = dec_v9(rd);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Rdasi);
    env.step(|b| sem::exec(b, insn, rd, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x80);
}

#[test]
fn v9_user_asi_load_and_privilege() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend.set(Gpr(5).state(), 0xdead_beef);
    env.step(|b| sem::stb(b, Gpr(5), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // nonrestricted ASI（0x80 以上）は非特権でも読める。
    env.backend.set(sem::asi_ref(), 0x80);
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b010001 << 19) | (1 << 14) | (1 << 13);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::LdubaI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 2), 0xef);
    // restricted ASI（0x80 未満）は privileged_action=0x37。
    env.backend.set(sem::asi_ref(), 0x10);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x37);
}

#[test]
fn v9_asi_reg_form_uses_asi_field() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend.set(Gpr(5).state(), 0xef);
    env.step(|b| sem::stb(b, Gpr(5), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // lduba [%g1] 0x80, %g2。asi フィールドは命令の中にある。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b010001 << 19) | (1 << 14) | (0x80 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lduba);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 2), 0xef);
    // レジスタ形でも restricted ASI は privileged_action。
    let bad: u32 = (0b11 << 30) | (2 << 25) | (0b010001 << 19) | (1 << 14) | (0x10 << 5);
    let insn = dec_v9(bad);
    let r = env.step(|b| sem::exec(b, insn, bad, 0));
    assert!(r.is_err());
}

#[test]
fn v9_rdwrgsr_and_fprs() {
    // rdgsr/wrgsr は FPU 有効が要る。
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1234_5678_9abc_def0);
    // wrgsr %g1, %g0, %gsr。
    let wr: u32 = (0b10 << 30) | (19 << 25) | (0b110000 << 19) | (1 << 14);
    let insn = dec_v9(wr);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Wrgsr);
    env.step(|b| sem::exec(b, insn, wr, 0)).unwrap();
    assert_eq!(env.backend.get(sem::gsr_ref()), 0x1234_5678_9abc_def0);
    // rdgsr %g3。
    let rd: u32 = (0b10 << 30) | (3 << 25) | (0b101000 << 19) | (19 << 14);
    let insn = dec_v9(rd);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Rdgsr);
    env.step(|b| sem::exec(b, insn, rd, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x1234_5678_9abc_def0);
    // wrfprs %g1(=0xf0), %g0, %fprs → 下位 32 ビットをそのまま保持。
    env.backend.set(Gpr(1).state(), 0xf0);
    let wr2: u32 = (0b10 << 30) | (6 << 25) | (0b110000 << 19) | (1 << 14);
    let insn = dec_v9(wr2);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Wrfprs);
    env.step(|b| sem::exec(b, insn, wr2, 0)).unwrap();
    assert_eq!(env.backend.get(sem::fprs_ref()), 0xf0);
    env.backend.set(Gpr(1).state(), 0b101);
    env.step(|b| sem::exec(b, insn, wr2, 0)).unwrap();
    assert_eq!(env.backend.get(sem::fprs_ref()), 0b101);
    // rdfprs %g3。
    let rd2: u32 = (0b10 << 30) | (3 << 25) | (0b101000 << 19) | (6 << 14);
    env.step(|b| sem::exec(b, dec_v9(rd2), rd2, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0b101);
}

#[test]
fn vis_insn_needs_vis_feature() {
    // fand %f2, %f4, %f6。V9 だけでは解読できない。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x70 << 5) | 4;
    assert!(polyisa_guest_sparc::decode_model_ex(u128::from(word), 32, true, V9_FEATS).is_none());
    assert_eq!(dec_vis(word), polyisa_guest_sparc::Insn::Fand);
    // edge8n は VIS2 専用。
    let e: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (4 << 14) | (1 << 5) | 5;
    assert!(polyisa_guest_sparc::decode_model_ex(u128::from(e), 32, true, VIS_FEATS).is_none());
    assert_eq!(dec_vis2(e), polyisa_guest_sparc::Insn::Edge8n);
    // V9 の %asi 形は V8 では解読できない。
    let lduba_i: u32 = (0b11 << 30) | (2 << 25) | (0b010001 << 19) | (1 << 14) | (1 << 13);
    assert!(
        polyisa_guest_sparc::decode_model_ex(
            u128::from(lduba_i),
            32,
            false,
            polyisa_guest_sparc::FEAT_V7 | polyisa_guest_sparc::FEAT_V8
        )
        .is_none()
    );
}

#[test]
fn vis_alignaddr_and_faligndata() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1003);
    env.backend.set(Gpr(2).state(), 0x10);
    // alignaddr %g1, %g2, %g3。rd = (rs1+rs2) & ~8、GSR.align = 和の下位3ビット。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110110 << 19) | (1 << 14) | (0x18 << 5) | 2;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Alignaddr);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x1010);
    assert_eq!(env.backend.get(sem::gsr_ref()) & 7, 3);
    // alignaddrl は GSR.align に負の和を入れる。
    let wl: u32 = (0b10 << 30) | (3 << 25) | (0b110110 << 19) | (1 << 14) | (0x1a << 5) | 2;
    env.step(|b| sem::exec(b, dec_vis(wl), wl, 0)).unwrap();
    assert_eq!(env.backend.get(sem::gsr_ref()) & 7, (-0x1013i64 & 7) as u64);
    // faligndata %f2, %f4, %f6。align=3 なら 24 ビット左の連結。
    env.backend.set(sem::gsr_ref(), 3);
    fset_d(&mut env, 2, 0x1111_2222_3333_4444);
    fset_d(&mut env, 4, 0x5555_6666_7777_8888);
    let w: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x48 << 5) | 4;
    let insn = dec_vis(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Faligndata);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    // (0x1111222233334444 << 24) | (0x5555666677778888 >> 40)
    //   = 0x22333344_44555566。
    assert_eq!(fget_d(&mut env, 6), 0x2233_3344_4455_5566);
    // align=0 なら rs1 そのもの。
    env.backend.set(sem::gsr_ref(), 0);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0x1111_2222_3333_4444);
}

#[test]
fn vis_edge8cc_mask_and_cc() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(4).state(), 0x1002);
    env.backend.set(Gpr(5).state(), 0x1005);
    // edge8cc %g4, %g5, %g6。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (4 << 14) | 5;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Edge8cc);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // 同じブロック内：left=0xff>>2=0x3f、right=0xff<<2&0xff=0xfc → 0x3c。
    assert_eq!(g(&mut env, 6), 0x3c);
    // s1-s2 < 0 → icc.n=1、xcc.n=1。
    let ccr = env.backend.get(sem::ccr_ref());
    assert_eq!(ccr & 0b1000, 0b1000);
    assert_eq!(ccr & 0b1000_0000, 0b1000_0000);
    // ブロックをまたぐときは left だけ。
    env.backend.set(Gpr(5).state(), 0x2005);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 6), 0x3f);
}

#[test]
fn vis_array8_reorders_address_fields() {
    let mut env = v9_fp_env();
    // x=bits21:11、y=bits43:33、z=bits63:55 に 1 を置く。
    env.backend
        .set(Gpr(1).state(), (1 << 11) | (1 << 33) | (1 << 55));
    env.backend.set(Gpr(2).state(), 0);
    // array8 %g1, %g2, %g3。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110110 << 19) | (1 << 14) | (0x10 << 5) | 2;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Array8);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // 各フィールドの下位は lx=1,ly=1,lz=1 → 1 | 1<<2 | 1<<4 = 0x15。
    assert_eq!(g(&mut env, 3), 0x15);
}

#[test]
fn vis_bmask_and_bshuffle() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0x300);
    // bmask %g1, %g2, %g3。rd = rs1+rs2、GSR[63:32] に和。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110110 << 19) | (1 << 14) | (0x19 << 5) | 2;
    let insn = dec_vis2(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Bmask);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x400);
    assert_eq!(env.backend.get(sem::gsr_ref()) >> 32, 0x400);
    // bshuffle %f2, %f4, %f6。マスク 0x76543210 → rs1 をそのまま、
    // 0xfedcba98 → rs2 をそのまま選ぶ。
    fset_d(&mut env, 2, 0x1111_2222_3333_4444);
    fset_d(&mut env, 4, 0xaaaa_bbbb_cccc_dddd);
    let w: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x4c << 5) | 4;
    let insn = dec_vis2(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Bshuffle);
    env.backend.set(sem::gsr_ref(), 0x7654_3210u64 << 32);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0x1111_2222_3333_4444);
    env.backend.set(sem::gsr_ref(), 0xfedc_ba98u64 << 32);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0xaaaa_bbbb_cccc_dddd);
}

#[test]
fn vis_fpcmpeq16_bitmask() {
    let mut env = v9_fp_env();
    fset_d(&mut env, 2, 0x0001_0002_0003_0004);
    fset_d(&mut env, 4, 0x0001_0002_0003_ffff);
    // fpcmpeq16 %f2, %f4, %g5。レーン3だけ不一致 → 0b1110。
    let word: u32 = (0b10 << 30) | (5 << 25) | (0b110110 << 19) | (2 << 14) | (0x2a << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpcmpeq16);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 5), 0b1110);
}

#[test]
fn vis_fpadd16_sub16_lane_arithmetic() {
    let mut env = v9_fp_env();
    fset_d(&mut env, 2, 0x0001_ffff_0003_0004);
    fset_d(&mut env, 4, 0x0010_0001_0030_0040);
    // fpadd16 %f2, %f4, %f6。レーン 1 は 0xffff+1 → 0 に戻る（桁上がりなし）。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x50 << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpadd16);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0x0011_0000_0033_0044);
    // fpsub16s %f2, %f4, %f8。単精度形は %f2 / %f4 の値を使う。
    // 0x0001-0x0010=fff1、0xffff-0x0001=fffe → 0xfff1_fffe。
    let ws: u32 = (0b10 << 30) | (8 << 25) | (0b110110 << 19) | (2 << 14) | (0x55 << 5) | 4;
    let insn = dec_vis(ws);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpsub16s);
    env.step(|b| sem::exec(b, insn, ws, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 8), 0xfff1_fffe);
}

#[test]
fn vis_fmul8x16_and_pack() {
    let mut env = v9_fp_env();
    fset_s(&mut env, 2, 0x0102_0304);
    fset_d(&mut env, 4, 0x0100_0200_0300_0400);
    // fmul8x16 %f2, %f4, %f6。(u8 * s16 + 0x80) >> 8。
    // byte i * word i: 4*1024→16、3*768→9、2*512→4、1*256→1。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x31 << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fmul8x16);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0x0001_0004_0009_0010);
    // fpack16 %f4, %f8。GSR.scale=0 で >> 7 → u8 に飽和。
    // lanes: 0x0100=256→2、0x0200=512→4、0x0300=768→6、0x0400=1024→8。
    env.backend.set(sem::gsr_ref(), 0);
    let w: u32 = (0b10 << 30) | (8 << 25) | (0b110110 << 19) | (0x3b << 5) | 4;
    let insn = dec_vis(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpack16);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    assert_eq!(fget_s(&mut env, 8), 0x0204_0608);
    // 負値は 0、256 超は 255 に飽和する。
    fset_d(&mut env, 4, 0x8000_ffff_4000_0080);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    // lane0: 0x0080=128>>7→1、lane1: 0x4000=16384>>7=128、lane2: 0xffff=-1→0、
    // lane3: 0x8000=-32768→0。
    assert_eq!(fget_s(&mut env, 8), 0x0000_8001);
}

#[test]
fn vis_fpmerge_fexpand_fpackfix() {
    let mut env = v9_fp_env();
    fset_s(&mut env, 2, 0xa1b2_c3d4);
    fset_s(&mut env, 4, 0x1122_3344);
    // fpmerge %f2, %f4, %f6。バイトを交互に並べる。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x4b << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpmerge);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0xa111_b222_c333_d444);
    // fexpand %f4, %f8。各バイトを <<4 の 16 ビットに展開。
    let we: u32 = (0b10 << 30) | (8 << 25) | (0b110110 << 19) | (0x4d << 5) | 4;
    let insn = dec_vis(we);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fexpand);
    env.step(|b| sem::exec(b, insn, we, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 8), 0x0110_0220_0330_0440);
    // fpackfix %f4, %f10。scale=0 で >>16、符号付き 16 ビット飽和。
    env.backend.set(sem::gsr_ref(), 0);
    fset_d(&mut env, 4, 0x0001_0000_7fff_ffff);
    let wf: u32 = (0b10 << 30) | (10 << 25) | (0b110110 << 19) | (0x3d << 5) | 4;
    let insn = dec_vis(wf);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpackfix);
    env.step(|b| sem::exec(b, insn, wf, 0)).unwrap();
    // lane0 = 0x7fffffff>>16 = 0x7fff、lane1 = 0x00010000>>16 = 1。
    assert_eq!(fget_s(&mut env, 10), 0x0001_7fff);
}

#[test]
fn vis_fpack32_and_pdist() {
    let mut env = v9_fp_env();
    fset_d(&mut env, 2, 0xaabb_ccdd_eeff_0011);
    fset_d(&mut env, 4, 0x0400_0000_ffff_ffff);
    env.backend.set(sem::gsr_ref(), 0);
    // fpack32 %f2, %f4, %f6。rs1 を <<8 して末尾バイトを埋める。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x3a << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fpack32);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // lane0 = -1 → 0、lane1 = 0x04000000>>23 = 8。rs1<<8 の各ワード
    // 最下位バイトはクリアされて飽和値が入る。
    assert_eq!(fget_d(&mut env, 6), 0xbbcc_dd08_ff00_1100);
    // pdist %f2, %f4, %f8。8 バイトの絶対差の和を rd に累積。
    fset_d(&mut env, 2, 0x0102_0304_0506_0708);
    fset_d(&mut env, 4, 0x0807_0605_0403_0201);
    fset_d(&mut env, 8, 5);
    let wp: u32 = (0b10 << 30) | (8 << 25) | (0b110110 << 19) | (2 << 14) | (0x3e << 5) | 4;
    let insn = dec_vis(wp);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Pdist);
    env.step(|b| sem::exec(b, insn, wp, 0)).unwrap();
    // 7+5+3+1+1+3+5+7 = 32、累積 5 → 37。
    assert_eq!(fget_d(&mut env, 8), 37);
}

#[test]
fn vis_fef_gates_vis_ops() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::tstate_ref(), 1 << 12); // PSTATE.PEF
    // FPRS.FEF=0 → fand は fp_disabled。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x70 << 5) | 4;
    let insn = dec_vis(word);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x20);
    // FEF を立てると実行できる。
    env.backend.set(sem::fprs_ref(), 0b100);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
}

#[test]
fn vis_fmul8x16au_sign_extends_constant() {
    let mut env = v9_fp_env();
    fset_s(&mut env, 2, 0x0202_0202);
    // AU の定数は rs2 の上位 16 ビットの符号付き値。0x8000 → -32768。
    fset_s(&mut env, 4, 0x8000_0000);
    // fmul8x16au %f2, %f4, %f6。(2 * -32768 + 0x80) >> 8 = -256 = 0xff00。
    let word: u32 = (0b10 << 30) | (6 << 25) | (0b110110 << 19) | (2 << 14) | (0x33 << 5) | 4;
    let insn = dec_vis(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Fmul8x16au);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 6), 0xff00_ff00_ff00_ff00);
}
