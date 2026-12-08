// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC V9 の 64 ビット演算・分岐・アトミック・ウィンドウトラップおよびブロックロード命令の実行テストである。

use crate::harness::{V9_FEATS, dec_v9, env, fget_d, g, v9_fp_env};
use polyisa_guest_sparc::sem::{self, Fpr, Gpr, Src2};
use polyisa_sem::Backend as _;

#[test]
fn v9_shiftx_uses_six_bit_count() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 1);
    // sllx %g1, 40, %g2（op3=100101, i=1, x=1, shcnt6=40）。
    let word: u32 =
        (0b10 << 30) | (2 << 25) | (0b100101 << 19) | (1 << 14) | (1 << 13) | (1 << 12) | 40;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::SllxI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 2), 1u64 << 40);
    // srlx %g2, %g3(=20), %g4。レジスタ形は i=0, x=1, bits11-5=0。
    env.backend.set(Gpr(3).state(), 20);
    let word2: u32 = (0b10 << 30) | (4 << 25) | (0b100110 << 19) | (2 << 14) | (1 << 12) | 3;
    let insn2 = dec_v9(word2);
    assert_eq!(insn2, polyisa_guest_sparc::Insn::Srlx);
    env.step(|b| sem::exec(b, insn2, word2, 0)).unwrap();
    assert_eq!(g(&mut env, 4), 1u64 << 20);
}

#[test]
fn v9_mulx_and_divx_use_full_width() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x1_0000_0002);
    // mulx %g1, %g1, %g2。積の下位 64 ビット。
    env.step(|b| sem::mulx(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(1))))
        .unwrap();
    assert_eq!(g(&mut env, 2), 0x1_0000_0002u64.wrapping_mul(0x1_0000_0002));
    // sdivx %g3, 2, %g4。-6 / 2 = -3。
    env.backend.set(Gpr(3).state(), (-6i64) as u64);
    env.step(|b| sem::sdivx(b, Gpr(4), Gpr(3), Src2::Imm(2)))
        .unwrap();
    assert_eq!(g(&mut env, 4), (-3i64) as u64);
    // udivx の 0 除算は division_by_zero=0x28。
    let r = env.step(|b| sem::udivx(b, Gpr(4), Gpr(3), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x28);
}

#[test]
fn v9_alu_uses_full_operands() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // V9 の add/sub/logic は全 64 ビットで演算し、結果をそのまま
    // rd に書く（符号拡張はしない。ICC の N だけ bit31 を見る）。
    env.backend.set(Gpr(1).state(), 0xffff_ffff_ffff_ffff);
    env.step(|b| sem::add(b, Gpr(2), Gpr(1), Src2::Imm(1)))
        .unwrap();
    assert_eq!(g(&mut env, 2), 0);
    env.backend.set(Gpr(1).state(), 0x7fff_ffff);
    env.step(|b| sem::add(b, Gpr(2), Gpr(1), Src2::Imm(1)))
        .unwrap();
    assert_eq!(g(&mut env, 2), 0x8000_0000);
}

#[test]
fn v9_sethi_zero_extends() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // sethi %hi(0x80808080), %g1。V9 の sethi は上位 32 ビットを
    // 0 で埋める（符号拡張しない）。符号拡張だと %hi/%lo の
    // 2 命令で上位ビット付き定数を作れない。
    env.step(|b| sem::sethi(b, Gpr(1), 0x202020)).unwrap();
    assert_eq!(g(&mut env, 1), 0x8080_8000);
    // or %g1, %lo(0x80808080), %g1 で 0x80808080 になる。
    env.step(|b| sem::or(b, Gpr(1), Gpr(1), Src2::Imm(0x80)))
        .unwrap();
    assert_eq!(g(&mut env, 1), 0x8080_8080);
}

#[test]
fn v9_addcc_updates_icc_and_xcc() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // addcc %g1(-1), 1, %g2。32 ビット結果も 64 ビット結果も 0 で、
    // ICC も XCC も Z と C が立つ（0b0101_0101 = 0x55）。
    env.backend.set(Gpr(1).state(), 0xffff_ffff_ffff_ffff);
    env.step(|b| sem::addcc(b, Gpr(2), Gpr(1), Src2::Imm(1)))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x55);
}

#[test]
fn v9_movcc_moves_on_condition() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // movz %icc, %g2, %g1（bit18=1, cond=0001(z), i=0, cc=0, rs2=g2）。
    // Z は %ccr の icc.z（bit2）。
    let word: u32 = (0b10 << 30) | (1 << 25) | (0b101100 << 19) | (1 << 18) | (1 << 14) | 2;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Movcc);
    env.backend.set(sem::ccr_ref(), 1 << 2);
    env.backend.set(Gpr(1).state(), 0xaaaa);
    env.backend.set(Gpr(2).state(), 0xbeef);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 1), 0xbeef);
    // Z が消えれば転送しない。
    env.backend.set(sem::ccr_ref(), 0);
    env.backend.set(Gpr(1).state(), 0xaaaa);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 1), 0xaaaa);
    // movz %xcc（cc 桁=1）は xcc.z（bit6）を見る。
    let wordx: u32 = word | (1 << 12);
    let insnx = dec_v9(wordx);
    assert_eq!(insnx, polyisa_guest_sparc::Insn::Movcc);
    env.backend.set(sem::ccr_ref(), 1 << 6);
    env.step(|b| sem::exec(b, insnx, wordx, 0)).unwrap();
    assert_eq!(g(&mut env, 1), 0xbeef);
}

#[test]
fn v9_movr_moves_on_register_condition() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // movrz %g1, %g2, %g3（rcond=1）。rs1=0 なら転送する。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b101111 << 19) | (1 << 14) | (1 << 10) | 2;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Movr);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(2).state(), 0x7777);
    env.backend.set(Gpr(3).state(), 0x1234);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x7777);
    // rs1 != 0 なら変わらない。
    env.backend.set(Gpr(1).state(), 5);
    env.backend.set(Gpr(3).state(), 0x1234);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x1234);
}

#[test]
fn v9_popc_counts_ones() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // popc %g1, %g2（op3=101110, rs1=0, i=0）。
    let word: u32 = (0b10 << 30) | (2 << 25) | (0b101110 << 19) | 1;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Popc);
    env.backend.set(Gpr(1).state(), 0xf0f0_f0f0_00ff_00ff);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 2), 32);
}

#[test]
fn v9_casa_exchanges_on_match() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x600);
    env.backend.set(Gpr(2).state(), 0x1111_2222); // 新値（rd）
    env.backend.set(Gpr(3).state(), 0xaaaa_bbbb); // 比較値（rs2）
    env.step(|b| sem::st(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // casa [%g1] 0x80, %g3, %g2（op3=111100, i=0, asi=0x80）。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b111100 << 19) | (1 << 14) | (0x80 << 5) | 3;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Casa);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // 一致したのでメモリは新値、rd には旧値が戻る。
    env.step(|b| sem::ld(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0x1111_2222);
    assert_eq!(g(&mut env, 2), 0xaaaa_bbbb);
    // 不一致ならメモリは変わらず rd に現値が戻る。
    env.backend.set(Gpr(3).state(), 0xdead_beef);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    env.step(|b| sem::ld(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0x1111_2222);
    assert_eq!(g(&mut env, 2), 0x1111_2222);
}

#[test]
fn v9_casxa_exchanges_doubleword() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x700);
    env.backend.set(Gpr(2).state(), 0xdead_beef_cafe_f00d); // 新値（rd）
    env.backend.set(Gpr(3).state(), 0x0123_4567_89ab_cdef); // 比較値（rs2）
    // メモリを st 2 発で用意する。
    env.backend.set(Gpr(4).state(), 0x0123_4567);
    env.step(|b| sem::st(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x89ab_cdef);
    env.step(|b| sem::st(b, Gpr(4), Gpr(1), Src2::Imm(4)))
        .unwrap();
    // メモリには比較値（rs2=%g3）が置かれている。
    // casxa [%g1] 0x80, %g3, %g2（op3=111110）。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b111110 << 19) | (1 << 14) | (0x80 << 5) | 3;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Casxa);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    env.step(|b| sem::ld(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0xdead_beef);
    assert_eq!(g(&mut env, 2), 0x0123_4567_89ab_cdef);
}

#[test]
fn v9_return_sets_npc() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x1230);
    // return %g1 + 4（op3=111001, i=1）。rett と同じ op3 で非特権。
    // return は restore と同じく戻る窓が必要なので canrestore=1。
    env.backend.set(sem::canrestore_ref(), 1);
    let word: u32 = (0b10 << 30) | (0b111001 << 19) | (1 << 14) | (1 << 13) | 4;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::ReturnI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x1234);
}

#[test]
fn v9_save_increments_cwp() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // V9 では SAVE で CWP が増え、RESTORE で減る（V7/V8 とは逆）。
    env.backend.set(sem::cwp_ref(), 3);
    env.step(|b| sem::save(b, Gpr(16), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 4);
    env.step(|b| sem::restore(b, Gpr(16), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 3);
}

#[test]
fn v9_rdpr_traps_in_user_mode() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // rdpr %tpc, %g1（op3=101010）。特権命令は
    // privileged_opcode=0x11。
    let word: u32 = (0b10 << 30) | (1 << 25) | (0b101010 << 19);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Rdpr);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x11);
}

#[test]
fn v9_tcc_imm8_forms() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // ta %icc, %g0 + 0x90。icc 即値形で bit7 が立つ語。
    // 即値は符号拡張後も 7 ビットに折れるので番号は 0x10 相当。
    let word: u32 = (0b10 << 30) | (8 << 25) | (0b111010 << 19) | (1 << 13) | (1 << 7) | 0x10;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::TccI);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x110);
    // ta %xcc, %g0 + 0x40。xcc 形（bit12=1）の 8 ビット即値。
    let wordx: u32 = (0b10 << 30) | (8 << 25) | (0b111010 << 19) | (1 << 13) | (1 << 12) | 0x40;
    let insnx = dec_v9(wordx);
    assert_eq!(insnx, polyisa_guest_sparc::Insn::TccxI);
    let rx = env.step(|b| sem::exec(b, insnx, wordx, 0));
    assert!(rx.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x140);
}

#[test]
fn v9_nop_insns_do_nothing() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // membar #StoreStore|#StoreLoad（rs1=01111, i=1, mask=0b0001010）。
    let word: u32 = (0b10 << 30) | (0b101000 << 19) | (0b01111 << 14) | (1 << 13) | 0b0001010;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Membar);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // prefetch（op3=101101）も no-op。
    let pf: u32 = (0b11 << 30) | (0b101101 << 19) | (1 << 14) | (0x8b << 5);
    let insn2 = dec_v9(pf);
    assert_eq!(insn2, polyisa_guest_sparc::Insn::Prefetch);
    env.step(|b| sem::exec(b, insn2, pf, 0)).unwrap();
}

#[test]
fn v9_amask_drops_high_address_bits() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // PSTATE.AM（TSTATE bit11）を立てると jmpl の飛び先と rd に
    // 書く戻りの上位 32 ビットが落ちる。
    env.backend.set(sem::tstate_ref(), 1 << 11);
    env.backend.set(Gpr(1).state(), 0x1_0000_0200);
    env.step(|b| sem::jmpl(b, Gpr(7), Gpr(1), Src2::Imm(0), 0x1_0000_0080))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x200);
    assert_eq!(g(&mut env, 7), 0x80);
    // AM が 0 なら全幅が残る。
    env.backend.set(sem::tstate_ref(), 0);
    env.step(|b| sem::jmpl(b, Gpr(7), Gpr(1), Src2::Imm(0), 0))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x1_0000_0200);
}

#[test]
fn v9_save_aliases_caller_out_to_callee_in() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // caller の %o0 に値を入れて save すると callee から %i0 に見える。
    env.backend.set(Gpr(1).state(), 0x1234_5678);
    env.step(|b| sem::or(b, Gpr(8), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::save(b, Gpr(3), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 1);
    env.step(|b| sem::or(b, Gpr(7), Gpr(24), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 7), 0x1234_5678);
    // callee の %o0 は caller の %o0 とは別のスロット。
    env.step(|b| sem::or(b, Gpr(7), Gpr(8), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 7), 0);
    // restore で戻ると %o0 が読める。
    env.step(|b| sem::restore(b, Gpr(3), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 0);
    env.step(|b| sem::or(b, Gpr(7), Gpr(8), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 7), 0x1234_5678);
}

#[test]
fn v9_addcc_xcc_uses_64bit_result() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // 64 ビットでは正、下位 32 ビットでは負の結果。xcc.n は 0、
    // icc.n は 1 になる。
    env.backend.set(Gpr(1).state(), 0x1_8000_0000);
    env.step(|b| sem::addcc(b, Gpr(2), Gpr(1), Src2::Imm(0)))
        .unwrap();
    // icc = n z v c = 0b1000、xcc = 0b0000 → ccr = 0x08。
    assert_eq!(env.backend.get(sem::ccr_ref()), 0x08);
}

#[test]
fn v9_movfcc_moves_when_fcond_holds() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // %fsr.fcc0 = 2（greater）。movfcc fg（fcond=6）, %fcc0 は成立。
    env.backend.set(sem::fsr_ref(), 2 << 10);
    env.backend.set(Gpr(5).state(), 0xdead_beef);
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b101100 << 19) | (6 << 14) | 5;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Movfcc);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0xdead_beef);
    // fcond=fe（9）は fcc0=2 では不成立なので rd は変わらない。
    let word2: u32 = (0b10 << 30) | (4 << 25) | (0b101100 << 19) | (9 << 14) | 5;
    let insn2 = dec_v9(word2);
    env.step(|b| sem::exec(b, insn2, word2, 0)).unwrap();
    assert_eq!(g(&mut env, 4), 0);
}

#[test]
fn shift_imm32_rejects_reserved_bit5() {
    // 32 ビットシフト即値形の bit5 は予約。1 が立つ語は解読しない。
    let word: u32 = (0b10 << 30) | (2 << 25) | (0b100101 << 19) | (1 << 14) | (1 << 13) | 33;
    assert!(polyisa_guest_sparc::decode_model_ex(u128::from(word), 32, false, V9_FEATS).is_none());
}

#[test]
fn v9_casa_restricted_asi_traps() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x100);
    // casa [%g1] 0x10, %g2, %g3。restricted ASI → privileged_action。
    let word: u32 = (0b11 << 30) | (3 << 25) | (0b111100 << 19) | (1 << 14) | (0x10 << 5) | 2;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Casa);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x37);
    // %asi=0x80 の casa_i は通る。メモリは別の値を入れておく。
    env.backend.set(sem::asi_ref(), 0x80);
    env.backend.set(Gpr(2).state(), 0x1111);
    env.backend.set(Gpr(3).state(), 0x2222);
    env.step(|b| sem::st(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    let wi: u32 = (0b11 << 30) | (3 << 25) | (0b111100 << 19) | (1 << 14) | (1 << 13) | 2;
    let insn = dec_v9(wi);
    assert_eq!(insn, polyisa_guest_sparc::Insn::CasaI);
    env.step(|b| sem::exec(b, insn, wi, 0)).unwrap();
}

#[test]
fn v9_fprs_dirty_bit_after_f_write() {
    let mut env = v9_fp_env();
    env.backend.set(Fpr(5).state(), 0xdead_beef);
    // fmovs %f5, %f3。
    let word: u32 = (0b10 << 30) | (3 << 25) | (0b110100 << 19) | (1 << 5) | 5;
    env.step(|b| sem::exec(b, dec_v9(word), word, 0)).unwrap();
    // FPRS.DL（bit0）が立つ。
    assert_eq!(env.backend.get(sem::fprs_ref()) & 1, 1);
}

#[test]
fn ldd_odd_rd_is_illegal() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x100);
    // ldd の rd は偶数が要る。sem 層で拒否する。
    let r = env.step(|b| sem::ldd(b, Gpr(3), Gpr(4), Gpr(1), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    let r = env.step(|b| sem::std(b, Gpr(3), Gpr(4), Gpr(1), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
}

#[test]
fn save_traps_when_cansave_empty() {
    let mut env = env();
    env.backend.set(sem::cansave_ref(), 0);
    let r = env.step(|b| sem::save(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    // V8 の window_overflow = 0x05。CWP とカウンタは変えない。
    assert_eq!(env.backend.get(sem::tt_ref()), 0x05);
    assert_eq!(env.backend.get(sem::cwp_ref()), 0);
    // SAVED で窓を空きに戻すと SAVE が通る。saved は OTHERWIN=0
    // のモデルでは cansave++・canrestore--（SPEC-SPARC-V9 §SAVED
    // の遷移）なので、退避済みの使用窓がある想定で canrestore=1
    // を置く。
    env.backend.set(sem::canrestore_ref(), 1);
    env.step(sem::saved).unwrap();
    assert_eq!(env.backend.get(sem::cansave_ref()), 1);
    env.step(|b| sem::save(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 7);
    assert_eq!(env.backend.get(sem::cansave_ref()), 0);
    assert_eq!(env.backend.get(sem::canrestore_ref()), 1);
}

#[test]
fn restore_traps_when_canrestore_empty() {
    let mut env = env();
    let r = env.step(|b| sem::restore(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    // V8 の window_underflow = 0x06。
    assert_eq!(env.backend.get(sem::tt_ref()), 0x06);
    assert_eq!(env.backend.get(sem::cwp_ref()), 0);
    // RESTORED で埋め戻せる窓を戻すと RESTORE が通る。restored は
    // OTHERWIN=0 のモデルでは canrestore++・cansave--
    // （SPEC-SPARC-V9 §RESTORED の遷移）なので、cansave は
    // 7→6→7 に戻る。
    env.step(sem::restored).unwrap();
    env.step(|b| sem::restore(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::cwp_ref()), 1);
    assert_eq!(env.backend.get(sem::canrestore_ref()), 0);
    assert_eq!(env.backend.get(sem::cansave_ref()), 7);
}

#[test]
fn v9_window_traps_use_spill_fill_vectors() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::cansave_ref(), 0);
    let r = env.step(|b| sem::save(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    // V9 の spill_0_normal = 0x80。
    assert_eq!(env.backend.get(sem::tt_ref()), 0x80);
    env.backend.set(sem::canrestore_ref(), 0);
    let r = env.step(|b| sem::restore(b, Gpr(0), Gpr(0), Src2::Reg(Gpr(0))));
    assert!(r.is_err());
    // V9 の fill_0_normal = 0xc0。
    assert_eq!(env.backend.get(sem::tt_ref()), 0xc0);
}

#[test]
fn v9_bpcc_uses_selected_cc() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // XCC の Z（ccr bit6）を倒して bne 成立にする。
    env.backend.set(sem::ccr_ref(), 0);
    // bne,pt %xcc → cc=0b10、cond=0b1001。
    env.step(|b| sem::bpcc(b, 0, 0b1001, 0b10, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x300);
    // ICC 側（cc=0b00）は Z が未設定なので成立する。
    env.step(|b| sem::bpcc(b, 0, 0b1001, 0b00, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x300);
    // XCC に Z を立てると xcc 側だけ不成立になる。
    env.backend.set(sem::ccr_ref(), 1 << 6);
    env.step(|b| sem::bpcc(b, 0, 0b1001, 0b10, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x108);
}

#[test]
fn v9_bpr_evaluates_signed_register() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(9).state(), 0xffff_ffff_ffff_ffffu64); // -1
    // brlz（rcond=011）は負で成立。
    env.step(|b| sem::bpr(b, 0, 0b011, Gpr(9), 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x300);
    // brgez（rcond=111）は不成立 → pc+8。
    env.step(|b| sem::bpr(b, 0, 0b111, Gpr(9), 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x108);
    // 予約の rcond=000 は illegal instruction トラップ。
    let r = env.step(|b| sem::bpr(b, 0, 0b000, Gpr(9), 0x100, 0x300));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x10);
}

#[test]
fn fbfcc_uses_fcc0() {
    let mut env = env();
    // FSR.fcc0 = 0（eq）で fbe が成立。
    env.step(|b| sem::fbfcc(b, 0, 0b1001, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x300);
    // fcc0 = 1（lt）なら fbe は不成立。
    env.backend.set(sem::fsr_ref(), 1 << 10);
    env.step(|b| sem::fbfcc(b, 0, 0b1001, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x108);
}

#[test]
fn v9_fbpfcc_selects_fcc_and_annuls() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // fcc1 = 3（unordered）→ fsr bit 32-33。
    env.backend.set(sem::fsr_ref(), 0b11 << 32);
    // fbu（cond=0b0111）fcc1 は成立。
    env.step(|b| sem::fbpfcc(b, 0, 0b0111, 1, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::npc_ref()), 0x300);
    // fba,a は常に annul。
    env.step(|b| sem::fbpfcc(b, 1, 0b1000, 0, 0x100, 0x300))
        .unwrap();
    assert_eq!(env.backend.get(sem::annul_ref()), 1);
}

#[test]
fn v9_flushw_is_privileged() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // flushw（op3=101011）はユーザーモードでは
    // privileged_opcode（tt=0x11）。`ta 3` のソフトウェア
    // flushw とは別経路。
    let word: u32 = (0b10 << 30) | (0b101011 << 19);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Flushw);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x11);
}

#[test]
fn v9_casxa_asi_form_exchanges_and_rejects_reserved_bits() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::asi_ref(), 0x80);
    env.backend.set(Gpr(1).state(), 0x700);
    env.backend.set(Gpr(2).state(), 0xdead_beef_cafe_f00d); // rd（新値）
    env.backend.set(Gpr(3).state(), 0x0123_4567_89ab_cdef); // rs2（比較値）
    env.backend.set(Gpr(4).state(), 0x0123_4567);
    env.step(|b| sem::st(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x89ab_cdef);
    env.step(|b| sem::st(b, Gpr(4), Gpr(1), Src2::Imm(4)))
        .unwrap();
    // casxa_i [%g1] %asi, %g3, %g2（i=1、rs2 フィールドは下位
    // 5 ビット）。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b111110 << 19) | (1 << 14) | (1 << 13) | 3;
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::CasxaI);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    // %g3 とメモリが一致するので交換が起き、rd には旧値が戻る。
    assert_eq!(g(&mut env, 2), 0x0123_4567_89ab_cdef);
    env.step(|b| sem::ldx(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0xdead_beef_cafe_f00d);
    // 予約ビット（rs2 フィールドの上位）が立つ語は解読できない。
    let bad: u32 = (0b11 << 30) | (2 << 25) | (0b111110 << 19) | (1 << 14) | (1 << 13) | 0x143;
    assert!(polyisa_guest_sparc::decode_model_ex(u128::from(bad), 32, true, V9_FEATS).is_none());
}

#[test]
fn v9_fasi_blk_loads_eight_slots() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    // 64 バイトを stx で用意する。
    for i in 0..8u64 {
        env.backend.set(Gpr(2).state(), 0x1000 + i);
        env.step(|b| sem::stx(b, Gpr(2), Gpr(1), Src2::Imm((i * 8) as i64)))
            .unwrap();
    }
    // lddfa [%g1 + %g0] 0xf0, %f0（fd フィールド=0 → %d0 から
    // 8 スロット）。
    let word: u32 = (0b11 << 30) | (0b110011 << 19) | (1 << 14) | (0xf0 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lddfa);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    for i in 0..8u8 {
        assert_eq!(fget_d(&mut env, i * 2), 0x1000 + u64::from(i));
    }
    // stdfa で書き戻せることも確かめる。
    let w: u32 = (0b11 << 30) | (0b110111 << 19) | (1 << 14) | (0xf0 << 5);
    let insn = dec_v9(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Stdfa);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
}

#[test]
fn v9_fasi_blk_out_of_range_field_traps() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    let pc0 = env.backend.get(sem::pc_ref());
    let npc0 = env.backend.get(sem::npc_ref());
    let cwp0 = env.backend.get(sem::cwp_ref());
    // fd=25 → R=56。R%8==0 でも R>48 は 8 スロット目が f 配列を
    // 越えるので illegal。状態破壊がないことも併せて見る
    // （Fpr(28..) の先は pc/npc/cwp にエイリアスする）。
    let word: u32 = (0b11 << 30) | (25 << 25) | (0b110011 << 19) | (1 << 14) | (0xf0 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lddfa);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x10);
    assert_eq!(env.backend.get(sem::pc_ref()), pc0);
    assert_eq!(env.backend.get(sem::npc_ref()), npc0);
    assert_eq!(env.backend.get(sem::cwp_ref()), cwp0);
}

#[test]
fn v9_fasi_blk_requires_64_byte_alignment() {
    let mut env = v9_fp_env();
    // fd=0 は合法でもアドレスが 64 バイト境界に乗らないと
    // mem_address_not_aligned 相当の例外になる（8 バイトには
    // 揃っているが 64 バイトには揃っていない 0x10008）。
    env.backend.set(Gpr(1).state(), 0x1_0008);
    let word: u32 = (0b11 << 30) | (0b110011 << 19) | (1 << 14) | (0xf0 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lddfa);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
}

#[test]
fn v9_fasi_blk_on_wrong_size_traps() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    // BLK ASI は lddfa/stdfa 限定。ldfa に付けると illegal。
    let w: u32 = (0b11 << 30) | (0b110000 << 19) | (1 << 14) | (0xf0 << 5);
    let insn = dec_v9(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Ldfa);
    let r = env.step(|b| sem::exec(b, insn, w, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x10);
    // SHORT ASI（0xd0 系）も同じく lddfa/stdfa 限定。
    let w2: u32 = (0b11 << 30) | (0b110110 << 19) | (1 << 14) | (0xd0 << 5);
    let insn2 = dec_v9(w2);
    assert_eq!(insn2, polyisa_guest_sparc::Insn::Stqfa);
    let r2 = env.step(|b| sem::exec(b, insn2, w2, 0));
    assert!(r2.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x10);
}

#[test]
fn v9_fasi_short_loads_bytes() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    env.backend.set(Gpr(2).state(), 0x5a);
    env.step(|b| sem::stb(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // lddfa [%g1 + %g0] 0xd0, %f2 — FL8 は 1 バイトをゼロ拡張で
    // 載せる。fd=2 → スロット 1（%d2）。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b110011 << 19) | (1 << 14) | (0xd0 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lddfa);
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(fget_d(&mut env, 2), 0x5a);
}

#[test]
fn v9_ldqfa_rejects_misaligned_field() {
    let mut env = v9_fp_env();
    env.backend.set(Gpr(1).state(), 0x1_0000);
    // fd=2 は q 番号が 4 の倍数にならないので illegal。
    let word: u32 = (0b11 << 30) | (2 << 25) | (0b110010 << 19) | (1 << 14) | (0x80 << 5);
    let insn = dec_v9(word);
    assert_eq!(insn, polyisa_guest_sparc::Insn::Ldqfa);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x10);
    // fd=0 は受理される（16 バイトを 2 スロットへ）。
    let word0: u32 = (0b11 << 30) | (0b110010 << 19) | (1 << 14) | (0x80 << 5);
    let insn0 = dec_v9(word0);
    env.step(|b| sem::exec(b, insn0, word0, 0)).unwrap();
}

#[test]
fn v9_ldx_stx_ldsw_full_width() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(Gpr(1).state(), 0x1_0000);
    env.backend.set(Gpr(2).state(), 0xfedc_ba98_7654_3210);
    env.step(|b| sem::stx(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ldx(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xfedc_ba98_7654_3210);
    // ldsw は 32 ビットを符号拡張する。
    env.step(|b| sem::ldsw(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0xffff_ffff_fedc_ba98);
}

#[test]
fn v9_ldxa_stxa_use_asi_register() {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    // i=1 の形は %asi レジスタを読む。0x80（ASI_P）は非制限。
    env.backend.set(sem::asi_ref(), 0x80);
    env.backend.set(Gpr(1).state(), 0x1_0000);
    env.backend.set(Gpr(2).state(), 0x1122_3344_5566_7788);
    let w: u32 = (0b11 << 30) | (2 << 25) | (0b011110 << 19) | (1 << 14) | (1 << 13);
    let insn = dec_v9(w);
    assert_eq!(insn, polyisa_guest_sparc::Insn::StxaI);
    env.step(|b| sem::exec(b, insn, w, 0)).unwrap();
    let w2: u32 = (0b11 << 30) | (3 << 25) | (0b011011 << 19) | (1 << 14) | (1 << 13);
    let insn2 = dec_v9(w2);
    assert_eq!(insn2, polyisa_guest_sparc::Insn::LdxaI);
    env.step(|b| sem::exec(b, insn2, w2, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0x1122_3344_5566_7788);
}
