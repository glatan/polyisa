// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC V8 の整数演算・乗除算・メモリアクセス・ASI およびトラップ命令の実行テストである。

use crate::harness::{env, g, icc, yv};
use polyisa_guest_sparc::sem::{self, Gpr, Src2};
use polyisa_sem::Backend as _;

#[test]
fn add_sub_logic() {
    let mut env = env();
    env.step(|b| sem::sethi(b, Gpr(1), 1)).unwrap();
    assert_eq!(g(&mut env, 1), 0x400);
    env.step(|b| sem::add(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(1))))
        .unwrap();
    assert_eq!(g(&mut env, 2), 0x800);
    env.step(|b| sem::sub(b, Gpr(3), Gpr(2), Src2::Reg(Gpr(1))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x400);
    env.step(|b| sem::and(b, Gpr(4), Gpr(2), Src2::Reg(Gpr(3))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0x0);
    env.step(|b| sem::or(b, Gpr(4), Gpr(2), Src2::Reg(Gpr(3))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0xc00);
    // g0 への書き込みは捨てる。
    env.step(|b| sem::add(b, Gpr(0), Gpr(1), Src2::Reg(Gpr(1))))
        .unwrap();
    assert_eq!(g(&mut env, 0), 0);
}

#[test]
fn imm_operands() {
    let mut env = env();
    env.step(|b| sem::sethi(b, Gpr(1), 1)).unwrap();
    env.step(|b| sem::add(b, Gpr(2), Gpr(1), Src2::Imm(-4)))
        .unwrap();
    assert_eq!(g(&mut env, 2), 0x3fc);
}

#[test]
fn shift_masks_to_5bits_on_v8() {
    let mut env = env();
    env.step(|b| sem::sethi(b, Gpr(1), 1)).unwrap();
    // 33 は下位5ビットで 1 になる。
    env.backend.set(Gpr(2).state(), 33);
    env.step(|b| sem::sll(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x800);
}

#[test]
fn load_store_be_roundtrip() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x100);
    env.backend.set(Gpr(2).state(), 0x1234_5678);
    env.step(|b| sem::st(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ld(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x1234_5678);
}

#[test]
fn addx_subx_carry_chain() {
    let mut env = env();
    // 64 ビット加算 {g3:g2} = {g5:g4} + {g7:g6} を addcc+addx で。
    // 下位の繰り上がりが C を通じて上位へ伝わる。
    env.backend.set(Gpr(4).state(), 0xffff_ffff);
    env.backend.set(Gpr(5).state(), 0x0000_0001);
    env.backend.set(Gpr(6).state(), 1);
    env.backend.set(Gpr(7).state(), 0xffff_ffff);
    env.step(|b| sem::addcc(b, Gpr(2), Gpr(4), Src2::Reg(Gpr(6))))
        .unwrap();
    // 0xffff_ffff + 1 = 0x1_0000_0000 → res=0, Z=1, C=1, V=0。
    assert_eq!(g(&mut env, 2), 0);
    assert_eq!(icc(&mut env), 0b0101, "nzcv");
    env.step(|b| sem::addx(b, Gpr(3), Gpr(5), Src2::Reg(Gpr(7))))
        .unwrap();
    // 1 + 0xffff_ffff + 1 = 0x1_0000_0001 → 32 ビットでは 1。
    assert_eq!(g(&mut env, 3), 1);
    // subx は借りを引く。C=1（借り）なら結果が 1 減る。
    env.backend.set(sem::psr_ref(), 1 << 20);
    env.step(|b| sem::subx(b, Gpr(8), Gpr(5), Src2::Reg(Gpr(6))))
        .unwrap();
    assert_eq!(g(&mut env, 8), 0xffff_ffff);
    // C=0（借りなし）なら素の減算と同じ。
    env.backend.set(sem::psr_ref(), 0);
    env.step(|b| sem::subx(b, Gpr(8), Gpr(5), Src2::Reg(Gpr(6))))
        .unwrap();
    assert_eq!(g(&mut env, 8), 0);
}

#[test]
fn cc_flags_from_ops() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x7fff_ffff);
    env.backend.set(Gpr(2).state(), 1);
    // addcc: 0x7fffffff+1 = 0x80000000 → N=1, Z=0, V=1, C=0。
    env.step(|b| sem::addcc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x8000_0000);
    assert_eq!(icc(&mut env), 0b1010);
    // subcc: 3 - 5 → N=1, C=1（借り）。
    env.backend.set(Gpr(1).state(), 3);
    env.backend.set(Gpr(2).state(), 5);
    env.step(|b| sem::subcc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(icc(&mut env), 0b1001);
    // andcc: 論理演算は V=C=0。f0f0 & 0 → Z=1。
    env.backend.set(Gpr(1).state(), 0xf0f0);
    env.backend.set(Gpr(2).state(), 0x0f00);
    env.step(|b| sem::andcc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0);
    assert_eq!(icc(&mut env), 0b0100);
    // orcc: 0xfff0 は正なので N=Z=0。
    env.step(|b| sem::orcc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xfff0);
    assert_eq!(icc(&mut env), 0b0000);
}

#[test]
fn logic_ops_andn_orn_xor_xnor() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0xff00_ff00);
    env.backend.set(Gpr(2).state(), 0x0f0f_0f0f);
    env.step(|b| sem::andn(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xf000_f000);
    env.step(|b| sem::orn(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xfff0_fff0);
    env.step(|b| sem::xor(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xf00f_f00f);
    env.step(|b| sem::xnor(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x0ff0_0ff0);
}

#[test]
fn mul_div_and_y() {
    let mut env = env();
    // umul: 0x10000 * 0x10000 = 0x1_0000_0000 → rd=0, Y=1。
    env.backend.set(Gpr(1).state(), 0x1_0000);
    env.backend.set(Gpr(2).state(), 0x1_0000);
    env.step(|b| sem::umul(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0);
    assert_eq!(yv(&mut env), 1);
    // smul: -1 * -1 = 1 → rd=1, Y=0。
    env.backend.set(Gpr(1).state(), 0xffff_ffff);
    env.backend.set(Gpr(2).state(), 0xffff_ffff);
    env.step(|b| sem::smul(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 1);
    assert_eq!(yv(&mut env), 0);
    // udiv: {Y=0, rs1=100} / 7 → q=14, rem=2。
    env.backend.set(sem::y_ref(), 0);
    env.backend.set(Gpr(1).state(), 100);
    env.backend.set(Gpr(2).state(), 7);
    env.step(|b| sem::udiv(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 14);
    assert_eq!(yv(&mut env), 2);
    // sdiv: {Y=-1, rs1=0xffff_ff9c}（-100）/ 7 → q=-14, rem=-2。
    env.backend.set(sem::y_ref(), 0xffff_ffff);
    env.backend.set(Gpr(1).state(), 0xffff_ff9c);
    env.step(|b| sem::sdiv(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xffff_fff2);
    assert_eq!(yv(&mut env), 0xffff_fffe);
}

#[test]
fn udivcc_sets_v_on_quotient_overflow() {
    let mut env = env();
    // 被除数 {Y=1, rs1=0} = 0x1_0000_0000、除数 1 → 商が 32 ビット超
    // で飽和 0xffffffff。N=1, V=1, Z=0, C=0。
    env.backend.set(sem::y_ref(), 1);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(2).state(), 1);
    env.step(|b| sem::udivcc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xffff_ffff);
    assert_eq!(icc(&mut env), 0b1010);
}

#[test]
fn sdiv_saturates_min_by_minus_one() {
    let mut env = env();
    // 被除数 {Y=0x80000000, rs1=0} = INT64_MIN、除数 -1 →
    // 商は 2^63 で 32 ビット超。符号が同じ → 正の飽和 0x7fffffff。
    env.backend.set(sem::y_ref(), 0x8000_0000);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(2).state(), 0xffff_ffff);
    env.step(|b| sem::sdiv(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x7fff_ffff);
    // 負の飽和。被除数 {Y=0x80000000, rs1=0} = INT64_MIN、除数 1 →
    // 商 INT64_MIN < INT32_MIN → 0x8000_0000。
    env.backend.set(sem::y_ref(), 0x8000_0000);
    env.backend.set(Gpr(2).state(), 1);
    env.step(|b| sem::sdiv(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x8000_0000);
}

#[test]
fn div_by_zero_raises_trap() {
    let mut env = env();
    env.backend.set(sem::y_ref(), 0);
    env.backend.set(Gpr(1).state(), 10);
    env.backend.set(Gpr(2).state(), 0);
    let r = env.step(|b| sem::udiv(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))));
    assert!(r.is_err());
}

#[test]
fn mulscc_steps() {
    let mut env = env();
    // N^V=0 → op1 = rs1>>1。Y<0>=0 → 加算なし。rs1=8 → res=4。
    // rs1[0]=0 → Y = 0x80000000 >> 1。
    env.backend.set(sem::psr_ref(), 0);
    env.backend.set(Gpr(1).state(), 8);
    env.backend.set(Gpr(2).state(), 3);
    env.backend.set(sem::y_ref(), 0x8000_0000);
    env.step(|b| sem::mulscc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 4);
    assert_eq!(yv(&mut env), 0x4000_0000);
    assert_eq!(icc(&mut env), 0b0000);
    // N^V=1 → op1 の最上位が 1。Y<0>=0 なら加算なし。
    // rs1=9 → op1 = 0x80000004。rs1[0]=1 → Y[31]=1。
    env.backend.set(sem::psr_ref(), 1 << 23); // N=1, V=0
    env.backend.set(Gpr(1).state(), 9);
    env.backend.set(sem::y_ref(), 2);
    env.step(|b| sem::mulscc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x8000_0004);
    assert_eq!(yv(&mut env), 0x8000_0001);
    assert_eq!(icc(&mut env), 0b1000);
    // Y<0>=1 → operand2 を加算。rs1=0x10, Y=3, src2=5 →
    // op1 = 8, res = 13。繰り上がりなし → C=0。
    env.backend.set(sem::psr_ref(), 0);
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend.set(Gpr(2).state(), 5);
    env.backend.set(sem::y_ref(), 3);
    env.step(|b| sem::mulscc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 13);
    assert_eq!(yv(&mut env), 1);
    assert_eq!(icc(&mut env), 0b0000);
    // 加算で繰り上がり → C=1。op1 = 0x7fffffff, op2 = 0xffffffff →
    // res = 0x7ffffffe, C=1。rs1[0]=1 → Y[31]=1。
    env.backend.set(sem::psr_ref(), 0);
    env.backend.set(Gpr(1).state(), 0xffff_ffff);
    env.backend.set(Gpr(2).state(), 0xffff_ffff);
    env.backend.set(sem::y_ref(), 1);
    env.step(|b| sem::mulscc(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x7fff_fffe);
    assert_eq!(yv(&mut env), 0x8000_0000);
    assert_eq!(icc(&mut env), 0b0001);
}

#[test]
fn shifts() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x8000_00f0);
    env.backend.set(Gpr(2).state(), 4);
    env.step(|b| sem::srl(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x0800_000f);
    env.step(|b| sem::sra(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(2))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xf800_000f);
    // 即値形のシフト（shcnt は simm13 の下位 5 ビット）。
    env.step(|b| sem::sll(b, Gpr(3), Gpr(1), Src2::Imm(33)))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x0000_01e0);
}

#[test]
fn load_store_sizes_be() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x200);
    // BE の [0x12 0x34 0x56 0x78] を書いて部分ロードを確かめる。
    env.backend.set(Gpr(2).state(), 0x1234_5678);
    env.step(|b| sem::st(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ldub(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x12);
    env.step(|b| sem::ldub(b, Gpr(3), Gpr(1), Src2::Imm(3)))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x78);
    env.step(|b| sem::lduh(b, Gpr(3), Gpr(1), Src2::Imm(2)))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x5678);
    // 符号拡張。0x80ff_7f00 の先頭バイトと先頭ハーフ。
    env.backend.set(Gpr(2).state(), 0x80ff_7f00);
    env.step(|b| sem::st(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ldsb(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xffff_ff80);
    env.step(|b| sem::ldsh(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xffff_80ff);
    // stb/sth で部分書き込みし、ld で読み戻す。
    env.backend.set(Gpr(2).state(), 0xaabb_ccdd);
    env.step(|b| sem::stb(b, Gpr(2), Gpr(1), Src2::Imm(1)))
        .unwrap();
    env.step(|b| sem::sth(b, Gpr(2), Gpr(1), Src2::Imm(2)))
        .unwrap();
    env.step(|b| sem::ld(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0x80dd_ccdd);
}

#[test]
fn ldd_std_pair() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x300);
    env.backend.set(Gpr(4).state(), 0xdead_beef);
    env.backend.set(Gpr(5).state(), 0x1234_5678);
    // std は rd=hi（アドレス側）、rd2=lo。
    env.step(|b| sem::std(b, Gpr(4), Gpr(5), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ldd(b, Gpr(6), Gpr(7), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 6), 0xdead_beef);
    assert_eq!(g(&mut env, 7), 0x1234_5678);
}

#[test]
fn ldstub_loads_and_sets_ff() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x400);
    env.backend.set(Gpr(2).state(), 0x42);
    env.step(|b| sem::stb(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::ldstub(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // 読んだ値は元のバイト、メモリは 0xff になる。
    assert_eq!(g(&mut env, 3), 0x42);
    env.step(|b| sem::ldub(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 3), 0xff);
}

#[test]
fn swap_exchanges_word() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x500);
    env.backend.set(Gpr(2).state(), 0xaaaa_bbbb);
    env.backend.set(Gpr(3).state(), 0x1111_2222);
    env.step(|b| sem::st(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::swap(b, Gpr(3), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    // rd はメモリの旧値、メモリは rd の旧値。
    assert_eq!(g(&mut env, 3), 0xaaaa_bbbb);
    env.step(|b| sem::ld(b, Gpr(4), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(g(&mut env, 4), 0x1111_2222);
}

#[test]
fn exec_decodes_asi_load() {
    let mut env = env();
    // lduba [%g1 + %g0] %asi, %g3 の命令語（op3=010001, i=0,
    // asi=0x0a）。ASI 形は特権命令なので PSR.S を立てて実行する。
    // アドレス空間の選択は後続ステップまで通常空間に畳まれる。
    let word: u32 = (0b11 << 30) | (3 << 25) | (0b010001 << 19) | (1 << 14) | (0x0a << 5);
    let insn = polyisa_guest_sparc::decode(u128::from(word), 32).unwrap();
    assert_eq!(insn, polyisa_guest_sparc::Insn::Lduba);
    env.backend.set(sem::psr_ref(), 1 << 7);
    env.backend.set(Gpr(1).state(), 0x600);
    env.backend.set(Gpr(2).state(), 0xab);
    env.step(|b| sem::stb(b, Gpr(2), Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    env.step(|b| sem::exec(b, insn, word, 0)).unwrap();
    assert_eq!(g(&mut env, 3), 0xab);
}

#[test]
fn asi_in_user_mode_traps() {
    let mut env = env();
    // PSR.S=0 のユーザーモードで ASI 形を実行すると
    // privileged_instruction（tt=3, code=3）になる。
    let word: u32 = (0b11 << 30) | (3 << 25) | (0b010001 << 19) | (1 << 14) | (0x0a << 5);
    let insn = polyisa_guest_sparc::decode(u128::from(word), 32).unwrap();
    env.backend.set(sem::psr_ref(), 0);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 3);
}

#[test]
fn ticc_taken_sets_tt_and_traps() {
    let mut env = env();
    // Z=1 で te は成立。trap 番号は 0x80 + ((rs1 + operand2) & 0x7f)。
    env.backend.set(sem::psr_ref(), 1 << 22);
    env.backend.set(Gpr(1).state(), 0x100);
    let r = env.step(|b| sem::ticc(b, 1, false, Gpr(1), Src2::Imm(0x10)));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x90);
}

#[test]
fn ticc_uses_v9_trap_type_on_word64() {
    let mut env = env();
    // word64（V9）では trap type は 0x100 + N。
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    let r = env.step(|b| sem::ticc(b, 8, false, Gpr(0), Src2::Imm(0x10)));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x110);
}

#[test]
fn privileged_uses_v9_opcode_trap_type_on_word64() {
    let mut env = env();
    // word64（V9）の特権命令は privileged_opcode=0x11。
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    let r = env.step(|b| Err::<(), _>(sem::privileged(b)));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x11);
}

#[test]
fn ticc_not_taken_is_nop() {
    let mut env = env();
    // Z=0 で te は不成立。tt は変わらず例外も起きない。
    env.backend.set(sem::psr_ref(), 0);
    env.step(|b| sem::ticc(b, 1, false, Gpr(1), Src2::Imm(0x10)))
        .unwrap();
    assert_eq!(env.backend.get(sem::tt_ref()), 0);
}

#[test]
fn wry_then_rdy_round_trip() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0xdead_beef);
    // wr %g1, 0xfff, %y。書き込みは XOR。Y は 32 ビット。
    env.step(|b| sem::wry(b, Gpr(1), Src2::Imm(0xfff))).unwrap();
    assert_eq!(env.backend.get(sem::y_ref()), 0xdead_b110);
    env.step(|b| sem::rdy(b, Gpr(2))).unwrap();
    assert_eq!(g(&mut env, 2), 0xdead_b110);
}

#[test]
fn wrccr_then_rdccr_round_trip() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 0x1ff);
    // wr %g1, %g0, %ccr。下位 8 ビットだけが入る。
    env.step(|b| sem::wrccr(b, Gpr(1), Src2::Reg(Gpr(0))))
        .unwrap();
    assert_eq!(env.backend.get(sem::ccr_ref()), 0xff);
    env.step(|b| sem::rdccr(b, Gpr(2))).unwrap();
    assert_eq!(g(&mut env, 2), 0xff);
}

#[test]
fn rdpc_reads_own_pc() {
    let mut env = env();
    env.step(|b| sem::rdpc(b, Gpr(1), 0x3000)).unwrap();
    assert_eq!(g(&mut env, 1), 0x3000);
}

#[test]
fn privileged_insn_traps() {
    let mut env = env();
    // rd %psr, %g5（op3=101001）。特権違反で tt=3, code=3。
    let word: u32 = (0b10 << 30) | (5 << 25) | (0b101001 << 19);
    let insn = polyisa_guest_sparc::decode(u128::from(word), 32).unwrap();
    assert_eq!(insn, polyisa_guest_sparc::Insn::Rdpsr);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 3);
}

#[test]
fn rett_in_user_mode_traps() {
    let mut env = env();
    // rett %g1 + %g0（op3=111001, i=0）。ユーザーモードではトラップ。
    let word: u32 = (0b10 << 30) | (0b111001 << 19) | (1 << 14);
    let insn = polyisa_guest_sparc::decode(u128::from(word), 32).unwrap();
    assert_eq!(insn, polyisa_guest_sparc::Insn::Rett);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 3);
}

#[test]
fn ta_imm_decodes_and_traps() {
    let mut env = env();
    // ta 0x10（cond=8 常に成立、i=1, rs1=0, imm=0x10）。
    let word: u32 = (0b10 << 30) | (8 << 25) | (0b111010 << 19) | (1 << 13) | 0x10;
    let insn = polyisa_guest_sparc::decode(u128::from(word), 32).unwrap();
    assert_eq!(insn, polyisa_guest_sparc::Insn::TiccI);
    let r = env.step(|b| sem::exec(b, insn, word, 0));
    assert!(r.is_err());
    assert_eq!(env.backend.get(sem::tt_ref()), 0x90);
}
