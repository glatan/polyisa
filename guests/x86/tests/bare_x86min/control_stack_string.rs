// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（分岐・条件移動・スタック・文字列命令）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

#[test]
fn push_pop_roundtrip() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // ESP=0x200 から PUSH EAX (7)。ESP=0x1fc、[0x1fc]=7。
    env.backend.set(Gpr(4).state(), 0x200);
    env.backend.set(Gpr(0).state(), 7);
    env.step(|b| sem::push_reg(b, Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1fc);
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::pop_reg(b, Gpr(0))).unwrap();
    assert_eq!(eax(&mut env), 7);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x200);
}

#[test]
fn call_ret_roundtrip() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // CALL rel32: eip=0x1000、disp=0x20 → 戻り 0x1005 を積み、eip=0x1025。
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| sem::call_rel32(b, 0x1000, 0x20)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1025);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1fc);
    // RET：eip=0x1005 に戻り、ESP=0x200 に戻る。
    env.step(sem::ret).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1005);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x200);
}

#[test]
fn je_jne_branch_on_zf() {
    let mut env = env();
    // ZF=1：JE は飛び、JNE は飛ばない。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::cmp_eax(b, 5)).unwrap();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::je(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jne(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    // ZF=0：JE は飛ばず、JNE は飛ぶ。
    env.step(|b| sem::cmp_eax(b, 6)).unwrap();
    assert_eq!(eax(&mut env), 5);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::je(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    env.step(|b| sem::jne(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
}

#[test]
fn frame_setup_and_leave() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // 正規の関数枠：PUSH EBP; MOV EBP,ESP; ...; LEAVE。
    env.backend.set(Gpr(4).state(), 0x300);
    env.backend.set(Gpr(5).state(), 0xAAAA_BBBB);
    env.step(|b| sem::push_reg(b, Gpr(5))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2fc);
    env.step(|b| sem::mov_mr32(b, Gpr(5), Gpr(4))).unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 0x2fc);
    // ローカル代わりに PUSH EAX。
    env.backend.set(Gpr(0).state(), 0x1111_2222);
    env.step(|b| sem::push_reg(b, Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2f8);
    // LEAVE：ESP=EBP に戻し、POP EBP で復帰。
    env.step(sem::leave).unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 0xAAAA_BBBB);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x300);
}

#[test]
fn callee_saved_prologue_epilogue() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // 正規のプロローグ：PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI。
    env.backend.set(Gpr(4).state(), 0x400);
    env.backend.set(Gpr(5).state(), 0xAAAA);
    env.backend.set(Gpr(3).state(), 0xBBBB);
    env.backend.set(Gpr(6).state(), 0xCCCC);
    env.backend.set(Gpr(7).state(), 0xDDDD);
    env.step(|b| sem::push_reg(b, Gpr(5))).unwrap();
    env.step(|b| sem::mov_mr32(b, Gpr(5), Gpr(4))).unwrap();
    env.step(|b| sem::push_reg(b, Gpr(3))).unwrap();
    env.step(|b| sem::push_reg(b, Gpr(6))).unwrap();
    env.step(|b| sem::push_reg(b, Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x3f0);
    // 作業中にレジスタを壊す。
    env.backend.set(Gpr(3).state(), 0);
    env.backend.set(Gpr(6).state(), 0);
    env.backend.set(Gpr(7).state(), 0);
    // エピローグ：POP EDI/ESI/EBX; LEAVE。
    env.step(|b| sem::pop_reg(b, Gpr(7))).unwrap();
    env.step(|b| sem::pop_reg(b, Gpr(6))).unwrap();
    env.step(|b| sem::pop_reg(b, Gpr(3))).unwrap();
    env.step(sem::leave).unwrap();
    assert_eq!(env.backend.get(Gpr(3).state()), 0xBBBB);
    assert_eq!(env.backend.get(Gpr(6).state()), 0xCCCC);
    assert_eq!(env.backend.get(Gpr(7).state()), 0xDDDD);
    assert_eq!(env.backend.get(Gpr(5).state()), 0xAAAA);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x400);
}

#[test]
fn pop_esp_takes_popped_value() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // [0x100] に置いた値を POP ESP で取り出す。ESP は old+4 ではなく取り出し値になる。
    env.backend.set(Gpr(4).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::push_reg(b, Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0xfc);
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::pop_reg(b, Gpr(4))).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1234_5678);
}

#[test]
fn loop_counts_down() {
    let mut env = env();
    // ECX=3 から LOOP -2 を回す：3→2→1→0 で抜ける。
    env.backend.set(Gpr(1).state(), 3);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::loop_rel8(b, 0x1000, -2)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 2);
    env.step(|b| sem::loop_rel8(b, 0x1000, -2)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 1);
    env.step(|b| sem::loop_rel8(b, 0x1000, -2)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    // taken：ECX=2、disp=+0x10 → eip=0x1012。
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::loop_rel8(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 1);
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
}

#[test]
fn jmp_rel32_jumps() {
    let mut env = env();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jmp_rel32(b, 0x1000, 0x100)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1105);
}

#[test]
fn unsigned_branches() {
    let mut env = env();
    // 4 vs 5：CF=1、ZF=0。JB/JBE は飛び、JAE/JA は飛ばない。
    env.backend.set(Gpr(0).state(), 4);
    env.backend.set(Gpr(1).state(), 5);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jb(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jbe(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jae(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::ja(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    // 5 vs 5：ZF=1、CF=0。JBE/JAE は飛び、JB/JA は飛ばない。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::cmp_eax(b, 5)).unwrap();
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jbe(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2012);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jae(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2012);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jb(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::ja(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    // 6 vs 5：CF=0、ZF=0。JA/JAE は飛び、JB/JBE は飛ばない。
    env.backend.set(Gpr(0).state(), 6);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::ja(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3012);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jae(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3012);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jb(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jbe(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
}

#[test]
fn signed_branches() {
    let mut env = env();
    // 4 vs 5（負）：JL/JLE は飛び、JGE/JG は飛ばない。
    env.backend.set(Gpr(0).state(), 4);
    env.backend.set(Gpr(1).state(), 5);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jl(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jge(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jle(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1012);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jg(b, 0x1000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    // 5 vs 5（等）：JGE/JLE は飛び、JL/JG は飛ばない。
    env.backend.set(Gpr(0).state(), 5);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jl(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jge(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2012);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jle(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2012);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jg(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    // 6 vs 5（正）：JGE/JG は飛び、JL/JLE は飛ばない。
    env.backend.set(Gpr(0).state(), 6);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jl(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jge(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3012);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jle(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    env.backend.set(sem::eip_ref(), 0x3000);
    env.step(|b| sem::jg(b, 0x3000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3012);
    // あふれ：0x7fffffff vs -1。符号付きでは正（SF==OF=1）。
    // JL は飛ばず、JGE が飛ぶ。
    env.backend.set(Gpr(0).state(), 0x7FFF_FFFF);
    env.backend.set(Gpr(1).state(), 0xFFFF_FFFF);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    env.backend.set(sem::eip_ref(), 0x4000);
    env.step(|b| sem::jl(b, 0x4000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x4000);
    env.backend.set(sem::eip_ref(), 0x4000);
    env.step(|b| sem::jge(b, 0x4000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x4012);
}

#[test]
fn jmp_sets_eip() {
    let mut env = env();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::jmp8(b, 0x2000)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
}

#[test]
fn varlen_decode_lengths() {
    // 可変長：8/16/40ビットの入口で分かれることは lib の decode テストで確認する。
    // ここでは意味論が長さによらず動くことを確認する。
    let mut env = env();
    env.step(|b| sem::mov_r32_imm(b, Gpr(0), 7)).unwrap();
    env.step(sem::inc_eax).unwrap();
    assert_eq!(eax(&mut env), 8);
}

#[test]
fn rep_movs_roundtrip() {
    // REP MOVSB：3バイト転送で RSI/RDI が進み ECX が 0 になる。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(6).state(), 0x100);
    env.backend.set(Gpr(7).state(), 0x200);
    env.backend.set(Gpr(1).state(), 3);
    env.backend.mem.write(VirtAddr(0x100), &[9, 8, 7]).unwrap();
    env.backend.set(sem::eip_ref(), 0x1000);
    for _ in 0..3 {
        env.step(|b| sem::rep_movsb(b, 0x1000)).unwrap();
    }
    let mut back = [0u8; 3];
    env.backend
        .mem
        .read(
            VirtAddr(0x200),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [9, 8, 7]);
    assert_eq!(env.backend.get(Gpr(6).state()), 0x103);
    assert_eq!(env.backend.get(Gpr(7).state()), 0x203);
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
    // eip は最終段で Fallthrough のまま（Jump しない）。
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
}

#[test]
fn rep_stosd_roundtrip() {
    // REP STOSD：EAX を2つ格納する。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x300);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(Gpr(0).state(), 0xA5A5_A5A5);
    env.backend.set(sem::eip_ref(), 0x1000);
    for _ in 0..2 {
        env.step(|b| sem::rep_stosd(b, 0x1000)).unwrap();
    }
    assert_eq!(env.backend.get(Gpr(7).state()), 0x308);
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
}

#[test]
fn rep_stosb_zero_count_skips() {
    // REP STOSB count==0 では格納せず Fallthrough。od 0x5ad076 対応。
    // RDI=0x300、[0x300]=0x00、AL=0xFF、RCX=0 -> [0x300]==0x00、RCX==0、RDI 不変。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(7).state(), 0x300);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend.mem.write(VirtAddr(0x300), &[0u8]).unwrap();
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::rep_stosb(b, 0x1000)).unwrap();
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x300),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0u8]);
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
    assert_eq!(env.backend.get(Gpr(7).state()), 0x300);
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
}

#[test]
fn near_jcc_taken_and_not_taken() {
    // JE rel32：ZF=1 で飛ぶ、ZF=0 で落ちる。
    let mut env = env();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::je_rel32(b, 0x1000, 0x20)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1026);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.backend.set(sem::eip_ref(), 0x1000);
    env.step(|b| sem::je_rel32(b, 0x1000, 0x20)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x1000);
    // JB rel32：CF=1 で飛ぶ。
    env.backend.set(sem::eflags_ref(), 0x1);
    env.backend.set(sem::eip_ref(), 0x2000);
    env.step(|b| sem::jb_rel32(b, 0x2000, 0x10)).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2016);
}

#[test]
fn cmovb_moves_on_carry() {
    // CMOVB r32: CF=1 で mov、CF=0 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmovb_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovb_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
    // 64ビット版。
    env.step(|b| {
        sem::write64(b, Gpr(0), 10);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(1), 20);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmovb_r64(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 20);
}

#[test]
fn cmovne_moves_on_nz() {
    // CMOVNE: ZF=0 で mov、ZF=1 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovne_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmovne_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmovne_r64_sibd_moves_on_nz() {
    // CMOVNE RAX,[RSP+0x50]: ZF=0 で [0x50] を RAX に移す。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x50), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmovne_r64_sibd(b, Gpr(0), Gpr(4), 0x50))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x5566_7788);
    // ZF=1 では動かない。
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmovne_r64_sibd(b, Gpr(0), Gpr(4), 0x50))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
}

#[test]
fn cmove_r64_sibd_moves_on_z() {
    // CMOVE RAX,[RSP+0x50]: ZF=1 で [0x50] を RAX に移す。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x50), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmove_r64_sibd(b, Gpr(0), Gpr(4), 0x50))
        .unwrap();
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(0));
        assert_eq!(v, 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
    // ZF=0 では動かない。
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmove_r64_sibd(b, Gpr(0), Gpr(4), 0x50))
        .unwrap();
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(0));
        assert_eq!(v, 0);
        Ok(())
    })
    .unwrap();
}

#[test]
fn cmove_moves_on_z() {
    // CMOVE: ZF=1 で mov、ZF=0 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmove_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmove_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmovns_moves_on_ns() {
    // CMOVNS: SF=0 で mov、SF=1 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovns_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x80);
    env.step(|b| sem::cmovns_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmovbe_moves_on_carry_or_zero() {
    // CMOVBE: CF=1 で mov.
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmovbe_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    // ZF=1 で mov.
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmovbe_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    // CF=0,ZF=0 で保持。
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovbe_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmovbe_mem8_takes_cf_or_zf() {
    // 48 0F 46 6B 08 相当。8(%rbx) の mem64 を ZF=1 で取り、CF=ZF=0 では残す。
    let mut env = env();
    env.backend
        .mem
        .map(VirtAddr(0x2000), 1, polyisa_mem::Perms::RW)
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x42u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000u32);
    env.backend.set(Gpr(5).state(), 7u32);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmovbe_r64_mem8(b, Gpr(5), Gpr(3), 8))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 0x42);
    env.backend.set(Gpr(5).state(), 7u32);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmovbe_r64_mem8(b, Gpr(5), Gpr(3), 8))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 7);
}

#[test]
fn cmove_mem32_roundtrip() {
    // CMOVE RAX,[RBP+0x20]: [0x120]=0x77, ZF=1 -> RAX=0x77.
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x120), &[0x77u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmove_r64_mem32(b, Gpr(0), Gpr(5), 0x20))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x77);
}

#[test]
fn cmovae_rm_mem32_taken_and_not_taken() {
    // CMOVAE [RBP+disp32] (mod=10): CF=0 で採用、CF=1 で保持。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0x120), &[0x77u8, 0, 0, 0])
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovae_r32_mem32(b, Gpr(0), Gpr(5), 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x77);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmovae_r32_mem32(b, Gpr(0), Gpr(5), 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0);
}

#[test]
fn cmovae_rm64_mem32_taken() {
    // CMOVAE R13,[RBP-0x198] (REX.W): CF=0 で mem64 を R13 に移す。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x300);
    env.backend
        .mem
        .write(
            VirtAddr(0x168),
            &[0x88u8, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        )
        .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(13), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovae_r64_mem32(b, Gpr(13), Gpr(5), -0x198))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(13).state()), 0x5566_7788);
}

#[test]
fn cmova_moves_when_above() {
    // CMOVA: CF=0/ZF=0 で mov、CF=1 で保持、ZF=1 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmova_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmova_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmova_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmova_r64_moves_when_above() {
    // CMOVA RDX,RCX (REX.W): CF=0/ZF=0 で mov.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(2), 1);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(1), 2);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmova_r64(b, Gpr(2), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 2);
}

#[test]
fn cmovae_moves_when_no_carry() {
    // CMOVAE: CF=0 で mov、CF=1 で保持。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(Gpr(1).state(), 2);
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovae_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 2);
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(sem::eflags_ref(), 0x1);
    env.step(|b| sem::cmovae_r32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 1);
}

#[test]
fn cmovae_r64_moves_when_no_carry() {
    // CMOVAE RAX,R8 (REX.W): CF=0 で mov.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 1);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(8), 2);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| sem::cmovae_r64(b, Gpr(0), Gpr(8))).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 2);
}

#[test]
fn jmp_r64_rip_basic() {
    // JMP [RIP+disp]: [0x1500]=0x2000 -> 実行のみ (jump は ctrl に残るため eip 検証はしない).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x00u8, 0x20, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.step(|b| sem::jmp_r64_rip(b, 0x1007, 0x4F9)).unwrap();
}

#[test]
fn std_moves_string_backward() {
    // STD のあと MOVSB は RSI と RDI を減らす。id 0x4d326d の向き。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend.mem.write(VirtAddr(0x2000), &[0xAB]).unwrap();
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2010);
    env.step(sem::std).unwrap();
    env.step(sem::movsb_single).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0x1fff);
    assert_eq!(env.backend.get(Gpr(7).state()), 0x200f);
    let mut got = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut got,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0xAB]);
}

#[test]
fn jmp_r64_sibabs_indexed() {
    // JMP [0x2000+RSI*8]。uname 0x4d05e8 と同形。[0x2008]=0x3000 へ飛ぶ。
    let mut env = env();
    env.map_rw(0, 3).unwrap();
    env.backend.set(Gpr(6).state(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3000u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::jmp_r64_sibabs(b, Gpr(6), 3, 0x2000))
        .unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
}

#[test]
fn js_taken_on_sf() {
    // JS rel8: SF=1 -> jump taken tested via run (exit code).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(sem::eflags_ref(), 0x80);
    // Use run-level test instead: direct sem js sets jump via ctrl.
    env.step(|b| sem::js(b, 0x1000, 0x10)).unwrap();
}

#[test]
fn cmovs_taken() {
    // CMOVS RDX,RAX: SF=1 -> RDX=RAX.
    let mut env = env();
    env.backend.set(sem::eflags_ref(), 0x80);
    env.backend.set(Gpr(0).state(), 0x77);
    env.backend.set(Gpr(2).state(), 0);
    env.step(|b| sem::cmovs_r32(b, Gpr(2), Gpr(0))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x77);
}

#[test]
fn call_r64_sib_indexed() {
    // CALL [R15+R14*8] (FF /2 SIB mod=00): R15=0x100, R14=2 -> [0x110]=0x2000.
    // eip_next=0x1004 を積み、eip=0x2000 へ飛ぶ。RSP は 8 減る。
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| {
        sem::write64(b, Gpr(15), 0x100);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(14), 2);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x110), &0x2000u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::call_r64_sib(b, 0x1004, Gpr(15), Gpr(14), 3))
        .unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1f8);
    let mut ret = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1f8),
            &mut ret,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(ret), 0x1004);
}

#[test]
fn call_r64_sibabs_indexed() {
    // CALL [disp32+R12*8] (FF /2 SIB mod=00 base=直接番地)。true 0x403f86 と同形。
    // R12=1、disp=0x2000 -> [0x2008]=0x3000。戻り番地 0x1008 を積む。
    let mut env = env();
    env.map_rw(0, 3).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend.set(Gpr(12).state(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x3000u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::call_r64_sibabs(b, 0x1008, Gpr(12), 3, 0x2000))
        .unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x17f8);
    let mut ret = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x17f8),
            &mut ret,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(ret), 0x1008);
}

#[test]
fn call_r64_sib_no_index() {
    // CALL [R15] (FF /2 SIB no_index): [0x100]=0x3000.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| {
        sem::write64(b, Gpr(15), 0x100);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x3000u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::call_r64_memnd(b, 0x1004, Gpr(15)))
        .unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1f8);
}

#[test]
fn cmove_r64_rip_taken() {
    // CMOVE RDI,[RIP+disp]: ZF=1 -> RDI=[0x1500]=0x1234_5678_9ABC_DEF0.
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x1234_5678_9ABC_DEF0u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmove_r64_rip(b, Gpr(7), 0x1007, 0x4F9))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(7));
        assert_eq!(v, 0x1234_5678_9ABC_DEF0);
        Ok(())
    })
    .unwrap();
}

#[test]
fn cmove_r64_rip_not_taken() {
    // ZF=0 -> RDI 不変 (0x11 のまま).
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(sem::eflags_ref(), 0x0);
    env.step(|b| {
        sem::write64(b, Gpr(7), 0x11);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x22u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::cmove_r64_rip(b, Gpr(7), 0x1007, 0x4F9))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(7));
        assert_eq!(v, 0x11);
        Ok(())
    })
    .unwrap();
}

#[test]
fn call_r64_mem32_basic() {
    // CALL [RBP-0x88] (FF /2 mod=10): RBP=0x200, [0x178]=0x3000.
    // eip_next=0x1006 を積み、eip=0x3000 へ飛ぶ。
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.backend.set(Gpr(5).state(), 0x200);
    env.backend
        .mem
        .write(VirtAddr(0x178), &0x3000u64.to_le_bytes())
        .unwrap();
    env.step(|b| sem::call_r64_mem32(b, 0x1006, Gpr(5), -0x88))
        .unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x3000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1f8);
    let mut ret = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1f8),
            &mut ret,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(ret), 0x1006);
}

#[test]
fn push_imm8_64_sign_extends() {
    // PUSH imm8 -3 (6A FD): RSP=0x200 -> [0x1F8]=0xFFFF_FFFF_FFFF_FFFD, RSP=0x1F8.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| sem::push_imm8_64(b, -3)).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1F8);
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1F8),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0xFFFF_FFFF_FFFF_FFFD);
}

#[test]
fn push_imm32_64_sign_extends() {
    // PUSH imm32 0x7F00 (68): [RSP-8]=0x7F00.
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| sem::push_imm32_64(b, 0x7F00)).unwrap();
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1F8);
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1F8),
            &mut back,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x7F00);
}

#[test]
fn call_r64_rm_basic() {
    // CALL RAX (FF /2 mod=11): RAX=0x2000, eip_next=0x1002 を積み、eip=0x2000 へ。
    let mut env = env();
    env.map_rw(0, 2).unwrap();
    env.backend.set(Gpr(4).state(), 0x200);
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::call_r64_rm(b, 0x1002, Gpr(0))).unwrap();
    assert_eq!(env.backend.get(sem::eip_ref()), 0x2000);
    assert_eq!(env.backend.get(Gpr(4).state()), 0x1f8);
    let mut ret = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1F8),
            &mut ret,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(ret), 0x1002);
}

#[test]
fn cmovne_r64_rip_takes() {
    // CMOVNE RAX,[RIP+0xFF7] (48 0F 45 05 ... は REX 剥がし済み)。ln 0x5a9e44 対応。
    // ZF=0 -> RAX=[0x2000]、ZF=1 -> RAX 維持。
    let mut env = env();
    env.map_rw(0x2000, 1).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmovne_r64_rip(b, Gpr(0), 0x1009, 0xFF7))
        .unwrap();
    let v = sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(v, 0x1122_3344_5566_7788);
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| {
        sem::write64(b, Gpr(0), 0xAA);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::cmovne_r64_rip(b, Gpr(0), 0x1009, 0xFF7))
        .unwrap();
    let v = sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(v, 0xAA);
}

#[test]
fn cmovne_r64_mem32_moves_on_nz() {
    // CMOVNE RAX,[RBP-0xA8]: ZF=0 -> RAX=mem64。grep 0x442f5f 対応。
    let mut env = env();
    env.map_rw(0x1000, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1F58), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::cmovne_r64_mem32(b, Gpr(0), Gpr(5), -0xA8))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
    // ZF=1 keeps.
    env.step(|b| {
        sem::write64(b, Gpr(0), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(sem::eflags_ref(), 0x40);
    env.step(|b| sem::cmovne_r64_mem32(b, Gpr(0), Gpr(5), -0xA8))
        .unwrap();
    env.step(|b| {
        let v = sem::read64(b, Gpr(0));
        assert_eq!(v, 0);
        Ok(())
    })
    .unwrap();
}
