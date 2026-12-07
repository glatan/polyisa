// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（ModR/M・SIB・LEA・メモリ実効アドレス計算）である。

use crate::harness::{eax, env};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend as _;

#[test]
fn modrm_register_direct() {
    let mut env = env();
    env.backend.set(Gpr(1).state(), 35);
    env.step(|b| sem::mov_r32_imm(b, Gpr(0), 7)).unwrap();
    // MOV EAX, ECX：EAX=35。
    env.step(|b| sem::mov_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 35);
    // ADD EAX, ECX：EAX=70。
    env.step(|b| sem::add_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 70);
}

#[test]
fn regreg_matrix_roundtrip() {
    // register-direct 全組合せの行列：高レジスタを含む dst/src で往復する。
    // MOV r32,r/m32 (dst=reg)：ESI→EDI。
    let mut env = env();
    env.backend.set(Gpr(6).state(), 0x1234_5678);
    env.step(|b| sem::mov_rm32(b, Gpr(7), Gpr(6))).unwrap();
    assert_eq!(env.backend.get(Gpr(7).state()), 0x1234_5678);
    // MOV r/m32,r32 (dst=rm)：EBX→EBP。
    env.backend.set(Gpr(3).state(), 0x1111_2222);
    env.step(|b| sem::mov_mr32(b, Gpr(5), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(5).state()), 0x1111_2222);
    // ADD EDX,ESI：0x100+0x20=0x120。
    env.backend.set(Gpr(2).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x20);
    env.step(|b| sem::add_rm32(b, Gpr(2), Gpr(6))).unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x120);
    // SUB EDI,EBX：0x120-0x20=0x100、ZF=0。
    env.backend.set(Gpr(7).state(), 0x120);
    env.backend.set(Gpr(3).state(), 0x20);
    env.step(|b| sem::sub_rm32(b, Gpr(7), Gpr(3))).unwrap();
    assert_eq!(env.backend.get(Gpr(7).state()), 0x100);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    // SUB で同値引き：ZF=1。
    env.step(|b| sem::sub_rm32(b, Gpr(7), Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(7).state()), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // XOR ECX,ECX：ゼロ化イディオムの汎用形。
    env.backend.set(Gpr(1).state(), 0xDEAD_BEEF);
    env.step(|b| sem::xor_rm32(b, Gpr(1), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    // XOR ESI,EDI：0xff ^ 0xf0 = 0x0f。
    env.backend.set(Gpr(6).state(), 0xff);
    env.backend.set(Gpr(7).state(), 0xf0);
    env.step(|b| sem::xor_rm32(b, Gpr(6), Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0x0f);
    // AND/OR の高レジスタ組合せ。
    env.backend.set(Gpr(6).state(), 0b1100);
    env.backend.set(Gpr(7).state(), 0b1010);
    env.step(|b| sem::and_rm32(b, Gpr(6), Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0b1000);
    env.backend.set(Gpr(6).state(), 0b1100);
    env.step(|b| sem::or_rm32(b, Gpr(6), Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 0b1110);
    // CMP ESI,EDI：比較のみで dst 不変。
    env.backend.set(Gpr(6).state(), 7);
    env.backend.set(Gpr(7).state(), 7);
    env.step(|b| sem::cmp_rm32(b, Gpr(6), Gpr(7))).unwrap();
    assert_eq!(env.backend.get(Gpr(6).state()), 7);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
}

#[test]
fn mem_load_store_disp8() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100 を base にし、EAX=0x12345678 を [+0x10] に書いて読む。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::mov_mem_eax8(b, Gpr(0), Gpr(3), 0x10))
        .unwrap();
    env.step(|b| sem::mov_eax_mem8(b, Gpr(0), Gpr(3), 0x10))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1234_5678);
    // disp8 は符号付き：-1 は base-1 を指す。
    env.backend.set(Gpr(0).state(), 0xAABB_CCDD);
    env.step(|b| sem::mov_mem_eax8(b, Gpr(0), Gpr(3), -1))
        .unwrap();
    env.step(|b| sem::mov_eax_mem8(b, Gpr(0), Gpr(3), -1))
        .unwrap();
    assert_eq!(eax(&mut env), 0xAABB_CCDD);
}

#[test]
fn mem_load_store_no_disp() {
    // mod=00 [EBX]：disp なしの最小形。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0xDEAD_BEEF);
    env.step(|b| sem::mov_memnd_eax(b, Gpr(0), Gpr(3))).unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_memnd(b, Gpr(0), Gpr(3))).unwrap();
    assert_eq!(eax(&mut env), 0xDEAD_BEEF);
}

#[test]
fn mem_load_store_disp32() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100 を base にし、EAX=0x12345678 を [+0x20] に書いて読む。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::mov_mem_eax32(b, Gpr(0), Gpr(3), 0x20))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_mem32(b, Gpr(0), Gpr(3), 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1234_5678);
    // disp32 は符号付き：-1 は base-1 を指す。
    env.backend.set(Gpr(0).state(), 0xAABB_CCDD);
    env.step(|b| sem::mov_mem_eax32(b, Gpr(0), Gpr(3), -1))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_mem32(b, Gpr(0), Gpr(3), -1))
        .unwrap();
    assert_eq!(eax(&mut env), 0xAABB_CCDD);
}

#[test]
fn mem_load_store_absolute() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // 絶対番地 [0x200] に EAX=0x55AA55AA を書いて読む。
    env.backend.set(Gpr(0).state(), 0x55AA_55AA);
    env.step(|b| sem::mov_abs_eax(b, Gpr(0), 0x200)).unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_abs(b, Gpr(0), 0x200)).unwrap();
    assert_eq!(eax(&mut env), 0x55AA_55AA);
}

#[test]
fn lea_and_reg_logic() {
    let mut env = env();
    // LEA EAX,[EBX+disp8]：メモリに触れず EBX+0x10。
    env.backend.set(Gpr(3).state(), 0x100);
    env.step(|b| sem::lea_m8(b, Gpr(0), Gpr(3), 0x10)).unwrap();
    assert_eq!(eax(&mut env), 0x110);
    // disp=-1：0xFF。
    env.step(|b| sem::lea_m8(b, Gpr(0), Gpr(3), -1)).unwrap();
    assert_eq!(eax(&mut env), 0xFF);
    // CMP EAX,ECX：5 vs 5 で ZF=1、CF=0。EAX 不変。
    env.backend.set(Gpr(0).state(), 5);
    env.backend.set(Gpr(1).state(), 5);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0x40);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    assert_eq!(eax(&mut env), 5);
    // 4 vs 5 で ZF=0、CF=1。
    env.backend.set(Gpr(0).state(), 4);
    env.step(|b| sem::cmp_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 1);
    // AND EAX,ECX：0b1100 & 0b1010 = 0b1000、ZF=0、CF=0。
    env.backend.set(Gpr(0).state(), 0b1100);
    env.backend.set(Gpr(1).state(), 0b1010);
    env.step(|b| sem::and_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 0b1000);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
    // OR EAX,ECX：0 | 0xff = 0xff、ZF=0。LEA は EFLAGS を変えない。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(sem::eflags_ref(), 0);
    env.step(|b| sem::lea_m8(b, Gpr(0), Gpr(3), 0x10)).unwrap();
    assert_eq!(eax(&mut env), 0x110);
    assert_eq!(env.backend.get(sem::eflags_ref()), 0);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(Gpr(1).state(), 0xff);
    env.step(|b| sem::or_rm32(b, Gpr(0), Gpr(1))).unwrap();
    assert_eq!(eax(&mut env), 0xff);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x40, 0);
    assert_eq!(env.backend.get(sem::eflags_ref()) & 0x1, 0);
}

#[test]
fn lea_matrix() {
    // LEA 全番地形の行列：dst 任意、メモリに触れない。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100、ESI=0x10。dst=ECX に入れる。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.step(|b| sem::lea_m8(b, Gpr(1), Gpr(3), 0x10)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x110);
    env.step(|b| sem::lea_m32(b, Gpr(1), Gpr(3), 0x20)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x120);
    env.step(|b| sem::lea_abs(b, Gpr(1), 0x300)).unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x300);
    env.step(|b| sem::lea_sib(b, Gpr(1), Gpr(3), Gpr(6), 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x110);
    env.step(|b| sem::lea_sibd(b, Gpr(1), Gpr(3), Gpr(6), 0, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x120);
    // スケール付き：*4 で [0x140+disp]。
    env.step(|b| sem::lea_sibd(b, Gpr(1), Gpr(3), Gpr(6), 2, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x150);
    env.step(|b| sem::lea_sib(b, Gpr(1), Gpr(3), Gpr(6), 2))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x140);
    env.step(|b| sem::lea_sibd32(b, Gpr(1), Gpr(3), Gpr(6), 2, 0x20))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x160);
    env.step(|b| sem::lea_sibabs(b, Gpr(1), Gpr(6), 2, 0x200))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x240);
    // *2/*8 の代表：disp なし。
    env.step(|b| sem::lea_sib(b, Gpr(2), Gpr(3), Gpr(6), 1))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x120);
    env.step(|b| sem::lea_sib(b, Gpr(2), Gpr(3), Gpr(6), 3))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(2).state()), 0x180);
}

#[test]
fn sib_base_index_roundtrip() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100、ESI=0x20。[0x120] に EAX を書いて読む。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x20);
    env.backend.set(Gpr(0).state(), 0xDEAD_BEEF);
    env.step(|b| sem::mov_sib_eax(b, Gpr(0), Gpr(3), Gpr(6), 0))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sib(b, Gpr(0), Gpr(3), Gpr(6), 0))
        .unwrap();
    assert_eq!(eax(&mut env), 0xDEAD_BEEF);
}

#[test]
fn sib_disp8_roundtrip() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100、ESI=0x20、disp=0x10 → [0x130] に書いて読む。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x20);
    env.backend.set(Gpr(0).state(), 0xA5A5_A5A5);
    env.step(|b| sem::mov_sibd_eax(b, Gpr(0), Gpr(3), Gpr(6), 0, 0x10))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(0), Gpr(3), Gpr(6), 0, 0x10))
        .unwrap();
    assert_eq!(eax(&mut env), 0xA5A5_A5A5);
    // disp=-1：0x100+0x20-1 = 0x11f。
    env.step(|b| sem::mov_sibd_eax(b, Gpr(0), Gpr(3), Gpr(6), 0, -1))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(0), Gpr(3), Gpr(6), 0, -1))
        .unwrap();
    assert_eq!(eax(&mut env), 0xA5A5_A5A5);
}

#[test]
fn sib_scaled_roundtrip() {
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100、ESI=0x10、*4 で [0x140] に書いて読む。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x1234_5678);
    env.step(|b| sem::mov_sibd_eax(b, Gpr(0), Gpr(3), Gpr(6), 2, 0))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(0), Gpr(3), Gpr(6), 2, 0))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1234_5678);
    // *2：0x100+0x10*2+0 = 0x120。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x55AA_55AA);
    env.step(|b| sem::mov_sibd_eax(b, Gpr(0), Gpr(3), Gpr(6), 1, 0))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(0), Gpr(3), Gpr(6), 1, 0))
        .unwrap();
    assert_eq!(eax(&mut env), 0x55AA_55AA);
    // *8、disp=-16：0x100+0x80-0x10 = 0x170。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x9ABC_DEF0);
    env.step(|b| sem::mov_sibd_eax(b, Gpr(0), Gpr(3), Gpr(6), 3, -16))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(0), Gpr(3), Gpr(6), 3, -16))
        .unwrap();
    assert_eq!(eax(&mut env), 0x9ABC_DEF0);
}

#[test]
fn sib_scaled_nd_roundtrip() {
    // SIB スケール付き・disp なし：mod=00 の base+index*scale を裸実行で回す。
    // EBX=0x100、ESI=0x10。*2 で [0x120]、*4 で [0x140]、*8 で [0x180]。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x1111_2222);
    env.step(|b| sem::mov_sib_eax(b, Gpr(0), Gpr(3), Gpr(6), 1))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sib(b, Gpr(0), Gpr(3), Gpr(6), 1))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1111_2222);
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x3333_4444);
    env.step(|b| sem::mov_sib_eax(b, Gpr(0), Gpr(3), Gpr(6), 2))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sib(b, Gpr(0), Gpr(3), Gpr(6), 2))
        .unwrap();
    assert_eq!(eax(&mut env), 0x3333_4444);
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x5555_6666);
    env.step(|b| sem::mov_sib_eax(b, Gpr(0), Gpr(3), Gpr(6), 3))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sib(b, Gpr(0), Gpr(3), Gpr(6), 3))
        .unwrap();
    assert_eq!(eax(&mut env), 0x5555_6666);
}

#[test]
fn sib_disp32_roundtrip() {
    // SIB スケール付き・disp32：mod=10（EBX 基底）と mod=00 直接番地 base を往復する。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    // EBX=0x100、ESI=0x10、disp=0x20。
    // *2 で [0x140]、*4 で [0x160]、*8 で [0x1a0]。
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x1111_2222);
    env.step(|b| sem::mov_sibd32_eax(b, Gpr(0), Gpr(3), Gpr(6), 1, 0x20))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd32(b, Gpr(0), Gpr(3), Gpr(6), 1, 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1111_2222);
    env.backend.set(Gpr(0).state(), 0x3333_4444);
    env.step(|b| sem::mov_sibd32_eax(b, Gpr(0), Gpr(3), Gpr(6), 2, 0x20))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd32(b, Gpr(0), Gpr(3), Gpr(6), 2, 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x3333_4444);
    env.backend.set(Gpr(0).state(), 0x5555_6666);
    env.step(|b| sem::mov_sibd32_eax(b, Gpr(0), Gpr(3), Gpr(6), 3, 0x20))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibd32(b, Gpr(0), Gpr(3), Gpr(6), 3, 0x20))
        .unwrap();
    assert_eq!(eax(&mut env), 0x5555_6666);
    // 直接番地 base：ESI=0x10、disp=0x200。
    // *2 で [0x220]、*4 で [0x240]、*8 で [0x280]。
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(0).state(), 0x7777_8888);
    env.step(|b| sem::mov_sibabs_eax(b, Gpr(0), Gpr(6), 1, 0x200))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibabs(b, Gpr(0), Gpr(6), 1, 0x200))
        .unwrap();
    assert_eq!(eax(&mut env), 0x7777_8888);
    env.backend.set(Gpr(0).state(), 0x9999_AAAA);
    env.step(|b| sem::mov_sibabs_eax(b, Gpr(0), Gpr(6), 2, 0x200))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibabs(b, Gpr(0), Gpr(6), 2, 0x200))
        .unwrap();
    assert_eq!(eax(&mut env), 0x9999_AAAA);
    env.backend.set(Gpr(0).state(), 0xBBBB_CCCC);
    env.step(|b| sem::mov_sibabs_eax(b, Gpr(0), Gpr(6), 3, 0x200))
        .unwrap();
    env.backend.set(Gpr(0).state(), 0);
    env.step(|b| sem::mov_eax_sibabs(b, Gpr(0), Gpr(6), 3, 0x200))
        .unwrap();
    assert_eq!(eax(&mut env), 0xBBBB_CCCC);
}

#[test]
fn rip_relative_lea() {
    // LEA RAX,[RIP+disp32]：次命令先頭 + disp が入る。
    let mut env = env();
    env.step(|b| sem::lea_rip64(b, Gpr(0), 0x1007, 0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1017);
    assert_eq!(env.backend.get(sem::hi_ref(Gpr(0))), 0);
    // 負の disp。
    env.step(|b| sem::lea_rip64(b, Gpr(1), 0x1007, -0x10))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0xFF7);
}

#[test]
fn mem_base_generic_roundtrip() {
    // ModRM base 汎用形：EBP 基底・ECX 転送先でも往復する。
    let mut env = env();
    env.map_rw(0, 1).unwrap();
    env.backend.set(Gpr(5).state(), 0x100);
    env.backend.set(Gpr(1).state(), 0x1357_9BDF);
    env.step(|b| sem::mov_mem_eax8(b, Gpr(1), Gpr(5), 0x10))
        .unwrap();
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(0).state(), 0x2222_2222);
    env.step(|b| sem::mov_eax_mem8(b, Gpr(0), Gpr(5), 0x10))
        .unwrap();
    assert_eq!(eax(&mut env), 0x1357_9BDF);
    // SIB 汎用形：base=EDX、index=EDI、scale=8、dst=ECX。
    env.backend.set(Gpr(2).state(), 0x100);
    env.backend.set(Gpr(7).state(), 0x10);
    env.backend.set(Gpr(1).state(), 0x2468_ACE0);
    env.step(|b| sem::mov_sibd_eax(b, Gpr(1), Gpr(2), Gpr(7), 3, 0))
        .unwrap();
    env.backend.set(Gpr(1).state(), 0);
    env.step(|b| sem::mov_eax_sibd(b, Gpr(1), Gpr(2), Gpr(7), 3, 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x2468_ACE0);
}

#[test]
fn lea_sib64_rex_x() {
    // LEA RCX,[RAX+R8] (64-bit): RAX=0x1000, R8=0x20 -> RCX=0x1020.
    let mut env = env();
    env.step(|b| {
        sem::write64(b, Gpr(0), 0x1000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        sem::write64(b, Gpr(8), 0x20);
        Ok(())
    })
    .unwrap();
    env.step(|b| sem::lea_sib_64(b, Gpr(1), Gpr(0), Gpr(8), 0))
        .unwrap();
    assert_eq!(env.backend.get(Gpr(1).state()), 0x1020);
}
