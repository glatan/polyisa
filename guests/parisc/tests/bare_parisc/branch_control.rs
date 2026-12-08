// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の分岐無効化・リンク・遅延スロット・特権・制御レジスタ命令の実行テストである。

use crate::harness::{DSLOT, check_quadrants, dec, env, gpr, iaoq_b, iaoq_f, set_gpr, set_q, step};
use polyisa_engine::interp::InterpExit;
use polyisa_guest_parisc::{Insn, sem};
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::{Backend as _, ExceptionKind};

#[test]
fn exec_ldil_ldo_forms_constant() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // ldil L%1,r1 → GR[1] = 1<<11 = 0x800。
    step(&mut env, 0x2020_1000);
    assert_eq!(gpr(&mut env, 1), 0x800);
    // ldo 0x800(r1),r1 → GR[1] = 0x1000。
    step(&mut env, 0x3421_1000);
    assert_eq!(gpr(&mut env, 1), 0x1000);
    assert_eq!(iaoq_f(&mut env), 0x1008);
    assert_eq!(iaoq_b(&mut env), 0x100c);
}

#[test]
fn exec_add_sub_operand_order() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 1, 0x800); // r2 オペランド（fa）
    set_gpr(&mut env, 2, 1); // r1 オペランド（fb）
    // add r1,r2,r3（0x0822_0603）→ GR[3] = GR[2] + GR[1]。
    step(&mut env, 0x0822_0603);
    assert_eq!(gpr(&mut env, 3), 0x801);
    // sub r1,r2,r3（0x0822_0403）→ GR[3] = GR[2] - GR[1]
    // （r1 が被減数。逆順だと 0xffff...7ff にならず符号が違う）。
    step(&mut env, 0x0822_0403);
    assert_eq!(gpr(&mut env, 3), 1u64.wrapping_sub(0x800));
}

#[test]
fn exec_cmpb_taken_forward_nullifies_delay_slot() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 1, 5);
    set_gpr(&mut env, 2, 5);
    // comb,=,n r1,r2,+4 → c=1（"="は c=1。Table 5-3）、i フィールド=2
    // （変位 +4）、n=1、前方・成立 → 遅延スロット無効化。
    step(&mut env, 0x8022_200a);
    assert_eq!(iaoq_f(&mut env), 0x1004); // 遅延スロット番地
    assert_eq!(iaoq_b(&mut env), 0x100c); // pc+8+4
    // 遅延スロットの add は PSW.N で無効化され、GR[3] は変わらない。
    step(&mut env, 0x0822_0603);
    assert_eq!(gpr(&mut env, 3), 0);
    // 無効化を消費したので次は分岐先 0x100c から進む。
    assert_eq!(iaoq_f(&mut env), 0x100c);
    assert_eq!(iaoq_b(&mut env), 0x1010);
}

#[test]
fn exec_bv_indirect_jump() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 2, 0x2000);
    // bv 0(r2)（0xe840_c000: x=2、b=0）→ iaoq_b = GR[2]。
    step(&mut env, 0xe840_c000);
    assert_eq!(iaoq_f(&mut env), 0x1004);
    assert_eq!(iaoq_b(&mut env), 0x2000);
}

#[test]
fn exec_ble_links_and_jumps() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 2, 0x3000);
    // ble 0(sr0,r2)（0xe440_0000: b=2、w=0、sp=0、w1=0）。
    // → GR[31] = pc+8、iaoq_b = GR[2] + disp17(0)。
    step(&mut env, 0xe440_0000);
    assert_eq!(gpr(&mut env, 31), 0x1008);
    assert_eq!(iaoq_f(&mut env), 0x1004);
    assert_eq!(iaoq_b(&mut env), 0x3000);
}

#[test]
fn exec_cond_branch_nullify_quadrants() {
    // comb,=,n r1,r2,±4（r1=GR2, r2=GR1）。`=`: r1==r2。
    check_quadrants(
        0x8022_200a,
        0x8022_200a,
        0x8022_3fff,
        0x8022_3fff,
        &|e| {
            set_gpr(e, 1, 5);
            set_gpr(e, 2, 5);
        },
        &|e| {
            set_gpr(e, 1, 5);
            set_gpr(e, 2, 7);
        },
    );
    // comib,=,n 8,r3,±4。`=`: imm==r → r3=8 で成立。
    check_quadrants(
        0x8470_200a,
        0x8470_200a,
        0x8470_3fff,
        0x8470_3fff,
        &|e| set_gpr(e, 3, 8),
        &|e| set_gpr(e, 3, 5),
    );
    // addb,=,n r1,r2,±4（r1=GR2, r2=GR1）。`=`: r1+r2==0。
    check_quadrants(
        0xa022_200a,
        0xa022_200a,
        0xa022_3fff,
        0xa022_3fff,
        &|e| {
            set_gpr(e, 1, u64::MAX);
            set_gpr(e, 2, 1);
        },
        &|e| {
            set_gpr(e, 1, 1);
            set_gpr(e, 2, 1);
        },
    );
    // addib,=,n 8,r3,±4。`=`: 8+r3==0 → r3=-8 で成立。
    check_quadrants(
        0xa470_200a,
        0xa470_200a,
        0xa470_3fff,
        0xa470_3fff,
        &|e| set_gpr(e, 3, u64::MAX - 7),
        &|e| set_gpr(e, 3, 1),
    );
    // movb,=,n r1,r2,±4（r1=GR2 が移し元）。`=`: 移した値==0。
    check_quadrants(
        0xca22_200a,
        0xca22_200a,
        0xca22_3fff,
        0xca22_3fff,
        &|e| set_gpr(e, 2, 0),
        &|e| set_gpr(e, 2, 9),
    );
    // movib,<,n i,r4,±4（条件は即値側にしか効かないので真偽で語を
    // 変える: -16 → `<` 成立、+1 → 不成立。im5 桁は bit0 が符号で
    // 1 → -16、2 → +1）。
    check_quadrants(
        0xcc81_400a,
        0xcc82_400a,
        0xcc81_5fff,
        0xcc82_5fff,
        &|_| {},
        &|_| {},
    );
    // bb,>=,n r3,0,±4（pos0 は語の最上位ビット＝LSB31）。
    // `>=`: ビットが 0 で成立。
    check_quadrants(
        0xc403_c00a,
        0xc403_c00a,
        0xc403_dfff,
        0xc403_dfff,
        &|e| set_gpr(e, 3, 0),
        &|e| set_gpr(e, 3, 0x8000_0000),
    );
    // bb,<,n r3,0,±4（`<`: ビットが 1 で成立）。
    check_quadrants(
        0xc403_400a,
        0xc403_400a,
        0xc403_5fff,
        0xc403_5fff,
        &|e| set_gpr(e, 3, 0x8000_0000),
        &|e| set_gpr(e, 3, 0),
    );
}

#[test]
fn exec_branch_link_privilege_and_n() {
    // bl 8,r5: GR[5] ← IAOQ_Back + 4（= pc+8）、分岐先 pc+8+8。
    // Ref: SPEC-PARISC-11 §5-62/§B.
    let mut env = env();
    set_q(&mut env, 0x1000);
    step(&mut env, 0xe8a0_0010);
    assert_eq!(gpr(&mut env, 5), 0x1008);
    assert_eq!(iaoq_b(&mut env), 0x1010);

    // bv r3(r2): target = GR[b] + (GR[x]<<3)。GR[b] の下位2ビット
    // が現特権より大きければターゲットの特権を降格（下位2ビット
    // 継承）。小さいときは現特権を維持。
    // Ref: SPEC-PARISC-11 §5-66, SPEC-PARISC-20 §7-19.
    set_gpr(&mut env, 2, 0x2001);
    set_gpr(&mut env, 3, 2);
    step(&mut env, 0xe843_c000);
    assert_eq!(iaoq_b(&mut env), 0x2011); // 0x2010 | priv 1
    set_gpr(&mut env, 2, 0x2000);
    step(&mut env, 0xe843_c000);
    assert_eq!(iaoq_b(&mut env), 0x2010);

    // ble 0(sr0,r2)@f=0x2011: GR[31] = pc+8 = 0x2019、
    // target = GR[b]+0 = 0x3003（priv 3 へ降格）。
    set_gpr(&mut env, 2, 0x3003);
    step(&mut env, 0xe440_0000);
    assert_eq!(gpr(&mut env, 31), 0x2019);
    assert_eq!(iaoq_b(&mut env), 0x3003);

    // be 4(sr0,r2)@f=0x2010: リンクなし。target = GR[b] + 4、
    // GR[b] の下位2ビットは 0 で現特権 0 を維持 → 0x3004。
    set_gpr(&mut env, 2, 0x3000);
    step(&mut env, 0xe040_0008);
    assert_eq!(iaoq_b(&mut env), 0x3004);

    // bv,n 0(r2)@f=0x3003: ,n で遅延スロットを無効化。pc の
    // 下位2ビットは 3 なのでターゲットは priv 3 を維持する。
    set_gpr(&mut env, 2, 0x4000);
    step(&mut env, 0xe840_c002);
    step(&mut env, DSLOT);
    assert_eq!(gpr(&mut env, 6), 0);
    assert_eq!(iaoq_f(&mut env), 0x4003);
}

#[test]
fn exec_mtsp_mfsp_assemble3() {
    // mtsp/mfsp の s 桁は `sr ← assemble_3(s)` で復元される
    // （cat(s{2},s{0..1}): s の bit0 が SR 番号の bit2）。
    // Ref: SPEC-PARISC-20 付録E Table E-1, §7-93/§7-102,
    // SPEC-PARISC-11 §5-147/§5-150.
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 4, 0xdead_beef);
    // mtsp r4,sr2: sr2 の符号化 s = ((2&3)<<1)|(2>>2) = 4。
    // SR の格納は上位 32 ビット（PA 1.1 Level 1 モデル慣行）。
    step(&mut env, 0x0004_9820);
    assert_eq!(env.backend.get(sem::Sr(2).state()), 0xdead_beef_0000_0000);
    // mfsp sr2,r9 → r9 = 0xdead_beef。
    step(&mut env, 0x0000_84a9);
    assert_eq!(gpr(&mut env, 9), 0xdead_beef);
    // sr5 は符号化 3（assemble_3(3) = 5）。
    set_gpr(&mut env, 4, 0x1234_5678);
    step(&mut env, 0x0004_7820);
    assert_eq!(env.backend.get(sem::Sr(5).state()), 0x1234_5678_0000_0000);
    step(&mut env, 0x0000_64a9);
    assert_eq!(gpr(&mut env, 9), 0x1234_5678);
}

#[test]
fn exec_gate_in_delay_slot_traps() {
    // gate は遅延スロット（PSW.B）で illegal instruction trap。
    // Ref: SPEC-PARISC-11 §5-63/§GATE `if (PSW[B])
    // illegal_instruction_trap`, SPEC-PARISC-20 §B,GATE.
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 2, 0x2000);
    // bv 0(r2) で PSW.B を立てて遅延スロット状態にする。
    step(&mut env, 0xe840_c000);
    // gate +0,r0（0xe800_2000）を遅延スロットとして実行 → トラップ。
    let insn = dec(0xe800_2000).unwrap();
    assert_eq!(insn, Insn::Gate);
    let f = iaoq_f(&mut env);
    let r = sem::exec(&mut env.backend, insn, 0xe800_2000, f);
    let Err(InterpExit::Exception(e)) = r else {
        panic!("gate in delay slot should trap: {r:?}");
    };
    assert_eq!(e.kind, ExceptionKind::Trap);
    assert_eq!(e.code, sem::TRAP_ILL);
}

#[test]
fn exec_mtctl_mfctl_sar_widths() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // mtctl r4,%sar: SAR は 6 ビットレジスタ（GR[r]{26..31}）。
    // 0x1BD & 63 = 61 が入る（6 ビットを超える桁は捨てる）。
    // Ref: SPEC-PARISC-20 §MTCTL/§MFCTL.
    set_gpr(&mut env, 4, 0x1bd);
    step(&mut env, 0x0164_1840);
    // mfctl,w %sar,r5 は SAR 全 6 ビット（61）、mfctl %sar,r6 は
    // 下位 5 ビット（61 & 31 = 29）。
    step(&mut env, 0x0160_48a5);
    assert_eq!(gpr(&mut env, 5), 61);
    step(&mut env, 0x0160_08a6);
    assert_eq!(gpr(&mut env, 6), 29);
    // 6 ビット保持は pos > 31 が見える消費側で観測できる:
    // extrd,u r5,sar(len=8),r6 は pos = sar&63 = 61 で LSB の
    // bits2-9 を取る（5 ビットに潰れていれば pos=29 で別値
    // 0xd1 になる）。
    set_gpr(&mut env, 5, 0x1122_3344_5566_7788);
    step(&mut env, 0xd0a6_1218);
    assert_eq!(gpr(&mut env, 6), 0xe2);
    // mtsarcm r4: ~GR[r]{26..31}。r4=2 → ~2 & 63 = 61。
    // Ref: SPEC-PARISC-20 §MTSARCM.
    set_gpr(&mut env, 4, 2);
    step(&mut env, 0x0164_18c0);
    step(&mut env, 0x0160_48a5); // mfctl,w %sar,r5
    assert_eq!(gpr(&mut env, 5), 61);
    // mfctl のユーザ不可読レジスタ（cr0）は特権操作トラップ。
    let insn = dec(0x0000_08a5).unwrap();
    assert_eq!(insn, Insn::Mfctl);
    let f = iaoq_f(&mut env);
    let r = sem::exec(&mut env.backend, insn, 0x0000_08a5, f);
    let Err(InterpExit::Exception(e)) = r else {
        panic!("mfctl %cr0 should trap: {r:?}");
    };
    assert_eq!(e.kind, ExceptionKind::Trap);
    assert_eq!(e.code, sem::TRAP_PRIV);
}

// mtsm は PSW システムマスクへの移動で最上位特権のみ。ユーザ
// モデルでは privileged operation trap になる（#6 対応）。
#[test]
fn exec_mtsm_traps_as_privileged() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // mtsm r4（形式 000000 00000 r 000 11000011 00000 → 0x0004_1860）。
    let insn = dec(0x0004_1860).unwrap();
    assert_eq!(insn, Insn::Mtsm);
    let f = iaoq_f(&mut env);
    let r = sem::exec(&mut env.backend, insn, 0x0004_1860, f);
    let Err(InterpExit::Exception(e)) = r else {
        panic!("mtsm should trap: {r:?}");
    };
    assert_eq!(e.kind, ExceptionKind::Trap);
    assert_eq!(e.code, sem::TRAP_PRIV);
}

#[test]
fn exec_probe_read_write() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::R).unwrap();
    // prober (r6),r3,r9: RW ページは読み可 → 1。
    // r3 の下位 2 ビットは検査対象特権だがフラットモデルでは結果に
    // 影響しない。
    set_gpr(&mut env, 6, 0x2000);
    set_gpr(&mut env, 3, 0xffff_fffd);
    step(&mut env, 0x04c3_1189);
    assert_eq!(gpr(&mut env, 9), 1);
    // probew (r6),r3,r9: 同じページは書き可 → 1。
    step(&mut env, 0x04c3_11c9);
    assert_eq!(gpr(&mut env, 9), 1);
    // R-only ページ: prober → 1、probew → 0。
    set_gpr(&mut env, 6, 0x4000);
    step(&mut env, 0x04c3_1189);
    assert_eq!(gpr(&mut env, 9), 1);
    set_gpr(&mut env, 9, 0xdead);
    step(&mut env, 0x04c3_11c9);
    assert_eq!(gpr(&mut env, 9), 0);
    // 未写像: prober/probew とも 0（spec ではハンドラが GR[t]←0
    // に畳むのと同じ観測結果）。
    set_gpr(&mut env, 6, 0x8000);
    set_gpr(&mut env, 9, 0xdead);
    step(&mut env, 0x04c3_1189);
    assert_eq!(gpr(&mut env, 9), 0);
    step(&mut env, 0x04c3_11c9);
    assert_eq!(gpr(&mut env, 9), 0);
    // proberi/probewi: bit13=1 で ri フィールドは 5 ビット即値
    // （その下位 2 ビットが検査対象特権）。番地は GR[b] のみ。
    set_gpr(&mut env, 6, 0x2000);
    step(&mut env, 0x04c3_3189); // proberi (r6),3,r9 → 1
    assert_eq!(gpr(&mut env, 9), 1);
    step(&mut env, 0x04c3_31c9); // probewi (r6),3,r9 → 1
    assert_eq!(gpr(&mut env, 9), 1);
    set_gpr(&mut env, 6, 0x4000);
    step(&mut env, 0x04c3_31c9); // probewi on R-only → 0
    assert_eq!(gpr(&mut env, 9), 0);
}

// break は break instruction trap を起こす。例外モデルは即値を
// 運ばないので種別 Break + code=0 で畳む。
// Ref: SPEC-PARISC-11 §BREAK, SPEC-PARISC-20 §7-18.
#[test]
fn exec_break_raises_break_trap() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // break 1,2（000000 i5 i13 ... 00000000 ... → 0x0022_0000）。
    let insn = dec(0x0022_0000).unwrap();
    assert_eq!(insn, Insn::Break);
    let f = iaoq_f(&mut env);
    let r = sem::exec(&mut env.backend, insn, 0x0022_0000, f);
    let Err(InterpExit::Exception(e)) = r else {
        panic!("break should trap: {r:?}");
    };
    assert_eq!(e.kind, ExceptionKind::Break);
    assert_eq!(e.code, 0);
}

// diag は実装依存の診断命令で priv != 0 では特権操作トラップ。
// ユーザ専用モデルでは常に TRAP_PRIV。
// Ref: SPEC-PARISC-11 §DIAG, SPEC-PARISC-20 §7-46.
#[test]
fn exec_diag_traps_as_privileged() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    let insn = dec(0x1400_0000).unwrap();
    assert_eq!(insn, Insn::Diag);
    let f = iaoq_f(&mut env);
    let r = sem::exec(&mut env.backend, insn, 0x1400_0000, f);
    let Err(InterpExit::Exception(e)) = r else {
        panic!("diag should trap: {r:?}");
    };
    assert_eq!(e.kind, ExceptionKind::Trap);
    assert_eq!(e.code, sem::TRAP_PRIV);
}
