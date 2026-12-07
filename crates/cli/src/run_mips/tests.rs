// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS 実行ループ・遅延スロット・ABI/ELF ロードの単体テストである。

use super::elf_run::abi_from_elf;
use super::exec::{get_u64, reg, set_reg};
use super::*;
use polyisa_guest_mips::sem::{self, Gpr};
use polyisa_mem::Perms;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::ExceptionKind;

/// OS なしの実行。テストが syscall を含まないときの簡便な起動。
fn run_bare(env: &mut BareEnv, entry: u64, model: MipsModel) -> MipsOutcome {
    let mut sys = polyisa_os_linux::mips::sys::Linux::o32(model.endian);
    run(env, entry, model, &mut sys)
}

fn env_at(base: u64) -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_mips::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(base), 2, rwx).unwrap();
    env
}

fn poke(env: &mut BareEnv, addr: u64, word: u32) {
    poke_endian(env, addr, word, Endian::Be);
}

fn poke_endian(env: &mut BareEnv, addr: u64, word: u32, endian: Endian) {
    let bytes = match endian {
        Endian::Be => word.to_be_bytes(),
        Endian::Le => word.to_le_bytes(),
    };
    env.backend.mem.write(VirtAddr(addr), &bytes).unwrap();
}

fn raw_word(env: &BareEnv, addr: u64) -> [u8; 4] {
    let mut buf = [0u8; 4];
    let acc = Access {
        endian: Endian::Be,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    };
    env.backend.mem.read(VirtAddr(addr), &mut buf, acc).unwrap();
    buf
}

fn mem_word(env: &BareEnv, addr: u64) -> u32 {
    let mut buf = [0u8; 4];
    let acc = Access {
        endian: Endian::Be,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    };
    env.backend.mem.read(VirtAddr(addr), &mut buf, acc).unwrap();
    u32::from_be_bytes(buf)
}

#[test]
fn dsll32_daddiu_materializes_int64_max() {
    // addiu $2,$0,-1 ; dsll32 $2,$2,31 ; daddiu $2,$2,-1 ; trap
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x2402_ffff);
    poke(&mut env, 0x1004, 0x0002_17fc);
    poke(&mut env, 0x1008, 0x6442_ffff);
    poke(&mut env, 0x100c, 0xffff_ffff);
    let _outcome = run_bare(&mut env, 0x1000, MipsModel::mips64r2());
    assert_eq!(get_u64(&mut env, Gpr(2).state().offset()), i64::MAX as u64);
}

#[test]
fn dmult_mflo_dsrl32_yields_debruijn_index() {
    // dmult $3,$4 ; mflo $3 ; dsrl32 $3,$3,26 ; trap
    // 2^37 * 0x22fdd563cc95386d mod 2^64 >> 58 = 36
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x0064_001c);
    poke(&mut env, 0x1004, 0x0000_1812);
    poke(&mut env, 0x1008, 0x0003_1ebe);
    poke(&mut env, 0x100c, 0xffff_ffff);
    set_reg(&mut env, 3, 1u64 << 37);
    set_reg(&mut env, 4, 0x22fd_d563_cc95_386d);
    let _outcome = run_bare(&mut env, 0x1000, MipsModel::mips64r2());
    assert_eq!(reg(&mut env, 3), 36);
}

#[test]
fn dsllv_nor_dsra32_unbin_mask() {
    // dsllv $3,$3,$19 ; nor $3,$0,$3 ; dsra32 $4,$3,0 ; trap
    // $3=1, $19=36 -> $3=~(1<<36), $4=0xffffffffffffffef
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x0263_1814);
    poke(&mut env, 0x1004, 0x0003_1827);
    poke(&mut env, 0x1008, 0x0003_203f);
    poke(&mut env, 0x100c, 0xffff_ffff);
    set_reg(&mut env, 3, 1);
    set_reg(&mut env, 19, 36);
    let _outcome = run_bare(&mut env, 0x1000, MipsModel::mips64r2());
    assert_eq!(reg(&mut env, 4), 0xffff_ffff_ffff_ffef);
}

#[test]
fn lw_loads_literal_word() {
    // lw $5, 0($31) ; trap ; $31=0x1800, mem[0x1800]=0xffe5b528
    let mut env = env_at(0x1000);
    poke_endian(&mut env, 0x1000, 0x8fe5_0000, Endian::Le);
    poke_endian(&mut env, 0x1004, 0xffff_ffff, Endian::Le);
    poke_endian(&mut env, 0x1800, 0xffe5_b528, Endian::Le);
    set_reg(&mut env, 31, 0x1800);
    let _o = run_bare(&mut env, 0x1000, MipsModel::mips32r2());
    assert_eq!(reg(&mut env, 5), 0xffe5_b528);
}
#[test]
fn pic_prologue_literal_sequence() {
    // 0x4001b0 相当の PIC プロローグ再現
    let mut env = env_at(0x400000);
    let words: [u32; 14] = [
        0x0411_0004,
        0x0000_f025,
        0xffe5_b528,
        0xffe5_d710,
        0xffa5_b370,
        0x8ffc_0000,
        0x03fc_e023,
        0x03a0_2025,
        0x8fe5_0008,
        0x00bc_2821,
        0x8ff9_0004,
        0x033c_c821,
        0x2401_fff8,
        0x03a1_e824,
    ];
    for (i, w) in words.iter().enumerate() {
        poke_endian(&mut env, 0x4001b0 + (i as u64) * 4, *w, Endian::Le);
    }
    set_reg(&mut env, 29, 0x7ffeffa0);
    let _o = run_bare(&mut env, 0x4001b0, MipsModel::mips32r2());
    assert_eq!(reg(&mut env, 28), 0x5a4c90);
    assert_eq!(reg(&mut env, 5), 0);
    assert_eq!(reg(&mut env, 25), 0x4023a0);
}
#[test]
fn be_sdl_sdr_ldl_ldr_roundtrip() {
    // BE: 0x1803 に sdl/sdr で 8 バイト書き、ld で読み戻す。
    // sdl $3,3($4) ; sdr $3,10($4) → mem[0x1803..0x180b] = rt
    let mut env = env_at(0x1000);
    // sdl rt=3, rs=4, imm=3: (0x2c<<26)|4<<21|3<<16|3
    poke(&mut env, 0x1000, 0xb083_0003);
    // sdr rt=3, rs=4, imm=10: (0x2d<<26)|4<<21|3<<16|10
    poke(&mut env, 0x1004, 0xb483_000a);
    // ldl $5,3($4): 0x6885_0003
    poke(&mut env, 0x1008, 0x6885_0003);
    // ldr $5,10($4): 0x6c85_000a
    poke(&mut env, 0x100c, 0x6c85_000a);
    poke(&mut env, 0x1010, 0xffff_ffff);
    set_reg(&mut env, 3, 0x0123_4567_89ab_cdef);
    set_reg(&mut env, 4, 0x1800);
    set_reg(&mut env, 5, 0xffff_ffff_ffff_ffff);
    let _o = run_bare(&mut env, 0x1000, MipsModel::mips64r2());
    let mut buf = [0u8; 8];
    let acc = Access {
        endian: Endian::Be,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    };
    env.backend
        .mem
        .read(VirtAddr(0x1803), &mut buf, acc)
        .unwrap();
    assert_eq!(buf, [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    assert_eq!(reg(&mut env, 5), 0x0123_4567_89ab_cdef);
}
#[test]
fn taken_branch_runs_slot_store_then_target() {
    // 0x1000 beq r1, r2, +2
    // 0x1004 sw  r3, 0(r4)     遅延スロット。分岐先では実行しない。
    // 0x1008 addiu r5, zero, 1  成立時は飛ばす。
    // 0x100C addiu r6, zero, 2  飛び先。
    // 0x1010 未定義で停止。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x1022_0002);
    poke(&mut env, 0x1004, 0xac83_0000);
    poke(&mut env, 0x1008, 0x2405_0001);
    poke(&mut env, 0x100c, 0x2406_0002);
    poke(&mut env, 0x1010, 0xffff_ffff);
    set_reg(&mut env, 1, 5);
    set_reg(&mut env, 2, 5);
    set_reg(&mut env, 3, 0x99);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert_eq!(
        outcome,
        MipsOutcome::Unimplemented {
            pc: 0x1010,
            word: 0xffff_ffff,
        }
    );
    assert_eq!(mem_word(&env, 0x1800), 0x99);
    assert_eq!(reg(&mut env, 5), 0);
    assert_eq!(reg(&mut env, 6), 2);
    assert_eq!(get_u64(&mut env, sem::pc_ref().offset()), 0x1010);
}

#[test]
fn untaken_branch_still_runs_slot_then_falls_through() {
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x1022_0002);
    poke(&mut env, 0x1004, 0xac83_0000);
    poke(&mut env, 0x1008, 0x2405_0001);
    poke(&mut env, 0x100c, 0x2406_0002);
    poke(&mut env, 0x1010, 0xffff_ffff);
    set_reg(&mut env, 1, 5);
    set_reg(&mut env, 2, 6);
    set_reg(&mut env, 3, 0x99);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert!(matches!(
        outcome,
        MipsOutcome::Unimplemented { pc: 0x1010, .. }
    ));
    assert_eq!(mem_word(&env, 0x1800), 0x99);
    assert_eq!(reg(&mut env, 5), 1);
    assert_eq!(reg(&mut env, 6), 2);
}

#[test]
fn misaligned_load_in_slot_reports_delay_slot() {
    // スロットの lw が非整列。分岐先は実行しない。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x1022_0002);
    poke(&mut env, 0x1004, 0x8c83_0001);
    poke(&mut env, 0x1008, 0x2405_0001);
    set_reg(&mut env, 1, 1);
    set_reg(&mut env, 2, 1);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    match outcome {
        MipsOutcome::Exception(exception) => {
            assert!(exception.in_delay_slot);
            assert_eq!(exception.kind, ExceptionKind::Align);
            assert_eq!(exception.addr, Some(0x1801));
        }
        other => panic!("expected exception, got {other:?}"),
    }
    assert_eq!(reg(&mut env, 5), 0);
}

#[test]
fn jal_links_pc_plus_8_and_runs_the_slot() {
    // 0x1000 jal 0x100C。リンクはスロットの次。
    // 0x1004 addiu r2, zero, 1
    // 0x1008 addiu r3, zero, 7  実行しない。
    // 0x100C 未定義で停止。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x0c00_0403);
    poke(&mut env, 0x1004, 0x2402_0001);
    poke(&mut env, 0x1008, 0x2403_0007);
    poke(&mut env, 0x100c, 0xffff_ffff);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert_eq!(
        outcome,
        MipsOutcome::Unimplemented {
            pc: 0x100c,
            word: 0xffff_ffff,
        }
    );
    assert_eq!(reg(&mut env, 31), 0x1008);
    assert_eq!(reg(&mut env, 2), 1);
    assert_eq!(reg(&mut env, 3), 0);
}

fn be(mut model: MipsModel) -> MipsModel {
    model.endian = Endian::Be;
    model
}

#[test]
fn r3000_load_is_invisible_to_the_next_instruction() {
    // 0x1000 lw r1, 0(r4)     メモリは 0x42。r1 の旧値は 7。
    // 0x1004 addiu r2, r1, 1  遅延スロット。R3000 は 7 を読む。
    // 0x1008 addiu r3, r1, 1  ここでは 0x42 が見える。
    let (r1, r2, r3) = load_then_use(MipsModel::mips1_be());
    assert_eq!(r1, 0x42);
    assert_eq!(r2, 8);
    assert_eq!(r3, 0x43);
    let (r1, r2, r3) = load_then_use(be(MipsModel::mips32r2()));
    assert_eq!(r1, 0x42);
    assert_eq!(r2, 0x43);
    assert_eq!(r3, 0x43);
}

#[test]
fn r3000_discards_a_load_when_the_slot_writes_the_same_reg() {
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x8c81_0000);
    poke(&mut env, 0x1004, 0x2421_0001);
    poke(&mut env, 0x1008, 0x2422_0000);
    poke(&mut env, 0x100c, 0xffff_ffff);
    poke(&mut env, 0x1800, 0x42);
    set_reg(&mut env, 1, 7);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert!(matches!(
        outcome,
        MipsOutcome::Unimplemented { pc: 0x100c, .. }
    ));
    assert_eq!(reg(&mut env, 1), 8);
    assert_eq!(reg(&mut env, 2), 8);
}

#[test]
fn r3000_branch_slot_sees_a_load_from_before_the_branch() {
    // lw の遅延スロットが beq。beq は r1 を書かないので、beq のスロットはロード値を読む。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x8c81_0000);
    poke(&mut env, 0x1004, 0x1000_0001);
    poke(&mut env, 0x1008, 0x2422_0001);
    poke(&mut env, 0x100c, 0x2423_0001);
    poke(&mut env, 0x1010, 0xffff_ffff);
    poke(&mut env, 0x1800, 0x42);
    set_reg(&mut env, 1, 7);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert!(matches!(
        outcome,
        MipsOutcome::Unimplemented { pc: 0x1010, .. }
    ));
    assert_eq!(reg(&mut env, 2), 0x43);
    assert_eq!(reg(&mut env, 3), 0x43);
}

#[test]
fn r6_compact_branch_sees_the_loaded_value() {
    // 0x1000 lw r1, 0(r4)          メモリは 0。r1 の旧値は 1。
    // 0x1004 beqzalc r1, +4        ロード値 0 を見て分岐する。
    // 0x1008 addiu r2, zero, 1     不成立のときだけ実行する。
    // 0x1018 addiu r3, zero, 2     飛び先。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x8c81_0000);
    poke(&mut env, 0x1004, 0x2001_0004);
    poke(&mut env, 0x1008, 0x2402_0001);
    poke(&mut env, 0x1018, 0x2403_0002);
    poke(&mut env, 0x101c, 0xffff_ffff);
    poke(&mut env, 0x1800, 0);
    set_reg(&mut env, 1, 1);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, be(MipsModel::r6()));
    assert_eq!(
        outcome,
        MipsOutcome::Unimplemented {
            pc: 0x101c,
            word: 0xffff_ffff,
        }
    );
    assert_eq!(reg(&mut env, 1), 0);
    assert_eq!(reg(&mut env, 2), 0);
    assert_eq!(reg(&mut env, 3), 2);
    assert_eq!(reg(&mut env, 31), 0x1008);
    assert!(!MipsModel::mips32r2().load_delay);
    assert!(!MipsModel::r6().load_delay);
    assert!(MipsModel::mips1_be().load_delay);
}

#[test]
fn untaken_beqzalc_advances_to_the_next_instruction() {
    // 0x1000 addiu r1, zero, 1
    // 0x1004 beqzalc r1, +4     r1 は 0 ではない。
    // 0x1008 addiu r2, zero, 9  これを実行して止まる。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x2401_0001);
    poke(&mut env, 0x1004, 0x2001_0004);
    poke(&mut env, 0x1008, 0x2402_0009);
    poke(&mut env, 0x100c, 0xffff_ffff);
    let outcome = run_bare(&mut env, 0x1000, be(MipsModel::r6()));
    assert_eq!(
        outcome,
        MipsOutcome::Unimplemented {
            pc: 0x100c,
            word: 0xffff_ffff,
        }
    );
    assert_eq!(reg(&mut env, 2), 9);
    assert_eq!(reg(&mut env, 31), 0x1008);
}

#[test]
fn the_same_bytes_decode_differently_by_endian() {
    // バイト列 24 02 00 01。BE は addiu r2, zero, 1。LE は beq。
    let mut be_env = env_at(0x1000);
    poke(&mut be_env, 0x1000, 0x2402_0001);
    poke(&mut be_env, 0x1004, 0xffff_ffff);
    let be = run_bare(&mut be_env, 0x1000, MipsModel::mips1_be());
    assert!(matches!(be, MipsOutcome::Unimplemented { pc: 0x1004, .. }));
    assert_eq!(reg(&mut be_env, 2), 1);

    let mut le_env = env_at(0x1000);
    poke(&mut le_env, 0x1000, 0x2402_0001);
    poke(&mut le_env, 0x1004, 0xffff_ffff);
    let le = run_bare(&mut le_env, 0x1000, MipsModel::mips1_le());
    assert!(matches!(le, MipsOutcome::Unimplemented { pc: 0x1004, .. }));
    assert_eq!(reg(&mut le_env, 2), 0);
}

#[test]
fn lw_sw_roundtrip_follows_the_model_endian() {
    for model in [
        MipsModel::mips1_be(),
        MipsModel::mips1_le(),
        MipsModel::mips32r2(),
    ] {
        let mut env = env_at(0x1000);
        poke_endian(&mut env, 0x1000, 0xac82_0000, model.endian);
        poke_endian(&mut env, 0x1004, 0x8c83_0000, model.endian);
        poke_endian(&mut env, 0x1008, 0x0000_0000, model.endian);
        poke_endian(&mut env, 0x100c, 0xffff_ffff, model.endian);
        set_reg(&mut env, 2, 0x1122_3344);
        set_reg(&mut env, 4, 0x1800);
        let outcome = run_bare(&mut env, 0x1000, model);
        assert!(
            matches!(outcome, MipsOutcome::Unimplemented { pc: 0x100c, .. }),
            "{outcome:?} endian={:?}",
            model.endian
        );
        assert_eq!(reg(&mut env, 3), 0x1122_3344);
        let bytes = raw_word(&env, 0x1800);
        let expect = match model.endian {
            Endian::Be => [0x11, 0x22, 0x33, 0x44],
            Endian::Le => [0x44, 0x33, 0x22, 0x11],
        };
        assert_eq!(bytes, expect);
    }
}

fn load_then_use(model: MipsModel) -> (u64, u64, u64) {
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x8c81_0000);
    poke(&mut env, 0x1004, 0x2422_0001);
    poke(&mut env, 0x1008, 0x2423_0001);
    poke(&mut env, 0x100c, 0xffff_ffff);
    poke(&mut env, 0x1800, 0x42);
    set_reg(&mut env, 1, 7);
    set_reg(&mut env, 4, 0x1800);
    let outcome = run_bare(&mut env, 0x1000, model);
    assert!(matches!(
        outcome,
        MipsOutcome::Unimplemented { pc: 0x100c, .. }
    ));
    (reg(&mut env, 1), reg(&mut env, 2), reg(&mut env, 3))
}

fn write_then(exit: bool) -> (MipsOutcome, polyisa_os_linux::mips::sys::MipsIo) {
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x3405_1800);
    poke(&mut env, 0x1004, 0x2404_0001);
    poke(&mut env, 0x1008, 0x2406_0001);
    poke(&mut env, 0x100c, 0x2402_0fa4);
    poke(&mut env, 0x1010, 0x0000_000c);
    if exit {
        poke(&mut env, 0x1014, 0x90a4_0000);
        poke(&mut env, 0x1018, 0x0000_0000);
        poke(&mut env, 0x101c, 0x2402_0fa1);
        poke(&mut env, 0x1020, 0x0000_000c);
    } else {
        poke(&mut env, 0x1014, 0xffff_ffff);
    }
    env.backend.mem.write(VirtAddr(0x1800), &[7]).unwrap();
    let mut sys = polyisa_os_linux::mips::sys::Linux::o32(Endian::Be);
    let outcome = run(&mut env, 0x1000, MipsModel::mips1_be(), &mut sys);
    let io = std::mem::take(&mut sys.io);
    if !exit {
        assert_eq!(reg(&mut env, 2), 1);
        assert_eq!(reg(&mut env, 7), 0);
    }
    (outcome, io)
}

#[test]
fn o32_write_sets_success_flag_and_exit_uses_that_byte() {
    let (stopped, io) = write_then(false);
    assert!(matches!(
        stopped,
        MipsOutcome::Unimplemented { pc: 0x1014, .. }
    ));
    assert_eq!(io.stdout, [7]);
    let (exited, io) = write_then(true);
    assert_eq!(exited, MipsOutcome::Exit(7));
    assert_eq!(io.stdout, [7]);
}

#[test]
fn o32_unknown_number_returns_enosys_and_continues() {
    // 未実装の番号は ENOSYS（a3=1）を返して実行を続ける。
    // 設計: `docs/architecture/os-layer.md` の「未実装のシステムコール」。
    let mut env = env_at(0x1000);
    poke(&mut env, 0x1000, 0x2402_0063);
    poke(&mut env, 0x1004, 0x0000_000c);
    poke(&mut env, 0x1008, 0x2402_0fa1);
    poke(&mut env, 0x100c, 0x2404_0005);
    poke(&mut env, 0x1010, 0x0000_000c);
    let mut sys = polyisa_os_linux::mips::sys::Linux::o32(Endian::Be);
    let outcome = run(&mut env, 0x1000, MipsModel::mips1_be(), &mut sys);
    assert_eq!(outcome, MipsOutcome::Exit(5));
    // ENOSYS の失敗で立った a3=1 が残る。
    assert_eq!(reg(&mut env, 7), 1);
}

#[test]
fn elf_mips_be_exits() {
    let code = [0x2402_0fa1u32, 0x2404_0003, 0x0000_000c];
    let mut file = vec![0u8; 84];
    file[0..4].copy_from_slice(&polyisa_loader::elf::MAGIC);
    file[4] = polyisa_loader::elf::CLASS_32;
    file[5] = polyisa_loader::elf::DATA_BE;
    file[6] = 1;
    let be32 = |file: &mut [u8], off: usize, v: u32| {
        file[off..off + 4].copy_from_slice(&v.to_be_bytes());
    };
    let be16 = |file: &mut [u8], off: usize, v: u16| {
        file[off..off + 2].copy_from_slice(&v.to_be_bytes());
    };
    be16(&mut file, 16, 2);
    be16(&mut file, 18, 8);
    be32(&mut file, 20, 1);
    be32(&mut file, 24, 0x1000);
    be32(&mut file, 28, 52);
    be16(&mut file, 40, 52);
    be16(&mut file, 42, 32);
    be16(&mut file, 44, 1);
    be32(&mut file, 52, 1);
    be32(&mut file, 56, 84);
    be32(&mut file, 60, 0x1000);
    be32(&mut file, 68, 12);
    be32(&mut file, 72, 12);
    be32(&mut file, 76, 7);
    be32(&mut file, 80, 0x1000);
    for word in code {
        file.extend(word.to_be_bytes());
    }
    let path = std::env::temp_dir().join("polyisa-mips-exit.elf");
    std::fs::write(&path, &file).unwrap();
    let code = run_elf_mips(path.to_str().unwrap(), &[]).unwrap();
    assert_eq!(code, 3);
}

fn elf_be(flags: u32, code: &[u32], memsz: u32) -> std::path::PathBuf {
    let mut file = vec![0u8; 84 + code.len() * 4];
    file[0..4].copy_from_slice(&polyisa_loader::elf::MAGIC);
    file[4] = polyisa_loader::elf::CLASS_32;
    file[5] = polyisa_loader::elf::DATA_BE;
    file[6] = 1;
    let be32 = |file: &mut [u8], off: usize, v: u32| {
        file[off..off + 4].copy_from_slice(&v.to_be_bytes());
    };
    let be16 = |file: &mut [u8], off: usize, v: u16| {
        file[off..off + 2].copy_from_slice(&v.to_be_bytes());
    };
    be16(&mut file, 16, 2);
    be16(&mut file, 18, 8);
    be32(&mut file, 20, 1);
    be32(&mut file, 24, 0x1000);
    be32(&mut file, 28, 52);
    be32(&mut file, 36, flags);
    be16(&mut file, 40, 52);
    be16(&mut file, 42, 32);
    be16(&mut file, 44, 1);
    be32(&mut file, 52, 1);
    be32(&mut file, 56, 84);
    be32(&mut file, 60, 0x1000);
    be32(&mut file, 68, (code.len() * 4) as u32);
    be32(&mut file, 72, memsz);
    be32(&mut file, 76, 7);
    be32(&mut file, 80, 0x1000);
    for (i, word) in code.iter().enumerate() {
        be32(&mut file, 84 + i * 4, *word);
    }
    let path = std::env::temp_dir().join(format!("polyisa-mips-{flags:x}.elf"));
    std::fs::write(&path, &file).unwrap();
    path
}

#[test]
fn elf_flags_pick_load_delay() {
    // lw の直後にそのレジスタを足す。Release 2 はロード値 0x42。
    let code = [
        0x3404_1100u32,
        0x2401_0007,
        0x2403_0042,
        0xac83_0000,
        0x8c81_0000,
        0x2428_0001,
        0x0100_2021,
        0x2402_0fa1,
        0x0000_000c,
    ];
    // flags=0 の実バイナリはロード・インタロック前提なので r2 モデルで受理する。
    // 真の R3000 ロード遅延は r3000_model_keeps_load_delay で確かめる。
    let flags0 = elf_be(0, &code, 0x200);
    assert_eq!(run_elf_mips(flags0.to_str().unwrap(), &[]).unwrap(), 0x43);
    let r2 = elf_be(0x7000_0000, &code, 0x200);
    assert_eq!(run_elf_mips(r2.to_str().unwrap(), &[]).unwrap(), 0x43);
    // MIPS32 (0x5) と MIPS II (0x1) は r2 モデルで代用して受理する。
    // addiu $a0,$0,0x42; addiu $v0,$0,4001; syscall → exit(0x42)。
    let mips32 = elf_be(0x5000_0000, &[0x2404_0042, 0x2402_0fa1, 0x0000_000c], 12);
    assert_eq!(run_elf_mips(mips32.to_str().unwrap(), &[]).unwrap(), 0x42);
    let mips2 = elf_be(0x1000_0000, &[0x2404_0042, 0x2402_0fa1, 0x0000_000c], 12);
    assert_eq!(run_elf_mips(mips2.to_str().unwrap(), &[]).unwrap(), 0x42);
}

#[test]
fn r3000_model_keeps_load_delay() {
    // elf_flags_pick_load_delay と同じコード。R3000 モデルでは
    // lw の結果が1命令遅れて見え、旧値 7 + 1 = 8 で抜ける。
    let code: [u32; 9] = [
        0x3404_1100,
        0x2401_0007,
        0x2403_0042,
        0xac83_0000,
        0x8c81_0000,
        0x2428_0001,
        0x0100_2021,
        0x2402_0fa1,
        0x0000_000c,
    ];
    let mut env = env_at(0x1000);
    for (i, w) in code.iter().enumerate() {
        poke(&mut env, 0x1000 + i as u64 * 4, *w);
    }
    let outcome = run_bare(&mut env, 0x1000, MipsModel::mips1_be());
    assert!(matches!(outcome, MipsOutcome::Exit(8)));
}

#[test]
fn elf_class_and_flags_pick_abi() {
    use polyisa_os_linux::mips::sys::Abi;
    // ELFCLASS64 → n64、ELFCLASS32 + EF_MIPS_ABI2 → n32、それ以外 → o32。
    assert!(matches!(abi_from_elf(true, 0x8000_0000).unwrap(), Abi::N64));
    assert!(matches!(
        abi_from_elf(false, 0x8000_0020).unwrap(),
        Abi::N32
    ));
    assert!(matches!(
        abi_from_elf(false, 0x7000_1000).unwrap(),
        Abi::O32
    ));
    // o64/eabi は未対応として落とす。
    assert!(abi_from_elf(false, 0x7000_2000).is_err());
    assert!(abi_from_elf(false, 0x7000_3000).is_err());
}
