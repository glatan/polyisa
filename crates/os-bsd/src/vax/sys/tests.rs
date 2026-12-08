// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 4.3BSD-Reno VAX の a.out 読み込みおよび chmk 境界の単体テストである。

use super::*;
use polyisa_engine::run::Outcome;
use polyisa_loader::aout;

/// テスト用の VAX a.out（OMAGIC: 32 バイトヘッダ直後が text）。
fn aout(text: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [u32::from(aout::OMAGIC), text.len() as u32, 0, 0, 0, 0, 0, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(text);
    b
}

/// Bsd と BareEnv を exec 済みの状態で返す。
fn boot(root: &str, bytes: &[u8], argv: &[String]) -> (Bsd, BareEnv, u32) {
    let mut sys = Bsd::new(root);
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_vax::CpuState>());
    polyisa_guest_vax::install_params(&mut env.backend, &polyisa_guest_vax::model_params("vax"));
    env.backend.addr_mask = 0xFFFF_FFFF;
    let entry = sys.load_exec(&mut env, bytes, argv).unwrap();
    env.pc = u64::from(entry);
    (sys, env, entry)
}

/// ZMAGIC 実バイナリの配置 —— テキスト @0、データは次の
/// 1024 境界、初期スタックが [argc][argv][0][envp][0] の形。
#[test]
fn load_zmagic_layout() {
    let root = "../../.testdata/bin-distro-bsd43reno";
    let bytes = std::fs::read(format!("{root}/bin/echo")).unwrap();
    let argv = vec!["/bin/echo".to_string(), "hello".to_string()];
    let (sys, env, entry) = boot(root, &bytes, &argv);
    // エントリはマスク語を飛ばした +2、CUR/PRV は user。
    assert_eq!(entry, 2);
    assert_eq!(
        sem::psl_get(&env.backend) & 0xf << psl::PRV_MOD,
        0xf << psl::PRV_MOD
    );
    // data は 1024 境界（echo: text=0x1c00 → data=0x1c00）。
    assert_eq!(sys.data_lo, 0x1c00);
    assert_eq!(sys.brk, 0x2400);
    // スタック: [argc=2][p0][p1][0][0] → 文字列。
    let sp = u64::from(sem::r_get(&env.backend, reg::SP as u8));
    assert_eq!(Bsd::r32(&env, sp), Some(2));
    let p0 = Bsd::r32(&env, sp + 4).unwrap();
    let p1 = Bsd::r32(&env, sp + 8).unwrap();
    assert_eq!(Bsd::r32(&env, sp + 12), Some(0));
    assert_eq!(Bsd::r32(&env, sp + 16), Some(0));
    let s0 = sys.read_cstr(&env, u64::from(p0)).unwrap();
    let s1 = sys.read_cstr(&env, u64::from(p1)).unwrap();
    assert_eq!(s0, "/bin/echo");
    assert_eq!(s1, "hello");
    // テキストの先頭は calls 用マスク（実行対象ではない）。
    let mut w = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0), &mut w, Access::DATA_LE)
        .unwrap();
    assert_eq!(u16::from_le_bytes(w), 0x0f00);
}

/// chmk の授受 —— sem が積んだコード語を [sp] から取って
/// sp を戻す、引数は ap+4 から、成功は C=0+r0、失敗は
/// C=1+r0=errno、exit は実行系の終了になる。
#[test]
fn chmk_boundary() {
    // プログラム（va 0）:
    //   00: 00 00                       calls マスク
    //   02: movl #$0x100, r12           AP を引数ブロックへ
    //   09: chmk $20                    getpid → r0=42, C=0
    //   0b: chmk $4                     write(1,0x140,4) → "TEST"
    //   0d: movl #$0x120, r12
    //   14: chmk $4                     write(99,...) → EBADF
    //   16: movl #$0x110, r12
    //   1d: chmk $1                     exit(7)
    let mut text = vec![
        0x00, 0x00, // mask
        0xd0, 0x8f, 0x00, 0x01, 0x00, 0x00, 0x5c, // movl #$0x100,r12
        0xbc, 0x14, // chmk $20
        0xbc, 0x04, // chmk $4
        0xd0, 0x8f, 0x20, 0x01, 0x00, 0x00, 0x5c, // movl #$0x120,r12
        0xbc, 0x04, // chmk $4
        0xd0, 0x8f, 0x10, 0x01, 0x00, 0x00, 0x5c, // movl #$0x110,r12
        0xbc, 0x01, // chmk $1
    ];
    text.resize(0x140, 0);
    for (v, off) in [(1u32, 0x104), (0x140, 0x108), (4, 0x10c)] {
        text[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    for (v, off) in [(99u32, 0x124), (0x140, 0x128), (4, 0x12c)] {
        text[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    text[0x114..0x118].copy_from_slice(&7u32.to_le_bytes());
    text.extend_from_slice(b"TEST");

    let bytes = aout(&text);
    let argv = vec!["/t".to_string()];
    let (mut sys, mut env, _e) = boot("", &bytes, &argv);
    let feats = polyisa_guest_vax::model_feats("vax");
    let sp0 = sem::r_get(&env.backend, reg::SP as u8);
    let step = |env: &mut BareEnv, sys: &mut Bsd| polyisa_guest_vax::run::step(env, sys, feats);
    let cc = |env: &BareEnv| sem::psl_get(&env.backend) & (1 << psl::C);

    step(&mut env, &mut sys).unwrap(); // movl
    // getpid: 成功 → r0=pid、C=0、コード語を sp から戻す。
    step(&mut env, &mut sys).unwrap();
    assert_eq!(sem::r_get(&env.backend, 0), sys.pid);
    assert_eq!(cc(&env), 0);
    assert_eq!(sem::r_get(&env.backend, reg::SP as u8), sp0);
    // write(1, 0x140, 4): 成功 → r0=4、stdout に "TEST"。
    step(&mut env, &mut sys).unwrap();
    assert_eq!(sem::r_get(&env.backend, 0), 4);
    assert_eq!(cc(&env), 0);
    assert_eq!(sys.io.stdout, b"TEST");
    step(&mut env, &mut sys).unwrap(); // movl
    // write(99, ...): EBADF → C=1、r0=errno。
    step(&mut env, &mut sys).unwrap();
    assert_eq!(sem::r_get(&env.backend, 0), errno::EBADF);
    assert_ne!(cc(&env), 0);
    step(&mut env, &mut sys).unwrap(); // movl
    // exit(7): 実行系の終了になる。
    match step(&mut env, &mut sys) {
        Err(Outcome::Exit(7)) => {}
        other => panic!("exit: {other:?}"),
    }
}
