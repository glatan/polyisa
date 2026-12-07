// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! APX 拡張命令および例外条件の実行テストである（REX2・EVEX・CFCMOV・PUSH2／POP2）。

use super::harness::{ExcProbe, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run64_apx() {
    // APX（B4a）: REX2 拡張 GPR・EVEX map4 の NDD/NF・PUSH2/POP2。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 3, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0003);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &42u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        // REX2 で r21 をアドレスに使う。
        0x48, 0xB8, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2001
        0xD5, 0x18, 0xF7, 0xD5, // notq %r21 → r21 = -1
        0xD5, 0x18, 0x01, 0xC5, // addq %rax,%r21 → r21 = 0x2000
        0x48, 0x31, 0xC0, // xor rax,rax
        0xD5, 0x18, 0x03, 0x45, 0x00, // addq (%r21),%rax → rax = 42
        // NDD: r25=1、r26=2 → sub r24 = r25 - r26 = -1。
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25
        0xD5, 0x19, 0xF7, 0xD9, // negq %r25 → 1
        0xD5, 0x19, 0xF7, 0xD2, // notq %r26
        0xD5, 0x19, 0xF7, 0xDA, // negq %r26 → 1
        0xD5, 0x19, 0xFF, 0xC2, // incq %r26 → 2
        0x62, 0x4C, 0x3C, 0x10, 0x29, 0xD1, // sub r24,r25,r26（NDD）
        // NF: xor で ZF=1 → sub.nf でも旗は不変のはず。
        0x31, 0xC0, // xor eax,eax → ZF=1
        0x62, 0x4C, 0x3C, 0x14, 0x29, 0xD1, // sub.nf r24,r25,r26
        0x9C, // pushf
        0x59, // pop rcx → 旗の退避
        // CCMPF（常に偽）は比較せず dfv=ZF を立てる。
        0x62, 0x4C, 0x14, 0x0B, 0x39, 0xD1, // ccmpf {dfv=zf} r25,r26
        0x9C, // pushf
        0x5A, // pop rdx
        // CCMPT（常に真）は r25-r26（1-2）を普通に比較する。
        0x62, 0x4C, 0x14, 0x0A, 0x39, 0xD1, // ccmpt {dfv=zf} r25,r26
        0x9C, // pushf
        0x5B, // pop rbx
        // CTESTF（常に偽）は dfv=CF、CTESTT（常に真）は 1&2=0 の TEST。
        0x62, 0x4C, 0x0C, 0x0B, 0xF7, 0xC1, 0x02, 0x00, 0x00, 0x00, // ctestf {dfv=cf} r25,2
        0x9C, // pushf
        0x41, 0x58, // pop r8
        0x62, 0x4C, 0x0C, 0x0A, 0xF7, 0xC1, 0x02, 0x00, 0x00, 0x00, // ctestt {dfv=cf} r25,2
        0x9C, // pushf
        0x41, 0x59, // pop r9
        // SETZ.ZU: r25=1 を not して -2 にし、ZF=1 で setz すると
        // ZU 形は 1、ND=0 形は上位を残して -255 になる。
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25 → -2
        0x31, 0xC0, // xor eax,eax → ZF=1
        0x62, 0x4C, 0x7F, 0x18, 0x44, 0xD1, // setz.zu %r25
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25 → -2
        0x62, 0x4C, 0x7F, 0x08, 0x44, 0xD1, // setz %r25（上位保持）
        // PUSH2/POP2 往復。
        0x49, 0xBC, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs r12,0x1111
        0x49, 0xBD, 0x22, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs r13,0x2222
        0x62, 0xD4, 0x1C, 0x18, 0xFF, 0xF5, // push2 %r13,%r12
        0x49, 0xBC, 0, 0, 0, 0, 0, 0, 0, 0, // movabs r12,0
        0x49, 0xBD, 0, 0, 0, 0, 0, 0, 0, 0, // movabs r13,0
        0x62, 0x54, 0x14, 0x18, 0x8F, 0xC4, // pop2 %r12,%r13（push の逆順）
        // PUSH2P/POP2P 往復（役割交換）。
        0x62, 0xD4, 0x9C, 0x18, 0xFF, 0xF5, // push2p %r13,%r12
        0x49, 0xBC, 0, 0, 0, 0, 0, 0, 0, 0, // movabs r12,0
        0x49, 0xBD, 0, 0, 0, 0, 0, 0, 0, 0, // movabs r13,0
        0x62, 0x54, 0x94, 0x18, 0x8F, 0xC4, // pop2p %r12,%r13（push の逆順）
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    // r24 は -1（1-2）。r21 は 0x2000。r12/r13 は pop2/pop2p で復元。
    assert_eq!(env.backend.get(Gpr(24).state()), 0xFFFF_FFFF, "ndd sub");
    assert_eq!(env.backend.get(Gpr(21).state()), 0x2000, "rex2 base");
    assert_eq!(env.backend.get(Gpr(12).state()), 0x1111, "pop2p vvvv");
    assert_eq!(env.backend.get(Gpr(13).state()), 0x2222, "pop2p rm");
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2800, "rsp 復元");
    // NF: pushf で取った旗の ZF（bit6）が立っている。
    let fl: u32 = env.backend.get(Gpr(1).state());
    assert_ne!(fl & 0x40, 0, "nf は旗を保持");
    // CCMPF は dfv の ZF を立て、CCMPT は 1-2 の SF/CF を立てて ZF を下ろす。
    let ff: u32 = env.backend.get(Gpr(2).state());
    assert_ne!(ff & 0x40, 0, "ccmpf は dfv の zf");
    let ft: u32 = env.backend.get(Gpr(3).state());
    assert_ne!(ft & 0x80, 0, "ccmpt は sf");
    assert_ne!(ft & 0x1, 0, "ccmpt は cf");
    assert_eq!(ft & 0x40, 0, "ccmpt は zf を下ろす");
    // CTESTF は CF=1/ZF=0、CTESTT は 1&2=0 なので ZF=1/CF=0。
    let tf: u32 = env.backend.get(Gpr(8).state());
    assert_ne!(tf & 0x1, 0, "ctestf は dfv の cf");
    assert_eq!(tf & 0x40, 0, "ctestf は zf を下ろす");
    let tt: u32 = env.backend.get(Gpr(9).state());
    assert_ne!(tt & 0x40, 0, "ctestt は zf");
    assert_eq!(tt & 0x1, 0, "ctestt は cf を下ろす");
    // 1 回目の SETZ.ZU で 1、2 回目の ND=0 は -2 の下位だけを
    // 1 にするので -255（0xffffffffffffff01）になる。
    let x2 = core::mem::offset_of!(polyisa_guest_x86::CpuState, x2);
    let r25 = u64::from_le_bytes(
        env.backend.state[x2 + 9 * 8..x2 + 10 * 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(r25, 0xFFFF_FFFF_FFFF_FF01, "setcc zu/keep");
}

#[test]
fn run64_apx_cfcmov() {
    // CMOV/CFCMOV: NDD の選択、ND=0 のゼロ化、条件付きストア、
    // 偽条件でのメモリアクセス抑制を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0003);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1234_5678u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        // r25=1、r26=2。r25 を 0x2000 に作り直す。
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25
        0xD5, 0x19, 0xF7, 0xD9, // negq %r25 → 1
        0xD5, 0x19, 0xF7, 0xD2, // notq %r26
        0xD5, 0x19, 0xF7, 0xDA, // negq %r26 → 1
        0xD5, 0x19, 0xFF, 0xC2, // incq %r26 → 2
        0x48, 0xB8, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2001
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25 → -2
        0xD5, 0x19, 0x01, 0xC1, // addq %rax,%r25 → 0x1fff
        0xD5, 0x19, 0xFF, 0xC1, // incq %r25 → 0x2000
        // NDD CMOV（NF=0）。ZF=1 なら r/m、ZF=0 なら reg を選ぶ。
        0x45, 0x31, 0xD2, // xor r10d,r10d → ZF=1
        0x62, 0x4C, 0x3C, 0x10, 0x44, 0xD1, // cmovz r24,r26,r25 → 0x2000
        0x45, 0xFF, 0xC2, // inc r10d → ZF=0
        0x62, 0x4C, 0x3C, 0x10, 0x44, 0xD1, // cmovz r24,r26,r25 → 2
        // CFCMOV ND=0,NF=0。偽なら宛先 reg（r26）を 0 にする。
        0x62, 0x4C, 0x7C, 0x08, 0x44, 0xD1, // cfcmovz r26,r25 → r26=0
        // 条件付きストアのレジスタ形。偽なら r/m（r25）を 0 にする。
        0x62, 0x4C, 0x7C, 0x0C, 0x44, 0xD1, // cfcmovz r25,r26 → r25=0
        // r25 を 0x2000 へ戻し、真の CFCMOV ではメモリを読む。
        0xD5, 0x19, 0xF7, 0xD1, // notq %r25 → -1
        0xD5, 0x19, 0x01, 0xC1, // addq %rax,%r25 → 0x2000
        // r16=0 を指すメモリ形は、偽条件では読み書きともに抑止される。
        0x45, 0xFF, 0xC2, // inc r10d → ZF=0
        0x62, 0x4C, 0x3C, 0x14, 0x44, 0x00, // cfcmovz r24,r16,[r16]
        0x62, 0x4C, 0x7C, 0x08, 0x44, 0x00, // cfcmovz r16,[r16]
        0x62, 0x4C, 0x7C, 0x0C, 0x44, 0x00, // cfcmovz [r16],r16
        // 真のメモリ形は最後に実行し、NDD に読み値を残す。
        0x45, 0x31, 0xD2, // xor r10d,r10d → ZF=1
        0x62, 0x4C, 0x3C, 0x14, 0x44, 0x01, // cfcmovz r24,r16,[r25] → 0x12345678
        // 32 ビット形の CFCMOV は、偽条件かつ r/m がメモリのとき
        // reg ソースを全幅で返す。レジスタ直形と通常の NDD CMOV は
        // 32 ビット結果をゼロ拡張する（SDE 差分で確認した非対称）。
        0x48, 0xB8, 0x42, 0x6A, 0xFE, 0x19, 0x2D, 0x74, 0x73,
        0xE0, // movabs rax,0xe073742d19fe6a42
        0x45, 0xFF, 0xC2, // inc r10d → ZF=0
        0x62, 0xDC, 0x4C, 0x14, 0x44, 0xC1, // cfcmovz r22,rax,r25 → r22=zero-ext eax
        0x62, 0xF4, 0x3C, 0x14, 0x44, 0x04, 0x25, 0x00, 0x20, 0x00,
        0x00, // cfcmovz r24,rax,[0x2000] → r24=rax 全幅
        0x62, 0xDC, 0x44, 0x10, 0x44, 0xC1, // cmovz r23,rax,r25 → r23=zero-ext eax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    let x2dbg = core::mem::offset_of!(polyisa_guest_x86::CpuState, x2);
    eprintln!(
        "out={out:?} r25={:x}",
        u64::from_le_bytes(
            env.backend.state[x2dbg + 72..x2dbg + 80]
                .try_into()
                .unwrap()
        )
    );
    assert_eq!(out, Outcome::Exit(0));
    let x2 = core::mem::offset_of!(polyisa_guest_x86::CpuState, x2);
    let egpr = |i: usize| {
        u64::from_le_bytes(
            env.backend.state[x2 + i * 8..x2 + (i + 1) * 8]
                .try_into()
                .unwrap(),
        )
    };
    // r24/r23/r22 は末尾の width probe。r26/r25 は偽条件で 0 に
    // なった後、r25 だけ 0x2000 へ戻る。
    assert_eq!(
        egpr(8),
        0xE073_742D_19FE_6A42,
        "cfcmov memory false full-width"
    );
    assert_eq!(egpr(7), 0x19FE_6A42, "ndd cmov false zero-upper");
    assert_eq!(egpr(6), 0x19FE_6A42, "cfcmov register false zero-upper");
    assert_eq!(egpr(10), 0, "cfcmov false zero");
    assert_eq!(egpr(9), 0x2000, "r25 restored");
}

#[test]
fn run64_apx_xcr0_ud() {
    // XCR0[19]=0 では REX2/APX 形は #UD。ユーザーモードでは
    // 例外配送を持たない BareEnv 境界で Unimplemented になる。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(4).state(), 0x1800);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD5, 0x19, 0xF7, 0xD1])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        10,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert!(matches!(out, Outcome::Unimplemented { .. }));
}

fn run_apx_exc(prog: &[u8], rsp: u64) -> (Option<polyisa_sem::ExceptionKind>, u64) {
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), rsp as u32);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0003);
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExcProbe {
        kind: None,
        addr: None,
    };
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        50,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let rsp_after = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    (sys.kind, rsp_after)
}

#[test]
fn run64_apx_push2pop2_exceptions() {
    use polyisa_sem::ExceptionKind;
    // push2 %rsp,%r12 → B/V が RSP で #UD。RSP は変わらない。
    let (k, rsp) = run_apx_exc(&[0x62, 0xF4, 0x1C, 0x18, 0xFF, 0xF4], 0x2800);
    assert_eq!(k, Some(ExceptionKind::Undefined), "rsp 被演算子は #UD");
    assert_eq!(rsp, 0x2800, "rsp は不変");

    // push2 %r12,%rsp → V が RSP で #UD。
    let (k, _) = run_apx_exc(&[0x62, 0xD4, 0x5C, 0x18, 0xFF, 0xF4], 0x2800);
    assert_eq!(k, Some(ExceptionKind::Undefined), "v が rsp でも #UD");

    // pop2 %r12,%r12 → 同一レジスタで #UD。
    let (k, _) = run_apx_exc(&[0x62, 0xD4, 0x1C, 0x18, 0x8F, 0xC4], 0x2800);
    assert_eq!(k, Some(ExceptionKind::Undefined), "pop2 の重複は #UD");

    // push2 %r13,%r12 で rsp が 16 バイト非整列 → #GP。
    // スタックにも RSP にも変更がないことを確かめる。
    let (k, rsp) = run_apx_exc(&[0x62, 0xD4, 0x1C, 0x18, 0xFF, 0xF5], 0x2808);
    assert_eq!(k, Some(ExceptionKind::Protection), "非整列は #GP");
    assert_eq!(rsp, 0x2808, "rsp は不変");

    // 整列していれば正常に 2 語積まれる。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0003);
    env.backend.set(Gpr(12).state(), 0x1111);
    env.backend.set(Gpr(13).state(), 0x2222);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x62, 0xD4, 0x1C, 0x18, 0xFF, 0xF5])
        .unwrap();
    let mut sys = ExcProbe {
        kind: None,
        addr: None,
    };
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        1,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(sys.kind, None, "整列時は例外なし");
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x27F0,
        "rsp は 16 減る"
    );
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x27F0), &mut buf, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(buf[0..8].try_into().unwrap()),
        0x2222,
        "b64(rm) が低位"
    );
    assert_eq!(
        u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        0x1111,
        "v64(ndd) が高位"
    );
}
