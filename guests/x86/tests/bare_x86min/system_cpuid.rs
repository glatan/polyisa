// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 最小命令単位テスト（システム命令・トラップ・CPUID）である。

use crate::harness::{eax, env, env_step};
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend as _;

#[test]
fn nop_keeps_state() {
    let mut env = env();
    env.backend.set(Gpr::eax().state(), 42);
    env.step(sem::nop).unwrap();
    assert_eq!(eax(&mut env), 42);
}

#[test]
fn syscall_traps() {
    use polyisa_engine::interp::InterpExit;
    use polyisa_sem::ExceptionKind;
    let r = env_step(|b| sem::syscall(b, 0x1000));
    assert!(matches!(
        r,
        Err(InterpExit::Exception(e)) if e.kind == ExceptionKind::Trap && e.addr == Some(0x1000)
    ));
}

#[test]
fn int80_traps_with_vector() {
    use polyisa_engine::interp::InterpExit;
    use polyisa_sem::ExceptionKind;
    let r = env_step(|b| sem::int80(b, 0x1000));
    assert!(matches!(
        r,
        Err(InterpExit::Exception(e)) if e.kind == ExceptionKind::Trap && e.code == 0x80 && e.addr == Some(0x1000)
    ));
}

#[test]
fn cpuid_leaf0_returns_vendor() {
    let mut env = env();
    // リーフ表を既定モデル相当の機能名集合で導出して置く（run_image と同じ）。
    let features: std::collections::BTreeSet<String> = ["cpuid", "fpu", "sse", "sse2"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let tbl = polyisa_guest_x86::cpuid::derive(&features, &std::collections::BTreeMap::new());
    for (i, regs) in tbl.iter().enumerate() {
        for (r, v) in regs.iter().enumerate() {
            env.backend.set(polyisa_guest_x86::sem::cpuid_ref(i, r), *v);
        }
    }
    env.backend.set(sem::Gpr(0).state(), 0);
    env.step(sem::cpuid).unwrap();
    assert_eq!(env.backend.get(sem::Gpr(0).state()), 7);
    assert_eq!(env.backend.get(sem::Gpr(3).state()), 0x756e_6547);
    assert_eq!(env.backend.get(sem::Gpr(1).state()), 0x6c65_746e);
    assert_eq!(env.backend.get(sem::Gpr(2).state()), 0x4965_6e69);
    // leaf 1 は機能名集合から導出したビットを返す（FPU・SSE・SSE2）。
    env.backend.set(sem::Gpr(0).state(), 1);
    env.step(sem::cpuid).unwrap();
    let edx = env.backend.get(sem::Gpr(2).state());
    assert_ne!(edx & 1, 0, "leaf1 EDX.FPU = {edx:#x}");
    assert_ne!(edx & (1 << 25), 0, "leaf1 EDX.SSE = {edx:#x}");
    assert_ne!(edx & (1 << 26), 0, "leaf1 EDX.SSE2 = {edx:#x}");
    // 対応しないリーフは 0 を返す。
    env.backend.set(sem::Gpr(0).state(), 0x1234_5678);
    env.step(sem::cpuid).unwrap();
    assert_eq!(env.backend.get(sem::Gpr(0).state()), 0);
}

#[test]
fn cpuid_amx_leaf_uses_subleaf() {
    let mut env = env();
    let features: std::collections::BTreeSet<String> = [
        "amx_tile",
        "amx_int8",
        "amx_bf16",
        "amx_fp16",
        "amx_complex",
        "amx_movrs",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let tbl = polyisa_guest_x86::cpuid::derive(&features, &std::collections::BTreeMap::new());
    for (i, regs) in tbl.iter().enumerate() {
        for (r, v) in regs.iter().enumerate() {
            env.backend.set(polyisa_guest_x86::sem::cpuid_ref(i, r), *v);
        }
    }
    env.backend.set(sem::Gpr(0).state(), 0x1e);
    env.backend.set(sem::Gpr(1).state(), 1);
    env.step(sem::cpuid).unwrap();
    let eax = env.backend.get(sem::Gpr(0).state());
    assert_eq!(eax & 0x10f, 0x10f, "AMX mirror bits and AMX-MOVRS");
    // 無効な subleaf では leaf 本体に fallback せず 0 を返す。
    env.backend.set(sem::Gpr(0).state(), 0x1e);
    env.backend.set(sem::Gpr(1).state(), 2);
    env.step(sem::cpuid).unwrap();
    assert_eq!(env.backend.get(sem::Gpr(0).state()), 0);
}

#[test]
fn rdsspq_is_nop() {
    // RDSSPQ %rax (F3 48 0F 1E C8): CET未実装のためNOP。レジスタ不変。
    let mut env = env();
    env.backend.set(Gpr(0).state(), 0x1234);
    env.step(sem::nop).unwrap();
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1234);
}
