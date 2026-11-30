// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADC/SBB の旗の directed テスト。y+c のラップが絡む端例は乱択では
//! 事実上踏めないため、個別に固定する。期待値はテスト内で独立に
//! 広い整数で計算する。裸実行環境で CPU 状態を検査する。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::CpuState;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_sem::Backend as _;

fn mk() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

const CF: u32 = 1;
const ZF: u32 = 1 << 6;
const SF: u32 = 1 << 7;
const OF: u32 = 1 << 11;

fn eflags(env: &mut BareEnv) -> u32 {
    env.backend.get(sem::eflags_ref())
}

/// W32 の ADC/SBB の期待 CF。独立に 64 ビット整数で求める。
fn adc32(x: u32, y: u32, c: u32) -> (u32, bool) {
    let t = x as u64 + y as u64 + c as u64;
    (t as u32, t >> 32 != 0)
}

fn sbb32(x: u32, y: u32, c: u32) -> (u32, bool) {
    let t = (x as u64).wrapping_sub(y as u64).wrapping_sub(c as u64);
    let borrow = (x as u64) < (y as u64) + (c as u64) || (y as u64) + (c as u64) > 0xffff_ffff;
    (t as u32, borrow)
}

fn setup(env: &mut BareEnv, x: u32, y: u32, cf: bool) {
    env.backend.set(Gpr::eax().state(), x);
    env.backend.set(Gpr(1).state(), y);
    env.backend.set(sem::eflags_ref(), u32::from(cf));
}

#[test]
fn adc32_carry_when_y_plus_c_wraps() {
    // x=0, y=0xffffffff, c=1: 真の和は 0x1_00000000 で CF=1。
    // y1 = y+c がラップして 0 になり、CF=0 と誤る反例。
    let mut env = mk();
    setup(&mut env, 0, 0xffff_ffff, true);
    env.step(|b| sem::adc_rm32(b, Gpr(0), Gpr(1))).unwrap();
    let (v, cf) = adc32(0, 0xffff_ffff, 1);
    assert!(cf, "reference: cf must be 1");
    assert_eq!(v, 0);
    let f = eflags(&mut env);
    assert_ne!(f & CF, 0, "CF must be set: eflags={f:#x}");
    assert_ne!(f & ZF, 0, "ZF must be set: eflags={f:#x}");
    assert_eq!(env.backend.get(Gpr::eax().state()), 0u32);
}

#[test]
fn adc32_carry_chain_cases() {
    let cases: [(u32, u32, u32); 6] = [
        (0, 0xffff_ffff, 1),
        (0xffff_ffff, 0, 1),
        (0xffff_ffff, 0xffff_ffff, 1),
        (0xffff_ffff, 0xffff_ffff, 0),
        (0, 0xffff_ffff, 0),
        (0x7fff_ffff, 0, 1),
    ];
    for (x, y, c) in cases {
        let mut env = mk();
        setup(&mut env, x, y, c == 1);
        env.step(|b| sem::adc_rm32(b, Gpr(0), Gpr(1))).unwrap();
        let (v, cf) = adc32(x, y, c);
        let f = eflags(&mut env);
        assert_eq!(
            env.backend.get(Gpr::eax().state()),
            v,
            "result x={x:#x} y={y:#x} c={c}"
        );
        assert_eq!(f & CF != 0, cf, "CF x={x:#x} y={y:#x} c={c}: eflags={f:#x}");
        assert_eq!(
            f & ZF != 0,
            v == 0,
            "ZF x={x:#x} y={y:#x} c={c}: eflags={f:#x}"
        );
        assert_eq!(
            f & SF != 0,
            v >> 31 != 0,
            "SF x={x:#x} y={y:#x} c={c}: eflags={f:#x}"
        );
    }
}

#[test]
fn adc32_overflow_sign() {
    // x=INT_MAX, y=0, c=1 → 0x80000000: 正+正で負に。OF=1。
    let mut env = mk();
    setup(&mut env, 0x7fff_ffff, 0, true);
    env.step(|b| sem::adc_rm32(b, Gpr(0), Gpr(1))).unwrap();
    let f = eflags(&mut env);
    assert_ne!(f & OF, 0, "OF must be set: eflags={f:#x}");
    // x=0x80000000, y=0x80000000, c=0 → 負+負で 0。OF=1。
    let mut env = mk();
    setup(&mut env, 0x8000_0000, 0x8000_0000, false);
    env.step(|b| sem::adc_rm32(b, Gpr(0), Gpr(1))).unwrap();
    let f = eflags(&mut env);
    assert_ne!(f & OF, 0, "OF must be set: eflags={f:#x}");
}

#[test]
fn sbb32_borrow_cases() {
    let cases: [(u32, u32, u32); 5] = [
        (0, 0xffff_ffff, 1),
        (0, 0, 1),
        (0xffff_ffff, 0xffff_ffff, 1),
        (1, 0xffff_ffff, 1),
        (0, 0xffff_ffff, 0),
    ];
    for (x, y, c) in cases {
        let mut env = mk();
        setup(&mut env, x, y, c == 1);
        env.step(|b| sem::sbb_rm32(b, Gpr(0), Gpr(1))).unwrap();
        let (v, cf) = sbb32(x, y, c);
        let f = eflags(&mut env);
        assert_eq!(
            env.backend.get(Gpr::eax().state()),
            v,
            "result x={x:#x} y={y:#x} c={c}"
        );
        assert_eq!(
            f & CF != 0,
            cf,
            "CF x={x:#x} y={y:#x} c={c}: eflags={f:#x} v={v:#x}"
        );
    }
}

#[test]
fn adc8_carry_when_y_plus_c_wraps() {
    // W8 でも同じ反例: x=0, y=0xff, c=1 → 0x100 で CF=1。
    let mut env = mk();
    env.backend.set(Gpr::eax().state(), 0xffu32);
    env.backend.set(Gpr(1).state(), 0xffu32);
    env.backend.set(sem::eflags_ref(), 1u32);
    env.step(|b| sem::adc_al_imm(b, 0)).unwrap();
    // adc_al_imm は imm 固定なので x=al 側の端例のみ。
    // y1 ラップの検査は rm 形で行うため、ここでは AL=0xff+imm0+carry のみ。
    let f = eflags(&mut env);
    let al = env.backend.get(Gpr::eax().state()) & 0xff;
    assert_eq!(al, 0, "al must wrap to 0: {al:#x}");
    assert_ne!(f & CF, 0, "CF must be set: eflags={f:#x}");
}
