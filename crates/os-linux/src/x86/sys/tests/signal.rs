// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シグナル配送・マスク・割り込み・wait 連携の単体テスト。
//!
//! sigaction/sigreturn/sigaltstack・kill/tgkill・SIGSTOP/SIGCONT/SIGCHLD・再実行の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EINVAL, ENOMEM, get64, neg_errno64, set64};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend;

#[test]
fn signal_deliver_sigreturn() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // フレーム用のスタック領域を写像する（0x6000-0x9FFF）。
    env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
    // 64 ビットでフルサイズの CPU 状態が要る。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344,
    );
    env.backend.set(
        polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128,
    );
    set64(&mut env, Gpr(4), 0x8000); // RSP
    set64(&mut env, Gpr(3), 0xAAAA); // RBX
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    // kernel_sigaction {handler, flags=SA_RESTORER, restorer, mask}。
    env.backend
        .mem
        .write(VirtAddr(0x200), &0x9000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x208), &crate::x86::SA_RESTORER.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x210), &0x9100u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x218), &(1u64 << 11).to_le_bytes())
        .unwrap();
    // rt_sigaction(SIGUSR1=10, act=0x200, old=0, 8)。
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // SIGKILL(9) にはハンドラを設定できない。
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 9);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
    // ただし act=NULL の照会は SIGKILL に対しても成功する。
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 9);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x220);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // kill(getpid(), SIGUSR1) で保留に積む。
    set64(&mut env, Gpr(0), abi::GETPID);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let pid = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 次の命令境界で配送される。
    sys.after_step(&mut env);
    let f = get64(&mut env, Gpr(4));
    assert!(f < 0x8000 - 1024);
    // フレーム基底は ≡8 (mod 16)（call 直後の関数入口と同じ）。
    assert_eq!(f % 16, 8);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0,
        "ハンドラ開始時の user FP state は初期化される"
    );
    assert_eq!(get64(&mut env, Gpr(7)), 10); // 第1引数=シグナル
    assert_eq!(get64(&mut env, Gpr(6)), f + 312); // &siginfo
    assert_eq!(get64(&mut env, Gpr(2)), f + 8); // &ucontext
    assert_eq!(rd8(&mut env, f), 0x9100); // pretcode=restorer
    assert_eq!(rd8(&mut env, f + 304), 0); // uc_sigmask=旧マスク
    assert_eq!(rd8(&mut env, f + 312) & 0xFFFF_FFFF, 10); // si_signo
    assert_eq!(rd8(&mut env, f + 312 + 16) & 0xFFFF_FFFF, pid); // si_pid
    // gregs: RIP=旧 eip, RBX=0xAAAA。
    assert_eq!(rd8(&mut env, f + 48 + 8 * 16), 0x4000);
    assert_eq!(rd8(&mut env, f + 48 + 8 * 11), 0xAAAA);
    // fpstate はフレームの直上に別置き。fpregs が指す。
    let fp = rd8(&mut env, f + 48 + 184);
    assert_eq!(fp % 64, 0); // 64 整列
    assert_eq!(rd8(&mut env, fp) & 0xFFFF, 0x037F);
    assert_eq!(rd8(&mut env, fp + 24) & 0xFFFF_FFFF, 0x1F80);
    assert_eq!(rd8(&mut env, fp + 160), 0x1122_3344);
    // xsave 拡張: SW 予約域、xstate header、YMMH 成分。
    assert_eq!(rd8(&mut env, fp + 464) & 0xFFFF_FFFF, 0x4650_5853);
    assert_eq!(rd8(&mut env, fp + 468) & 0xFFFF_FFFF, 0x340 + 4);
    assert_eq!(rd8(&mut env, fp + 472), 7);
    assert_eq!(rd8(&mut env, fp + 480) & 0xFFFF_FFFF, 0x340);
    assert_eq!(rd8(&mut env, fp + 0x340) & 0xFFFF_FFFF, 0x4650_5845);
    assert_eq!(rd8(&mut env, fp + 512), 7, "xstate_bv");
    assert_eq!(rd8(&mut env, fp + 0x240), 0x99aa_bbcc_ddee_ff00);
    assert_eq!(rd8(&mut env, fp + 0x248), 0x1122_3344_5566_7788);
    // ハンドラ中はマスクが act.mask|シグナル になる。
    assert_eq!(sys.sig_mask, (1 << 11) | (1 << 9));
    // ハンドラが状態を変えてから ret で pretcode（restorer）
    // をポップ → RSP はフレーム基底+8 で rt_sigreturn へ来る。
    set64(&mut env, Gpr(3), 0xBBBB);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0,
    );
    env.backend.set(
        polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
        0,
    );
    set64(&mut env, Gpr(4), f + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // コンテキストと FP 状態・マスクが復元される。
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
    assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
    assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0x1122_3344
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::ymm_hi_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128
    );
    assert_eq!(sys.sig_mask, 0);
}

#[test]
fn sigreturn_null_fpstate_initializes_fp_sse_state() {
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 8, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    set64(&mut env, Gpr(4), 0x9000);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    assert!(crate::x86::rt_sigframe_write(
        &mut env,
        10,
        &crate::x86::SigAct::default(),
        0,
        1234
    ));
    let f = get64(&mut env, Gpr(4));
    // sigcontext.fpregs=NULL。ハンドラ中の値は中断コンテキストへ漏れない。
    env.backend
        .mem
        .write(VirtAddr(f + 48 + 184), &0u64.to_le_bytes())
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xffffu128,
    );
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0);
    set64(&mut env, Gpr(4), f + 8);
    assert!(crate::x86::rt_sigframe_read(&mut env).is_some());
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::mxcsr_ref()), 0x1F80);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x037F);
}

#[test]
fn sigreturn_initializes_xfeatures_missing_from_frame() {
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 8, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344,
    );
    env.backend.set(
        polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128,
    );
    set64(&mut env, Gpr(4), 0x9000);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    assert!(crate::x86::rt_sigframe_write(
        &mut env,
        10,
        &crate::x86::SigAct::default(),
        0,
        1234
    ));
    let f = get64(&mut env, Gpr(4));
    let fp = rd8(&mut env, f + 48 + 184);
    // user により xfeatures から AVX(bit2) が削られたフレームを再現する。
    env.backend
        .mem
        .write(VirtAddr(fp + 472), &3u64.to_le_bytes())
        .unwrap();
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0,
    );
    env.backend.set(
        polyisa_guest_x86::sem::ymm_hi_ref(polyisa_guest_x86::sem::Xmm(0)),
        0xffffu128,
    );
    set64(&mut env, Gpr(4), f + 8);
    assert!(crate::x86::rt_sigframe_read(&mut env).is_some());
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0x1122_3344
    );
    // AVX は復元対象から外れたので、ハンドラの値を残さず初期状態へ戻る。
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::ymm_hi_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0
    );
}

#[test]
fn exception_delivers_sigsegv_frame() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 3);
    set64(&mut env, Gpr(4), 0x8000);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    // SIGSEGV(11) のハンドラを入れる。
    env.backend
        .mem
        .write(VirtAddr(0x200), &0x9000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x208), &crate::x86::SA_RESTORER.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x210), &0x9100u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 11);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // 同期 fault を配送すると、ただちにハンドラへ入る。
    let ex = polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::PageFault,
        code: 0,
        addr: Some(0xDEAD_0000),
        in_delay_slot: false,
    };
    assert!(matches!(
        sys.handle_exception(&mut env, ex),
        TrapOutcome::Handled
    ));
    let f = get64(&mut env, Gpr(4));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
    assert_eq!(get64(&mut env, Gpr(7)), 11);
    assert_eq!(rd8(&mut env, f + 312) & 0xFFFF_FFFF, 11);
    assert_eq!(rd8(&mut env, f + 312 + 8) & 0xFFFF_FFFF, 1);
    assert_eq!(rd8(&mut env, f + 312 + 16), 0xDEAD_0000);
    assert_eq!(rd8(&mut env, f + 48 + 8 * 16), 0x4000, "faulting rip");
}

#[test]
fn exception_default_action_records_signal_death() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    let ex = polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Undefined,
        code: 6,
        addr: Some(0x4000),
        in_delay_slot: false,
    };
    assert!(matches!(
        sys.handle_exception(&mut env, ex),
        TrapOutcome::Exit(4)
    ));
    let pid = polyisa_kernel::ProcessId(sys.pid);
    assert!(sys.procs.borrow().pgid(pid).is_some());
}

#[test]
fn exception_delivers_i386_sigsegv_frame_and_sigreturn() {
    let mut sys = Linux::x86_32();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 3), 1u32 << 24);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 3);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 3);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344,
    );
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[10] = crate::x86::SigAct {
        handler: 0x9000,
        flags: crate::x86::SA_RESTORER,
        restorer: 0x9100,
        mask: 0,
    };
    set64(&mut env, Gpr(4), 0x8000);
    set64(&mut env, Gpr(3), 0xAAAA);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    let ex = polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::PageFault,
        code: 0,
        addr: Some(0xDEAD_0000),
        in_delay_slot: false,
    };
    assert!(matches!(
        sys.handle_exception(&mut env, ex),
        TrapOutcome::Handled
    ));
    let f = get64(&mut env, Gpr(4));
    assert_eq!((f + 4) % 16, 0, "i386 ABI stack alignment");
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
    assert_eq!(get64(&mut env, Gpr(0)), 11, "EAX=signal");
    assert_eq!(get64(&mut env, Gpr(2)), f + 16, "EDX=&siginfo");
    assert_eq!(get64(&mut env, Gpr(1)), f + 144, "ECX=&ucontext");
    assert_eq!(rd8(&mut env, f) & 0xFFFF_FFFF, 0x9100, "pretcode");
    assert_eq!(rd8(&mut env, f + 16) & 0xFFFF_FFFF, 11, "si_signo");
    assert_eq!(rd8(&mut env, f + 24) & 0xFFFF_FFFF, 1, "si_code");
    assert_eq!(rd8(&mut env, f + 28) & 0xFFFF_FFFF, 0xDEAD_0000, "si_addr");
    // sigcontext: ip=f+164+56、ebx=f+164+32。
    assert_eq!(rd8(&mut env, f + 164 + 56) & 0xFFFF_FFFF, 0x4000);
    assert_eq!(rd8(&mut env, f + 164 + 32) & 0xFFFF_FFFF, 0xAAAA);
    let fp = rd8(&mut env, f + 164 + 76) & 0xFFFF_FFFF;
    assert_ne!(fp, 0);
    assert_eq!((fp + 112) % 64, 0, "ia32 FX 領域は 64 整列");
    assert_eq!(rd8(&mut env, fp) & 0xFFFF, 0x037F);
    assert_eq!(rd8(&mut env, fp + 110) & 0xFFFF, 0, "X86_FXSR_MAGIC");
    assert_eq!(rd8(&mut env, fp + 112) & 0xFFFF, 0x037F);
    assert_eq!(rd8(&mut env, fp + 112 + 160), 0x1122_3344);
    assert_eq!(rd8(&mut env, fp + 112 + 464) & 0xFFFF_FFFF, 0x4650_5853);
    assert_eq!(rd8(&mut env, fp + 112 + 468) & 0xFFFF_FFFF, 0x240 + 4 + 112);
    assert_eq!(rd8(&mut env, fp + 112 + 480) & 0xFFFF_FFFF, 0x240);
    assert_eq!(rd8(&mut env, fp + 112 + 0x240) & 0xFFFF_FFFF, 0x4650_5845);
    // legacy 前置部が x87 の正本。FX 側と異なる値へ書き換えても legacy が勝つ。
    env.backend
        .mem
        .write(VirtAddr(fp), &0x027Fu16.to_le_bytes())
        .unwrap();
    // restorer へ来た状態（ESP=f+4）で rt_sigreturn を呼ぶ。
    set64(&mut env, Gpr(4), f + 4);
    set64(&mut env, Gpr(3), 0xBBBB);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0,
    );
    set64(&mut env, Gpr(0), crate::x86_32::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
    assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
    assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::fcw_ref()), 0x027F);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0x1122_3344
    );
}

#[test]
fn sigaltstack_install_query_and_delivery() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 2, Perms::RW).unwrap();
    // stack_t {ss_sp=0x6000, ss_flags=0, ss_size=0x2000}。
    let mut st = [0u8; 24];
    st[0..8].copy_from_slice(&0x6000u64.to_le_bytes());
    st[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    // 入力の ss_flags padding は無視する。
    st[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
    set64(&mut env, Gpr(0), 131); // x86-64 sigaltstack
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0x120);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(rd8(&mut env, 0x120), 0);
    assert_eq!(rd8(&mut env, 0x128) & 0xFFFF_FFFF, crate::x86::SS_DISABLE);
    assert_eq!(
        rd8(&mut env, 0x12C) & 0xFFFF_FFFF,
        0,
        "出力 padding は zero"
    );
    assert_eq!(rd8(&mut env, 0x130), 0, "初期状態の代替スタックは未設定");
    // 小さすぎる代替スタックは ENOMEM。
    st[16..24].copy_from_slice(&100u64.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
    set64(&mut env, Gpr(0), 131);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ENOMEM));

    // SA_ONSTACK の配送は通常スタックではなく代替スタック上へ置く。
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9] = crate::x86::SigAct {
        handler: 0x9000,
        flags: crate::x86::SA_RESTORER | crate::x86::SA_ONSTACK,
        restorer: 0x9100,
        mask: 0,
    };
    // 正しいサイズを再設定する。
    st[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
    set64(&mut env, Gpr(0), 131);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    set64(&mut env, Gpr(4), 0x1800);
    sys.sig_pending = 1 << 9;
    sys.deliver_pending(&mut env);
    let f = get64(&mut env, Gpr(4));
    assert!(f > 0x6000 && f <= 0x8000, "frame {f:#x} は altstack 内");
    assert_eq!(
        f, 0x7C38,
        "新規 altstack では 128 バイト redzone を引かない"
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
    assert_eq!(rd8(&mut env, f + 24), 0x6000, "uc_stack.ss_sp");
    assert_eq!(rd8(&mut env, f + 32), 0, "uc_stack.ss_flags");
    assert_eq!(rd8(&mut env, f + 40), 0x2000, "uc_stack.ss_size");
}

#[test]
fn sigaltstack_i386_uses_compat_stack() {
    let mut sys = Linux::x86_32();
    let mut env = bare();
    let mut st = [0u8; 12];
    st[0..4].copy_from_slice(&0x6000u32.to_le_bytes());
    st[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x100), &st).unwrap();
    set64(&mut env, Gpr(0), 186); // i386 sigaltstack
    set64(&mut env, Gpr(3), 0x100);
    set64(&mut env, Gpr(1), 0x120);
    assert!(matches!(
        sys.handle_trap(&mut env, 0x80),
        TrapOutcome::Handled
    ));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(rd8(&mut env, 0x120) & 0xFFFF_FFFF, 0);
    assert_eq!(rd8(&mut env, 0x124) & 0xFFFF_FFFF, crate::x86::SS_DISABLE);
    assert_eq!(rd8(&mut env, 0x128) & 0xFFFF_FFFF, 0);
}

#[test]
fn exception_delivers_x32_sigsegv_frame_and_sigreturn() {
    let mut sys = Linux::x86_x32();
    let mut env = bare();
    env.backend.mem.map(VirtAddr(0x6000), 6, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(
        polyisa_guest_x86::sem::xmm_ref(polyisa_guest_x86::sem::Xmm(0)),
        0x1122_3344,
    );
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[10] = crate::x86::SigAct {
        handler: 0x9000,
        flags: crate::x86::SA_RESTORER,
        restorer: 0x9100,
        mask: 0,
    };
    set64(&mut env, Gpr(4), 0x8000);
    set64(&mut env, Gpr(3), 0xAAAA);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x4000);
    let ex = polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::PageFault,
        code: 0,
        addr: Some(0xDEAD_0000),
        in_delay_slot: false,
    };
    assert!(matches!(
        sys.handle_exception(&mut env, ex),
        TrapOutcome::Handled
    ));
    let f = get64(&mut env, Gpr(4));
    assert_eq!(f % 16, 8, "x32 も関数入口と同じ stack 整列");
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x9000);
    assert_eq!(get64(&mut env, Gpr(7)), 11);
    assert_eq!(get64(&mut env, Gpr(6)), f + 296);
    assert_eq!(get64(&mut env, Gpr(2)), f + 8);
    assert_eq!(rd8(&mut env, f), 0x9100, "pretcode");
    assert_eq!(rd8(&mut env, f + 8) & 0xFFFF_FFFF, 6, "uc_flags");
    assert_eq!(rd8(&mut env, f + 288), 0, "uc_sigmask");
    assert_eq!(rd8(&mut env, f + 296) & 0xFFFF_FFFF, 11, "si_signo");
    assert_eq!(rd8(&mut env, f + 296 + 8) & 0xFFFF_FFFF, 1, "si_code");
    assert_eq!(
        rd8(&mut env, f + 296 + 12) & 0xFFFF_FFFF,
        0xDEAD_0000,
        "si_addr"
    );
    assert_eq!(rd8(&mut env, f + 32 + 128), 0x4000, "sigcontext rip");
    assert_eq!(rd8(&mut env, f + 32 + 88), 0xAAAA, "sigcontext rbx");
    let fp = rd8(&mut env, f + 32 + 184);
    assert_eq!(fp % 64, 0);
    assert_eq!(rd8(&mut env, fp + 160), 0x1122_3344);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0,
        "ハンドラ開始時の user FP state は初期化される"
    );
    set64(&mut env, Gpr(3), 0xBBBB);
    // frame 内 mask を書き換えても SIGKILL/SIGSTOP は block できない。
    env.backend
        .mem
        .write(
            VirtAddr(f + 288),
            &(1u64 << 8 | 1 << 18 | 1 << 9).to_le_bytes(),
        )
        .unwrap();
    set64(&mut env, Gpr(4), f + 8);
    set64(&mut env, Gpr(0), crate::x86_x32::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x4000);
    assert_eq!(get64(&mut env, Gpr(4)), 0x8000);
    assert_eq!(get64(&mut env, Gpr(3)), 0xAAAA);
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::xmm_ref(
            polyisa_guest_x86::sem::Xmm(0)
        )),
        0x1122_3344
    );
}

mod job_ctrl;
mod mask_wait;
mod restart_io;
