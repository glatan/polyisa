// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シグナル配送・マスク・割り込み・wait 連携の単体テスト。
//!
//! sigaction/sigreturn/sigaltstack・kill/tgkill・SIGSTOP/SIGCONT/SIGCHLD・再実行の検証である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{
    EAGAIN, ECHILD, EFAULT, EINTR, EINVAL, ENOMEM, EPIPE, ESRCH, data_access, get64, neg_errno64,
    set64,
};
use polyisa_engine::bare::BareEnv;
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

#[test]
fn kill_to_blocked_leader_reaches_unblocked_thread() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // リーダ（自分）が SIGUSR1(10) を block していても、グループの
    // 他スレッドが受けていればそちらへ届く。
    const SIGUSR1: u64 = 10;
    let handler = 0x1100u64;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler,
        ..crate::x86::SigAct::default()
    };
    for task in &mut sys.queue.0.borrow_mut().parked {
        task.linux
            .sigacts
            .borrow_mut()
            .resize(64, crate::x86::SigAct::default());
        task.linux.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
            handler,
            ..crate::x86::SigAct::default()
        };
    }
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), parent);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // プロセス宛ては共有 pending に入る。リーダは mask しているので
    // 配送不能だが、block していない子スレッドでは配送可能になる。
    assert_ne!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending に積まれる"
    );
    assert_eq!(
        sys.effective_pending() & !sys.sig_mask & (1u64 << (SIGUSR1 - 1)),
        0,
        "リーダは mask しているので配送不能"
    );
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .unwrap();
    assert_ne!(
        task.linux.effective_pending() & !task.linux.sig_mask & (1u64 << (SIGUSR1 - 1)),
        0,
        "block していない子スレッドでは配送可能"
    );
}

#[test]
fn tgkill_accepts_leader_tgid_for_member() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    let parent = sys.pid;
    // tgkill(tgid=リーダ, tid=メンバー, 0) は存在確認として成功する。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), parent);
    set64(&mut env, Gpr(6), child);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0, "tgid=リーダ/tid=メンバーは有効");
    // 逆（tgid=メンバー, tid=リーダ）は ESRCH。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), parent);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)) as i64, -3, "ESRCH");
}

#[test]
fn sigttin_on_background_terminal_read() {
    use crate::x86_64 as abi;
    // foreground でないプロセスグループが端末(fd 0)を読むと
    // SIGTTIN がプロセス宛て pending へ立ち、読みは EINTR になる。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // 自分を foreground でないグループへ移す。初期プロセスは
    // pgid=pid=1 で fg も 1。setpgid(0, 99) はグループ 99 へ移す
    // 形にはならない（存在しないグループ）が、ここでは procs を
    // 直接操作して背景化する。
    let me = sys.ensure_self();
    sys.procs.borrow_mut().set_pgid(me, 999);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x2000);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(
        get64(&mut env, Gpr(0)),
        neg_errno64(EINTR),
        "background の端末読みは EINTR"
    );
    assert_ne!(
        sys.shared_pending.get() & (1 << 20),
        0,
        "SIGTTIN が pending へ立つ"
    );
}

#[test]
fn foreground_terminal_read_unaffected() {
    use crate::x86_64 as abi;
    // foreground グループの端末読みは SIGTTIN を起こさない。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.stdin_buf = vec![0x42];
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x1000);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1, "foreground は普通に読める");
    assert_eq!(sys.shared_pending.get() & (1 << 20), 0);
}

#[test]
fn thread_sigaction_is_visible_across_threads() {
    // ハンドラ表はスレッドグループで共有される。片方のスレッドが
    // 設定したハンドラが、もう片方の配送判定に効く。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    // clone でスレッドを作る。
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(
        &mut env,
        Gpr(7),
        crate::clone_flag::VM | crate::clone_flag::THREAD,
    );
    set64(&mut env, Gpr(6), 0x9800);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // rt_sigaction でハンドラ 0x2000 を親から設定する。parked な
    // 子はメモリを持たない（移転モデル）ので syscall は親で行う。
    // x86-64 では SA_RESTORER が必須。
    env.backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1808), &crate::x86::SA_RESTORER.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10); // SIGUSR1
    set64(&mut env, Gpr(6), 0x1800); // act
    set64(&mut env, Gpr(2), 0); // oldact なし
    set64(&mut env, Gpr(10), 8); // sigsetsize
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // 子スレッド側の表にも反映されている。
    let q = sys.queue.0.borrow();
    let task = q.parked.first().expect("子スレッド");
    let act = task
        .linux
        .sigacts
        .borrow()
        .get(9)
        .copied()
        .unwrap_or_default();
    assert_eq!(act.handler, 0x2000, "親の設定が子から見える");
}

#[test]
fn fork_sigaction_is_not_shared() {
    // fork 子はハンドラ表を複写するので、子の変更は親に見えない。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    set64(&mut env, Gpr(0), abi::FORK);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut q = sys.queue.0.borrow_mut();
    let mut task = q.parked.pop().expect("fork 子");
    drop(q);
    env.backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    task.env
        .backend
        .mem
        .write(VirtAddr(0x1800), &0x2000u64.to_le_bytes())
        .unwrap();
    set64(&mut task.env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut task.env, Gpr(7), 10);
    set64(&mut task.env, Gpr(6), 0x1800);
    set64(&mut task.env, Gpr(2), 0);
    set64(&mut task.env, Gpr(10), 8);
    assert!(matches!(
        task.linux.handle_trap(&mut task.env, 0),
        TrapOutcome::Handled
    ));
    let act = sys.sigacts.borrow().get(9).copied().unwrap_or_default();
    assert_eq!(act.handler, 0, "fork 子の変更は親に見えない");
}

#[test]
fn process_signal_pends_shared_until_someone_unmasks() {
    // 全スレッドが block している間は共有 pending に残り、
    // 誰かが unmask するとそのスレッドで配送される。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 2, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x9000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    const SIGUSR1: u64 = 10;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler: 0x1100,
        ..crate::x86::SigAct::default()
    };
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    // シグナルフレームの書き込みに必要な rsp と xstate の設定。
    set64(&mut env, Gpr(4), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // block 中は共有 pending に残り、配送されない。
    assert_ne!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending に残る"
    );
    sys.after_step(&mut env);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x1000,
        "block 中はハンドラへ行かない"
    );
    // sigpending には block 中のシグナルが見える。
    set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut buf = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x1800), &mut buf, data_access())
        .unwrap();
    assert_ne!(
        u64::from_le_bytes(buf) & (1u64 << (SIGUSR1 - 1)),
        0,
        "sigpending はスレッド分とプロセス分の和"
    );
    // unmask すると配送される。
    sys.sig_mask &= !(1u64 << (SIGUSR1 - 1));
    sys.after_step(&mut env);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eip_ref()),
        0x1100,
        "unmask でハンドラへ配送"
    );
    assert_eq!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "配送で共有 pending から消える"
    );
}

#[test]
fn thread_directed_signal_stays_per_thread() {
    // tkill はスレッド宛てなので共有 pending には入らない。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[SIGUSR1 as usize - 1] = crate::x86::SigAct {
        handler: 0x1100,
        ..crate::x86::SigAct::default()
    };
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::TKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_ne!(
        sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
        0,
        "スレッド pending に入る"
    );
    assert_eq!(
        sys.shared_pending.get() & (1u64 << (SIGUSR1 - 1)),
        0,
        "共有 pending には入らない"
    );
}

#[test]
fn sigtimedwait_consumes_pending_signal_without_delivery() {
    // セット内のシグナルが pending なら、ハンドラ配送せず消費して
    // シグナル番号を返す。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    // mask に SIGUSR1 を入れておく（通常の sigwait 用法）。
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    // セット SIGUSR1 を置く。
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
        .unwrap();
    // スレッド宛てで SIGUSR1 を pending させる。
    sys.sig_pending |= 1u64 << (SIGUSR1 - 1);
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800); // set
    set64(&mut env, Gpr(6), 0x1900); // info
    set64(&mut env, Gpr(2), 0); // timeout NULL
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1, "シグナル番号を返す");
    assert_eq!(
        sys.sig_pending & (1u64 << (SIGUSR1 - 1)),
        0,
        "消費されて pending から消える"
    );
    // siginfo の si_signo が書かれる。
    let mut buf = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1900), &mut buf, data_access())
        .unwrap();
    assert_eq!(i32::from_le_bytes(buf) as u64, SIGUSR1);
}

#[test]
fn sigtimedwait_blocks_and_wakes_on_signal() {
    // pending がなければ眠り、シグナルが届くと起きて消費する。
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    const SIGUSR1: u64 = 10;
    sys.sig_mask |= 1u64 << (SIGUSR1 - 1);
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << (SIGUSR1 - 1)).to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(
        matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked),
        "pending がなければ眠る"
    );
    // シグナルを自分へ送ると起床する。
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), SIGUSR1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    // 再実行すると消費して返る。
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), SIGUSR1);
}

#[test]
fn sigtimedwait_times_out_with_eagain() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x1800), &(1u64 << 9).to_le_bytes())
        .unwrap();
    // timeout {0, 0} は poll 相当で即座に EAGAIN。
    env.backend
        .mem
        .write(VirtAddr(0x1900), &0i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1908), &0i64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x1900);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EAGAIN));
}

#[test]
fn rt_sig_returns_zero() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    // sig=10, act=0, old=0, size=8 は受理される。
    set64(&mut env, Gpr(0), abi::RT_SIGACTION);
    set64(&mut env, Gpr(7), 10);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // how=SIG_BLOCK, set=0, old=0, size=8 は受理される。
    set64(&mut env, Gpr(0), abi::RT_SIGPROCMASK);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // set=0 は EFAULT。
    set64(&mut env, Gpr(0), abi::RT_SIGTIMEDWAIT);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
    // set=0 は EFAULT。有効な空 mask では配送可能なシグナルが
    // 来るまで眠る。
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EFAULT));
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
}

#[test]
fn kill_queues_a_blocked_signal_until_it_is_unmasked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
    set64(&mut env, Gpr(4), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_ne!(sys.effective_pending() & (1 << 9), 0);
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0);
    sys.sig_mask = 0;
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}

#[test]
fn pause_blocks_until_a_deliverable_signal_is_pending() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::PAUSE);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, wait)| id.0 == pid && *wait == polyisa_kernel::ThreadWait::Signal)
    );
    sys.sig_pending = 1 << 9;
    set64(&mut env, Gpr(0), abi::PAUSE);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn signal_to_a_paused_child_makes_it_runnable() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(child),
        polyisa_kernel::ThreadWait::Signal,
    );
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, _)| id.0 == child)
    );
}

#[test]
fn signal_to_a_child_waiting_in_wait4_makes_it_runnable() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(child),
        polyisa_kernel::ThreadWait::Child { which: -1 },
    );
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .blocked()
            .iter()
            .any(|(id, _)| id.0 == child)
    );
}

#[test]
fn sigsuspend_uses_temporary_mask_and_restores_the_original_on_sigreturn() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    let original = 1u64 << 9;
    sys.sig_mask = original;
    set64(&mut env, Gpr(4), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    // 0x200 の一時 mask は 0。SIGUSR1 は元の mask では block だが、
    // sigsuspend 中は配送可能。
    set64(&mut env, Gpr(0), abi::RT_SIGSUSPEND);
    set64(&mut env, Gpr(7), 0x200);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    assert_eq!(sys.sig_mask, 0);
    assert_eq!(sys.sigsuspend_mask, Some(original));
    sys.sig_pending = 1 << 9;
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sigsuspend_mask, Some(original));
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.sigsuspend_mask, None);
    assert_eq!(sys.sig_mask, 1 << 9);
    let rsp = get64(&mut env, Gpr(4));
    let mut frame_mask = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(rsp + 304), &mut frame_mask, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(frame_mask), original);
    // ハンドラの ret が restorer へ返した状態を模す。
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(sys.sig_mask, original);
}

#[test]
fn rt_sigpending_reports_only_blocked_pending_signals() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sig_pending = (1 << 9) | (1 << 13);
    sys.sig_mask = 1 << 9;
    set64(&mut env, Gpr(0), abi::RT_SIGPENDING);
    set64(&mut env, Gpr(7), 0x100);
    set64(&mut env, Gpr(6), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let mut mask = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut mask, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(mask), 1 << 9);
}

#[test]
fn tgkill_zero_checks_that_the_thread_exists() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), pid);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    // 存在しない tid や、tgid/tid の不整合は ESRCH。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(6), 9999);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), 9999);
    set64(&mut env, Gpr(6), pid);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ESRCH));
    // sig 範囲外は EINVAL。
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(2), 100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn kill_drops_the_parked_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    assert!(sys.task_pids().contains(&child));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 9);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(!sys.task_pids().contains(&child));
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 9);
}

#[test]
fn kill_queues_a_handler_signal_on_the_parked_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000; // SIGUSR1
    set64(&mut env, Gpr(4), 0x1800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037f);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 7);
    env.backend.set(polyisa_guest_x86::sem::xcomp_perm_ref(), 7);
    env.backend
        .set(polyisa_guest_x86::sem::cpuid_ref(1, 2), 1u32 << 26);
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
    drop(queue);
    assert!(sys.swap_in(&mut env, child));
    sys.after_step(&mut env);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}

#[test]
fn pipe_read_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds);
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn ppoll_rejects_a_nonnull_sigmask_with_the_wrong_size() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::PPOLL);
    set64(&mut env, Gpr(7), 0x120);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0x130);
    set64(&mut env, Gpr(10), 0x140);
    set64(&mut env, Gpr(8), 4);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn ppoll_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    ppoll_with_mask(&mut sys, &mut env, 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn ppoll_temporary_mask_can_block_a_pending_signal() {
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    ppoll_with_mask(&mut sys, &mut env, 1 << 9);
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, Some(0));
    assert!(sys.fd_wait.is_some());
}

#[test]
fn pselect6_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x130), &1i64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x188), &8u64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::PSELECT6);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(8), 0x130);
    set64(&mut env, Gpr(9), 0x180);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn epoll_pwait_temporary_mask_unblocks_a_normally_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::EPOLL_CREATE1);
    set64(&mut env, Gpr(7), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let epfd = get64(&mut env, Gpr(0));
    sys.sig_mask = 1 << 9;
    sys.sig_pending = 1 << 9;
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::EPOLL_PWAIT);
    set64(&mut env, Gpr(7), epfd);
    set64(&mut env, Gpr(6), 0x200);
    set64(&mut env, Gpr(2), 1);
    set64(&mut env, Gpr(10), u64::MAX);
    set64(&mut env, Gpr(8), 0x140);
    set64(&mut env, Gpr(9), 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn ppoll_restores_the_original_mask_when_it_completes_immediately() {
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sig_mask = 1 << 9;
    // ts={0,0} なら待たずに完了する。
    env.backend.mem.write(VirtAddr(0x130), &[0u8; 16]).unwrap();
    ppoll_with_mask(&mut sys, &mut env, 0);
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.sig_mask, 1 << 9);
    assert_eq!(sys.pwait_orig_mask, None);
}

#[test]
fn pselect6_rejects_a_nonnull_sigmask_with_the_wrong_size() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend
        .mem
        .write(VirtAddr(0x140), &0u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x180), &0x140u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x188), &4u64.to_le_bytes())
        .unwrap();
    set64(&mut env, Gpr(0), abi::PSELECT6);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 0);
    set64(&mut env, Gpr(10), 0);
    set64(&mut env, Gpr(8), 0x130);
    set64(&mut env, Gpr(9), 0x180);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINVAL));
}

#[test]
fn pipe_read_interrupted_with_sa_restart_reexecutes_the_read() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let write_fd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::READ);
    set64(&mut env, Gpr(7), read_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let pipe_id = match sys.fd_target(write_fd).as_deref() {
        Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
        other => panic!("unexpected pipe write target: {other:?}"),
    };
    assert_eq!(
        sys.fds
            .borrow_mut()
            .pipes()
            .borrow_mut()
            .write(pipe_id, b"z"),
        polyisa_kernel::PipeWrite::Wrote(1)
    );
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 1);
    let mut byte = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x400), &mut byte, data_access())
        .unwrap();
    assert_eq!(byte, *b"z");
}

#[test]
fn signal_to_a_pipe_waiting_child_clears_the_pipe_wait() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    {
        let mut queue = sys.queue.0.borrow_mut();
        let task = queue
            .parked
            .iter_mut()
            .find(|task| task.linux.pid == child)
            .expect("parked child");
        task.linux.pipe_wait = Some((7, true));
        queue.meta.block(
            polyisa_kernel::ThreadId(child),
            polyisa_kernel::ThreadWait::Pipe { id: 7, read: true },
        );
    }
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_eq!(task.linux.pipe_wait, None);
    assert!(!queue.meta.blocked().iter().any(|(id, _)| id.0 == child));
}

#[test]
fn pipe_write_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x104), &mut fds, data_access())
        .unwrap();
    let write_fd = u32::from_le_bytes(fds);
    let id = match sys.fd_target(write_fd).as_deref() {
        Some(polyisa_kernel::FdTarget::PipeEnd { id, read: false }) => *id,
        other => panic!("unexpected pipe write target: {other:?}"),
    };
    let fill = vec![b'x'; polyisa_kernel::PIPE_CAPACITY];
    assert_eq!(
        sys.fds.borrow_mut().pipes().borrow_mut().write(id, &fill),
        polyisa_kernel::PipeWrite::Wrote(polyisa_kernel::PIPE_CAPACITY)
    );
    env.backend.mem.write(VirtAddr(0x400), b"z").unwrap();
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WRITE);
    set64(&mut env, Gpr(7), write_fd as u64);
    set64(&mut env, Gpr(6), 0x400);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn pipe_write_without_a_reader_terminates_on_default_sigpipe() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(
        sys.handle_trap(&mut env, 0),
        TrapOutcome::Exit(13)
    ));
}

#[test]
fn pipe_write_without_a_reader_returns_epipe_when_sigpipe_is_ignored() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[12].handler = 1;
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
    assert_eq!(sys.effective_pending() & (1 << 12), 0);
}

#[test]
fn pipe_write_without_a_reader_keeps_blocked_sigpipe_pending() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sig_mask = 1 << 12;
    close_pipe_reader_and_write(&mut sys, &mut env);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EPIPE));
    assert_ne!(sys.effective_pending() & (1 << 12), 0);
}

#[test]
fn poll_interrupted_by_a_signal_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    set64(&mut env, Gpr(0), abi::PIPE);
    set64(&mut env, Gpr(7), 0x100);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut fds, data_access())
        .unwrap();
    let read_fd = u32::from_le_bytes(fds);
    env.backend
        .mem
        .write(VirtAddr(0x120), &read_fd.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x124), &1i16.to_le_bytes())
        .unwrap();
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::POLL);
    set64(&mut env, Gpr(7), 0x120);
    set64(&mut env, Gpr(6), 1);
    set64(&mut env, Gpr(2), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn wait4_interrupted_without_sa_restart_returns_eintr_after_handler() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x302);
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(EINTR));
}

#[test]
fn wait4_interrupted_with_sa_restart_returns_to_the_syscall() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare_signal_env();
    sys.ensure_self();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    sys.sigacts.borrow_mut()[9].flags = crate::x86::SA_RESTART;
    sys.sig_pending = 1 << 9;
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x300);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), u64::MAX);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x1000);
    let rsp = get64(&mut env, Gpr(4));
    set64(&mut env, Gpr(4), rsp + 8);
    set64(&mut env, Gpr(0), abi::RT_SIGRETURN);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eip_ref()), 0x300);
}

#[test]
fn kill_default_term_signal_marks_the_child_as_signaled() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 15);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        !sys.queue
            .0
            .borrow()
            .parked
            .iter()
            .any(|task| task.linux.pid == child)
    );
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 15);
}

#[test]
fn kill_default_term_signal_exits_the_current_process() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 15);
    assert!(matches!(
        sys.handle_trap(&mut env, 0),
        TrapOutcome::Exit(15)
    ));
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(pid))
    );
}

#[test]
fn unmasked_pending_default_term_signal_marks_the_task_exited() {
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let pid = sys.ensure_self().0;
    sys.sig_pending = 1 << 14; // SIGTERM
    sys.after_step(&mut env);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_exited(polyisa_kernel::ThreadId(pid))
    );
    assert_eq!(sys.effective_pending() & (1 << 14), 0);
    assert_eq!(sys.take_async_exit(), Some(15));
    assert_eq!(sys.take_async_exit(), None);
}

#[test]
fn sig_ign_discards_even_a_blocked_signal() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 1;
    sys.sig_mask = 1 << 9;
    let pid = sys.ensure_self().0;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_eq!(sys.effective_pending() & (1 << 9), 0);
}

#[test]
fn kill_zero_queues_the_caller_process_group() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert_ne!(sys.effective_pending() & (1 << 9), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
}

#[test]
fn tgkill_queues_a_signal_on_the_parked_child_thread() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[9].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::TGKILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), child);
    set64(&mut env, Gpr(2), 10);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 9), 0);
}

#[test]
fn sigstop_stops_child_and_wait4_wuntraced_reports_it_once() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));

    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 19);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(child))
    );

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), (19 << 8) | 0x7f);

    // 同じ停止は一度だけ報告する。継続して再停止するまでは 0。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn blocked_sigtstp_stops_the_process_when_unmasked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.ensure_self();
    let pid = sys.pid;
    sys.sig_mask = 1 << 19;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), pid);
    set64(&mut env, Gpr(6), 20);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(pid))
    );
    assert_ne!(sys.effective_pending() & (1 << 19), 0);

    sys.sig_mask = 0;
    sys.deliver_pending(&mut env);
    assert_eq!(sys.effective_pending() & (1 << 19), 0);
    assert!(
        sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(pid))
    );
}

#[test]
fn sigcont_resumes_a_stopped_child_even_when_blocked() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    sys.queue
        .0
        .borrow_mut()
        .parked
        .iter_mut()
        .find(|task| task.linux.pid == child)
        .expect("parked child")
        .linux
        .sig_mask |= 1 << 17;

    for sig in [19u64, 18] {
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), sig);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }
    assert!(
        !sys.queue
            .0
            .borrow()
            .meta
            .is_stopped(polyisa_kernel::ThreadId(child))
    );
    let queue = sys.queue.0.borrow();
    let task = queue
        .parked
        .iter()
        .find(|task| task.linux.pid == child)
        .expect("parked child");
    assert_ne!(task.linux.effective_pending() & (1 << 17), 0);
    drop(queue);

    // SIGCONT は配送が block されていても停止状態だけは即時解除する。
    // 既に報告していない停止は残っていないので WUNTRACED は 0。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1 | 2);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn wait4_wcontinued_reports_a_resumed_child_once() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    for sig in [19u64, 18] {
        set64(&mut env, Gpr(0), abi::KILL);
        set64(&mut env, Gpr(7), child);
        set64(&mut env, Gpr(6), sig);
        assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
        assert_eq!(get64(&mut env, Gpr(0)), 0);
    }

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 0xffff);

    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1 | 8);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
}

#[test]
fn wait4_zero_reaps_a_child_in_the_same_group() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    // fork した子は親のプロセスグループを継ぐので、wait4(0) の
    // 対象になる。まだ生きている間は WNOHANG が 0 を返す。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    sys.procs
        .borrow_mut()
        .exit(polyisa_kernel::ProcessId(child), 4);
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), 0);
    set64(&mut env, Gpr(6), 0x100);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), child);
    let mut status = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x100), &mut status, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(status), 4 << 8);
}

#[test]
fn child_stop_queues_sigchld_unless_nocldstop_is_set() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 19);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_ne!(sys.effective_pending() & (1 << 16), 0);

    sys.sig_pending = 0;
    sys.shared_pending.set(0);
    sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDSTOP;
    set64(&mut env, Gpr(0), abi::KILL);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 18);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(sys.effective_pending() & (1 << 16), 0);
}

#[test]
fn child_exit_queues_sigchld_when_the_parent_catches_it() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].handler = 0x1000;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = polyisa_kernel::ProcessId(get64(&mut env, Gpr(0)));
    terminate_parked_by_signal(&mut sys, child, 9);
    assert_ne!(sys.effective_pending() & (1 << 16), 0);
}

#[test]
fn sigchld_nocldwait_autoreaps_a_dead_child() {
    use crate::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = bare();
    sys.sigacts
        .borrow_mut()
        .resize(64, crate::x86::SigAct::default());
    sys.sigacts.borrow_mut()[16].flags = crate::x86::SA_NOCLDWAIT;
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    terminate_parked_by_signal(&mut sys, polyisa_kernel::ProcessId(child), 9);
    assert!(
        sys.procs
            .borrow()
            .pgid(polyisa_kernel::ProcessId(child))
            .is_none()
    );
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), neg_errno64(ECHILD));
}
