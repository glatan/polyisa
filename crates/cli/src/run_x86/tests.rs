// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `run_x86` の単体テスト群である。

use polyisa_guest_x86::sem;
use polyisa_os_linux::x86::Linux;
use polyisa_sem::Backend;

use super::elf_run::absolutize_exe_path;
use super::exec::{eip_of, step_x86_legacy, step_x86_map};
use super::*;
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_os_linux::x86::{SCHED_SLICE, data_access, get64, set64};

fn bare() -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    env.backend.mem.map(VirtAddr(0), 2, Perms::RW).unwrap();
    env
}

fn push_mov_imm(code: &mut Vec<u8>, modrm: u8, imm: u32) {
    code.extend_from_slice(&[0x48, 0xC7, modrm]);
    code.extend_from_slice(&imm.to_le_bytes());
}

fn exit_elf(code: u32) -> Vec<u8> {
    let mut body = vec![0x48, 0xC7, 0xC0, 60, 0, 0, 0, 0x48, 0xC7, 0xC7];
    body.extend_from_slice(&code.to_le_bytes());
    body.extend_from_slice(&[0x0F, 0x05]);
    let mut file = vec![0u8; 120];
    file.extend_from_slice(&body);
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    file[16..18].copy_from_slice(&2u16.to_le_bytes());
    file[18..20].copy_from_slice(&62u16.to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    let entry = 0x400000u64 + 120;
    file[24..32].copy_from_slice(&entry.to_le_bytes());
    file[32..40].copy_from_slice(&64u64.to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes());
    file[54..56].copy_from_slice(&56u16.to_le_bytes());
    file[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64;
    file[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    file[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    file[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    file[ph + 24..ph + 32].copy_from_slice(&0x400000u64.to_le_bytes());
    let len = file.len() as u64;
    file[ph + 32..ph + 40].copy_from_slice(&len.to_le_bytes());
    file[ph + 40..ph + 48].copy_from_slice(&len.to_le_bytes());
    file[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    file
}

#[test]
fn misc_enable_msr_round_trips_in_system_mode_semantics() {
    let mut env = bare();
    sem::write64(&mut env.backend, Gpr(1), 0x1a0);
    sem::write64(&mut env.backend, Gpr(0), 4);
    sem::write64(&mut env.backend, Gpr(2), 0);
    env.step(polyisa_guest_x86::sem_ea::wrmsr).unwrap();
    assert_eq!(env.backend.get(sem::misc_enable_ref()), 4);
    sem::write64(&mut env.backend, Gpr(0), 0);
    env.step(polyisa_guest_x86::sem_ea::rdmsr).unwrap();
    assert_eq!(sem::read64(&mut env.backend, Gpr(0)) & 0xffff_ffff, 4);
    assert_eq!(sem::read64(&mut env.backend, Gpr(2)) & 0xffff_ffff, 0);

    sem::write64(&mut env.backend, Gpr(1), 0x1b0);
    sem::write64(&mut env.backend, Gpr(0), 0xffff);
    env.step(polyisa_guest_x86::sem_ea::wrmsr).unwrap();
    assert_eq!(env.backend.get(sem::misc_enable_ref()), 4);
    env.step(polyisa_guest_x86::sem_ea::rdmsr).unwrap();
    assert_eq!(sem::read64(&mut env.backend, Gpr(0)) & 0xffff_ffff, 0);
}

#[test]
fn fopcode_compatibility_mode_updates_fop_without_an_exception() {
    for (misc, expected) in [(0u64, 0u16), (4, 0x1ee)] {
        let mut env = diff_env(&[0xd9, 0xee]); // fldz
        env.backend.set(sem::misc_enable_ref(), misc);
        env.backend.set(sem::fcw_ref(), 0x037f);
        env.backend.set(sem::ftw_ref(), 0xffffu16);
        let mut sys = Linux::x86_64();
        let mut hist = std::collections::VecDeque::new();
        let r = step_x86_map(&mut env, &mut sys, 64, 0, &mut hist).unwrap();
        assert!(r.is_ok(), "misc={misc}: {r:?}");
        assert_eq!(env.backend.get(sem::fop_ref()), expected, "misc={misc}");
    }
}

#[test]
fn legacy_fmul_m32_empty_source_masked_and_unmasked() {
    fn once(fcw: u16) -> (u16, u64, u16) {
        let mut env = bare();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xD8, 0x0D, 0xFA, 0x0F, 0x00, 0x00])
            .unwrap(); // fmul dword [rip+0xffa] (=0x2000)
        env.backend
            .mem
            .write(VirtAddr(0x2000), &1.0f32.to_le_bytes())
            .unwrap();
        sem::write64(&mut env.backend, Gpr(3), 0x2000);
        env.backend.set(sem::eip_ref(), 0x1000);
        env.backend.set(sem::fcw_ref(), fcw);
        env.backend.set(sem::ftw_ref(), 0xffffu16);
        env.backend.set(sem::top_ref(), 0u16);
        let mut sys = Linux::x86_64();
        let mut hist = std::collections::VecDeque::new();
        step_x86_legacy(&mut env, &mut sys, true, 0, &mut hist).unwrap();
        (
            env.backend.get(sem::fsw_ref()),
            env.backend.get(sem::st_sig_ref(0)),
            env.backend.get(sem::st_exp_ref(0)),
        )
    }
    let (fsw, sig, exp) = once(0x037F);
    assert_eq!(fsw & 0x241, 0x41);
    assert_eq!(fsw & 0x8080, 0);
    assert_eq!((sig, exp), (0xC000_0000_0000_0000, 0xffff));
    let (fsw, sig, exp) = once(0x037E);
    assert_eq!(fsw & 0x82C1, 0x80C1);
    assert_eq!((sig, exp), (0, 0));
}

#[test]
fn division_exception_enters_linux_signal_handler() {
    // SIGFPE ハンドラを rt_sigaction で設定し、div ecx の #DE で
    // ハンドラへ入ることを実行経路で確かめる。ハンドラは exit(42)。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x6000), 4, Perms::RW).unwrap();
    env.backend.set(sem::xcr0_ref(), 3);
    env.backend.set(Gpr(4).state(), 0x8000u32);
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x0D, 0x00, 0x00, 0x00, // mov rax,13 (rt_sigaction)
        0x48, 0xC7, 0xC7, 0x08, 0x00, 0x00, 0x00, // mov rdi,8 (SIGFPE)
        0x48, 0xC7, 0xC6, 0x00, 0x18, 0x00, 0x00, // mov rsi,0x1800
        0x31, 0xD2, // xor edx,edx
        0x41, 0xC7, 0xC2, 0x08, 0x00, 0x00, 0x00, // mov r10d,8
        0x0F, 0x05, // syscall
        0x31, 0xC0, // xor eax,eax
        0x31, 0xD2, // xor edx,edx
        0x31, 0xC9, // xor ecx,ecx
        0xF7, 0xF1, // div ecx → #DE
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov rdi,1
        0x0F, 0x05, // syscall（到達したら失敗）
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // kernel_sigaction {handler=0x1100, flags=SA_RESTORER,
    // restorer=0x1120, mask=0}。ハンドラは戻らず exit する。
    let mut act = [0u8; 32];
    act[0..8].copy_from_slice(&0x1100u64.to_le_bytes());
    act[8..16].copy_from_slice(&polyisa_os_linux::x86::SA_RESTORER.to_le_bytes());
    act[16..24].copy_from_slice(&0x1120u64.to_le_bytes());
    env.backend.mem.write(VirtAddr(0x1800), &act).unwrap();
    let handler: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x2A, 0x00, 0x00, 0x00, // mov rdi,42
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1100), handler).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 200, true);
    assert_eq!(out, Outcome::Exit(42));
}

#[test]
fn fs_relative_mov_sibabs() {
    // FS 上書き + REX.W 8B SIB直接番地 (MOV RDX,FS:[disp32]) を run する。
    // FS 絶対番地のため disp=target-fs_base=0x500 (RIP相対ではない)。
    // fs_base=0x1000、disp=0x500 で [0x1500] を読み、exit(低32)。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x78u8, 0x56, 0x34, 0x12, 0, 0, 0, 0])
        .unwrap();
    let prog: &[u8] = &[
        0x64, 0x48, 0x8B, 0x14, 0x25, 0x00, 0x05, 0x00, 0x00, // mov rdx,FS:[0x500] ([0x1500])
        0x48, 0x89, 0xD7, // mov rdi,rdx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x12345678)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x1234_5678));
}

#[test]
fn fs_relative_mov_sibabs_store() {
    // FS 上書き + REX.W 89 SIB直接番地 (MOV FS:[disp32],RAX) を run する。
    // fs_base=0x1000、disp=0x500 で [0x1500] へ64bit格納し、exit(0)。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, // movabs rax,0x1122334455667788
        0x64, 0x48, 0x89, 0x04, 0x25, 0x00, 0x05, 0x00, 0x00, // mov FS:[0x500],rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x1500), &mut back, data_access())
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344_5566_7788);
}

#[test]
fn fs_relative_mov_sibabs_store_imm32() {
    // FS 上書き + C7 SIB 直接番地 (MOV FS:[disp32],imm32) を run する。
    // fs_base=0x1000、disp=0x500 で [0x1500]=0x11223344 になり、exit(0)。
    // SIB=0x25 (no_index) の mod=00 形。fetch 長 11B+接頭辞の経路検証も兼ねる。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let prog: &[u8] = &[
        0x64, 0xC7, 0x04, 0x25, 0x00, 0x05, 0x00, 0x00, 0x44, 0x33, 0x22,
        0x11, // movl $0x11223344,FS:[0x500]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1500), &mut back, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn fs_relative_mov_sibabs_store_imm8() {
    // FS 上書き + 88 SIB 直接番地 (MOV FS:[disp32],r8) を run する。
    // fs_base=0x1000、disp=0x611、AL=0x77 -> [0x1611]=0x77、exit(0)。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0x77);
    let prog: &[u8] = &[
        0x64, 0x88, 0x04, 0x25, 0x11, 0x06, 0x00, 0x00, // mov FS:[0x611],al
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x1611), &mut back, data_access())
        .unwrap();
    assert_eq!(back, [0x77u8]);
}

#[test]
fn fs_relative_add_sibabs() {
    // FS 上書き + REX.W 03 SIB 直接番地 (ADD RDX,FS:[disp32]) を run する。
    // fs_base=0x1000、disp=0 として [0x1000]=0x40 を RDX=0x10 に加え、exit(0x50)。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    env.backend.set(Gpr(2).state(), 0x10);
    let prog: &[u8] = &[
        0x64, 0x48, 0x03, 0x14, 0x25, 0x00, 0x00, 0x00, 0x00, // add rdx,FS:[0x0]
        0x48, 0x89, 0xD7, // mov rdi,rdx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x50)
    ];
    env.backend.mem.write(VirtAddr(0x1010), prog).unwrap();
    let out = run_mode(&mut env, 0x1010, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x50));
}

#[test]
fn fs_relative_mov_eax_memnd() {
    // FS 上書き + 8B mod=00 [base] (MOV EAX,FS:[RAX]) を run する。
    let mut sys = Linux::x86_64();
    let mut env = bare();
    env.backend.set(sem::fs_base_ref(), 0x1000);
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x1234_5678u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x00, 0x05, 0x00, 0x00, // mov rax,0x500
        0x64, 0x8B, 0x00, // mov eax,FS:[rax]
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x1234_5678));
}

#[test]
fn parent_sets_child_group_before_the_slice_ends() {
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_at = code.len();
    code[jnz_at + 1] = u8::try_from(parent_at - (jnz_at + 2)).unwrap();
    code.extend_from_slice(&[0x48, 0x89, 0xC7, 0x48, 0x89, 0xC6]);
    push_mov_imm(&mut code, 0xC0, 109);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let fail_set = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC0, 121);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x89, 0xC3, 0x48, 0x89, 0xC6]);
    push_mov_imm(&mut code, 0xC7, 0);
    push_mov_imm(&mut code, 0xC0, 109);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let fail_join = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC7, 0);
    push_mov_imm(&mut code, 0xC0, 121);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x39, 0xD8]);
    let fail_cmp = code.len();
    code.extend_from_slice(&[0x75, 0]);
    code.extend_from_slice(&[0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    let fail_at = code.len();
    code[fail_set + 1] = u8::try_from(fail_at - (fail_set + 2)).unwrap();
    code[fail_join + 1] = u8::try_from(fail_at - (fail_join + 2)).unwrap();
    code[fail_cmp + 1] = u8::try_from(fail_at - (fail_cmp + 2)).unwrap();
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 1);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 8_000, true);
    assert_eq!(out, Outcome::Exit(2));
}

#[test]
fn parent_sigkill_stops_a_looping_child() {
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    code.extend_from_slice(&[0xEB, 0xFE]);
    let parent_at = code.len();
    code[jnz_at + 1] = u8::try_from(parent_at - (jnz_at + 2)).unwrap();
    code.extend_from_slice(&[0x48, 0x89, 0xC7]);
    code.extend(std::iter::repeat_n(0x90, (SCHED_SLICE + 16) as usize));
    push_mov_imm(&mut code, 0xC6, 9);
    push_mov_imm(&mut code, 0xC0, 62);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC6, 0x1800);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05, 0x8B, 0x06, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 8_000, true);
    assert_eq!(out, Outcome::Exit(9));
}

#[test]
fn child_runs_across_a_step_slice_before_wait() {
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 6, rwx).unwrap();
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 7);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_at = code.len();
    code[jnz_at + 1] = u8::try_from(parent_at - (jnz_at + 2)).unwrap();
    code.extend_from_slice(&[0x48, 0x89, 0xC7]);
    code.extend(std::iter::repeat_n(0x90, (SCHED_SLICE + 16) as usize));
    push_mov_imm(&mut code, 0xC6, 0x1800);
    push_mov_imm(&mut code, 0xC2, 1);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jz_at = code.len();
    code.extend_from_slice(&[0x74, 0]);
    code.extend_from_slice(&[0x8B, 0x06, 0xC1, 0xE8, 0x08, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    let fail_at = code.len();
    code[jz_at + 1] = u8::try_from(fail_at - (jz_at + 2)).unwrap();
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 1);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 2 * SCHED_SLICE + 1_000, true);
    assert_eq!(out, Outcome::Exit(7));
}

#[test]
fn parent_reaps_two_children() {
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 3, rwx).unwrap();
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_a = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 3);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_a = code.len();
    code[jnz_a + 1] = u8::try_from(parent_a - (jnz_a + 2)).unwrap();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_b = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 4);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_b = code.len();
    code[jnz_b + 1] = u8::try_from(parent_b - (jnz_b + 2)).unwrap();
    push_mov_imm(&mut code, 0xC7, u32::MAX);
    push_mov_imm(&mut code, 0xC6, 0x3100);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC7, u32::MAX);
    push_mov_imm(&mut code, 0xC6, 0x3104);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC7, 0);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 4_000, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut st = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x3100), &mut st, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(st[0..4].try_into().unwrap()), 3 << 8);
    assert_eq!(u32::from_le_bytes(st[4..8].try_into().unwrap()), 4 << 8);
}

#[test]
fn parent_receives_exec_child_exit_code() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("polyisa-exit42");
    std::fs::write(&file, exit_elf(42)).unwrap();
    let path = file.to_str().unwrap();

    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 3, rwx).unwrap();

    let path_addr = 0x2000u64;
    let argv_addr = 0x2100u64;
    let envp_addr = 0x2200u64;
    let status_addr = 0x3000u64;
    env.backend
        .mem
        .write(VirtAddr(path_addr), path.as_bytes())
        .unwrap();
    let mut argv = [0u8; 16];
    argv[..8].copy_from_slice(&path_addr.to_le_bytes());
    env.backend.mem.write(VirtAddr(argv_addr), &argv).unwrap();
    env.backend
        .mem
        .write(VirtAddr(envp_addr), &[0u8; 8])
        .unwrap();

    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jne_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    let child_at = code.len();
    push_mov_imm(&mut code, 0xC0, 59);
    push_mov_imm(&mut code, 0xC7, path_addr as u32);
    push_mov_imm(&mut code, 0xC6, argv_addr as u32);
    push_mov_imm(&mut code, 0xC2, envp_addr as u32);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 127);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_at = code.len();
    code[jne_at + 1] = u8::try_from(parent_at - child_at).unwrap();
    code.extend_from_slice(&[0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC6, status_addr as u32);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05, 0x8B, 0x06, 0xC1, 0xE8, 0x08, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);

    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 1000, true);
    assert_eq!(out, Outcome::Exit(42));
}

#[test]
fn wait4_wnohang_leaves_child_then_reaps() {
    use polyisa_os_linux::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let child_code: &[u8] = &[
        0x48, 0xC7, 0xC0, 60, 0, 0, 0, // mov rax, 60
        0x48, 0xC7, 0xC7, 9, 0, 0, 0, // mov rdi, 9
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1002), child_code).unwrap();
    set64(&mut env, Gpr(0), abi::CLONE);
    set64(&mut env, Gpr(7), 17);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let child = get64(&mut env, Gpr(0));
    // WNOHANG では子を走らせず 0 を返す。ECHILD ではない。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x1800);
    set64(&mut env, Gpr(2), 1);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    assert_eq!(get64(&mut env, Gpr(0)), 0);
    assert!(sys.task_pids().contains(&child));
    // ブロックする wait4 は、実行ループが子を走らせてから回収する。
    set64(&mut env, Gpr(0), abi::WAIT4);
    set64(&mut env, Gpr(7), child);
    set64(&mut env, Gpr(6), 0x1800);
    set64(&mut env, Gpr(2), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Blocked));
    let entry = eip_of(&mut env);
    let _ = run_mode(&mut env, entry, &mut sys, 100, true);
    let mut st = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x1800), &mut st, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(st), 9 << 8);
    assert!(!sys.task_pids().contains(&child));
}

#[test]
fn child_blocks_on_pipe_until_parent_writes() {
    use polyisa_os_linux::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 6, rwx).unwrap();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut fds = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x1800), &mut fds, data_access())
        .unwrap();
    assert_eq!(u32::from_le_bytes(fds[0..4].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(fds[4..8].try_into().unwrap()), 4);
    env.backend.mem.write(VirtAddr(0x1900), b"A").unwrap();

    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC7, 3);
    push_mov_imm(&mut code, 0xC6, 0x1810);
    push_mov_imm(&mut code, 0xC2, 1);
    push_mov_imm(&mut code, 0xC0, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x8B, 0x06, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_at = code.len();
    code[jnz_at + 1] = u8::try_from(parent_at - (jnz_at + 2)).unwrap();
    code.extend(std::iter::repeat_n(0x90, (SCHED_SLICE + 16) as usize));
    push_mov_imm(&mut code, 0xC7, 4);
    push_mov_imm(&mut code, 0xC6, 0x1900);
    push_mov_imm(&mut code, 0xC2, 1);
    push_mov_imm(&mut code, 0xC0, 1);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC7, u32::MAX);
    push_mov_imm(&mut code, 0xC6, 0x1A00);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05, 0x8B, 0x06, 0xC1, 0xE8, 0x08, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 2 * SCHED_SLICE + 1_000, true);
    assert_eq!(out, Outcome::Exit(u64::from(b'A')));
}

#[test]
fn wait_and_empty_read_stop_as_deadlock() {
    use polyisa_os_linux::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x1800);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_at = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC7, 3);
    push_mov_imm(&mut code, 0xC6, 0x1810);
    push_mov_imm(&mut code, 0xC2, 1);
    push_mov_imm(&mut code, 0xC0, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    let parent_at = code.len();
    code[jnz_at + 1] = u8::try_from(parent_at - (jnz_at + 2)).unwrap();
    push_mov_imm(&mut code, 0xC7, u32::MAX);
    push_mov_imm(&mut code, 0xC6, 0);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 8_000, true);
    assert_eq!(out, Outcome::Deadlock);
}

#[test]
fn sibling_kill_wakes_a_waiting_parent() {
    use polyisa_os_linux::x86_64 as abi;
    let mut sys = Linux::x86_64();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    set64(&mut env, Gpr(0), abi::PIPE2);
    set64(&mut env, Gpr(7), 0x1700);
    set64(&mut env, Gpr(6), 0);
    assert!(matches!(sys.handle_trap(&mut env, 0), TrapOutcome::Handled));
    let mut code = Vec::new();
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_a = code.len();
    code.extend_from_slice(&[0x75, 0]);
    push_mov_imm(&mut code, 0xC7, 3);
    push_mov_imm(&mut code, 0xC6, 0x1810);
    push_mov_imm(&mut code, 0xC2, 1);
    push_mov_imm(&mut code, 0xC0, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    push_mov_imm(&mut code, 0xC0, 60);
    push_mov_imm(&mut code, 0xC7, 0);
    code.extend_from_slice(&[0x0F, 0x05]);
    let after_a = code.len();
    code[jnz_a + 1] = u8::try_from(after_a - (jnz_a + 2)).unwrap();
    code.extend_from_slice(&[0x48, 0x89, 0xC3]);
    push_mov_imm(&mut code, 0xC0, 56);
    push_mov_imm(&mut code, 0xC7, 17);
    push_mov_imm(&mut code, 0xC6, 0);
    code.extend_from_slice(&[0x0F, 0x05, 0x48, 0x85, 0xC0]);
    let jnz_b = code.len();
    code.extend_from_slice(&[0x75, 0]);
    code.extend_from_slice(&[0x48, 0x89, 0xDF]);
    push_mov_imm(&mut code, 0xC6, 9);
    push_mov_imm(&mut code, 0xC0, 62);
    code.extend_from_slice(&[0x0F, 0x05, 0xEB, 0xFE]);
    let parent_at = code.len();
    code[jnz_b + 1] = u8::try_from(parent_at - (jnz_b + 2)).unwrap();
    push_mov_imm(&mut code, 0xC7, u32::MAX);
    push_mov_imm(&mut code, 0xC6, 0x1820);
    push_mov_imm(&mut code, 0xC2, 0);
    push_mov_imm(&mut code, 0xC0, 61);
    code.extend_from_slice(&[0x0F, 0x05, 0x8B, 0x06, 0x48, 0x89, 0xC7]);
    push_mov_imm(&mut code, 0xC0, 60);
    code.extend_from_slice(&[0x0F, 0x05]);
    env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
    let out = run_mode(&mut env, 0x1000, &mut sys, 8_000, true);
    assert_eq!(out, Outcome::Exit(9));
}
#[test]
fn jit_invalid_lock_raises_ud_instead_of_executing() {
    // lock mov eax,[eax] はメモリ宛て RMW ではないので #UD。
    // legacy decoder が接頭辞を捨てて実行する経路と分離できていることを、
    // JIT 側でも確認する。#UD は Linux パーソナリティで SIGILL に
    // 変換され、ゲストはシグナルで終了する（interp も同じ）。
    let mk = || {
        let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xF0, 0x8B, 0x00])
            .unwrap();
        env
    };
    // インタプリタの結果を正とする。
    let mut env = mk();
    let mut sys = Linux::x86_64();
    let interp = run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        4,
        true,
        polyisa_guest_x86::DEFAULT_FEATS,
        &polyisa_guest_x86::DEFAULT_PARAMS,
    );
    assert!(matches!(interp, Outcome::Exit(4)), "interp: {interp:?}");
    let mut env = mk();
    let mut sys = Linux::x86_64();
    let mut jit = polyisa_jit::Jit::new();
    jit.set_threshold(1);
    let out = run_mode_ex_jit(
        &mut env,
        0x1000,
        &mut sys,
        4,
        true,
        polyisa_guest_x86::DEFAULT_FEATS,
        &polyisa_guest_x86::DEFAULT_PARAMS,
        &mut jit,
    );
    assert_eq!(out, interp, "jit は interp と同じ結末のはず");
}

/// 差分テスト用の環境。コードは 0x1000（RWX）、データ/スタックは
/// 0x4000 から 8 ページ。レジスタはデータ領域を指す値で埋める。
fn diff_env(code: &[u8]) -> BareEnv {
    let mut env = bare();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x4000), 8, Perms::RW).unwrap();
    let pat: Vec<u8> = (0..0x8000usize)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    env.backend.mem.write(VirtAddr(0x4000), &pat).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), code).unwrap();
    for r in 0..16u8 {
        let v = 0x4010u64 + u64::from(r) * 0x111;
        sem::write64(&mut env.backend, Gpr(r), v);
    }
    // rsp はデータ領域の中ほどへ。
    sem::write64(&mut env.backend, Gpr(4), 0x7000);
    env.backend.set(sem::eflags_ref(), 0x202);
    env.backend.set(sem::eip_ref(), 0x1000);
    env
}

/// 全状態の差分を文字列で返す（一致なら None）。
fn diff_state(a: &mut BareEnv, b: &mut BareEnv) -> Option<String> {
    let mut diffs = Vec::new();
    if a.pc != b.pc {
        diffs.push(format!("pc {:#x} vs {:#x}", a.pc, b.pc));
    }
    let (ea, eb) = (eip_of(a), eip_of(b));
    if ea != eb {
        diffs.push(format!("eip {ea:#x} vs {eb:#x}"));
    }
    for r in 0..16u8 {
        let va = sem::read64(&mut a.backend, Gpr(r));
        let vb = sem::read64(&mut b.backend, Gpr(r));
        if va != vb {
            diffs.push(format!("r{r} {va:#x} vs {vb:#x}"));
        }
    }
    let fa = a.backend.get(sem::eflags_ref());
    let fb = b.backend.get(sem::eflags_ref());
    if fa != fb {
        diffs.push(format!("eflags {fa:#x} vs {fb:#x}"));
    }
    let mut ma = vec![0u8; 0x8000];
    let mut mb = vec![0u8; 0x8000];
    a.backend
        .mem
        .read(VirtAddr(0x4000), &mut ma, data_access())
        .unwrap();
    b.backend
        .mem
        .read(VirtAddr(0x4000), &mut mb, data_access())
        .unwrap();
    if ma != mb {
        let k = ma.iter().zip(&mb).position(|(x, y)| x != y).unwrap();
        diffs.push(format!("mem[{k:#x}] {:#x} vs {:#x}", ma[k], mb[k]));
    }
    (!diffs.is_empty()).then(|| diffs.join("; "))
}

/// 1 命令差分の分類。
#[derive(Debug)]
enum DiffKind {
    /// 両経路で状態一致。
    Same,
    /// map が実行成功、列挙経路は未対応（カバレッジ拡大。差分ではない）。
    MapOnly,
    /// 列挙経路は実行成功、map が失敗（回帰）。
    Regress(String),
    /// 両方失敗だが内容が違う。
    ExitDiff(String),
    /// 両方成功だが状態が違う。
    StateDiff(String),
}

/// `code`（15バイト）を map 経路と列挙経路で 1 命令だけ実行して比較。
/// None: map が扱わず列挙経路へ落ちる（スキップ）。
fn diff_one(code: &[u8], is64: bool) -> Option<DiffKind> {
    let mut a = diff_env(code);
    let mut b = diff_env(code);
    let mut sa = Linux::x86_64();
    let mut sb = Linux::x86_64();
    let mut h = std::collections::VecDeque::new();
    let ra = step_x86_legacy(&mut a, &mut sa, is64, 0, &mut h);
    let mut h = std::collections::VecDeque::new();
    let rb = step_x86_map(&mut b, &mut sb, if is64 { 64 } else { 32 }, 0, &mut h)?;
    Some(match (&ra, &rb) {
        (Ok(()), Ok(())) => match diff_state(&mut a, &mut b) {
            Some(d) => DiffKind::StateDiff(d),
            None => DiffKind::Same,
        },
        (Err(_), Ok(())) => DiffKind::MapOnly,
        (Ok(()), Err(y)) => DiffKind::Regress(format!("map failed: {y:?}")),
        (Err(x), Err(y)) => {
            // 両方 Unimplemented なら失敗は同等（word の報告形式は経路で異なる）。
            let unimp = |e: &Outcome| matches!(e, Outcome::Unimplemented { .. });
            if format!("{x:?}") == format!("{y:?}") || (unimp(x) && unimp(y)) {
                DiffKind::Same
            } else {
                DiffKind::ExitDiff(format!("outcome {x:?} vs {y:?}"))
            }
        }
    })
}

/// 被演算子バイトのバリエーション。modrm（+SIB）と後続 8 バイトの組。
fn modrm_cases() -> Vec<Vec<u8>> {
    let tail: &[u8] = &[0x10, 0x00, 0x00, 0x00, 0x5a, 0xa5, 0x11, 0x22];
    let mut v = Vec::new();
    // mod=11（レジスタ直接）: reg/rm 総当たりの抜粋
    for reg in [0u8, 1, 3, 7] {
        for rm in [0u8, 1, 3, 4, 5, 6, 7] {
            let mut c = vec![0xC0 | (reg << 3) | rm];
            c.extend_from_slice(tail);
            v.push(c);
        }
    }
    // mod=00: [reg], SIB, disp32
    for rm in [0u8, 1, 2, 3, 6, 7] {
        let mut c = vec![rm];
        c.extend_from_slice(tail);
        v.push(c);
    }
    // RIP 相対 / disp32
    let mut c = vec![0x05];
    c.extend_from_slice(tail);
    v.push(c);
    // SIB: [rax], [rax+rcx*2], baseなし disp32, [rsp]
    for sib in [0x00u8, 0x48, 0x05, 0x24, 0x84, 0x65, 0x94] {
        let mut c = vec![0x04, sib];
        c.extend_from_slice(tail);
        v.push(c);
    }
    // mod=01 disp8 / mod=10 disp32（reg=0 と reg=5）
    for m in [0x40u8, 0x45, 0x68, 0x80, 0x85, 0xA8] {
        let mut c = vec![m];
        c.extend_from_slice(tail);
        v.push(c);
    }
    v
}

/// map 経路と列挙経路で 1 命令ずつ実行し、状態が異なる組合せを報告する。
/// 段階13の移行カバレッジを兼ねる回帰基盤。残差分は列挙経路側の
/// 既知の近似（接頭辞の長・disp32 無視・16ビット上位クリア等）なので
/// 診断専用とし、`cargo test -- --ignored` で実行する。
#[test]
#[ignore = "diagnostic"]
fn map_path_matches_legacy_smoke() {
    let prefixes: &[&[u8]] = &[&[], &[0x48], &[0x44], &[0x41], &[0x4f], &[0x66], &[0xf3]];
    let cases = modrm_cases();
    let mut diffs: Vec<(String, String)> = Vec::new();
    let mut handled = 0usize;
    for op in 0u16..=0x1ff {
        let opb: Vec<u8> = if op < 0x100 {
            vec![op as u8]
        } else {
            vec![0x0f, (op & 0xff) as u8]
        };
        for p in prefixes {
            for c in &cases {
                let mut code = Vec::with_capacity(16);
                code.extend_from_slice(p);
                code.extend_from_slice(&opb);
                code.extend_from_slice(c);
                code.resize(15, 0x90);
                match diff_one(&code, true) {
                    Some(DiffKind::StateDiff(d))
                    | Some(DiffKind::Regress(d))
                    | Some(DiffKind::ExitDiff(d)) => {
                        handled += 1;
                        let key = format!(
                            "{:02x?}:{}",
                            &code[..3.min(code.len())],
                            d.split_whitespace().next().unwrap_or("")
                        );
                        diffs.push((key, format!("{:02x?}: {d}", &code[..8.min(code.len())])));
                    }
                    Some(DiffKind::Same) | Some(DiffKind::MapOnly) => handled += 1,
                    None => {}
                }
            }
        }
    }
    // 差分の要約を出して失敗させる。集計は命令の先頭と差分種別で。
    let n = diffs.len();
    let mut by_head: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (k, _) in &diffs {
        *by_head.entry(k.clone()).or_default() += 1;
    }
    let mut tops: Vec<_> = by_head.iter().collect();
    tops.sort_by_key(|(_, c)| core::cmp::Reverse(*c));
    let report = tops
        .iter()
        .take(400)
        .map(|(k, c)| {
            let ex = diffs.iter().find(|(dk, _)| dk == *k).unwrap();
            format!("x{c} {k} e.g. {}", ex.1)
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(diffs.is_empty(), "{n} diffs / {handled} handled\n{report}");
}

#[test]
fn map_decode_probe() {
    let modes = polyisa_guest_x86::MODE_M64
        | (polyisa_guest_x86::MODE_OPD_O32 << polyisa_guest_x86::MODE_OPD_SHIFT)
        | (polyisa_guest_x86::MODE_ADR_A64 << polyisa_guest_x86::MODE_ADR_SHIFT);
    for code in [
        &[0x48, 0x8b, 0x7f, 0xf0][..],
        &[0x48, 0x89, 0xd7][..],
        &[0x50][..],
        &[0xe8, 0x10, 0, 0, 0][..],
        &[0x74, 0x05][..],
        &[0xc3][..],
        &[0x0f, 0x05][..],
    ] {
        let d = polyisa_guest_x86::decode_map(code, modes, polyisa_guest_x86::DEFAULT_FEATS);
        eprintln!("{code:02x?} -> {d:?}");
    }
}

/// busybox のような実 ELF を指定ステップ数だけ実行し、各ステップ後の
/// (eip, GPR, eflags) を記録する。map 経路と列挙経路の最初の分岐点を
/// 見つけるための診断基盤。
fn trace_prog(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    use_map: bool,
    limit: usize,
) -> (Vec<(u32, [u64; 16], u32)>, String) {
    use polyisa_mem::{PAGE_SIZE, Perms, VirtAddr};
    let ehdr = polyisa_loader::elf::parse_ehdr(bytes).unwrap();
    let phdrs = polyisa_loader::elf::parse_phdrs(bytes, &ehdr).unwrap();
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    polyisa_loader::elf::load_segments(bytes, &phdrs, &mut env.backend.mem).unwrap();
    let mut sys = Linux::x86_64();
    let mut image_end = 0u64;
    for ph in &phdrs {
        if ph.seg_type == 1 {
            image_end = image_end.max(ph.vaddr.saturating_add(ph.memsz));
        }
    }
    sys.init_brk(image_end);
    sys.exe_path = absolutize_exe_path(prog);
    let top = 0x7fff_0000u64;
    let mut arg_bytes = vec![prog.as_bytes().to_vec()];
    for a in argv {
        arg_bytes.push(a.as_bytes().to_vec());
    }
    let (img, sp) = polyisa_os_linux::build_initial_stack(top, &arg_bytes, &[], &[(6, 0x1000)]);
    const STACK_SIZE: u64 = 8 * 1024 * 1024;
    let base = top - STACK_SIZE;
    let end = top.next_multiple_of(PAGE_SIZE);
    env.backend
        .mem
        .map(
            VirtAddr(base),
            (end - base) / PAGE_SIZE,
            Perms(Perms::R.0 | Perms::W.0),
        )
        .unwrap();
    env.backend.mem.write(VirtAddr(sp), &img).unwrap();
    sem::write64(&mut env.backend, Gpr(4), sp);
    env.backend.set(sem::fcw_ref(), 0x037F);
    env.backend.set(sem::ftw_ref(), 0xffffu16);
    env.backend.set(sem::mxcsr_ref(), 0x1F80);
    // OSXSAVE=1 を報告するので XCR0 は OS が x87+SSE を有効化した
    // 後の 3 で始める（実機のリセット値は 1）。
    env.backend.set(sem::xcr0_ref(), 3);
    // XCOMP の対応・許可マスク（既定モデル = amx_tile なしの 3）。
    env.backend.set(sem::xcomp_supp_ref(), 3);
    env.backend.set(sem::xcomp_perm_ref(), 3);
    env.backend.set(sem::eip_ref(), ehdr.entry as u32);
    env.backend.addr_mask = u64::MAX;
    let _ = sys.on_block(&mut env);
    let mut rec = Vec::new();
    let mut last = String::new();
    for _ in 0..limit {
        let mut h = std::collections::VecDeque::new();
        let r = if use_map {
            match step_x86_map(&mut env, &mut sys, 64, 0, &mut h) {
                Some(r) => r,
                None => {
                    let mut h = std::collections::VecDeque::new();
                    step_x86_legacy(&mut env, &mut sys, true, 0, &mut h)
                }
            }
        } else {
            step_x86_legacy(&mut env, &mut sys, true, 0, &mut h)
        };
        let mut g = [0u64; 16];
        for (i, x) in g.iter_mut().enumerate() {
            *x = sem::read64(&mut env.backend, Gpr(i as u8));
        }
        rec.push((eip_of(&mut env), g, env.backend.get(sem::eflags_ref())));
        if let Err(o) = r {
            last = format!("{o:?}");
            break;
        }
    }
    (rec, last)
}

/// 実バイナリの両経路トレースを比較し、最初の分岐を報告する。
/// POLYISA_BB でバイナリを指定する。診断専用。
#[test]
#[ignore = "diagnostic"]
fn trace_first_divergence() {
    let Some(path) = std::env::var_os("POLYISA_BB") else {
        return;
    };
    let path = path.to_string_lossy().into_owned();
    let bytes = std::fs::read(&path).unwrap();
    let argv: Vec<String> = std::env::var("POLYISA_ARGV")
        .unwrap_or_else(|_| "seq\n1\n3".into())
        .split('\n')
        .map(String::from)
        .collect();
    let limit = 200_000;
    let (a, ea) = trace_prog(&bytes, &path, &argv, false, limit);
    let (b, eb) = trace_prog(&bytes, &path, &argv, true, limit);
    eprintln!("legacy steps={} end={}", a.len(), ea);
    eprintln!("map    steps={} end={}", b.len(), eb);
    for (i, (x, y)) in a.iter().zip(&b).enumerate() {
        if x != y {
            eprintln!("first divergence at step {i}:");
            eprintln!("  legacy eip={:#x} eflags={:#x}", x.0, x.2);
            eprintln!("  map    eip={:#x} eflags={:#x}", y.0, y.2);
            for r in 0..16 {
                if x.1[r] != y.1[r] {
                    eprintln!("    r{r}: {:#x} vs {:#x}", x.1[r], y.1[r]);
                }
            }
            // 前のステップの eip が分岐の原因命令。
            if i > 0 {
                eprintln!("  prev eip={:#x}", a[i - 1].0);
            }
            return;
        }
    }
    eprintln!("no divergence in {} steps", a.len().min(b.len()));
}

#[test]
fn diff_probe_shr() {
    for code in [
        &[0x48, 0x83, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00][..],
        &[0x48, 0xff, 0x00, 0x10, 0x00, 0x00, 0x00, 0x5a][..],
        &[0x48, 0x11, 0x40, 0x10, 0x00, 0x00, 0x00, 0x5a][..],
        &[0x4f, 0xd1, 0xc9, 0x10, 0x00, 0x00, 0x00, 0x5a][..],
        &[0x0f, 0xb1, 0xd8, 0x10, 0x00, 0x00, 0x00, 0x5a][..],
        &[0x0f, 0xb1, 0x18, 0x10, 0x00, 0x00, 0x00, 0x5a][..],
        &[0x5a][..],
    ] {
        let mut c = code.to_vec();
        c.resize(15, 0x90);
        eprintln!("{code:02x?} -> {:?}", diff_one(&c, true));
    }
}

#[test]
fn diff_probe_ah() {
    let mut a = diff_env(&[0x80, 0xcc, 0x0c]);
    let mut b = diff_env(&[0x80, 0xcc, 0x0c]);
    // rax = 0x837f (AH=0x83)
    sem::write64(&mut a.backend, Gpr(0), 0x837f);
    sem::write64(&mut b.backend, Gpr(0), 0x837f);
    let mut sa = Linux::x86_64();
    let mut sb = Linux::x86_64();
    let mut h = std::collections::VecDeque::new();
    let ra = step_x86_legacy(&mut a, &mut sa, true, 0, &mut h);
    let mut h = std::collections::VecDeque::new();
    let rb = step_x86_map(&mut b, &mut sb, 64, 0, &mut h);
    eprintln!(
        "legacy: {:?} rax={:#x} eflags={:#x}",
        ra.is_ok(),
        sem::read64(&mut a.backend, Gpr(0)),
        a.backend.get(sem::eflags_ref())
    );
    eprintln!(
        "map   : {:?} rax={:#x} eflags={:#x}",
        rb.map(|r| r.is_ok()),
        sem::read64(&mut b.backend, Gpr(0)),
        b.backend.get(sem::eflags_ref())
    );
}

#[test]
fn map_probe_80() {
    let modes = polyisa_guest_x86::MODE_M64
        | (polyisa_guest_x86::MODE_OPD_O32 << polyisa_guest_x86::MODE_OPD_SHIFT)
        | (polyisa_guest_x86::MODE_ADR_A64 << polyisa_guest_x86::MODE_ADR_SHIFT);
    let d =
        polyisa_guest_x86::decode_map(&[0x80, 0xcc, 0x0c], modes, polyisa_guest_x86::DEFAULT_FEATS);
    eprintln!("{d:?}");
}
