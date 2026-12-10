// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 分岐・ジャンプ・呼出・ループ・条件転送命令の実行テストである（JMP・CALL・LOOP・CMOVcc・SETcc）。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn self_loop_hits_step_limit_without_advancing() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    // JMP rel8 -2：自分自身に飛ぶ。taken でも eip は進まない。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xEB, 0xFE])
        .unwrap();
    let out = run_x86::run(&mut env, 0x1000, &mut ExitOne, 100);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1000 });
}

#[test]
fn run_lea_and_logic_branch() {
    // LEA/AND/OR/CMP/JE を run 経由で回し、taken で exit(48) する。
    // 0x1000: B8 10 00 00 00  mov eax,0x10
    // 0x1005: 50             push eax
    // 0x1006: 59             pop ecx
    // 0x1007: 53             push ebx
    // 0x1008: 5B             pop ebx (placeholder, replaced below)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x100);
    let prog: &[u8] = &[
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x59, // pop ecx (ecx=0x10)
        0x53, // push ebx (ebx=0x100)
        0x5B, // pop ebx
        0x8D, 0x43, 0x20, // lea eax,[ebx+0x20] (eax=0x120)
        0x21, 0xC8, // and eax,ecx (eax=0x10)
        0x09, 0xC8, // or eax,ecx (eax=0x10)
        0x39, 0xC8, // cmp eax,ecx (ZF=1)
        0x74, 0x05, // je +5 -> 0x101a
        0xB8, 0x63, 0x00, 0x00, 0x00, // mov eax,99 (skipped)
        0x50, // push eax (eax=0x10)
        0x5B, // pop ebx (ebx=0x10)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(0x10)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x10));
}

// Covers: REQ-X86-0234 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0240 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0247 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_signed_branch() {
    // CMP+JL を run 経由で回す。-5 < 0 で taken、exit(7)。
    // mov eax,-5; cmp eax,0; jl +5 -> mov eax,7 を実行;
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(7)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0xFB, 0xFF, 0xFF, 0xFF, // mov eax,-5
        0x3D, 0x00, 0x00, 0x00, 0x00, // cmp eax,0
        0x7C, 0x05, // jl +5 -> 0x1011
        0xB8, 0x63, 0x00, 0x00, 0x00, // mov eax,99 (skipped)
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax,7
        0x50, // push eax
        0x5B, // pop ebx (ebx=7)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(7)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(7));
}

#[test]
fn run_gas_absorbed_cell() {
    // 実アセンブラ由来のバイト列をそのまま埋め込んだ統合テスト。
    // 由来：Binutils GAS (as --32) + ld -m elf_x86_32 でリンクした静的 x86-32 バイナリの
    // .text（leal cell,%ebx / movl $0x77,%eax / mov %eax,(%ebx) / mov (%ebx),%eax /
    // mov %eax,%ebx / movl $1,%eax / int $0x80）。cell = 0x804b028。
    // gas は disp8=0 を mod=00（89 03 / 8B 03）に畳む。dst=EBX の LEA を含む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .map(VirtAddr(0x804b000), 1, Perms::RW)
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x8D, 0x1D, 0x28, 0xB0, 0x04, 0x08, // lea ebx,[0x804b028]
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x03, // mov [ebx],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x03, // mov eax,[ebx]
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_rex64_gas_absorbed() {
    // 実アセンブラ由来の x86-64 バイト列をそのまま埋め込んだ統合テスト。
    // 由来：Binutils GAS + ld の静的 x86-64 バイナリの .text
    // （lea rsi,[rip+msg] / mov rdi,1 / mov rdx,13 / mov rax,1 / syscall /
    // mov rdi,7 / mov rax,60 / syscall）。コードを 0x1000 に置くため
    // msg は 0x1007+0x2029 = 0x3030 に写像する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x3030), b"Hello, poly!\n")
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x8D, 0x35, 0x29, 0x20, 0x00, 0x00, // lea rsi,[rip+0x2029]
        0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov rdi,1
        0x48, 0xC7, 0xC2, 0x0D, 0x00, 0x00, 0x00, // mov rdx,13
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, // mov rax,1 (write)
        0x0F, 0x05, // syscall
        0x48, 0xC7, 0xC7, 0x07, 0x00, 0x00, 0x00, // mov rdi,7
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60 (exit)
        0x0F, 0x05, // syscall -> exit(7)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = polyisa_os_linux::x86::Linux::x86_64();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(7));
}

#[test]
fn run_cmova_reg_direct() {
    // run 経由で 0F47 reg-direct (CMOVA ECX,EDX) を回す。
    // ECX=1、EDX=2、CF=0/ZF=0 なので ECX=2 になり exit(2)。
    // fetch/decode/dispatch のレジスタ抽出 (0F系) の検証も兼ねる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0x50, // push eax
        0x59, // pop ecx (ecx=1)
        0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax,2
        0x50, // push eax
        0x5A, // pop edx (edx=2)
        0x0F, 0x47, 0xCA, // cmova ecx,edx (ecx=2)
        0x51, // push ecx
        0x5B, // pop ebx (ebx=2)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(2)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(2));
}

#[test]
fn run_cmovae_reg_direct() {
    // run 経由で 0F43 reg-direct (CMOVAE ECX,EDX) を回す。
    // ECX=1、EDX=2、CF=0 なので ECX=2 になり exit(2)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0x50, // push eax
        0x59, // pop ecx (ecx=1)
        0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax,2
        0x50, // push eax
        0x5A, // pop edx (edx=2)
        0x0F, 0x43, 0xCA, // cmovae ecx,edx (ecx=2)
        0x51, // push ecx
        0x5B, // pop ebx (ebx=2)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(2)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(2));
}

// Covers: REQ-X86-0494 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_cmovne_r64_sibd() {
    // run 経由で REX.W 0F 45 44 24 50 (CMOVNE RAX,0x50(%rsp)) を回す。
    // ZF=0 で [0x2050] を RAX に移し、exit(RAX下位の0x78)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2050), &0x78u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x0F, 0x45, 0x44, 0x24, 0x50, // cmovne rax,0x50(%rsp) (ZF=0)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x78)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x78));
}

// Covers: REQ-X86-0243 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0245 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_nopl_mem8() {
    // run 経由で 0F 1F 40 00 (NOPL [rax]) を回す。
    // 何もせず exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x0F, 0x1F, 0x40, 0x00, // nopl [rax]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0497 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_sete_m8_mem32() {
    // run 経由で 0F 94 85 0B FB FF FF (SETE -0x4F5(%rbp)) を回す。
    // RBP=0x500、ZF=1 -> [0x0B]=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x500);
    let prog: &[u8] = &[
        0x0F, 0x94, 0x85, 0x0B, 0xFB, 0xFF, 0xFF, // sete -0x4f5(%rbp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x0B),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    // ZF=0 のため [0x0B]=0 のまま。
    assert_eq!(back[0], 0);
}

#[test]
fn run_setle_m8_mem32() {
    // run 経由で 0F 9E 85 73 FD FF FF (SETLE -0x28D(%rbp)) を回す。grep 0x43e091 対応。
    // RBP=0x500、ZF=1 -> [0x273]=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let prog: &[u8] = &[
        0x0F, 0x9E, 0x85, 0x73, 0xFD, 0xFF, 0xFF, // setle -0x28d(%rbp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x273),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn run_sete_m8_mem8() {
    // run 経由で 0F 94 45 97 (SETE -0x69(%rbp)) を回す。grep 0x442245 対応。
    // RBP=0x500、ZF=1 -> [0x497]=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let prog: &[u8] = &[
        0x0F, 0x94, 0x45, 0x97, // sete -0x69(%rbp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x497),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn run_setne_m8_mem32() {
    // run 経由で 0F 95 85 C0 FD FF FF (SETNE -0x240(%rbp)) を回す。grep 0x43ddc1 対応。
    // RBP=0x2000、ZF=0 -> [0x1DC0]=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let prog: &[u8] = &[
        0x0F, 0x95, 0x85, 0xC0, 0xFD, 0xFF, 0xFF, // setne -0x240(%rbp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x1DC0),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn run_setne_m8_sibd() {
    // run 経由で 0F 95 44 F0 06 (SETNE 0x06(%rax,%rsi,8)) を回す。ls -l 対応。
    // RAX=0x2000、RSI=0x10、ZF=0 -> [0x2086]=1、eip は 0x1005 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let prog: &[u8] = &[
        0x0F, 0x95, 0x44, 0xF0, 0x06, // setne 0x06(%rax,%rsi,8)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2086),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn run_nopl_mem32() {
    // run 経由で 0F 1F 80 00 00 00 00 (NOPL [rax]) を回す。
    // 何もせず exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00, // nopl [rax]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0236 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0240 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0247 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_call_r_sibabs() {
    // 42 FF 14 E5 00 20 00 00: callq *0x2000(,%r12,8)。true 0x403f86 と同形。
    // R12=1、[0x2008]=0x1100 の exit(0) へ飛ぶ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x3800);
    env.backend.set(Gpr(12).state(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x1100u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x42, 0xFF, 0x14, 0xE5, 0x00, 0x20, 0x00, 0x00, // callq *0x2000(,%r12,8)
    ];
    let exit: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.mem.write(VirtAddr(0x1100), exit).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0235 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0240 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0247 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_jmp_r_sib() {
    // run 経由で FF 24 CA (JMP [RDX+RCX*8]) を回す。seq の停止点 0x40c83b に対応。
    // RDX=0x2000、RCX=0、[0x2000]=0x1010 -> 0x1010 へ飛び、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(2).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1010u64.to_le_bytes())
        .unwrap();
    let jmp: &[u8] = &[0xFF, 0x24, 0xCA]; // jmp [rdx+rcx*8]
    let exit: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), jmp).unwrap();
    env.backend.mem.write(VirtAddr(0x1010), exit).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_jmp_r_mem8() {
    // run 経由で FF 60 18 (JMP [RAX+0x18]) を回す。seq の停止点 0x47e635 に対応。
    // RAX=0x2000、[0x2018]=0x1010 -> 0x1010 へ飛び、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x1010u64.to_le_bytes())
        .unwrap();
    let jmp: &[u8] = &[0xFF, 0x60, 0x18]; // jmp [rax+0x18]
    let exit: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), jmp).unwrap();
    env.backend.mem.write(VirtAddr(0x1010), exit).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_call_r_memnd_rexb() {
    // run 経由で 41 FF 17 (CALL (%r15) with REX.B) を回す。find -name 0x5c3479 対応。
    // R15=0x2400、[0x2400]=0x1100 (exit 系列)、RSP=0x2800。CALL で 0x1100 へ飛び exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(15), 0x2400);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .mem
        .write(VirtAddr(0x2400), &0x1100u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x41, 0xFF, 0x17, // call (%r15)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let exit: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1100), exit).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_cmovne_r64_rip() {
    // run 経由で 48 0F 45 1D F9 0F 00 00 (CMOVNE RBX,[RIP+0xFF9]) を回す。ln 0x5a9e44 対応。
    // [0x2000]=0x1122334455667788、RBX=0、ZF=0 -> RBX=[0x2000]、exit(0)。RBX は exit 系列で潰れない。
    // RIP=0x1008 が next_rip.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0);
    let prog: &[u8] = &[
        0x48, 0x0F, 0x45, 0x1D, 0xF8, 0x0F, 0x00, 0x00, // cmovne rbx,[rip+0xFF8] -> [0x2000]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3));
    assert_eq!(v, 0x1122_3344_5566_7788);
}

#[test]
fn run_sete_byte_rip() {
    // 0F 94 05 09 10 00 00 = sete byte [rip+0x1009]。ZF のとき 1。hdparm 0x417940。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x0F, 0x94, 0x05, 0x09, 0x10, 0x00, 0x00],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0xAB, 0xCD])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut nb = [0u8; 2];
    let access = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    env.backend
        .mem
        .read(VirtAddr(0x2010), &mut nb, access)
        .unwrap();
    assert_eq!(nb, [1, 0xCD]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x40);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0xAB, 0xCD])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    env.backend
        .mem
        .read(VirtAddr(0x2010), &mut nb, access)
        .unwrap();
    assert_eq!(nb, [0, 0xCD]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
}

#[test]
fn run_cmovae_rax_rsi_disp8() {
    // 48 0F 43 46 08 = cmovae rax, [rsi+8]。CF=0 なら移す。CF=1 なら残す。旗は不変。
    // dc 0x40bc13。Ref: SPEC-X86-INTEL-SDM (v093).
    let code = [0x48u8, 0x0F, 0x43, 0x46, 0x08];
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (flags, rax) in [(0u32, 0x1111_2222_3333_4444u64), (1, 0xAAAA_BBBB_CCCC_DDDD)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(0), 0xAAAA_BBBB_CCCC_DDDD);
            polyisa_guest_x86::sem::write64(b, Gpr(6), 0x2000);
            Ok(())
        })
        .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        env.backend
            .mem
            .write(VirtAddr(0x2008), &0x1111_2222_3333_4444u64.to_le_bytes())
            .unwrap();
        env.backend.mem.write(VirtAddr(0x2010), &[0xAB]).unwrap();
        env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        let got: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
        assert_eq!(got, rax);
        let rsi: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6));
        assert_eq!(rsi, 0x2000);
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), flags);
        let mut nb = [0u8; 9];
        env.backend
            .mem
            .read(
                VirtAddr(0x2008),
                &mut nb,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(&nb[..8], &0x1111_2222_3333_4444u64.to_le_bytes());
        assert_eq!(nb[8], 0xAB);
    }
}

#[test]
fn run_cmovbe_edx_r8() {
    // 41 0F 46 10 = cmovbe edx, DWORD PTR [r8]。CF があるので移す。上位 32 は消える。gunzip 0x48a025。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(8), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0x3333_4444_1111_2222);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xAABBCCDDu32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2004), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x0F, 0x46, 0x10])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(rdx, 0xAABBCCDD);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2004),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb[0], 0xAB);
}

#[test]
fn run_cmovne_r32_sibd32_rsp() {
    // 0F 45 8C 24 88 00 00 00 は cmovne 0x88(%rsp), %ecx。free 0x44801c。
    // ZF=0、RSP=0x2000、[0x2088]=0x42、ECX=0 -> ECX=0x42、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2088), &0x42u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0); // ZF=0
    let prog: &[u8] = &[
        0x0F, 0x45, 0x8C, 0x24, 0x88, 0x00, 0x00, 0x00, // cmovne 0x88(%rsp),%ecx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 0x42);
}

#[test]
fn run_cmove_r64_sibd_moves_on_z() {
    // CMOVE RAX,[RSP+0x60] (48 0F 44 44 24 60) を64ビットで回す。
    // RSP=0x2000、[0x2060]=0x1122...、ZF=1 -> RAX=0x1122...、eip は 0x1006 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x0F, 0x44, 0x44, 0x24, 0x60])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2060), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(0));
        assert_eq!(v, 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_cmovne_r64_mem32_moves_on_nz() {
    // CMOVNE RAX,[RBP-0xA8] (48 0F 45 85 58 FF FF FF) を64ビットで回す。grep 対応。
    // RBP=0x2000、[0x1F58]=0x1122...、ZF=0 -> RAX=0x1122...、eip は 0x1008 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x48, 0x0F, 0x45, 0x85, 0x58, 0xFF, 0xFF, 0xFF],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1F58), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(0));
        assert_eq!(v, 0x1122_3344_5566_7788);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_sete_m8_sibd() {
    // run 経由で 0F 94 44 24 1F (SETE 0x1F(%rsp)) を回す。df 0x5a797e 対応。
    // RSP=0x2000、ZF=1 -> [0x201F]=1、eip は 0x1005 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let prog: &[u8] = &[
        0x0F, 0x94, 0x44, 0x24, 0x1F, // sete 0x1f(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x201F),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 1);
}

#[test]
fn run_cmovbe_mem8() {
    // 48 0F 46 6B 08 = cmovbq 8(%rbx), %rbp。ZF=1 で 0x42 を取り exit する。
    // Ref: SPEC-X86-INTEL-SDM (v093). test 0x4d2874.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x42u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000u32);
    env.backend.set(Gpr(5).state(), 7u32);
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x40u32);
    let prog: &[u8] = &[
        0x48, 0x0F, 0x46, 0x6B, 0x08, // cmovbq 8(%rbx), %rbp
        0x48, 0x89, 0xEF, // mov %rbp, %rdi
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov $60, %rax
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0x42));
}

#[test]
fn run_cmovbe_r64_sibd_rsp() {
    // 48 0F 46 5C 24 18 = cmovbe rbx, [rsp+0x18]。softlimit 0x44eece。
    // CF=1 なので [rsp+0x18] の 0x99 を rbx に移す。メモリは変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x1500);
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x11);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1518), &0x99u64.to_le_bytes())
        .unwrap();
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x1u32);
    let prog: &[u8] = &[0x48, 0x0F, 0x46, 0x5C, 0x24, 0x18];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    env.step(|b| {
        assert_eq!(polyisa_guest_x86::sem::read64(b, Gpr(3)), 0x99);
        Ok(())
    })
    .unwrap();
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1518),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 0x99);
}

#[test]
fn run_cmovge_r32_sibd_moves_when_sf_eq_of() {
    // 0F 4D 44 24 10 = cmovgel 0x10(%rsp), %eax。SF==OF のときだけ移す。seq 0x4d137a。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |flags: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(4).state(), 0x2000);
        env.backend.set(Gpr(0).state(), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        env.backend
            .mem
            .write(VirtAddr(0x2010), &0x42u32.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x0F, 0x4D, 0x44, 0x24, 0x10])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        env.backend.get(Gpr(0).state())
    };
    assert_eq!(run(0), 0x42);
    assert_eq!(run(0x880), 0x42);
    assert_eq!(run(0x80), 1);
}

#[test]
fn run_cmovne_r64_mem8() {
    // 48 0F 45 43 30 = cmovne 0x30(%rbx), %rax。ZF=0 のときだけ移す。ed 0x4b5cd8。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |flags: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        env.backend
            .mem
            .write(VirtAddr(0x2030), &0x99u64.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x48, 0x0F, 0x45, 0x43, 0x30])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0))
    };
    assert_eq!(run(0), 0x99);
    assert_eq!(run(0x40), 1);
}

#[test]
fn run_cmovs_r32_sib_rsp() {
    // 0F 48 0C 24 = cmovsl (%rsp), %ecx。SF=1 のときだけ移す。sed 0x4c9eb0。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |flags: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(4).state(), 0x2000);
        env.backend.set(Gpr(1).state(), 0x22);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x11u32.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x0F, 0x48, 0x0C, 0x24])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        env.backend.get(Gpr(1).state())
    };
    assert_eq!(run(0), 0x22);
    assert_eq!(run(0x80), 0x11);
}

#[test]
fn run_cmovl_r32_sib_rsp() {
    // 44 0F 4C 14 24 = cmovll (%rsp), %r10d。SF!=OF のときだけ移す。cut 0x492257。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |flags: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(4).state(), 0x2000);
        env.backend.set(Gpr(10).state(), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        env.backend
            .mem
            .write(VirtAddr(0x2000), &0x99u32.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x44, 0x0F, 0x4C, 0x14, 0x24])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        env.backend.get(Gpr(10).state())
    };
    assert_eq!(run(0), 1);
    assert_eq!(run(0x880), 1);
    assert_eq!(run(0x80), 0x99);
    assert_eq!(run(0x800), 0x99);
}

// Covers: REQ-X86-0238 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0239 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0240 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0246 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_loop_and_jcxz() {
    // mov ecx,2; loop $ (E2 FE); jcxz +1; int3; mov ebx,7; exit(ebx)。
    // loop は 2→1 で taken、1→0 で fall。jcxz は ecx=0 で taken。
    let prog: &[u8] = &[
        0xB9, 0x02, 0x00, 0x00, 0x00, // mov ecx,2
        0xE2, 0xFE, // loop -2
        0xE3, 0x01, // jcxz +1
        0xCC, // int3（到達しないはず）
        0xBB, 0x07, 0x00, 0x00, 0x00, // mov ebx,7
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(7));
}

#[test]
fn run_loope_loopne() {
    // loope: ZF=1 かつ ECX!=0 で分岐。loopne: ZF=0 かつ ECX!=0 で分岐。
    // mov ecx,2; loope $→ ZF=0 なので即 fall。ecx は 1 に減る。
    // loopne $ → ZF=0 で ecx!=0 → 1 回 taken（ecx=0）、その後 fall。
    let prog: &[u8] = &[
        0x31, 0xC0, // xor eax,eax（ZF=1）
        0x40, // inc eax（ZF=0）
        0xB9, 0x03, 0x00, 0x00, 0x00, // mov ecx,3
        0xE1, 0xFE, // loope -2: ZF=0 → 即 fall（ecx→2）
        0xE0, 0xFE, // loopne -2: ZF=0 かつ ecx!=0 → 1 回 taken → ecx=0 で fall
        0xBB, 0x09, 0x00, 0x00, 0x00, // mov ebx,9
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(9));
    assert_eq!(env.backend.get(Gpr(1).state()), 0);
}

#[test]
fn run_enter_leave() {
    // enter 0x10,0: ebp を push、ebp=esp、esp-=0x10。leave で復元。
    let prog: &[u8] = &[
        0xBD, 0x34, 0x12, 0x00, 0x00, // mov ebp,0x1234
        0xC8, 0x10, 0x00, 0x00, // enter 0x10,0
        0xC9, // leave
        0x89, 0xEB, // mov ebx,ebp → 0x1234
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(0x1234)
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x1234));
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2000);
}

#[test]
fn run_jrcxz64() {
    // 64ビットモードでは JRCXZ が RCX を見る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC1, 0x00, 0x00, 0x00, 0x00, // mov rcx,0
        0xE3, 0x02, // jrcxz +2 → taken
        0x0F, 0x0B, // ud2（到達しないはず）
        0x48, 0xC7, 0xC7, 0x2A, 0x00, 0x00, 0x00, // mov rdi,42
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall → exit(42)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(42));
}

// Covers: REQ-X86-0238 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0246 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_loop_asize32_zero_extends_count64() {
    // 67h 付き LOOP は ECX を使い、書き戻しで RCX[63:32] をゼロにする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB9, 0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC,
        0xDD, // mov rcx,0xddccbbaa00000002
        0x67, 0xE2, 0xFD, // a32 loop -3（prefix 込みの先頭へ）
        0x48, 0xC7, 0xC7, 0x2A, 0x00, 0x00, 0x00, // mov rdi,42
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall → exit(42)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(42));
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)), 0);
}

// Covers: REQ-X86-0236 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0237 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_call_rel_and_ret_iw64() {
    // call +9 が 0x100a の関数へ進み、ret 8 で戻る。戻り値 push と imm16 調整を見る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2100);
    let prog: &[u8] = &[
        0xE8, 0x12, 0x00, 0x00, 0x00, // call +18 -> 0x1017
        0x0F, 0x0B, 0x0F, 0x0B, 0x0F, 0x0B, 0x0F, 0x0B, // 戻り系列との隙間
        0x0F, 0x0B, 0x0F, 0x0B, 0x0F, 0x0B, 0x0F, 0x0B, 0x0F, 0x0B, // 0x1015
        0x48, 0xC7, 0xC7, 0x2A, 0x00, 0x00, 0x00, // mov rdi,42
        0xC2, 0x08, 0x00, // ret 8
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // 関数から戻った先が壊れているので、戻りアドレスを exit 系列へ向ける。
    env.backend
        .mem
        .write(
            VirtAddr(0x1005),
            &[
                0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                0x0F, 0x05,
            ],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(42));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x2100 + 8
    );
}

// Covers: REQ-X86-0241 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0242 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0243 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_nop90_and_xchg_accumulator_rexb() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1122_3344_0000_0011);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(8), 0x5566_7788_0000_0022);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x90, 0x49, 0x90, 0x41, 0x90])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    // 2 回交換すると低 32 ビットは元に戻るが、REX.W なしの交換では上位 32 ビットが残らない。
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        0x11
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8)),
        0x22
    );
}

// Covers: REQ-X86-0494 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0496 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0498 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_cmov_false_upper32_zero_flags_unchanged() {
    // cmovne edx,eax。ZF=1 で条件は偽。EDX 下位は保ち、RDX 上位32は0になる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0x45, 0xD0])
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0xAAAA_BBBB_0000_1234);
    env.backend.set(Gpr(0).state(), 5);
    let flags = 0x202 | 0x40 | 1 | 0x80;
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2)),
        0x1234
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), flags);
}

// Covers: REQ-X86-0495 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_cmov_false_memory_source_is_read() {
    // cmovne eax,[rdi]。ZF=1 で条件は偽だが、dword ソースは read 権のないページにある。
    // 読み飛ばす実装なら1ステップで進み、仕様どおり読む実装ではメモリ故障が
    // ユーザーモード例外未配送の VM 境界に出る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::W).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0x45, 0x07])
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), 0x202 | 0x40);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert!(matches!(out, Outcome::Unimplemented { .. }), "{out:?}");
}

// Covers: REQ-X86-0497 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0498 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_setcc_byte_and_flags_unchanged() {
    // setnz al。ZF=1 なら 0、ZF=0 なら 1 を書き、フラグは保つ。
    for (zf, want) in [(0x40u32, 0u8), (0u32, 1u8)] {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x0F, 0x95, 0xC0])
            .unwrap();
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0xAA);
        let flags = 0x202 | zf | 1 | 0x80;
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
        assert_eq!(env.backend.get(Gpr(0).state()) & 0xff, u32::from(want));
        assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), flags);
    }
}
