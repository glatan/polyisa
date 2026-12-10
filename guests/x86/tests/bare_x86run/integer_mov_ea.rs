// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数データ転送・符号ゼロ拡張・実効アドレス計算（SIB・RIP 相対・REX・MOVBE）の実行テストである。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32_ex};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_sib_load_store() {
    // SIB base+index 形式を run 経由で回し、exit コードで値を検証する。
    // ebx=0x1500、esi=0x20 を置き、mov [ebx+esi],eax で [0x1520] に書き、
    // mov eax,[ebx+esi] で読み戻して exit コードにする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1500)
        0xB8, 0x20, 0x00, 0x00, 0x00, // mov eax,0x20
        0x50, // push eax
        0x5E, // pop esi (esi=0x20)
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x04, 0x33, // mov [ebx+esi],eax ([0x1520]=0x77)
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x04, 0x33, // mov eax,[ebx+esi] (eax=0x77)
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x77)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_sib_disp8() {
    // run 経由で SIB+disp8 形式を回す。exit コードで検証する。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x20; push eax; pop esi (esi=0x20);
    // mov eax,0x77; mov [ebx+esi+0x10],eax ([0x1530]=0x77);
    // mov eax,0; mov eax,[ebx+esi+0x10] (eax=0x77);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x20, 0x00, 0x00, 0x00, // mov eax,0x20
        0x50, // push eax
        0x5E, // pop esi
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x44, 0x33, 0x10, // mov [ebx+esi+0x10],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x44, 0x33, 0x10, // mov eax,[ebx+esi+0x10]
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_sib_scaled() {
    // SIB スケール付き (×4) を run 経由で回し、exit コードで検証する。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x10; push eax; pop esi (esi=0x10);
    // mov eax,0x77; mov [ebx+esi*4+0x10],eax ([0x1550]=0x77);
    // mov eax,0; mov eax,[ebx+esi*4+0x10] (eax=0x77);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x5E, // pop esi
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x44, 0xB3, 0x10, // mov [ebx+esi*4+0x10],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x44, 0xB3, 0x10, // mov eax,[ebx+esi*4+0x10]
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_sib_scaled_nd() {
    // SIB スケール付き・disp なし (×4、3バイト) を run 経由で回す。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x10; push eax; pop esi (esi=0x10);
    // mov eax,0x77; mov [ebx+esi*4],eax ([0x1540]=0x77);
    // mov eax,0; mov eax,[ebx+esi*4] (eax=0x77);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x5E, // pop esi
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x04, 0xB3, // mov [ebx+esi*4],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x04, 0xB3, // mov eax,[ebx+esi*4]
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_regreg_matrix() {
    // register-direct 汎用形を run 経由で回し、exit コードで検証する。
    // mov eax,0x10; push eax; pop ecx (ecx=0x10);
    // mov eax,0x13; sub eax,ecx (29 C8: eax=3);
    // xor ecx,ecx (31 C9: ecx=0);
    // mov edx,eax (8B D0: edx=3); mov ebx,edx (89 D3: ebx=3);
    // mov eax,1; int 0x80 -> exit(3)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x59, // pop ecx (ecx=0x10)
        0xB8, 0x13, 0x00, 0x00, 0x00, // mov eax,0x13
        0x29, 0xC8, // sub eax,ecx (eax=3)
        0x31, 0xC9, // xor ecx,ecx (ecx=0)
        0x8B, 0xD0, // mov edx,eax (edx=3)
        0x89, 0xD3, // mov ebx,edx (ebx=3)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(3)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(3));
}

#[test]
fn run_mem_disp32_and_absolute() {
    // mod=10 disp32 と絶対番地を run 経由で回し、exit コードで検証する。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x77; mov [ebx+0x20],eax ([0x1520]=0x77);
    // mov eax,0; mov eax,[ebx+0x20] (eax=0x77);
    // mov [0x1600],eax ([0x1600]=0x77); mov eax,0; mov eax,[0x1600] (eax=0x77);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1500)
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x83, 0x20, 0x00, 0x00, 0x00, // mov [ebx+0x20],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x83, 0x20, 0x00, 0x00, 0x00, // mov eax,[ebx+0x20]
        0x89, 0x05, 0x00, 0x16, 0x00, 0x00, // mov [0x1600],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x05, 0x00, 0x16, 0x00, 0x00, // mov eax,[0x1600]
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x77)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_lea_scaled() {
    // LEA スケール付きを run 経由で回す（メモリに触れず exit コードで検証）。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x10; push eax; pop esi (esi=0x10);
    // lea eax,[ebx+esi*4+0x10] (eax=0x1550);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x1550)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1500)
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x5E, // pop esi (esi=0x10)
        0x8D, 0x44, 0xB3, 0x10, // lea eax,[ebx+esi*4+0x10] (eax=0x1550)
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1550)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x1550)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x1550));
}

#[test]
fn run_sib_disp32() {
    // SIB+disp32（7バイト）を run 経由で回し、exit コードで検証する。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x10; push eax; pop esi (esi=0x10);
    // mov eax,0x77; mov [ebx+esi*4+0x20],eax ([0x1560]=0x77);
    // mov eax,0; mov eax,[ebx+esi*4+0x20] (eax=0x77);
    // mov [esi*4+0x1500],eax ([0x1540]=0x77);
    // mov eax,0; mov eax,[esi*4+0x1500] (eax=0x77);
    // push eax; pop ebx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1500)
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x5E, // pop esi (esi=0x10)
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x84, 0xB3, 0x20, 0x00, 0x00, 0x00, // mov [ebx+esi*4+0x20],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x84, 0xB3, 0x20, 0x00, 0x00, 0x00, // mov eax,[ebx+esi*4+0x20]
        0x89, 0x04, 0xB5, 0x00, 0x15, 0x00, 0x00, // mov [esi*4+0x1500],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x04, 0xB5, 0x00, 0x15, 0x00, 0x00, // mov eax,[esi*4+0x1500]
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x77)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_rex64_basic() {
    // REX.W 最小形を 64ビットモードで回す。SYSCALL 番号は RAX、引数は RDI。
    // lea rax,[rip+0x10] (rax=0x1017); mov rcx,0x77; add rax,rcx (rax=0x108e);
    // mov rdi,rcx (rdi=0x77); mov rax,60; syscall -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, // lea rax,[rip+0x10]
        0x48, 0xC7, 0xC1, 0x77, 0x00, 0x00, 0x00, // mov rcx,0x77
        0x48, 0x01, 0xC8, // add rax,rcx
        0x48, 0x89, 0xCF, // mov rdi,rcx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x77));
    // 32ビット書き込みは上位をゼロ拡張する（LEA の RAX 上位は 0 のまま）。
    assert_eq!(env.backend.get(Gpr(0).state()), 60);
}

#[test]
fn run_rip_relative_norex() {
    // REX なし RIP 相対（8B/89 05）を 64ビットモードで回す。
    // 0x1000: 89 05 FA 0F 00 00  mov [rip+0xffa],eax ([0x2000]=eax)
    // 0x1006: B8 00 00 00 00     mov eax,0
    // 0x100B: 8B 05 EF 0F 00 00  mov eax,[rip+0xfef] ([0x2000])
    // mov rdi,rax (48 89 C7); mov rax,60; syscall -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x77);
    let prog: &[u8] = &[
        0x89, 0x05, 0xFA, 0x0F, 0x00, 0x00, // mov [rip+0xffa],eax ([0x2000]=0x77)
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x05, 0xEF, 0x0F, 0x00, 0x00, // mov eax,[rip+0xfef] (eax=0x77)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_sib_generic_regs() {
    // SIB 汎用形（base=EBX、index=ECX、dst=EDX）を run 経由で回す。
    // mov eax,0x1500; push eax; pop ebx (ebx=0x1500);
    // mov eax,0x10; push eax; pop ecx (ecx=0x10);
    // mov eax,0x77; mov [ebx+ecx*4],eax ([0x1540]=0x77);
    // mov eax,0; mov edx,[ebx+ecx*4] (edx=0x77);
    // mov ebx,edx; mov eax,1; int 0x80 -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5B, // pop ebx (ebx=0x1500)
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x50, // push eax
        0x59, // pop ecx (ecx=0x10)
        0xB8, 0x77, 0x00, 0x00, 0x00, // mov eax,0x77
        0x89, 0x04, 0x8B, // mov [ebx+ecx*4],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x8B, 0x14, 0x8B, // mov edx,[ebx+ecx*4] (edx=0x77)
        0x89, 0xD3, // mov ebx,edx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_lea_rex_x_sib() {
    // LEA RCX,[RAX+R8] with REX.WX (4A 8D 0C 00): RAX=0x1000, R8=0x20 -> RCX=0x1020.
    // mov rax,0x1000; push rax; pop rax? Simpler: use mov r32,imm + push/pop for R8? R8 via REX.B mov? Use mov r8,rax? Actually mov r8,rax needs REX. Simpler: set regs directly via env, then run single LEA.
    // Here test via run: mov eax,0x1000; mov r8d,0x20? Need REX for R8. Instead set via env before run and execute single LEA.
    // For run経由: 4A 8D 0C 00 (lea rcx,[rax+r8]); mov rax,60; mov rdi,rcx; syscall exit(rcx low?) -> exit(0x1020 & 0xFF? Actually exit code is low 8? Use exit(0x20?) Hmm.
    // Simpler: verify via sem directly in bare_x86min? Already covered by SIB generic? Add run-level check with REX.X.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    // Set RAX=0x1000, R8=0x20 via direct backend writes (bypass run).
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(8), 0x20);
    let prog: &[u8] = &[
        0x4A, 0x8D, 0x0C, 0x00, // lea rcx,[rax+r8] (rcx=0x1020)
        0x48, 0x89, 0xCF, // mov rdi,rcx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(rdi=0x1020 -> low 8 = 0x20)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    // exit code is low 8? Actually exit code is u32 (rdi low 32). rdi=0x1020, exit=0x1020=4128? But exit code is & 0xFF? Linux exit code is low 8 bits. Our X64Exit returns rdi as u32 directly (not masked). So expect 0x1020.
    assert_eq!(out, Outcome::Exit(0x1020));
}

#[test]
fn run_movb_mem8_disp8() {
    // run 経由で C6 /0 mod=01 [base+disp8],imm8 を回す。
    // RDI=0x1500 として MOVB $0x77,0x69(%RDI) で [0x1569]=0x77 を書き、
    // CMPB $0x77,0x69(%RDI) + je で検証して exit(0x77)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5F, // pop edi (edi=0x1500)
        0xC6, 0x47, 0x69, 0x77, // movb $0x77,0x69(%rdi)
        0x80, 0x7F, 0x69, 0x77, // cmpb $0x77,0x69(%rdi)
        0x74, 0x07, // je +7
        0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx,1
        0xEB, 0x05, // jmp +5
        0xBB, 0x77, 0x00, 0x00, 0x00, // mov ebx,0x77
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_movzx_r32_r16() {
    // run 経由で 0F B7 C3 (MOVZX EAX,BX) を回す。
    // EBX=0x1234ABCD -> EAX=0xABCD、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x1234_ABCD);
    let prog: &[u8] = &[
        0x0F, 0xB7, 0xC3, // movzx eax,bx (eax=0xABCD)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0xABCD)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0xABCD));
}

#[test]
fn run_movsx_r32_m8_rip() {
    // run 経由で 0F BE 05 + disp32 (MOVSX EAX,[RIP]) を回す。
    // [0x1500]=0xFF -> EAX=0xFFFFFFFF、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1500), &[0xFF]).unwrap();
    let prog: &[u8] = &[
        0x0F, 0xBE, 0x05, 0xF9, 0x04, 0x00, 0x00, // movsx eax,[rip+0x4f9] ([0x1500])
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_movzx_r32_m16_mem8() {
    // run 経由で 0F B7 56 10 (MOVZX EDX,[RSI+0x10]) を回す。
    // [0x2010]=0xABCD -> EDX=0xABCD、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0xABCDu16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x0F, 0xB7, 0x56, 0x10, // movzx edx,[rsi+0x10]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(2).state()), 0xABCD);
}

#[test]
fn run_movzx_r32_m16_memnd() {
    // run 経由で 0F B7 0E (MOVZX ECX,[RSI]) を回す。ls -l 0x4824c4 対応。
    // [0x2000]=0xABCD -> ECX=0xABCD、eip は 0x1003 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xABCDu16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x0F, 0xB7, 0x0E, // movzx ecx,[rsi]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 0xABCD);
}

#[test]
fn run_mov_m8_r8_sib() {
    // run 経由で 88 14 07 (MOV [rdi+rax],dl) を回す。
    // RDI=0x2000、RAX=0、DL=0x42 -> [0x2000]=0x42、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0);
    env.backend.set(Gpr(2).state(), 0x42);
    let prog: &[u8] = &[
        0x88, 0x14, 0x07, // mov [rdi+rax],dl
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
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x42);
}

#[test]
fn run_mov_m8_r8_sibd32_rex() {
    // run 経由で 88 94 07 36 04 00 00 (MOV [rdi+rax+0x436],dl) を回す。
    // SIBd32 基本形の検証。RDI=0x2000、RAX=0x10、DL=0x42 -> [0x2446]=0x42.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend.set(Gpr(2).state(), 0x42);
    let prog: &[u8] = &[
        0x88, 0x94, 0x07, 0x36, 0x04, 0x00, 0x00, // mov [rdi+rax+0x436],dl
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
            VirtAddr(0x2446),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x42);
}

#[test]
fn run_mov_m16_r16_mem32() {
    // run 経由で 66 89 8F 80 00 00 00 (MOV [rdi+0x80],cx) を回す。
    // RDI=0x2000、CX=0x1234 -> [0x2080]=0x1234、exit(0)。MovMemEax32 を共用する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x1234);
    let prog: &[u8] = &[
        0x66, 0x89, 0x8F, 0x80, 0x00, 0x00, 0x00, // mov [rdi+0x80],cx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2080),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn run_mov_m16_r16_mem8() {
    // run 経由で 66 89 47 74 (MOV 0x74(%rdi),ax) を回す。
    // RDI=0x2000、AX=0x1234 -> [0x2074]=0x1234、exit(0)。MovMemEax8 を共用する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x1234);
    let prog: &[u8] = &[
        0x66, 0x89, 0x47, 0x74, // mov 0x74(%rdi),ax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2074),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn run_movsx_r32_m8_mem8() {
    // run 経由で 0F BE 71 01 (MOVSX ESI,[RCX+1]) を回す。
    // RCX=0x2000、[0x2001]=0xFF -> ESI=0xFFFFFFFF、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2001), &[0xFF]).unwrap();
    let prog: &[u8] = &[
        0x0F, 0xBE, 0x71, 0x01, // movsx esi,[rcx+1]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(6).state()), 0xFFFF_FFFF);
}

#[test]
fn run_movsx_r32_m8_sib() {
    // run 経由で 0F BE 0C 24 (MOVSX ECX,[RSP]) を回す。
    // [0x2000]=0xFF -> ECX=0xFFFFFFFF で exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2000), &[0xFF]).unwrap();
    let prog: &[u8] = &[
        0x0F, 0xBE, 0x0C, 0x24, // movsx ecx,[rsp]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 0xFFFF_FFFF);
}

#[test]
fn run_mov_rm8_imm_mem32() {
    // run 経由で C6 85 50 FB FF FF 20 (MOVB $0x20,-0x4B0(%rbp)) を回す。
    // RBP=0x2000、disp=-0x4B0 -> [0x1B50]=0x20、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x2000);
    let prog: &[u8] = &[
        0xC6, 0x85, 0x50, 0xFB, 0xFF, 0xFF, 0x20, // movb $0x20,-0x4b0(%rbp)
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
            VirtAddr(0x1B50),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x20);
}

#[test]
fn run_mov_rm8_imm_mem32_rbx() {
    // run 経由で C6 83 DC 00 00 00 01 (MOVB $0x1,0xDC(%RBX)) を回す。
    // disp32 下位3bit が 100 でも decode する。RBX=0x2000 -> [0x20DC]=0x1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x2000);
    let prog: &[u8] = &[
        0xC6, 0x83, 0xDC, 0x00, 0x00, 0x00, 0x01, // movb $0x1,0xdc(%rbx)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x2000);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x20DC),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x01);
}

#[test]
fn run_mov_rm8_imm_sibd() {
    // run 経由で 42 C6 44 28 FE 3A (MOVB $0x3A,-2(%rax,%r13)) を回す。
    // RAX=0x2000、R13=2 -> [0x2000]=0x3A、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(13).state(), 2);
    let prog: &[u8] = &[
        0x42, 0xC6, 0x44, 0x28, 0xFE, 0x3A, // movb $0x3a,-2(%rax,%r13) (REX.X)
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
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x3A);
}

#[test]
fn run_mov_rm16_imm_sibd() {
    // run 経由で 66 C7 44 24 11 53 00 (MOVW $0x53,0x11(%rsp)) を回す。stat 対応。
    // RSP=0x2000 -> [0x2011]=0x53、eip は 0x1007 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x66, 0xC7, 0x44, 0x24, 0x11, 0x53, 0x00, // movw $0x53,0x11(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2011),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x53);
}

#[test]
fn run_mov_rm8_imm_sib() {
    // run 経由で C6 04 16 3A (MOVB $0x3A,(%rsi,%rdx)) を回す。
    // RSI=0x2000、RDX=0 -> [0x2000]=0x3A、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0);
    let prog: &[u8] = &[
        0xC6, 0x04, 0x16, 0x3A, // movb $0x3a,(%rsi,%rdx)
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
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x3A);
}

#[test]
fn run_mov_m16_r16_memnd() {
    // run 経由で 66 89 38 (MOV [rax],di) を回す。
    // [0x2000]=0x1234 になり、exit(0)。MovMemndEax を共用する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x1234);
    let prog: &[u8] = &[
        0x66, 0x89, 0x38, // mov [rax],di
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn run_movsx_r32_r8_rex() {
    // run 経由で 45 0F BE C6 (MOVSX R8D,R14B) を回す。seq の停止点 0x40b775 に対応。
    // R14=0xFF -> R8D=0xFFFFFFFF になり、exit(0)。REX.RB で 8-15 に拡張。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(14), 0xFF);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x45, 0x0F, 0xBE, 0xC6, // movsx r8d,r14b
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(8).state()), 0xFFFF_FFFF);
}

#[test]
fn run_mov_rm8_imm_sibd_no_index() {
    // run 経由で C6 44 24 0B 00 (MOVB $0,0x0B(%rsp)) を回す。head の停止点 0x5a945a に対応。
    // RSP=0x2000、[0x200B]=0xFF -> 0x00 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x200B), &[0xFFu8]).unwrap();
    let prog: &[u8] = &[
        0xC6, 0x44, 0x24, 0x0B, 0x00, // movb $0,0x0B(%rsp)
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
            VirtAddr(0x200B),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x00);
}

#[test]
fn run_mov_rm8_imm_sib_no_index() {
    // run 経由で C6 04 24 3A (MOVB $0x3A,(%rsp)) を回す。
    // RSP=0x2000、[0x2000]=0 -> 0x3A になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2000), &[0u8]).unwrap();
    let prog: &[u8] = &[
        0xC6, 0x04, 0x24, 0x3A, // movb $0x3A,(%rsp)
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
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x3A);
}

#[test]
fn run_mov_rm16_imm_rip() {
    // run 経由で 66 C7 05 F7 0F 00 00 34 12 (MOVW [RIP+0xFF7],0x1234) を回す。od 0x5ac863 対応。
    // [0x2000]==0x1234 になり、exit(0)。RIP=0x1009 が next_rip.
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0xC7, 0x05, 0xF7, 0x0F, 0x00, 0x00, 0x34,
        0x12, // movw [rip+0xFF7],0x1234 -> [0x2000]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x1234);
}

#[test]
fn run_movsx_r64_m8_memnd() {
    // run 経由で REX.W 0F BE 13 (MOVSX RDX,[RBX]) を回す。
    // [0x2000]=0xFF -> RDX=0xFFFFFFFFFFFFFFFF、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2000), &[0xFF]).unwrap();
    let prog: &[u8] = &[
        0x48, 0x0F, 0xBE, 0x13, // movsx rdx,[rbx] (REX.W)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // RDX 全64ビットが符号拡張されていること。
    let lo = env.backend.get(Gpr(2).state()) as u64;
    let hi = env.backend.get(polyisa_guest_x86::sem::hi_ref(Gpr(2))) as u64;
    assert_eq!((hi << 32) | lo, 0xFFFF_FFFF_FFFF_FFFFu64);
}

#[test]
fn run_mov_rm16_imm_sibd32() {
    // 66 C7 84 03 6E 0E 00 00 08 00 = movw $0x8, 0xe6e(%rbx,%rax)。gzip 0x485910。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0xC7, 0x84, 0x03, 0x6E, 0x0E, 0x00, 0x00, 0x08, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100A });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2E6F),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x08, 0x00]);
}

#[test]
fn run_mov_rm16_imm_disp32() {
    // 66 C7 83 CE 12 00 00 08 00 = movw $0x8, 0x12ce(%rbx)。gzip 0x485966。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0xC7, 0x83, 0xCE, 0x12, 0x00, 0x00, 0x08, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x32CE),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x08, 0x00]);
}

#[test]
fn run_mov_m16_r16_sibd32() {
    // 66 89 8C 93 EC 12 00 00 = movw %cx, 0x12ec(%rbx,%rdx,4)。gzip 0x4859e4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 1);
    env.backend.set(Gpr(1).state(), 0xABCD);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0x89, 0x8C, 0x93, 0xEC, 0x12, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x32F0),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0xCD, 0xAB]);
}

#[test]
fn run_mov_r16_m16_memnd() {
    // 66 8B 06 = movw (%rsi), %ax。gzip 0x4847b6。上位16ビットは残す。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x1111_0000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0xEF, 0xBE])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x8B, 0x06])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1111_BEEF);
}

#[test]
fn run_movzx_r9d_rdx_scale_abs() {
    // 44 0F B7 0C 95 00 20 00 00 = movzx r9d, WORD PTR [rdx*4+0x2000]。上位は消える。microcom 0x4bc4f2。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 4);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(9), 0x1111_2222_3333_4444);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0x8001u16.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2012), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x44, 0x0F, 0xB7, 0x0C, 0x95, 0x00, 0x20, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    let r9: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(9));
    let rdx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(r9, 0x8001);
    assert_eq!(rdx, 4);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2012),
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
fn run_movsx_esi_si() {
    // 0F BF F6 = movsx esi, si。0x8000 は 0xffff8000。上位 32 は消える。man 0x4d80c6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x1111_2222_3333_8000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBF, 0xF6])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let rsi: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6));
    assert_eq!(rsi, 0xFFFF_8000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_mov_dx_r14_disp8() {
    // 66 41 8B 56 12 = movw 0x12(%r14), %dx。下位16だけ置き、上位は残る。pgrep 0x44b629。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(14), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(2), 0x1111_2222_3333_4455);
    env.backend
        .mem
        .write(VirtAddr(0x2012), &0xABCDu16.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2014), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x41, 0x8B, 0x56, 0x12])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let edx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2));
    assert_eq!(edx, 0x1111_2222_3333_ABCD);
    let r14: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(14));
    assert_eq!(r14, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2014),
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
fn run_movsx_eax_rsp_disp32() {
    // 0F BE 84 24 FA 00 00 00 = movsbl 0xfa(%rsp), %eax。0x80 は符号拡張。上位は消える。nc 0x4c71fd。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1111_0000_0000_00AA);
    env.backend
        .mem
        .write(VirtAddr(0x20FA), &[0x80, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x0F, 0xBE, 0x84, 0x24, 0xFA, 0x00, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let eax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(eax, 0xffff_ff80);
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x20FB),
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
fn run_movsx_r64_m16_mem8() {
    // 48 0F BF 45 50 = movswq 0x50(%rbp), %rax。0xffff は -1。lpq 0x4c336d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(5), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2050), &0xFFFFu16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x0F, 0xBF, 0x45, 0x50])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        u64::MAX
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_movsx_r64_m16_sibd32() {
    // 48 0F BF 84 00 00 00 00 00 = movswq (%rax,%rax,1), %rax。0xffff は -1。iostat 0x4be9fb。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xFFFFu16.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x48, 0x0F, 0xBF, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        u64::MAX
    );
}

#[test]
fn run_movsx_r32_m8_sibd() {
    // run 経由で 0F BE 4C 24 1B (MOVSX ECX,[RSP+0x1B]) を回す。wc の停止点 0x5b385a に対応。
    // [0x201B]=0xFF -> ECX=0xFFFFFFFF になり、exit(0)。mov は ECX を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x201B), &[0xFFu8]).unwrap();
    let prog: &[u8] = &[
        0x0F, 0xBE, 0x4C, 0x24, 0x1B, // movsx ecx,[rsp+0x1B]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 0xFFFF_FFFF);
}

#[test]
fn run_movzx_r32_m8_rip() {
    // run 経由で 0F B6 05 + disp32 (MOVZX EAX,[RIP+disp]) を回す (64bit)。
    // [0x1500]=0x80 -> EAX=0x80 になり、exit(0x80)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1500), &[0x80u8]).unwrap();
    let prog: &[u8] = &[
        0x0F, 0xB6, 0x05, 0xF9, 0x04, 0x00, 0x00, // movzx eax,[rip+0x4f9] ([0x1500]=0x80)
        0x48, 0x89, 0xC7, // mov rdi,rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x80)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x80));
}

#[test]
fn run_mov_r64_rip() {
    // run 経由で REX.W 8B 05 + disp32 (MOV R8,[RIP+disp]) を回す。
    // [0x1500]=-160 -> R8=-160 として exit(0)、R8 で検証する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(
            VirtAddr(0x1500),
            &[0x60u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x4C, 0x8B, 0x05, 0xF9, 0x04, 0x00, 0x00, // mov r8,[rip+0x4f9] ([0x1500]=-160)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let v = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8));
    assert_eq!(v, 0xFFFF_FFFF_FFFF_FF60);
}

#[test]
fn run_mov_rm8_imm_sibd32_stores_byte() {
    // MOVB [RBP+RDX+0x100],0x01 (C6 84 15 00 01 00 00 01) を64ビットで回す。
    // RBP=0x200、RDX=0x10 -> [0x310]=0x01、eip は 0x1008 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xC6, 0x84, 0x15, 0x00, 0x01, 0x00, 0x00, 0x01],
        )
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x200);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x10);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x310),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back[0], 0x01);
}

#[test]
fn run_mov_rm16_imm_memnd() {
    // 66 41 C7 07 6C 6C = movw $0x6c6c, (%r15)。xxd 0x4b240f。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(15).state(), 0x2000u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x41, 0xC7, 0x07, 0x6C, 0x6C])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(got), 0x6c6c);
}

#[test]
fn run_mov_m16_imm_sib() {
    // run 経由で 66 41 C7 04 24 6C 6C (MOVW [R12],0x6C6C) を回す。hexdump 0x5c82dd 対応。
    // R12=0x2000 -> [0x2000]=0x6C6C、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x66, 0x41, 0xC7, 0x04, 0x24, 0x6C, 0x6C, // movw [r12],0x6c6c
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x6C6C);
}

#[test]
fn run_mov_m16_imm_mem8() {
    // run 経由で 66 C7 43 5C 01 01 (MOVW [RBX+0x5C],0x0101) を回す。hexdump 0x5c84f9 対応。
    // RBX=0x2000 -> [0x205C]=0x0101、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    let prog: &[u8] = &[
        0x66, 0xC7, 0x43, 0x5C, 0x01, 0x01, // movw [rbx+0x5c],0x0101
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x205C),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u16::from_le_bytes(back), 0x0101);
}

#[test]
fn run_mov_r32_imm_clears_high() {
    // BE 80 00 00 00 = movl $0x80, %esi。上位32ビットは消える。nproc の長さ引数。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(6).state(), 0x1111_1111);
    env.backend
        .set(polyisa_guest_x86::sem::hi_ref(Gpr(6)), 0x2222_2222);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xBE, 0x80, 0x00, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x80
    );
}

#[test]
fn run_moffs64() {
    // A1 moffs64 = mov rax,[0x3000]。A3 = mov [0x3010],rax。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[
                0x48, 0xA1, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, // mov rax,[0x3000]
                0x48, 0xA3, 0x10, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, // mov [0x3010],rax
            ],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x3000), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1014 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x3010), &mut got, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 0x1122_3344_5566_7788);
}

#[test]
fn run_0f38_movbe() {
    let mut prog = vec![
        0x0F, 0x38, 0xF0, 0x05, 0x40, 0x10, 0x00, 0x00, // movbe eax,[0x1040]
        0x0F, 0x38, 0xF1, 0x05, 0x50, 0x10, 0x00, 0x00, // movbe [0x1050],eax
        0x8B, 0x0D, 0x50, 0x10, 0x00, 0x00, // mov ecx,[0x1050]
        0x89, 0xCB, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&[0x78, 0x56, 0x34, 0x12]);
    prog.extend_from_slice(&[0u8; 12]);
    // 既定モデル（Nehalem）に MOVBE は無いので機能を足して実行する。
    let (out, _) = run32_ex(
        &prog,
        100,
        polyisa_guest_x86::DEFAULT_FEATS | polyisa_guest_x86::FEAT_MOVBE,
    );
    // movbe ld: LE 0x12345678 をバイト反転 → 0x78563412。
    // movbe st: BE として格納 → メモリ LE 読みで元の 0x12345678。
    assert_eq!(out, Outcome::Exit(0x1234_5678));
}

// Covers: REQ-X86-0434 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0435 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0437 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_mov_imm64_and_c7_signext64() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x49, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // mov r8,imm64
        0x48, 0xC7, 0xC3, 0xFF, 0xFF, 0xFF, 0xFF, // mov rbx,-1 (imm32 sign-extended)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8)),
        0x1122_3344_5566_7788
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3)),
        u64::MAX
    );
}

// Covers: REQ-X86-0439 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_mov_moffs64_load_store() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // mov rax,imm64
        0x48, 0xA3, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // mov [0x2000],rax
        0x48, 0x31, 0xC0, // xor rax,rax
        0x48, 0xA1, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // mov rax,[0x2000]
        0x49, 0x89, 0xC0, // mov r8,rax
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8)),
        0x1122_3344_5566_7788
    );
}

// Covers: REQ-X86-0440 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0441 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0442 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0443 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0451 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_mov_extension_kernels() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xBB, 0x80, 0, 0, 0x80, // mov ebx,0x80000080
        0x44, 0x0F, 0xB6, 0xC3, // movzx r8d,bl
        0x44, 0x0F, 0xBE, 0xCB, // movsx r9d,bl
        0x48, 0x63, 0xD3, // movsxd rdx,ebx
        0x63, 0xDB, // movsxd ebx,ebx (32-bit copy zeroes upper)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8)),
        0x80
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(9)),
        0xFFFF_FF80
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(2)),
        0xFFFF_FFFF_8000_0080
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3)),
        0x8000_0080
    );
}

// Covers: REQ-X86-0451 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
#[test]
fn run_movsxd_o16_memory_source_reads_word() {
    // 66h 付き 63 /r は MOVSXD r16,r/m16 で、memory source は word
    // アクセスになる。マップ済みページ末尾 2 バイトに word を置き、
    // dword アクセスなら未マップの次ページへ踏み出して fault する
    // 配置で実行する。結果は下位 16 ビットだけが更新され、符号ビットが
    // 立っていても上位 48 ビットは変わらない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    // 0x2FFE に word 0x8000（LE）を置く。
    env.backend
        .mem
        .write(VirtAddr(0x2FFE), &[0x00, 0x80])
        .unwrap();
    let prog: &[u8] = &[
        0xBB, 0xFE, 0x2F, 0, 0, // mov ebx,0x2FFE
        0x48, 0xB9, 0x44, 0x33, 0x22, 0x11, 0xCC, 0xBB, 0xAA, 0x99, // mov rcx,imm64
        0x66, 0x63, 0x0B, // movsxd cx,word [rbx]
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0x99AA_BBCC_1122_8000
    );
}

// Covers: REQ-X86-0445 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0446 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_lea_address_size32_zero_extension() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x31, 0xDB, // xor ebx,ebx
        0x48, 0x8D, 0x43, 0xFF, // lea rax,[rbx-1] (64-bit wrap)
        0x67, 0x48, 0x8D, 0x53, 0xFF, // lea rdx,[ebx-1] (32-bit wrap, zero-extended)
        0x49, 0x89, 0xC0, // mov r8,rax
        0x49, 0x89, 0xD1, // mov r9,rdx
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(8)),
        u64::MAX
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(9)),
        0xFFFF_FFFF
    );
}

// Covers: REQ-X86-0448 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_mov_extension_lea_flags_unchanged() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let flags: u32 =
        0x202 | 1 | 4 | 0x10 | 0x40 | 0x80 | 0x800 | 0x200 | 0x400 | 0x4000 | 0x100000 | 0x200000;
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
    let prog: &[u8] = &[
        0xBB, 0x80, 0, 0, 0x80, // mov ebx,0x80000080
        0x44, 0x0F, 0xB6, 0xC3, // movzx r8d,bl
        0x44, 0x0F, 0xBE, 0xCB, // movsx r9d,bl
        0x48, 0x63, 0xD3, // movsxd rdx,ebx
        0x48, 0x8D, 0x43, 0xFF, // lea rax,[rbx-1]
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0xC7, 0xC7, 0, 0, 0, 0, // mov rdi,0
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), flags);
}

// Covers: REQ-X86-0447 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_lea_register_direct_is_invalid() {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x8D, 0xC0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert!(matches!(out, Outcome::Unimplemented { .. }));
}
