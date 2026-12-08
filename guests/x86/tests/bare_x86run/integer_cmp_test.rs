// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数比較およびビットテスト系フラグ更新命令の実行テストである（CMP・TEST）。

use super::harness::{ExitOne, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_cmpb_mem8_disp8() {
    // run 経由で 80 /7 mod=01 [base+disp8],imm8 を回す。
    // edi=0x1500、[0x1569]=0 として CMPB $0,0x69(%rdi) で ZF=1、
    // je taken で exit(0x77) になる。fetch 長 4B の検証も兼ねる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1569), &[0u8]).unwrap();
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5F, // pop edi (edi=0x1500)
        0x80, 0x7F, 0x69, 0x00, // cmpb $0,0x69(%rdi)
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

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0134 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_m16_imm_rip() {
    // run 経由で 66 F7 05 + disp32 + imm16 (TESTW [RIP],0x202) を回す。
    // [0x1500]=0x0202 で ZF=0 のまま exit(0)。
    // disp は F2/66 込み長さ基準：命令先頭 0x1000、66剥離後8B+接頭辞1B=9B、next=0x1009。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &0x0202u16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0xF7, 0x05, 0xF7, 0x04, 0x00, 0x00, 0x02,
        0x02, // testw $0x202,[rip+0x4f7] ([0x1500])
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
fn run_cmp_r_sib() {
    // run 経由で 48 3B 04 07 (CMP RAX,(%rdi,%rax)) を回す。
    // RAX=10、RDI=0、[0x0A]=10 -> ZF=1 のまま exit(0)。
    // [0x0A] はコード頁 (0x1000) と別に 0x0000 頁へ書く。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 10);
    env.backend.set(Gpr(7).state(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x0A), &0x0Au64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x3B, 0x04, 0x07, // cmp rax,(%rdi,%rax)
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
fn run_cmp_rm64_imm8_mem32_rex() {
    // run 経由で 48 83 BD E8 FB FF FF 00 (CMPQ $0,-0x418(%rbp)) を回す。
    // seq の停止点に対応。RBP=0x2000、[0x1BE8]=0 -> ZF=1 で exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1BE8), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0xBD, 0xE8, 0xFB, 0xFF, 0xFF, 0x00, // cmpq $0,-0x418(%rbp) (REX.W)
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
fn run_cmp_rm_imm8_sib() {
    // run 経由で 48 83 3C 24 00 (CMPQ $0,(%rsp)) を回す。
    // [0x2000]=0 で ZF=1 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0x3C, 0x24, 0x00, // cmpq $0,(%rsp)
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
fn run_cmp_rm_imm8_sib_idx() {
    // run 経由で 48 83 3C D3 00 (CMPQ $0,(%rbx,%rdx,8)) を回す。
    // RBX=0x2000、RDX=0、[0x2000]=0 で ZF=1 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0x3C, 0xD3, 0x00, // cmpq $0,(%rbx,%rdx,8)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_r_mem8() {
    // run 経由で 44 85 78 04 (TEST R15D,[RAX+4]) を回す。
    // R15=0xFF、RAX=0x2000、[0x2004]=0xFF -> ZF=0 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(15).state(), 0xFF);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0xFFu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x44, 0x85, 0x78, 0x04, // test r15d,[rax+4] (REX.R)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_rm32_memnd() {
    // run 経由で 85 07 (TEST EAX,(RDI)) を回す。find 0x5d17f7 対応。
    // EAX=0xFF、RDI=0x2000、[0x2000]=0x0F -> ZF=0、eip は 0x1002 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0Fu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x85, 0x07, // test eax,(rdi)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0118 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_m8_r8_sibd_rsp() {
    // 84 44 24 0C は test %al, 0xc(%rsp)。taskset 0x47c686。
    // RSP=0x1500、[0x150c]=0xF0、AL=0 なので結果は 0 で ZF が立つ。メモリは変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x1500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x150c), &[0xF0u8]).unwrap();
    let prog: &[u8] = &[0x84, 0x44, 0x24, 0x0C];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0xC5,
        0x44
    );
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x150c),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0xF0]);
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0131 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_m8_imm_sib() {
    // run 経由で 41 F6 04 24 04 (TESTB $0x04,(%r12)) を回す。ls -l 0x40e342 対応。
    // R12=0x1500、[0x1500]=0x04 -> ZF=0、eip は 0x1005 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x1500);
        Ok(())
    })
    .unwrap();
    env.backend.mem.write(VirtAddr(0x1500), &[0x04u8]).unwrap();
    let prog: &[u8] = &[
        0x41, 0xF6, 0x04, 0x24, 0x04, // testb $0x04,(%r12)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

#[test]
fn run_cmp_rm8_imm_mem32() {
    // run 経由で 80 BD 50 FB FF FF 20 (CMPB $0x20,-0x4B0(%rbp)) を回す。
    // RBP=0x500、[0x50]=0x20 で ZF=1 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x500);
    env.backend.mem.write(VirtAddr(0x50), &[0x20]).unwrap();
    let prog: &[u8] = &[
        0x80, 0xBD, 0x50, 0xFB, 0xFF, 0xFF, 0x20, // cmpb $0x20,-0x4b0(%rbp)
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
fn run_cmp_m32_r32_sibd() {
    // run 経由で 39 54 24 14 (CMP 0x14(%rsp),%edx) を回す。
    // [0x2014]=5、EDX=5 -> ZF=1 のまま exit(0)。no_index は mem8 相当。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0x05u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x39, 0x54, 0x24, 0x14, // cmp 0x14(%rsp),%edx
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
fn run_cmp_rm8_imm_sibd_no_index() {
    // run 経由で 41 80 7C 24 1A 04 (CMPB $0x04,0x1A(%r12)) を回す。
    // R12=0x2000、[0x201A]=0x04 で ZF=1 のまま exit(0)。no_index は mem8 相当。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(12).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x201A), &[0x04]).unwrap();
    let prog: &[u8] = &[
        0x41, 0x80, 0x7C, 0x24, 0x1A, 0x04, // cmpb $0x04,0x1a(%r12) (REX.B)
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
fn run_cmp_rm8_imm_sibd32() {
    // run 経由で 80 BC 05 F0 FE FF FF 00 (CMPB $0x00,-0x110(%rbp,%rax)) を回す。stat 対応。
    // RBP=0x2000、RAX=0x100、[0x1FF0]=0x00 -> ZF=1、eip は 0x1008 に進み exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x100);
    env.backend.mem.write(VirtAddr(0x1FF0), &[0x00]).unwrap();
    let prog: &[u8] = &[
        0x80, 0xBC, 0x05, 0xF0, 0xFE, 0xFF, 0xFF, 0x00, // cmpb $0x00,-0x110(%rbp,%rax)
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
fn run_cmp_rm_imm8_sibd() {
    // run 経由で 83 7C 24 14 00 (CMPL $0,0x14(%rsp)) を回す。
    // [0x2014]=0 で ZF=1 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0x7C, 0x24, 0x14, 0x00, // cmpl $0,0x14(%rsp)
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
fn run_cmp_rm_imm8_mem32() {
    // run 経由で 83 BD 14 00 00 00 00 (CMPL $0,0x14(%rbp)) を回す。
    // [0x2014]=0 で ZF=1 のまま exit(0)。seq の停止点に対応。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0xBD, 0x14, 0x00, 0x00, 0x00, 0x00, // cmpl $0,0x14(%rbp)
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
fn run_cmp_rm8_imm_sib() {
    // run 経由で 41 80 3C 24 43 (CMPB $0x43,(%r12)) を回す。
    // [0x2000]=0x43 で ZF=1 のまま exit(0)。意味論は memnd 相当。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    // R12 = Gpr(12) = 0x2000。REX.B で base 拡張。
    env.backend.set(Gpr(12).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x2000), &[0x43]).unwrap();
    let prog: &[u8] = &[
        0x41, 0x80, 0x3C, 0x24, 0x43, // cmpb $0x43,(%r12) (REX.B)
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
fn run_cmp_rm8_imm_sib_idx() {
    // run 経由で 80 3C 13 00 (CMPB $0x00,(%rbx,%rdx)) を回す。grep 0x43e0e4 対応。
    // RBX=0x2000、RDX=0x10、[0x2010]=0x00 -> ZF=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0x10);
    env.backend.mem.write(VirtAddr(0x2010), &[0x00]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x3C, 0x13, 0x00, // cmpb $0x00,(%rbx,%rdx)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_rm64_imm8_sibd() {
    // run 経由で 48 83 7C C1 F8 00 (CMPQ $0,-0x8(%rcx,%rax,8)) を回す。seq 10 の停止点 0x45bbd8 対応。
    // RCX=0x2000、RAX=0x10、[0x2078]=0 -> ZF=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(1).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend
        .mem
        .write(VirtAddr(0x2078), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0x7C, 0xC1, 0xF8, 0x00, // cmpq $0,-0x8(%rcx,%rax,8)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_m32_r32_sib_no_index() {
    // run 経由で 44 39 2C 24 (CMP [RSP],R13D with REX.R) を回す。paste 0x5ad26b 対応。
    // RSP=0x2000、[0x2000]=5、R13D=5 -> ZF=1、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 5);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &5u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x44, 0x39, 0x2C, 0x24, // cmp [rsp],r13d
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_r_sibd_no_index() {
    // run 経由で 3B 4C 24 14 (CMPL 0x14(%rsp),%ecx) を回す。
    // ECX=10、[0x2014]=10 -> ZF=1 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 10);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &10u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x3B, 0x4C, 0x24, 0x14, // cmpl 0x14(%rsp),%ecx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_r_sibd_no_index() {
    // run 経由で 85 44 24 1C (TESTL 0x1C(%rsp),%eax) を回す。wc の停止点 0x5b3696 に対応。
    // EAX=0xFF、[0x201C]=0x0F -> ZF=0 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend
        .mem
        .write(VirtAddr(0x201C), &0x0Fu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x85, 0x44, 0x24, 0x1C, // testl 0x1C(%rsp),%eax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_r_sibd32_rex() {
    // run 経由で 4B 85 94 15 A8 00 00 00 (TEST 0xA8(%r13,%r10),%rdx with REX.W/X/B) を回す。
    // grep 0x43d250 対応。R13=0x2000、R10=0x10、[0x20B8]=0x0F、RDX=0xFF -> ZF=0、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(10), 0x10);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0xFF);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x20B8), &0x0Fu64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x4B, 0x85, 0x94, 0x15, 0xA8, 0x00, 0x00, 0x00, // test 0xA8(%r13,%r10),%rdx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

#[test]
fn run_cmp_m32_r32_sibd_indexed() {
    // run 経由で 41 39 44 88 F8 (CMPL %eax,-8(%r8,%rcx,4)) を回す。head のループ停止点に対応。
    // R8=0x2000、RCX=0x10、[0x2038]=10、EAX=10 -> ZF=1 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(8), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 0x10);
    env.backend.set(Gpr(0).state(), 10);
    env.backend
        .mem
        .write(VirtAddr(0x2038), &10u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x41, 0x39, 0x44, 0x88, 0xF8, // cmpl %eax,-8(%r8,%rcx,4)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_m64_r64_sibd32_no_index() {
    // 48 39 84 24 88 00 00 00: cmpq %rax, 0x88(%rsp)。true 0x4bed0c 対応。
    // RSP=0x2000、[0x2088]=7、RAX=7 -> ZF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 7);
    env.backend
        .mem
        .write(VirtAddr(0x2088), &7u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x39, 0x84, 0x24, 0x88, 0x00, 0x00, 0x00, // cmpq %rax, 0x88(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_rm_imm8_sibd32_no_index() {
    // 48 83 BC 24 D8 00 00 00 00: cmpq $0, 0xd8(%rsp)。true 0x4bed16 対応。
    // RSP=0x2000、[0x20D8]=0 -> ZF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x20D8), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0xBC, 0x24, 0xD8, 0x00, 0x00, 0x00, 0x00, // cmpq $0, 0xd8(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_test_rm32_imm_memnd() {
    // run 経由で F7 00 FD FF FF FF (TESTL $0xFFFFFFFD,(%rax)) を回す。tac 0x5b0ca8 対応。
    // RAX=0x2000、[0x2000]=0xFFFFFFFF -> ZF=0、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xFFFF_FFFFu32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xF7, 0x00, 0xFD, 0xFF, 0xFF, 0xFF, // testl $0xfffffffd,(%rax)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

#[test]
fn run_cmp_r_sib_no_index() {
    // run 経由で 48 3B 04 24 (CMP RAX,[RSP] with REX.W) を回す。mv 0x5ab8fb 対応。
    // RSP=0x2000、[0x2000]=5、RAX=5 -> ZF=1、exit(0)。RAX は exit 系列で潰れるため ZF で検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &5u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x3B, 0x04, 0x24, // cmp rax,[rsp]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_dword_rbx_scale_disp32() {
    // 85 2C 9D 10 20 00 00 = test dword [rbx*4+0x2010], ebp。0xF0&0x0F は 0。lsattr 0x49f5e5。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0);
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x0F);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0xF0, 0x00, 0x00, 0x00, 0xAB])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x85, 0x2C, 0x9D, 0x10, 0x20, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut nb = [0u8; 5];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb, [0xF0, 0x00, 0x00, 0x00, 0xAB]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x44
    );
    let ebp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5));
    assert_eq!(ebp, 0x0F);
}

// Covers: REQ-X86-0003 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0006 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0062 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0036 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_m16_imm8_sib() {
    // 66 83 3C 87 00 = cmpw $0, (%rdi,%rax,4)。gzip 0x4846ab。
    // 0 との比較は ZF を立て、0 以外は立てない。メモリは変えない。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags) in [([0x00, 0x00], 0x44u32), ([0x01, 0x00], 0x00)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(7).state(), 0x2000);
        env.backend.set(Gpr(0).state(), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x2004), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x83, 0x3C, 0x87, 0x00])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(
                VirtAddr(0x2004),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back, mem);
    }
}

#[test]
fn run_cmp_m16_r16_memnd() {
    // 66 45 39 03 = cmpw %r8w, (%r11)。gzip 0x4845d8。
    // 同値は ZF。差が 1 のときは旗が立たない。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, src, flags) in [([0xAB, 0x00], 0xABu64, 0x44u32), ([0x02, 0x00], 0x01, 0x00)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(11), 0x2000);
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(8), src);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x2000), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x45, 0x39, 0x03])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
    }
}

#[test]
fn run_cmp_m16_r16_sib() {
    // 66 46 39 24 AF = cmpw %r12w, (%rdi,%r13,4)。gzip 0x4845a8。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, src, flags) in [([0xAB, 0x00], 0xABu64, 0x44u32), ([0x02, 0x00], 0x01, 0x00)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(7).state(), 0x2000);
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(13), 1);
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), src);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x2004), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x46, 0x39, 0x24, 0xAF])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
    }
}

#[test]
fn run_cmp_m16_imm8_sibd32() {
    // 66 41 83 BC 8C 66 13 00 00 00 = cmpw $0, 0x1366(%r12,%rcx,4)。gzip 0x485212。
    // 0 との比較は ZF を立て、1 は立てない。メモリは変えない。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags) in [([0x00, 0x00], 0x44u32), ([0x01, 0x00], 0x00)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x2000);
        env.backend.set(Gpr(1).state(), 1);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x336A), &mem).unwrap();
        env.backend
            .mem
            .write(
                VirtAddr(0x1000),
                &[0x66, 0x41, 0x83, 0xBC, 0x8C, 0x66, 0x13, 0x00, 0x00, 0x00],
            )
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x100A });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(
                VirtAddr(0x336A),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back, mem);
    }
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0134 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_r14w_imm() {
    // 66 41 F7 C6 00 02 = test r14w, 0x200。下位16が 0 なので ZF。上位は残る。gunzip 0x48b06a。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(14), 0x1111_2222_3333_0000);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x41, 0xF7, 0xC6, 0x00, 0x02])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let r14: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(14));
    assert_eq!(r14, 0x1111_2222_3333_0000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
}

#[test]
fn run_cmp_m16_imm_rbx_disp8() {
    // 66 83 7B 04 0A = cmpw $0xa, 0x4(%rbx)。等しいので ZF。メモリと rbx は残る。ping 0x42e7b3。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0x000Au16.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2006), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x83, 0x7B, 0x04, 0x0A])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let rbx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3));
    assert_eq!(rbx, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2006),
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

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0131 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_m8_imm_rsp_disp32() {
    // F6 84 24 10 00 00 00 01 = test BYTE PTR [rsp+0x10], 1。0&1 は ZF。メモリと rsp は残る。ping 0x4c4288。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0x00, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF6, 0x84, 0x24, 0x10, 0x00, 0x00, 0x00, 0x01],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb, [0x00, 0xAB]);
}

#[test]
fn run_cmp_m16_imm_rdi() {
    // 66 83 3F 02 = cmpw $2, (%rdi)。等しいので ZF。メモリと rdi は残る。ping 0x4be1f1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &2u16.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2002), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x83, 0x3F, 0x02])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let rdi: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7));
    assert_eq!(rdi, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2002),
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
fn run_cmp_imm_rsp_disp8() {
    // 81 7C 24 0C FF 00 00 00 = cmpl $0xff, 0xc(%rsp)。等しいので ZF。メモリと rsp は残る。nc 0x4c68d6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x200C), &0xffu32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2010), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x81, 0x7C, 0x24, 0x0C, 0xFF, 0x00, 0x00, 0x00],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x2000);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut nb = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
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
fn run_cmp_m16_imm8_r12() {
    // 66 41 83 7C 24 14 2E = cmpw $0x2e, 0x14(%r12)。等しいとゼロとパリティ。メモリは残る。rdev 0x4b3703。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &[0x2E, 0x00, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x66, 0x41, 0x83, 0x7C, 0x24, 0x14, 0x2E],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let mut got = [0u8; 3];
    env.backend
        .mem
        .read(
            VirtAddr(0x2014),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x2E, 0x00, 0xAB]);
}

// Covers: REQ-X86-0003 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0006 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0036 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_ax_imm8_sets_flags() {
    // 66 83 F8 FF = cmp $-1, %ax。0 と比較すると借りと補助キャリー。ax は残る。iostat 0x4bea1d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |ax: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(0).state(), ax);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x83, 0xF8, 0xFF])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        assert_eq!(env.backend.get(Gpr(0).state()), ax);
        env.backend.get(polyisa_guest_x86::sem::eflags_ref())
    };
    assert_eq!(run(0), 0x11);
    assert_eq!(run(0xFFFF), 0x44);
}

// Covers: REQ-X86-0006 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0027 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_ax_imm16() {
    // run 経由で 66 3D 00 08 (CMPW $0x0800,%ax) を回す。seq の停止点 0x476e5b に対応。
    // AX=0 -> CF=1、ZF=0 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0);
    let prog: &[u8] = &[
        0x66, 0x3D, 0x00, 0x08, // cmpw $0x0800,%ax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

#[test]
fn run_cmpb_imm_rip() {
    // run 経由で 80 3D + disp32 + imm8 (CMPB [RIP],imm8) を回す (64bit)。
    // [0x1500]=0 に CMPB $0 で ZF=1、je taken で exit(0x77)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1500), &[0u8]).unwrap();
    let prog: &[u8] = &[
        0x80, 0x3D, 0xF9, 0x04, 0x00, 0x00, 0x00, // cmpb $0,[rip+0x4f9] ([0x1500]=0 -> ZF=1)
        0x74, 0x09, // je +9 (to mov rdi,0x77)
        0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov rdi,1
        0xEB, 0x07, // jmp +7 (to mov rax,60)
        0x48, 0xC7, 0xC7, 0x77, 0x00, 0x00, 0x00, // mov rdi,0x77
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x77));
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0134 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_testw_memnd() {
    // run 経由で 66 F7 03 02 02 (TESTW [rbx],0x202) を回す。
    // [0x2000]=0x0202 で ZF=0 のまま exit(0)。fetch/dispatch/sem 経路の検証を兼ねる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x0202u16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0xF7, 0x03, 0x02, 0x02, // testw $0x202,(%rbx)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0042 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0006 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0052 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0022 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_m8_r8_rip_sets_zf() {
    // 44 38 35 F9 0F 00 00 = cmpb %r14b, 0xff9(%rip)。次の RIP 0x1007 から 0x2000。
    // 両方 0x10 で ZF=1、CF は消える。grep 0x4aec6d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x2000), &[0x10]).unwrap();
    env.backend.set(Gpr(14).state(), 0x10u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x44, 0x38, 0x35, 0xF9, 0x0F, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x41,
        0x40
    );
}

#[test]
fn run_cmp_rm32_imm_memnd_sets_zf() {
    // CMPL $0x2100,(%R14) (41 81 3E 00 21 00 00) を64ビットで回す。
    // R14=0x2000、[0x2000]=0x2100 -> ZF=1、eip は 0x1007 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x41, 0x81, 0x3E, 0x00, 0x21, 0x00, 0x00],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x2100u32.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(14), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

#[test]
fn run_cmp_rm32_imm_mem32_sets_zf() {
    // CMPL $0x66695A54,-0x100(%RBP) (81 BD 00 FF FF FF 54 5A 69 66) を回す。ls -l 対応。
    // RBP=0x2000、[0x1F00]=0x66695A54 -> ZF=1、eip は 0x100A に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x81, 0xBD, 0x00, 0xFF, 0xFF, 0xFF, 0x54, 0x5A, 0x69, 0x66],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1F00), &0x66695A54u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100A });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

// Covers: REQ-X86-0006 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0052 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0025 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_r64_sibd32_sets_zf() {
    // CMP RBX,[R12+0x98] (49 3B 9C 24 98 00 00 00) を64ビットで回す。
    // R12=0x2000、[0x2098]=7、RBX=7 -> ZF=1、eip は 0x1008 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x49, 0x3B, 0x9C, 0x24, 0x98, 0x00, 0x00, 0x00],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2098), &7u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 7);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0134 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_m16_imm_mem8() {
    // run 経由で 66 F7 45 08 02 04 (TESTW $0x402,[RBP+0x8]) を回す。hexdump 0x5c8822 対応。
    // [0x2008]=0x0402 で ZF=0 のまま exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x0402u16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0xF7, 0x45, 0x08, 0x02, 0x04, // testw $0x402,0x8(%rbp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0121 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_rax_imm32_sign_extends() {
    // 48 A9 00 F0 FF FF = test rax, 0xfffff000。imm32 は符号拡張され、
    // bit63 だけ立った rax と AND すると ZF=0。basename 0x4bff3f 対応。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0u32);
    env.backend
        .set(polyisa_guest_x86::sem::hi_ref(Gpr(0)), 0x8000_0000u32);
    let prog: &[u8] = &[
        0x48, 0xA9, 0x00, 0xF0, 0xFF, 0xFF, // test rax, 0xfffff000
        0x75, 0x10, // jne success
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov $60, %rax
        0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov $1, %rdi
        0x0F, 0x05, // syscall exit(1)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov $60, %rax
        0x48, 0x31, 0xFF, // xor %rdi, %rdi
        0x0F, 0x05, // syscall exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn run_cmp_di_imm16_sets_zf() {
    // 66 81 FF C0 0F = cmpw $0x0fc0, %di。一致なら ZF=1、edi は変えない。
    // basename 0x4bfaa8。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(7).state(), 0x1111_0FC0u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x81, 0xFF, 0xC0, 0x0F])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(env.backend.get(Gpr(7).state()), 0x1111_0FC0u32);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0x40
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0134 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_rm32_imm_rip_sets_zf() {
    // F7 05 disp32 imm32 = testl $0x231, 0xff6(%rip)。メモリは 0 なので ZF=1、CF は消える。
    // 番地は next_rip+disp = 0x2000。ls 0x4963b6。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xF7, 0x05, 0xF6, 0x0F, 0x00, 0x00, 0x31, 0x02, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x100A });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x41,
        0x40
    );
}

#[test]
fn run_cmp_rm_imm8_sibd_rbp() {
    // 83 7C 35 C8 00 = cmpl $0, -0x38(%rbp,%rsi)。0 と比べて ZF=1、CF は消える。
    // sed 0x4c93bc。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2080u32);
    env.backend.set(Gpr(6).state(), 8u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x83, 0x7C, 0x35, 0xC8, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x41,
        0x40
    );
}

// Covers: REQ-X86-0090 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0096 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0119 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_test_r32_sib_r14() {
    // 44 85 34 24 = testl %r14d, (%rsp)。0 と比べて ZF=1、CF は消える。awk 0x4a1c82。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(14).state(), 1u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x44, 0x85, 0x34, 0x24])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x41,
        0x40
    );
}

// Covers: REQ-X86-0003 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0052 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0033 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_r12_imm32() {
    // 41 81 3C 24 00 20 07 25 = cmpl $0x25072000, DWORD PTR [r12]。等しいと旗 0x44。awk 0x4a205a。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(12), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x2507_2000u32.to_le_bytes())
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2004), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x41, 0x81, 0x3C, 0x24, 0x00, 0x20, 0x07, 0x25],
        )
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x44);
    let r12: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(12));
    assert_eq!(r12, 0x2000);
    let mut nb = [0u8; 5];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000),
            &mut nb,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(nb, [0x00, 0x20, 0x07, 0x25, 0xAB]);
}

// Covers: REQ-X86-0003 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0006 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0023 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_cmp_si_dx_sets_flags() {
    // 66 39 D6 = cmpw %dx, %si。SI-DX の旗だけを更新する。fgrep 0x401227。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let run = |si: u32, dx: u32| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(6).state(), si);
        env.backend.set(Gpr(2).state(), dx);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x39, 0xD6])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
        assert_eq!(env.backend.get(Gpr(6).state()), si);
        assert_eq!(env.backend.get(Gpr(2).state()), dx);
        env.backend.get(polyisa_guest_x86::sem::eflags_ref())
    };
    assert_eq!(run(0x1234, 0x0034) & 0x41, 0);
    assert_eq!(run(0x0034, 0x0034) & 0x41, 0x40);
    assert_eq!(run(0x0010, 0x0020) & 1, 1);
}
