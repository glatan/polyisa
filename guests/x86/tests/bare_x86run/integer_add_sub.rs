// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 整数加減算命令の実行テストである（ADD・SUB・SBB）。

use crate::harness::{ExitOne, X64Exit, bare_x86_env, env16};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// Covers: REQ-X86-0001 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_add_and_exit() {
    let mut env = bare_x86_env();
    // コード頁（RWX）とスタック頁（RW）を写像する。
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // mov eax,5; push eax; mov eax,6; pop ecx; add eax,ecx (=11);
    // push eax; pop ebx; mov eax,1; int 0x80 (=exit(11))。
    let prog: &[u8] = &[
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax,5
        0x50, // push eax
        0xB8, 0x06, 0x00, 0x00, 0x00, // mov eax,6
        0x59, // pop ecx
        0x01, 0xC8, // add eax,ecx
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let out = run_x86::run(&mut env, 0x1000, &mut ExitOne, 1000);
    assert_eq!(out, Outcome::Exit(11));
}

// Covers: REQ-X86-0002 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_sub_r_sibd() {
    // run 経由で 2B 44 24 08 (SUB EAX,0x8(%rsp)) を回す。
    // EAX=10、[0x2008]=3 -> EAX=7、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 10);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x03u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x2B, 0x44, 0x24, 0x08, // sub eax,0x8(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
}

// Covers: REQ-X86-0001 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0060 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0013 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_r_sibd() {
    // run 経由で 48 03 7C 24 18 (ADD RDI,0x18(%rsp)) を回す。
    // RDI=0x100、[0x2018]=0x23 -> RDI=0x123、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x23u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x03, 0x7C, 0x24, 0x18, // add rdi,0x18(%rsp) (rdi=0x123)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(rdi=0x123)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x123));
}

// Covers: REQ-X86-0001 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0060 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0013 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0041 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_r_sibd_indexed() {
    // run 経由で 48 03 7C B4 28 (ADD RDI,[RSP+RSI*4+0x28]) を回す。sha1sum 0x5cab68 対応。
    // RSP=0x2000、RSI=0x10、[0x2068]=5、RDI=3 -> RDI=8、exit(8)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(7).state(), 3);
    env.backend
        .mem
        .write(VirtAddr(0x2068), &5u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x03, 0x7C, 0xB4, 0x28, // add rdi,[rsp+rsi*4+0x28] (rdi=8)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(rdi=8)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(8));
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0017 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_m32_r32_mem8() {
    // run 経由で 4C 29 6D A0 (SUB -0x60(%rbp),%r13) を回す。
    // RBP=0x2000、R13=3、[0x1FA0]=10 -> [0x1FA0]=7、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(Gpr(13).state(), 3);
    env.backend
        .mem
        .write(VirtAddr(0x1FA0), &0x0Au64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x4C, 0x29, 0x6D, 0xA0, // sub -0x60(%rbp),%r13 (REX.WR)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x1FA0),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 7);
}

#[test]
fn run_add_m32_r32_sibd() {
    // run 経由で 01 6C 24 18 (ADD 0x18(%rsp),%ebp) を回す。
    // [0x2018]=10、EBP=5 -> [0x2018]=15、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(5).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x0Au32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x01, 0x6C, 0x24, 0x18, // add 0x18(%rsp),%ebp
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2018),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 15);
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0062 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0034 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_m16_imm_sib() {
    // run 経由で 66 83 04 51 01 (ADDW $1,(%rcx,%rdx,2)) を回す。
    // RCX=0x2000、RDX=0、[0x2000]=0x10 -> 0x11、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0x2000);
    env.backend.set(Gpr(2).state(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x10u16.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0x83, 0x04, 0x51, 0x01, // addw $1,(%rcx,%rdx,2)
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
    assert_eq!(u16::from_le_bytes(back), 0x11);
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0060 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0034 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_rm_imm8_sibd() {
    // run 経由で 48 83 44 24 08 08 (ADDQ $8,0x08(%rsp)) を回す。test 0x5b1d4e 対応。
    // RSP=0x2000、[0x2008]=0 -> 8 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0u64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0x83, 0x44, 0x24, 0x08, 0x08, // addq $8,0x08(%rsp)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 8);
}

// Covers: REQ-X86-0041 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0002 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_sub_r_sibd_indexed() {
    // run 経由で 2B 44 B0 50 (SUBL 0x50(%rax,%rsi,4),%eax) を回す。head の停止点に対応。
    // RAX=0x2000、RSI=0x10、[0x2090]=3、EAX=10 -> EAX=7 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.set(Gpr(6).state(), 0x10);
    env.backend.set(Gpr(1).state(), 10);
    // dst ECX を使うため base RAX=0x2000 を保つ。2B 4C B0 50 (ecx) で回す。
    env.backend
        .mem
        .write(VirtAddr(0x2090), &0x03u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x2B, 0x4C, 0xB0, 0x50, // subl 0x50(%rax,%rsi,4),%ecx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 7);
}

#[test]
fn run_add_r_sib_indexed() {
    // run 経由で 03 0C 9F (ADD ECX,[RDI+RBX*4]) を回す。md5sum 0x5ca46d 対応 (REX 剥がし済み形).
    // RDI=0x2000、RBX=0x10、[0x2040]=5、ECX=3 -> ECX=8、exit(0)。ECX は exit 系列で潰れない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x10);
    env.backend.set(Gpr(1).state(), 3);
    env.backend
        .mem
        .write(VirtAddr(0x2040), &5u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x03, 0x0C, 0x9F, // add ecx,[rdi+rbx*4]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()), 8);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0005 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0016 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_byte_rdi_rax_cl() {
    // 28 0C 07 = sub byte [rdi+rax], cl。0x10-1 は 0x0F。dc 0x40abb4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(7), 0x2000);
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x10);
        polyisa_guest_x86::sem::write64(b, Gpr(1), 1);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0x10, 0xAB])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x28, 0x0C, 0x07])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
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
    assert_eq!(nb, [0x0F, 0xAB]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x14
    );
    let rdi: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7));
    let rax: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    let rcx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1));
    assert_eq!(rdi, 0x2000);
    assert_eq!(rax, 0x10);
    assert_eq!(rcx, 1);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0040 in=point out=full obs=direct oracle=spec
// Covers: REQ-X86-0016 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_m8_r8_reg_direct() {
    // run 経由で 28 D1 (SUB CL,DL) を回す。
    // ECX=5、EDX=3 -> CL=2、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 5);
    env.backend.set(Gpr(2).state(), 3);
    let prog: &[u8] = &[
        0x28, 0xD1, // sub cl,dl (cl=2)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(1).state()) & 0xFF, 2);
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0004 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0064 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0013 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_r16_memnd() {
    // 66 03 01 = addw (%rcx), %ax。gzip 0x4847b9。上位16ビットは残す。
    // 0x7fff+1 は 0x8000 になり OF と SF が立つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (ax, mem, eax, flags) in [
        (0x0002u32, [0x01, 0x00], 0x1111_0003u32, 0x04u32),
        (0x7fff, [0x01, 0x00], 0x1111_8000, 0x894),
    ] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(1).state(), 0x2000);
        env.backend.set(Gpr(0).state(), 0x1111_0000 | ax);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x2000), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x66, 0x03, 0x01])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
        assert_eq!(env.backend.get(Gpr(0).state()), eax);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
    }
}

#[test]
fn run_sub_m32_r32_mem32() {
    // 29 83 F8 2A 00 00 = subl %eax, 0x2af8(%rbx)。gzip 0x48473b。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, eax, flags, outb) in [
        (
            [0x05, 0x00, 0x00, 0x00],
            1u32,
            0x00u32,
            [0x04, 0x00, 0x00, 0x00],
        ),
        ([0x00, 0x00, 0x00, 0x00], 1, 0x95, [0xFF, 0xFF, 0xFF, 0xFF]),
    ] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(Gpr(0).state(), eax);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x4AF8), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x29, 0x83, 0xF8, 0x2A, 0x00, 0x00])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
        assert_eq!(env.backend.get(Gpr(0).state()), eax);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(
                VirtAddr(0x4AF8),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back, outb);
    }
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0004 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0062 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:16
// Covers: REQ-X86-0052 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0011 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_m16_r16_sibd32() {
    // 66 42 01 8C 82 64 13 00 00 = addw %cx, 0x1364(%rdx,%r8,4)。gzip 0x484a11。
    // 0x7fff+1 は 0x8000 になり OF と SF が立つ。%ecx の上位は残る。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags, outb) in [
        ([0x02, 0x00], 0x04u32, [0x03, 0x00]),
        ([0xFF, 0x7F], 0x894, [0x00, 0x80]),
    ] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(2).state(), 0x2000);
        polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(8), 1);
        env.backend.set(Gpr(1).state(), 0x1111_0001);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x3368), &mem).unwrap();
        env.backend
            .mem
            .write(
                VirtAddr(0x1000),
                &[0x66, 0x42, 0x01, 0x8C, 0x82, 0x64, 0x13, 0x00, 0x00],
            )
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
        assert_eq!(env.backend.get(Gpr(1).state()), 0x1111_0001);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 2];
        env.backend
            .mem
            .read(
                VirtAddr(0x3368),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(back, outb);
    }
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0004 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0031 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_addq_rbx_disp8_imm32() {
    // 48 81 43 50 00 02 00 00 = addq $0x200, 0x50(%rbx)。tar -tf 0x48e5e8。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let code = [0x48u8, 0x81, 0x43, 0x50, 0x00, 0x02, 0x00, 0x00];
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags, outb) in [(1u64, 0u32, 0x201u64), (0xFFFF_FFFF_FFFF_FF00, 0x05, 0x100)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.step(|b| {
            polyisa_guest_x86::sem::write64(b, Gpr(3), 0x2000);
            Ok(())
        })
        .unwrap();
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x2050), &mem.to_le_bytes())
            .unwrap();
        env.backend.mem.write(VirtAddr(0x2058), &[0xAB]).unwrap();
        env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let rbx: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(3));
        assert_eq!(rbx, 0x2000);
        let mut back = [0u8; 9];
        env.backend
            .mem
            .read(
                VirtAddr(0x2050),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(&back[..8], &outb.to_le_bytes());
        assert_eq!(back[8], 0xAB);
    }
}

// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0004 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0031 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_add_rm64_imm_sibd() {
    // 48 81 44 24 28 02 01 00 00 = addq $0x102, 0x28(%rsp)。bzip2 0x480dcd。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let code = [0x48u8, 0x81, 0x44, 0x24, 0x28, 0x02, 0x01, 0x00, 0x00];
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags, outb) in [(1u64, 0x04u32, 0x103u64), (0xFFFF_FFFF_FFFF_FF00, 0x01, 2)] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(4).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x2028), &mem.to_le_bytes())
            .unwrap();
        env.backend.mem.write(VirtAddr(0x1000), &code).unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1009 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
            flags
        );
        let mut back = [0u8; 8];
        env.backend
            .mem
            .read(
                VirtAddr(0x2028),
                &mut back,
                polyisa_mem::Access {
                    endian: polyisa_mem::Endian::Le,
                    align: polyisa_mem::Align::Unaligned,
                    kind: polyisa_mem::AccessKind::DataRead,
                },
            )
            .unwrap();
        assert_eq!(u64::from_le_bytes(back), outb);
    }
}

#[test]
fn run_add_rm8_imm_rdi_rax() {
    // 80 04 07 80 = addb $-128, (%rdi,%rax,1)。0x01 は 0x81。符号とパリティ。sha3sum 0x4b4f20。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend.set(Gpr(0).state(), 0x10);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x2010), &[0x01, 0xAB])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x80, 0x04, 0x07, 0x80])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(0x2010),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x81, 0xAB]);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x84);
}

#[test]
fn run_sub_m16_r16_mem8() {
    // 66 29 5D 52 = subw %bx, 0x52(%rbp)。0 から 1 を引くと借り。bx の上位は残る。lpq 0x4c3385。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(5).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0xABCD_0001);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2051), &[0xEE, 0x00, 0x00, 0xCD])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0x29, 0x5D, 0x52])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2051),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0xEE, 0xFF, 0xFF, 0xCD]);
    assert_eq!(env.backend.get(Gpr(3).state()), 0xABCD_0001);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x95);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0005 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0019 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_r64_sibd32() {
    // 4A 2B AC 2C C0 00 00 00 = subq 0xc0(%rsp,%r13,1), %rbp。1-2 は借り。iostat 0x448b8e。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x1000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(13), 0x1000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(5), 1);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x20c0), &2u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x4A, 0x2B, 0xAC, 0x2C, 0xC0, 0x00, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1008 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5)),
        u64::MAX
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x95);
}

#[test]
fn run_sbb_rm32_imm8_rsp() {
    // 83 5C 24 14 FF = sbbl $-1, 0x14(%rsp)。0 から -1 を引くと 1、借りが出る。fsck 0x4d272f。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x2014), &0u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x83, 0x5C, 0x24, 0x14, 0xFF])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x11);
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2014),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 1);
}

#[test]
fn run_add_rm16_imm() {
    // run 経由で 66 81 C6 FF 03 (ADDW $0x03ff,%si) を回す。seq の停止点 0x4c4677 に対応。
    // ESI=0x12340000 -> ESI=0x123403FF になり、exit(0)。mov は ESI を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(6).state(), 0x1234_0000);
    let prog: &[u8] = &[
        0x66, 0x81, 0xC6, 0xFF, 0x03, // addw $0x03ff,%si
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(6).state()), 0x1234_03FF);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0061 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0042 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0035 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_rm_imm8_rip() {
    // run 経由で 83 2D F9 0F 00 00 01 (SUBL $1,0xFF9(%rip)) を回す。head の停止点 0x417b1b に対応。
    // [0x2000]=10 - 1 = 9 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &10u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x83, 0x2D, 0xF9, 0x0F, 0x00, 0x00, 0x01, // subl $1,0xFF9(%rip)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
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
    assert_eq!(u32::from_le_bytes(back), 9);
}

#[test]
fn run_add_r_memnd() {
    // run 経由で REX.W 03 /r mod=00 (ADD RDX,[RBX]) を回す。
    // [0x1500]=0x40, RDX=0x10 -> RDX=0x50 になり、exit(0x50)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x1500), &[0x40u8, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC3, 0x00, 0x15, 0x00, 0x00, // mov rbx,0x1500
        0x48, 0xC7, 0xC2, 0x10, 0x00, 0x00, 0x00, // mov rdx,0x10
        0x48, 0x03, 0x13, // add rdx,[rbx] (rdx=0x50)
        0x48, 0x89, 0xD7, // mov rdi,rdx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x50)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x50));
}

#[test]
fn run_c7_mem32_generic_base() {
    // run 経由で C7 /0 mod=10 [RBX+disp32],imm32 (汎用base) を回す。
    // [0x1500]=0x11223344 を書き込み、exit(0)。読み戻しで検証する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x1000);
    let prog: &[u8] = &[
        0xC7, 0x83, 0x00, 0x05, 0x00, 0x00, 0x44, 0x33, 0x22,
        0x11, // movl $0x11223344,0x500(%rbx) ([0x1500])
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xBB, 0x00, 0x00, 0x00, 0x00, // mov ebx,0
        0xCD, 0x80, // int 0x80 -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(0));
    let mut back = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x1500),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(back), 0x1122_3344);
}

#[test]
fn run_sub_r32_sib() {
    // 2B 04 32 = sub eax, [rdx+rsi]。8-5=3。basename 0x4898fc 対応。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &5u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(0).state(), 8u32);
    env.backend.set(Gpr(2).state(), 0x2000u32);
    env.backend.set(Gpr(6).state(), 8u32);
    let prog: &[u8] = &[
        0x2B, 0x04, 0x32, // sub eax, [rdx+rsi]
        0x89, 0xC7, // mov edi, eax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov $60, %rax
        0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(3));
}

#[test]
fn run_add_m32_r32_sibd32() {
    // 01 AC 84 90 02 00 00 = addl %ebp, 0x290(%rsp,%rax,4)。10+3=13。
    // basename 0x48995c。Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2294), &10u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(0).state(), 1u32);
    env.backend.set(Gpr(5).state(), 3u32);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x01, 0xAC, 0x84, 0x90, 0x02, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(
            VirtAddr(0x2294),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 13);
}

#[test]
fn run_sub_m64_r64_sibd() {
    // 48 29 44 24 78 = subq %rax, 0x78(%rsp)。10-3=7。wc 0x49e1db。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2078), &10u64.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000u32);
    env.backend.set(Gpr(0).state(), 3u32);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x29, 0x44, 0x24, 0x78])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2078),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Natural,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 7);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0035 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_rm_imm8_sibd_rsp() {
    // 83 6C 24 58 1C = subl $0x1c, 0x58(%rsp)。seq 0x4d0bfa。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2058), &0x1234_0020u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x83, 0x6C, 0x24, 0x58, 0x1C])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2058), &mut got, acc)
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 0x1234_0004);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

// Covers: REQ-X86-0041 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0001 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_add_m64_r64_sib_scaled() {
    // 4E 01 3C E3 = addq %r15, (%rbx,%r12,8)。5+3=8。sort 0x4d2c0d。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0x2000);
        polyisa_guest_x86::sem::write64(b, Gpr(12), 1);
        polyisa_guest_x86::sem::write64(b, Gpr(15), 3);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &5u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x4E, 0x01, 0x3C, 0xE3])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2008),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(got), 8);
}

#[test]
fn run_grp1_82_alias() {
    // 0x82 は 0x80 の別名。80286 でも残り、386EX でも実行される
    // （SST 実測）。世代差の pin は bare_x86ext にある。
    // add al,5; mov bl,al。
    let mut env = env16(&[0x82, 0xC0, 0x05, 0x88, 0xC3], 0x1000);
    let mut sys = X64Exit;
    let out = run_x86::run_m16(&mut env, 0x1000, &mut sys, 2);
    assert!(matches!(out, Outcome::StepLimit { .. }));
    assert_eq!(env.backend.get(Gpr(3).state()) & 0xFF, 5);
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0005 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0029 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_rm8_imm80_mem() {
    // 80 68 04 03 = subb $3, 0x4(%rax)。0x10-3 は 0x0D。
    // ビット3からの借りで AF=1。0x0D の 1 ビットは奇数個で PF=0。
    // Ref: SPEC-X86-INTEL-SDM (v093)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &[0x10, 0xAB])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x80, 0x68, 0x04, 0x03])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 2];
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut got, acc)
        .unwrap();
    assert_eq!(got, [0x0D, 0xAB]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x10
    );
}

// Covers: REQ-X86-0002 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0005 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0032 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_sub_rm32_imm81_mem() {
    // 81 68 04 00 20 00 00 = subl $0x2000, 0x4(%rax)。
    // 0x1000-0x2000 は借りで CF=1、結果は負で SF=1、下位バイト 0 で PF=1。
    // Ref: SPEC-X86-INTEL-SDM (v093)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend
        .mem
        .write(VirtAddr(0x2004), &0x1000u32.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x81, 0x68, 0x04, 0x00, 0x20, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2004), &mut got, acc)
        .unwrap();
    assert_eq!(u32::from_le_bytes(got), 0xFFFF_F000);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8D5,
        0x85
    );
}

// Covers: REQ-X86-0063 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_add_eax_zero_extends() {
    // 01 D8 = addl %ebx,%eax。RAX=0xFFFF_FFFF_0000_0001、EBX=1 のとき
    // EAX の和は 2 で、RAX の上位 32 ビットはゼロにクリアされる。
    // Ref: SPEC-X86-INTEL-SDM (v093)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0xFFFF_FFFF_0000_0001);
        polyisa_guest_x86::sem::write64(b, Gpr(3), 1);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x01, 0xD8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)), 2);
}

// Covers: REQ-X86-0051 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_rex_byte_register_spl() {
    // REX 付きの 40 80 EC 01 は subb $1,%spl で、RSP のビット 7-0 が
    // 対象になる。REX なしの 80 EC 01 は subb $1,%ah で RAX の
    // ビット 15-8 が対象になる。Ref: SPEC-X86-INTEL-SDM (v093)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2101);
        polyisa_guest_x86::sem::write64(b, Gpr(0), 0x1200);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0x40, 0x80, 0xEC, 0x01, 0x80, 0xEC, 0x01],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    // spl: 0x01-1=0 で RSP は 0x2100。上位は変わらない。
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x2100
    );
    // ah: 0x12-1=0x11 で RAX は 0x1100。
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        0x1100
    );
}
