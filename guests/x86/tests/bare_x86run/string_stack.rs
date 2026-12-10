// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 文字列反復命令とスタック操作命令の実行テストである（REP MOVS・STOS・CMPS・SCAS・PUSH・POP）。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_rex_b_and_stack64() {
    // REX.B (R8/R9) と 64ビットスタックを run 経由で回す。
    // mov rax,0x77 (48 C7 C0); mov r8,rax (49 89 C0); push r8 (41 50);
    // pop r9 (41 59); mov rdi,r9 (4C 89 CF); mov rax,60; syscall -> exit(0x77)
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC0, 0x77, 0x00, 0x00, 0x00, // mov rax,0x77
        0x49, 0x89, 0xC0, // mov r8,rax
        0x41, 0x50, // push r8
        0x41, 0x59, // pop r9
        0x4C, 0x89, 0xCF, // mov rdi,r9
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(0x77)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_rep_movsb() {
    // REP MOVSB を run 経由で回す。ECX=3 で [0x1500..0x1502] を [0x1600..] に写す。
    // mov esi,0x1500 相当は push/pop で作る（mov imm は EAX のみ）。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x1500), &[7, 8, 9]).unwrap();
    let prog: &[u8] = &[
        0xB8, 0x00, 0x15, 0x00, 0x00, // mov eax,0x1500
        0x50, // push eax
        0x5E, // pop esi (esi=0x1500)
        0xB8, 0x00, 0x16, 0x00, 0x00, // mov eax,0x1600
        0x50, // push eax
        0x5F, // pop edi (edi=0x1600)
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax,3
        0x50, // push eax
        0x59, // pop ecx (ecx=3)
        0xF3, 0xA4, // rep movsb
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0x50, // push eax
        0x5B, // pop ebx (ebx=1)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1 (exit)
        0xCD, 0x80, // int 0x80 -> exit(1)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = ExitOne;
    let out = run_x86::run(&mut env, 0x1000, &mut sys, 100);
    assert_eq!(out, Outcome::Exit(1));
    let mut back = [0u8; 3];
    env.backend
        .mem
        .read(
            VirtAddr(0x1600),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [7, 8, 9]);
}

// Covers: REQ-X86-0375 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_rep_stosb_zero_count() {
    // run 経由で F3 AA (REP STOSB) を RCX=0 で回す。od 0x5ad076 対応。
    // RDI=0x2000、[0x2000]=0x00、AL=0xFF、RCX=0 -> [0x2000]==0x00、exit(0)。
    // 旧実装は1バイト格納して 2^64 回ループし step limit になった。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(7).state(), 0x2000);
    env.backend.set(Gpr(1).state(), 0);
    env.backend.set(Gpr(0).state(), 0xFF);
    env.backend.mem.write(VirtAddr(0x2000), &[0u8]).unwrap();
    let prog: &[u8] = &[
        0xF3, 0xAA, // rep stosb (何もしない)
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
    assert_eq!(back, [0u8]);
}

#[test]
fn run_push_qword_rsp_disp32() {
    // FF B4 24 10 01 00 00 = push qword [rsp+0x110]。top 0x44e0d6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2100);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2210), &0x1111_2222_3333_4444u64.to_le_bytes())
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x1000),
            &[0xFF, 0xB4, 0x24, 0x10, 0x01, 0x00, 0x00],
        )
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1007 });
    let rsp: u64 = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4));
    assert_eq!(rsp, 0x20F8);
    let mut slot = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x20F8),
            &mut slot,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(slot), 0x1111_2222_3333_4444);
    let mut src = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2210),
            &mut src,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(src), 0x1111_2222_3333_4444);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_push_m64_rbx_disp8() {
    // FF 73 40 = pushq 0x40(%rbx)。変位の 8 バイトを積み、RSP は 8 減る。旗は残る。vi 0x4ce196。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(3), 0x2000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2200);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x2040),
            &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xAB],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFF, 0x73, 0x40])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let mut got = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x21f8),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    let mut src = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2040),
            &mut src,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(src, [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x21f8
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_pop_m64_rdi_disp8() {
    // 8F 47 40 = popq 0x40(%rdi)。スタックの 8 バイトを写し、RSP は 8 進む。旗は残る。vi 0x4ce187。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), 0x2100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x2000);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        )
        .unwrap();
    env.backend.mem.write(VirtAddr(0x2048), &[0xAB]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x8F, 0x47, 0x40])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    let mut got = [0u8; 9];
    env.backend
        .mem
        .read(
            VirtAddr(0x2040),
            &mut got,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(got, [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xAB]);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x2108
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_pop_rbx_1p0_keeps_hi() {
    // POP RBX (0x5B) は64ビット既定のため上位を消さない。1.0 の復元を確かめる。
    // RSP=0x2000 に 1.0 を置き、RBX=0 から POP 1回で RBX=1.0・RSP=0x2008 になる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &[0x5B]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x3ff0_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(3), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(3));
        assert_eq!(v, 0x3ff0_0000_0000_0000);
        let rsp = polyisa_guest_x86::sem::read64(b, Gpr(4));
        assert_eq!(rsp, 0x2008);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_push_m64_sibd_from_rsp() {
    // FF 74 24 68 = pushq 0x68(%rsp)。減算前の番地を読む。seq 0x4d1a81。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2100);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2168), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xFF, 0x74, 0x24, 0x68])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(4).state()), 0x20f8);
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut back = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x20f8), &mut back, acc)
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x1122_3344_5566_7788);
}

#[test]
fn run_pusha_popa() {
    // pusha で全レジスタを退避、ebx を潰して popa で復元。
    let prog: &[u8] = &[
        0xBB, 0x22, 0x00, 0x00, 0x00, // mov ebx,0x22
        0x60, // pusha
        0x31, 0xDB, // xor ebx,ebx
        0x61, // popa（esp の pop は捨てられる）
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x22));
    assert_eq!(env.backend.get(Gpr(4).state()), 0x2000);
}

// Covers: REQ-X86-0244 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0245 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0246 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_xlat() {
    // al=[ebx+al]。テーブルを 0x3000 に置く。
    let prog: &[u8] = &[
        0xBB, 0x00, 0x30, 0x00, 0x00, // mov ebx,0x3000
        0xB0, 0x02, // mov al,2
        0xD7, // xlat → al=[0x3002]=7
        0x0F, 0xB6, 0xD8, // movzx ebx,al
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(7)
    ];
    let (_out, mut env) = run32(prog, 0);
    env.backend
        .mem
        .write(VirtAddr(0x3000), &[9u8, 8, 7, 6])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), 0x1000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    assert_eq!(out, Outcome::Exit(7));
}

// Covers: REQ-X86-0363 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0368 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0369 in=point out=partial obs=indirect oracle=spec ctx=modes:64
// Covers: REQ-X86-0372 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0376 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_rep_movsb64() {
    // F3 A4 = rep movsb。rcx 回だけ [rsi]→[rdi]。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF3u8, 0xA4])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x3000), &[1u8, 2, 3, 4])
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x3000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 3);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 3, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x3100), &mut got, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(got, [1, 2, 3, 0]);
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)), 0);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x3003
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x3103
    );
}

// Covers: REQ-X86-0364 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0368 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0372 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_rep_stosb64() {
    // F3 AA = rep stosb。al を [rdi] に rcx 回。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xB0u8, 0x5A, 0xF3, 0xAA])
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 4);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 5, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    let mut got = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x3100), &mut got, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(got, [0x5A; 4]);
}

// Covers: REQ-X86-0366 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0370 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0373 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0376 in=point out=partial obs=indirect oracle=spec ctx=modes:64
#[test]
fn run_repe_cmpsb() {
    // F3 A6 = repe cmpsb。等しい間続ける。src="abcx", dst="abcz"。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xF3u8, 0xA6])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x3000), b"abcx").unwrap();
    env.backend.mem.write(VirtAddr(0x3100), b"abcz").unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x3000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 5);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 4, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    // 4 要素目で ZF=0 → ecx=1 で停止、rsi/rdi は 4 進む。
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)), 1);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x3004
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x3104
    );
}

// Covers: REQ-X86-0367 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0371 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0374 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_repne_scasb() {
    // F2 AE = repne scasb。al と違う間続ける。al='x'、buf="aaxb"。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xB0u8, 0x78, 0xF2, 0xAE])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x3100), b"aaxb").unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 8);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 4, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    // 3 要素目で ZF=1 → rcx=8-3=5、rdi=+3。
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)), 5);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x3103
    );
}

// Covers: REQ-X86-0363 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0365 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0368 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_movs_lods_scas_single() {
    // 単発 movsb + lodsb。rsi=0x3000('Q'), rdi=0x3100。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    // movsb; lodsb; mov edi,eax→exit 値は rdi の下位…exit は rdi 全体。
    // 代わりに [0x3100]='Q' と al='T' を検証。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xA4u8, 0xAC])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x3000), b"QT").unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x3000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    let mut got = [0u8; 1];
    env.backend
        .mem
        .read(VirtAddr(0x3100), &mut got, polyisa_mem::Access::DATA_LE)
        .unwrap();
    assert_eq!(got, [b'Q']);
    // lodsb で al=[0x3001]='T'、rsi=0x3002。
    let rax = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
    assert_eq!(rax & 0xff, b'T' as u64);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x3002
    );
}

// Covers: REQ-X86-0360 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0361 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0372 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_rep_movsb_a32_zero_extends_pointers_and_count() {
    // 67 F3 A4 = a32 rep movsb。ECX/ESI/EDI を使い、更新は上位32ビットを0にする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x67u8, 0xF3, 0xA4])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x3000), &[9u8, 8]).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x5555_0000_0000_3000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x6666_0000_0000_3100);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0x7777_0000_0000_0002);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 2, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)), 0);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x3002
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x3102
    );
}

// Covers: REQ-X86-0358 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0364 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0368 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_stosq_rexw() {
    // 48 AB = stosq。RAX の 8 バイトを書き RDI を 8 進める。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48u8, 0xAB])
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0x1122_3344_5566_7788);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(read_q(&mut env, 0x3100), 0x1122_3344_5566_7788);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x3108
    );
}

// Covers: REQ-X86-0365 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_lodsd_zero_extends_rax() {
    // AD = lodsd。32ビット書き込みは RAX 上位32ビットを0にする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &[0xADu8]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x3000), &0x8899_aabcu32.to_le_bytes())
        .unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), u64::MAX);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x3000);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0)),
        0x8899_aabc
    );
}

// Covers: REQ-X86-0366 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0368 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
// Covers: REQ-X86-0370 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:8
#[test]
fn run_cmpsb_direction_and_df_down() {
    // A6 = cmpsb。rSI側 - rDI側なので 1-2 は CF=1/ZF=0。DF=1 では両ポインタが戻る。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &[0xA6u8]).unwrap();
    env.backend.mem.write(VirtAddr(0x3000), &[1u8]).unwrap();
    env.backend.mem.write(VirtAddr(0x3100), &[2u8]).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), 0x3000);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(7), 0x3100);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x402);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    let f = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(f & 1, 1);
    assert_eq!(f & 0x40, 0);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(6)),
        0x2fff
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7)),
        0x30ff
    );
}

fn read_q(env: &mut BareEnv, a: u64) -> u64 {
    let mut x = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(a), &mut x, polyisa_mem::Access::DATA_LE)
        .unwrap();
    u64::from_le_bytes(x)
}

fn one64(prog: &[u8], rsp: u64) -> BareEnv {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), rsp);
    env
}

// Covers: REQ-X86-0303 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0304 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0308 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_push_imm32_sign_extends64() {
    let mut env = one64(&[0x68, 0xff, 0xff, 0xff, 0xff], 0x2100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x20f8
    );
    assert_eq!(read_q(&mut env, 0x20f8), u64::MAX);
}

// Covers: REQ-X86-0307 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_push_imm8_sign_extends64() {
    let mut env = one64(&[0x6a, 0x80], 0x2100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(read_q(&mut env, 0x20f8), 0xffff_ffff_ffff_ff80);
}

// Covers: REQ-X86-0303 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0303 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_push_66_and_rexw_widths() {
    let mut env = one64(&[0x66, 0x50], 0x2100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x20fe
    );
    let mut env = one64(&[0x66, 0x48, 0x50], 0x2100);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x20f8
    );
}

// Covers: REQ-X86-0305 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0347 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_push_pop_rsp_ordering() {
    let mut env = one64(&[0x54], 0x2100);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(read_q(&mut env, 0x20f8), 0x2100);

    // 5C = pop rsp。加算は宛先書き込みより先なので、最終の RSP は
    // 積まれていた値 0xdead になる（加算後の 0x2108 ではない）。
    let mut env = one64(&[0x5c], 0x2100);
    env.backend
        .mem
        .write(VirtAddr(0x2100), &0xdeadu64.to_le_bytes())
        .unwrap();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0xdead
    );

    // 8F C4 = pop rsp（8F /0 mod=11）。register 形と同じく積まれて
    // いた値が残る。
    let mut env = one64(&[0x8f, 0xc4], 0x2100);
    env.backend
        .mem
        .write(VirtAddr(0x2100), &0xbeafu64.to_le_bytes())
        .unwrap();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0xbeaf
    );
}

// Covers: REQ-X86-0312 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_pop_mem_rsp_base_uses_postincrement_rsp() {
    // 8F 44 24 10 = pop qword [rsp+0x10]。POP は RSP 加算後に EA を求める。
    let mut env = one64(&[0x8f, 0x44, 0x24, 0x10], 0x2100);
    env.backend
        .mem
        .write(VirtAddr(0x2100), &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(read_q(&mut env, 0x2118), 0x1122_3344_5566_7788);
}

// Covers: REQ-X86-0314 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0315 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_pushfq_clears_vm_rf_and_keeps_flags() {
    let mut env = one64(&[0x9c], 0x2100);
    let flags = 0x3_0000 | 0x8d5;
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    assert_eq!(read_q(&mut env, 0x20f8), 0x8d5);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), flags);
}

// Covers: REQ-X86-0316 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0317 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_popfq_user_mode_flag_boundaries() {
    let mut env = one64(&[0x9d], 0x2100);
    // bit1(reserved)、VIP/VIF/VM は現在値を保つ。IOPL=0 なので IF は積まれた値に変わらない。
    let cur = 0x2 | 0x2_0000 | 0x8_0000 | 0x10_0000;
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), cur);
    env.backend
        .mem
        .write(VirtAddr(0x2100), &u64::MAX.to_le_bytes())
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1001 });
    let got = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(got, 0x3e4dd7);
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x2108
    );
}

// Covers: REQ-X86-0319 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0321 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_enter_leave_level0_64() {
    // enter 0x10,0; leave。ENTER は push rbp; rbp=rsp; rsp-=0x10 と同じ配置を作る。
    let mut env = one64(&[0xc8, 0x10, 0x00, 0x00, 0xc9], 0x2200);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(5), 0x1122_3344_5566_7788);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5)),
        0x21f8
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x21e8
    );
    assert_eq!(read_q(&mut env, 0x21f8), 0x1122_3344_5566_7788);
    let out = run_x86::run_mode(&mut env, 0x1004, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1005 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5)),
        0x1122_3344_5566_7788
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(4)),
        0x2200
    );
}
