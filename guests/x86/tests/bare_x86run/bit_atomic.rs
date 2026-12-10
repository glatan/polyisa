// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ビット操作・シフト回転・アトミック交換命令の実行テストである（BT・BSF・BSR・BMI・SHLD・CMPXCHG・POPCNT・CRC32）。

use super::harness::{ExitOne, X64Exit, bare_x86_env, run32, run32_ex, run32_p};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run_bt_r32_imm() {
    // run 経由で 0F BA E3 1E (BT EBX,0x1E) を回す。
    // EBX=0x40000000 で CF=1 になり、exit(0)。経路の到達のみ確かめる。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x4000_0000);
    let prog: &[u8] = &[
        0x0F, 0xBA, 0xE3, 0x1E, // bt ebx,0x1e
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
fn run_xadd_r32_memnd() {
    // run 経由で F0 0F C1 03 (LOCK XADD EAX,[EBX]) を回す。
    // EAX=5、[0x2000]=3 -> EAX=3、[0x2000]=8、exit(0)。
    // LOCK は単一スレッド試作として無視する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 5);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x03u32.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0xF0, 0x0F, 0xC1, 0x03, // lock xadd eax,[ebx]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(0).state()), 60);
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
    assert_eq!(u32::from_le_bytes(back), 8);
}

#[test]
fn run_shr_rm8_imm8() {
    // run 経由で C0 E8 05 (SHRB $5,%al) を回す。head の停止点 0x4c9097 に対応。
    // AL=0xFF -> AL=0x07、CF=1。exit 系列で AL が潰れるため [0x2000] に退避して検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0xFF);
    let prog: &[u8] = &[
        0xC0, 0xE8, 0x05, // shrb $5,%al
        0x88, 0x05, 0xF7, 0x0F, 0x00, 0x00, // mov [rip+0xFF7],al -> [0x2000]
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
    assert_eq!(back[0], 0x07);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

#[test]
fn run_shr_r11b_rex() {
    // run 経由で 41 C0 EB 05 (SHRB $5,%r11b) を回す。grep 0x439314 対応。
    // R11B=0xFF -> R11B=0x07、CF=1、exit(0)。R11B は exit 系列で潰れない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(11), 0xFF);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x41, 0xC0, 0xEB, 0x05, // shrb $5,%r11b (REX.B)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(11).state()) & 0xFF, 0x07);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

#[test]
fn run_shr_r13b_1_rex() {
    // run 経由で 41 D0 ED (SHRB %r13b) を回す。sed 0x5bdd7d 対応。
    // R13B=0x03 -> R13B=0x01、CF=1、exit(0)。R13B は exit 系列で潰れない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 0x03);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x41, 0xD0, 0xED, // shrb %r13b (REX.B, count=1)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(13).state()) & 0xFF, 0x01);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

#[test]
fn run_shl_m8_1_mem32() {
    // D0 A0 F1 2A 00 00 = shlb 0x2af1(%rax)。gzip 0x484b2e。
    // 0x81 は 0x02 になり、CF と OF が立つ。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x4000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 0x2000);
    env.backend.mem.write(VirtAddr(0x4AF1), &[0x81]).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD0, 0xA0, 0xF1, 0x2A, 0x00, 0x00])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    let mut back = [0u8; 1];
    env.backend
        .mem
        .read(
            VirtAddr(0x4AF1),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(back, [0x02]);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
        0x801
    );
}

#[test]
fn run_shl_m32_imm8_mem8() {
    // C1 67 70 08 = shll $8, 0x70(%rdi)。bzip2 0x480237。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    for (mem, flags, outb) in [
        ([0x81, 0x00, 0x00, 0x00], 0x04u32, [0x00, 0x81, 0x00, 0x00]),
        ([0x00, 0x00, 0x00, 0x01], 0x845, [0x00, 0x00, 0x00, 0x00]),
    ] {
        let mut env = bare_x86_env();
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(7).state(), 0x2000);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend.mem.write(VirtAddr(0x2070), &mem).unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0xC1, 0x67, 0x70, 0x08])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
            flags
        );
        let mut back = [0u8; 4];
        env.backend
            .mem
            .read(
                VirtAddr(0x2070),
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

#[test]
fn run_rol_r12_cl() {
    // 49 D3 C4 = rolq %cl, %r12。4 回で 0x10000001 は 0x100000010。回数 0 は旗を残す。sha3sum 0x4b45f6。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x1000_0001);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 4);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x49, 0xD3, 0xC4])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(12)),
        0x1_0000_0010
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(12), 0x1000_0001);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 0);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 1);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(12)),
        0x1000_0001
    );
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 1);
}

#[test]
fn run_rol_bp_imm8() {
    // 66 C1 C5 08 = rol $8, %bp。0x00ab は 0xab00。上位は残る。httpd 0x4be767。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(5).state(), 0x1234_00AB);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x66, 0xC1, 0xC5, 0x08])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(Gpr(5).state()), 0x1234_AB00);
    // ROL は CF/OF のみに触り SF/ZF/PF は不変。結果 0xab00 の LSB=0 より
    // CF=0、OF=msb(v)^CF=1（8088 実測: 回数 1 の式を最終状態へ適用）。
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x800);
}

#[test]
fn run_ror_rm64_by1() {
    // 48 D1 C9 = rorq %rcx。下位1ビットが最上位へ回る。sha512sum 0x4b47c4。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(1), 3);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0xD1, 0xC9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0x8000_0000_0000_0001
    );
}

#[test]
fn run_rol_rm32_by1() {
    // run 経由で D1 C2 (ROLL $1,%edx) を回す。head の停止点 0x59eb6c に対応。
    // EDX=0x80000001 -> 0x00000003 になり、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(2).state(), 0x8000_0001);
    let prog: &[u8] = &[
        0xD1, 0xC2, // roll $1,%edx
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(env.backend.get(Gpr(2).state()), 0x0000_0003);
}

#[test]
fn run_shld_r64_cl_rexwr() {
    // run 経由で 4C 0F A5 C8 (SHLD RAX,R9,CL) を回す。seq の RBP 破壊バグに対応。
    // RAX=1、R9=0x8000000000000000、CL=1 -> RAX=3、RBP は保存される。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(polyisa_guest_x86::sem::hi_ref(Gpr(0)), 0);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(9), 0x8000_0000_0000_0000);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 1);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x7ffe_fcf0);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x4C, 0x0F, 0xA5, 0xC8, // shld rax,r9,cl
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    // RBP が保存される（旧実装は rm()/reg() 誤抽出で RBP を破壊した）。
    let rbp = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5));
    assert_eq!(rbp, 0x7ffe_fcf0);
}

#[test]
fn run_shrd_r64_cl_rexwr() {
    // run 経由で 4C 0F AD C0 (SHRD RAX,R8,CL) を回す。seq 10 の停止点 0x4c4425 対応。
    // RAX=2、R8=1、CL=1 -> RAX=0x8000000000000001、RBP は保存される。
    // exit 系列で RAX が潰れるため [0x2100] に退避して検証。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(0).state(), 2);
    env.backend.set(polyisa_guest_x86::sem::hi_ref(Gpr(0)), 0);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(8), 1);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(1).state(), 1);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(5), 0x7ffe_fcf0);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x4C, 0x0F, 0xAD, 0xC0, // shrd rax,r8,cl
        0x48, 0x89, 0x05, 0xF5, 0x10, 0x00, 0x00, // mov [rip+0x10F5],rax -> [0x2100]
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
            VirtAddr(0x2100),
            &mut back,
            polyisa_mem::Access {
                endian: polyisa_mem::Endian::Le,
                align: polyisa_mem::Align::Unaligned,
                kind: polyisa_mem::AccessKind::DataRead,
            },
        )
        .unwrap();
    assert_eq!(u64::from_le_bytes(back), 0x8000_0000_0000_0001);
    // RBP が保存される（SHLD と同じ rm0f/reg0f 経路）。
    let rbp = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(5));
    assert_eq!(rbp, 0x7ffe_fcf0);
}

// Covers: REQ-X86-0501 in=point out=partial obs=direct oracle=spec ctx=modes:64
#[test]
fn run_bt_r32_rm_rexr() {
    // run 経由で 44 0F A3 E8 (BT EAX,R13D) を回す。wc の停止点 0x5b380d に対応。
    // EAX=0x20 (bit5)、R13D=5 -> CF=1 になり、exit(0)。mov は旗を変えない。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(13), 5);
        Ok(())
    })
    .unwrap();
    env.backend.set(Gpr(0).state(), 0x20);
    let prog: &[u8] = &[
        0x44, 0x0F, 0xA3, 0xE8, // bt eax,r13d
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

#[test]
fn run_sar_rm64_cl() {
    // run 経由で REX.W D3 /7 (SAR RDI,CL) を回す。
    // RDI=0xF0、CL=2 -> RDI=0x3C になり、exit(0x3C)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xC7, 0xC7, 0xF0, 0x00, 0x00, 0x00, // mov rdi,0xF0
        0x48, 0xC7, 0xC1, 0x02, 0x00, 0x00, 0x00, // mov rcx,2
        0x48, 0xD3, 0xFF, // sar rdi,cl (rdi=0x3C)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x0F, 0x05, // syscall -> exit(rdi=0x3C)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0x3C));
}

// Covers: REQ-X86-0500 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
// Covers: REQ-X86-0503 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:64
#[test]
fn run_bts_r64_imm() {
    // 48 0F BA EA 34 (BTS RDX,0x34 REX.W)。RDX=0 -> RDX=1<<52、exit(0)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    let prog: &[u8] = &[
        0x48, 0x0F, 0xBA, 0xEA, 0x34, // bts rdx,0x34 (REX.W)
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0xC7, 0xC7, 0x00, 0x00, 0x00, 0x00, // mov rdi,0
        0x0F, 0x05, // syscall -> exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // RDXを再設定 (prog書込みでレジスタは変わらない)。
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(2));
        assert_eq!(v, 1u64 << 52);
        Ok(())
    })
    .unwrap();
}

#[test]
fn run_bt_m32_imm_sets_cf() {
    // BT [RDI],0x0C (0F BA 27 0C) を32ビットで回す。
    // RDI=0x100、[0x100]=0x1000 (bit12) -> CF=1、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBA, 0x27, 0x0C])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x1000u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(7).state(), 0x100);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        0x1
    );
}

#[test]
fn run_bt_m32_imm_sib_r12_sets_cf() {
    // BT [R12],9 (41 0F BA 24 24 09)。R12=0x100、[0x100]=0x200 (bit9) -> CF=1。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x41, 0x0F, 0xBA, 0x24, 0x24, 0x09])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x200u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(12).state(), 0x100);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        0x1
    );
}

#[test]
fn run_bt_m32_imm_rbx_sets_cf() {
    // BT [RBX],0x0B (0F BA 23 0B) を32ビットで回す。
    // RBX=0x100、[0x100]=0x800 (bit11) -> CF=1、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x0), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBA, 0x23, 0x0B])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x100), &0x800u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x100);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        0x1
    );
}

#[test]
fn run_bts_r64_rm_sets_bit() {
    // BTS RDX,RSI (48 0F AB F2) を64ビットで回す。
    // RDX=0、RSI=5 -> RDX=0x20、CF=0、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x48, 0x0F, 0xAB, 0xF2])
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(6), 5);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    env.step(|b| {
        let v = polyisa_guest_x86::sem::read64(b, Gpr(2));
        assert_eq!(v, 0x20);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        0x0
    );
}

#[test]
fn run_bt_m32_imm_sibd_sets_cf() {
    // BTL $0x10,0x18(%RSP) (0F BA 64 24 18 10) を64ビットで回す。
    // RSP=0x2000、[0x2018]=0x10000 (bit16) -> CF=1、eip は 0x1006 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBA, 0x64, 0x24, 0x18, 0x10])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2018), &0x10000u32.to_le_bytes())
        .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(4), 0x2000);
        Ok(())
    })
    .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1006 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        0x1
    );
}

#[test]
fn run_bswap_ecx() {
    // run 経由で 0F C9 (BSWAP ECX) を回す。ls -l 0x429c02 対応。
    // ECX=0x12345678 -> 0x78563412、eip は 0x1002 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xC9])
        .unwrap();
    env.backend.set(Gpr(1).state(), 0x1234_5678);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(1).state()), 0x7856_3412);
}

#[test]
fn run_bt_r64_rm_rexw() {
    // run 経由で 49 0F A3 D6 (BT R14,RDX) を回す。hexdump 0x5c8dd9 対応。
    // R14=0x800100003E00、RDX=0x20 -> CF=1、eip は 0x1004 に進む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(14), 0x8001_0000_3E00);
        Ok(())
    })
    .unwrap();
    env.step(|b| {
        polyisa_guest_x86::sem::write64(b, Gpr(2), 0x20);
        Ok(())
    })
    .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x49, 0x0F, 0xA3, 0xD6])
        .unwrap();
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x40);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x1,
        1
    );
}

// Covers: REQ-X86-0241 in=point out=full obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0245 in=point out=full obs=direct oracle=spec ctx=modes:64
#[test]
fn run_xchg_r8_swaps_bytes() {
    // 86 E9 = xchg %ch, %cl。86 D8 = xchg %bl, %al。フラグは残す。base64 0x4bd97a。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(1).state(), 0xABCD_1234);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x8D5);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x86, 0xE9])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(1).state()), 0xABCD_3412);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()), 0x8D5);

    let mut env = bare_x86_env();
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0xAA11);
    env.backend.set(Gpr(3).state(), 0xBB22);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x86, 0xD8])
        .unwrap();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0xAA22);
    assert_eq!(env.backend.get(Gpr(3).state()), 0xBB11);
}

#[test]
fn run_xadd_cmpxchg() {
    // xadd eax,ebx: eax=12, ebx=5。cmpxchg ebx,ecx: eax(12)!=ebx(5) → eax=5。
    let prog: &[u8] = &[
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax,5
        0xBB, 0x07, 0x00, 0x00, 0x00, // mov ebx,7
        0x0F, 0xC1, 0xD8, // xadd eax,ebx → eax=12, ebx=5
        0xB9, 0x09, 0x00, 0x00, 0x00, // mov ecx,9
        0x0F, 0xB1, 0xD9, // cmpxchg ecx,ebx: eax(12)!=ecx(9) → eax←9、ecx 不変
        0x89, 0xC2, // mov edx,eax → edx=9
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80（ebx=5 のまま）
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(5));
    assert_eq!(env.backend.get(Gpr(1).state()), 9);
    assert_eq!(env.backend.get(Gpr(2).state()), 9);
}

#[test]
fn run_cmpxchg_equal() {
    // eax==dest なら dest=src、ZF=1。
    let prog: &[u8] = &[
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax,5
        0xBB, 0x05, 0x00, 0x00, 0x00, // mov ebx,5
        0xB9, 0x09, 0x00, 0x00, 0x00, // mov ecx,9
        0x0F, 0xB1, 0xCB, // cmpxchg ebx,ecx: eax==ebx → ebx=ecx=9, ZF=1
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(9)
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(9));
    assert_ne!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

#[test]
fn run_bsf_bsr() {
    // bsf=最下位 1 ビット、bsr=最上位 1 ビット。0x80000001 → 0 と 31。
    let prog: &[u8] = &[
        0xB9, 0x01, 0x00, 0x00, 0x80, // mov ecx,0x80000001
        0x0F, 0xBC, 0xC1, // bsf eax,ecx → 0
        0x89, 0xC6, // mov esi,eax（結果を退避）
        0x0F, 0xBD, 0xD1, // bsr edx,ecx → 31
        0x89, 0xD3, // mov ebx,edx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(31)
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(31));
    assert_eq!(env.backend.get(Gpr(6).state()), 0);
}

#[test]
fn run_bt_ops() {
    // bts ebx,4 → ebx=0x10,CF=0。btc ebx,4 → ebx=0,CF=1。bt ebx,0 → CF=0。btr via reg。
    let prog: &[u8] = &[
        0x0F, 0xBA, 0xEB, 0x04, // bts ebx,4
        0x0F, 0xBA, 0xFB, 0x04, // btc ebx,4
        0x0F, 0xBA, 0xEB, 0x07, // bts ebx,7 → ebx=0x80
        0x0F, 0xBA, 0xEB, 0x06, // bts ebx,6 → ebx=0xC0
        0x0F, 0xBA, 0xE3, 0x06, // bt ebx,6 → CF=1
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(0xC0)
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0xC0));
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

#[test]
fn run_bt_regform() {
    // bt eax,ebx（0F A3 /r）と btr eax,ebx（0F B3 /r）。
    let prog: &[u8] = &[
        0xB8, 0x20, 0x00, 0x00, 0x00, // mov eax,0x20
        0xBB, 0x05, 0x00, 0x00, 0x00, // mov ebx,5
        0x0F, 0xA3, 0xD8, // bt eax,ebx → bit5=1 → CF=1
        0x0F, 0xB3, 0xD8, // btr eax,ebx → bit5 を消す → eax=0
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(0)
    ];
    let (out, mut env) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0));
    assert_ne!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 0);
}

#[test]
fn run_shld_shrd() {
    // shld eax,ebx,8 と shrd eax,ebx,8。
    let prog: &[u8] = &[
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax,0x12345678
        0xBB, 0xF0, 0xDE, 0xBC, 0x9A, // mov ebx,0x9ABCDEF0
        0x0F, 0xA4, 0xD8, 0x08, // shld eax,ebx,8 → 0x3456789A
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(0x3456789A)
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x3456_789A));

    let prog2: &[u8] = &[
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax,0x12345678
        0xBB, 0xF0, 0xDE, 0xBC, 0x9A, // mov ebx,0x9ABCDEF0
        0x0F, 0xAC, 0xD8, 0x08, // shrd eax,ebx,8 → 0xF0123456
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out2, _) = run32(prog2, 100);
    assert_eq!(out2, Outcome::Exit(0xF012_3456));
}

#[test]
fn run_shld_cl() {
    // CL カウントの SHLD。cl=4 → eax=(0x12345678<<4)|(ebx>>28)。
    let prog: &[u8] = &[
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax,0x12345678
        0xBB, 0xF0, 0xDE, 0xBC, 0x9A, // mov ebx,0x9ABCDEF0
        0xB1, 0x04, // mov cl,4
        0x0F, 0xA5, 0xD8, // shld eax,ebx,cl → 0x2345678F? ebx>>28=0x9 → 0x23456789
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x2345_6789));
}

#[test]
fn run_a1_popcnt() {
    // F3 0F B8 CB = popcnt ecx,ebx。ebx=0xF0F00F0F → 16。
    // 機能集合への明示追加と、既定モデル（Nehalem は POPCNT 持ち）
    // の両方で実行する。
    let prog: &[u8] = &[
        0xBB, 0x0F, 0x0F, 0xF0, 0xF0, // mov ebx,0xF0F00F0F
        0xF3, 0x0F, 0xB8, 0xCB, // popcnt ecx,ebx
        0x89, 0xCB, // mov ebx,ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        false,
        polyisa_guest_x86::DEFAULT_FEATS | polyisa_guest_x86::FEAT_POPCNT,
        &polyisa_guest_x86::DEFAULT_PARAMS,
    );
    assert_eq!(out, Outcome::Exit(16));
    // 既定モデル（Nehalem）でも POPCNT が通る。
    let (out2, _) = run32(prog, 100);
    assert_eq!(out2, Outcome::Exit(16));
}

#[test]
fn run_a1_crc32() {
    // F2 0F 38 F1 C2 = crc32 eax,edx。eax=0xFFFFFFFF, edx=0x44332211
    // → CRC32C(b"\x11\x22\x33\x44", 0xFFFFFFFF) = 0xDFDA361D。
    let prog: &[u8] = &[
        0xBA, 0x11, 0x22, 0x33, 0x44, // mov edx,0x44332211
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF, // mov eax,0xFFFFFFFF
        0xF2, 0x0F, 0x38, 0xF1, 0xC2, // crc32 eax,edx
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0xDFDA_361D));
}

#[test]
fn run_a1_crc32_byte() {
    // F2 0F 38 F0 C2 = crc32 eax,dl。eax=0, dl=0x42 → 0xA0406D4B。
    let prog: &[u8] = &[
        0xB2, 0x42, // mov dl,0x42
        0x31, 0xC0, // xor eax,eax
        0xF2, 0x0F, 0x38, 0xF0, 0xC2, // crc32 eax,dl
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0xA040_6D4B));
}

#[test]
fn run_a1_cmpxchg8b() {
    // cmpxchg8b [0x2040]: EDX:EAX=0:0、メモリ=1:2 → 不一致 →
    // EDX:EAX にメモリ値、ZF=0。ebx=edx|eax=3。
    let mut prog = vec![
        0x31, 0xC0, // xor eax,eax
        0x31, 0xD2, // xor edx,edx
        0x31, 0xC9, // xor ecx,ecx
        0x31, 0xDB, // xor ebx,ebx
        0x0F, 0xC7, 0x0D, 0x40, 0x20, 0x00, 0x00, // cmpxchg8b [0x2040]
        0x09, 0xD0, // or eax,edx
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80,
    ];
    prog.resize(0x40, 0x90);
    prog.extend_from_slice(&2u32.to_le_bytes());
    prog.extend_from_slice(&1u32.to_le_bytes());
    // データは 0x1040 に置くが、参照先は 0x2040 — マップ済みの
    // 0x2000 ページを使うようアドレスを直す。
    let _ = prog;
    // プログラム側のデータ領域は使わないので別途書き込む。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &2u32.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2044), &1u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, false);
    // EDX:EAX <- 1:2 → eax|edx = 3。
    assert_eq!(out, Outcome::Exit(3));
    // メモリは変わらない（不一致なので書き戻しは同値）。
    let mut got = [0u8; 8];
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
    assert_eq!(u64::from_le_bytes(got), (1u64 << 32) | 2);
}

#[test]
fn bsf_zero_input_param() {
    // bsf eax, ecx（ecx=0）。入力 0 のときの宛先は挙動パラメータ
    // bsf_zero_input で決まる: unchanged=宛先を保つ、zero=0 にする。
    let prog: &[u8] = &[
        0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx,0
        0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax,0x1234
        0x0F, 0xBC, 0xC1, // bsf eax,ecx
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    // 既定（unchanged）: 宛先は 0x1234 のまま。
    let (out, mut env) = run32_p(prog, 10, &polyisa_guest_x86::DEFAULT_PARAMS);
    assert_eq!(out, Outcome::Exit(0x1234));
    // 入力 0 では ZF が立つ（宛先の扱いとは独立）。
    let flags: u32 = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_ne!(flags & 0x40, 0);
    // zero: 宛先は 0 になる。
    let params = polyisa_guest_x86::Params {
        bsf_zero_input: polyisa_guest_x86::BSF_ZERO_INPUT_DEST_ZERO,
        ..Default::default()
    };
    let (out, _) = run32_p(prog, 10, &params);
    assert_eq!(out, Outcome::Exit(0));
}

#[test]
fn tzcnt_zero_input() {
    // tzcnt eax, ecx（ecx=0）。入力 0 のときの宛先はオペランド幅 32
    // （bsf との後方互換でコンパイラが rep bsf として発行する経路）。
    let prog: &[u8] = &[
        0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx,0
        0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax,0x1234
        0xF3, 0x0F, 0xBC, 0xC1, // tzcnt eax,ecx
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    // v1（bmi1 なし）では rep-bsf として実行され、実機通り宛先は不変（0x1234）。
    let (out, _) = run32_p(prog, 10, &polyisa_guest_x86::DEFAULT_PARAMS);
    assert_eq!(out, Outcome::Exit(0x1234));
    // bmi1 搭載なら tzcnt 意味で幅 32 になる。
    let (out2, _) = run32_ex(
        prog,
        10,
        polyisa_guest_x86::DEFAULT_FEATS | polyisa_guest_x86::FEAT_BMI1,
    );
    assert_eq!(out2, Outcome::Exit(32));
}

#[test]
fn tzcnt_nonzero_input() {
    // tzcnt eax, ecx（ecx=8）→ 3。非ゼロは bsf と一致。
    let prog: &[u8] = &[
        0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx,8
        0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax,0x1234
        0xF3, 0x0F, 0xBC, 0xC1, // tzcnt eax,ecx
        0x50, // push eax
        0x5B, // pop ebx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, _) = run32_p(prog, 10, &polyisa_guest_x86::DEFAULT_PARAMS);
    assert_eq!(out, Outcome::Exit(3));
}

#[test]
fn run32_lzcnt_adcx_adox() {
    // LZCNT/ADCX/ADOX をマップ経路で回す。フラグ連鎖込み。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0xB9, 0xFF, 0x00, 0x00, 0x00, // mov ecx,0xFF
        0xF3, 0x0F, 0xBD, 0xC1, // lzcnt eax,ecx  → 24, CF=0
        0xBB, 0x00, 0x00, 0x00, 0x00, // mov ebx,0
        0xF3, 0x0F, 0xBD, 0xD3, // lzcnt edx,ebx  → 32, CF=1
        0x66, 0x0F, 0x38, 0xF6, 0xCA, // adcx ecx,edx   → 0xFF+32+1=0x120, CF=0
        0xF3, 0x0F, 0x38, 0xF6, 0xC1, // adox eax,ecx   → 24+0x120+0=0x138
        0x89, 0xC3, // mov ebx,eax
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(0x138)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut ExitOne, 1000, false);
    assert_eq!(out, Outcome::Exit(0x138));
    // ADOX は OF だけを動かす: OF=0 を保ち、CF は ADCX で消費済み。
    let fl: u32 = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(fl & 0x801, 0, "CF/OF both clear");
    // LZCNT 機能が無い CPU では F3 0F BD は BSR として動く
    // （デコードはしない、モデル機能の規則）。
    use polyisa_guest_x86::{MODE_ADR_A32, MODE_ADR_SHIFT, MODE_OPD_O32, MODE_OPD_SHIFT};
    let modes = (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    let d = polyisa_guest_x86::decode_map(
        &[0xF3, 0x0F, 0xBD, 0xC1],
        modes,
        polyisa_guest_x86::model_feats("generic32"),
    );
    assert!(d.is_none(), "generic32 has no lzcnt; F3 0F BD unmapped");
}

#[test]
fn run64_rao_cmpccxadd() {
    // RAO-INT のメモリ読み書きと、CMPZXADD の成立/不成立両側。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_RAOINT
        | polyisa_guest_x86::FEAT_CMPCCXADD;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    let vals: [(u64, u64); 7] = [
        (0x2000, 5),
        (0x2008, 0x1f),
        (0x2010, 0x41),
        (0x2018, 0x33),
        (0x2020, 5),
        (0x2028, 10),
        (0x2030, 10),
    ];
    for (a, x) in vals {
        env.backend
            .mem
            .write(VirtAddr(a), &x.to_le_bytes())
            .unwrap();
    }
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xB9, 0x12, 0, 0, 0, // mov ecx,0x12
        0x0F, 0x38, 0xFC, 0x08, // aadd [rax],ecx
        0x66, 0x0F, 0x38, 0xFC, 0x48, 0x08, // aand [rax+8],ecx
        0xF2, 0x0F, 0x38, 0xFC, 0x48, 0x10, // aor [rax+0x10],ecx
        0xF3, 0x0F, 0x38, 0xFC, 0x48, 0x18, // axor [rax+0x18],ecx
        0x48, 0x0F, 0x38, 0xFC, 0x48, 0x20, // aadd [rax+0x20],rcx
        0xB9, 0x0A, 0, 0, 0, // mov ecx,10
        0xBA, 0x07, 0, 0, 0, // mov edx,7
        0xC4, 0xE2, 0x69, 0xE4, 0x48, 0x28, // cmpzxadd [rax+0x28],ecx,edx
        0xB9, 0x0B, 0, 0, 0, // mov ecx,11
        0xC4, 0xE2, 0x69, 0xE4, 0x48, 0x30, // cmpzxadd [rax+0x30],ecx,edx
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let q = |a: u64| {
        let mut b = [0u8; 8];
        env.backend.mem.read(VirtAddr(a), &mut b, acc).unwrap();
        u64::from_le_bytes(b)
    };
    assert_eq!(q(0x2000), 0x17, "aadd32");
    assert_eq!(q(0x2008), 0x12, "aand32");
    assert_eq!(q(0x2010), 0x53, "aor32");
    assert_eq!(q(0x2018), 0x21, "axor32");
    assert_eq!(q(0x2020), 0x17, "aadd64");
    assert_eq!(q(0x2028), 17, "cmpzxadd taken memory");
    assert_eq!(q(0x2030), 10, "cmpzxadd not-taken memory");
    assert_eq!(
        env.backend.get(Gpr(1).state()),
        10,
        "cmpzxadd returns old memory"
    );
}

#[test]
fn run64_cmpccxadd_width() {
    // VEX.W=0 は 32 ビット、W=1 は 64 ビット。pp=66 を legacy
    // operand-size prefix と混同すると 16 ビットに縮むので、上位
    // ビットを持つ値で writeback と destination を確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_CMPCCXADD;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xdead_beef_0000_0010u64.to_le_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x1234_5678_9abc_def0u64.to_le_bytes())
        .unwrap();
    let mut prog = vec![
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // movabs rax,0x2000
        0xB9, 0x10, 0, 0, 0, // mov ecx,0x10
        0xBA, 0x20, 0, 0, 0, // mov edx,0x20
        0xC4, 0xE2, 0x69, 0xE4, 0x08, // cmpzxadd [rax],ecx,edx (W=0)
        0x48, 0x89, 0x48, 0x10, // mov [rax+0x10],rcx（32 ビット old のゼロ拡張）
        0x48, 0xB9, // movabs rcx,old64
    ];
    prog.extend_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
    prog.extend_from_slice(&[
        0x48, 0xBA, // movabs rdx,0x1_0000_0000
    ]);
    prog.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    prog.extend_from_slice(&[
        0xC4, 0xE2, 0xE9, 0xE4, 0x48, 0x08, // cmpzxadd [rax+8],rcx,rdx (W=1)
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ]);
    env.backend.mem.write(VirtAddr(0x1000), &prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let q = |a: u64| {
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(a), &mut b, polyisa_mem::Access::DATA_LE)
            .unwrap();
        u64::from_le_bytes(b)
    };
    assert_eq!(
        q(0x2000),
        0xdead_beef_0000_0030,
        "W=0 は上位 32 ビットを残す"
    );
    assert_eq!(q(0x2010), 0x10, "W=0 の destination は 32 ビットゼロ拡張");
    assert_eq!(
        q(0x2008),
        0x1234_5678_9abc_def0u64.wrapping_add(0x1_0000_0000),
        "W=1 は 64 ビットで加算する"
    );
    assert_eq!(
        polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(1)),
        0x1234_5678_9abc_def0
    );
}

// Covers: REQ-X86-0144 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0154 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_rcl_rm32_by1_through_cf() {
    // D1 D0 = rcl eax,1。eax=0x80000000、CF=0 -> eax=0、CF=1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0x8000_0000u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD1, 0xD0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

// Covers: REQ-X86-0145 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0155 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_rcr_rm32_by1_through_cf() {
    // D1 D8 = rcr eax,1。eax=1、CF=0 -> eax=0、CF=1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 1);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD1, 0xD8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

// Covers: REQ-X86-0151 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_sar_rm32_by1_flags() {
    // D1 F8 = sar eax,1。0x80000000 -> 0xC0000000、CF=0、OF=0、SF=PF=1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.set(Gpr(0).state(), 0x8000_0000u32);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x800);
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0xD1, 0xF8])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1002 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0xC000_0000u32);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x8C5,
        0x84
    );
}

// Covers: REQ-X86-0156 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0157 in=point out=partial obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_shxd_one_bit_flags_sign_change() {
    // SHLD eax,ebx,1: 0x40000000 -> 0x80000000、CF=0、OF=1。
    // SHRD eax,ebx,1: 1 -> 0x80000000、CF=1、OF=1。
    // Ref: SPEC-X86-INTEL-SDM (v093).
    for (op, input, source, value, flags) in [
        (0xA4u8, 0x4000_0000u32, 0u32, 0x8000_0000u32, 0x800u32),
        (0xACu8, 1u32, 1u32, 0x8000_0000u32, 0x801u32),
    ] {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.set(Gpr(0).state(), input);
        env.backend.set(Gpr(3).state(), source);
        env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0);
        env.backend
            .mem
            .write(VirtAddr(0x1000), &[0x0F, op, 0xD8, 0x01])
            .unwrap();
        let mut sys = X64Exit;
        let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
        assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
        assert_eq!(env.backend.get(Gpr(0).state()), value);
        assert_eq!(
            env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x801,
            flags
        );
    }
}

// Covers: REQ-X86-0502 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0504 in=point out=partial obs=direct oracle=spec ctx=modes:64
// Covers: REQ-X86-0509 in=point out=full obs=indirect oracle=spec ctx=modes:64;widths:32
#[test]
fn run_bt_memory_negative_register_offset() {
    // bt [rdi],esi。RDI=0x2004、ESI=-1 なら 32 ビット幅のビット列では
    // 1 要素手前（0x2000）の bit31 を選ぶ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xA3, 0x37])
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x8000_0000u32.to_le_bytes())
        .unwrap();
    env.backend.set(Gpr(7).state(), 0x2004);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(6), u64::MAX);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

// Covers: REQ-X86-0503 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_bt_imm_modulo_width() {
    // bt ebx,0x21。32 ビット幅では imm8 は modulo 32 で bit1 を選ぶ。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBA, 0xE3, 0x21])
        .unwrap();
    env.backend.set(Gpr(3).state(), 2);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1004 });
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 1, 1);
}

// Covers: REQ-X86-0505 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
// Covers: REQ-X86-0506 in=point out=full obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_bsf_bsr_nonzero_64mode() {
    let prog: &[u8] = &[
        0xB9, 0x01, 0x00, 0x00, 0x80, // mov ecx,0x80000001
        0x0F, 0xBC, 0xC1, // bsf eax,ecx -> 0
        0x89, 0xC6, // mov esi,eax
        0x0F, 0xBD, 0xD1, // bsr edx,ecx -> 31
        0x89, 0xD7, // mov edi,edx
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall
    ];
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 20, true);
    assert_eq!(out, Outcome::Exit(31));
    assert_eq!(env.backend.get(Gpr(6).state()), 0);
    assert_eq!(env.backend.get(Gpr(2).state()), 31);
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}

// Covers: REQ-X86-0507 in=point out=partial obs=direct oracle=spec ctx=modes:64;widths:32
#[test]
fn run_bsf_zero_keeps_low_destination_64mode() {
    // 32 ビット形でソース 0。ZF=1、少なくとも operand-width の下位32ビットは
    // スキャン番号で上書きされない。上位32ビットの扱いは実装状態 partial。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xBC, 0xC1])
        .unwrap();
    env.backend.set(Gpr(1).state(), 0);
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(0), 0xAAAA_0000_0000_1234);
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1, true);
    assert_eq!(out, Outcome::StepLimit { pc: 0x1003 });
    assert_eq!(env.backend.get(Gpr(0).state()), 0x1234);
    assert_ne!(
        env.backend.get(polyisa_guest_x86::sem::eflags_ref()) & 0x40,
        0
    );
}
