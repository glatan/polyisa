// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! CPUID・XSAVE／XCR0・PKRU・CET・TSX・セグメント・システム命令および例外条件の実行テストである。

use super::harness::{ExcProbe, ExitOne, X64Exit, bare_x86_env, run32, run32_p, w32};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn cpuid_leaf_d0_ebx_tracks_current_xcr0() {
    let feats: std::collections::BTreeSet<String> = [
        "xsave", "xsaveopt", "xsavec", "avx", "avx512f", "amx_tile", "apx",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let tbl = polyisa_guest_x86::cpuid::derive(&feats, &Default::default());
    let mut env = bare_x86_env();
    for (i, row) in tbl.iter().enumerate() {
        for (r, v) in row.iter().enumerate() {
            env.backend.set(polyisa_guest_x86::sem::cpuid_ref(i, r), *v);
        }
    }
    for (xcr0, ebx) in [(7u64, 832u32), (0x8_0003, 1088), (0x6_0007, 11008)] {
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), xcr0);
        env.step(|b| {
            let eax = b.konst::<polyisa_sem::W32>(0xD);
            let ecx = b.konst::<polyisa_sem::W32>(0);
            b.set(polyisa_guest_x86::sem::Gpr(0).state(), eax);
            b.set(polyisa_guest_x86::sem::Gpr(1).state(), ecx);
            polyisa_guest_x86::sem::cpuid(b)
        })
        .unwrap();
        assert_eq!(env.backend.get(Gpr(3).state()), ebx, "xcr0={xcr0:x}");
        assert_eq!(env.backend.get(Gpr(1).state()), 11008, "max size");
    }
}

#[test]
fn run_ud1_traps() {
    // UD1（0F B9）は UD2 と同じく #UD → 未実装として止まる。
    let prog: &[u8] = &[0x0F, 0xB9, 0xC0];
    let (out, _) = run32(prog, 10);
    assert!(matches!(out, Outcome::Unimplemented { .. }));
}

#[test]
fn run32_cpl0_system_instructions_gp() {
    // Linux ユーザーモード経路では CPL0 専用命令を実行せず #GP 側へ
    // 倒す。GAP-0026 の例外配送がない間は VM 境界で Unimplemented。
    for prog in [
        &[0x0F, 0x01, 0x15, 0x00, 0x20, 0x00, 0x00][..], // lgdt [0x2000]
        &[0x0F, 0x01, 0x1D, 0x00, 0x20, 0x00, 0x00][..], // lidt [0x2000]
        &[0x0F, 0x01, 0xF0][..],                         // lmsw ax
        &[0x0F, 0x00, 0xD0][..],                         // lldt ax
        &[0x0F, 0x00, 0xD8][..],                         // ltr ax
    ] {
        let (out, _) = run32(prog, 3);
        assert!(matches!(out, Outcome::Unimplemented { .. }), "{prog:02x?}");
    }
}

#[test]
fn run32_invalid_lock_forms_ud() {
    // LOCK はメモリ宛て RMW にだけ有効。通常ロードやレジスタ宛て
    // RMW では #UD。ユーザーモードでは例外配送まで行かず VM 境界。
    for prog in [
        &[0xF0, 0x8B, 0x00][..], // lock mov eax,[eax]
        &[0xF0, 0x01, 0xC0][..], // lock add eax,eax
    ] {
        let (out, _) = run32(prog, 3);
        assert!(matches!(out, Outcome::Unimplemented { .. }), "{prog:02x?}");
    }
    // 対照: lock add [eax],eax は受理される。
    let prog = &[
        0xB8, 0x00, 0x20, 0x00, 0x00, // mov eax,0x2000
        0xF0, 0x01, 0x00, // lock add [eax],eax
    ];
    let (out, _) = run32(prog, 2);
    assert!(matches!(out, Outcome::StepLimit { .. }), "{out:?}");
}

#[test]
fn run_mov_sr_roundtrip() {
    // mov ax,fs; or ax,0x33; mov fs,ax; mov bx,fs → ebx=0x33。
    let prog: &[u8] = &[
        0x8C, 0xE0, // mov ax,fs
        0x66, 0x83, 0xC8, 0x33, // or ax,0x33
        0x8E, 0xE0, // mov fs,ax
        0x8C, 0xE3, // mov bx,fs
        0x0F, 0xB7, 0xDB, // movzx ebx,bx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x33));
}

#[test]
fn run_push_pop_sreg() {
    // fs=0x1234 → push fs → gs=0 → pop gs → gs=0x1234。
    let prog: &[u8] = &[
        0x66, 0xB8, 0x34, 0x12, // mov ax,0x1234
        0x8E, 0xE0, // mov fs,ax
        0x0F, 0xA0, // push fs
        0x66, 0xB8, 0x00, 0x00, // mov ax,0
        0x8E, 0xE8, // mov gs,ax
        0x0F, 0xA9, // pop gs
        0x8C, 0xEB, // mov bx,gs
        0x0F, 0xB7, 0xDB, // movzx ebx,bx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x1234));
}

#[test]
fn run_push_pop_es_ds() {
    // primary map の push es/pop ds（非64bit 専用）。
    let prog: &[u8] = &[
        0x66, 0xB8, 0x55, 0x00, // mov ax,0x55
        0x8E, 0xC0, // mov es,ax
        0x06, // push es
        0x1F, // pop ds
        0x8C, 0xDB, // mov bx,ds
        0x0F, 0xB7, 0xDB, // movzx ebx,bx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x55));
}

#[test]
fn run_arpl() {
    // ax.rpl=0 < bx.rpl=3 → ax=0x13・ZF=1 で分岐。
    let prog: &[u8] = &[
        0x66, 0xB8, 0x10, 0x00, // mov ax,0x10
        0x66, 0xBB, 0x23, 0x00, // mov bx,0x23
        0x63, 0xD8, // arpl ax,bx
        0x74, 0x07, // jz +7
        0xBB, 0xEF, 0xBE, 0x00, 0x00, // mov ebx,0xBEEF
        0xEB, 0x06, // jmp +6
        0x66, 0x89, 0xC3, // mov bx,ax
        0x0F, 0xB7, 0xDB, // movzx ebx,bx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x13));
}

#[test]
fn run_hlt_is_nop() {
    let prog: &[u8] = &[
        0xF4, // hlt（ユーザモード近似として nop）
        0xBB, 0x42, 0x00, 0x00, 0x00, // mov ebx,0x42
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x42));
}

#[test]
fn run_sysenter_is_int80() {
    // sysenter は i386 syscall ABI と同じトラップで表す。
    let prog: &[u8] = &[
        0xBB, 0x77, 0x00, 0x00, 0x00, // mov ebx,0x77
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0x0F, 0x34, // sysenter
    ];
    let (out, _) = run32(prog, 100);
    assert_eq!(out, Outcome::Exit(0x77));
}

#[test]
fn run_sysexit_jumps() {
    // sysexit: edx→eip, ecx→esp。
    let mut prog = vec![
        0xBA, 0x20, 0x10, 0x00, 0x00, // mov edx,0x1020
        0xB9, 0x00, 0x20, 0x00, 0x00, // mov ecx,0x2000
        0x0F, 0x35, // sysexit
    ];
    prog.resize(0x20, 0x90);
    prog.extend_from_slice(&[
        0xBB, 0x5A, 0x00, 0x00, 0x00, // mov ebx,0x5A
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80,
    ]);
    let (out, _) = run32(&prog, 100);
    assert_eq!(out, Outcome::Exit(0x5A));
}

#[test]
fn run32_sdt_lar() {
    // SGDT/LGDT/SIDT/LIDT・SLDT/STR/LLDT/LTR・VERR/VERW/LAR/LSL。
    // ディスクリプタ機構を持たないので保護系検査は全て失敗
    // （ZF=0）になるモデル規約を検証する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // 0x2100: 擬似テーブル {limit=0x1234, base=0x56789ABC}。
    env.backend
        .mem
        .write(
            VirtAddr(0x2100),
            &[0x34, 0x12, 0xBC, 0x9A, 0x78, 0x56, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x0F, 0x01, 0x05, 0x00, 0x22, 0x00, 0x00, // sgdt [0x2200]
        0x0F, 0x01, 0x0D, 0x08, 0x22, 0x00, 0x00, // sidt [0x2208]
        0x0F, 0x00, 0xC1, // sldt cx
        0x0F, 0x00, 0xCA, // str dx
        0x0F, 0x00, 0xE0, // verr ax
        0x0F, 0x00, 0xE8, // verw ax
        0xB8, 0x77, 0x77, 0x00, 0x00, // mov eax,0x7777
        0x0F, 0x02, 0xC0, // lar eax, ax
        0x0F, 0x03, 0xC0, // lsl eax, ax
        0xA3, 0x14, 0x22, 0x00, 0x00, // mov [0x2214],eax
        0x0F, 0x01, 0x25, 0x10, 0x22, 0x00, 0x00, // smsw [0x2210]
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(ebx=0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut ExitOne, 1000, false);
    assert_eq!(out, Outcome::Exit(0));
    // SGDT/SIDT は初期値 0 を退避する（load 系は CPL0 なので
    // ユーザーモードのこの経路では実行しない）。
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 16];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    assert_eq!(&v[..6], &[0; 6], "sgdt initial");
    assert_eq!(&v[8..14], &[0; 6], "sidt initial");
    // ディスクリプタ機構を持たないので LDTR/TR は 0。
    let cx: u32 = env.backend.get(Gpr(1).state());
    let dx: u32 = env.backend.get(Gpr(2).state());
    assert_eq!(cx & 0xFFFF, 0, "sldt");
    assert_eq!(dx & 0xFFFF, 0, "str");
    // VERR/VERW/LAR/LSL は ZF=0 かつ dest 不変（eax=0x7777）。
    let efl: u32 = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(efl & 0x40, 0, "verr/verw/lar/lsl ZF");
    // lar/lsl は ZF=0 経路なので dest 不変（0x7777 のまま）。
    let mut lw = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(0x2214), &mut lw, acc)
        .unwrap();
    assert_eq!(u32::from_le_bytes(lw), 0x7777, "lar/lsl dest 不変");
    // SMSW は msw パラメータ（既定 0xFFF0）を書く。
    let mut w = [0u8; 2];
    env.backend.mem.read(VirtAddr(0x2210), &mut w, acc).unwrap();
    assert_eq!(u16::from_le_bytes(w), 0xFFF0, "smsw");
}

#[test]
fn run32_rdrand_rdseed() {
    // RDRAND/RDSEED/SERIALIZE。真のエントロピー源を持たないので
    // `rand_seed` を混ぜた splitmix64 の決定的列を返すモデル規約を、
    // 実装と独立の参照計算で照合する。
    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    fn splitmix(seed: u64, state: u64) -> u64 {
        let mut z = state.wrapping_add(seed);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let seed = u64::from(polyisa_guest_x86::DEFAULT_PARAMS.rand_seed);
    let want1 = splitmix(seed, GOLDEN) as u32;
    let want2 = splitmix(seed, GOLDEN.wrapping_mul(2)) as u32;
    let want3 = splitmix(seed, GOLDEN.wrapping_mul(3)) as u32;
    let prog: &[u8] = &[
        0x0F, 0xC7, 0xF0, // rdrand eax
        0xA3, 0x04, 0x22, 0x00, 0x00, // mov [0x2204],eax → want1
        0x0F, 0xC7, 0xF9, // rdseed ecx
        0x89, 0x0D, 0x08, 0x22, 0x00, 0x00, // mov [0x2208],ecx → want2
        0x0F, 0x01, 0xE8, // serialize（実質 nop）
        0x0F, 0xC7, 0xF2, // rdrand edx
        0x89, 0x15, 0x0C, 0x22, 0x00, 0x00, // mov [0x220C],edx → want3
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80
    ];
    let (out, mut env) = run32_p(prog, 20, &polyisa_guest_x86::DEFAULT_PARAMS);
    assert_eq!(out, Outcome::Exit(0));
    // CF=1、他の演算フラグは 0（rdrand 契約）。最後のフラグ書きは rdrand edx。
    let fl: u32 = env.backend.get(polyisa_guest_x86::sem::eflags_ref());
    assert_eq!(fl & 0x8D5, 1, "CF=1・残りの演算フラグは 0");
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 16];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    assert_eq!(
        u32::from_le_bytes(v[4..8].try_into().unwrap()),
        want1,
        "rdrand eax"
    );
    assert_eq!(
        u32::from_le_bytes(v[8..12].try_into().unwrap()),
        want2,
        "rdseed ecx"
    );
    assert_eq!(
        u32::from_le_bytes(v[12..16].try_into().unwrap()),
        want3,
        "rdrand edx"
    );
    // 負のデコード検査: F2 形は予約。F3 形は RDPID/SENDUIPI が
    // 宣言済みだが、F2 の XSUSLDTRK スロットは未宣言。
    use polyisa_guest_x86::{MODE_ADR_A32, MODE_ADR_SHIFT, MODE_OPD_O32, MODE_OPD_SHIFT};
    let modes = (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    let feats = polyisa_guest_x86::DEFAULT_FEATS;
    for bytes in [
        &[0xF2, 0x0F, 0xC7, 0xF0][..], // F2 rdrand → 予約
        &[0xF3, 0x0F, 0xC7, 0xF0][..], // F3 rdrand → SENDUIPI（64 ビット専用）
        &[0xF2, 0x0F, 0xC7, 0xF8][..], // F2 rdseed → 予約
        &[0xF2, 0x0F, 0x01, 0xE8][..], // F2 serialize → XSUSLDTRK
        &[0x66, 0x0F, 0x01, 0xE8][..], // 66 serialize → #UD（XED 実測）
    ] {
        assert!(
            polyisa_guest_x86::decode_map(bytes, modes, feats).is_none(),
            "{bytes:?}"
        );
    }
    // F3 0F C7 F8 は RDSEED ではなく RDPID。
    let d = polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0xC7, 0xF8], modes, feats).unwrap();
    assert_eq!(d.insn, polyisa_guest_x86::Insn::RdpidRv);
    // F3 0F 01 E8 は SERIALIZE ではなく SETSSBSY（CET-SS）。
    let d = polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0x01, 0xE8], modes, feats).unwrap();
    assert_eq!(d.insn, polyisa_guest_x86::Insn::Setssbsy);
    // NP・66 形は受理する。
    for bytes in [
        &[0x0F, 0xC7, 0xF0][..],
        &[0x66, 0x0F, 0xC7, 0xF0][..], // rdrand ax
        &[0x0F, 0xC7, 0xF8][..],
    ] {
        assert!(
            polyisa_guest_x86::decode_map(bytes, modes, feats).is_some(),
            "{bytes:?}"
        );
    }
}

#[test]
fn run64_fsgsbase_cet() {
    // FSGSBASE（F3 0F AE /0-/3、64 ビットモード専用）と CET-SS の
    // ユーザー命令。影響スタックはモデル化しないので
    // INCSSP/SETSSBSY/CLRSSBSY/RSTORSSP は no-op、RDSSP は 0 固定、
    // WRSS/WRUSS は通常ストア。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x12345678
        0xF3, 0x48, 0x0F, 0xAE, 0xD0, // wrfsbase rax
        0x48, 0x31, 0xC0, // xor rax,rax
        0xF3, 0x48, 0x0F, 0xAE, 0xC0, // rdfsbase rax
        0x48, 0xA3, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov [0x2200],rax
        0x48, 0xB9, 0xEF, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rcx,0xBEEF
        0xF3, 0x48, 0x0F, 0xAE, 0xD9, // wrgsbase rcx
        0xF3, 0x48, 0x0F, 0xAE, 0xCA, // rdgsbase rdx
        0x48, 0x89, 0x14, 0x25, 0x08, 0x22, 0x00, 0x00, // mov [0x2208],rdx
        0xF3, 0x48, 0x0F, 0x1E, 0xC8, // rdsspq rax → 0
        0x48, 0xA3, 0x10, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov [0x2210],rax
        0xF3, 0x0F, 0xAE, 0xE8, // incsspd eax（no-op）
        0xF3, 0x0F, 0x01, 0xE8, // setssbsy（no-op）
        0xF3, 0x0F, 0xAE, 0x35, 0x00, 0x21, 0x00, 0x00, // clrssbsy [rip+0x2100]（no-op）
        0xF3, 0x0F, 0x01, 0x2D, 0x00, 0x21, 0x00, 0x00, // rstorssp [rip+0x2100]（no-op）
        0x48, 0xB8, 0xAA, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0xBBAA
        0x48, 0x0F, 0x38, 0xF6, 0x04, 0x25, 0x00, 0x23, 0x00, 0x00, // wrss [0x2300],rax
        0x66, 0x48, 0x0F, 0x38, 0xF5, 0x04, 0x25, 0x10, 0x23, 0x00,
        0x00, // wruss [0x2310],rax
        // WRUSS の必須 66 はオペコード選択子なので、REX.W なしでも
        // 幅は縮まず 4 バイト書き込みになる。
        0x66, 0x0F, 0x38, 0xF5, 0x04, 0x25, 0x18, 0x23, 0x00, 0x00, // wruss [0x2318],eax
        0xF3, 0x0F, 0x01, 0xEA, // saveprevssp（no-op）
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // wruss d 形の書き込み幅を区別できるよう上位を汚しておく。
    env.backend.mem.write(VirtAddr(0x2318), &[0xFF; 4]).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x120];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    assert_eq!(q(0), 0x1234_5678, "wrfsbase→rdfsbase");
    assert_eq!(q(8), 0xBEEF, "wrgsbase→rdgsbase");
    assert_eq!(q(0x10), 0, "rdsspq = 0");
    assert_eq!(q(0x100), 0xBBAA, "wrss store");
    assert_eq!(q(0x110), 0xBBAA, "wruss store");
    // 必須 66 は幅を縮めないので d 形でも 4 バイト書き込み。
    let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
    assert_eq!(w(0x118), 0xBBAA, "wruss dword store");
    // 負のデコード検査: FSGSBASE のメモリ形・mod=11 の WRSS/WRUSS は拒否。
    use polyisa_guest_x86::{MODE_ADR_A64, MODE_ADR_SHIFT, MODE_M64, MODE_OPD_O32, MODE_OPD_SHIFT};
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let feats = polyisa_guest_x86::DEFAULT_FEATS;
    for bytes in [
        &[0x0F, 0x38, 0xF6, 0xC1][..],       // NP WRSS mod=11 → 予約
        &[0x66, 0x0F, 0x38, 0xF5, 0xC1][..], // WRUSS mod=11 → 予約
    ] {
        assert!(
            polyisa_guest_x86::decode_map(bytes, modes, feats).is_none(),
            "{bytes:?}"
        );
    }
    // FSGSBASE は mod=11 専用。mod≠11 の F3 /0 は FXSAVE のスロット
    // だが、E1b の XED 整合で接頭辞付き FXSAVE は #UD。
    assert!(polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0xAE, 0x00], modes, feats).is_none());
    // A4d で UMONITOR が宣言されたので F3 0F AE /6 mod=11 は受理。
    let d = polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0xAE, 0xF0], modes, feats).unwrap();
    assert_eq!(d.insn, polyisa_guest_x86::Insn::UmonitorRv);
    // F3 0F 1E /1 mod=11 は ENDBR ではなく RDSSP として解読され、
    // 他の mod=11 形は従来通りヒント NOP（endbr）に落ちる。
    let d = polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0x1E, 0xC8], modes, feats).unwrap();
    assert_eq!(d.insn, polyisa_guest_x86::Insn::RdsspdRv);
    let d = polyisa_guest_x86::decode_map(&[0xF3, 0x0F, 0x1E, 0xC0], modes, feats).unwrap();
    assert_eq!(d.insn, polyisa_guest_x86::Insn::Endbr);
    // FSGSBASE は 64 ビットモード専用なので 32 ビットでは拒否。
    use polyisa_guest_x86::{MODE_ADR_A32, MODE_OPD_O32 as O32};
    let modes32 = (O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    for bytes in [
        &[0xF3, 0x0F, 0xAE, 0xC0][..], // rdfsbase
        &[0xF3, 0x0F, 0xAE, 0xC8][..], // rdgsbase
        &[0xF3, 0x0F, 0xAE, 0xD0][..], // wrfsbase
        &[0xF3, 0x0F, 0xAE, 0xD8][..], // wrgsbase
    ] {
        assert!(
            polyisa_guest_x86::decode_map(bytes, modes32, feats).is_none(),
            "{bytes:?}"
        );
    }
}

#[test]
fn run64_xsave_xcr0() {
    // XGETBV/XSETBV と FXSAVE/FXRSTOR/XSAVE/XRSTOR/XSAVEOPT。
    // xsave 領域は 0x4000（FXSAVE）、0x4400（XSAVE/XSAVEOPT）。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x4000), 2, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x5000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x5800);
    // run_image と同じ電源投入状態（XCR0=1 で x87 成分のみ有効）。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 3);
    env.backend.set(polyisa_guest_x86::sem::xcomp_supp_ref(), 3);
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x4000
        0xD9, 0xE8, // fld1 → st[top=7]=1.0
        0x66, 0x0F, 0x76, 0xC0, // pcmpeqd xmm0,xmm0 → all-ones
        0x0F, 0xAE, 0x03, // fxsave [rbx]
        0x0F, 0x01, 0xD0, // xgetbv → eax=3（初期 xcr0=3）
        0x89, 0x04, 0x25, 0x00, 0x50, 0x00, 0x00, // mov [0x5000],eax
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax,0
        0x31, 0xD2, // xor edx,edx
        0x0F, 0x01, 0xD1, // xsetbv → 0|1=1（bit0 強制）
        0x0F, 0x01, 0xD0, // xgetbv → eax=1
        0x89, 0x04, 0x25, 0x08, 0x50, 0x00, 0x00, // mov [0x5008],eax
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax,3
        0x31, 0xD2, // xor edx,edx
        0x0F, 0x01, 0xD1, // xsetbv → xcr0=3
        0x0F, 0x01, 0xD0, // xgetbv → eax=3
        0x89, 0x04, 0x25, 0x04, 0x50, 0x00, 0x00, // mov [0x5004],eax
        0x0F, 0xAE, 0xA3, 0x00, 0x04, 0x00, 0x00, // xsave [rbx+0x400]
        0x0F, 0xAE, 0xB3, 0x00, 0x04, 0x00, 0x00, // xsaveopt [rbx+0x400]
        // RFBM=1（x87 のみ）の XSAVE: SSE 成分は領域の値を保つ。
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xAE, 0x23, // xsave [rbx] → xstate_bv@0x4200=1
        0x66, 0x0F, 0xEF, 0xC0, // pxor xmm0,xmm0 → 0
        0x0F, 0xAE, 0x0B, // fxrstor [rbx] → xmm0=FF…、st0=1.0
        0xD9, 0x1C, 0x25, 0x30, 0x50, 0x00, 0x00, // fstp dword [0x5030] → x87 復元検証
        0x0F, 0x11, 0x04, 0x25, 0x10, 0x50, 0x00, 0x00, // movups [0x5010],xmm0
        // 領域の XSTATE_BV を 1（x87 のみ）に書き換えてから
        // XRSTOR → SSE 成分は初期値（0）に戻る。
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, // mov rax,1
        0x48, 0xA3, 0x00, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov [0x4600],rax
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax,3（RFBM）
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xAE, 0xAB, 0x00, 0x04, 0x00, 0x00, // xrstor [rbx+0x400]
        0x0F, 0x11, 0x04, 0x25, 0x20, 0x50, 0x00, 0x00, // movups [0x5020],xmm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    env.backend.mem.read(VirtAddr(0x5000), &mut v, acc).unwrap();
    let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
    assert_eq!(w(0), 3, "xgetbv → xcr0=3");
    assert_eq!(w(4), 3, "xsetbv(3) → xgetbv=3");
    assert_eq!(w(8), 1, "xsetbv(0) は bit0 強制で 1");
    assert_eq!(&v[0x10..0x20], &[0xFF; 16], "fxrstor で xmm0 復元");
    assert_eq!(&v[0x20..0x30], &[0; 16], "xrstor で SSE 初期化");
    // FSTP で ST(0)=1.0 が戻ったこと → x87 成分の復元を検証。
    assert_eq!(w(0x30), 0x3F80_0000, "fxrstor で st0=1.0");
    // FXSAVE 領域（0x4000）のフィールド確認。
    let mut a = [0u8; 0xB0];
    env.backend.mem.read(VirtAddr(0x4000), &mut a, acc).unwrap();
    let h = |i: usize| u16::from_le_bytes(a[i..i + 2].try_into().unwrap());
    let q = |i: usize| u64::from_le_bytes(a[i..i + 8].try_into().unwrap());
    assert_eq!(h(0), 0x037F, "fcw");
    assert_eq!(h(2), 0x3800, "fsw(top=7)");
    assert_eq!(a[4], 0x80, "ftw: 物理スロット 7 のみ使用中");
    assert_eq!(w32(&a, 24), 0x1F80, "mxcsr");
    assert_eq!(w32(&a, 28), 0xFFBF, "mxcsr_mask");
    assert_eq!(q(32), 0x8000_0000_0000_0000, "ST(0) 有意");
    assert_eq!(h(40), 0x3FFF, "ST(0) 指数(1.0)");
    // XSAVE 領域（0x4400）: ヘッダ XSTATE_BV=3、XCOMP_BV=0。
    let mut x = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x4400), &mut x[..2], acc)
        .unwrap();
    assert_eq!(
        u16::from_le_bytes(x[..2].try_into().unwrap()),
        0x037F,
        "xsave fcw"
    );
    env.backend.mem.read(VirtAddr(0x4608), &mut x, acc).unwrap();
    assert_eq!(u64::from_le_bytes(x), 0, "xcomp_bv=0");
    // デコード検査。
    use polyisa_guest_x86::{
        Insn, MODE_ADR_A64, MODE_ADR_SHIFT, MODE_M64, MODE_OPD_O32, MODE_OPD_SHIFT, decode_map,
    };
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let feats = polyisa_guest_x86::DEFAULT_FEATS;
    for (bytes, want) in [
        (&[0x0F, 0x01, 0xD0][..], Insn::Xgetbv),
        (&[0x0F, 0x01, 0xD1][..], Insn::Xsetbv),
        (&[0x0F, 0xAE, 0x03][..], Insn::Fxsave),
        (&[0x0F, 0xAE, 0x0B][..], Insn::Fxrstor),
        (&[0x0F, 0xAE, 0x23][..], Insn::Xsave),
        (&[0x0F, 0xAE, 0x2B][..], Insn::Xrstor),
        (&[0x0F, 0xAE, 0x33][..], Insn::Xsaveopt),
        // 66 /6 は CLWB。NP /6 mod=11 は MFENCE。
        (&[0x66, 0x0F, 0xAE, 0x33][..], Insn::ClwbMb),
        (&[0x0F, 0xAE, 0xF0][..], Insn::Mfence),
    ] {
        let d = decode_map(bytes, modes, feats).unwrap_or_else(|| panic!("{bytes:?}"));
        assert_eq!(d.insn, want, "{bytes:?}");
    }
    for bytes in [
        &[0x0F, 0xAE, 0xE0][..],       // /4 mod=11 → 予約
        &[0x66, 0x0F, 0xAE, 0x23][..], // 66 /4 → XSAVEC（未宣言）
        &[0xF3, 0x0F, 0xAE, 0x23][..], // F3 /4 → PTWRITE メモリ形（未宣言）
        &[0x0F, 0x01, 0xD2][..],       // /2 rm=2 → 予約
    ] {
        assert!(decode_map(bytes, modes, feats).is_none(), "{bytes:?}");
    }
}

#[test]
fn run64_xsavec_compacted_roundtrip() {
    // XSAVEC は拡張成分を 64 バイト整列で詰め、XCOMP_BV[63]=1 を
    // 書く。XRSTOR はその形式を読んで YMMH 成分まで復元する。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_XSAVEC
        | polyisa_guest_x86::FEAT_APX;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0007);
    env.backend.set(
        polyisa_guest_x86::sem::x_ref(polyisa_guest_x86::sem::Gpr(20)),
        0xA5A5_1234_5678_9ABC,
    );
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &[0x3F80_0000u32.to_le_bytes(); 8].concat(),
        )
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x10, 0x00, // vmovups ymm0,[rax]
        0x48, 0xBB, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x3000
        0xB8, 0x07, 0x00, 0x08, 0x00, // mov eax,0x80007
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xC7, 0x23, // xsavec [rbx]
        0xC5, 0xFC, 0x77, // vzeroall
        0xB8, 0x07, 0x00, 0x08, 0x00, // mov eax,0x80007
        0x31, 0xD2, // xor edx,edx
        0x0F, 0xAE, 0x2B, // xrstor [rbx]
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0xC5, 0xFC, 0x11, 0x40, 0x40, // vmovups [rax+0x40],ymm0
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend
        .mem
        .write(VirtAddr(0x3210), &[0xAA; 48])
        .unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    if out != Outcome::Exit(0) {
        let acc0 = polyisa_mem::Access {
            endian: polyisa_mem::Endian::Le,
            align: polyisa_mem::Align::Unaligned,
            kind: polyisa_mem::AccessKind::DataRead,
        };
        let mut qq = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(0x3200), &mut qq, acc0)
            .unwrap();
        eprintln!("out={out:?} xbv={:x}", u64::from_le_bytes(qq));
        env.backend
            .mem
            .read(VirtAddr(0x3208), &mut qq, acc0)
            .unwrap();
        eprintln!("xcomp={:x}", u64::from_le_bytes(qq));
    }
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut q = [0u8; 8];
    env.backend.mem.read(VirtAddr(0x3200), &mut q, acc).unwrap();
    assert_eq!(u64::from_le_bytes(q), 0x8_0007, "xstate_bv");
    env.backend.mem.read(VirtAddr(0x3208), &mut q, acc).unwrap();
    assert_eq!(u64::from_le_bytes(q), (1u64 << 63) | 0x8_0007, "xcomp_bv");
    let mut rsv = [0u8; 48];
    env.backend
        .mem
        .read(VirtAddr(0x3210), &mut rsv, acc)
        .unwrap();
    assert!(
        rsv.iter().all(|b| *b == 0xAA),
        "reserved header is untouched"
    );
    let mut v = [0u8; 32];
    env.backend
        .mem
        .read(VirtAddr(0x3240), &mut v[..16], acc)
        .unwrap();
    for i in 0..4 {
        assert_eq!(w32(&v, i * 4), 0x3F80_0000, "compacted ymmh lane{i}");
    }
    env.backend.mem.read(VirtAddr(0x3360), &mut q, acc).unwrap();
    assert_eq!(
        u64::from_le_bytes(q),
        0xA5A5_1234_5678_9ABC,
        "compacted apx r20"
    );
    env.backend.mem.read(VirtAddr(0x2040), &mut v, acc).unwrap();
    for i in 0..8 {
        assert_eq!(w32(&v, i * 4), 0x3F80_0000, "xrstorc ymm lane{i}");
    }
}

#[test]
fn run64_user_system_misc() {
    // PAUSE は no-op、RDPID/RDPMC/URDMSR は 0 固定、UWRMSR は
    // uarch 制御なので no-op。XSTORE は決定的 RNG バイトを書く。
    let feats = polyisa_guest_x86::model_feats("x86_64")
        | polyisa_guest_x86::FEAT_USER_MSR
        | polyisa_guest_x86::FEAT_VIA_PADLOCK_RNG_EN;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0x48, 0xBB, 0x00, 0x20, 0, 0, 0, 0, 0, 0, // mov rbx,0x2000
        0x48, 0xBF, 0x00, 0x21, 0, 0, 0, 0, 0, 0, // mov rdi,0x2100
        0xBA, 3, 0, 0, 0, // mov edx,3
        0x0F, 0xA7, 0xC0, // xstore
        0x48, 0x89, 0x03, // mov [rbx],rax
        0x48, 0x89, 0x7B, 0x08, // mov [rbx+8],rdi
        0x48, 0x89, 0x53, 0x10, // mov [rbx+0x10],rdx
        0xF3, 0x90, // pause
        0xF3, 0x0F, 0xC7, 0xF9, // rdpid rcx
        0x48, 0x89, 0x4B, 0x18, // mov [rbx+0x18],rcx
        0x0F, 0x33, // rdpmc
        0x48, 0x89, 0x43, 0x20, // mov [rbx+0x20],rax
        0x48, 0x89, 0x53, 0x28, // mov [rbx+0x28],rdx
        0xF2, 0x0F, 0x38, 0xF8, 0xCA, // urdmsr ...
        0x48, 0x89, 0x53, 0x30, // mov [rbx+0x30],rdx
        0xF3, 0x0F, 0x38, 0xF8, 0xCA, // uwrmsr ...
        0xB9, 6, 0, 0, 0, // mov ecx,6
        0x31, 0xD2, // xor edx,edx
        0xF3, 0x0F, 0xA7, 0xC0, // rep xstore
        0x48, 0x89, 0x4B, 0x38, // mov [rbx+0x38],rcx
        0x48, 0x89, 0x7B, 0x40, // mov [rbx+0x40],rdi
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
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
    assert_eq!(q(0x2000), 1, "xstore count");
    assert_eq!(q(0x2008), 0x2101, "xstore rdi advance");
    assert_eq!(q(0x2010), 3, "xstore edx upper bits clear");
    assert_eq!(q(0x2018), 0, "rdpid zero");
    assert_eq!(q(0x2020), 0, "rdpmc eax zero");
    assert_eq!(q(0x2028), 0, "rdpmc edx zero");
    assert_eq!(q(0x2030), 0, "urdmsr zero");
    assert_eq!(q(0x2038), 0, "rep xstore rcx zero");
    assert_eq!(
        q(0x2040),
        0x2109,
        "rep xstore advances one full 8-byte quantum"
    );
    let mut bytes = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(0x2100), &mut bytes, acc)
        .unwrap();
    assert_ne!(bytes, [0u8; 8], "rng bytes were stored");
}

#[test]
fn run64_movrs() {
    // MOVRS は read-shared ヒント以外 MOV と同じ値を返す。
    // 8/16 ビットは上位を残し、32 ビットはゼロ拡張する。
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_MOVRS;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &[0xaa, 0x99, 0xcc, 0xbb, 0x12, 0x34, 0x56, 0x78],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x0123_4567_89ab_cdefu64.to_le_bytes())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0x48, 0xBB, 0x00, 0x28, 0, 0, 0, 0, 0, 0, 0x48,
        0xB9, 0x00, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // movabs rcx,0x1122334455667700
        0x0F, 0x38, 0x8A, 0x08, // movrs cl,[rax]
        0x48, 0x89, 0x0B, // mov [rbx],rcx
        0x48, 0xB9, 0x00, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // movabs rcx,...
        0x66, 0x0F, 0x38, 0x8B, 0x48, 0x02, // movrs cx,[rax+2]
        0x48, 0x89, 0x4B, 0x08, // mov [rbx+8],rcx
        0x0F, 0x38, 0x8B, 0x48, 0x04, // movrs ecx,[rax+4]
        0x48, 0x89, 0x4B, 0x10, // mov [rbx+0x10],rcx
        0x48, 0x0F, 0x38, 0x8B, 0x48, 0x08, // movrs rcx,[rax+8]
        0x48, 0x89, 0x4B, 0x18, // mov [rbx+0x18],rcx
        0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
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
    assert_eq!(
        q(0x2800),
        0x1122_3344_5566_77aa,
        "movrs byte preserves upper bits"
    );
    assert_eq!(
        q(0x2808),
        0x1122_3344_5566_bbcc,
        "movrs word preserves upper bits"
    );
    assert_eq!(q(0x2810), 0x7856_3412, "movrs dword zero-extends");
    assert_eq!(q(0x2818), 0x0123_4567_89ab_cdef, "movrs qword");
}

#[test]
fn run64_tsx_uintr_pku() {
    // TSX/UINTR/PKU。トランザクションとユーザー割り込みは
    // モデル化しないので、XBEGIN は常にアボートして
    // フォールバックへ分岐（EAX=`tsx_abort` 既定 0）、XTEST は
    // ZF=1、TESTUI は CF=0。XEND/XABORT/UIRET/CLUI/STUI/
    // SENDUIPI は no-op。PKRU は実状態で WRPKRU/RDPKRU が
    // 読み書きする。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x00, // movabs rax,0xDDCCBBAA
        0x0F, 0x01, 0xEF, // wrpkru → pkru=eax
        0x31, 0xC0, // xor eax,eax
        0xB9, 0x11, 0x11, 0x11, 0x11, // mov ecx,0x11111111
        0xBA, 0x22, 0x22, 0x22, 0x22, // mov edx,0x22222222
        0x0F, 0x01, 0xEE, // rdpkru → eax=pkru, edx=0、ecx は不変
        0x48, 0xA3, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov [0x2200],rax
        0x48, 0x89, 0x0C, 0x25, 0x08, 0x22, 0x00, 0x00, // mov [0x2208],rcx
        0x48, 0x89, 0x14, 0x25, 0x10, 0x22, 0x00, 0x00, // mov [0x2210],rdx
        0x0F, 0x01, 0xD6, // xtest → ZF=1
        0x0F, 0x94, 0x04, 0x25, 0x18, 0x22, 0x00, 0x00, // sete [0x2218] → 1
        0xF9, // stc
        0xF3, 0x0F, 0x01, 0xED, // testui → CF=0
        0x0F, 0x92, 0x04, 0x25, 0x19, 0x22, 0x00, 0x00, // setc [0x2219] → 0
        0xF3, 0x0F, 0x01, 0xEC, // uiret（no-op）
        0xF3, 0x0F, 0x01, 0xEE, // clui（no-op）
        0xF3, 0x0F, 0x01, 0xEF, // stui（no-op）
        0xF3, 0x0F, 0xC7, 0xF0, // senduipi rax（no-op）
        0x0F, 0x01, 0xD5, // xend（no-op）
        0xC6, 0xF8, 0xAA, // xabort 0xaa（no-op）
        // XBEGIN は常にアボートするので EAX=tsx_abort(=0) で
        // フォールバックへ分岐し、直後の mov eax は実行されない。
        0xC7, 0xF8, 0x05, 0x00, 0x00, 0x00, // xbegin +5
        0xB8, 0xAD, 0xBA, 0x00, 0x00, // mov eax,0xBAAD（スキップ）
        0x48, 0xA3, 0x20, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov [0x2220],rax
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x30];
    env.backend.mem.read(VirtAddr(0x2200), &mut v, acc).unwrap();
    let q = |i: usize| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
    assert_eq!(q(0), 0xDDCC_BBAA, "wrpkru→rdpkru");
    // ECX は入力（#GP はモデル化しない）で出力ではないので不変。
    assert_eq!(q(8), 0x1111_1111, "rdpkru preserves ecx");
    assert_eq!(q(0x10), 0, "rdpkru clears edx");
    assert_eq!(v[0x18], 1, "xtest sets ZF");
    assert_eq!(v[0x19], 0, "testui clears CF");
    assert_eq!(q(0x20), 0, "xbegin abort: eax=tsx_abort(0)");
    // PKRU 状態を直接確認。
    let pkru: u64 = env.backend.get(polyisa_guest_x86::sem::pkru_ref());
    assert_eq!(pkru, 0xDDCC_BBAA);
    // デコード検査。rm 副エンコーディングの分岐を確認する。
    use polyisa_guest_x86::{
        DEFAULT_FEATS as feats, Insn, MODE_ADR_A32, MODE_ADR_A64, MODE_ADR_SHIFT, MODE_M64,
        MODE_OPD_O32, MODE_OPD_SHIFT, decode_map,
    };
    let m64 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let m32 = (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    for (bytes, insn) in [
        (&[0x0F, 0x01, 0xE8][..], Insn::Serialize),      // NP rm=0
        (&[0xF3, 0x0F, 0x01, 0xE8][..], Insn::Setssbsy), // F3 rm=0
        (&[0xF3, 0x0F, 0x01, 0xEA][..], Insn::Saveprevssp), // F3 rm=2
        (&[0xF3, 0x0F, 0x01, 0xEC][..], Insn::Uiret),    // F3 rm=4
        (&[0xF3, 0x0F, 0x01, 0xED][..], Insn::Testui),   // F3 rm=5
        (&[0xF3, 0x0F, 0x01, 0xEE][..], Insn::Clui),     // F3 rm=6
        (&[0xF3, 0x0F, 0x01, 0xEF][..], Insn::Stui),     // F3 rm=7
        (&[0x0F, 0x01, 0xEE][..], Insn::Rdpkru),         // NP rm=6
        (&[0x0F, 0x01, 0xEF][..], Insn::Wrpkru),         // NP rm=7
        (&[0x0F, 0x01, 0xD5][..], Insn::Xend),           // /2 rm=5
        (&[0x0F, 0x01, 0xD6][..], Insn::Xtest),          // /2 rm=6
        (&[0xF3, 0x0F, 0xC7, 0xF0][..], Insn::SenduipiRv),
        (&[0xC6, 0xF8, 0x00][..], Insn::XabortIb),
    ] {
        let d = decode_map(bytes, m64, feats).unwrap_or_else(|| panic!("{bytes:?}"));
        assert_eq!(d.insn, insn, "{bytes:?}");
    }
    // 負の検査: 予約 rm、mod 違反、モード違反、接頭辞違反。
    for bytes in [
        &[0x0F, 0x01, 0xE9][..],                         // /5 rm=1 予約
        &[0x0F, 0x01, 0xEB][..],                         // /5 rm=3 予約
        &[0xF3, 0x0F, 0x01, 0xE9][..],                   // F3 rm=1 予約
        &[0xF2, 0x0F, 0x01, 0xE8][..],                   // F2 serialize → XSUSLDTRK
        &[0x66, 0x0F, 0x01, 0xE8][..],                   // 66 serialize → #UD（XED 実測）
        &[0x0F, 0x01, 0xD4][..],                         // /2 rm=4 予約
        &[0xC7, 0xF9, 0x00, 0x00, 0x00, 0x00][..],       // xbegin rm=1
        &[0xC6, 0xF9, 0x00][..],                         // xabort rm=1
        &[0x0F, 0x01, 0x2D, 0x00, 0x00, 0x00, 0x00][..], // /5 mod≠11 NP → 予約
    ] {
        assert!(decode_map(bytes, m64, feats).is_none(), "{bytes:?}");
    }
    // UINTR/SENDUIPI は 64 ビット専用。m32 では F3 rm=6/7 は
    // PKU に落ち（llvm 実測）、rm=4/5 は拒否。
    for bytes in [
        &[0xF3, 0x0F, 0x01, 0xEC][..], // uiret
        &[0xF3, 0x0F, 0x01, 0xED][..], // testui
        &[0xF3, 0x0F, 0xC7, 0xF0][..], // senduipi
    ] {
        assert!(decode_map(bytes, m32, feats).is_none(), "{bytes:?}");
    }
    let d = decode_map(&[0xF3, 0x0F, 0x01, 0xEE], m32, feats).unwrap();
    assert_eq!(d.insn, Insn::Rdpkru);
    let d = decode_map(&[0xF3, 0x0F, 0x01, 0xEF], m32, feats).unwrap();
    assert_eq!(d.insn, Insn::Wrpkru);
}

#[test]
fn run64_movdir_waitpkg() {
    // MOVDIR/WAITPKG/CLDEMOTE/HRESET。MOVDIRI は通常ストア、
    // MOVDIR64B/ENQCMD/ENQCMDS は reg の指す宛先への 64 バイト
    // コピーとして近似。UMONITOR/TPAUSE/CLWB/CLFLUSHOPT/
    // CLDEMOTE/HRESET は no-op、UMWAIT は CF=0。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x55, 0xAA, 0x55, 0xAA, 0x00, 0x00, 0x00, 0x00, // movabs rax,0xAA55AA55
        0x48, 0x0F, 0x38, 0xF9, 0x04, 0x25, 0x00, 0x24, 0x00, 0x00, // movdiri [0x2400],rax
        0x48, 0xBB, 0x00, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2500
        0x48, 0xB9, 0x00, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rcx,0x2600
        0x66, 0x0F, 0x38, 0xF8, 0x0B, // movdir64b rcx,[rbx]
        0x48, 0xBA, 0x40, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx,0x2640
        0xF2, 0x0F, 0x38, 0xF8, 0x13, // enqcmd rdx,[rbx]
        0x48, 0xBA, 0x80, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx,0x2680
        0xF3, 0x0F, 0x38, 0xF8, 0x13, // enqcmds rdx,[rbx]
        0xF3, 0x0F, 0xAE, 0xF0, // umonitor rax（no-op）
        0xF9, // stc
        0xF2, 0x0F, 0xAE, 0xF0, // umwait rax → CF=0
        0x0F, 0x92, 0x04, 0x25, 0xC0, 0x27, 0x00, 0x00, // setc [0x27C0] → 0
        0x66, 0x0F, 0xAE, 0xF0, // tpause rax（no-op）
        0x0F, 0x1C, 0x04, 0x25, 0x00, 0x28, 0x00, 0x00, // cldemote [0x2800]
        0x66, 0x0F, 0xAE, 0x34, 0x25, 0x00, 0x28, 0x00, 0x00, // clwb [0x2800]
        0x66, 0x0F, 0xAE, 0x3C, 0x25, 0x00, 0x28, 0x00, 0x00, // clflushopt [0x2800]
        0xF3, 0x0F, 0x3A, 0xF0, 0xC0, 0x01, // hreset 1（no-op）
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall → exit(0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    // ソース 64 バイトを 0..0x3F で埋め、宛先を汚しておく。
    let src: Vec<u8> = (0u8..0x40).collect();
    env.backend.mem.write(VirtAddr(0x2500), &src).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2600), &[0xEE; 0xC0])
        .unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 100, true);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x400];
    env.backend.mem.read(VirtAddr(0x2400), &mut v, acc).unwrap();
    assert_eq!(
        u64::from_le_bytes(v[0..8].try_into().unwrap()),
        0xAA55_AA55,
        "movdiri qword store"
    );
    for (i, dst) in [
        (0x200usize, "movdir64b"),
        (0x240, "enqcmd"),
        (0x280, "enqcmds"),
    ] {
        assert_eq!(&v[i..i + 0x40], &src[..], "{dst} copies 64B");
    }
    let mut w = [0u8; 8];
    env.backend.mem.read(VirtAddr(0x27C0), &mut w, acc).unwrap();
    assert_eq!(w[0], 0, "umwait clears CF");
    // デコード検査。
    use polyisa_guest_x86::{
        DEFAULT_FEATS as feats, Insn, MODE_ADR_A64, MODE_ADR_SHIFT, MODE_M64, MODE_OPD_O32,
        MODE_OPD_SHIFT, decode_map,
    };
    let m64 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    for bytes in [
        &[0x0F, 0x38, 0xF9, 0xC0][..],             // movdiri mod=11 → 予約
        &[0x66, 0x0F, 0x38, 0xF8, 0xC0][..],       // movdir64b mod=11 → 予約
        &[0xF3, 0x0F, 0x3A, 0xF0, 0xC8, 0x00][..], // hreset /1 → 予約
        &[0xF3, 0x0F, 0x3A, 0xF0, 0xC1, 0x00][..], // hreset rm=1 → 予約
        &[0xF3, 0x0F, 0x3A, 0xF0, 0x00, 0x00][..], // hreset mod≠11 → 予約
        &[0x0F, 0x3A, 0xF0, 0xC0, 0x00][..],       // hreset NP → 予約
                                                   // /5-/7 の mod=11 NP は LFENCE/MFENCE/SFENCE なので
                                                   // 拒否対象にしない。
    ] {
        assert!(decode_map(bytes, m64, feats).is_none(), "{bytes:?}");
    }
    // NP /6 のメモリ形は C1a で XSAVEOPT として実装済み。
    let d = decode_map(&[0x0F, 0xAE, 0x30], m64, feats).unwrap();
    assert_eq!(d.insn, Insn::Xsaveopt);
    // 0F 38 F8 の F2/F3 mod=11 は ENQCMD/ENQCMDS ではなく
    // URDMSR/UWRMSR（ユーザ MSR アクセス）。
    let feats_user_msr = feats | polyisa_guest_x86::FEAT_USER_MSR;
    for (bytes, want) in [
        (&[0xF2, 0x0F, 0x38, 0xF8, 0xC0][..], Insn::UrdmsrRvEv),
        (&[0xF3, 0x0F, 0x38, 0xF8, 0xC0][..], Insn::UwrmsrRvEv),
    ] {
        let d = decode_map(bytes, m64, feats_user_msr).unwrap_or_else(|| panic!("{bytes:?}"));
        assert_eq!(d.insn, want, "{bytes:?}");
    }
    // 受理系: 各命令の正しい形。
    for bytes in [
        &[0x0F, 0x38, 0xF9, 0x00][..],             // movdiri [eax]
        &[0x66, 0x0F, 0x38, 0xF8, 0x00][..],       // movdir64b rax,[rax]
        &[0xF2, 0x0F, 0x38, 0xF8, 0x00][..],       // enqcmd
        &[0xF3, 0x0F, 0x38, 0xF8, 0x00][..],       // enqcmds
        &[0xF3, 0x0F, 0xAE, 0xF0][..],             // umonitor
        &[0xF2, 0x0F, 0xAE, 0xF0][..],             // umwait
        &[0x66, 0x0F, 0xAE, 0xF0][..],             // tpause
        &[0x66, 0x0F, 0xAE, 0x30][..],             // clwb [rax]
        &[0x66, 0x0F, 0xAE, 0x38][..],             // clflushopt [rax]
        &[0x0F, 0x1C, 0x00][..],                   // cldemote [rax]
        &[0x66, 0x0F, 0x1C, 0x00][..],             // cldemote +66
        &[0xF3, 0x0F, 0x1C, 0x00][..],             // cldemote +F3
        &[0xF3, 0x0F, 0x3A, 0xF0, 0xC0, 0x00][..], // hreset 0
    ] {
        assert!(decode_map(bytes, m64, feats).is_some(), "{bytes:?}");
    }
}

#[test]
fn run64_vsyscall() {
    // x86-64 の vsyscall 固定番地（gettimeofday/time/getcpu）を
    // call 経由で呼ぶ。ローダが写像するスタブページ
    // （mov eax,nr; syscall; ret）をここでも置く。実機の
    // 0xffffffffff600000 は eip の 32 ビット折りたたみで
    // 0xff600000 に届く。失敗なら exit(1..6)、全部通れば exit(42)。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0x3000), 1, Perms::RW).unwrap();
    env.backend.mem.map(VirtAddr(0xff60_0000), 1, rwx).unwrap();
    for (off, nr) in [(0u64, 96u32), (0x400, 201), (0x800, 309)] {
        let mut stub = vec![0xB8];
        stub.extend_from_slice(&nr.to_le_bytes());
        stub.extend_from_slice(&[0x0F, 0x05, 0xC3]);
        env.backend
            .mem
            .write(VirtAddr(0xff60_0000 + off), &stub)
            .unwrap();
    }
    env.backend.set(Gpr(4).state(), 0x2000);
    let prog: &[u8] = &[
        0xBF, 0x00, 0x30, 0x00, 0x00, // mov edi,0x3000 (tv)
        0x31, 0xF6, // xor esi,esi (tz=NULL)
        0x48, 0xB8, 0x00, 0x00, 0x60, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // movabs rax,vsys gtod
        0xFF, 0xD0, // call rax
        0x48, 0x85, 0xC0, // test rax,rax
        0x75, 0x65, // jnz fail2
        0x8B, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00, // mov eax,[0x3000]
        0x3D, 0x90, 0x51, 0x6D, 0x38, // cmp eax,946_688_400
        0x75, 0x54, // jnz fail3
        0xBF, 0x10, 0x30, 0x00, 0x00, // mov edi,0x3010 (tloc)
        0x48, 0xB8, 0x00, 0x04, 0x60, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // movabs rax,vsys time
        0xFF, 0xD0, // call rax
        0x48, 0x3D, 0x90, 0x51, 0x6D, 0x38, // cmp rax,946_688_400
        0x75, 0x40, // jnz fail4
        0xBF, 0x20, 0x30, 0x00, 0x00, // mov edi,0x3020 (cpu)
        0xBE, 0x24, 0x30, 0x00, 0x00, // mov esi,0x3024 (node)
        0x48, 0xB8, 0x00, 0x08, 0x60, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // movabs rax,vsys getcpu
        0xFF, 0xD0, // call rax
        0x48, 0x85, 0xC0, // test rax,rax
        0x75, 0x2B, // jnz fail5
        0x8B, 0x04, 0x25, 0x20, 0x30, 0x00, 0x00, // mov eax,[0x3020]
        0x85, 0xC0, // test eax,eax（cpu=0 であること）
        0x75, 0x1E, // jnz fail6
        0xBF, 0x2A, 0x00, 0x00, 0x00, // mov edi,42
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60 (exit)
        0x0F, 0x05, // syscall -> exit(42)
        // fail:
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi,1
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(1)
        // fail2:
        0xBF, 0x02, 0x00, 0x00, 0x00, // mov edi,2
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(2)
        // fail3:
        0xBF, 0x03, 0x00, 0x00, 0x00, // mov edi,3
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(3)
        // fail4:
        0xBF, 0x04, 0x00, 0x00, 0x00, // mov edi,4
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(4)
        // fail5:
        0xBF, 0x05, 0x00, 0x00, 0x00, // mov edi,5
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(5)
        // fail6:
        0xBF, 0x06, 0x00, 0x00, 0x00, // mov edi,6
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax,60
        0x0F, 0x05, // syscall -> exit(6)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = polyisa_os_linux::x86::Linux::x86_64();
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, 1000, true);
    assert_eq!(out, Outcome::Exit(42));
}

/// XGETBV の ECX!=0 と XSAVE/XRSTOR の 64 バイト非整列は #GP。
#[test]
fn run_xstate_fault_conditions() {
    use polyisa_sem::ExceptionKind;
    // xgetbv で ecx=1 → #GP
    let feats = polyisa_guest_x86::model_feats("x86_64") | polyisa_guest_x86::FEAT_APX;
    let run = |prog: &[u8], rcx: u64| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend.set(Gpr(1).state(), rcx as u32);
        env.backend.set(Gpr(3).state(), 0x2008);
        env.backend
            .set(polyisa_guest_x86::sem::xcr0_ref(), 0x8_0003);
        env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
        let mut sys = ExcProbe {
            kind: None,
            addr: None,
        };
        let out = run_x86::run_mode_ex(
            &mut env,
            0x1000,
            &mut sys,
            1,
            true,
            feats,
            &polyisa_guest_x86::model_params("x86_64"),
        );
        // 例外時は probe が Exit(0)、成功時は 1 ステップで止まる。
        assert!(matches!(out, Outcome::Exit(0) | Outcome::StepLimit { .. }));
        sys.kind
    };
    // xgetbv = 0F 01 D0
    assert_eq!(
        run(&[0x0F, 0x01, 0xD0], 1),
        Some(ExceptionKind::Protection),
        "xgetbv ecx=1 は #GP"
    );
    assert_eq!(run(&[0x0F, 0x01, 0xD0], 0), None, "xgetbv ecx=0 は正常");
    // xsave [rbx] = 0F AE 23。rbx=0x2008 は 64 バイト非整列 → #GP
    assert_eq!(
        run(&[0x0F, 0xAE, 0x23], 0),
        Some(ExceptionKind::Protection),
        "xsave 非整列は #GP"
    );
    // xrstor [rbx] = 0F AE 2B
    assert_eq!(
        run(&[0x0F, 0xAE, 0x2B], 0),
        Some(ExceptionKind::Protection),
        "xrstor 非整列は #GP"
    );
}

#[test]
fn run_xrstor_xstate_bv_inconsistent_gp() {
    use polyisa_sem::ExceptionKind;
    // XSTATE_BV が XCR0 にない成分 bit を立てる復元は #GP。
    let feats = polyisa_guest_x86::model_feats("x86_64");
    let run = |xbv: u64, xcr0: u64| {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
        env.backend
            .mem
            .write(
                VirtAddr(0x1000),
                &[
                    0x0F, 0xAE, 0x2B, // xrstor [rbx]
                    0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
                    0x48, 0x31, 0xFF, // xor rdi,rdi
                    0x0F, 0x05, // syscall
                ],
            )
            .unwrap();
        env.backend.set(Gpr(3).state(), 0x2000);
        env.backend.set(Gpr(0).state(), 0xffff_ffffu32);
        env.backend.set(Gpr(2).state(), 0xffff_ffffu32);
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), xcr0);
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 512), &xbv.to_le_bytes())
            .unwrap();
        env.backend
            .mem
            .write(VirtAddr(0x2000 + 24), &0x1f80u32.to_le_bytes())
            .unwrap();
        let mut sys = ExcProbe {
            kind: None,
            addr: None,
        };
        let out = run_x86::run_mode_ex(
            &mut env,
            0x1000,
            &mut sys,
            40,
            true,
            feats,
            &polyisa_guest_x86::model_params("x86_64"),
        );
        let _ = out;
        sys.kind
    };
    assert_eq!(
        run(0x200, 0x3),
        Some(ExceptionKind::Protection),
        "XSTATE_BV bit9 は XCR0=0x3 にないので #GP"
    );
    assert_eq!(run(0x3, 0x3), None, "XCR0 内の bit は正常");
    assert_eq!(run(0x200, 0x203), None, "bit9 が XCR0 にあれば正常");
}

#[test]
fn run_xrstor_mxcsr_reserved_bits_gp() {
    use polyisa_sem::ExceptionKind;
    let feats = polyisa_guest_x86::model_feats("x86_64");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // xrstor [rbx]、rbx=0x2000 は 64 バイト整列。
    env.backend
        .mem
        .write(VirtAddr(0x1000), &[0x0F, 0xAE, 0x2B])
        .unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend.set(Gpr(0).state(), 2); // eax: RFBM bit1 (SSE)
    env.backend.set(Gpr(2).state(), 0); // edx
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 0x3);
    // MXCSR は領域 +24。予約 bit16 を立てる。
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 24), &0x1_0000u32.to_le_bytes())
        .unwrap();
    let mut sys = ExcProbe {
        kind: None,
        addr: None,
    };
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        4,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    let _ = out;
    assert_eq!(
        sys.kind,
        Some(ExceptionKind::Protection),
        "xrstor で MXCSR 予約 bit は #GP"
    );
    // 予約 bit を落とせば正常に復元される。
    env.backend
        .mem
        .write(VirtAddr(0x2000 + 24), &0x1f80u32.to_le_bytes())
        .unwrap();
    let mut sys2 = ExcProbe {
        kind: None,
        addr: None,
    };
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys2,
        1,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64"),
    );
    assert!(matches!(out, Outcome::StepLimit { .. }));
    assert_eq!(sys2.kind, None);
    assert_eq!(env.backend.get(polyisa_guest_x86::sem::mxcsr_ref()), 0x1f80);
}

/// PKRU xstate 成分。xsave が bit9 で PKRU を 0xa80 へ書き、
/// xrstor が復元する。XSTATE_BV に bit9 がなければ初期値 0 へ戻る。
#[test]
fn run_xsave_pkru_roundtrip() {
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // xcr0 = 0x203（x87|sse|pkru）。ユーザーモードの xsetbv は
    // 使えないので harness が直接設定する。
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 0x203);
    // xsave → pkru を harness 側でクリア → xrstor の往復。
    // wrpkru/rdpkru の実行配線は未整備なので、PKRU 状態の操作は
    // harness から行う（検証対象は xstate 配線）。
    let prog: &[u8] = &[
        // xsave [rbx]、mask edx:eax = 0:0x203
        0x31, 0xD2, // xor edx,edx
        0xB8, 0x03, 0x02, 0x00, 0x00, // mov eax,0x203
        0x0F, 0xAE, 0x23, // xsave [rbx]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(3).state(), 0x2000);
    env.backend
        .set(polyisa_guest_x86::sem::pkru_ref(), 0xAABBCC00);
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    // xsave が 0xa80 に PKRU を書いたことを確認
    let mut buf = [0u8; 8];
    env.backend
        .mem
        .read(
            VirtAddr(0x2000 + 0xa80),
            &mut buf,
            polyisa_mem::Access::DATA_LE,
        )
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(buf),
        0xAABBCC00,
        "xsave が PKRU を +0xa80 へ書く"
    );
    // XSTATE_BV（+512）に bit9 が立つことを確認
    env.backend
        .mem
        .read(
            VirtAddr(0x2000 + 512),
            &mut buf,
            polyisa_mem::Access::DATA_LE,
        )
        .unwrap();
    assert_ne!(
        u64::from_le_bytes(buf) & 0x200,
        0,
        "XSTATE_BV に bit9 が立つ"
    );
    // pkru をクリアして xrstor だけを実行する第2フェーズ
    let prog2: &[u8] = &[
        0x31, 0xD2, // xor edx,edx
        0xB8, 0x03, 0x02, 0x00, 0x00, // mov eax,0x203
        0x0F, 0xAE, 0x2B, // xrstor [rbx]
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog2).unwrap();
    env.backend.set(polyisa_guest_x86::sem::pkru_ref(), 0);
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        200,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    assert_eq!(
        env.backend.get(polyisa_guest_x86::sem::pkru_ref()),
        0xAABBCC00,
        "xrstor が PKRU を復元する"
    );
}

#[test]
fn run64_vex_xcr0_gating() {
    // VEX のベクトル命令は XCR0[2:1]=11（SSE+AVX）が許可されている
    // ときだけ実行でき、未許可では #UD。BMI 系の GPR 演算（ANDN 等）
    // はベクトル状態を使わないので XCR0[2:1] に依らず実行できる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3");
    // (bytes, xcr0, #UD かどうか, 名前)
    let vmovups = &[0xC5, 0xF8, 0x10, 0xC0][..]; // vmovups xmm0,xmm0
    let vzeroupper = &[0xC5, 0xF8, 0x77][..];
    let andn = &[0xC4, 0xE2, 0x78, 0xF2, 0xC0][..]; // andn eax,eax,eax
    for (prog, xcr0, expect_ud, name) in [
        (vmovups, 1u64, true, "vmovups xcr0=1"),
        (vmovups, 7u64, false, "vmovups xcr0=7"),
        (vzeroupper, 1u64, true, "vzeroupper xcr0=1"),
        (vzeroupper, 7u64, false, "vzeroupper xcr0=7"),
        (andn, 1u64, false, "andn xcr0=1"),
        (andn, 0u64, false, "andn xcr0=0"),
    ] {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), xcr0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode_ex(
            &mut env,
            0x1000,
            &mut sys,
            1,
            true,
            feats,
            &polyisa_guest_x86::DEFAULT_PARAMS,
        );
        if expect_ud {
            assert!(
                matches!(out, Outcome::Unimplemented { .. }),
                "{name}: {out:?}"
            );
        } else {
            assert!(matches!(out, Outcome::StepLimit { .. }), "{name}: {out:?}");
        }
    }
}

#[test]
fn run64_evex_xcr0_gating() {
    // EVEX のベクトル命令は XCR0[2:1]=11（SSE+AVX）と XCR0[7:5]=111
    // （opmask/zmm_hi256/hi16_zmm）の両方が許可されているときだけ実行
    // でき、どちらか欠ければ #UD。0xe7 = x87|SSE|AVX|opmask|zmm|hi16。
    let feats = polyisa_guest_x86::model_feats("x86_64_v4");
    let vmovdqu32 = &[0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xC0][..]; // xmm0,xmm0
    let vmovdqu64z = &[0x62, 0xF1, 0xFE, 0x48, 0x6F, 0xC0][..]; // zmm0,zmm0
    for (prog, xcr0, expect_ud, name) in [
        (vmovdqu32, 0xe7u64, false, "vmovdqu32 xcr0=0xe7"),
        (vmovdqu32, 0x7u64, true, "vmovdqu32 xcr0=7（opmask 系なし）"),
        (vmovdqu32, 0xe1u64, true, "vmovdqu32 xcr0=0xe1（AVX なし）"),
        (
            vmovdqu32,
            0x61u64,
            true,
            "vmovdqu32 xcr0=0x61（SSE+AVX なし）",
        ),
        (vmovdqu64z, 0xe7u64, false, "vmovdqu64 zmm xcr0=0xe7"),
        (
            vmovdqu64z,
            0x27u64,
            true,
            "vmovdqu64 zmm xcr0=0x27（zmm_hi256 なし）",
        ),
    ] {
        let mut env = bare_x86_env();
        let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
        env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
        env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
        env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), xcr0);
        let mut sys = X64Exit;
        let out = run_x86::run_mode_ex(
            &mut env,
            0x1000,
            &mut sys,
            1,
            true,
            feats,
            &polyisa_guest_x86::DEFAULT_PARAMS,
        );
        if expect_ud {
            assert!(
                matches!(out, Outcome::Unimplemented { .. }),
                "{name}: {out:?}"
            );
        } else {
            assert!(matches!(out, Outcome::StepLimit { .. }), "{name}: {out:?}");
        }
    }
}
