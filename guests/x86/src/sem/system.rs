// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! システム・トラップ・CPU 識別命令（NOP・INT 0x80・SYSCALL・CPUID）の意味論である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::state::{Gpr, cpuid_ref, read, write, xcr0_ref};
use super::x87_ext_round_norm::bit_and;

/// NOP。何もしない。
pub fn nop<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// INT 0x80。x86-32 のシステムコール命令。OS パーソナリティが処理する退出を返す。
/// 呼び出し規約は eax=番号・ebx,ecx,edx,esi,edi,ebp=引数、戻りは eax（負が errno）。
/// IDT 経由のベクタ分岐と特権検査は本格実装で足す。
pub fn int80<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 0x80,
        addr: Some(eip as u64),
        in_delay_slot: false,
    }))
}

/// SYSCALL。OS パーソナリティが処理する退出を返す（番号・規約は本格実装で足す）。
pub fn syscall<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 0,
        addr: Some(eip as u64),
        in_delay_slot: false,
    }))
}

/// CPUID。`CpuState.cpuid` のリーフ表（`cpuid::LEAF_IDS` の順）から
/// 入力 EAX のリーフに対応する (EAX,EBX,ECX,EDX) を選んで書き戻す。
/// 表は実行開始時に `cpuid::derive` が機能集合から導出したもので、
/// 対応しないリーフ・サブリーフは 0 を返す（近似。実機は最大ベーシック
/// リーフ超過でその値を返す挙動を持つ機種がある）。
/// Ref: SPEC-X86-INTEL-SDM (v093).
pub fn cpuid<B: Backend>(b: &mut B) -> Flow<B> {
    // レジスタ番号は EAX=0, ECX=1, EDX=2, EBX=3 である。
    let leaf = read(b, Gpr(0));
    let subleaf = read(b, Gpr(1));
    let zero = b.konst::<W32>(0);
    let mut out = [zero, zero, zero, zero];
    for (i, (id, sid)) in crate::cpuid::LEAF_IDS.iter().enumerate() {
        let k = b.konst::<W32>(*id);
        let is = b.cmp::<W32>(Cmp::Eq, leaf, k);
        // ECX をサブリーフとして読むのは 7・0xD・AMX の
        // 0x1D/0x1E 系。他のリーフは入力 ECX を無視する（1 回目の
        // CPUID が ECX を上書きするため、無条件照合だと続けて読めない）。
        let hit = if *sid == 0 && !matches!(*id, 4 | 7 | 0xD | 0x1D | 0x1E | 0x1F | 0x24) {
            is
        } else {
            let sk = b.konst::<W32>(*sid);
            let sub_is = b.cmp::<W32>(Cmp::Eq, subleaf, sk);
            bit_and(b, is, sub_is)
        };
        for (r, slot) in out.iter_mut().enumerate() {
            let v: B::V<W32> = b.get(cpuid_ref(i, r));
            *slot = b.select::<W32>(hit, v, *slot);
        }
    }
    // CPUID.0D.0:EBX は現在有効な XCR0 成分を収める XSAVE 領域
    // サイズに依存する。表は対応成分全体の最大サイズを ECX に持つ
    // 静的値なので、EBX だけ実行時の XCR0 から計算し直す。
    let kd = b.konst::<W32>(0xD);
    let leaf_d = b.cmp::<W32>(Cmp::Eq, leaf, kd);
    let sub0 = b.cmp::<W32>(Cmp::Eq, subleaf, zero);
    let hit_d0 = bit_and(b, leaf_d, sub0);
    let has_xsave = b.cmp::<W32>(Cmp::Ne, out[0], zero);
    let dyn_d0 = bit_and(b, hit_d0, has_xsave);
    let x0 = b.get(xcr0_ref());
    let mut size64 = b.konst::<W64>(576);
    for (bit, end) in [
        (2u64, 0x340u64), // YMM_Hi128
        (5, 0x480),       // opmask
        (6, 0x680),       // ZMM_Hi256
        (7, 0xa80),       // Hi16_ZMM
        (17, 0xb00),      // XTILECFG
        (18, 0x2b00),     // XTILEDATA
        (19, 0x440),      // APX EGPR（MPX 領域を再利用）
        (20, 0x2b80),     // ACE SCALEDATA
    ] {
        let bm = b.konst::<W64>(1u64 << bit);
        let present = b.and::<W64>(x0, bm);
        let z64 = b.konst::<W64>(0);
        let on = b.cmp::<W64>(Cmp::Ne, present, z64);
        let endv = b.konst::<W64>(end);
        let less = b.cmp::<W64>(Cmp::LtU, size64, endv);
        let grow = bit_and(b, on, less);
        size64 = b.select::<W64>(grow, endv, size64);
    }
    let size32 = b.trunc::<W64, W32>(size64);
    out[1] = b.select::<W32>(dyn_d0, size32, out[1]);
    write(b, Gpr(0), out[0]);
    write(b, Gpr(3), out[1]);
    write(b, Gpr(1), out[2]);
    write(b, Gpr(2), out[3]);
    Ok(())
}
