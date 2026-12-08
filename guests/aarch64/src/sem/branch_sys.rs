// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 の分岐命令および例外生成・システム命令である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::state::{
    Gpr, cond_eval, fpcr_ref, fpsr_ref, inv, k32, k64, read, read_w, tpidr_ref, write,
};

// ---- 制御 ----

/// B。target は組み立て済みの PC 相対目標。
pub fn b_<B: Backend>(b: &mut B, target: u64) -> Flow<B> {
    let t = k64(b, target);
    b.jump(t);
    Ok(())
}

/// BL。x30 に PC+4 を入れて飛ぶ。
pub fn bl<B: Backend>(b: &mut B, pc: u64, target: u64) -> Flow<B> {
    let ret = k64(b, pc.wrapping_add(4));
    b.set(Gpr(30).state(), ret);
    b_(b, target)
}

/// B.cond。
pub fn b_cond<B: Backend>(b: &mut B, target: u64, cond: u32) -> Flow<B> {
    let c = cond_eval(b, cond);
    b.branch(c, target);
    Ok(())
}

/// CBZ/CBNZ。`is64` で W/X の幅を選ぶ。`nz` は CBNZ か。
pub fn cbz<B: Backend>(b: &mut B, rt: Gpr, target: u64, is64: bool, nz: bool) -> Flow<B> {
    let c = if is64 {
        let v = read(b, rt, false);
        let zero = k64(b, 0);
        let z = b.cmp::<W64>(Cmp::Eq, v, zero);
        if nz { inv(b, z) } else { z }
    } else {
        let v = read_w(b, rt, false);
        let zero = k32(b, 0);
        let z = b.cmp::<W32>(Cmp::Eq, v, zero);
        if nz { inv(b, z) } else { z }
    };
    b.branch(c, target);
    Ok(())
}

/// TBZ/TBNZ。`bit` は組み立て済みの位置（0-63）。
pub fn tbz<B: Backend>(b: &mut B, rt: Gpr, target: u64, bit: u32, nz: bool) -> Flow<B> {
    let v = read(b, rt, false);
    let mk = k64(b, 1u64 << bit);
    let m = b.and(v, mk);
    let zero = k64(b, 0);
    let z = b.cmp::<W64>(Cmp::Eq, m, zero);
    let c = if nz { inv(b, z) } else { z };
    b.branch(c, target);
    Ok(())
}

/// BR。rn=31 は ZR として読む（ARM ARM: レジスタ分岐は ZR 解釈）。
pub fn br<B: Backend>(b: &mut B, rn: Gpr) -> Flow<B> {
    let t = read(b, rn, false);
    b.jump(t);
    Ok(())
}

/// BLR。
pub fn blr<B: Backend>(b: &mut B, rn: Gpr, pc: u64) -> Flow<B> {
    let t = read(b, rn, false);
    let ret = k64(b, pc.wrapping_add(4));
    b.set(Gpr(30).state(), ret);
    b.jump(t);
    Ok(())
}

/// RET。
pub fn ret<B: Backend>(b: &mut B, rn: Gpr) -> Flow<B> {
    br(b, rn)
}

// ---- 例外生成・システム ----

/// SVC。OS パーソナリティへ委ねる印として Trap を上げる。
/// `code` は命令の imm16。
pub fn svc<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: u64::from(imm),
        addr: None,
        in_delay_slot: false,
    }))
}

/// HVC/SMC。ユーザーモードでは受理しない。
pub fn hvc_smc<B: Backend>(b: &mut B) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code: 0,
        addr: None,
        in_delay_slot: false,
    }))
}

/// BRK/HLT。
pub fn brk<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Break,
        code: u64::from(imm),
        addr: None,
        in_delay_slot: false,
    }))
}

/// SYS（ヒント・バリア・IC/DC）。ユーザーモードでは何もしない。
pub fn sys_op<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// SYSL（AT 命令の結果読み出し）。ユーザーモードでは受理しない。
pub fn sysl<B: Backend>(b: &mut B) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Undefined,
        code: 0,
        addr: None,
        in_delay_slot: false,
    }))
}

/// MRS。ユーザー空間から読めるシステムレジスタの値を返す。
/// `sysop` は op0<<14|op1<<11|crn<<7|crm<<3|op2 に畳んだ番号。
/// 知らない番号は 0 を返す（Linux のエミュレーションと同じ緩さ）。
/// Ref: SPEC-ARM-ARM-A (Armv9-A ARM ARM 2024-09), SRC-LINUX (7.3)。
pub fn mrs<B: Backend>(b: &mut B, rt: Gpr, sysop: u32) -> Flow<B> {
    let v: u64 = match sysop {
        // TPIDR_EL0 = S3_3_C13_C0_2
        0xDE82 => {
            let t = b.get(tpidr_ref());
            write(b, rt, t, false);
            return Ok(());
        }
        // FPCR = S3_3_C4_C4_0
        0xD861 => {
            let t = b.get(fpcr_ref());
            write(b, rt, t, false);
            return Ok(());
        }
        // FPSR = S3_3_C4_C4_1
        0xD869 => {
            let t = b.get(fpsr_ref());
            write(b, rt, t, false);
            return Ok(());
        }
        // CNTFRQ_EL0 = S3_3_C14_C0_0: 1 MHz とする
        0xE001 => 1_000_000,
        // CNTVCT_EL0 = S3_3_C14_C0_2: 0 を返す（正確な時計は後の段階）
        0xE002 => 0,
        // DCZID_EL0 = S3_3_C0_C0_7: DZP=1（EL0 で DC ZVA 禁止）にし、
        // libc に ZVA 経路を選ばせない（SYS の cache op は no-op のため
        // ゼロ化されず壊れる）。
        0xC007 => 0x10,
        // CTR_EL0 = S3_3_C0_C0_1: IminLine/DminLine=4（64 バイト）他 0
        0xC001 => 0x8444_c004,
        // ---- ID レジスタ群。EL0 からの読み出しは OS がエミュレートする
        // 領分で、ここでは「この実装が持つ機能」を正直に返す。
        // MIDR_EL1 = S3_0_C0_C0_0: Implementer='A'(Arm)、Cortex-A53 相当。
        0xC000 => 0x410f_d034,
        // MPIDR_EL1 = S3_0_C0_C0_5: U=1（単一スレッド）。
        0xC005 => 0x8000_0000,
        // ID_AA64PFR0_EL1 = S3_0_C0_C4_0: EL0 は AArch64 のみ（2）、
        // FP と AdvSIMD は実装済み（0）。EL1 以上・SVE・RAS 等はなし。
        0xC020 => 0x2,
        // MVFR0_EL1 = S3_0_C0_C3_0: 128 ビット SIMD レジスタ 32 本、
        // 単/倍精度・除算・平方根・最近接丸めあり、トラップなし。
        0xC018 => 0x1011_0112,
        // MVFR1_EL1 = S3_0_C0_C3_1: FMAC/SP/整数/ロードストアあり、
        // 半精度 SIMD はなし、NaN 伝播・FtZ 対応。
        0xC019 => 0x1011_1011,
        // その他の ID（PFR1/ZFR0/DFR/AFR/ISAR/MMFR/MVFR2/REVIDR）は
        // オプション機能を実装していないため 0。
        _ => 0,
    };
    let kv = k64(b, v);
    write(b, rt, kv, false);
    Ok(())
}

/// MSR。書けるシステムレジスタだけを受ける。
pub fn msr<B: Backend>(b: &mut B, rt: Gpr, sysop: u32) -> Flow<B> {
    let v = read(b, rt, false);
    match sysop {
        0xDE82 => b.set(tpidr_ref(), v),
        0xD861 => b.set(fpcr_ref(), v),
        0xD869 => b.set(fpsr_ref(), v),
        _ => {}
    }
    Ok(())
}
