// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（Zicsr・A/Zalrsc/Zaamo/Zacas/Zabha）CSR と不可分命令の意味論である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, Flow, GuestException, StateArray, StateRef, W8, W16, W32, W64};

use super::super::CpuState;
use super::rv32i_m::load_addr_rv32;
use super::rv64i_m::{load_addr, write_w};
use super::state::{Gpr, const_w64, read, write};

const LR_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::LoadReserved,
};

const SC_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::StoreConditional,
};

const AMO_ACC: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::AtomicRw,
};

// CSR（Zicsr）。権限と読み書き属性を検査する。
// Ref: SPEC-RISCV-PRIV (20250508) §CSR address mapping conventions.

/// CSR 番号（12 ビット）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Csr(pub u16);

/// 現在の特権レベルの CPU 状態での位置。
fn priv_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, priv_level))
}

/// 不正命令の退出。mcause の値は 2（illegal instruction）である。
fn illegal_insn<B: Backend>(b: &mut B, pc: u64) -> B::Exit {
    b.raise(GuestException {
        kind: polyisa_sem::ExceptionKind::Undefined,
        code: 2,
        addr: Some(pc),
        in_delay_slot: false,
    })
}

/// ユーザーモードで使える CSR。fflags/frm/fcsr とカウンタのみである。
fn is_user_csr(n: u16) -> bool {
    matches!(n, 0x001 | 0x002 | 0x003 | 0xC00 | 0xC01 | 0xC02)
}

/// CSR アクセスの権限検査。状態を書く前に呼ぶ。
fn check_csr<B: Backend>(b: &mut B, csr: Csr, will_write: bool, pc: u64) -> Flow<B> {
    // csr[9:8] が要求する最低特権レベル、csr[11:10]==0b11 が読み出し専用である。
    let need = ((csr.0 >> 8) & 3) as u64;
    if will_write && (csr.0 >> 10) & 3 == 3 {
        return Err(illegal_insn(b, pc));
    }
    let cur: B::V<W64> = b.get(priv_ref());
    let need_v = b.konst::<W64>(need);
    let low = b.cmp(Cmp::LtU, cur, need_v);
    b.if_then(low, |b| Err(illegal_insn(b, pc)))?;
    // U モードでは未定義の U 権限 CSR も不正命令にする。
    // M モードの裸ハーネスは全 CSR を許す。
    if !is_user_csr(csr.0) {
        let u_mode = b.konst::<W64>(0);
        let is_u = b.cmp(Cmp::Eq, cur, u_mode);
        b.if_then(is_u, |b| Err(illegal_insn(b, pc)))?;
    }
    Ok(())
}

fn csr_array() -> StateArray<W64> {
    StateArray::<W64>::from_layout(core::mem::offset_of!(CpuState, csr), 8)
}

/// fcsr（0x003）の下位 8 ビットが正本であり、frm（0x002）は
/// その [7:5]、fflags（0x001）は [4:0] の別名である。
/// 上位の予約ビットへの書き込みは捨てる。
fn read_csr<B: Backend>(b: &mut B, csr: Csr) -> B::V<W64> {
    let three = b.konst::<W32>(3);
    let fcsr: B::V<W64> = b.get_indexed(csr_array(), three);
    match csr.0 {
        0x001 => {
            let m = b.konst::<W64>(0x1F);
            b.and(fcsr, m)
        }
        0x002 => {
            let n = b.konst::<W64>(5);
            let s = b.shr_l(fcsr, n);
            let m = b.konst::<W64>(7);
            b.and(s, m)
        }
        0x003 => {
            let m = b.konst::<W64>(0xFF);
            b.and(fcsr, m)
        }
        _ => {
            let i = b.konst::<W32>(u32::from(csr.0));
            b.get_indexed(csr_array(), i)
        }
    }
}

fn write_csr<B: Backend>(b: &mut B, csr: Csr, v: B::V<W64>) {
    let three = b.konst::<W32>(3);
    let master: B::V<W64> = b.get_indexed(csr_array(), three);
    let e0 = b.konst::<W64>(0xE0);
    let m1f = b.konst::<W64>(0x1F);
    let m7 = b.konst::<W64>(7);
    let n5 = b.konst::<W64>(5);
    let w = match csr.0 {
        0x001 => {
            let a = b.and(master, e0);
            let lo = b.and(v, m1f);
            b.or(a, lo)
        }
        0x002 => {
            let a = b.and(master, m1f);
            let f = b.and(v, m7);
            let s = b.shl(f, n5);
            b.or(a, s)
        }
        0x003 => {
            let m = b.konst::<W64>(0xFF);
            b.and(v, m)
        }
        _ => v,
    };
    let i = b.konst::<W32>(match csr.0 {
        0x001..=0x003 => 3,
        n => u32::from(n),
    });
    b.set_indexed(csr_array(), i, w);
}

/// 蓄積したFP例外フラグをfcsr/fflagsに積む。signalingなFP演算の直後に呼ぶ。
pub(super) fn accrue_fp<B: Backend>(b: &mut B) {
    let f = b.fp_flags();
    if f == 0 {
        return;
    }
    let cur = read_csr(b, Csr(0x003));
    let bits = b.konst::<W64>(u64::from(f));
    let nxt = b.or(cur, bits);
    write_csr(b, Csr(0x003), nxt);
}

pub fn csrrw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, true, pc)?;
    let t = read_csr(b, csr);
    let x = read(b, rs1);
    write_csr(b, csr, x);
    write(b, rd, t);
    Ok(())
}

pub fn csrrs<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, !rs1.is_zero(), pc)?;
    let t = read_csr(b, csr);
    if !rs1.is_zero() {
        let x = read(b, rs1);
        let s = b.or(t, x);
        write_csr(b, csr, s);
    }
    write(b, rd, t);
    Ok(())
}

pub fn csrrc<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, !rs1.is_zero(), pc)?;
    let t = read_csr(b, csr);
    if !rs1.is_zero() {
        let x = read(b, rs1);
        let n = b.not(x);
        let s = b.and(t, n);
        write_csr(b, csr, s);
    }
    write(b, rd, t);
    Ok(())
}

pub fn csrrwi<B: Backend>(b: &mut B, rd: Gpr, uimm: u64, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, true, pc)?;
    let t = read_csr(b, csr);
    let x = b.konst::<W64>(uimm & 31);
    write_csr(b, csr, x);
    write(b, rd, t);
    Ok(())
}

pub fn csrrsi<B: Backend>(b: &mut B, rd: Gpr, uimm: u64, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, uimm & 31 != 0, pc)?;
    let t = read_csr(b, csr);
    if uimm & 31 != 0 {
        let x = b.konst::<W64>(uimm & 31);
        let s = b.or(t, x);
        write_csr(b, csr, s);
    }
    write(b, rd, t);
    Ok(())
}

pub fn csrrci<B: Backend>(b: &mut B, rd: Gpr, uimm: u64, csr: Csr, pc: u64) -> Flow<B> {
    check_csr(b, csr, uimm & 31 != 0, pc)?;
    let t = read_csr(b, csr);
    if uimm & 31 != 0 {
        let x = b.konst::<W64>(uimm & 31);
        let n = b.not(x);
        let s = b.and(t, n);
        write_csr(b, csr, s);
    }
    write(b, rd, t);
    Ok(())
}

// A（不可分操作）。aq/rl ビットは順序保証の不要な段階では無視する。

pub fn lr_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 4, LR_ACC)?;
    let v: B::V<W32> = b.load_reserved(addr, LR_ACC)?;
    write_w(b, rd, v);
    Ok(())
}

pub fn lr_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 8, LR_ACC)?;
    let v: B::V<W64> = b.load_reserved(addr, LR_ACC)?;
    write(b, rd, v);
    Ok(())
}

/// SC。成功で 0、失敗で 0 以外を書く。
pub fn sc_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let raw = read(b, rs2);
    let v = b.trunc::<W64, W32>(raw);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 4, SC_ACC)?;
    let ok = b.store_conditional(addr, v, SC_ACC)?;
    let zero = const_w64(b, 0);
    let one = const_w64(b, 1);
    let s = b.select(ok, zero, one);
    write(b, rd, s);
    Ok(())
}

pub fn sc_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let v = read(b, rs2);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 8, SC_ACC)?;
    let ok = b.store_conditional(addr, v, SC_ACC)?;
    let zero = const_w64(b, 0);
    let one = const_w64(b, 1);
    let s = b.select(ok, zero, one);
    write(b, rd, s);
    Ok(())
}

fn amo_w<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W32>, B::V<W32>) -> B::V<W32>,
{
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 4, AMO_ACC)?;
    let cur: B::V<W32> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W32>(raw);
    let nxt = f(b, cur, y);
    // 意味論の側で読み書きを分けても、単一ホストスレッドでは不可分になる。
    b.store(addr, nxt, AMO_ACC)?;
    write_w(b, rd, cur);
    Ok(())
}

fn amo_d<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W64>, B::V<W64>) -> B::V<W64>,
{
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 8, AMO_ACC)?;
    let cur: B::V<W64> = b.load(addr, AMO_ACC)?;
    let y = read(b, rs2);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    write(b, rd, cur);
    Ok(())
}

fn amo_b<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W8>, B::V<W8>) -> B::V<W8>,
{
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 1, AMO_ACC)?;
    let cur: B::V<W8> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W8>(raw);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    let old = b.sext::<W8, W64>(cur);
    write(b, rd, old);
    Ok(())
}

fn amo_h<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W16>, B::V<W16>) -> B::V<W16>,
{
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 2, AMO_ACC)?;
    let cur: B::V<W16> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W16>(raw);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    let old = b.sext::<W16, W64>(cur);
    write(b, rd, old);
    Ok(())
}

fn amo_b_rv32<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W8>, B::V<W8>) -> B::V<W8>,
{
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 1, AMO_ACC)?;
    let cur: B::V<W8> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W8>(raw);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    let cur32 = b.sext::<W8, W32>(cur);
    write_w(b, rd, cur32);
    Ok(())
}

fn amo_h_rv32<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W16>, B::V<W16>) -> B::V<W16>,
{
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 2, AMO_ACC)?;
    let cur: B::V<W16> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W16>(raw);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    let cur32 = b.sext::<W16, W32>(cur);
    write_w(b, rd, cur32);
    Ok(())
}

macro_rules! amocas_small {
    ($name:ident, $rv32:ident, $w:ident, $len:expr) => {
        pub fn $name<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            let addr = load_addr(b, rs1, oimm);
            b.probe(addr, $len, AMO_ACC)?;
            let cmp64 = read(b, rd);
            let cmp = b.trunc::<W64, $w>(cmp64);
            let new64 = read(b, rs2);
            let new = b.trunc::<W64, $w>(new64);
            let old = b.cmpxchg(addr, cmp, new, AMO_ACC)?;
            let out = b.sext::<$w, W64>(old);
            write(b, rd, out);
            Ok(())
        }
        pub fn $rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            let addr = load_addr_rv32(b, rs1, oimm);
            b.probe(addr, $len, AMO_ACC)?;
            let cmp64 = read(b, rd);
            let cmp = b.trunc::<W64, $w>(cmp64);
            let new64 = read(b, rs2);
            let new = b.trunc::<W64, $w>(new64);
            let old = b.cmpxchg(addr, cmp, new, AMO_ACC)?;
            let out = b.sext::<$w, W32>(old);
            write_w(b, rd, out);
            Ok(())
        }
    };
}

amocas_small!(amocas_b, amocas_b_rv32, W8, 1);
amocas_small!(amocas_h, amocas_h_rv32, W16, 2);
amocas_small!(amocas_w, amocas_w_rv32, W32, 4);
amocas_small!(amocas_d, amocas_d_rv32, W64, 8);

fn pair_reg(r: Gpr) -> (Gpr, Gpr) {
    (r, Gpr(r.0.wrapping_add(1) & 31))
}

fn read_pair<B: Backend>(b: &mut B, r: Gpr) -> (B::V<W64>, B::V<W64>) {
    if r.is_zero() {
        (const_w64(b, 0), const_w64(b, 0))
    } else {
        let (lo, hi) = pair_reg(r);
        (read(b, lo), read(b, hi))
    }
}

fn write_pair<B: Backend>(b: &mut B, r: Gpr, lo: B::V<W64>, hi: B::V<W64>) {
    if !r.is_zero() {
        let (rlo, rhi) = pair_reg(r);
        write(b, rlo, lo);
        write(b, rhi, hi);
    }
}

/// AMOCAS.Q（RV64）。単一ホストスレッドでは二つの 64 ビットアクセスでも不可分性は変わらない。
pub fn amocas_q<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 16, AMO_ACC)?;
    let old_lo: B::V<W64> = b.load(addr, AMO_ACC)?;
    let off = const_w64(b, 8);
    let hi_addr = b.add(addr, off);
    let old_hi: B::V<W64> = b.load(hi_addr, AMO_ACC)?;
    let (cmp_lo, cmp_hi) = read_pair(b, rd);
    let (new_lo, new_hi) = read_pair(b, rs2);
    let eq_lo = b.cmp(Cmp::Eq, old_lo, cmp_lo);
    b.if_then(eq_lo, |b| {
        let eq_hi = b.cmp(Cmp::Eq, old_hi, cmp_hi);
        b.if_then(eq_hi, |b| {
            b.store(addr, new_lo, AMO_ACC)?;
            b.store(hi_addr, new_hi, AMO_ACC)?;
            Ok(())
        })
    })?;
    write_pair(b, rd, old_lo, old_hi);
    Ok(())
}

macro_rules! amo_bh {
    ($bname:ident, $hname:ident, $b32:ident, $h32:ident, $op:expr) => {
        pub fn $bname<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            amo_b(b, rd, rs1, rs2, oimm, $op)
        }
        pub fn $hname<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            amo_h(b, rd, rs1, rs2, oimm, $op)
        }
        pub fn $b32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            amo_b_rv32(b, rd, rs1, rs2, oimm, $op)
        }
        pub fn $h32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
            amo_h_rv32(b, rd, rs1, rs2, oimm, $op)
        }
    };
}

amo_bh!(
    amoswap_b,
    amoswap_h,
    amoswap_b_rv32,
    amoswap_h_rv32,
    |_, _, y| y
);
amo_bh!(
    amoadd_b,
    amoadd_h,
    amoadd_b_rv32,
    amoadd_h_rv32,
    |b, a, y| b.add(a, y)
);
amo_bh!(
    amoxor_b,
    amoxor_h,
    amoxor_b_rv32,
    amoxor_h_rv32,
    |b, a, y| b.xor(a, y)
);
amo_bh!(
    amoand_b,
    amoand_h,
    amoand_b_rv32,
    amoand_h_rv32,
    |b, a, y| b.and(a, y)
);
amo_bh!(amoor_b, amoor_h, amoor_b_rv32, amoor_h_rv32, |b, a, y| b
    .or(a, y));
amo_bh!(
    amomin_b,
    amomin_h,
    amomin_b_rv32,
    amomin_h_rv32,
    |b, a, y| {
        let c = b.cmp(Cmp::LtS, a, y);
        b.select(c, a, y)
    }
);
amo_bh!(
    amomax_b,
    amomax_h,
    amomax_b_rv32,
    amomax_h_rv32,
    |b, a, y| {
        let c = b.cmp(Cmp::LtS, a, y);
        b.select(c, y, a)
    }
);
amo_bh!(
    amominu_b,
    amominu_h,
    amominu_b_rv32,
    amominu_h_rv32,
    |b, a, y| {
        let c = b.cmp(Cmp::LtU, a, y);
        b.select(c, a, y)
    }
);
amo_bh!(
    amomaxu_b,
    amomaxu_h,
    amomaxu_b_rv32,
    amomaxu_h_rv32,
    |b, a, y| {
        let c = b.cmp(Cmp::LtU, a, y);
        b.select(c, y, a)
    }
);

// A（RV32）。W 接尾辞の演算は 32 ビットで同一だが、アドレスは 32 ビットで包む。

/// LR.W（RV32）。
pub fn lr_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 4, LR_ACC)?;
    let v: B::V<W32> = b.load_reserved(addr, LR_ACC)?;
    write_w(b, rd, v);
    Ok(())
}

/// SC.W（RV32）。成功で 0、失敗で 0 以外を書く。
pub fn sc_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let raw = read(b, rs2);
    let v = b.trunc::<W64, W32>(raw);
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 4, SC_ACC)?;
    let ok = b.store_conditional(addr, v, SC_ACC)?;
    let zero = const_w64(b, 0);
    let one = const_w64(b, 1);
    let s = b.select(ok, zero, one);
    write(b, rd, s);
    Ok(())
}

fn amo_w_rv32<B: Backend, F>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64, f: F) -> Flow<B>
where
    F: FnOnce(&mut B, B::V<W32>, B::V<W32>) -> B::V<W32>,
{
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 4, AMO_ACC)?;
    let cur: B::V<W32> = b.load(addr, AMO_ACC)?;
    let raw = read(b, rs2);
    let y = b.trunc::<W64, W32>(raw);
    let nxt = f(b, cur, y);
    b.store(addr, nxt, AMO_ACC)?;
    write_w(b, rd, cur);
    Ok(())
}

/// AMOSWAP.W（RV32）。
pub fn amoswap_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, |_, _, y| y)
}

/// AMOADD.W（RV32）。
pub fn amoadd_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, |b, a, y| b.add(a, y))
}

/// AMOXOR.W（RV32）。
pub fn amoxor_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, |b, a, y| b.xor(a, y))
}

/// AMOAND.W（RV32）。
pub fn amoand_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, |b, a, y| b.and(a, y))
}

/// AMOOR.W（RV32）。
pub fn amoor_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, |b, a, y| b.or(a, y))
}

/// AMOMIN.W（RV32）。
pub fn amomin_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, min_s)
}

/// AMOMAX.W（RV32）。
pub fn amomax_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, max_s)
}

/// AMOMINU.W（RV32）。
pub fn amominu_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, min_u)
}

/// AMOMAXU.W（RV32）。
pub fn amomaxu_w_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w_rv32(b, rd, rs1, rs2, oimm, max_u)
}

fn min_s<B: Backend>(b: &mut B, a: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    let c = b.cmp(Cmp::LtS, a, y);
    b.select(c, a, y)
}

fn max_s<B: Backend>(b: &mut B, a: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    let c = b.cmp(Cmp::LtS, a, y);
    b.select(c, y, a)
}

fn min_u<B: Backend>(b: &mut B, a: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    let c = b.cmp(Cmp::LtU, a, y);
    b.select(c, a, y)
}

fn max_u<B: Backend>(b: &mut B, a: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    let c = b.cmp(Cmp::LtU, a, y);
    b.select(c, y, a)
}

fn min_s64<B: Backend>(b: &mut B, a: B::V<W64>, y: B::V<W64>) -> B::V<W64> {
    let c = b.cmp(Cmp::LtS, a, y);
    b.select(c, a, y)
}

fn max_s64<B: Backend>(b: &mut B, a: B::V<W64>, y: B::V<W64>) -> B::V<W64> {
    let c = b.cmp(Cmp::LtS, a, y);
    b.select(c, y, a)
}

fn min_u64<B: Backend>(b: &mut B, a: B::V<W64>, y: B::V<W64>) -> B::V<W64> {
    let c = b.cmp(Cmp::LtU, a, y);
    b.select(c, a, y)
}

fn max_u64<B: Backend>(b: &mut B, a: B::V<W64>, y: B::V<W64>) -> B::V<W64> {
    let c = b.cmp(Cmp::LtU, a, y);
    b.select(c, y, a)
}

pub fn amoswap_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, |_, _, y| y)
}

pub fn amoadd_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, |b, a, y| b.add(a, y))
}

pub fn amoxor_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, |b, a, y| b.xor(a, y))
}

pub fn amoand_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, |b, a, y| b.and(a, y))
}

pub fn amoor_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, |b, a, y| b.or(a, y))
}

pub fn amomin_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, min_s)
}

pub fn amomax_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, max_s)
}

pub fn amominu_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, min_u)
}

pub fn amomaxu_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_w(b, rd, rs1, rs2, oimm, max_u)
}

pub fn amoswap_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, |_, _, y| y)
}

pub fn amoadd_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, |b, a, y| b.add(a, y))
}

pub fn amoxor_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, |b, a, y| b.xor(a, y))
}

pub fn amoand_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, |b, a, y| b.and(a, y))
}

pub fn amoor_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, |b, a, y| b.or(a, y))
}

pub fn amomin_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, min_s64)
}

pub fn amomax_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, max_s64)
}

pub fn amominu_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, min_u64)
}

pub fn amomaxu_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    amo_d(b, rd, rs1, rs2, oimm, max_u64)
}
