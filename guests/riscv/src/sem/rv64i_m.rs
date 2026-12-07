// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（RV64I/M・SYSTEM）のレジスタ・メモリ・基本整数・乗除算命令の意味論である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, Flow, GuestException, StateRef, W8, W16, W32, W64};

use super::super::CpuState;

/// 整数レジスタ番号。`x0` は読むと 0、書き込みは捨てる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, x) + (self.0 as usize) * 8)
    }

    /// `x0` かどうか。
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

pub(super) const DATA_READ: Access = Access {
    endian: Endian::Le,
    // 非整列を許す実装を選ぶ。RISC-V は非整列の扱いを実装に委ねており、
    // ユーザーモードの実行器はバイト単位で正値を返す（`ma_data` が通る）。
    // 不可分操作（LR/SC/AMO）は整列を要求するので別の属性のままである。
    // Ref: SPEC-RISCV-UNPRIV (v20260120). docs/guests/riscv.md も参照。
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

pub(super) const DATA_WRITE: Access = Access {
    endian: Endian::Le,
    // DATA_READ と同じ理由で非整列を許す。
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

pub(super) fn read<B: Backend>(b: &mut B, r: Gpr) -> B::V<W64> {
    if r.is_zero() {
        b.konst::<W64>(0)
    } else {
        b.get(r.state())
    }
}

pub(super) fn write<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W64>) {
    if !rd.is_zero() {
        b.set(rd.state(), v);
    }
}

pub(super) fn const_w64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

// U 型と J 型

/// LUI。`imm20` は 20 ビットの即値（下位に配置する前の値）である。
pub fn lui<B: Backend>(b: &mut B, rd: Gpr, imm20: i64) -> Flow<B> {
    let v = const_w64(b, (imm20 as u64) << 12);
    write(b, rd, v);
    Ok(())
}

/// AUIPC。
pub fn auipc<B: Backend>(b: &mut B, rd: Gpr, pc: u64, imm20: i64) -> Flow<B> {
    let v = const_w64(b, pc.wrapping_add((imm20 as u64) << 12));
    write(b, rd, v);
    Ok(())
}

/// JAL。`jimm` は組み立て済みのバイトオフセットである。
pub fn jal<B: Backend>(b: &mut B, rd: Gpr, pc: u64, jimm: i64) -> Flow<B> {
    let ret = const_w64(b, pc.wrapping_add(4));
    write(b, rd, ret);
    let target = const_w64(b, pc.wrapping_add(jimm as u64));
    b.jump(target);
    Ok(())
}

/// JALR。飛び先の最下位ビットは 0 にする。
pub fn jalr<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, pc: u64, oimm: i64) -> Flow<B> {
    let base = read(b, rs1);
    let off = const_w64(b, oimm as u64);
    let sum = b.add(base, off);
    let mask = const_w64(b, !1);
    let target = b.and(sum, mask);
    let ret = const_w64(b, pc.wrapping_add(4));
    write(b, rd, ret);
    b.jump(target);
    Ok(())
}

// 分岐

fn branch<B: Backend>(b: &mut B, op: Cmp, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let c = b.cmp(op, x, y);
    b.branch(c, pc.wrapping_add(bimm as u64));
    Ok(())
}

pub(super) fn cimm_value(cimm: u8) -> u64 {
    if cimm == 0 { u64::MAX } else { u64::from(cimm) }
}

fn branch_imm<B: Backend>(b: &mut B, op: Cmp, rs1: Gpr, cimm: u8, pc: u64, bimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, cimm_value(cimm));
    let c = b.cmp(op, x, y);
    b.branch(c, pc.wrapping_add(bimm as u64));
    Ok(())
}

pub fn beqi<B: Backend>(b: &mut B, rs1: Gpr, cimm: u8, pc: u64, bimm: i64) -> Flow<B> {
    branch_imm(b, Cmp::Eq, rs1, cimm, pc, bimm)
}

pub fn bnei<B: Backend>(b: &mut B, rs1: Gpr, cimm: u8, pc: u64, bimm: i64) -> Flow<B> {
    branch_imm(b, Cmp::Ne, rs1, cimm, pc, bimm)
}

pub fn beq<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::Eq, rs1, rs2, pc, bimm)
}

pub fn bne<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::Ne, rs1, rs2, pc, bimm)
}

pub fn blt<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::LtS, rs1, rs2, pc, bimm)
}

pub fn bge<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::GeS, rs1, rs2, pc, bimm)
}

pub fn bltu<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::LtU, rs1, rs2, pc, bimm)
}

pub fn bgeu<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, pc: u64, bimm: i64) -> Flow<B> {
    branch(b, Cmp::GeU, rs1, rs2, pc, bimm)
}

// ロード

pub(super) fn load_addr<B: Backend>(b: &mut B, rs1: Gpr, oimm: i64) -> B::V<W64> {
    let base = read(b, rs1);
    let off = const_w64(b, oimm as u64);
    b.add(base, off)
}

pub fn lb<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W8> = b.load(addr, DATA_READ)?;
    let e = b.sext::<W8, W64>(v);
    write(b, rd, e);
    Ok(())
}

pub fn lh<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W16> = b.load(addr, DATA_READ)?;
    let e = b.sext::<W16, W64>(v);
    write(b, rd, e);
    Ok(())
}

pub fn lw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W32> = b.load(addr, DATA_READ)?;
    let e = b.sext::<W32, W64>(v);
    write(b, rd, e);
    Ok(())
}

pub fn ld<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W64> = b.load(addr, DATA_READ)?;
    write(b, rd, v);
    Ok(())
}

pub fn lbu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W8> = b.load(addr, DATA_READ)?;
    let e = b.zext::<W8, W64>(v);
    write(b, rd, e);
    Ok(())
}

pub fn lhu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W16> = b.load(addr, DATA_READ)?;
    let e = b.zext::<W16, W64>(v);
    write(b, rd, e);
    Ok(())
}

pub fn lwu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W32> = b.load(addr, DATA_READ)?;
    let e = b.zext::<W32, W64>(v);
    write(b, rd, e);
    Ok(())
}

// ストア。書き込みの前に `probe` で全範囲の可否を確かめ、
// 例外時は状態を変えずに退出する（[命令意味論](../../../docs/architecture/execution.md)）。

pub fn sb<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let raw = read(b, rs2);
    let v = b.trunc::<W64, W8>(raw);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 1, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

pub fn sh<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let raw = read(b, rs2);
    let v = b.trunc::<W64, W16>(raw);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 2, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

pub fn sw<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let raw = read(b, rs2);
    let v = b.trunc::<W64, W32>(raw);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 4, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

pub fn sd<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    let v = read(b, rs2);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 8, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

// OP-IMM

pub fn addi<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let s = b.add(x, y);
    write(b, rd, s);
    Ok(())
}

pub(super) fn setcc<B: Backend>(b: &mut B, rd: Gpr, c: B::B) {
    let t = const_w64(b, 1);
    let f = const_w64(b, 0);
    let v = b.select(c, t, f);
    write(b, rd, v);
}

pub fn slti<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let c = b.cmp(Cmp::LtS, x, y);
    setcc(b, rd, c);
    Ok(())
}

pub fn sltiu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let c = b.cmp(Cmp::LtU, x, y);
    setcc(b, rd, c);
    Ok(())
}

pub fn xori<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let s = b.xor(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn ori<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let s = b.or(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn andi<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let x = read(b, rs1);
    let y = const_w64(b, oimm as u64);
    let s = b.and(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn slli<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let x = read(b, rs1);
    let n = const_w64(b, shamt & 63);
    let s = b.shl(x, n);
    write(b, rd, s);
    Ok(())
}

pub fn srli<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let x = read(b, rs1);
    let n = const_w64(b, shamt & 63);
    let s = b.shr_l(x, n);
    write(b, rd, s);
    Ok(())
}

pub fn srai<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let x = read(b, rs1);
    let n = const_w64(b, shamt & 63);
    let s = b.shr_a(x, n);
    write(b, rd, s);
    Ok(())
}

// OP-IMM-32。下位 32 ビットで演算し、符号拡張して書く。

pub(super) fn write_w<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W32>) {
    let e = b.sext::<W32, W64>(v);
    write(b, rd, e);
}

pub fn addiw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let xr = read(b, rs1);
    let x = b.trunc::<W64, W32>(xr);
    let y = b.konst::<W32>(oimm as u32);
    let s = b.add(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn slliw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let xr = read(b, rs1);
    let x = b.trunc::<W64, W32>(xr);
    let n = b.konst::<W32>((shamt & 31) as u32);
    let s = b.shl(x, n);
    write_w(b, rd, s);
    Ok(())
}

pub fn srliw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let xr = read(b, rs1);
    let x = b.trunc::<W64, W32>(xr);
    let n = b.konst::<W32>((shamt & 31) as u32);
    let s = b.shr_l(x, n);
    write_w(b, rd, s);
    Ok(())
}

pub fn sraiw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, shamt: u64) -> Flow<B> {
    let xr = read(b, rs1);
    let x = b.trunc::<W64, W32>(xr);
    let n = b.konst::<W32>((shamt & 31) as u32);
    let s = b.shr_a(x, n);
    write_w(b, rd, s);
    Ok(())
}

// OP

pub fn add<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.add(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn sub<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.sub(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn sll<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let m = const_w64(b, 63);
    let raw = read(b, rs2);
    let n = b.and(raw, m);
    let s = b.shl(x, n);
    write(b, rd, s);
    Ok(())
}

pub fn slt<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let c = b.cmp(Cmp::LtS, x, y);
    setcc(b, rd, c);
    Ok(())
}

pub fn sltu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let c = b.cmp(Cmp::LtU, x, y);
    setcc(b, rd, c);
    Ok(())
}

pub fn xor<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.xor(x, y);
    write(b, rd, s);
    Ok(())
}

/// キャッシュ管理操作はコヒアレントなエミュレーションでは何もしない。
pub fn cbo_mgmt<B: Backend>(_b: &mut B, _rs1: Gpr) -> Flow<B> {
    Ok(())
}

/// CBO.ZERO はアドレスを含む 64 バイトブロックを零で埋める。
pub fn cbo_zero<B: Backend>(b: &mut B, rs1: Gpr) -> Flow<B> {
    let addr = read(b, rs1);
    let keep = const_w64(b, !63u64);
    let base0 = b.and(addr, keep);
    let zero = const_w64(b, 0);
    for i in 0..8u64 {
        let off = const_w64(b, i * 8);
        let a = b.add(base0, off);
        b.store::<W64>(a, zero, DATA_WRITE)?;
    }
    Ok(())
}

/// RV32 の CBO.ZERO。アドレスは下位 32 ビットである。
pub fn cbo_zero_rv32<B: Backend>(b: &mut B, rs1: Gpr) -> Flow<B> {
    let x64 = read(b, rs1);
    let x = b.trunc::<W64, W32>(x64);
    let addr = b.zext::<W32, W64>(x);
    let keep = const_w64(b, !63u64);
    let base0 = b.and(addr, keep);
    let zero = const_w64(b, 0);
    for i in 0..8u64 {
        let off = const_w64(b, i * 8);
        let a = b.add(base0, off);
        b.store::<W64>(a, zero, DATA_WRITE)?;
    }
    Ok(())
}

/// MOP は再定義されない限り rd へ 0 を書く。
pub fn mop<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let z = const_w64(b, 0);
    write(b, rd, z);
    Ok(())
}

/// 圧縮 MOP は再定義されない限り何もしない。
pub fn c_mop<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

pub fn srl<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let m = const_w64(b, 63);
    let raw = read(b, rs2);
    let n = b.and(raw, m);
    let s = b.shr_l(x, n);
    write(b, rd, s);
    Ok(())
}

pub fn sra<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let m = const_w64(b, 63);
    let raw = read(b, rs2);
    let n = b.and(raw, m);
    let s = b.shr_a(x, n);
    write(b, rd, s);
    Ok(())
}

pub fn or<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.or(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn and<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.and(x, y);
    write(b, rd, s);
    Ok(())
}

// OP-32

pub(super) fn read_w<B: Backend>(b: &mut B, r: Gpr) -> B::V<W32> {
    let v = read(b, r);
    b.trunc::<W64, W32>(v)
}

pub fn addw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.add(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn subw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.sub(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn sllw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let m = b.konst::<W32>(31);
    let raw = read_w(b, rs2);
    let n = b.and(raw, m);
    let x = read_w(b, rs1);
    let s = b.shl(x, n);
    write_w(b, rd, s);
    Ok(())
}

pub fn srlw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let m = b.konst::<W32>(31);
    let raw = read_w(b, rs2);
    let n = b.and(raw, m);
    let x = read_w(b, rs1);
    let s = b.shr_l(x, n);
    write_w(b, rd, s);
    Ok(())
}

pub fn sraw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let m = b.konst::<W32>(31);
    let raw = read_w(b, rs2);
    let n = b.and(raw, m);
    let x = read_w(b, rs1);
    let s = b.shr_a(x, n);
    write_w(b, rd, s);
    Ok(())
}

// M（乗除算）

pub fn mul<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.mul(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn mulh<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.mulh(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn mulhsu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.mulhsu(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn mulhu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.mulhu(x, y);
    write(b, rd, s);
    Ok(())
}

/// DIV。0 除算は -1、最小値の -1 除算は最小値（RISC-V の規定）。
pub fn div<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let q = b.sdiv(x, y);
    let zero = const_w64(b, 0);
    let c = b.cmp(Cmp::Eq, y, zero);
    let all = const_w64(b, u64::MAX);
    let s = b.select(c, all, q);
    write(b, rd, s);
    Ok(())
}

/// DIVU。0 除算は全ビット 1（バックエンドの全域定義と一致）。
pub fn divu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.udiv(x, y);
    write(b, rd, s);
    Ok(())
}

/// REM。0 除算の剰余は被除数（バックエンドの全域定義と一致）。
pub fn rem<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.srem(x, y);
    write(b, rd, s);
    Ok(())
}

/// REMU。同上。
pub fn remu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let y = read(b, rs2);
    let s = b.urem(x, y);
    write(b, rd, s);
    Ok(())
}

pub fn mulw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.mul(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn divw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let q = b.sdiv(x, y);
    let zero = b.konst::<W32>(0);
    let c = b.cmp(Cmp::Eq, y, zero);
    let all = b.konst::<W32>(u32::MAX);
    let s = b.select(c, all, q);
    write_w(b, rd, s);
    Ok(())
}

pub fn divuw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.udiv(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn remw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.srem(x, y);
    write_w(b, rd, s);
    Ok(())
}

pub fn remuw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rs2: Gpr) -> Flow<B> {
    let x = read_w(b, rs1);
    let y = read_w(b, rs2);
    let s = b.urem(x, y);
    write_w(b, rd, s);
    Ok(())
}

// SYSTEM

/// FENCE。裸実行と順序保証の不要な段階では何もしない。
pub fn fence<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// FENCE.I。同上。
pub fn fence_i<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

fn env_exit<B: Backend>(b: &mut B, kind: polyisa_sem::ExceptionKind, pc: u64) -> Flow<B> {
    let e = GuestException {
        kind,
        code: 0,
        addr: Some(pc),
        in_delay_slot: false,
    };
    Err(b.raise(e))
}

/// ECALL。OS パーソナリティが処理する退出を返す。
pub fn ecall<B: Backend>(b: &mut B, pc: u64) -> Flow<B> {
    env_exit(b, polyisa_sem::ExceptionKind::Trap, pc)
}

/// EBREAK。デバッガが処理する退出を返す。
pub fn ebreak<B: Backend>(b: &mut B, pc: u64) -> Flow<B> {
    env_exit(b, polyisa_sem::ExceptionKind::Break, pc)
}
