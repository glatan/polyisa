// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（F/D：単精度・倍精度浮動小数点）命令の意味論である。

use polyisa_sem::{Backend, Cmp, F32, F64, Flow, StateRef, W32, W64};

use super::super::CpuState;
use super::csr_atomic::accrue_fp;
use super::rv32i_m::load_addr_rv32;
use super::rv64i_m::load_addr;
use super::state::{DATA_READ, DATA_WRITE, Gpr, read, write};

/// 浮動小数点レジスタ番号。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpr(pub u8);

impl Fpr {
    /// CPU 状態の対応する要素を指す。値は u64 の NaN ボックス形で持つ。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, f) + usize::from(self.0) * 8)
    }
}

pub(super) fn read_f<B: Backend>(b: &mut B, r: Fpr) -> B::V<F32> {
    // 転送系（FSW/FMV.X.W）は素通し。下位32ビットを無視せず転送する。
    let w: B::V<W64> = b.get(r.state());
    b.trunc::<W64, F32>(w)
}

/// NaNボックス検査付き読み出し。転送以外の単精度演算で使う。
/// 上位32ビットが全1でなければ正準NaNを返す（SPEC-RISCV-UNPRIV D章）。
pub(super) fn read_f_checked<B: Backend>(b: &mut B, r: Fpr) -> B::V<F32> {
    let w: B::V<W64> = b.get(r.state());
    let low = b.trunc::<W64, F32>(w);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l(w, shift);
    let hi = b.trunc::<W64, W32>(hi64);
    let all1 = b.konst::<W32>(0xffff_ffff);
    let boxed = b.cmp(Cmp::Eq, hi, all1);
    let canon = b.konst::<F32>(0x7fc0_0000);
    b.select(boxed, low, canon)
}

/// 単精度の値を NaN ボックスして書く。
pub(super) fn write_f<B: Backend>(b: &mut B, rd: Fpr, v: B::V<F32>) {
    let w = b.zext::<F32, W64>(v);
    let top = b.konst::<W64>(0xffff_ffff_0000_0000);
    let boxed = b.or(w, top);
    b.set(rd.state(), boxed);
}

// F（単精度浮動小数点）。丸めモードは引数 rm で受ける（rm=7/DYN は
// 呼び出し側が frm CSR で解決する）。RNE 固定の記述は残さない。

/// FLW。
pub fn flw<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W32> = b.load(addr, DATA_READ)?;
    let w = b.trunc::<W32, F32>(v);
    write_f(b, rd, w);
    Ok(())
}

/// FSW。
pub fn fsw<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    let v = read_f(b, rs2);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 4, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

/// FADD.S。
pub fn fadd_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let s = b.fadd_r(x, y, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FSUB.S。
pub fn fsub_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let s = b.fsub_r(x, y, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMUL.S。
pub fn fmul_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let s = b.fmul_r(x, y, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FDIV.S。
pub fn fdiv_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let s = b.fdiv_r(x, y, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FSQRT.S。
pub fn fsqrt_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let s = b.fsqrt_r(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FSGNJ.S。
pub fn fsgnj_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let __v = b.fsgnj(x, y);
    write_f(b, rd, __v);
    Ok(())
}

/// FSGNJN.S。
pub fn fsgnjn_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let __v = b.fsgnjn(x, y);
    write_f(b, rd, __v);
    Ok(())
}

/// FSGNJX.S。
pub fn fsgnjx_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let __v = b.fsgnjx(x, y);
    write_f(b, rd, __v);
    Ok(())
}

/// FMIN.S。
pub fn fmin_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let __v = b.fmin(x, y);
    write_f(b, rd, __v);
    accrue_fp(b);
    Ok(())
}

/// FMAX.S。
pub fn fmax_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let __v = b.fmax(x, y);
    write_f(b, rd, __v);
    accrue_fp(b);
    Ok(())
}

pub(super) fn write_cmp<B: Backend>(b: &mut B, rd: Gpr, c: B::B) {
    let t = b.konst::<W64>(1);
    let f = b.konst::<W64>(0);
    let s = b.select(c, t, f);
    write(b, rd, s);
}

/// FEQ.S。
pub fn feq_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let c = b.feq(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FLT.S。
pub fn flt_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let c = b.flt(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FLE.S。
pub fn fle_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let c = b.fle(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FCLASS.S。分類ビットを整数レジスタに書く。
pub fn fclass_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let v = b.fclass(x);
    let w = b.zext::<W32, W64>(v);
    write(b, rd, w);
    Ok(())
}

/// FCVT.W.S。範囲外は飽和する。
pub fn fcvt_w_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let v = b.fcvt_s32(x, rm);
    let w = b.sext::<W32, W64>(v);
    write(b, rd, w);
    accrue_fp(b);
    Ok(())
}

/// FCVT.WU.S。
pub fn fcvt_wu_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let v = b.fcvt_u32(x, rm);
    let w = b.sext::<W32, W64>(v);
    write(b, rd, w);
    accrue_fp(b);
    Ok(())
}

/// FCVT.L.S。
pub fn fcvt_l_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let s = b.fcvt_s64(x, rm);
    write(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.LU.S。
pub fn fcvt_lu_s<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let s = b.fcvt_u64(x, rm);
    write(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.S.W。
pub fn fcvt_s_w<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let raw = read(b, rs1);
    let x = b.trunc::<W64, W32>(raw);
    let s = b.fcvt_from_s32(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.S.WU。
pub fn fcvt_s_wu<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let raw = read(b, rs1);
    let x = b.trunc::<W64, W32>(raw);
    let s = b.fcvt_from_u32(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.S.L。
pub fn fcvt_s_l<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let x = read(b, rs1);
    let s = b.fcvt_from_s64(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.S.LU。
pub fn fcvt_s_lu<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let x = read(b, rs1);
    let s = b.fcvt_from_u64(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMV.X.W。ビット列をそのまま整数レジスタに移す（符号拡張する）。
pub fn fmv_x_w<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr) -> Flow<B> {
    let x = read_f(b, rs1);
    let w = b.sext::<F32, W64>(x);
    write(b, rd, w);
    Ok(())
}

/// FMV.W.X。下位 32 ビットを浮動小数点レジスタに移す（NaN ボックスする）。
pub fn fmv_w_x<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr) -> Flow<B> {
    let raw = read(b, rs1);
    let x = b.trunc::<W64, F32>(raw);
    write_f(b, rd, x);
    Ok(())
}

// D（倍精度浮動小数点）。64 ビット全体を使い、NaN ボックスは不要である。

pub(super) fn read_fd<B: Backend>(b: &mut B, r: Fpr) -> B::V<F64> {
    let w: B::V<W64> = b.get(r.state());
    b.trunc::<W64, F64>(w)
}

pub(super) fn write_fd<B: Backend>(b: &mut B, rd: Fpr, v: B::V<F64>) {
    let w = b.zext::<F64, W64>(v);
    b.set(rd.state(), w);
}

/// FLD。
pub fn fld<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr(b, rs1, oimm);
    let v: B::V<W64> = b.load(addr, DATA_READ)?;
    let w = b.trunc::<W64, F64>(v);
    write_fd(b, rd, w);
    Ok(())
}

/// FSD。
pub fn fsd<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    let v = read_fd(b, rs2);
    let addr = load_addr(b, rs1, oimm);
    b.probe(addr, 8, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

// RV32 の浮動小数点ロードストア。アドレスは 32 ビットで包む。
// 値の扱いは XLEN によらない。

/// FLW（RV32）。
pub fn flw_rv32<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr_rv32(b, rs1, oimm);
    let v: B::V<W32> = b.load(addr, DATA_READ)?;
    let w = b.trunc::<W32, F32>(v);
    write_f(b, rd, w);
    Ok(())
}

/// FSW（RV32）。
pub fn fsw_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    let v = read_f(b, rs2);
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 4, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

/// FLD（RV32）。
pub fn fld_rv32<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    let addr = load_addr_rv32(b, rs1, oimm);
    let v: B::V<W64> = b.load(addr, DATA_READ)?;
    let w = b.trunc::<W64, F64>(v);
    write_fd(b, rd, w);
    Ok(())
}

/// FSD（RV32）。
pub fn fsd_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    let v = read_fd(b, rs2);
    let addr = load_addr_rv32(b, rs1, oimm);
    b.probe(addr, 8, DATA_WRITE)?;
    b.store(addr, v, DATA_WRITE)?;
    Ok(())
}

/// C.FLW（RV32）。
pub fn c_flw_rv32<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    flw_rv32(b, rd, rs1, oimm)
}

/// C.FSW（RV32）。
pub fn c_fsw_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsw_rv32(b, rs1, rs2, oimm)
}

/// C.FLWSP（RV32）。`flw rd, offset(x2)` に展開する。
pub fn c_flwsp_rv32<B: Backend>(b: &mut B, rd: Fpr, oimm: i64) -> Flow<B> {
    flw_rv32(b, rd, Gpr(2), oimm)
}

/// C.FSWSP（RV32）。`fsw rs2, offset(x2)` に展開する。
pub fn c_fswsp_rv32<B: Backend>(b: &mut B, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsw_rv32(b, Gpr(2), rs2, oimm)
}

/// FADD.D。
pub fn fadd_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let s = b.fadd_r(x, y, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FSUB.D。
pub fn fsub_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let s = b.fsub_r(x, y, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMUL.D。
pub fn fmul_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let s = b.fmul_r(x, y, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMADD.S。積和融合（単精度、単一丸め）。
pub fn fmadd_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let z = read_f_checked(b, rs3);
    let s = b.fmadd_r(x, y, z, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMSUB.S。`rs1*rs2-rs3` の融合演算。
pub fn fmsub_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let z = read_f_checked(b, rs3);
    let nz = b.fsgnjn(z, z);
    let s = b.fmadd_r(x, y, nz, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FNMSUB.S。`-(rs1*rs2)+rs3` の融合演算。
pub fn fnmsub_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let z = read_f_checked(b, rs3);
    let nx = b.fsgnjn(x, x);
    let s = b.fmadd_r(nx, y, z, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FNMADD.S。`-(rs1*rs2)-rs3` の融合演算。
pub fn fnmadd_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let y = read_f_checked(b, rs2);
    let z = read_f_checked(b, rs3);
    let nx = b.fsgnjn(x, x);
    let nz = b.fsgnjn(z, z);
    let s = b.fmadd_r(nx, y, nz, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMADD.D。積和融合（倍精度、単一丸め）。
pub fn fmadd_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let z = read_fd(b, rs3);
    let s = b.fmadd_r(x, y, z, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMSUB.D。
pub fn fmsub_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let z = read_fd(b, rs3);
    let nz = b.fsgnjn(z, z);
    let s = b.fmadd_r(x, y, nz, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FNMSUB.D。
pub fn fnmsub_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let z = read_fd(b, rs3);
    let nx = b.fsgnjn(x, x);
    let s = b.fmadd_r(nx, y, z, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FNMADD.D。
pub fn fnmadd_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rs3: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let z = read_fd(b, rs3);
    let nx = b.fsgnjn(x, x);
    let nz = b.fsgnjn(z, z);
    let s = b.fmadd_r(nx, y, nz, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FDIV.D。
pub fn fdiv_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let s = b.fdiv_r(x, y, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FSQRT.D。
pub fn fsqrt_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let __w = b.fsqrt_r(x, rm);
    write_fd(b, rd, __w);
    accrue_fp(b);
    Ok(())
}

/// FSGNJ.D。
pub fn fsgnj_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let __w = b.fsgnj(x, y);
    write_fd(b, rd, __w);
    Ok(())
}

/// FSGNJN.D。
pub fn fsgnjn_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let __w = b.fsgnjn(x, y);
    write_fd(b, rd, __w);
    Ok(())
}

/// FSGNJX.D。
pub fn fsgnjx_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let __w = b.fsgnjx(x, y);
    write_fd(b, rd, __w);
    Ok(())
}

/// FMIN.D。
pub fn fmin_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let __w = b.fmin(x, y);
    write_fd(b, rd, __w);
    accrue_fp(b);
    Ok(())
}

/// FMAX.D。
pub fn fmax_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let __w = b.fmax(x, y);
    write_fd(b, rd, __w);
    accrue_fp(b);
    Ok(())
}

/// FEQ.D。
pub fn feq_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let c = b.feq(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FLT.D。
pub fn flt_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let c = b.flt(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FLE.D。
pub fn fle_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rs2: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let y = read_fd(b, rs2);
    let c = b.fle(x, y);
    write_cmp(b, rd, c);
    accrue_fp(b);
    Ok(())
}

/// FCLASS.D。
pub fn fclass_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let v = b.fclass(x);
    let w = b.zext::<W32, W64>(v);
    write(b, rd, w);
    Ok(())
}

/// FCVT.W.D。
pub fn fcvt_w_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let v = b.fcvt_s32(x, rm);
    let s = b.sext::<W32, W64>(v);
    write(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.WU.D。
pub fn fcvt_wu_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let v = b.fcvt_u32(x, rm);
    let z = b.sext::<W32, W64>(v);
    write(b, rd, z);
    accrue_fp(b);
    Ok(())
}

/// FCVT.L.D。
pub fn fcvt_l_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let s = b.fcvt_s64(x, rm);
    write(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.LU.D。
pub fn fcvt_lu_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let s = b.fcvt_u64(x, rm);
    write(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FMV.X.D。ビット列をそのまま整数レジスタに移す。
pub fn fmv_x_d<B: Backend>(b: &mut B, rd: Gpr, rs1: Fpr) -> Flow<B> {
    let x = read_fd(b, rs1);
    let w = b.trunc::<F64, W64>(x);
    write(b, rd, w);
    Ok(())
}

/// FMV.D.X。64 ビットをそのまま浮動小数点レジスタに移す。
pub fn fmv_d_x<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr) -> Flow<B> {
    let x = read(b, rs1);
    let w = b.trunc::<W64, F64>(x);
    write_fd(b, rd, w);
    Ok(())
}

/// FCVT.D.W。
pub fn fcvt_d_w<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let raw = read(b, rs1);
    let x = b.trunc::<W64, W32>(raw);
    let s = b.fcvt_from_s32(x, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.D.WU。
pub fn fcvt_d_wu<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let raw = read(b, rs1);
    let x = b.trunc::<W64, W32>(raw);
    let s = b.fcvt_from_u32(x, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.D.L。
pub fn fcvt_d_l<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let x = read(b, rs1);
    let s = b.fcvt_from_s64(x, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.D.LU。
pub fn fcvt_d_lu<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, rm: u8) -> Flow<B> {
    let x = read(b, rs1);
    let s = b.fcvt_from_u64(x, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.S.D。単精度に丸める。
pub fn fcvt_s_d<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_fd(b, rs1);
    let s = b.fcvt_ff(x, rm);
    write_f(b, rd, s);
    accrue_fp(b);
    Ok(())
}

/// FCVT.D.S。倍精度に広げる。
pub fn fcvt_d_s<B: Backend>(b: &mut B, rd: Fpr, rs1: Fpr, rm: u8) -> Flow<B> {
    let x = read_f_checked(b, rs1);
    let s = b.fcvt_ff(x, rm);
    write_fd(b, rd, s);
    accrue_fp(b);
    Ok(())
}
