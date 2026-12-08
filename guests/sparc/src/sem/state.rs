// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の状態参照・レジスタウィンドウ写像・条件コード操作である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, StateArray, StateRef, W32, W64};

use super::super::CpuState;

/// 整数レジスタ番号。`g0`（番号 0）は読むと 0、書き込みは捨てる。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// CPU 状態の対応する要素を指す。ウィンドウ内のレジスタは
    /// `phys_index` で物理番号を求めてから使う。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, g) + (self.0 as usize) * 8)
    }

    /// `g0` かどうか。
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// 浮動小数点レジスタ番号。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpr(pub u8);

impl Fpr {
    /// CPU 状態の対応する要素を指す。
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, f) + (self.0 as usize) * 8)
    }
}

/// pc を指す。
pub fn pc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// npc を指す。
pub fn npc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, npc))
}

/// cwp を指す。
pub fn cwp_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, cwp))
}

/// annul ビットを指す。1 のとき、次の遅延スロットは実行しない。
pub fn annul_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, annul))
}

/// V7/V8 の PSR を指す。
pub fn psr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, psr))
}

/// V9 の TSTATE を指す。
pub fn tstate_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tstate))
}

/// V7/V8 の Y レジスタを指す。
pub fn y_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, y))
}

/// FSR を指す。
pub fn fsr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fsr))
}

/// V9 の GSR を指す。
pub fn gsr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gsr))
}

/// V9 の %asi を指す。
pub fn asi_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, asi))
}

/// V9 の %fprs を指す。
pub fn fprs_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fprs))
}

/// 退避不要で進めるウィンドウ数（V9 CANSAVE 相当）を指す。
pub fn cansave_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, cansave))
}

/// 復帰先があるウィンドウ数（V9 CANRESTORE 相当）を指す。
pub fn canrestore_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, canrestore))
}

/// V9 の %tick 基準を指す。
pub fn tick_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tick))
}

/// トラップ種別（TBR.tt 相当）を指す。OS パーソナリティが
/// トラップ番号を読む場所。
pub fn tt_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tt))
}

/// V9 の %ccr を指す。
pub fn ccr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, ccr))
}

fn reg_array() -> StateArray<W64> {
    StateArray::<W64>::from_layout(core::mem::offset_of!(CpuState, g), 8)
}

/// `nwindows` パラメータの値。`Backend::param` が流し込まれていなければ
/// 宣言の既定値（8）になる。仕様上の範囲は 2 から 32 で、ここでは
/// ファイルが巡回する前提なので下限を確かめる。
/// Ref: SPEC-SPARC-V8 (Version 8) §The Windowed Integer Registers.
pub(super) fn nwindows<B: Backend>(b: &mut B) -> u64 {
    let nw = u64::from(b.param::<super::super::NwindowsParam>());
    assert!(nw >= 2, "nwindows must be at least 2, got {nw}");
    nw
}

/// 見えるレジスタ番号を、CWP でずらした物理番号にする。0〜7 は
/// グローバル。in は次のウィンドウの out への別名なので、物理位置は
/// `cwp*16 + (reg-8)` を `nwindows*16` で折り返した場所にある。
/// V9 は SAVE で CWP が増えるため、ウィンドウ番号の向きを反転して
/// (`(nw-cwp) mod nw` を基底に) 同じ別名関係を保つ。
/// Ref: SPEC-SPARC-V8 (Version 8) §The Windowed Integer Registers;
///      SPEC-SPARC-V9 §The Windowed Integer Registers.
fn phys_index<B: Backend>(b: &mut B, reg: u8) -> B::V<W32> {
    if reg < 8 {
        return b.konst::<W32>(u32::from(reg));
    }
    let nw = nwindows(b);
    let cwp: B::V<W64> = b.get(cwp_ref());
    let off = b.konst::<W64>(u64::from(reg) - 8);
    let sixteen = b.konst::<W64>(16);
    let base = if b.param::<super::super::Word64Param>() {
        let nwv = b.konst::<W64>(nw);
        let rem = b.urem::<W64>(cwp, nwv);
        let rev = b.sub::<W64>(nwv, rem);
        let rev = b.urem::<W64>(rev, nwv);
        b.mul::<W64>(rev, sixteen)
    } else {
        b.mul::<W64>(cwp, sixteen)
    };
    let sum = b.add::<W64>(base, off);
    let span = b.konst::<W64>(nw * 16);
    let wrapped = b.urem::<W64>(sum, span);
    let eight = b.konst::<W64>(8);
    let phys = b.add::<W64>(eight, wrapped);
    b.trunc::<W64, W32>(phys)
}

/// 整数レジスタの読み出し。
pub(super) fn read<B: Backend>(b: &mut B, r: Gpr) -> B::V<W64> {
    if r.is_zero() {
        b.konst::<W64>(0)
    } else {
        let idx = phys_index(b, r.0);
        b.get_indexed(reg_array(), idx)
    }
}

/// 整数レジスタの書き込み。`g0` への書き込みは捨てる。
pub(super) fn write<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W64>) {
    if !rd.is_zero() {
        let idx = phys_index(b, rd.0);
        b.set_indexed(reg_array(), idx, v);
    }
}

/// 演算結果をモデルの語幅に包む。V7/V8 は 32 ビット、V9 は 64 ビット。
/// Ref: SPEC-SPARC-V9 §Integer Register Usage.
pub(super) fn wmask<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    if b.param::<super::super::Word64Param>() {
        v
    } else {
        let lo = b.konst::<W64>(0xffff_ffff);
        b.and::<W64>(v, lo)
    }
}

/// 符号付き 32 ビット演算の結果を rd の値に包む。V7/V8 では下位
/// 32 ビット、V9 では符号拡張して 64 ビットの rd に書く。
/// 符号なし 32 ビット結果は `zmask`、全幅演算は `wmask` を使う。
/// Ref: SPEC-SPARC-V9 §Integer Register Usage.
pub(super) fn emask<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    if b.param::<super::super::Word64Param>() {
        let lo = b.trunc::<W64, W32>(v);
        b.sext::<W32, W64>(lo)
    } else {
        wmask(b, v)
    }
}

/// 符号なし 32 ビット演算の結果を rd の値に包む。V7/V8 では下位
/// 32 ビット、V9 ではゼロ拡張して 64 ビットの rd に書く。
/// Ref: SPEC-SPARC-V9 §Integer Register Usage.
pub(super) fn zmask<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    if b.param::<super::super::Word64Param>() {
        let lo = b.trunc::<W64, W32>(v);
        b.zext::<W32, W64>(lo)
    } else {
        wmask(b, v)
    }
}

/// CWP を `delta` 進め、ウィンドウ枚数で折り返す。
pub(super) fn step_cwp<B: Backend>(b: &mut B, delta: u64) {
    let nw = nwindows(b);
    let cwp = b.get(cwp_ref());
    let d = b.konst::<W64>(delta);
    let sum = b.add::<W64>(cwp, d);
    let span = b.konst::<W64>(nw);
    let next = b.urem::<W64>(sum, span);
    b.set(cwp_ref(), next);
}

pub(super) fn const_w64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

/// simm13 の符号拡張。
pub(super) fn sext13(v: u64) -> i64 {
    sext(v, 13)
}

/// n ビット即値の符号拡張。
pub(super) fn sext(v: u64, bits: u32) -> i64 {
    ((v as i64) << (64 - bits)) >> (64 - bits)
}

pub(super) const DATA_READ: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};

pub(super) const DATA_WRITE: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataWrite,
};

/// LDSTUB と SWAP の不可分アクセス。
pub(super) const ATOMIC_RW: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::AtomicRw,
};

/// 3 オペランド形の第 2 ソース。レジスタ（i=0）か即値（i=1）。
#[derive(Clone, Copy)]
pub enum Src2 {
    /// `rs2` レジスタを読む。
    Reg(Gpr),
    /// 符号拡張済みの即値。
    Imm(i64),
}

pub(super) fn src2<B: Backend>(b: &mut B, s: Src2) -> B::V<W64> {
    match s {
        Src2::Reg(r) => read(b, r),
        Src2::Imm(v) => const_w64(b, v as u64),
    }
}

pub(super) fn false_b<B: Backend>(b: &mut B) -> B::B {
    let z = b.konst::<W64>(0);
    b.cmp::<W64>(Cmp::Ne, z, z)
}

pub(super) fn inv_b<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let t = b.konst::<W64>(1);
    let f = b.konst::<W64>(0);
    let s = b.select::<W64>(c, f, t);
    let z = b.konst::<W64>(0);
    b.cmp::<W64>(Cmp::Ne, s, z)
}

/// ICC の指定ビットが立っているか。`n` は PSR ICC のビット番号
/// （N=23, Z=22, V=21, C=20）。V9 では %ccr.icc の対応ビット
/// （N=3, Z=2, V=1, C=0）を読む。
pub(super) fn icc_bit<B: Backend>(b: &mut B, n: u32) -> B::B {
    if b.param::<super::super::Word64Param>() {
        let ccr = b.get(ccr_ref());
        let m = b.konst::<W64>(1u64 << (n - 20));
        let masked = b.and::<W64>(ccr, m);
        let zero = b.konst::<W64>(0);
        return b.cmp::<W64>(Cmp::Ne, masked, zero);
    }
    let psr = b.get(psr_ref());
    let m = b.konst::<W32>(1u32 << n);
    let masked = b.and::<W32>(psr, m);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

/// ICC を更新する。N,Z は `res`（W32 の演算結果）から、V,C は引数の
/// 判定値から取る。V9 の XCC 更新は `set_cc` が併せて行う。
/// Ref: SPEC-SPARC-V8 (Version 8) §Processor Status Register.
fn set_icc<B: Backend>(b: &mut B, res: B::V<W32>, v: B::B, c: B::B) {
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let sh31 = b.konst::<W32>(31);
    let ns = b.shr_l::<W32>(res, sh31);
    let n = b.and::<W32>(ns, one);
    let isz = b.cmp::<W32>(Cmp::Eq, res, zero);
    let z = b.select::<W32>(isz, one, zero);
    let vv = b.select::<W32>(v, one, zero);
    let cv = b.select::<W32>(c, one, zero);
    let psr = b.get(psr_ref());
    let keep = b.konst::<W32>(0xFF0F_FFFF);
    let base = b.and::<W32>(psr, keep);
    let s23 = b.konst::<W32>(23);
    let s22 = b.konst::<W32>(22);
    let s21 = b.konst::<W32>(21);
    let s20 = b.konst::<W32>(20);
    let n23 = b.shl::<W32>(n, s23);
    let z22 = b.shl::<W32>(z, s22);
    let v21 = b.shl::<W32>(vv, s21);
    let c20 = b.shl::<W32>(cv, s20);
    let a = b.or::<W32>(n23, z22);
    let b2 = b.or::<W32>(v21, c20);
    let lo = b.or::<W32>(a, b2);
    let psr2 = b.or::<W32>(base, lo);
    b.set(psr_ref(), psr2);
}

/// cc 更新の共通処理。`res` は演算の全 64 ビット結果（rd に書く
/// 符号拡張後の値ではなく、拡張前の生の結果）。`v32`/`c32` は
/// 32 ビット演算の V/C、`v64`/`c64` は 64 ビット演算の V/C。
/// V7/V8 では PSR ICC に 32 ビット側を書く。V9 では %ccr の
/// ICC（下位 4 ビット、32 ビット演算の旗）と XCC（上位 4 ビット、
/// 64 ビット演算の旗）を両方更新する。
/// Ref: SPEC-SPARC-V9 §Condition Codes.
pub(super) fn set_cc<B: Backend>(
    b: &mut B,
    res: B::V<W64>,
    v32: B::B,
    c32: B::B,
    v64: B::B,
    c64: B::B,
) {
    if !b.param::<super::super::Word64Param>() {
        let res32 = b.trunc::<W64, W32>(res);
        set_icc(b, res32, v32, c32);
        return;
    }
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    // ICC の N,Z は下位 32 ビット、XCC の N,Z は全 64 ビットから。
    let r32 = b.trunc::<W64, W32>(res);
    let s31 = b.konst::<W32>(31);
    let ns = b.shr_l::<W32>(r32, s31);
    let one32 = b.konst::<W32>(1);
    let n32 = b.and::<W32>(ns, one32);
    let zero32 = b.konst::<W32>(0);
    let isz32 = b.cmp::<W32>(Cmp::Eq, r32, zero32);
    let z32 = b.select::<W32>(isz32, one32, zero32);
    let s63 = b.konst::<W64>(63);
    let ns64 = b.shr_l::<W64>(res, s63);
    let n64 = b.and::<W64>(ns64, one);
    let isz64 = b.cmp::<W64>(Cmp::Eq, res, zero);
    let z64 = b.select::<W64>(isz64, one, zero);
    let vv32 = b.select::<W64>(v32, one, zero);
    let cc32 = b.select::<W64>(c32, one, zero);
    let vv64 = b.select::<W64>(v64, one, zero);
    let cc64 = b.select::<W64>(c64, one, zero);
    let n32e = b.zext::<W32, W64>(n32);
    let z32e = b.zext::<W32, W64>(z32);
    // n64<<7 | z64<<6 | v64<<5 | c64<<4 | n32<<3 | z32<<2 | v32<<1 | c32
    let ccr = b.konst::<W64>(0);
    let or1 = |bb: &mut B, a: B::V<W64>, x: B::V<W64>, s: u64| -> B::V<W64> {
        let sh = bb.konst::<W64>(s);
        let t = bb.shl::<W64>(x, sh);
        bb.or::<W64>(a, t)
    };
    let a = or1(b, ccr, n64, 7);
    let a = or1(b, a, z64, 6);
    let a = or1(b, a, vv64, 5);
    let a = or1(b, a, cc64, 4);
    let a = or1(b, a, n32e, 3);
    let a = or1(b, a, z32e, 2);
    let a = or1(b, a, vv32, 1);
    let a = b.or::<W64>(a, cc32);
    b.set(ccr_ref(), a);
}

/// V9 の PSTATE.AM（TSTATE ビット 11）が立っていればアドレスの
/// 上位 32 ビットを落とす。命令・データのどちらの仮想アドレスにも
/// 効く。V7/V8 では 32 ビットアドレスなので変化なし。
/// Ref: SPEC-SPARC-V9 §PSTATE.
pub(super) fn amask<B: Backend>(b: &mut B, addr: B::V<W64>) -> B::V<W64> {
    if !b.param::<super::super::Word64Param>() {
        return addr;
    }
    let ts = b.get(tstate_ref());
    let sh = b.konst::<W64>(11);
    let s = b.shr_l::<W64>(ts, sh);
    let one = b.konst::<W64>(1);
    let am = b.and::<W64>(s, one);
    // am==1 なら 0xffffffff、0 なら全ビットのマスクをかける。
    let lo = b.konst::<W64>(0xffff_ffff);
    let amm1 = b.sub::<W64>(am, one);
    let m = b.or::<W64>(lo, amm1);
    b.and::<W64>(addr, m)
}
