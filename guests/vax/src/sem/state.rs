// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX の SCB 定数・レジスタ/PSL 参照・条件コード・部分実行状態管理である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend as _, StateRef, W16, W32};

use crate::{CpuState, PART_INSN_NONE, PartialInsn, psl, reg, specifier::Width};

use super::operand::{mask_w, trap};

/// VAX の例外・トラップを OS パーソナリティへ渡すときのコード。
/// SCB（システム制御ブロック）のベクタオフセットをそのまま使う。
// Ref: SPEC-VAX-ARM（SCB の章）.
pub mod scb {
    /// 予約命令・特権命令 fault。
    pub const PRIV_INSN: u32 = 0x10;
    /// 予約オペランド fault。
    pub const RESERVED_OPERAND: u32 = 0x18;
    /// 予約アドレッシングモード fault。
    pub const RESERVED_MODE: u32 = 0x1c;
    /// アクセス制御違反 fault。
    pub const ACV: u32 = 0x20;
    /// 変換不能 fault。
    pub const TNV: u32 = 0x24;
    /// ブレークポイント trap。
    pub const BPT: u32 = 0x2c;
    /// 算術 trap。
    pub const ARITHMETIC: u32 = 0x34;
    /// change mode to kernel trap。
    pub const CHMK: u32 = 0x40;
    /// change mode to executive trap。
    pub const CHME: u32 = 0x44;
    /// change mode to supervisor trap。
    pub const CHMS: u32 = 0x48;
    /// change mode to user trap。
    pub const CHMU: u32 = 0x4c;
    /// サブセット命令の補完要求: 開始（FPD=0）。
    pub const EMUL_START: u32 = 0xc8;
    /// サブセット命令の補完要求: 継続（FPD=1）。
    pub const EMUL_CONT: u32 = 0xcc;
    /// 算術 trap の型パラメータ。実機はこの値をカーネルスタック
    /// へ積んでから SCB 0x34 へ分岐する。`handle_trap` に渡る
    /// コードは `arith` で SCB ベクタに畳んだ形を使う。
    // Ref: SPEC-VAX-ARM（算術例外の章）.
    pub mod at {
        /// 整数オーバーフロー。
        pub const INT_OVERFLOW: u32 = 1;
        /// 整数ゼロ除算。
        pub const INT_DIV_ZERO: u32 = 2;
        /// 浮動オーバーフロー。
        pub const FLT_OVERFLOW: u32 = 3;
        /// 浮動・十進のゼロ除算。
        pub const FLT_DIV_ZERO: u32 = 4;
        /// 浮動アンダーフロー。
        pub const FLT_UNDERFLOW: u32 = 5;
        /// 十進オーバーフロー。
        pub const DEC_OVERFLOW: u32 = 6;
        /// 添字の範囲違反。
        pub const SUBSCRIPT: u32 = 7;
        /// 浮動オーバーフロー fault。直接実行する浮動命令は
        /// （trap 型 3 の代わりに）この型で届く — trap 型は
        /// 補完 macrocode など命令が完結してから届ける経路の型。
        pub const FLT_OVERFLOW_F: u32 = 8;
        /// 浮動ゼロ除算 fault。
        pub const FLT_DIV_ZERO_F: u32 = 9;
        /// 浮動アンダーフロー fault。
        pub const FLT_UNDERFLOW_F: u32 = 10;
    }
    /// 算術 trap の配送コード: `SCB ベクタ | 型パラメータ<<16`。
    /// 型は実機ではベクタとは別にスタックへ積まれるパラメータ —
    /// コードへの畳み込みはこのモデルの決定的な表現。
    #[must_use]
    pub const fn arith(ty: u32) -> u32 {
        ARITHMETIC | (ty << 16)
    }
}

/// データの読み出し・書き込みのアクセス属性。VAX は整列を要求
/// しない（オペランドは任意のバイト境界）ので Unaligned。
pub(super) const DRD: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};
pub(super) const DWR: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

pub(super) fn get32(b: &InterpBackend, r: StateRef<W32>) -> u32 {
    let off = r.offset();
    u32::from_le_bytes(b.state[off..off + 4].try_into().expect("w32"))
}

pub(super) fn set32(b: &mut InterpBackend, r: StateRef<W32>, v: u32) {
    let off = r.offset();
    b.state[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// 汎用レジスタ r_i の状態面。
#[must_use]
pub fn r_ref(i: u8) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, r) + usize::from(i) * 4)
}

/// 汎用レジスタ r_i の値。
#[must_use]
pub fn r_get(b: &InterpBackend, i: u8) -> u32 {
    get32(b, r_ref(i))
}

/// 汎用レジスタ r_i への代入。
pub fn r_set(b: &mut InterpBackend, i: u8, v: u32) {
    set32(b, r_ref(i), v);
}

/// PSL の状態面。
#[must_use]
pub fn psl_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, psl))
}

/// PSL の値。
#[must_use]
pub fn psl_get(b: &InterpBackend) -> u32 {
    get32(b, psl_ref())
}

/// PSL への代入。
pub fn psl_put(b: &mut InterpBackend, v: u32) {
    set32(b, psl_ref(), v);
}

/// PSL の 1 ビットを読む。
#[must_use]
pub fn psl_flag(b: &InterpBackend, bit: u32) -> bool {
    psl_get(b) & (1 << bit) != 0
}

/// PSL の 1 ビットを書く。
pub(crate) fn psl_flag_set(b: &mut InterpBackend, bit: u32, v: bool) {
    let p = psl_get(b);
    psl_put(b, if v { p | 1 << bit } else { p & !(1 << bit) });
}

/// 現在のアクセスモード（PSL<CUR_MOD>。0=kernel, 3=user）。
#[must_use]
pub fn cur_mod(b: &InterpBackend) -> u32 {
    psl_get(b) >> psl::CUR_MOD & psl::MOD_MASK
}

/// PSL<FPD>（中断可能命令の部分実行の標識）。
#[must_use]
pub fn fpd(b: &InterpBackend) -> bool {
    psl_flag(b, psl::FPD)
}

/// 条件コード N/Z/V を書く（C は保存。mov・mcom・mova 系の規則）。
pub(crate) fn cc_nzv(b: &mut InterpBackend, n: bool, z: bool, v: bool) {
    psl_flag_set(b, psl::N, n);
    psl_flag_set(b, psl::Z, z);
    psl_flag_set(b, psl::V, v);
}

/// 幅 `w` の結果値 `v` で mov 系の条件コードを立てる
/// （N=符号・Z=零・V=0・C 保存）。
pub(super) fn cc_mov(b: &mut InterpBackend, v: u128, w: Width) {
    let bits = w.bytes() * 8;
    cc_nzv(b, (v >> (bits - 1)) & 1 == 1, v & mask_w(w) == 0, false);
}

/// N/Z/V/C をまとめて書く（演算系。VAX は全演算で C も更新する）。
pub(crate) fn cc_nzvc(b: &mut InterpBackend, n: bool, z: bool, v: bool, c: bool) {
    cc_nzv(b, n, z, v);
    psl_flag_set(b, psl::C, c);
}

/// `w` 幅の値を符号つき整数として解釈する。
pub(super) fn sext_w(v: u128, w: Width) -> i128 {
    let bits = w.bytes() * 8;
    (((v & mask_w(w)) << (128 - bits)) as i128) >> (128 - bits)
}

/// 符号つき整数 `v` が `w` 幅に表せるか（縮小・オーバーフロー検査）。
pub(super) fn fits_s(v: i128, w: Width) -> bool {
    let bits = w.bytes() * 8;
    v >= -(1i128 << (bits - 1)) && v < (1i128 << (bits - 1))
}

/// `w` 幅の演算結果 `r` と V/C で条件コードを立てる
/// （N=結果の符号・Z=零）。
pub(super) fn cc_arith(b: &mut InterpBackend, r: u128, v: bool, c: bool, w: Width) {
    cc_nzvc(b, sext_w(r, w) < 0, r & mask_w(w) == 0, v, c);
}

/// 整数オーバーフロー時の算術 trap。結果の書き戻しと条件コードの
/// 更新のあとに呼ぶ: V=1 で PSL<IV>=1 なら trap（復帰先は次の
/// 命令 —— run 側で env.pc が命令終端に進む）。
// Ref: SPEC-VAX-ARM（整数オーバーフローと IV の章）.
pub(crate) fn iv_trap(b: &InterpBackend) -> Result<(), InterpExit> {
    if psl_flag(b, psl::V) && psl_flag(b, psl::IV) {
        return Err(trap(scb::arith(scb::at::INT_OVERFLOW)));
    }
    Ok(())
}

/// 加算 `a + s + cin` の `w` 幅結果と (V=符号付きあふれ,
/// C=最上位からの桁出し)。
pub(super) fn add_op(a: u128, s: u128, cin: u128, w: Width) -> (u128, bool, bool) {
    let m = mask_w(w);
    let u = (a & m) + (s & m) + cin;
    let sr = sext_w(a, w) + sext_w(s, w) + cin as i128;
    (u & m, !fits_s(sr, w), u > m)
}

/// 減算 `a - s - bin` の `w` 幅結果と (V=符号付きあふれ,
/// C=借り = 符号なし減算が負になった)。
pub(super) fn sub_op(a: u128, s: u128, bin: u128, w: Width) -> (u128, bool, bool) {
    let m = mask_w(w);
    let ua = a & m;
    let us = s & m;
    // us + bin > ua と同値（bin は 0/1。加算の桁上げを避ける）。
    let borrow = us > ua || (bin != 0 && us == ua);
    let sr = sext_w(ua, w) - sext_w(us, w) - bin as i128;
    (sr as u128 & m, !fits_s(sr, w), borrow)
}

/// `w` 幅のゼロ除算検査つき商（0 方向へ切り詰め）。除数 0 は
/// 整数ゼロ除算 trap（IV とは無関係に必ず発生する）。
pub(super) fn div_op(divd: i128, divr: i128, w: Width) -> Result<(i128, bool), InterpExit> {
    if divr == 0 {
        return Err(trap(scb::arith(scb::at::INT_DIV_ZERO)));
    }
    // i128 の除算は 0 方向切り詰めで VAX の商と同じ。divd は
    // quadword までなので i128::MIN/-1 のあふれは起きない。
    let q = divd / divr;
    Ok((q, !fits_s(q, w)))
}

// ---- 中断可能命令の途中状態 ----

fn partial_insn_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(
        core::mem::offset_of!(CpuState, partial) + core::mem::offset_of!(PartialInsn, insn),
    )
}

fn partial_work_ref(i: usize) -> StateRef<W32> {
    StateRef::<W32>::from_offset(
        core::mem::offset_of!(CpuState, partial) + core::mem::offset_of!(PartialInsn, work) + i * 4,
    )
}

/// `partial.insn` の生値（部分実行中の命令のオペコード語。
/// `PART_INSN_NONE` は部分実行なし）。
#[must_use]
pub fn partial_insn(b: &InterpBackend) -> u16 {
    let off = partial_insn_ref().offset();
    u16::from_le_bytes(b.state[off..off + 2].try_into().expect("w16"))
}

/// `partial.work[i]` の値（テスト・診断用）。
#[must_use]
pub fn partial_work(b: &InterpBackend, i: usize) -> u32 {
    get32(b, partial_work_ref(i))
}

/// 部分実行の標識を消す。命令の完結時と、部分実行を持たない
/// 命令の開始時に呼ぶ。
pub fn partial_done(b: &mut InterpBackend) {
    psl_flag_set(b, psl::FPD, false);
    b.set(partial_insn_ref(), PART_INSN_NONE);
    for i in 0..4 {
        b.set(partial_work_ref(i), 0u32);
    }
}

/// 反復 1 回ぶんの進行を残して命令を中断する。PSL<FPD>=1、
/// `partial` にオペコード語と作業語を記録し、PC を命令先頭
/// `pc0` に戻す（次のステップが同じ命令へ再入する）。建築上の
/// 退避先（r0-r5 等）への進行の格納は各命令の意味論が行う。
// Ref: SPEC-VAX-ARM（例外と中断可能命令の章）.
pub fn partial_save(b: &mut InterpBackend, opc: u16, work: [u32; 4], pc0: u32) {
    psl_flag_set(b, psl::FPD, true);
    b.set(partial_insn_ref(), opc);
    for (i, &v) in work.iter().enumerate() {
        b.set(partial_work_ref(i), v);
    }
    r_set(b, reg::PC as u8, pc0);
}

/// FPD=1 での再入: 部分実行が自命令（同じオペコード語）のもの
/// なら退避した作業語を返す。命令本体はこれで途中から続くかを
/// 決める。自命令でない・FPD=0 なら None（新しい開始）。
#[must_use]
pub fn partial_resume(b: &mut InterpBackend, opc: u16) -> Option<[u32; 4]> {
    if !fpd(b) || partial_insn(b) != opc {
        return None;
    }
    Some(core::array::from_fn(|i| b.get(partial_work_ref(i))))
}
