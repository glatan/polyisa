// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ソフトウェア浮動小数点。ホストの FPU を使わず、整数演算で実装する。
//!
//! 出典は SPEC-IEEE754 の版 2019 である。数値・丸め規則の事実のみを自前の表現で使う。
//! 条文・図表の複製はしない。丸めは Rm で選び（動的丸めは呼び出し側が解決する）、
//! 例外フラグは戻り値で返す。蓄積は呼び出し側（バックエンド）が行う。
//!
//! 形式はビット幅で汎化する。`F32` は `Binary<8, 23>`、`F64` は `Binary<11, 52>` である。
// Ref: SPEC-IEEE754 (2019).

#![forbid(unsafe_code)]

/// 例外フラグのビット。RISC-V の fflags と同じ配置である。
pub const FP_NX: u8 = 1;
/// アンダーフロー。
pub const FP_UF: u8 = 2;
/// オーバーフロー。
pub const FP_OF: u8 = 4;
/// 0 除算。
pub const FP_DZ: u8 = 8;
/// 不正演算。
pub const FP_NV: u8 = 16;

/// 丸めモード。RISC-V の rm フィールドと同じ値である。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rm {
    /// 最近接偶数（000）。
    Rne = 0,
    /// 0 方向への丸め（001）。
    Rtz = 1,
    /// 負無限大方向への丸め（010）。
    Rdn = 2,
    /// 正無限大方向への丸め（011）。
    Rup = 3,
    /// 絶対値最大方向への丸め（100）。
    Rmm = 4,
}

impl Rm {
    /// rm フィールド値から作る。未定義値は最近接偶数に倒す。
    #[must_use]
    pub const fn from_bits(v: u8) -> Self {
        match v & 7 {
            1 => Self::Rtz,
            2 => Self::Rdn,
            3 => Self::Rup,
            4 => Self::Rmm,
            _ => Self::Rne,
        }
    }
}

/// 指数 E ビット、仮数 M ビットの二進浮動小数点。符号 1 ビットを含め `1 + E + M <= 64` とする。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Binary<const E: u32, const M: u32> {
    bits: u64,
}

/// 16 ビット形式（binary16・half）。
pub type F16 = Binary<5, 10>;
/// 32 ビット形式。
pub type F32 = Binary<8, 23>;

/// 8 ビット形式（FP8）。E4M3 は OCP FP8 の E4M3、E5M2 は E5M2。
/// AVX10.2/ACE が使う。
///
/// `Binary<E, M>` の機械は IEEE754 の配置（最上段指数 = Inf/NaN）で
/// 組み立てるため、E4M3 と E2M1 の最上段指数行だけは規格とずれる。
/// OCP の実情は:
///
/// - E4M3: exp=15 は有限値の続き（256 〜 448）。0x7F/0xFF だけが
///   NaN で、Inf は存在しない。
/// - E2M1: 特殊値を持たない。0x6 = 4.0、0x7 = 6.0 が最大の有限値。
/// - E5M2 は IEEE の配置と一致するので汎用機械で正しい。
///
/// このため E4M3・E2M1 への変換は専用経路（`to_e4m3`/`to_e2m1` と
/// 各 `to_f32`）を用意し、上位行を OCP の意味で扱う。`is_inf` や
/// `canonical_nan` など IEEE を仮定する補助関数は上位行に対して
/// 当てはまらない点に注意（Ref: SPEC-X86-AVX10-2）。
pub type E4M3 = Binary<4, 3>;

/// 8 ビット形式（E5M2）。IEEE の配置と一致する。
pub type E5M2 = Binary<5, 2>;

/// 4 ビット形式（E2M1、FP4。AVX10.2/ACE が使う）。特殊値なし。
pub type E2M1 = Binary<2, 1>;

/// 16 ビット形式（bfloat16。AVX10.2/AVX512_BF16/AMX が使う）。
/// IEEE の配置と一致するので汎用機械で正しい。
pub type BF16 = Binary<8, 7>;
/// 64 ビット形式。
pub type F64 = Binary<11, 52>;

/// DEC の F/D/G/H 形式（VAX・PDP-11・Alpha）。
pub mod decfp;
/// IA-64 の 82 ビット浮動小数点レジスタファイル形式。
pub mod ia64ext;
/// IBM の十六進浮動小数点（S/360 系 HFP）。
pub mod ibmhex;
/// Motorola 68881/68882 の拡張精度形式。
pub mod m68kext;

mod arith;
mod bigint;
mod convert;
mod round;

#[cfg(test)]
mod tests;
