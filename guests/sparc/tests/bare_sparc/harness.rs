// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC 裸実行テスト用の共通ハーネスと補助関数群である（CPU 状態・レジスタアクセス・デコード補助）。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_sparc::CpuState;
use polyisa_guest_sparc::sem::{self, Fpr, Gpr};
use polyisa_sem::Backend as _;

pub(crate) fn env() -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<CpuState>());
    env.map_rw(0x1_0000, 1).unwrap();
    env.map_rw(0x0, 1).unwrap();
    // 既定 nwindows=8 のユーザ初期状態（全ウィンドウ空き）。
    env.backend.set(sem::cansave_ref(), 7);
    env
}

pub(crate) fn g(env: &mut BareEnv, r: u8) -> u64 {
    env.backend.get(Gpr(r).state())
}

/// 単精度 %fN を書く。f 配列は倍精度スロット 32 個で、%fN は
/// スロット N>>1 の半分（偶数=上位、奇数=下位）。
pub(crate) fn fset_s(env: &mut BareEnv, n: u8, v: u64) {
    let old = env.backend.get(Fpr(n >> 1).state());
    let new = if n & 1 == 0 {
        (old & 0xffff_ffff) | (v << 32)
    } else {
        (old & 0xffff_ffff_0000_0000) | (v & 0xffff_ffff)
    };
    env.backend.set(Fpr(n >> 1).state(), new);
}

pub(crate) fn fget_s(env: &mut BareEnv, n: u8) -> u64 {
    let v = env.backend.get(Fpr(n >> 1).state());
    if n & 1 == 0 { v >> 32 } else { v & 0xffff_ffff }
}

/// 倍精度 %dN（偶数）= スロット N>>1 全体。
pub(crate) fn fset_d(env: &mut BareEnv, n: u8, v: u64) {
    env.backend.set(Fpr(n >> 1).state(), v);
}

pub(crate) fn fget_d(env: &mut BareEnv, n: u8) -> u64 {
    env.backend.get(Fpr(n >> 1).state())
}

pub(crate) fn psr(env: &mut BareEnv) -> u32 {
    env.backend.get(sem::psr_ref())
}

pub(crate) fn icc(env: &mut BareEnv) -> u32 {
    (psr(env) >> 20) & 0xf
}

pub(crate) fn yv(env: &mut BareEnv) -> u64 {
    env.backend.get(sem::y_ref())
}

// ---- V9 追加分（SP9）。word64 パラメータと v9 feature の組を使う。 ----

pub(crate) const V9_FEATS: u128 =
    polyisa_guest_sparc::FEAT_V7 | polyisa_guest_sparc::FEAT_V8 | polyisa_guest_sparc::FEAT_V9;

pub(crate) fn dec_v9(word: u32) -> polyisa_guest_sparc::Insn {
    polyisa_guest_sparc::decode_model_ex(u128::from(word), 32, true, V9_FEATS).unwrap()
}

// ---- SP10: FPU ----

pub(crate) fn dec_v8(word: u32) -> polyisa_guest_sparc::Insn {
    polyisa_guest_sparc::decode_model_ex(
        u128::from(word),
        32,
        false,
        polyisa_guest_sparc::FEAT_V7 | polyisa_guest_sparc::FEAT_V8,
    )
    .unwrap()
}

pub(crate) fn fp_env() -> BareEnv {
    let mut env = env();
    // PSR.EF（bit12）を立てて FPU を有効にする。
    env.backend.set(sem::psr_ref(), 1 << 12);
    env
}

pub(crate) fn v9_fp_env() -> BareEnv {
    let mut env = env();
    env.backend.set_param::<polyisa_guest_sparc::Word64Param>(1);
    env.backend.set(sem::tstate_ref(), 1 << 12); // PSTATE.PEF
    env.backend.set(sem::fprs_ref(), 0b100); // FPRS.FEF
    env
}

// ---- SP11: ユーザ ASI・VIS ----

pub(crate) const VIS_FEATS: u128 = V9_FEATS | polyisa_guest_sparc::FEAT_VIS;

pub(crate) const VIS2_FEATS: u128 = VIS_FEATS | polyisa_guest_sparc::FEAT_VIS2;

pub(crate) fn dec_vis(word: u32) -> polyisa_guest_sparc::Insn {
    polyisa_guest_sparc::decode_model_ex(u128::from(word), 32, true, VIS_FEATS).unwrap()
}

pub(crate) fn dec_vis2(word: u32) -> polyisa_guest_sparc::Insn {
    polyisa_guest_sparc::decode_model_ex(u128::from(word), 32, true, VIS2_FEATS).unwrap()
}
