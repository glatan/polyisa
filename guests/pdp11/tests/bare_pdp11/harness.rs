// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 結合テスト用の共通ハーネスと補助関数群である（環境初期化・命令組立て・メモリ操作）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_pdp11::specifier::*;
use polyisa_guest_pdp11::*;
use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};
use polyisa_sem::{Backend, StateRef, W16};

/// 16 ビット命令語のデコード（既定モデル）。
pub(crate) fn dec(w: u16) -> Option<Insn> {
    decode(u128::from(w), 16)
}

/// モデルの機能集合でのデコード。
pub(crate) fn dec_m(w: u16, model: &str) -> Option<Insn> {
    decode_model_ex(u128::from(w), 16, false, model_feats(model))
}

/// 命令語 + 拡張語の列への組立て（生成 `encode` の語に指定子を載せる）。
pub(crate) fn asm(insn: Insn, specs: &[Spec]) -> Vec<u16> {
    let base = encode(insn, &[]).expect("encodable") as u16;
    let (w, ext) = encode_insn(base, specs);
    let mut v = vec![w];
    v.extend(ext);
    v
}

/// 何も捌かないハンドラ — 全て実機の配送（vector 読み出し）に回る。
pub(crate) struct NoSys;

impl TrapHandler for NoSys {
    fn handle_trap(&mut self, _env: &mut BareEnv, _code: u32) -> TrapOutcome {
        TrapOutcome::Unimplemented
    }
}

/// スタックポインタの初期値（写像ページ内）。
pub(crate) const SP0: u16 = 0o41000;

/// ベクタ領域・語列・スタックを写像した裸実行環境。`base` に語列
/// （LE）を置き、`model` の挙動パラメータを流す。ページ 0 は
/// ベクタと語列の両方を兼ねる。
pub(crate) fn env_at(model: &str, base: u16, words: &[u16]) -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<CpuState>());
    env.backend.mem.map(VirtAddr(0), 1, Perms(0b111)).unwrap();
    env.backend
        .mem
        .map(VirtAddr(0o40000), 1, Perms::RW)
        .unwrap();
    let mut bytes = Vec::new();
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    env.backend
        .mem
        .write(VirtAddr(u64::from(base)), &bytes)
        .unwrap();
    install_params(&mut env.backend, &model_params(model));
    env.backend.addr_mask = 0xFFFF;
    env.pc = u64::from(base);
    sem::r_set(&mut env.backend, reg::SP as u8, SP0);
    env
}

/// `model` で 1 ステップ実行する。
pub(crate) fn step_m(env: &mut BareEnv, model: &str) -> Result<(), Outcome> {
    run::step(env, &mut NoSys, model_feats(model))
}

/// 語を LE で書く。
pub(crate) fn put16(env: &mut BareEnv, a: u16, v: u16) {
    env.backend
        .mem
        .write(VirtAddr(u64::from(a)), &v.to_le_bytes())
        .unwrap();
}

/// 語を LE で読む。
pub(crate) fn get16(env: &BareEnv, a: u16) -> u16 {
    let mut b = [0u8; 2];
    env.backend
        .mem
        .read(
            VirtAddr(u64::from(a)),
            &mut b,
            Access {
                endian: Endian::Le,
                align: Align::Unaligned,
                kind: AccessKind::DataRead,
            },
        )
        .unwrap();
    u16::from_le_bytes(b)
}

/// 条件コード（PSW<3:0> = NZVC、N=8 Z=4 V=2 C=1）。
pub(crate) fn nzvc(env: &BareEnv) -> u16 {
    sem::psw_get(&env.backend) & 0xf
}

/// FRD 形（reg<8:6> + 指定子）の組立て。`asm` は指定子だけを載せる
/// ので、語の reg フィールドはここで立てる（xor・jsr・EIS 形）。
pub(crate) fn asm_r(insn: Insn, n: u8, specs: &[Spec]) -> Vec<u16> {
    let mut v = asm(insn, specs);
    v[0] |= (u16::from(n) & 7) << 6;
    v
}

/// 状態面の語（ksp/ssp/usp/mmr などの退避先）を書く。
pub(crate) fn st_put(env: &mut BareEnv, off: usize, v: u16) {
    env.backend.set(StateRef::<W16>::from_offset(off), v);
}

/// 状態面の語を読む。
pub(crate) fn st_get(env: &mut BareEnv, off: usize) -> u16 {
    env.backend.get(StateRef::<W16>::from_offset(off))
}

pub(crate) const USP: usize = core::mem::offset_of!(CpuState, usp);
pub(crate) const MMR3: usize = core::mem::offset_of!(CpuState, mmr) + 6;

/// F 形式の 32 ビット値をフレームに書く（上位語が低アドレス —
/// PDP-11 の語順規則）。
pub(crate) fn putf(env: &mut BareEnv, a: u16, bits: u32) {
    put16(env, a, (bits >> 16) as u16);
    put16(env, a.wrapping_add(2), bits as u16);
}

/// F 形式を読む。
pub(crate) fn getf(env: &BareEnv, a: u16) -> u32 {
    u32::from(get16(env, a)) << 16 | u32::from(get16(env, a.wrapping_add(2)))
}
