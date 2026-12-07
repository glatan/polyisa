// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 結合テスト用の共通ハーネスと補助関数群である（環境初期化・バンドル配置・メモリ操作・状態参照）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_ia64::bundle::{self, Unit};
use polyisa_guest_ia64::{CpuState, FEAT_ITANIUM, FEAT_ITANIUM2, Insn, disasm_word_ex, run, sem};
use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};
use polyisa_sem::{Backend as _, StateRef, W64};

pub(crate) fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

pub(crate) const CPU: u128 = FEAT_ITANIUM | FEAT_ITANIUM2;

/// テンプレート値・ストップビット・3 スロットから 128 ビット
/// バンドル語を組み立てる。slot0=bits[45:5]、slot1=bits[86:46]、
/// slot2=bits[127:87]。
pub(crate) fn mk_bundle(templ: u8, stop: bool, s0: u64, s1: u64, s2: u64) -> u128 {
    (s2 as u128) << 87
        | (s1 as u128) << 46
        | (s0 as u128) << 5
        | (templ as u128) << 1
        | stop as u128
}

pub(crate) const BASE: u64 = 0x1_0000;

/// トラップを捌かないハンドラ。`handled` 記録つきの別型を下で使う。
struct NoSys;

impl TrapHandler for NoSys {
    fn handle_trap(&mut self, _env: &mut BareEnv, _code: u32) -> TrapOutcome {
        TrapOutcome::Unimplemented
    }
}

/// 実行・読み書き可能なページを BASE に写像した環境。
pub(crate) fn run_env() -> BareEnv {
    let mut env = env();
    env.backend
        .mem
        .map(VirtAddr(BASE), 1, Perms(Perms::RW.0 | Perms::X.0))
        .unwrap();
    env
}

pub(crate) fn put_bundle(env: &mut BareEnv, addr: u64, b: u128) {
    env.backend
        .mem
        .write(VirtAddr(addr), &b.to_le_bytes())
        .unwrap();
}

pub(crate) fn step(env: &mut BareEnv) -> Result<(), Outcome> {
    run::step(env, &mut NoSys, CPU)
}

/// exec を 1 命令呼び、Ok の真偽を返す。
pub(crate) fn x(env: &mut BareEnv, insn: Insn, w: u128) -> bool {
    sem::exec(&mut env.backend, insn, w, 0x1000).unwrap()
}

/// exec の失敗（Trap の code）。
pub(crate) fn xerr(env: &mut BareEnv, insn: Insn, w: u128) -> u64 {
    match sem::exec(&mut env.backend, insn, w, 0x1000).unwrap_err() {
        InterpExit::Exception(e) => e.code,
        e => panic!("trap 以外の退出: {e:?}"),
    }
}

pub(crate) fn gr(env: &BareEnv, i: u32) -> u64 {
    sem::gr_get(&env.backend, i)
}

pub(crate) fn nat(env: &BareEnv, i: u32) -> bool {
    sem::nat_get(&env.backend, i)
}

pub(crate) fn p(env: &BareEnv, i: u32) -> bool {
    sem::pred(&env.backend, i)
}

pub(crate) fn set_gr(env: &mut BareEnv, i: u32, v: u64) {
    sem::gr_set(&mut env.backend, i, v);
}

/// 16 ビット要素 4 個を束ねる。
pub(crate) fn p16(e0: u64, e1: u64, e2: u64, e3: u64) -> u64 {
    e0 | e1 << 16 | e2 << 32 | e3 << 48
}

pub(crate) const MEM: u64 = 0x2_0000;

pub(crate) const DRD: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};
pub(crate) const DWR: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::DataWrite,
};

pub(crate) fn wmem(env: &mut BareEnv, addr: u64, v: u64, sz: usize) {
    env.backend
        .mem
        .write_value(VirtAddr(addr), v, sz, DWR)
        .expect("wmem");
}

pub(crate) fn rmem(env: &BareEnv, addr: u64, sz: usize) -> u64 {
    env.mem().read_value(VirtAddr(addr), sz, DRD).expect("rmem")
}

/// `sem::exec` の薄い包み（qb=0、p0=1 が既定で効く）。
pub(crate) fn ia6x(env: &mut BareEnv, insn: Insn, w: u128) -> bool {
    sem::exec(&mut env.backend, insn, w, 0).expect("exec")
}

pub(crate) fn env2() -> BareEnv {
    env()
}

pub(crate) const PFS_OFF: usize = core::mem::offset_of!(CpuState, pfs);
pub(crate) const GB_OFF: usize = core::mem::offset_of!(CpuState, gr_base);
pub(crate) const CFM_OFF: usize = core::mem::offset_of!(CpuState, cfm);

pub(crate) fn sref(off: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(off)
}

pub(crate) fn arv(env: &mut BareEnv, off: usize) -> u64 {
    env.backend.get(sref(off))
}

pub(crate) fn set_arv(env: &mut BareEnv, off: usize, v: u64) {
    env.backend.set(sref(off), v);
}

/// CFM の [lo, lo+w) フィールド。
pub(crate) fn cff(env: &mut BareEnv, lo: u32, w: u32) -> u64 {
    (arv(env, CFM_OFF) >> lo) & ((1u64 << w) - 1)
}

/// スロット文脈で encode→decode→再符号化の往復を確かめ、
/// 逆アセンブルが指定のニーモニックで始まることを確認する。
pub(crate) fn slot_roundtrip(unit: Unit, enc: Option<u128>, want_insn: Insn, want: &str) -> u128 {
    let word = enc.expect("encode");
    let insn = bundle::decode_slot(unit, word, CPU).expect("decode");
    assert_eq!(insn, want_insn);
    assert!(bundle::fits_slot(bundle::insn_unit(insn), unit));
    let text = disasm_word_ex(
        word,
        bundle::slot_len(unit),
        true,
        CPU | bundle::slot_feats(unit),
    )
    .expect("disasm");
    assert!(text.contains(want), "{want} を含まない: {text}");
    word
}
