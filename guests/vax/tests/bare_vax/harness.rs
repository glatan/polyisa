// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX 結合テスト用の共通ハーネスと補助関数群である（環境初期化・命令配置・条件コード取得）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_vax::*;
use polyisa_mem::{Access, PAGE_SIZE, Perms, VirtAddr};

/// 1 バイトオペコード語のデコード。
pub(crate) fn dec1(b: u8) -> Option<Insn> {
    decode(u128::from(b), 8)
}

/// 2 バイトオペコード語（接頭 + 次のバイト。語はフェッチ順に
/// 下位ビットから詰める）のデコード。
pub(crate) fn dec2(prefix: u8, op2: u8) -> Option<Insn> {
    decode(u128::from(prefix) | u128::from(op2) << 8, 16)
}

pub(crate) const BASE: u64 = 0x1_0000;

/// トラップを捌かないハンドラ。
pub(crate) struct NoSys;

impl TrapHandler for NoSys {
    fn handle_trap(&mut self, _env: &mut BareEnv, _code: u32) -> TrapOutcome {
        TrapOutcome::Unimplemented
    }
}

/// 読み書き実行可能なページを BASE に `pages` 枚写像した環境。
/// PSL はユーザーモード相当、SP は妥当な値を入れる。
pub(crate) fn run_env(pages: u64) -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<CpuState>());
    env.backend
        .mem
        .map(VirtAddr(BASE), pages, Perms(Perms::RW.0 | Perms::X.0))
        .unwrap();
    env.backend.addr_mask = 0xFFFF_FFFF;
    sem::psl_put(&mut env.backend, psl::USER);
    sem::r_set(&mut env.backend, reg::SP as u8, 0x7fff_0000);
    env
}

pub(crate) fn put(env: &mut BareEnv, addr: u64, bytes: &[u8]) {
    env.backend.mem.write(VirtAddr(addr), bytes).unwrap();
}

pub(crate) fn step(env: &mut BareEnv) -> Result<(), Outcome> {
    run::step(env, &mut NoSys, DEFAULT_FEATS)
}

pub(crate) fn r(env: &BareEnv, i: u8) -> u32 {
    sem::r_get(&env.backend, i)
}

pub(crate) fn mem32(env: &BareEnv, a: u64) -> u32 {
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(VirtAddr(a), &mut b, Access::DATA_LE)
        .unwrap();
    u32::from_le_bytes(b)
}

/// 条件コードを (N,Z,V,C) で取り出す。
pub(crate) fn cc(env: &BareEnv) -> (bool, bool, bool, bool) {
    let p = sem::psl_get(&env.backend);
    (
        p & (1 << psl::N) != 0,
        p & (1 << psl::Z) != 0,
        p & (1 << psl::V) != 0,
        p & (1 << psl::C) != 0,
    )
}

/// 1 命令を BASE に置いて 1 ステップ実行した環境を返す。
pub(crate) fn exec1(bytes: &[u8]) -> BareEnv {
    let mut env = run_env(1);
    put(&mut env, BASE, bytes);
    env.pc = BASE;
    step(&mut env).unwrap();
    env
}

/// スタックが使える環境（0x7fff_0000 の 1 ページを張る）。
pub(crate) fn run_env_stack() -> BareEnv {
    let mut env = run_env(1);
    env.backend
        .mem
        .map(
            VirtAddr(0x7fff_0000 - PAGE_SIZE),
            1,
            Perms(Perms::RW.0 | Perms::X.0),
        )
        .unwrap();
    env
}

/// @#addr の絶対アドレス指定子のバイト列。
pub(crate) fn abs(addr: u64, out: &mut Vec<u8>) {
    out.push(0x9f);
    out.extend_from_slice(&(addr as u32).to_le_bytes());
}

/// データ領域の先頭（8 バイト整列済み）。
pub(crate) const DATA: u64 = BASE + 0x800;

/// trap/fault コードを集めるハンドラ（処置済みとして続行）。
pub(crate) struct Rec(pub(crate) Vec<u32>);

impl TrapHandler for Rec {
    fn handle_trap(&mut self, _env: &mut BareEnv, code: u32) -> TrapOutcome {
        self.0.push(code);
        TrapOutcome::Handled
    }
}
