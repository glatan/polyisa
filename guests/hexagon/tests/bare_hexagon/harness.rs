// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon 結合テスト用の共通ハーネスと補助関数群である（環境初期化・パケット配置・メモリ操作・トラップ記録）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_hexagon::{CpuState, run};
use polyisa_mem::{Access, AccessKind, Align, Endian, Perms, VirtAddr};

pub(crate) fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

/// Parse 桁を任意値に置き換えた語を作る。
pub(crate) fn with_pp(word: u32, pp: u32) -> u32 {
    (word & !0xc000) | ((pp & 3) << 14)
}

pub(crate) const NOP: u32 = 0x7f00_0000; // nop（pp は with_pp で付ける）

pub(crate) const JUMP: u32 = 0x5800_0004; // jump #8

pub(crate) const BASE: u64 = 0x1_0000;

/// トラップを捌かないハンドラ。
pub(crate) struct NoSys;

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

/// 命令語列を書き込む。
pub(crate) fn put(env: &mut BareEnv, addr: u64, words: &[u32]) {
    let mut b = Vec::new();
    for w in words {
        b.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(addr), &b).unwrap();
}

pub(crate) fn step(env: &mut BareEnv) -> Result<(), Outcome> {
    run::step(env, &mut NoSys, 0)
}

/// trap の即値を記録するハンドラ。
pub(crate) struct Rec {
    pub(crate) code: Option<u32>,
    pub(crate) outcome: TrapOutcome,
}

impl TrapHandler for Rec {
    fn handle_trap(&mut self, _env: &mut BareEnv, code: u32) -> TrapOutcome {
        self.code = Some(code);
        self.outcome
    }
}

/// 1 命令パケット（pp=3 埋込みの llvm-mc 符号）を実行する。
pub(crate) fn exec1(env: &mut BareEnv, word: u32) {
    put(env, BASE, &[word]);
    env.pc = BASE;
    step(env).unwrap();
}

/// メモリを `n` バイト読む。
pub(crate) fn peek(env: &mut BareEnv, addr: u64, n: usize) -> u64 {
    let acc = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    env.backend.mem.read_value(VirtAddr(addr), n, acc).unwrap()
}

/// メモリに `n` バイト書く。
pub(crate) fn poke(env: &mut BareEnv, addr: u64, v: u64, n: usize) {
    env.backend
        .mem
        .write(VirtAddr(addr), &v.to_le_bytes()[..n])
        .unwrap();
}
