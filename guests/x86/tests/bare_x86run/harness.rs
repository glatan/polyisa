// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 実行ループ結合テスト用の共通ハーネスと補助関数群である（環境初期化・トラップ処理・タグ操作）。

use polyisa_cli::run_x86::{self, Outcome, TrapHandler, TrapOutcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::CpuState;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
pub(crate) fn bare_x86_env() -> BareEnv {
    let mut env = BareEnv::new(core::mem::size_of::<CpuState>());
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    // ハードウェアリセット値。全 FP 例外が masked。
    env.backend
        .set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1f80u32);
    // xstate 成分はすべて有効化しておく。bare 環境は OS の役割も兼ね、
    // AVX/AVX512/PKRU/AMX/APX を XCR0 で許可する。特定の値を確かめる
    // テストは上書きする。
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), 0xe02e7u64);
    env
}

pub(crate) fn x87_tag(env: &mut BareEnv, slot: usize) -> u16 {
    let ftw: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
    (ftw >> (slot * 2)) & 3
}

fn x87_tag_from_bits(sig: u64, exp: u16) -> u16 {
    let ef = exp & 0x7fff;
    if ef == 0 && sig == 0 {
        1
    } else if ef != 0 && ef != 0x7fff && sig & (1u64 << 63) != 0 {
        0
    } else {
        2
    }
}

fn x87_write_tag(env: &mut BareEnv, physical: usize, tag: u16) {
    let ftw: u16 = env.backend.get(polyisa_guest_x86::sem::ftw_ref());
    let shift = physical * 2;
    env.backend.set(
        polyisa_guest_x86::sem::ftw_ref(),
        (ftw & !(3u16 << shift)) | ((tag & 3) << shift),
    );
}

pub(crate) fn x87_recalc_tag(env: &mut BareEnv, physical: usize) {
    let sig: u64 = env
        .backend
        .get(polyisa_guest_x86::sem::st_sig_ref(physical));
    let exp: u16 = env
        .backend
        .get(polyisa_guest_x86::sem::st_exp_ref(physical));
    x87_write_tag(env, physical, x87_tag_from_bits(sig, exp));
}

pub(crate) fn x87_seed_valid(env: &mut BareEnv, physical: usize, sig: u64, exp: u16) {
    env.backend
        .set(polyisa_guest_x86::sem::st_sig_ref(physical), sig);
    env.backend
        .set(polyisa_guest_x86::sem::st_exp_ref(physical), exp);
    x87_write_tag(env, physical, x87_tag_from_bits(sig, exp));
}

/// `exit(ebx)` だけ処理する。番号は EAX、引数は EBX から読む。
pub(crate) struct ExitOne;

impl TrapHandler for ExitOne {
    fn handle_trap(&mut self, env: &mut BareEnv, _code: u32) -> TrapOutcome {
        let nr: u32 = env.backend.get(Gpr(0).state());
        if nr == 1 {
            let code: u32 = env.backend.get(Gpr(3).state());
            TrapOutcome::Exit(code)
        } else {
            TrapOutcome::Unimplemented
        }
    }
}

/// x86-64 用の最小トラップ処理。番号は RAX、引数は RDI にある。
pub(crate) struct X64Exit;

impl TrapHandler for X64Exit {
    fn handle_trap(&mut self, env: &mut BareEnv, _code: u32) -> TrapOutcome {
        let nr = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
        if nr == 60 {
            let code = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7));
            TrapOutcome::Exit(code as u32)
        } else {
            TrapOutcome::Unimplemented
        }
    }
}

/// 32ビットプログラムを exit(ebx) で終わらせる補助。
pub(crate) fn run32(prog: &[u8], steps: u64) -> (Outcome, BareEnv) {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode(&mut env, 0x1000, &mut sys, steps, false);
    (out, env)
}

/// `run32` に挙動パラメータを渡す版。
pub(crate) fn run32_p(
    prog: &[u8],
    steps: u64,
    params: &polyisa_guest_x86::Params,
) -> (Outcome, BareEnv) {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        steps,
        false,
        polyisa_guest_x86::DEFAULT_FEATS,
        params,
    );
    (out, env)
}

/// `run32` に機能集合を足す版。既定モデルに無い機能が要る命令用。
pub(crate) fn run32_ex(prog: &[u8], steps: u64, feats: u128) -> (Outcome, BareEnv) {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 4, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let mut sys = ExitOne;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        steps,
        false,
        feats,
        &polyisa_guest_x86::DEFAULT_PARAMS,
    );
    (out, env)
}

/// 実モード用の env。`entry` は IP。セグメントは個別に sregs へ設定する。
pub(crate) fn env16(prog: &[u8], entry: u32) -> BareEnv {
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0), 16, rwx).unwrap();
    env.backend
        .mem
        .map(VirtAddr(0x1_0000), 8, Perms::RW)
        .unwrap();
    env.backend.mem.write(VirtAddr(entry as u64), prog).unwrap();
    env
}

/// `model` 名で m16 を回すヘルパー。
pub(crate) fn run16m(env: &mut BareEnv, prog_entry: u32, model: &str, limit: u64) -> Outcome {
    let mut sys = X64Exit;
    run_x86::run_m16_ex(
        env,
        prog_entry,
        &mut sys,
        limit,
        polyisa_guest_x86::model_feats(model),
        &polyisa_guest_x86::model_params(model),
    )
}

pub(crate) fn w32(a: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(a[i..i + 4].try_into().unwrap())
}

/// PUSH2/POP2 の例外条件。#UD は RSP 被演算子と POP2 の同一レジスタ、
/// #GP は 16 バイト非整列の RSP。
pub(crate) struct ExcProbe {
    pub(crate) kind: Option<polyisa_sem::ExceptionKind>,
    pub(crate) addr: Option<u64>,
}

impl TrapHandler for ExcProbe {
    fn handle_trap(&mut self, env: &mut BareEnv, _code: u32) -> TrapOutcome {
        let nr = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(0));
        if nr == 60 {
            let code = polyisa_guest_x86::sem::read64(&mut env.backend, Gpr(7));
            TrapOutcome::Exit(code as u32)
        } else {
            TrapOutcome::Unimplemented
        }
    }
    fn handle_exception(
        &mut self,
        _env: &mut BareEnv,
        e: polyisa_sem::GuestException,
    ) -> TrapOutcome {
        self.kind = Some(e.kind);
        self.addr = e.addr;
        TrapOutcome::Exit(0)
    }
}
