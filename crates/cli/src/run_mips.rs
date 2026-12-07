// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS のフェッチから次のフェッチまで。遅延スロットは分岐と同じステップで実行する。
//!
//! 繰り返しと退出の判定は `engine::run::run` に置き、ここでは 1 ステップぶんの
//! フェッチ・解読・意味論を `step` として提供する（ADR-0016、GAP-0007）。
//! syscall の処理は `os-linux` の `mips::sys::Linux` に委譲する。
//!
//! 分岐とジャンプは `npc` だけを書き換え、スロットの命令を実行してから `commit` する。
//! スロット内の例外は `in_delay_slot` を立てて戻す。R3000 のロード遅延は
//! 命令のあとにレジスタを戻し、次の命令が古い値を読む。
//! Ref: SPEC-MIPS-IV (Rev 3.2).

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_mips::sem::{self, Gpr};
use polyisa_guest_mips::{Insn, decode_model_ex};
use polyisa_mem::Endian;
use polyisa_sem::{Backend as _, GuestException};

mod elf_run;
mod exec;
#[cfg(test)]
mod tests;

pub use elf_run::{run_elf_mips, run_elf_mips_sel, run_elf_model};
use exec::{commit, exec, fetch, get_u64, release_pending, set_reg, set_u64};

// 実バイナリの処理量を見込んだ上限。busybox の圧縮 usage 展開（bzip2
// デコードで 33 KiB 出力）は 5M を超えるため、潰れない大きさにしてある。
const STEP_LIMIT: u64 = 256_000_000;

/// 実行する CPU モデルの、ループが読む分。
#[derive(Clone, Copy, Debug)]
pub struct MipsModel {
    /// `decode_model_ex` に渡す機能ビット。
    pub feats: u128,
    pub endian: Endian,
    /// R3000 だけが真。Release 2 と Release 6 は偽。
    pub load_delay: bool,
    /// n32/n64 の MIPS64 命令を有効にする。32 ビットモデルでは偽。
    pub is64: bool,
}

impl MipsModel {
    /// ビッグエンディアンの R3000。ロードの結果は次の命令には見えず、その次から見える。
    #[must_use]
    pub const fn mips1_be() -> Self {
        Self {
            feats: 0,
            endian: Endian::Be,
            load_delay: true,
            is64: false,
        }
    }

    /// リトルエンディアンの R3000。ロード遅延はビッグエンディアンと同じ。
    #[must_use]
    pub const fn mips1_le() -> Self {
        Self {
            feats: 0,
            endian: Endian::Le,
            load_delay: true,
            is64: false,
        }
    }

    /// MIPS32 Release 2。符号化は MIPS I に R2 追加命令を足したもの、ロード遅延はない。
    #[must_use]
    pub const fn mips32r2() -> Self {
        Self {
            feats: polyisa_guest_mips::FEAT_MIPS32R2 | polyisa_guest_mips::FEAT_FPU,
            endian: Endian::Le,
            load_delay: false,
            is64: false,
        }
    }

    /// Release 6。コンパクト分岐を復号し、ロード遅延はない。フェッチはリトルエンディアン。
    #[must_use]
    pub const fn r6() -> Self {
        Self {
            feats: polyisa_guest_mips::FEAT_MIPS32R2
                | polyisa_guest_mips::FEAT_MIPS_R6
                | polyisa_guest_mips::FEAT_FPU,
            endian: Endian::Le,
            load_delay: false,
            is64: false,
        }
    }

    /// MIPS64 Release 2（n32/n64 を走らせる 64 ビットモデル）。
    #[must_use]
    pub const fn mips64r2() -> Self {
        Self {
            feats: polyisa_guest_mips::FEAT_MIPS32R2
                | polyisa_guest_mips::FEAT_MIPS64
                | polyisa_guest_mips::FEAT_FPU,
            endian: Endian::Be,
            load_delay: false,
            is64: true,
        }
    }

    /// MIPS64 Release 6。
    #[must_use]
    pub const fn mips64r6() -> Self {
        Self {
            feats: polyisa_guest_mips::FEAT_MIPS32R2
                | polyisa_guest_mips::FEAT_MIPS64
                | polyisa_guest_mips::FEAT_MIPS_R6
                | polyisa_guest_mips::FEAT_FPU,
            endian: Endian::Be,
            load_delay: false,
            is64: true,
        }
    }
}

/// ループの戻り。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MipsOutcome {
    Exit(u64),
    Unimplemented { pc: u64, word: u32 },
    StepLimit { pc: u64 },
    Exception(GuestException),
}

/// `engine::run::run` の `step` に渡す MIPS の状態。R3000 の
/// ロード遅延の保留と、最後の例外を覚える。
pub struct MipsStep {
    pub model: MipsModel,
    pending: Option<(u8, u64)>,
    last_exc: Option<GuestException>,
    trace: bool,
    hist: std::collections::VecDeque<u64>,
}

impl MipsStep {
    #[must_use]
    pub fn new(model: MipsModel) -> Self {
        Self {
            model,
            pending: None,
            last_exc: None,
            trace: std::env::var_os("POLYISA_MIPS_TRACE").is_some(),
            hist: std::collections::VecDeque::new(),
        }
    }

    /// 最後に起きたゲスト例外。`Outcome::Unimplemented` と同時に立つ。
    #[must_use]
    pub fn last_exception(&self) -> Option<GuestException> {
        self.last_exc
    }

    /// トレース有効時、直近の pc 履歴を標準エラーへ出す。
    pub fn dump_hist(&self) {
        if self.trace {
            let h: Vec<String> = self.hist.iter().map(|p| format!("{p:#x}")).collect();
            eprintln!("hist: {}", h.join(" "));
        }
    }

    /// トレース有効時、GPR 全体を標準エラーへ出す。
    pub fn dump_regs(&self, env: &mut BareEnv) {
        if self.trace {
            for r in 0u8..32 {
                let v = env
                    .backend
                    .get(polyisa_sem::StateRef::<polyisa_sem::W64>::from_offset(
                        Gpr(r).state().offset(),
                    ));
                eprintln!("  r{r}={v:#x}");
            }
        }
    }

    /// 1 ステップぶんのフェッチ・解読・意味論とトラップ境界の解決。
    /// 遅延スロットは分岐と同じ呼び出しの内側で実行する。
    pub fn step<H: ?Sized + TrapHandler>(
        &mut self,
        env: &mut BareEnv,
        sys: &mut H,
    ) -> Result<(), Outcome> {
        let model = self.model;
        let pc = get_u64(env, sem::pc_ref().offset());
        if self.trace {
            self.hist.push_back(pc);
            if self.hist.len() > 128 {
                self.hist.pop_front();
            }
        }
        let word = match fetch(env, pc, model.endian, false) {
            Ok(w) => w,
            Err(stop) => return Err(self.stop_outcome(stop)),
        };
        let Some(insn) = decode_model_ex(u128::from(word), 32, true, model.feats) else {
            return Err(Outcome::Unimplemented {
                pc,
                word: u128::from(word),
            });
        };
        if insn == Insn::Syscall {
            return self.syscall(env, sys, pc, word);
        }
        if std::env::var_os("POLYISA_MIPS_TRACE_INSN").is_some() {
            eprintln!("insn@{pc:#x}={insn:?}");
        }
        if has_delay_slot(insn) {
            let effect = match exec(env, insn, word, pc, model, false) {
                Ok(effect) => effect,
                Err(stop) => return Err(self.stop_outcome(stop)),
            };
            self.pending = retire(env, self.pending, effect);
            // branch-likely 不成立時は遅延スロットを実行せず pc+8 へ進む。
            if get_u64(env, sem::nullify_ref().offset()) != 0 {
                set_u64(env, sem::nullify_ref().offset(), 0);
                return match commit(env) {
                    Ok(()) => Ok(()),
                    Err(stop) => Err(self.stop_outcome(stop)),
                };
            }
            let slot_pc = pc.wrapping_add(4);
            let slot = match fetch(env, slot_pc, model.endian, true) {
                Ok(w) => w,
                Err(stop) => return Err(self.stop_outcome(stop)),
            };
            let Some(slot_insn) = decode_model_ex(u128::from(slot), 32, true, model.feats) else {
                return Err(Outcome::Unimplemented {
                    pc: slot_pc,
                    word: u128::from(slot),
                });
            };
            if has_delay_slot(slot_insn) || is_compact(slot_insn) {
                return Err(Outcome::Unimplemented {
                    pc: slot_pc,
                    word: u128::from(slot),
                });
            }
            if slot_insn == Insn::Syscall {
                return self.syscall(env, sys, slot_pc, slot);
            }
            match exec(env, slot_insn, slot, slot_pc, model, true) {
                Ok(effect) => self.pending = retire(env, self.pending, effect),
                Err(stop) => return Err(self.stop_outcome(stop)),
            }
            return match commit(env) {
                Ok(()) => Ok(()),
                Err(stop) => Err(self.stop_outcome(stop)),
            };
        }
        let direct = is_compact(insn);
        match exec(env, insn, word, pc, model, false) {
            Ok(effect) => self.pending = retire(env, self.pending, effect),
            Err(stop) => return Err(self.stop_outcome(stop)),
        }
        if direct {
            let now = get_u64(env, sem::pc_ref().offset());
            set_u64(env, sem::npc_ref().offset(), now.wrapping_add(4));
            return Ok(());
        }
        match commit(env) {
            Ok(()) => Ok(()),
            Err(stop) => Err(self.stop_outcome(stop)),
        }
    }

    /// syscall の処理。`TrapOutcome` を `Outcome` に写す。
    /// 処理に成功したときはロード遅延の保留を v0/a3 以外に反映する。
    fn syscall<H: ?Sized + TrapHandler>(
        &mut self,
        env: &mut BareEnv,
        sys: &mut H,
        pc: u64,
        word: u32,
    ) -> Result<(), Outcome> {
        match sys.handle_trap(env, word) {
            TrapOutcome::Handled => {
                self.pending = release_pending(env, self.pending, &[2, 7]);
                match commit(env) {
                    Ok(()) => Ok(()),
                    Err(stop) => Err(self.stop_outcome(stop)),
                }
            }
            TrapOutcome::Exit(code) => {
                if sys.take_exit(env, code) {
                    Ok(())
                } else {
                    Err(Outcome::Exit(u64::from(code)))
                }
            }
            TrapOutcome::Blocked => {
                if sys.on_block(env) {
                    Ok(())
                } else {
                    Err(Outcome::Deadlock)
                }
            }
            TrapOutcome::Unimplemented => Err(Outcome::Unimplemented {
                pc,
                word: u128::from(word),
            }),
        }
    }

    fn stop_outcome(&mut self, stop: Stop) -> Outcome {
        self.dump_hist();
        match stop {
            Stop::Unimplemented { pc, word } => Outcome::Unimplemented {
                pc,
                word: u128::from(word),
            },
            Stop::Exception(e) => {
                self.last_exc = Some(e);
                Outcome::Unimplemented {
                    pc: e.addr.unwrap_or(0),
                    word: 0,
                }
            }
        }
    }
}

pub(super) struct Effect {
    wrote: Option<u8>,
    delayed: Option<u64>,
}

pub(super) enum Stop {
    Unimplemented { pc: u64, word: u32 },
    Exception(GuestException),
}

/// `entry` から `model` で実行する。`sys` は OS パーソナリティ。
pub fn run(
    env: &mut BareEnv,
    entry: u64,
    model: MipsModel,
    sys: &mut impl TrapHandler,
) -> MipsOutcome {
    let limit = std::env::var("POLYISA_MIPS_LIMIT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(STEP_LIMIT);
    run_ex(env, entry, model, sys, limit)
}

/// `run` にステップ数の上限を渡す。
pub fn run_ex(
    env: &mut BareEnv,
    entry: u64,
    model: MipsModel,
    sys: &mut impl TrapHandler,
    limit: u64,
) -> MipsOutcome {
    set_u64(env, sem::pc_ref().offset(), entry);
    set_u64(env, sem::npc_ref().offset(), entry.wrapping_add(4));
    set_u64(env, sem::is64_ref().offset(), u64::from(model.is64));
    let mut st = MipsStep::new(model);
    let out = polyisa_engine::run::run(
        env,
        sys,
        limit,
        |env| get_u64(env, sem::pc_ref().offset()),
        |env, sys| st.step(env, sys),
    );
    match (out, st.last_exception()) {
        (_, Some(e)) => MipsOutcome::Exception(e),
        (Outcome::Exit(code), _) => MipsOutcome::Exit(code),
        (Outcome::Unimplemented { pc, word }, _) => {
            st.dump_hist();
            st.dump_regs(env);
            MipsOutcome::Unimplemented {
                pc,
                word: word as u32,
            }
        }
        (Outcome::StepLimit { pc }, _) => {
            st.dump_hist();
            st.dump_regs(env);
            MipsOutcome::StepLimit { pc }
        }
        (Outcome::Deadlock, _) => {
            st.dump_hist();
            st.dump_regs(env);
            MipsOutcome::StepLimit {
                pc: get_u64(env, sem::pc_ref().offset()),
            }
        }
        (Outcome::Breakpoint { pc }, _) => {
            st.dump_hist();
            st.dump_regs(env);
            MipsOutcome::StepLimit { pc }
        }
    }
}

pub(super) fn has_delay_slot(insn: Insn) -> bool {
    matches!(
        insn,
        Insn::Beq
            | Insn::Bne
            | Insn::Blez
            | Insn::Bgtz
            | Insn::Bltz
            | Insn::Bgez
            | Insn::Bltzal
            | Insn::Bgezal
            | Insn::Beql
            | Insn::Bnel
            | Insn::Blezl
            | Insn::Bgtzl
            | Insn::Bltzl
            | Insn::Bgezl
            | Insn::Bltzall
            | Insn::Bgezall
            | Insn::Bc1f
            | Insn::Bc1t
            | Insn::Bc1fl
            | Insn::Bc1tl
            | Insn::J
            | Insn::Jal
            | Insn::Jr
            | Insn::Jalr
            | Insn::Bal
            | Insn::Nal
    )
}

/// pc を直接書き換える遅延スロットなしの制御命令（Release 6）。
/// BEQZALC と同じく step が pc 更新後に npc=pc+4 を張る。
fn is_compact(insn: Insn) -> bool {
    matches!(
        insn,
        Insn::Beqzalc
            | Insn::Bnezalc
            | Insn::Bc
            | Insn::Balc
            | Insn::Jic
            | Insn::Jialc
            | Insn::Beqzc
            | Insn::Bnezc
            | Insn::Bovc
            | Insn::Bnvc
            | Insn::Beqc
            | Insn::Bnec
            | Insn::Bgeuc
            | Insn::Bltuc
            | Insn::Bgec
            | Insn::Bltc
            | Insn::Blezalc
            | Insn::Bgezalc
            | Insn::Bltzalc
            | Insn::Bgtzalc
            | Insn::Blezc
            | Insn::Bgtzc
            | Insn::Bgezc
            | Insn::Bltzc
    )
}

fn retire(env: &mut BareEnv, pending: Option<(u8, u64)>, effect: Effect) -> Option<(u8, u64)> {
    if let Some((reg, value)) = pending
        && effect.wrote != Some(reg)
    {
        set_reg(env, reg, value);
    }
    match (effect.wrote, effect.delayed) {
        (Some(reg), Some(value)) if reg != 0 => Some((reg, value)),
        _ => None,
    }
}
