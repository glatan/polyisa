// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RV64/RV32 ユーザーモード実行の run loop。fetch/decode/dispatch を回す。
//!
//! riscv-tests の適合実行と `cli run` で共有する。OS 依存の ecall 処理は
//! 呼び出し側が `EcallHandler` で渡す。CPU 状態・メモリの用意（ELF 配置、
//! 権限レベル、初期スタック）は呼び出し側の仕事である。
//!
//! モデル（XLEN）の解決はデコード時に `decode_model` で行う（ADR-0006）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::Ctrl;
use polyisa_guest_riscv::sem::Gpr;
use polyisa_guest_riscv::{CpuState, DEFAULT_FEATS, Insn, decode_model_ex};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend as _, StateRef, W64};

mod base_rv;
mod bitmanip_crypto;
mod compressed;
mod fp_rv;

/// 1命令の実行上限。無限ループの検出用。
pub const STEP_LIMIT: u64 = 5_000_000;

pub use polyisa_engine::run::Outcome;

/// ecall 命令の処理結果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EcallOutcome {
    /// ゲストを終了する（終了コード）。
    Exit(u64),
    /// 処理して継続する（pc は次へ進める）。
    Handled,
    /// 扱えない ecall である。
    Unimplemented,
}

/// ecall の処理器。OS パーソナリティやテストハーネスが実装する。
// Gap: GAP-0024
pub trait EcallHandler {
    fn handle_ecall(&mut self, env: &mut BareEnv, word: u32) -> EcallOutcome;
}

/// `os-linux` の `TrapHandler` をこの実行ループの `EcallHandler` に適合する。
/// Linux パーソナリティは `polyisa_os_linux::rv64::sys::Linux` にある。
impl EcallHandler for polyisa_os_linux::rv64::sys::Linux {
    fn handle_ecall(&mut self, env: &mut BareEnv, word: u32) -> EcallOutcome {
        match polyisa_os_linux::TrapHandler::handle_trap(self, env, word) {
            polyisa_os_linux::TrapOutcome::Handled => EcallOutcome::Handled,
            polyisa_os_linux::TrapOutcome::Exit(code) => EcallOutcome::Exit(u64::from(code)),
            _ => EcallOutcome::Unimplemented,
        }
    }
}

/// riscv の semihosting 処理器。ebreak の標識列は step 側が確認
/// 済みで、ここでは word が ebreak であることだけ見る。
/// `a0`(x10) が演算番号、`a1`(x11) がパラメータ、結果は `a0` へ。
// Gap: GAP-0024
#[cfg(feature = "guest-riscv")]
pub struct SemiRv {
    /// 演算機械。入出力の capture は `semi.io` に入る。
    pub semi: polyisa_os_semihost::Semi,
    rv32: bool,
}

#[cfg(feature = "guest-riscv")]
impl SemiRv {
    /// `Semi::new` に語幅を添えて作る。
    #[must_use]
    pub fn new(root: &str, rv32: bool) -> Self {
        Self {
            semi: polyisa_os_semihost::Semi::new(root),
            rv32,
        }
    }
}

#[cfg(feature = "guest-riscv")]
impl EcallHandler for SemiRv {
    fn handle_ecall(&mut self, env: &mut BareEnv, word: u32) -> EcallOutcome {
        const EBREAK: u32 = 0x0010_0073;
        if word != EBREAK {
            return EcallOutcome::Unimplemented;
        }
        let (op, param) = (reg(env, 10), reg(env, 11));
        let ws = if self.rv32 {
            polyisa_os_semihost::WordSize::W32
        } else {
            polyisa_os_semihost::WordSize::W64
        };
        match self.semi.call(env, op as u32, param, ws) {
            polyisa_os_semihost::Reply::Ret(v) => {
                env.backend.set(Gpr(10).state(), v as u64);
                EcallOutcome::Handled
            }
            polyisa_os_semihost::Reply::Exit(c) => EcallOutcome::Exit(c),
            polyisa_os_semihost::Reply::Unimpl => EcallOutcome::Unimplemented,
        }
    }
}

fn acc_fetch() -> Access {
    Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::Fetch,
    }
}

/// 整数レジスタを読む（ハンドラ用の検査口）。
pub fn reg(env: &mut BareEnv, r: u8) -> u64 {
    env.backend.get(Gpr(r).state())
}

/// I形式即値。
fn imm_i(word: u32) -> i64 {
    ((word as i32) >> 20) as i64
}

/// U形式20ビット。bit19から符号拡張する。
fn imm_u(word: u32) -> i64 {
    ((((word >> 12) & 0xF_FFFF) as i32) << 12 >> 12) as i64
}

/// S形式即値。
fn imm_s(word: u32) -> i64 {
    let v = ((word >> 25) << 5) | ((word >> 7) & 31);
    ((v as i32) << 20 >> 20) as i64
}

/// B形式分岐オフセット。
fn off_b(word: u32) -> i64 {
    let b12 = (word >> 31) & 1;
    let b11 = (word >> 7) & 1;
    let b10_5 = (word >> 25) & 63;
    let b4_1 = (word >> 8) & 15;
    let v = (b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1);
    ((v as i32) << 19 >> 19) as i64
}

/// rmフィールドから実効丸めモードを求める。DYN(7)はfrm CSRで解決する。
fn resolve_rm(env: &mut BareEnv, rm_bits: u8) -> u8 {
    if rm_bits != 7 {
        return rm_bits;
    }
    let fcsr: u64 = env.backend.get(StateRef::<W64>::from_offset(
        core::mem::offset_of!(CpuState, csr) + 3 * 8,
    ));
    ((fcsr >> 5) & 7) as u8
}

/// J形式ジャンプオフセット。
fn off_j(word: u32) -> i64 {
    let b20 = (word >> 31) & 1;
    let b10_1 = (word >> 21) & 0x3ff;
    let b11 = (word >> 20) & 1;
    let b19_12 = (word >> 12) & 0xff;
    let v = (b20 << 20) | (b19_12 << 12) | (b11 << 11) | (b10_1 << 1);
    ((v as i32) << 11 >> 11) as i64
}

/// エントリから実行する。`rv32` は RV32 モデルを選ぶ。
/// ecall は `sys` に委ね、それ以外は意味論で実行する。機能集合は
/// 既定モデル（RV64GC 相当）を使う。厳密なモデル選択には `run_ex` を使う。
pub fn run(env: &mut BareEnv, entry: u64, rv32: bool, sys: &mut impl EcallHandler) -> Outcome {
    run_ex(env, entry, rv32, DEFAULT_FEATS, sys)
}

/// `run` に機能集合を渡す。`feats` は生成した `FEAT_*` のビット和で、
/// `decode_model_ex` に渡る（ADR-0006）。CPU モデルの選択からの変換は
/// `polyisa_isadl::select::resolve` が行う。
pub fn run_ex(
    env: &mut BareEnv,
    entry: u64,
    rv32: bool,
    feats: u128,
    sys: &mut impl EcallHandler,
) -> Outcome {
    env.pc = entry;
    polyisa_engine::run::run(
        env,
        sys,
        STEP_LIMIT,
        |env| env.pc,
        |env, sys| step_rv(env, sys, rv32, feats),
    )
}

/// 1 命令ぶんのフェッチ・解読・意味論と ecall 境界の解決。
/// 継続なら `Ok(())`、退出なら退出理由を返す。
/// `gdb_riscv` の単歩・継続の実行単位としても使う。
#[allow(clippy::too_many_lines)]
pub(crate) fn step_rv(
    env: &mut BareEnv,
    sys: &mut impl EcallHandler,
    rv32: bool,
    feats: u128,
) -> Result<(), Outcome> {
    let r = step_rv_inner(env, sys, rv32, feats);
    if r.is_ok() {
        // カウンタ CSR の最小近似。instret は退役数そのもので、
        // cycle/time は命令ごとに進む単調な時計として扱う。
        for csr in (0xc00usize..=0xc02).chain(0xc03..=0xc1f) {
            let rref = StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, csr) + csr * 8);
            let v: u64 = env.backend.get(rref);
            env.backend.set(rref, v.wrapping_add(1));
        }
    }
    r
}

fn step_rv_inner(
    env: &mut BareEnv,
    sys: &mut impl EcallHandler,
    rv32: bool,
    feats: u128,
) -> Result<(), Outcome> {
    // 16 ビット単位でフェッチする（C 拡張のため）。32 ビット命令は
    // 下位 2 ビットが 0b11 である。
    let mut h = [0u8; 2];
    if env
        .backend
        .mem
        .read(VirtAddr(env.pc), &mut h, acc_fetch())
        .is_err()
    {
        return Err(Outcome::Unimplemented {
            pc: env.pc,
            word: 0xffff_ffff,
        });
    }
    let lo = u16::from_le_bytes(h);
    let (word, ilen) = if lo & 0b11 == 0b11 {
        let mut hh = [0u8; 2];
        if env
            .backend
            .mem
            .read(VirtAddr(env.pc + 2), &mut hh, acc_fetch())
            .is_err()
        {
            return Err(Outcome::Unimplemented {
                pc: env.pc,
                word: u128::from(lo),
            });
        }
        ((u16::from_le_bytes(hh) as u32) << 16 | u32::from(lo), 4u64)
    } else {
        (u32::from(lo), 2u64)
    };
    // MRET（特権。user-mode相当のrunnerでは mepc へ戻す）。
    // RV32 では MXLEN=32 の mepc に合わせ、下位 32 ビットに包む。
    if word == 0x3020_0073 {
        let mepc: u64 = env.backend.get(StateRef::<W64>::from_offset(
            core::mem::offset_of!(CpuState, csr) + 0x341 * 8,
        ));
        env.pc = if rv32 { mepc & 0xffff_ffff } else { mepc };
        return Ok(());
    }
    if ilen == 2 {
        // 16 ビット命令は C 拡張の実行器に渡す。RV32 と重なる符号化の
        // 振り分けもそちらで行う（デコーダ自体は RV64 優先のまま）。
        if let Some(o) = compressed::step_c(env, word as u16, rv32, feats) {
            return Err(o);
        }
        return Ok(());
    }
    let Some(insn) = decode_model_ex(word as u128, 32, !rv32, feats) else {
        return Err(Outcome::Unimplemented {
            pc: env.pc,
            word: u128::from(word),
        });
    };
    if let Some(res) = bitmanip_crypto::exec(env, insn, word, rv32)
        .or_else(|| base_rv::exec(env, insn, word, rv32))
        .or_else(|| fp_rv::exec(env, insn, word, rv32))
    {
        res?;
    } else {
        match insn {
            Insn::Ecall => match sys.handle_ecall(env, word) {
                EcallOutcome::Exit(code) => return Err(Outcome::Exit(code)),
                EcallOutcome::Handled => {
                    env.pc += 4;
                    return Ok(());
                }
                EcallOutcome::Unimplemented => {
                    return Err(Outcome::Unimplemented {
                        pc: env.pc,
                        word: u128::from(word),
                    });
                }
            },
            Insn::Ebreak => {
                // semihosting の標識列は ebreak の前後:
                // `slli x0,x0,0x1f; ebreak; srai x0,x0,7`。
                // 一致したときだけパーソナリティへ渡す。
                const SLLI_MARK: u32 = 0x01f0_1013;
                const SRAI_MARK: u32 = 0x4070_5013;
                let fetch = |va: u64| -> u32 {
                    let mut b = [0u8; 4];
                    env.backend
                        .mem
                        .read(VirtAddr(va), &mut b, acc_fetch())
                        .map(|()| u32::from_le_bytes(b))
                        .unwrap_or(0)
                };
                if fetch(env.pc.wrapping_sub(4)) == SLLI_MARK && fetch(env.pc + 4) == SRAI_MARK {
                    match sys.handle_ecall(env, word) {
                        EcallOutcome::Exit(code) => return Err(Outcome::Exit(code)),
                        EcallOutcome::Handled => {
                            env.pc += 4;
                            return Ok(());
                        }
                        EcallOutcome::Unimplemented => {
                            return Err(Outcome::Unimplemented {
                                pc: env.pc,
                                word: u128::from(word),
                            });
                        }
                    }
                }
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            _ => {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
        };
    }
    // 分岐なしは次へ進める（分岐成立は step が pc を置き換える）。
    if env.backend.ctrl == Ctrl::Fallthrough {
        env.pc += 4;
    }
    Ok(())
}

/// 静的 RV64 ELF を実行する。`path` を起点に引数を渡す。
///
/// 段取り（`cli run` の垂直スライス）：ELF を読み、セグメントを写像し、
/// 初期スタックを置き、エントリから `run` で回す。ecall は
/// `os_linux::rv64::sys::Linux` が処理する（未実装のものは ENOSYS）。
/// 動的リンク・VFS・シグナルは後の段階。
pub fn run_elf(path: &str, argv: &[String]) -> Result<u64, String> {
    run_elf_sel(path, argv, None)
}

/// `run_elf` に CPU モデルの選択を渡す。`sel` の `feats` が
/// `decode_model_ex` に届く（`--cpu` の配線）。`is_rv64` が
/// `Some(false)` の RV32 は入口で拒否される既存の規則のままとする。
pub fn run_elf_sel(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let mut sys = polyisa_os_linux::rv64::sys::Linux::default();
    run_elf_handler(path, argv, sel, &mut sys)
}

/// ELF の読み込みと初期スタックの構築。返すのは (env, entry)。
/// `env.pc` への代入は呼び出し側が行う（`run_ex` が `env.pc = entry` を
/// 書く）。`run_elf_handler` と `run -g` の入口で共有する。
pub(crate) fn load_elf_env(path: &str, argv: &[String]) -> Result<(BareEnv, u64), String> {
    use polyisa_mem::{PAGE_SIZE, Perms};

    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let ehdr = polyisa_loader::elf::parse_ehdr(&bytes)
        .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?;
    // `run` は RV64 リトルエンディアンの実行のみを受け持つ。
    // EM_RISCV=243。BE や他 ISA は後の段階の入口で受ける。
    // Ref: SPEC-RISCV-PSABI (v1.0) §1（RISC-V の e_machine 値）。
    const EM_RISCV: u16 = 243;
    if !ehdr.little {
        return Err("big-endian ELF は未対応".to_string());
    }
    if ehdr.machine != EM_RISCV {
        return Err(format!("未対応の e_machine: {}", ehdr.machine));
    }
    let phdrs = polyisa_loader::elf::parse_phdrs(&bytes, &ehdr)
        .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?;
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_riscv::CpuState>());
    polyisa_loader::elf::load_segments(&bytes, &phdrs, &mut env.backend.mem)
        .map_err(|e| format!("ELF セグメントの配置に失敗: {e}"))?;
    // 初期スタックを写像する。`build_initial_stack` の返す像を置く。
    let top = 0x7fff_0000u64;
    let mut arg_bytes = vec![path.as_bytes().to_vec()];
    for a in argv {
        arg_bytes.push(a.as_bytes().to_vec());
    }
    let (img, sp) = polyisa_os_linux::build_initial_stack(top, &arg_bytes, &[], &[(6, 0x1000)]);
    let base = sp & !(PAGE_SIZE - 1);
    let end = top.next_multiple_of(PAGE_SIZE);
    let count = (end - base) / PAGE_SIZE;
    env.backend
        .mem
        .map(
            polyisa_mem::VirtAddr(base),
            count,
            Perms(Perms::R.0 | Perms::W.0),
        )
        .map_err(|e| format!("スタックの写像に失敗: {e}"))?;
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(sp), &img)
        .map_err(|e| format!("スタックの書き込みに失敗: {e}"))?;
    env.backend.set(Gpr(2).state(), sp);
    Ok((env, ehdr.entry))
}

/// `run_elf_sel` に `EcallHandler` を差し込む形。semihosting は
/// `SemiRv` を渡す（`--os semihost`）。
pub fn run_elf_handler(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
    handler: &mut impl EcallHandler,
) -> Result<u64, String> {
    run_elf_handler_priv(path, argv, sel, handler, 0)
}

/// `run_elf_handler` を M モードで始める。bare-metal の semihosting
/// プログラムはリセット直後の M モードで動き、CSR 初期化を行う。
pub fn run_elf_handler_mmode(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
    handler: &mut impl EcallHandler,
) -> Result<u64, String> {
    run_elf_handler_priv(path, argv, sel, handler, 3)
}

fn run_elf_handler_priv(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
    handler: &mut impl EcallHandler,
    priv_level: u64,
) -> Result<u64, String> {
    let (mut env, entry) = load_elf_env(path, argv)?;
    env.backend.set(
        StateRef::<W64>::from_offset(core::mem::offset_of!(
            polyisa_guest_riscv::CpuState,
            priv_level
        )),
        priv_level,
    );
    let feats = sel.map_or(DEFAULT_FEATS, |s| s.feats);
    crate::outcome_to_result(run_ex(&mut env, entry, false, feats, handler))
}
