// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS ELF の読み込み・ABI/モデル判定・初期スタック構築および実行エントリである。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler as _};
use polyisa_mem::Endian;

use super::exec::set_reg;
use super::{MipsModel, MipsOutcome, run};

/// 静的な MIPS ELF を実行する。機械番号 8。モデルは `e_flags` のアーキテクチャとエンディアンから選ぶ。
pub fn run_elf_mips(path: &str, _argv: &[String]) -> Result<u64, String> {
    run_elf_mips_sel(path, _argv, None)
}

/// `run_elf_mips` に CPU モデルの選択を渡す（`--cpu` の配線）。
/// モデルは生成した `MODEL_DEFS` の名前で決め、ロード遅延の有無は
/// モデル名から取る。エンディアンは ELF のヘッダと一致させる。
pub fn run_elf_mips_sel(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let class64 = match bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err("ELF ヘッダのクラス（EI_CLASS）が不明".to_string()),
    };
    let ehdr = if class64 {
        polyisa_loader::elf::parse_ehdr(&bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    } else {
        polyisa_loader::elf::parse_ehdr32(&bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    };
    let model = match sel {
        Some(s) => {
            let (load_delay, is64) = match s.name.as_str() {
                "r3000" => (true, false),
                "mips32r2" | "r6" => (false, false),
                "mips64r2" | "mips64r6" => (false, true),
                name => return Err(format!("mips のモデル {name} は実行できない")),
            };
            MipsModel {
                feats: s.feats,
                endian: if ehdr.little { Endian::Le } else { Endian::Be },
                load_delay,
                is64,
            }
        }
        None => model_from_flags(ehdr.little, ehdr.flags)?,
    };
    run_loaded(&bytes, &ehdr, class64, model, path, argv)
}

/// ELF のクラスと `e_flags` からゲスト ABI を決める。
/// ELFCLASS64 は n64、ELFCLASS32 + EF_MIPS_ABI2 (0x20) は n32、それ以外は o32。
/// Ref: SPEC-MIPS-ABI（o32）と SRC-LINUX (7.3) の `arch/mips/kernel/elf.c`。
pub(super) fn abi_from_elf(
    class64: bool,
    flags: u32,
) -> Result<polyisa_os_linux::mips::sys::Abi, String> {
    const EF_MIPS_ABI2: u32 = 0x20;
    // EF_MIPS_ABI マスク: o32=0x1000, o64=0x2000, eabi32=0x3000, eabi64=0x4000。
    // Ref: SRC-LINUX (7.3) の arch/mips/include/uapi/asm/elf.h。
    match flags & 0xf000 {
        0x0000 | 0x1000 => {}
        abi => {
            return Err(format!("未対応の MIPS ABI フラグ: {abi:#x}"));
        }
    }
    Ok(if class64 {
        polyisa_os_linux::mips::sys::Abi::N64
    } else if flags & EF_MIPS_ABI2 != 0 {
        polyisa_os_linux::mips::sys::Abi::N32
    } else {
        polyisa_os_linux::mips::sys::Abi::O32
    })
}

/// `e_flags` の EF_MIPS_ARCH とエンディアンから CPU モデルを決める。
/// 値はカーネルの arch/mips/include/uapi/asm/elf.h（Ref: SRC-LINUX）:
/// 0=MIPS1, 1-4=MIPS2/3/4/5, 5=MIPS32, 6=MIPS64, 7=MIPS32r2,
/// 8=MIPS64r2, 9=MIPS32r6, a=MIPS64r6。
/// Ref: SRC-LINUX (7.3)。
fn model_from_flags(little: bool, flags: u32) -> Result<MipsModel, String> {
    let arch = flags & 0xf000_0000;
    let mut model = match arch {
        // flags=0（mips1 表記）の実バイナリはロード・インタロック前提の
        // スケジューリングで組まれる（真の R3000 では動かないコードを含む）。
        // 自動選択は r2 モデルに寄せ、真のロード遅延は --cpu mips:r3000 で選ぶ。
        0x0000_0000 => MipsModel::mips32r2(),
        // MIPS II は ll/sc まで入る 32 ビット拡張。r2 モデルで代用する。
        0x1000_0000 => MipsModel::mips32r2(),
        // MIPS III/IV/V は 64 ビット ISA の祖先。MIPS64r2 の下位集合なので
        // r2 モデルで代用する（r2 は上位互換）。
        0x2000_0000 | 0x3000_0000 | 0x4000_0000 => MipsModel::mips64r2(),
        // MIPS32/MIPS64 の r1 は r2 モデルで代用する（r2 は上位互換）。
        0x5000_0000 | 0x7000_0000 => MipsModel::mips32r2(),
        0x6000_0000 | 0x8000_0000 => MipsModel::mips64r2(),
        0x9000_0000 => MipsModel::r6(),
        0xa000_0000 => MipsModel::mips64r6(),
        _ => {
            return Err(format!("未対応の MIPS アーキテクチャフラグ: {arch:#x}"));
        }
    };
    model.endian = if little { Endian::Le } else { Endian::Be };
    Ok(model)
}

/// モデルを指定して静的な MIPS ELF を実行する。エンディアンはヘッダと一致させる。
pub fn run_elf_model(
    path: &str,
    model: MipsModel,
    sys: &mut polyisa_os_linux::mips::sys::Linux,
) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let class64 = matches!(bytes.get(4), Some(2));
    let ehdr = if class64 {
        polyisa_loader::elf::parse_ehdr(&bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    } else {
        polyisa_loader::elf::parse_ehdr32(&bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    };
    run_loaded_sys(&bytes, &ehdr, class64, model, sys, path, &[])
}

fn run_loaded(
    bytes: &[u8],
    ehdr: &polyisa_loader::elf::Ehdr,
    class64: bool,
    model: MipsModel,
    prog: &str,
    argv: &[String],
) -> Result<u64, String> {
    let abi = abi_from_elf(class64, ehdr.flags)?;
    let is64abi = !matches!(abi, polyisa_os_linux::mips::sys::Abi::O32);
    if is64abi && !model.is64 {
        return Err("n32/n64 の ELF には 64 ビットモデルが必要".to_string());
    }
    let mut sys = polyisa_os_linux::mips::sys::Linux::new(abi, model.endian);
    sys.exe_path = String::new();
    run_loaded_sys(bytes, ehdr, class64, model, &mut sys, prog, argv)
}

fn run_loaded_sys(
    bytes: &[u8],
    ehdr: &polyisa_loader::elf::Ehdr,
    class64: bool,
    model: MipsModel,
    sys: &mut polyisa_os_linux::mips::sys::Linux,
    prog: &str,
    argv: &[String],
) -> Result<u64, String> {
    use polyisa_mem::{Perms, VirtAddr};

    // EM_MIPS = 8。Ref: SRC-LINUX (7.3).
    if ehdr.machine != 8 {
        return Err(format!("未対応の e_machine: {}", ehdr.machine));
    }
    let header_le = ehdr.little;
    let model_le = matches!(model.endian, Endian::Le);
    if header_le != model_le {
        return Err("ELF のエンディアンとモデルが違う".to_string());
    }
    let phdrs = if class64 {
        polyisa_loader::elf::parse_phdrs(bytes, ehdr)
            .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?
    } else {
        polyisa_loader::elf::parse_phdrs32(bytes, ehdr)
            .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?
    };
    if polyisa_loader::elf::parse_interp(bytes, &phdrs).is_some() {
        return Err("動的リンクは未対応".to_string());
    }
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_mips::CpuState>());
    let image_end = phdrs
        .iter()
        .filter(|p| p.seg_type == 1)
        .map(|p| p.vaddr + p.memsz)
        .max()
        .unwrap_or(0);
    polyisa_loader::elf::load_segments(bytes, &phdrs, &mut env.backend.mem)
        .map_err(|e| format!("ELF セグメントの配置に失敗: {e}"))?;
    sys.init_brk(image_end);
    // 初期スタックを組む。エントリ幅は o32/n32 が 4 バイト、n64 が 8 バイト。
    // スタックは 8MB 確保する（x86 経路と同じ。RLIMIT_STACK 既定相当）。
    let top = 0x7fff_0000u64;
    let mut arg_bytes = vec![prog.as_bytes().to_vec()];
    for a in argv {
        arg_bytes.push(a.as_bytes().to_vec());
    }
    let (img, sp) = if class64 {
        polyisa_os_linux::build_initial_stack_endian(
            top,
            &arg_bytes,
            &[],
            &[(6, 0x1000)],
            model.endian,
        )
    } else {
        polyisa_os_linux::build_initial_stack32_endian(
            top,
            &arg_bytes,
            &[],
            &[(6, 0x1000)],
            model.endian,
        )
    };
    const STACK_SIZE: u64 = 8 * 1024 * 1024;
    let base = top - STACK_SIZE;
    let end = top.next_multiple_of(polyisa_mem::PAGE_SIZE);
    let count = (end - base) / polyisa_mem::PAGE_SIZE;
    env.backend
        .mem
        .map(VirtAddr(base), count, Perms(Perms::R.0 | Perms::W.0))
        .map_err(|e| format!("スタックの写像に失敗: {e}"))?;
    env.backend
        .mem
        .write(VirtAddr(sp), &img)
        .map_err(|e| format!("スタックの書き込みに失敗: {e}"))?;
    set_reg(&mut env, 29, sp);
    match run(&mut env, ehdr.entry, model, sys) {
        MipsOutcome::Exit(code) => Ok(code),
        MipsOutcome::Unimplemented { pc, word } => {
            crate::outcome_to_result(Outcome::Unimplemented {
                pc,
                word: u128::from(word),
            })
        }
        MipsOutcome::StepLimit { pc } => crate::outcome_to_result(Outcome::StepLimit { pc }),
        MipsOutcome::Exception(exception) => Err(format!("例外が発生: {exception:?}")),
    }
}
