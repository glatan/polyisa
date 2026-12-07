// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86/x86-64/x32 の ELF ロード・初期スタック構築・CPUID 初期化および実行エントリである。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::TrapHandler;
use polyisa_os_linux::x86::Linux;
use polyisa_sem::Backend;

use super::exec::{
    PROF_X86_AFTERSTEP, PROF_X86_DECODE, PROF_X86_STEP, host_tsc, peak_rss_bytes, run_mode_ex,
    run_mode_x32_ex, x86_prof,
};
use super::jit::run_mode_ex_jit;

/// 実行ファイルのパスを絶対パスにする。/proc/self/exe の readlink は
/// Linux では常に絶対パスを返し、glibc の `_dl_get_origin` は先頭が
/// '/' であることを前提にする。symlink も実 Linux と同じく解決する。
/// 解決に失敗したときだけ cwd との結合に落ちる。
pub(super) fn absolutize_exe_path(prog: &str) -> String {
    if let Ok(p) = std::fs::canonicalize(prog) {
        return p.to_string_lossy().into_owned();
    }
    if prog.starts_with('/') {
        return prog.to_string();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(prog).to_string_lossy().into_owned(),
        Err(_) => prog.to_string(),
    }
}

/// CPUID のリーフ表を機能名集合と識別情報から導出し、CPU 状態へ書き込む。
fn install_cpuid(
    env: &mut BareEnv,
    features: &std::collections::BTreeSet<String>,
    ident: &std::collections::BTreeMap<String, String>,
) {
    let tbl = polyisa_guest_x86::cpuid::derive(features, ident);
    for (i, regs) in tbl.iter().enumerate() {
        for (r, v) in regs.iter().enumerate() {
            env.backend.set(polyisa_guest_x86::sem::cpuid_ref(i, r), *v);
        }
    }
}

/// ELF32 イメージを実行する。`run_elf` の x86 版であり、EM_386 の静的実行を
/// 受け持つ。番号表は 32ビット Linux（i386 ABI）のものを使う。
pub fn run_image_x86_32(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut impl TrapHandler,
) -> Result<u64, String> {
    run_image_x86_32_ex(bytes, prog, argv, sys, polyisa_guest_x86::DEFAULT_FEATS)
}

/// 既定モデルの `CpuSel`（`--cpu` 省略時と同じ解決）。
/// CPUID の導出に使う機能名集合と識別情報の既定値。
pub(super) fn default_sel() -> polyisa_isadl::select::CpuSel {
    polyisa_isadl::select::resolve(
        polyisa_guest_x86::MODEL_DEFS,
        polyisa_guest_x86::FEATURE_DEFS,
        polyisa_guest_x86::FEAT_BITS,
        "",
        &[],
        &[],
    )
    .expect("x86 の既定モデルの解決")
}

/// `run_image_x86_32` に機能集合を渡す（`--cpu` の配線）。
/// CPUID の識別情報は既定モデルのものを使う（`feats` だけを
/// 渡す経路では機能名集合を再現できないため）。
pub fn run_image_x86_32_ex(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut impl TrapHandler,
    feats: u128,
) -> Result<u64, String> {
    let sel = default_sel();
    run_image_x86_32_impl(
        bytes,
        prog,
        argv,
        sys,
        feats,
        &sel.features,
        &sel.ident,
        &polyisa_guest_x86::DEFAULT_PARAMS,
    )
}

/// `run_image_x86_32` に CPU モデルの選択を渡す（`--cpu` の配線）。
/// `None` でも既定モデルを解決し、CPUID の識別情報が空にならない
/// ようにする。
pub fn run_image_x86_32_sel(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut impl TrapHandler,
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let owned;
    let sel = match sel {
        Some(s) => s,
        None => {
            owned = default_sel();
            &owned
        }
    };
    run_image_x86_32_impl(
        bytes,
        prog,
        argv,
        sys,
        sel.feats,
        &sel.features,
        &sel.ident,
        &polyisa_guest_x86::model_params(&sel.name),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_image_x86_32_impl(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut impl TrapHandler,
    feats: u128,
    features: &std::collections::BTreeSet<String>,
    ident: &std::collections::BTreeMap<String, String>,
    params: &polyisa_guest_x86::Params,
) -> Result<u64, String> {
    use polyisa_guest_x86::sem::Gpr;
    use polyisa_mem::{PAGE_SIZE, Perms};

    let ehdr = polyisa_loader::elf::parse_ehdr32(bytes)
        .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?;
    if !ehdr.little {
        return Err("big-endian ELF は未対応".to_string());
    }
    // EM_386=3。Ref: SRC-LINUX (7.3).
    const EM_386: u16 = 3;
    if ehdr.machine != EM_386 {
        return Err(format!("未対応の e_machine: {}", ehdr.machine));
    }
    let phdrs = polyisa_loader::elf::parse_phdrs32(bytes, &ehdr)
        .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?;
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    polyisa_loader::elf::load_segments(bytes, &phdrs, &mut env.backend.mem)
        .map_err(|e| format!("ELF セグメントの配置に失敗: {e}"))?;
    // ヒープの初期ブレークは像末尾（PT_LOAD の最大到達）。brk(0) の問い合わせに答える。
    let mut image_end = 0u64;
    for ph in &phdrs {
        if ph.seg_type != 1 {
            continue;
        }
        image_end = image_end.max(ph.vaddr.saturating_add(ph.memsz));
    }
    sys.init_brk(image_end);
    // 初期スタックを写像する。i386 はエントリ幅 4 バイトの像を使う（動的リンクは後の段階）。
    let top = 0x7fff_0000u64;
    let mut arg_bytes = vec![prog.as_bytes().to_vec()];
    for a in argv {
        arg_bytes.push(a.as_bytes().to_vec());
    }
    // i386 musl は syscall を `call *%gs:0x10`（AT_SYSINFO の vsyscall スタブ）で行う。
    // スタブページを写像し、AT_SYSINFO (32) で番地を知らせる。中身は int 0x80; ret.
    const VSYS_ADDR: u64 = 0xffff_e000;
    let minsigstksz = polyisa_os_linux::x86::min_sigstksz_for_xfeatures(
        polyisa_guest_x86::cpuid::xcomp_supp(features),
    );
    let (img, sp) = polyisa_os_linux::build_initial_stack32(
        top,
        &arg_bytes,
        &[],
        &[(6, 0x1000), (32, VSYS_ADDR), (51, minsigstksz)],
    );
    // スタックは 8MB 確保する (Linux既定と同等)。sub $0x1000,%rsp等の拡張でPageFaultにならないため。
    const STACK_SIZE: u64 = 8 * 1024 * 1024;
    let base = top - STACK_SIZE;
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
    // vsyscall スタブページ（int 0x80; ret）。ELF より後に写像して上書きされないようにする。
    env.backend
        .mem
        .map(
            polyisa_mem::VirtAddr(VSYS_ADDR),
            1,
            Perms(Perms::R.0 | Perms::W.0 | Perms::X.0),
        )
        .map_err(|e| format!("vsyscall ページの写像に失敗: {e}"))?;
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(VSYS_ADDR), &[0xCD, 0x80, 0xC3])
        .map_err(|e| format!("vsyscall ページの書き込みに失敗: {e}"))?;
    env.backend.set(Gpr(4).state(), sp as u32);
    // x87 制御ワードの初期値（丸め最近接の 0x037F）。FNSTCW/FLDCW で使う。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    // EFLAGS: bit1 は常時 1、ユーザーモードでは IF(ring3 では
    // クリア不能)も 1 で始まる。popf と演算 flag 更新はどちらも
    // この 2 ビットを保全するので初期値だけ足せばよい。
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    for i in 0..16usize {
        env.backend.set(
            polyisa_guest_x86::sem::scaledata_qref(i),
            0x7f7f_7f7f_7f7f_7f7f,
        );
    }
    // OSXSAVE=1 を報告するので XCR0 は OS が対応成分を有効化した
    // 後の値で始める（実機のリセット値は 1。AVX モデルでは 7）。
    let supp = polyisa_guest_x86::cpuid::xcomp_supp(features);
    // XTILECFG/XTILEDATA だけは Linux の動的成分として最初は外す。
    // APX EGPR は小さい静的成分なので、対応モデルでは最初から有効。
    let static_supp = supp & !0x16_0000;
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), static_supp);
    env.backend
        .set(polyisa_guest_x86::sem::xcomp_supp_ref(), supp);
    env.backend
        .set(polyisa_guest_x86::sem::xcomp_perm_ref(), static_supp);
    install_cpuid(&mut env, features, ident);
    crate::outcome_to_result(run_mode_ex(
        &mut env,
        ehdr.entry as u32,
        sys,
        1_000_000,
        false,
        feats,
        params,
    ))
}

/// ELF ファイルを実行する。`run_elf` の x86 版である。
pub fn run_elf_x86_32(path: &str, argv: &[String]) -> Result<u64, String> {
    run_elf_x86_32_sel(path, argv, None)
}

/// `run_elf_x86_32` に CPU モデルの選択を渡す（`--cpu` の配線）。
pub fn run_elf_x86_32_sel(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_32();
    run_image_x86_32_sel(&bytes, path, argv, &mut sys, sel)
}

/// ELF32 を実行し、終了コードと fd 1 の出力を返す。ホストの stdout には書かない。
pub fn run_elf_x86_32_captured(path: &str, argv: &[String]) -> Result<(u64, Vec<u8>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_32();
    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    sys.capture_out = Some(std::rc::Rc::clone(&captured));
    let code = run_image_x86_32(&bytes, path, argv, &mut sys)?;
    Ok((code, captured.borrow().clone()))
}

/// ELF64 イメージを実行する。EM_X86_64 の静的実行を受け持つ。
/// 番号表は x86-64 Linux のものを使う。4GB 未満の配置を想定し、
/// RIP 上位と 64ビットスタックは扱わない（静的・非PIE のみ）。
/// ゲスト実行のステップ上限。libtest 級のプログラムは 30M を容易に
/// 超えるため POLYISA_X86_STEPS で引き上げられるようにする。
fn x86_step_limit() -> u64 {
    std::env::var("POLYISA_X86_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30_000_000)
}

pub fn run_image_x86_64(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut Linux,
) -> Result<u64, String> {
    run_image_x86_64_ex(bytes, prog, argv, sys, polyisa_guest_x86::DEFAULT_FEATS)
}

/// `run_image_x86_64` に機能集合を渡す（`--cpu` の配線）。
/// CPUID の識別情報は既定モデルのものを使う。
pub fn run_image_x86_64_ex(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut Linux,
    feats: u128,
) -> Result<u64, String> {
    let sel = default_sel();
    run_image_x86_64_impl(
        bytes,
        prog,
        argv,
        &[],
        sys,
        feats,
        &sel.features,
        &sel.ident,
        None,
        &polyisa_guest_x86::DEFAULT_PARAMS,
        false,
    )
}

/// `run_image_x86_64` に CPU モデルの選択を渡す（`--cpu` の配線）。
/// `None` でも既定モデルを解決する。
pub fn run_image_x86_64_sel(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut Linux,
    sel: Option<&polyisa_isadl::select::CpuSel>,
    jit: Option<&mut polyisa_jit::Jit>,
) -> Result<u64, String> {
    run_image_x86_64_sel_env(bytes, prog, argv, &[], sys, sel, jit)
}

/// `run_image_x86_64_sel` に初期環境変数を添える形。
/// `envp` は `KEY=VALUE` 形式の配列で、ゲストの初期スタックへ載る。
#[allow(clippy::too_many_arguments)]
pub fn run_image_x86_64_sel_env(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    envp: &[String],
    sys: &mut Linux,
    sel: Option<&polyisa_isadl::select::CpuSel>,
    jit: Option<&mut polyisa_jit::Jit>,
) -> Result<u64, String> {
    let owned;
    let sel = match sel {
        Some(s) => s,
        None => {
            owned = default_sel();
            &owned
        }
    };
    run_image_x86_64_impl(
        bytes,
        prog,
        argv,
        envp,
        sys,
        sel.feats,
        &sel.features,
        &sel.ident,
        jit,
        &polyisa_guest_x86::model_params(&sel.name),
        false,
    )
}

/// ELF32 + EM_X86_64 の x32（ILP32）イメージを実行する。
/// `sys` は `Linux::x86_x32()` で作ったものを渡す。
/// 命令は 64 ビットモード、ポインタ幅と実効アドレスは 32 ビット。
pub fn run_image_x86_x32_sel(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut Linux,
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let owned;
    let sel = match sel {
        Some(s) => s,
        None => {
            owned = default_sel();
            &owned
        }
    };
    run_image_x86_64_impl(
        bytes,
        prog,
        argv,
        &[],
        sys,
        sel.feats,
        &sel.features,
        &sel.ident,
        None,
        &polyisa_guest_x86::model_params(&sel.name),
        true,
    )
}

/// x32 の ELF ファイルを実行する。`run_elf_x86_64_sel` の x32 版。
pub fn run_elf_x86_x32_sel(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_x32();
    run_image_x86_x32_sel(&bytes, path, argv, &mut sys, sel)
}

/// x32 の ELF を実行し、終了コードと fd 1 の出力を返す。ホストの stdout には書かない。
pub fn run_elf_x86_x32_captured(path: &str, argv: &[String]) -> Result<(u64, Vec<u8>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_x32();
    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    sys.capture_out = Some(std::rc::Rc::clone(&captured));
    let code = run_image_x86_x32_sel(&bytes, path, argv, &mut sys, None)?;
    Ok((code, captured.borrow().clone()))
}

/// `run_image_x86_64_ex` の実体。`jit` があればブロック実行経路を使う。
/// `x32` のときは ELFCLASS32 の像を 64 ビットモードで実行し、
/// ポインタ幅と実効アドレスは 32 ビットに絞る。
#[allow(clippy::too_many_arguments)]
pub(super) fn run_image_x86_64_impl(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    envp: &[String],
    sys: &mut Linux,
    feats: u128,
    features: &std::collections::BTreeSet<String>,
    ident: &std::collections::BTreeMap<String, String>,
    jit: Option<&mut polyisa_jit::Jit>,
    params: &polyisa_guest_x86::Params,
    x32: bool,
) -> Result<u64, String> {
    use polyisa_guest_x86::sem::Gpr;
    use polyisa_mem::{PAGE_SIZE, Perms};

    if sys.is_x32() != x32 {
        return Err("バイナリの ABI とシステムコールハンドラが一致しない".to_string());
    }
    // x32 は ELFCLASS32 + EM_X86_64。Ref: SRC-LINUX (7.3)。
    let ehdr = if x32 {
        polyisa_loader::elf::parse_ehdr32(bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    } else {
        polyisa_loader::elf::parse_ehdr(bytes)
            .map_err(|e| format!("ELF ヘッダの解析に失敗: {e}"))?
    };
    if !ehdr.little {
        return Err("big-endian ELF は未対応".to_string());
    }
    // EM_X86_64=62。Ref: SRC-LINUX (7.3).
    const EM_X86_64: u16 = 62;
    if ehdr.machine != EM_X86_64 {
        return Err(format!("未対応の e_machine: {}", ehdr.machine));
    }
    let phdrs = if x32 {
        polyisa_loader::elf::parse_phdrs32(bytes, &ehdr)
            .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?
    } else {
        polyisa_loader::elf::parse_phdrs(bytes, &ehdr)
            .map_err(|e| format!("ELF プログラムヘッダの解析に失敗: {e}"))?
    };
    // GNU_PROPERTY_X86_* の要求を CPU モデルと突き合わせる。
    // 不足は拒否ではなく警告にとどめる（cpu-models.md の規約）。
    check_gnu_properties(bytes, &phdrs, ehdr.little, features);
    // ET_DYN の主像は固定基盤へ寄せる（PIE）。ET_EXEC は p_vaddr どおり。
    // x86-64 は EIP u32 制約から低メモリに置く（D0 の配置政策）。
    const MAIN_DYN_BASE: u64 = 0x40_0000;
    const ET_DYN: u16 = 3;
    let min_vaddr = phdrs
        .iter()
        .filter(|p| p.seg_type == 1)
        .map(|p| p.vaddr & !(PAGE_SIZE - 1))
        .min()
        .unwrap_or(0);
    let main_bias = if ehdr.file_type == ET_DYN {
        MAIN_DYN_BASE - min_vaddr
    } else {
        0
    };
    let mut env = BareEnv::new(core::mem::size_of::<polyisa_guest_x86::CpuState>());
    polyisa_loader::elf::load_segments_bias(bytes, &phdrs, &mut env.backend.mem, main_bias)
        .map_err(|e| format!("ELF セグメントの配置に失敗: {e}"))?;
    // ヒープの初期ブレークは像末尾（PT_LOAD の最大到達）。brk(0) の問い合わせに答える。
    let mut image_end = 0u64;
    for ph in &phdrs {
        if ph.seg_type != 1 {
            continue;
        }
        image_end = image_end.max(ph.vaddr.saturating_add(ph.memsz));
    }
    image_end += main_bias;
    sys.init_brk(image_end);
    sys.exe_path = absolutize_exe_path(prog);
    let top = 0x7fff_0000u64;
    let mut arg_bytes = vec![prog.as_bytes().to_vec()];
    for a in argv {
        arg_bytes.push(a.as_bytes().to_vec());
    }
    let env_bytes: Vec<Vec<u8>> = envp.iter().map(|e| e.as_bytes().to_vec()).collect();
    // x32 のスタック項目は 32 ビット幅（ポインタが 4 バイトの ILP32）。
    let minsigstksz = polyisa_os_linux::x86::min_sigstksz_for_xfeatures(
        polyisa_guest_x86::cpuid::xcomp_supp(features),
    );
    // auxv。musl 等の静的初期化は AT_PHDR 系から PT_TLS/PT_GNU_STACK
    // を探すので供給する。phdr 表のゲスト内番地は先頭の PT_LOAD が
    // 覆うのが普通だが、覆わない最小像は像の直前へ表だけ別置きする
    // （aarch64 経路と同じ処理。Ref: SPEC-ELF-GABI）。
    let phdr_addr = match phdrs
        .iter()
        .find(|p| p.seg_type == 1 && p.offset <= ehdr.phoff && ehdr.phoff < p.offset + p.filesz)
    {
        Some(p) => main_bias + p.vaddr + (ehdr.phoff - p.offset),
        None => {
            let at = (main_bias + min_vaddr)
                .checked_sub(PAGE_SIZE)
                .ok_or_else(|| "phdr 表の置き場がない".to_string())?;
            let lo = ehdr.phoff as usize;
            let hi = lo + ehdr.phnum as usize * if x32 { 32 } else { 56 };
            env.backend
                .mem
                .map(polyisa_mem::VirtAddr(at), 1, Perms::RW)
                .map_err(|_| "phdr 表の写像に失敗".to_string())?;
            env.backend
                .mem
                .write(polyisa_mem::VirtAddr(at), &bytes[lo..hi])
                .map_err(|_| "phdr 表の書き込みに失敗".to_string())?;
            let _ = env
                .backend
                .mem
                .protect(polyisa_mem::VirtAddr(at), 1, Perms::R);
            at
        }
    };
    // PT_INTERP の動的ローダを像として読み、その入口から始める。
    // x86-64 は INTERP_BASE=0x6000_0000（D0 の配置政策。brk 到達より上、
    // 主スタックより下）。root 指定時はゲスト名前空間で解決する。
    // Ref: SPEC-ELF-GABI (Edition 4.1＋2001-04-24 DRAFT).
    const INTERP_BASE: u64 = 0x6000_0000;
    let interp_path = polyisa_loader::elf::parse_interp(bytes, &phdrs);
    let (entry, interp_bias) = if let Some(gpath) = interp_path {
        if x32 {
            return Err("x32 の動的リンクは対象外".to_string());
        }
        let root = sys.guest_root().to_string();
        let host = if root.is_empty() {
            gpath.clone()
        } else {
            polyisa_os_linux::guest_path::resolve_guest_path(&root, "/", &gpath).ok_or_else(
                || format!("動的リンカ {gpath}: ゲストルート（--root）外を指している"),
            )?
        };
        let ibytes =
            std::fs::read(&host).map_err(|e| format!("動的リンカ {host} を読み込めない: {e}"))?;
        if !matches!(ibytes.get(4), Some(2)) {
            return Err(format!("動的リンカ {host} は ELFCLASS64 ではない"));
        }
        let iehdr = polyisa_loader::elf::parse_ehdr(&ibytes)
            .map_err(|e| format!("動的リンカの ELF ヘッダ解析に失敗: {e}"))?;
        if !iehdr.little || iehdr.machine != EM_X86_64 {
            return Err(format!("動的リンカ {host} は x86-64 の ELF ではない"));
        }
        let iphdrs = polyisa_loader::elf::parse_phdrs(&ibytes, &iehdr)
            .map_err(|e| format!("動的リンカの ELF プログラムヘッダ解析に失敗: {e}"))?;
        let imin = iphdrs
            .iter()
            .filter(|p| p.seg_type == 1)
            .map(|p| p.vaddr & !(PAGE_SIZE - 1))
            .min()
            .unwrap_or(0);
        let ibias = if iehdr.file_type == ET_DYN {
            INTERP_BASE - imin
        } else {
            0
        };
        polyisa_loader::elf::load_segments_bias(&ibytes, &iphdrs, &mut env.backend.mem, ibias)
            .map_err(|e| format!("動的リンカの ELF セグメント配置に失敗: {e}"))?;
        (ibias + iehdr.entry, ibias)
    } else {
        (main_bias + ehdr.entry, 0)
    };
    if entry > u64::from(u32::MAX) {
        return Err("4GiB 以上の entry は未対応（EIP u32 制約）".to_string());
    }
    let mut auxv = vec![
        (3, phdr_addr),                     // AT_PHDR
        (4, if x32 { 32 } else { 56 }),     // AT_PHENT
        (5, u64::from(phdrs.len() as u16)), // AT_PHNUM
        (6, 0x1000),                        // AT_PAGESZ
        (9, main_bias + ehdr.entry),        // AT_ENTRY
        (11, 0),                            // AT_UID
        (12, 0),                            // AT_EUID
        (13, 0),                            // AT_GID
        (14, 0),                            // AT_EGID
        (51, minsigstksz),                  // AT_MINSIGSTKSZ
    ];
    if interp_bias != 0 {
        auxv.push((7, interp_bias)); // AT_BASE
    }
    let (img, sp) = if x32 {
        polyisa_os_linux::build_initial_stack32(top, &arg_bytes, &env_bytes, &auxv)
    } else {
        polyisa_os_linux::build_initial_stack(top, &arg_bytes, &env_bytes, &auxv)
    };
    // スタックは 8MB 確保する (Linux既定と同等)。sub $0x1000,%rsp等の拡張でPageFaultにならないため。
    const STACK_SIZE: u64 = 8 * 1024 * 1024;
    let base = top - STACK_SIZE;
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
    // x86-64 の vsyscall ページ。call で飛んでくる呼び出しを
    // `mov eax,nr; syscall; ret` スタブ経由で OS パーソナリティへ回す。
    // ELF より後に写像して上書きされないようにする（i386 と同じ規則）。
    polyisa_os_linux::x86::map_vsyscall_page(&mut env.backend.mem)
        .map_err(|e| format!("vsyscall ページの写像に失敗: {e}"))?;
    polyisa_guest_x86::sem::write64(&mut env.backend, Gpr(4), sp);
    // x87 制御ワードの初期値（丸め最近接の 0x037F）。FNSTCW/FLDCW で使う。
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend
        .set(polyisa_guest_x86::sem::ftw_ref(), 0xffffu16);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    // EFLAGS: bit1 は常時 1、ユーザーモードでは IF(ring3 では
    // クリア不能)も 1 で始まる。popf と演算 flag 更新はどちらも
    // この 2 ビットを保全するので初期値だけ足せばよい。
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), 0x202);
    for i in 0..16usize {
        env.backend.set(
            polyisa_guest_x86::sem::scaledata_qref(i),
            0x7f7f_7f7f_7f7f_7f7f,
        );
    }
    // OSXSAVE=1 を報告するので XCR0 は OS が対応成分を有効化した
    // 後の値で始める（実機のリセット値は 1。AVX モデルでは 7）。
    let supp = polyisa_guest_x86::cpuid::xcomp_supp(features);
    // XTILECFG/XTILEDATA だけは Linux の動的成分として最初は外す。
    // APX EGPR は小さい静的成分なので、対応モデルでは最初から有効。
    let static_supp = supp & !0x16_0000;
    env.backend
        .set(polyisa_guest_x86::sem::xcr0_ref(), static_supp);
    env.backend
        .set(polyisa_guest_x86::sem::xcomp_supp_ref(), supp);
    env.backend
        .set(polyisa_guest_x86::sem::xcomp_perm_ref(), static_supp);
    install_cpuid(&mut env, features, ident);
    let wall_start = std::time::Instant::now();
    // POLYISA_JIT_PROF の分解表用に wall を rdtsc でも採る。
    let wall_tsc0 = host_tsc();
    let mut jit_stats: Option<(usize, u64, u64, u64, u64, u64)> = None;
    let mut jit_sec_stats = (0u64, 0u64);
    let mut jit_sec_miss_kinds = (0u64, 0u64, 0u64);
    let mut jit_sec_entries = 0usize;
    let mut jit_sec_evicted = 0u64;
    let mut jit_sec_dropped = 0u64;
    let out = if x32 {
        // JIT 経路は x32 未対応。64 ビットモード・32 ビットアドレス幅で逐次実行。
        run_mode_x32_ex(&mut env, entry as u32, sys, x86_step_limit(), feats, params)
    } else {
        match jit {
            Some(jit) => {
                let o = run_mode_ex_jit(
                    &mut env,
                    entry as u32,
                    sys,
                    x86_step_limit(),
                    true,
                    feats,
                    params,
                    jit,
                );
                let (ran, ir) = jit.stats();
                jit_stats = Some((
                    jit.compiled(),
                    ran,
                    ir,
                    jit.mc_ran(),
                    jit.mc_calls(),
                    jit.mc_patched(),
                ));
                jit_sec_stats = jit.sec_stats();
                jit_sec_miss_kinds = jit.sec_miss_kinds();
                jit_sec_entries = jit.sec_entries();
                jit_sec_evicted += jit.sec_evicted();
                jit_sec_dropped += jit.sec_dropped();
                eprintln!("stats: jitmem {}", jit.mem_report());
                eprintln!("stats: m6 {}", jit.m6_report());
                eprintln!(
                    "stats: chains={} avg_len={:.2}",
                    jit.chains(),
                    jit.stats().0 as f64 / jit.chains().max(1) as f64
                );
                let (mono, poly) = jit.chain_stats();
                if mono + poly > 0 {
                    eprintln!(
                        "stats: chain mono={mono} poly={poly} mono_ratio={:.3}",
                        mono as f64 / (mono + poly) as f64
                    );
                    eprintln!(
                        "stats: hook unres={} alt={} stale={} cold={}",
                        polyisa_jit::CHAIN_UNRES.load(core::sync::atomic::Ordering::Relaxed),
                        polyisa_jit::CHAIN_ALT.load(core::sync::atomic::Ordering::Relaxed),
                        polyisa_jit::CHAIN_STALE.load(core::sync::atomic::Ordering::Relaxed),
                        polyisa_jit::CHAIN_COLD.load(core::sync::atomic::Ordering::Relaxed),
                    );
                }
                o
            }
            None => run_mode_ex(
                &mut env,
                entry as u32,
                sys,
                x86_step_limit(),
                true,
                feats,
                params,
            ),
        }
    };
    if std::env::var_os("POLYISA_STATS").is_some() {
        let wall = wall_start.elapsed();
        // JIT 経路の steps はブロック数（1 ブロック = 1 カウント）。
        // インタプリタ経路は命令数。同一バイナリの命令数は決定的なので
        // スループット比較はインタプリタの計数を基準にできる。
        let unit = if jit_stats.is_some() {
            "blocks"
        } else {
            "insns"
        };
        eprintln!(
            "stats: {unit}={} wall={wall:.3?} rate={:.1}M/s",
            env.steps,
            env.steps as f64 / wall.as_secs_f64() / 1e6,
        );
        if let Some(j) = &jit_stats {
            eprintln!(
                "stats: jit compiled={} ran={} ir_interp={} mc={} mcalls={} mpatched={}",
                j.0, j.1, j.2, j.3, j.4, j.5
            );
            let (hit, miss) = jit_sec_stats;
            eprintln!(
                "stats: jit_sec hit={hit} miss={miss} entries={} evicted={jit_sec_evicted} dropped={jit_sec_dropped}",
                jit_sec_entries
            );
            eprintln!(
                "stats: jit_sec_miss noent={} seg={} hash={}",
                jit_sec_miss_kinds.0, jit_sec_miss_kinds.1, jit_sec_miss_kinds.2
            );
            eprintln!(
                "stats: prof_guest_ticks={}",
                polyisa_jit::PROF_GUEST.load(core::sync::atomic::Ordering::Relaxed)
            );
            eprintln!(
                "stats: prof_compile ticks={} count={}",
                polyisa_jit::PROF_COMPILE_TICKS.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_COMPILE_COUNT.load(core::sync::atomic::Ordering::Relaxed)
            );
            eprintln!(
                "stats: prof_compile_phases pass1={} pass2={} mem={}",
                polyisa_jit::PROF_C_PASS1.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_C_PASS2.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_C_MEM.load(core::sync::atomic::Ordering::Relaxed)
            );
            eprintln!(
                "stats: ir_ops={}",
                polyisa_jit::PROF_IR_OPS.load(core::sync::atomic::Ordering::Relaxed)
            );
            // cold compile の wall 分解（POLYISA_JIT_PROF）。
            // guest+ir+record+compile+sec+interp は互いに素な区間で、
            // exec − その和が dispatch・帳簿の残りになる。mem は
            // これらを跨ぐ包括量（重複して数えられる）。hook は
            // guest の内訳。wall_ticks は分解と同じ単位の総量。
            eprintln!(
                "stats: prof_wall_ticks={}",
                host_tsc().wrapping_sub(wall_tsc0)
            );
            eprintln!(
                "stats: prof_exec={} prof_ir={} prof_record={} prof_sec={} prof_interp={} prof_sched={}",
                polyisa_jit::PROF_EXEC.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_IR.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_RECORD.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_SEC.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_INTERP.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_SCHED.load(core::sync::atomic::Ordering::Relaxed),
            );
            // record の内訳（rdtsc）と optimize の pass 別内訳（ns）。
            eprintln!(
                "stats: prof_record_n={} r_decode={} r_emit={} r_opt={}",
                polyisa_jit::PROF_RECORD_N.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_R_DECODE.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_R_EMIT.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_jit::PROF_R_OPT.load(core::sync::atomic::Ordering::Relaxed),
            );
            eprintln!(
                "stats: sched_prof deliver_ns={} quantum_ns={} calls={}",
                polyisa_os_linux::x86::sys::SCHED_PROF[0]
                    .load(core::sync::atomic::Ordering::Relaxed),
                polyisa_os_linux::x86::sys::SCHED_PROF[1]
                    .load(core::sync::atomic::Ordering::Relaxed),
                polyisa_os_linux::x86::sys::SCHED_PROF[2]
                    .load(core::sync::atomic::Ordering::Relaxed),
            );
            eprintln!(
                "stats: sched_prof2 preempt_calls={} preempt_ns={} swaps={}",
                polyisa_os_linux::x86::sys::SCHED_PROF2[0]
                    .load(core::sync::atomic::Ordering::Relaxed),
                polyisa_os_linux::x86::sys::SCHED_PROF2[1]
                    .load(core::sync::atomic::Ordering::Relaxed),
                polyisa_os_linux::x86::sys::SCHED_PROF2[2]
                    .load(core::sync::atomic::Ordering::Relaxed),
            );
            eprintln!(
                "stats: opt_passes_ns flags={} simplify={} cse={} dse={} dce={}",
                polyisa_ir::opt::OPT_PASS_NANOS[0].load(core::sync::atomic::Ordering::Relaxed),
                polyisa_ir::opt::OPT_PASS_NANOS[1].load(core::sync::atomic::Ordering::Relaxed),
                polyisa_ir::opt::OPT_PASS_NANOS[2].load(core::sync::atomic::Ordering::Relaxed),
                polyisa_ir::opt::OPT_PASS_NANOS[3].load(core::sync::atomic::Ordering::Relaxed),
                polyisa_ir::opt::OPT_PASS_NANOS[4].load(core::sync::atomic::Ordering::Relaxed),
            );
            eprintln!(
                "stats: prof_hook={} mem_time read={:?} write={:?}",
                polyisa_jit::PROF_HOOK.load(core::sync::atomic::Ordering::Relaxed),
                polyisa_mem::mem_access_time().0,
                polyisa_mem::mem_access_time().1
            );
            {
                use core::sync::atomic::Ordering::Relaxed as R;
                eprintln!(
                    "stats: memfast blocks={} ld={} st={}",
                    polyisa_jit::MEMFAST_BLOCKS.load(R),
                    polyisa_jit::MEMFAST_LD.load(R),
                    polyisa_jit::MEMFAST_ST.load(R),
                );
                eprintln!(
                    "stats: flagfuse hit={} miss={} fail={} ticks={}",
                    polyisa_jit::PROF_FUSE_HIT.load(R),
                    polyisa_jit::PROF_FUSE_MISS.load(R),
                    polyisa_jit::PROF_FUSE_FAIL.load(R),
                    polyisa_jit::PROF_FUSE_TICKS.load(R),
                );
                eprintln!(
                    "stats: memprof blks={} ld={}(same={} any={} prev={}) st={}(same={} any={} prev={})",
                    polyisa_ir::exec::MEMPROF_BLKS.load(R),
                    polyisa_ir::exec::MEMPROF_LD.load(R),
                    polyisa_ir::exec::MEMPROF_LD_SAME.load(R),
                    polyisa_ir::exec::MEMPROF_LD_ANY.load(R),
                    polyisa_ir::exec::MEMPROF_LD_PREV.load(R),
                    polyisa_ir::exec::MEMPROF_ST.load(R),
                    polyisa_ir::exec::MEMPROF_ST_SAME.load(R),
                    polyisa_ir::exec::MEMPROF_ST_ANY.load(R),
                    polyisa_ir::exec::MEMPROF_ST_PREV.load(R),
                );
            }
        }
        if std::env::var_os("POLYISA_RT_COUNT").is_some() {
            for (name, n) in polyisa_jit::rt_counts_dump().iter().take(16) {
                eprintln!("stats: rt {name}={n}");
            }
            let sw = polyisa_jit::rt_store_widths();
            eprintln!(
                "stats: rt_store_w w8={} w16={} w32={} w64={} w128={} other={}",
                sw[0], sw[1], sw[2], sw[3], sw[4], sw[5]
            );
        }
        {
            let (r, w) = polyisa_mem::access_counts();
            let (th, tm) = polyisa_mem::tlb_counts();
            let (lp, lb) = polyisa_mem::lazy_fill_counts();
            eprintln!("stats: mem reads={r} writes={w} tlb_hits={th} tlb_misses={tm}");
            eprintln!("stats: lazy_fill pages={lp} bytes={lb}");
            let (fl, flb, fa, ff) = polyisa_mem::frame_counts();
            eprintln!(
                "stats: frames live={fl} live_bytes={flb} allocs={fa} frees={ff} live_peak_bytes={}",
                polyisa_mem::frame_live_bytes_peak()
            );
            if x86_prof() {
                eprintln!(
                    "stats: x86_interp_ticks step={} decode={} afterstep={}",
                    PROF_X86_STEP.load(core::sync::atomic::Ordering::Relaxed),
                    PROF_X86_DECODE.load(core::sync::atomic::Ordering::Relaxed),
                    PROF_X86_AFTERSTEP.load(core::sync::atomic::Ordering::Relaxed),
                );
            }
            if let Some(hwm) = peak_rss_bytes() {
                eprintln!("stats: peak_rss_bytes={hwm}");
            }
            let (mu, mf, mh) = polyisa_host::malloc_stats();
            eprintln!("stats: malloc used={mu} arena_free={mf} mmap_chunks={mh}");
            eprintln!(
                "stats: mem_layout page_entries={} mem_instances={}",
                polyisa_mem::page_entry_count(),
                polyisa_mem::mem_instance_count()
            );
            eprintln!("stats: syscall_time={:?}", sys.syscall_time);
        }
        if let Some(agg) = &sys.agg {
            let a = agg.borrow();
            eprintln!(
                "stats: agg insns={} syscall_time={:?} mmap_pread={} mmap_copy={} mmap_time={:?}",
                a.insn_exited + env.steps,
                a.syscall_time,
                a.mmap_pread_bytes,
                a.mmap_copy_bytes,
                a.mmap_time
            );
            let total: u64 = a.syscalls.values().sum();
            eprintln!("stats: agg syscalls total={total}");
            {
                let s = &a.spawn;
                let dur = |ns: u64| std::time::Duration::from_nanos(ns);
                eprintln!(
                    "stats: spawn n_fork={} n_thread={} n_vfork={} n_exec={} env_clone={:?} mem_fork={:?} dup={:?} exec_read={:?} exec_read_mb={:.1} elfload={:?}",
                    s.n_fork,
                    s.n_thread,
                    s.n_vfork,
                    s.n_exec,
                    dur(s.env_clone_ns),
                    dur(s.mem_fork_ns),
                    dur(s.dup_ns),
                    dur(s.exec_read_ns),
                    s.exec_read_bytes as f64 / 1e6,
                    dur(s.exec_elfload_ns),
                );
            }
            let mut tv: Vec<(u64, std::time::Duration)> =
                a.syscall_time_by_nr.iter().map(|(k, v)| (*k, *v)).collect();
            tv.sort_by_key(|(_, d)| core::cmp::Reverse(*d));
            for (nr, d) in tv.iter().take(10) {
                let nm = polyisa_os_linux::syscall_name(
                    if x32 {
                        polyisa_os_linux::GuestAbi::X32Linux
                    } else {
                        polyisa_os_linux::GuestAbi::X86_64Linux
                    },
                    *nr,
                );
                let cnt = a.syscalls.get(nr).copied().unwrap_or(0);
                eprintln!(
                    "stats: agg syscall_time {}({nr})={d:?} n={cnt}",
                    nm.unwrap_or("?")
                );
            }
        }
        if let Some(counts) = &sys.syscall_counts {
            let total: u64 = counts.values().sum();
            eprintln!("stats: syscalls total={total}");
            let mut v: Vec<(u64, u64)> = counts.iter().map(|(k, n)| (*k, *n)).collect();
            v.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
            for (nr, n) in v.iter().take(12) {
                let nm = polyisa_os_linux::syscall_name(
                    if x32 {
                        polyisa_os_linux::GuestAbi::X32Linux
                    } else {
                        polyisa_os_linux::GuestAbi::X86_64Linux
                    },
                    *nr,
                );
                eprintln!("stats:   {nr}({}) x{n}", nm.unwrap_or("?"));
            }
        }
    }
    crate::outcome_to_result(out)
}

/// `PT_GNU_PROPERTY` の `GNU_PROPERTY_X86_*` が要求する機能を
/// CPU モデルの機能集合と突き合わせ、足りない機能を警告として出す。
fn check_gnu_properties(
    bytes: &[u8],
    phdrs: &[polyisa_loader::elf::Phdr],
    little: bool,
    features: &std::collections::BTreeSet<String>,
) {
    use polyisa_loader::elf::{
        GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_2_NEEDED,
        GNU_PROPERTY_X86_FEATURE_2_USED, GNU_PROPERTY_X86_ISA_1_NEEDED,
        GNU_PROPERTY_X86_ISA_1_USED, gnu_properties,
    };
    // FEATURE_1_AND: 立っている全ビットの機能を必要とする。
    // 値はカーネルが CET の判定に使うもの（Ref: SRC-LINUX）。
    const F1: &[(u64, &str)] = &[(0x1, "cet_ibt"), (0x2, "cet_ss")];
    // FEATURE_2_USED/NEEDED: プログラムが使うレジスタ状態の成分。
    // bit0 (X86) は基本機能で常に立つ。XSAVEC はモデルにない。
    const F2: &[(u64, &str)] = &[
        (0x2, "fpu"),        // X87
        (0x4, "mmx"),        // MMX
        (0x8, "sse"),        // XMM
        (0x10, "avx"),       // YMM
        (0x20, "avx512f"),   // ZMM
        (0x40, "fxsr"),      // FXSR
        (0x80, "xsave"),     // XSAVE
        (0x100, "xsaveopt"), // XSAVEOPT
        (0x400, "amx_tile"), // TMM
        (0x800, "avx512f"),  // MASK（AVX512 マスクレジスタ）
    ];
    // ISA_1_USED/NEEDED: マイクロアーキテクチャ水準（x86-64-v*）。
    const ISA_BASELINE: &[&str] = &["cmov", "cx8", "fpu", "mmx", "fxsr", "sse2"];
    const ISA_V2: &[&str] = &[
        "cx16", "lahf_lm", "popcnt", "sse3", "ssse3", "sse4_1", "sse4_2",
    ];
    const ISA_V3: &[&str] = &[
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "lzcnt", "movbe", "xsave",
    ];
    const ISA_V4: &[&str] = &["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];
    const ISA_LEVELS: &[(u64, &str, &[&str])] = &[
        (0x1, "x86-64", ISA_BASELINE),
        (0x2, "x86-64-v2", ISA_V2),
        (0x4, "x86-64-v3", ISA_V3),
        (0x8, "x86-64-v4", ISA_V4),
    ];
    for (ty, val) in gnu_properties(bytes, phdrs, little) {
        match ty {
            GNU_PROPERTY_X86_FEATURE_1_AND
            | GNU_PROPERTY_X86_FEATURE_2_USED
            | GNU_PROPERTY_X86_FEATURE_2_NEEDED => {
                let (label, table) = match ty {
                    GNU_PROPERTY_X86_FEATURE_1_AND => ("FEATURE_1_AND", F1),
                    GNU_PROPERTY_X86_FEATURE_2_USED => ("FEATURE_2_USED", F2),
                    _ => ("FEATURE_2_NEEDED", F2),
                };
                let mut rest = val;
                for &(bit, name) in table {
                    if rest & bit == 0 {
                        continue;
                    }
                    rest &= !bit;
                    if !features.contains(name) {
                        eprintln!("警告: ELF は {label} で {name} を要求するが CPU モデルにない");
                    }
                }
                // bit0（X86）は常に立つ基本機能ビット。残りは未知ビットとして報告。
                rest &= !1u64;
                if rest != 0 {
                    eprintln!("警告: ELF は {label} で未対応の機能ビット {rest:#x} を要求する");
                }
            }
            GNU_PROPERTY_X86_ISA_1_USED | GNU_PROPERTY_X86_ISA_1_NEEDED => {
                let label = if ty == GNU_PROPERTY_X86_ISA_1_USED {
                    "ISA_1_USED"
                } else {
                    "ISA_1_NEEDED"
                };
                // 水準は累積（v3 は baseline・v2 を含む）なので、
                // 立った最上位の水準まで下位の全機能を検査する。
                let mut rest = val;
                let mut top = 0usize;
                for (i, &(bit, _, _)) in ISA_LEVELS.iter().enumerate() {
                    if rest & bit != 0 {
                        rest &= !bit;
                        top = i + 1;
                    }
                }
                for &(.., level, feats) in &ISA_LEVELS[..top] {
                    for name in feats {
                        if !features.contains(*name) {
                            eprintln!(
                                "警告: ELF は {label} で {level} を要求するが CPU モデルに {name} がない"
                            );
                        }
                    }
                }
                if rest != 0 {
                    eprintln!("警告: ELF は {label} で未対応の水準ビット {rest:#x} を要求する");
                }
            }
            _ => {}
        }
    }
}
/// ELF64 ファイルを実行する。`run_elf_x86_32` の x86-64 版である。
pub fn run_elf_x86_64(path: &str, argv: &[String]) -> Result<u64, String> {
    run_elf_x86_64_sel(path, argv, None)
}

/// `run_elf_x86_64` に CPU モデルの選択を渡す（`--cpu` の配線）。
pub fn run_elf_x86_64_sel(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
) -> Result<u64, String> {
    run_elf_x86_64_root(path, argv, sel, None)
}

/// `run_elf_x86_64_sel` にゲストルートを添える形（`--root` の配線）。
/// `root` 指定時は `path` と PT_INTERP のローダをゲストの名前空間で
/// 解決し、syscall 経路のパス解決もルート内に閉じる。
pub fn run_elf_x86_64_root(
    path: &str,
    argv: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
    root: Option<&str>,
) -> Result<u64, String> {
    run_elf_x86_64_root_env(path, argv, &[], sel, root)
}

/// `run_elf_x86_64_root` に初期環境変数を添える形（`--env` の配線）。
pub fn run_elf_x86_64_root_env(
    path: &str,
    argv: &[String],
    envp: &[String],
    sel: Option<&polyisa_isadl::select::CpuSel>,
    root: Option<&str>,
) -> Result<u64, String> {
    let host = match root {
        Some(r) => polyisa_os_linux::guest_path::resolve_guest_path(r, "/", path)
            .ok_or_else(|| format!("{path}: ゲストルート（--root）外を指している"))?,
        None => path.to_string(),
    };
    let bytes = std::fs::read(&host).map_err(|e| format!("{host} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_64();
    if let Some(r) = root {
        sys.set_guest_root(r);
    }
    // JIT は `POLYISA_JIT` 指定時のみ opt-in。既定はインタプリタ。
    let mut jit_owned = polyisa_jit::Jit::new();
    let jit = if crate::jit_enabled() {
        Some(&mut jit_owned)
    } else {
        None
    };
    run_image_x86_64_sel_env(&bytes, path, argv, envp, &mut sys, sel, jit)
}

/// ELF64 を実行し、終了コードと fd 1 の出力を返す。ホストの stdout には書かない。
pub fn run_elf_x86_64_captured(path: &str, argv: &[String]) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_captured_in(path, argv, &[])
}

/// 標準入力へ `stdin` を渡して ELF64 を実行し、終了コードと fd 1 の出力を返す。
pub fn run_elf_x86_64_captured_in(
    path: &str,
    argv: &[String],
    stdin: &[u8],
) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_at(path, argv, stdin, None)
}

/// 作業ディレクトリを `dir` にして ELF64 を実行し、終了コードと fd 1 の出力を返す。
pub fn run_elf_x86_64_captured_dir(
    path: &str,
    argv: &[String],
    dir: &str,
) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_at(path, argv, &[], Some(dir))
}

/// 作業ディレクトリと標準入力を渡して ELF64 を実行する。
pub fn run_elf_x86_64_captured_dir_in(
    path: &str,
    argv: &[String],
    dir: &str,
    stdin: &[u8],
) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_at(path, argv, stdin, Some(dir))
}

fn run_elf_x86_64_at(
    path: &str,
    argv: &[String],
    stdin: &[u8],
    dir: Option<&str>,
) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_at_root(path, argv, stdin, dir, None)
}

/// `run_elf_x86_64_at` にゲストルートを添える形。root 指定時は
/// `path` をゲストの名前空間で解決し、syscall 経路もルートに閉じる。
fn run_elf_x86_64_at_root(
    path: &str,
    argv: &[String],
    stdin: &[u8],
    dir: Option<&str>,
    root: Option<&str>,
) -> Result<(u64, Vec<u8>), String> {
    let host = match root {
        Some(r) => polyisa_os_linux::guest_path::resolve_guest_path(r, "/", path)
            .ok_or_else(|| format!("{path}: ゲストルート（--root）外を指している"))?,
        None => path.to_string(),
    };
    let bytes = std::fs::read(&host).map_err(|e| format!("{host} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_64();
    if let Some(r) = root {
        sys.set_guest_root(r);
    }
    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    sys.capture_out = Some(std::rc::Rc::clone(&captured));
    sys.stdin_buf = stdin.to_vec();
    if let Some(dir) = dir {
        sys.cwd = dir.to_string();
    }
    let code = run_image_x86_64(&bytes, path, argv, &mut sys)?;
    Ok((code, captured.borrow().clone()))
}

/// ゲストルート指定で ELF64 を実行し、終了コードと fd 1 の出力を返す。
/// musl dynamic の検証に使う。
pub fn run_elf_x86_64_root_captured(
    path: &str,
    argv: &[String],
    root: Option<&str>,
) -> Result<(u64, Vec<u8>), String> {
    run_elf_x86_64_at_root(path, argv, &[], None, root)
}
