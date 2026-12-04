// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64/x32 の ELF 像ロードの共通実装。初期ロード（cli の run）と
//! execve（`Linux::install_exec`）が共有する。ET_DYN の bias・
//! PT_INTERP の動的ローダ配置・auxv・初期スタックまでを一括で行い、
//! 呼び出し側はメモリへの適用とレジスタ設定だけを行う。

use polyisa_mem::{AddressSpace, PAGE_SIZE, Perms, VirtAddr};

/// ロード済みの像。呼び出し側は `mem` を環境へ適用し、
/// `entry` へ EIP を、`sp` へ RSP を合わせる。
pub struct ElfImage {
    pub mem: AddressSpace,
    /// 解釈を始める入口。動的リンクでは interp の入口。
    pub entry: u64,
    /// 初期ブレークの基点（PT_LOAD の最大到達 + bias）。
    pub image_end: u64,
    /// 初期スタックポインタ。
    pub sp: u64,
    /// デコードモードのビット数。i386 なら 32、x86-64/x32 なら 64。
    pub bitness: u8,
    /// x32（ILP32）ABI の像か。x32 は 64 ビットモードで動くが
    /// ポインタが 32 ビットで、syscall 番号の系が違う。
    pub x32: bool,
}

/// ELF を読み、`mem` に像・interp・スタックを構築する。
/// `guest_root` は interp の解決に使う（空は隔離なし）。
/// x32 の動的リンクは対象外（初期ロードと同じ規則）。
pub fn load_elf_image(
    bytes: &[u8],
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    x32: bool,
    guest_root: &str,
    minsigstksz: u64,
) -> Result<ElfImage, String> {
    const EM_X86_64: u16 = 62;
    const EM_386: u16 = 3;
    const ET_DYN: u16 = 3;
    const MAIN_DYN_BASE: u64 = 0x40_0000;
    const INTERP_BASE: u64 = 0x6000_0000;
    // クラスはファイルの EI_CLASS から決める。i386 は ELFCLASS32 で
    // EM_386、x32 は ELFCLASS32 で EM_X86_64、x86-64 は ELFCLASS64。
    // `x32` 引数は syscall ABI の系を呼び出し側とそろえる手掛かりで、
    // パースは常にファイルの側に従う。
    let class32 = matches!(bytes.get(4), Some(1));
    let ehdr = if class32 {
        polyisa_loader::elf::parse_ehdr32(bytes).map_err(|e| format!("ehdr: {e:?}"))?
    } else {
        polyisa_loader::elf::parse_ehdr(bytes).map_err(|e| format!("ehdr: {e:?}"))?
    };
    if !ehdr.little {
        return Err("big-endian ELF は未対応".to_string());
    }
    let machine_ok = ehdr.machine == EM_X86_64 || (class32 && ehdr.machine == EM_386);
    if !machine_ok {
        return Err(format!("未対応の e_machine: {}", ehdr.machine));
    }
    // i386 は 32 ビットモード、x32/x86-64 は 64 ビットモードで動く。
    let is_i386 = class32 && ehdr.machine == EM_386;
    let out_x32 = class32 && ehdr.machine == EM_X86_64;
    let _ = x32;
    let phdrs = if class32 {
        polyisa_loader::elf::parse_phdrs32(bytes, &ehdr).map_err(|e| format!("phdrs: {e:?}"))?
    } else {
        polyisa_loader::elf::parse_phdrs(bytes, &ehdr).map_err(|e| format!("phdrs: {e:?}"))?
    };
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
    let mut mem = AddressSpace::new();
    polyisa_loader::elf::load_segments_bias(bytes, &phdrs, &mut mem, main_bias)
        .map_err(|e| format!("load: {e:?}"))?;
    let mut image_end = 0u64;
    for ph in &phdrs {
        if ph.seg_type == 1 {
            image_end = image_end.max(ph.vaddr.saturating_add(ph.memsz));
        }
    }
    image_end += main_bias;
    // phdr 表のゲスト内番地。先頭の PT_LOAD が覆うのが普通だが、
    // 覆わない最小像は像の直前へ表だけ別置きする。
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
            let hi = lo + ehdr.phnum as usize * if class32 { 32 } else { 56 };
            if hi > bytes.len() {
                return Err("phdr 表がファイルを超える".to_string());
            }
            mem.map(VirtAddr(at), 1, Perms::RW)
                .map_err(|_| "phdr 表の写像に失敗".to_string())?;
            mem.write(VirtAddr(at), &bytes[lo..hi])
                .map_err(|_| "phdr 表の書き込みに失敗".to_string())?;
            let _ = mem.protect(VirtAddr(at), 1, Perms::R);
            at
        }
    };
    // PT_INTERP の動的ローダを像として読み、その入口から始める。
    let interp_path = polyisa_loader::elf::parse_interp(bytes, &phdrs);
    let (entry, interp_bias) = if let Some(gpath) = interp_path {
        if class32 {
            return Err("32 ビットクラスの動的リンクは対象外".to_string());
        }
        let host = if guest_root.is_empty() {
            gpath.clone()
        } else {
            crate::guest_path::resolve_guest_path(guest_root, "/", &gpath)
                .ok_or_else(|| format!("interp {gpath} が root 外を指す"))?
        };
        let ibytes = std::fs::read(&host).map_err(|e| format!("read interp {host}: {e}"))?;
        if !matches!(ibytes.get(4), Some(2)) {
            return Err(format!("interp {host} は ELFCLASS64 ではない"));
        }
        let iehdr =
            polyisa_loader::elf::parse_ehdr(&ibytes).map_err(|e| format!("interp ehdr: {e:?}"))?;
        if !iehdr.little || iehdr.machine != EM_X86_64 {
            return Err(format!("interp {host} は x86-64 の ELF ではない"));
        }
        let iphdrs = polyisa_loader::elf::parse_phdrs(&ibytes, &iehdr)
            .map_err(|e| format!("interp phdrs: {e:?}"))?;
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
        polyisa_loader::elf::load_segments_bias(&ibytes, &iphdrs, &mut mem, ibias)
            .map_err(|e| format!("interp load: {e:?}"))?;
        (ibias + iehdr.entry, ibias)
    } else {
        (main_bias + ehdr.entry, 0)
    };
    if entry > u64::from(u32::MAX) {
        return Err("4GiB 以上の entry は未対応（EIP u32 制約）".to_string());
    }
    let mut auxv = vec![
        (3, phdr_addr),                     // AT_PHDR
        (4, if class32 { 32 } else { 56 }), // AT_PHENT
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
    let top = 0x7fff_0000u64;
    let (img, sp) = if class32 {
        crate::build_initial_stack32(top, argv, envp, &auxv)
    } else {
        crate::build_initial_stack(top, argv, envp, &auxv)
    };
    const STACK_SIZE: u64 = 8 * 1024 * 1024;
    let base = top - STACK_SIZE;
    let end = top.next_multiple_of(PAGE_SIZE);
    let count = (end - base) / PAGE_SIZE;
    mem.map(VirtAddr(base), count, Perms(Perms::R.0 | Perms::W.0))
        .map_err(|e| format!("stack map: {e:?}"))?;
    mem.write(VirtAddr(sp), &img)
        .map_err(|e| format!("stack write: {e:?}"))?;
    crate::x86::map_vsyscall_page(&mut mem).map_err(|e| format!("vsys map: {e:?}"))?;
    Ok(ElfImage {
        mem,
        entry,
        image_end,
        sp,
        bitness: if is_i386 { 32 } else { 64 },
        x32: out_x32,
    })
}
