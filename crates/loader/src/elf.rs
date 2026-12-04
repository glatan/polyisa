// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ELF の解析。配置の方針は OS パーソナリティが決める。
//!
//! 出典は下記の確認済みの版である。数値・配置の事実のみを自前の表現で使う。
//! 条文・図表の複製はしない。
//!
//! 32 ビットと 64 ビット、リトルエンディアンとビッグエンディアンの
//! ヘッダとプログラムヘッダを読む。セクションの解釈は後の段階で足す。

// Ref: SPEC-ELF-GABI (Edition 4.1＋2001-04-24 DRAFT).

#![forbid(unsafe_code)]

use polyisa_bits as bits;

/// ELF の識別子。`e_ident[EI_MAG0..EI_MAG3]` は `0x7F,'E','L','F'` である。
pub const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// 64 ビットの対象であることを示す `EI_CLASS` の値。
pub const CLASS_64: u8 = 2;

/// 32 ビットの対象であることを示す `EI_CLASS` の値。
pub const CLASS_32: u8 = 1;

/// リトルエンディアンを示す `EI_DATA` の値。
pub const DATA_LE: u8 = 1;

/// ビッグエンディアンを示す `EI_DATA` の値。
pub const DATA_BE: u8 = 2;

/// 解析の失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// 短すぎてヘッダが読めない。
    Truncated,
    /// 識別子が ELF ではない。
    BadMagic,
    /// 未対応の形式（想定外のクラス・バイト順・大きさ）である。
    Unsupported,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("ELF ファイルが途中で切れている"),
            Self::BadMagic => f.write_str("ELF のマジック番号が一致しない"),
            Self::Unsupported => f.write_str("未対応の ELF 形式（クラス・バイト順・サイズ）"),
        }
    }
}

impl core::error::Error for Error {}

/// ELF ヘッダ（64 ビット）。必要な項目だけを持つ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ehdr {
    /// 対象のバイト順。
    pub little: bool,
    /// 対象の機械（`e_machine`）。受入れ可否の判断は呼び出し側が行う。
    pub machine: u16,
    /// ファイルの種別（`ET_*`）。
    pub file_type: u16,
    /// 要求する ABI の版（`e_flags`）。
    pub flags: u32,
    /// エントリポイントの仮想アドレス。
    pub entry: u64,
    /// プログラムヘッダ表のファイル内位置。
    pub phoff: u64,
    /// プログラムヘッダの項目数。
    pub phnum: u16,
}

/// プログラムヘッダ（64 ビット）。セグメントの写像に使う項目だけを持つ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Phdr {
    /// セグメントの種類（`PT_*`）。
    pub seg_type: u32,
    /// セグメントのファイル内位置。
    pub offset: u64,
    /// 配置する仮想アドレス。
    pub vaddr: u64,
    /// ファイル中の大きさ。
    pub filesz: u64,
    /// メモリ上の大きさ。
    pub memsz: u64,
    /// 読み書き実行の許可（`PF_*`）。
    pub flags: u32,
    /// 整列。
    pub align: u64,
}

fn u16_of(bytes: &[u8], little: bool) -> Option<u16> {
    if little {
        bits::read_le(bytes, 2).map(|v| v as u16)
    } else {
        bits::read_be(bytes, 2).map(|v| v as u16)
    }
}

fn u32_of(bytes: &[u8], little: bool) -> Option<u32> {
    if little {
        bits::read_le(bytes, 4).map(|v| v as u32)
    } else {
        bits::read_be(bytes, 4).map(|v| v as u32)
    }
}

fn u64_of(bytes: &[u8], little: bool) -> Option<u64> {
    if little {
        bits::read_le(bytes, 8)
    } else {
        bits::read_be(bytes, 8)
    }
}

/// ELF ヘッダを読む。64 ビットのリトル・ビッグ両エンディアンを受け付ける。
pub fn parse_ehdr(bytes: &[u8]) -> Result<Ehdr, Error> {
    if bytes.len() < 64 {
        return Err(Error::Truncated);
    }
    if bytes[0..4] != MAGIC {
        return Err(Error::BadMagic);
    }
    if bytes[4] != CLASS_64 || (bytes[5] != DATA_LE && bytes[5] != DATA_BE) {
        return Err(Error::Unsupported);
    }
    let little = bytes[5] == DATA_LE;
    let get16 = |off: usize| u16_of(&bytes[off..off + 2], little).ok_or(Error::Truncated);
    let get32 = |off: usize| u32_of(&bytes[off..off + 4], little).ok_or(Error::Truncated);
    let get64 = |off: usize| u64_of(&bytes[off..off + 8], little).ok_or(Error::Truncated);
    // ヘッダと項目の大きさが想定どおりであることを確かめる。
    // 項目表を持たない形式（e_phnum=0 の再配置可能物など）は
    // 項目の大きさを見ない。
    if get16(52)? != 64 || (get16(56)? != 0 && get16(54)? != 56) {
        return Err(Error::Unsupported);
    }
    Ok(Ehdr {
        little,
        machine: get16(18)?,
        file_type: get16(16)?,
        flags: get32(48)?,
        entry: get64(24)?,
        phoff: get64(32)?,
        phnum: get16(56)?,
    })
}

/// ELF ヘッダを読む。32 ビットのリトル・ビッグ両エンディアンを受け付ける。
/// 32 ビットの値は 64 ビットにゼロ拡張して `Ehdr` に入れる。
pub fn parse_ehdr32(bytes: &[u8]) -> Result<Ehdr, Error> {
    if bytes.len() < 52 {
        return Err(Error::Truncated);
    }
    if bytes[0..4] != MAGIC {
        return Err(Error::BadMagic);
    }
    if bytes[4] != CLASS_32 || (bytes[5] != DATA_LE && bytes[5] != DATA_BE) {
        return Err(Error::Unsupported);
    }
    let little = bytes[5] == DATA_LE;
    let get16 = |off: usize| u16_of(&bytes[off..off + 2], little).ok_or(Error::Truncated);
    let get32 = |off: usize| u32_of(&bytes[off..off + 4], little).ok_or(Error::Truncated);
    // ヘッダと項目の大きさが想定どおりであることを確かめる。
    // 項目表を持たない形式（e_phnum=0 の再配置可能物など）は
    // 項目の大きさを見ない。
    if get16(40)? != 52 || (get16(44)? != 0 && get16(42)? != 32) {
        return Err(Error::Unsupported);
    }
    Ok(Ehdr {
        little,
        machine: get16(18)?,
        file_type: get16(16)?,
        flags: get32(36)?,
        entry: u64::from(get32(24)?),
        phoff: u64::from(get32(28)?),
        phnum: get16(44)?,
    })
}

/// プログラムヘッダ表を読む。32 ビット形式（1 件 32 バイト）用。
/// `ehdr` は `parse_ehdr32` で読んだものとする。
pub fn parse_phdrs32(bytes: &[u8], ehdr: &Ehdr) -> Result<Vec<Phdr>, Error> {
    let mut out = Vec::new();
    let mut off = ehdr.phoff as usize;
    for _ in 0..ehdr.phnum as usize {
        if bytes.len() < off + 32 {
            return Err(Error::Truncated);
        }
        let get32 =
            |at: usize| u32_of(&bytes[off + at..off + at + 4], ehdr.little).ok_or(Error::Truncated);
        out.push(Phdr {
            seg_type: get32(0)?,
            offset: u64::from(get32(4)?),
            vaddr: u64::from(get32(8)?),
            filesz: u64::from(get32(16)?),
            memsz: u64::from(get32(20)?),
            flags: get32(24)?,
            align: u64::from(get32(28)?),
        });
        off += 32;
    }
    Ok(out)
}

/// プログラムヘッダ表を読む。`ehdr` は同じバイト列から読んだものとする。
pub fn parse_phdrs(bytes: &[u8], ehdr: &Ehdr) -> Result<Vec<Phdr>, Error> {
    let mut out = Vec::new();
    let mut off = ehdr.phoff as usize;
    for _ in 0..ehdr.phnum as usize {
        if bytes.len() < off + 56 {
            return Err(Error::Truncated);
        }
        let get32 =
            |at: usize| u32_of(&bytes[off + at..off + at + 4], ehdr.little).ok_or(Error::Truncated);
        let get64 =
            |at: usize| u64_of(&bytes[off + at..off + at + 8], ehdr.little).ok_or(Error::Truncated);
        out.push(Phdr {
            seg_type: get32(0)?,
            flags: get32(4)?,
            offset: get64(8)?,
            vaddr: get64(16)?,
            filesz: get64(32)?,
            memsz: get64(40)?,
            align: get64(48)?,
        });
        off += 56;
    }
    Ok(out)
}

/// PT_INTERP の指す動的リンカのパスを読む。なければ None。
/// 文字列はファイル内の NUL 終端とみなす。
// Ref: SPEC-ELF-GABI (Edition 4.1＋2001-04-24 DRAFT).
#[must_use]
pub fn parse_interp(bytes: &[u8], phdrs: &[Phdr]) -> Option<String> {
    for ph in phdrs {
        if ph.seg_type != 3 {
            continue;
        }
        let end = ph.offset.checked_add(ph.filesz)? as usize;
        let raw = bytes.get(ph.offset as usize..end)?;
        let end = raw.iter().position(|&b| b == 0)?;
        return String::from_utf8(raw[..end].to_vec()).ok();
    }
    None
}

/// PT_LOAD セグメントをアドレス空間に配置する。段階1の範囲。
/// `bytes` はファイル全体、`phdrs` は `parse_phdrs` の結果とする。
/// 書き込み可能な写像で配置し、ファイル範囲外はゼロのままにする。
pub fn load_segments(
    bytes: &[u8],
    phdrs: &[Phdr],
    mem: &mut polyisa_mem::AddressSpace,
) -> Result<(), Error> {
    load_segments_bias(bytes, phdrs, mem, 0)
}

/// `load_segments` に写像の偏位を足す。ET_DYN の像を `bias` だけずらす。
/// Ref: SPEC-ELF-GABI (Edition 4.1＋2001-04-24 DRAFT).
pub fn load_segments_bias(
    bytes: &[u8],
    phdrs: &[Phdr],
    mem: &mut polyisa_mem::AddressSpace,
    bias: u64,
) -> Result<(), Error> {
    use polyisa_mem::{PAGE_SIZE, Perms, VirtAddr};
    // 第1パス: 書き込み可能な写像で配置して内容を写す。正しい権限は
    // 第2パスで絞る。セグメントごとの (base, count, 正しい権限) を貯める。
    let mut segs: Vec<(u64, u64, Perms)> = Vec::new();
    for ph in phdrs {
        if ph.seg_type != 1 {
            continue;
        }
        if ph.memsz < ph.filesz {
            return Err(Error::Unsupported);
        }
        let end_off = ph.offset.checked_add(ph.filesz).ok_or(Error::Truncated)?;
        if bytes.len() < end_off as usize {
            return Err(Error::Truncated);
        }
        let mut perms = Perms::NONE;
        if ph.flags & 4 != 0 {
            perms = Perms(perms.0 | Perms::R.0);
        }
        if ph.flags & 2 != 0 {
            perms = Perms(perms.0 | Perms::W.0);
        }
        if ph.flags & 1 != 0 {
            perms = Perms(perms.0 | Perms::X.0);
        }
        // ロード時の書き込みのため W を足す。権限の絞り込みは第2パスで行う。
        let map_perms = Perms(perms.0 | Perms::W.0);
        let vaddr = ph.vaddr.checked_add(bias).ok_or(Error::Truncated)?;
        let base = vaddr & !(PAGE_SIZE - 1);
        let end = vaddr.checked_add(ph.memsz).ok_or(Error::Truncated)?;
        let end_aligned =
            end.checked_add(PAGE_SIZE - 1).ok_or(Error::Truncated)? & !(PAGE_SIZE - 1);
        let count = (end_aligned - base) / PAGE_SIZE;
        if count == 0 {
            continue;
        }
        mem.map(VirtAddr(base), count, map_perms)
            .map_err(|_| Error::Truncated)?;
        if ph.filesz > 0 {
            let src = &bytes[ph.offset as usize..end_off as usize];
            mem.write(VirtAddr(vaddr), src)
                .map_err(|_| Error::Truncated)?;
        }
        segs.push((base, count, perms));
    }
    // 第2パス: ページごとに全セグメントの正しい権限の和を取って絞る。
    // ページを共有するセグメントがある場合は和集合になる。
    let mut page_perms: std::collections::BTreeMap<u64, u8> = std::collections::BTreeMap::new();
    for &(base, count, perms) in &segs {
        for i in 0..count {
            let e = page_perms.entry(base + i * PAGE_SIZE).or_insert(0);
            *e |= perms.0;
        }
    }
    // 連続する同権限のページをまとめて protect する。
    let mut run_start: Option<u64> = None;
    let mut run_perm = 0u8;
    let mut run_len = 0u64;
    for (page, perm) in page_perms {
        match run_start {
            Some(s) if perm == run_perm && page == s + run_len * PAGE_SIZE => {
                run_len += 1;
            }
            Some(s) => {
                mem.protect(VirtAddr(s), run_len, Perms(run_perm))
                    .map_err(|_| Error::Truncated)?;
                run_start = Some(page);
                run_perm = perm;
                run_len = 1;
            }
            None => {
                run_start = Some(page);
                run_perm = perm;
                run_len = 1;
            }
        }
    }
    if let Some(s) = run_start {
        mem.protect(VirtAddr(s), run_len, Perms(run_perm))
            .map_err(|_| Error::Truncated)?;
    }
    Ok(())
}

/// `PT_GNU_PROPERTY`。GNU のプログラム属性を運ぶノートセグメント。
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;
/// `NT_GNU_PROPERTY_TYPE_0`。`"GNU"` 名のノートの種類。
pub const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
/// `GNU_PROPERTY_X86_FEATURE_1_AND`。必須機能の AND 条件。
pub const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
/// `GNU_PROPERTY_X86_FEATURE_2_USED`。プログラムが使う機能。
pub const GNU_PROPERTY_X86_FEATURE_2_USED: u32 = 0xc001_0001;
/// `GNU_PROPERTY_X86_FEATURE_2_NEEDED`。必要とする機能。
pub const GNU_PROPERTY_X86_FEATURE_2_NEEDED: u32 = 0xc000_8001;
/// `GNU_PROPERTY_X86_ISA_1_USED`。使う命令セットの水準。
pub const GNU_PROPERTY_X86_ISA_1_USED: u32 = 0xc001_0002;
/// `GNU_PROPERTY_X86_ISA_1_NEEDED`。必要とする命令セットの水準。
pub const GNU_PROPERTY_X86_ISA_1_NEEDED: u32 = 0xc000_8002;

/// `PT_GNU_PROPERTY` の `"GNU"` ノートからプロパティを列挙する。
/// 返り値は `(type, value)` の列で、値は 4 バイトまたは 8 バイトの
/// 整数だけを拾う。ノートがなければ空を返す。
// Ref: SPEC-X86-PSABI（ELF extensions, "Program Properties"）。
#[must_use]
pub fn gnu_properties(bytes: &[u8], phdrs: &[Phdr], little: bool) -> Vec<(u32, u64)> {
    // プロパティ項目の整列は ELFCLASS で決まる（64 は 8、32 は 4）。
    let prop_align = if bytes.get(4) == Some(&2) {
        8usize
    } else {
        4usize
    };
    let mut out = Vec::new();
    for ph in phdrs {
        if ph.seg_type != PT_GNU_PROPERTY {
            continue;
        }
        let Some(end) = ph.offset.checked_add(ph.filesz) else {
            continue;
        };
        let Some(seg) = bytes.get(ph.offset as usize..end as usize) else {
            continue;
        };
        // ELF ノート: namesz・descsz・type の 3 語のあとに名前と
        // 記述が続き、名前と記述はそれぞれ 4 バイト整列する。
        let mut off = 0usize;
        while off + 12 <= seg.len() {
            let namesz = u32_of(&seg[off..], little).unwrap_or(0) as usize;
            let descsz = u32_of(&seg[off + 4..], little).unwrap_or(0) as usize;
            let ntype = u32_of(&seg[off + 8..], little).unwrap_or(0);
            off += 12;
            let Some(name) = seg.get(off..off + namesz) else {
                break;
            };
            off += namesz.next_multiple_of(4);
            let Some(desc) = seg.get(off..off + descsz) else {
                break;
            };
            off += descsz.next_multiple_of(4);
            if ntype != NT_GNU_PROPERTY_TYPE_0 || name != b"GNU\0" {
                continue;
            }
            // 記述は (type, datasz, data) の並び。data の整列は
            // ELFCLASS のプロパティ整列に従う。
            let mut d = 0usize;
            while d + 8 <= desc.len() {
                let ty = u32_of(&desc[d..], little).unwrap_or(0);
                let sz = u32_of(&desc[d + 4..], little).unwrap_or(0) as usize;
                d += 8;
                let Some(data) = desc.get(d..d + sz) else {
                    break;
                };
                d += sz.next_multiple_of(prop_align);
                let v = match sz {
                    4 => u64::from(u32_of(data, little).unwrap_or(0)),
                    8 => u64_of(data, little).unwrap_or(0),
                    _ => continue,
                };
                out.push((ty, v));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小の ELF64（ヘッダ＋LOAD 1 件）を手で組み立てる。
    fn minimal() -> Vec<u8> {
        let mut v = vec![0u8; 64 + 56];
        v[0..4].copy_from_slice(&MAGIC);
        v[4] = CLASS_64;
        v[5] = DATA_LE;
        v[6] = 1; // EI_VERSION
        // e_type = ET_EXEC (2)
        v[16..18].copy_from_slice(&2u16.to_le_bytes());
        // e_entry = 0x10000
        v[24..32].copy_from_slice(&0x1_0000u64.to_le_bytes());
        // e_phoff = 64
        v[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_ehsize = 64, e_phentsize = 56, e_phnum = 1
        v[52..54].copy_from_slice(&64u16.to_le_bytes());
        v[54..56].copy_from_slice(&56u16.to_le_bytes());
        v[56..58].copy_from_slice(&1u16.to_le_bytes());
        let p = 64;
        // p_type = PT_LOAD (1), p_flags = R|X (5)
        v[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        v[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        // p_offset = 0, p_vaddr = 0x10000
        v[p + 16..p + 24].copy_from_slice(&0x1_0000u64.to_le_bytes());
        // p_filesz = p_memsz = 0x1000, p_align = 0x1000
        v[p + 32..p + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        v[p + 40..p + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        v[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        v
    }

    #[test]
    fn header_and_phdr() {
        let bytes = minimal();
        let ehdr = parse_ehdr(&bytes).unwrap();
        assert_eq!(ehdr.entry, 0x1_0000);
        assert_eq!(ehdr.phnum, 1);
        let phdrs = parse_phdrs(&bytes, &ehdr).unwrap();
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].seg_type, 1);
        assert_eq!(phdrs[0].vaddr, 0x1_0000);
        assert_eq!(phdrs[0].flags, 5);
    }

    /// 最小の ELF32（ヘッダ＋LOAD 1 件）を手で組み立てる。
    fn minimal32() -> Vec<u8> {
        let mut v = vec![0u8; 52 + 32];
        v[0..4].copy_from_slice(&MAGIC);
        v[4] = CLASS_32;
        v[5] = DATA_LE;
        v[6] = 1; // EI_VERSION
        // e_type = ET_EXEC (2)
        v[16..18].copy_from_slice(&2u16.to_le_bytes());
        // e_entry = 0x80000000
        v[24..28].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        // e_phoff = 52
        v[28..32].copy_from_slice(&52u32.to_le_bytes());
        // e_ehsize = 52, e_phentsize = 32, e_phnum = 1
        v[40..42].copy_from_slice(&52u16.to_le_bytes());
        v[42..44].copy_from_slice(&32u16.to_le_bytes());
        v[44..46].copy_from_slice(&1u16.to_le_bytes());
        // e_flags = 0
        v[36..40].copy_from_slice(&0u32.to_le_bytes());
        let p = 52;
        // p_type = PT_LOAD (1)
        v[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        // p_offset = 0, p_vaddr = 0x80000000
        v[p + 4..p + 8].copy_from_slice(&0u32.to_le_bytes());
        v[p + 8..p + 12].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        // p_filesz = p_memsz = 0x1000
        v[p + 16..p + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        v[p + 20..p + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        // p_flags = R|X (5)
        v[p + 24..p + 28].copy_from_slice(&5u32.to_le_bytes());
        v
    }

    #[test]
    fn header32_and_phdr32() {
        let bytes = minimal32();
        let ehdr = parse_ehdr32(&bytes).unwrap();
        assert_eq!(ehdr.entry, 0x8000_0000);
        assert_eq!(ehdr.phnum, 1);
        let phdrs = parse_phdrs32(&bytes, &ehdr).unwrap();
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].seg_type, 1);
        assert_eq!(phdrs[0].vaddr, 0x8000_0000);
        assert_eq!(phdrs[0].flags, 5);
        assert_eq!(phdrs[0].memsz, 0x1000);
    }

    /// 最小の ELF64 ビッグエンディアン。値は BE で置く。
    /// e_machine の値は往復確認用である（RISC-V=243）。
    fn minimal_be() -> Vec<u8> {
        let mut v = vec![0u8; 64 + 56];
        v[0..4].copy_from_slice(&MAGIC);
        v[4] = CLASS_64;
        v[5] = DATA_BE;
        v[6] = 1; // EI_VERSION
        // e_type = ET_EXEC (2), e_machine = 243
        v[16..18].copy_from_slice(&2u16.to_be_bytes());
        v[18..20].copy_from_slice(&243u16.to_be_bytes());
        // e_entry = 0x80000000
        v[24..32].copy_from_slice(&0x8000_0000u64.to_be_bytes());
        // e_phoff = 64
        v[32..40].copy_from_slice(&64u64.to_be_bytes());
        // e_ehsize = 64, e_phentsize = 56, e_phnum = 1
        v[52..54].copy_from_slice(&64u16.to_be_bytes());
        v[54..56].copy_from_slice(&56u16.to_be_bytes());
        v[56..58].copy_from_slice(&1u16.to_be_bytes());
        let p = 64;
        // p_type = PT_LOAD (1), p_flags = R|X (5)
        v[p..p + 4].copy_from_slice(&1u32.to_be_bytes());
        v[p + 4..p + 8].copy_from_slice(&5u32.to_be_bytes());
        // p_offset = 0, p_vaddr = 0x80000000
        v[p + 8..p + 16].copy_from_slice(&0u64.to_be_bytes());
        v[p + 16..p + 24].copy_from_slice(&0x8000_0000u64.to_be_bytes());
        // p_filesz = p_memsz = 0x1000, p_align = 0x1000
        v[p + 32..p + 40].copy_from_slice(&0x1000u64.to_be_bytes());
        v[p + 40..p + 48].copy_from_slice(&0x1000u64.to_be_bytes());
        v[p + 48..p + 56].copy_from_slice(&0x1000u64.to_be_bytes());
        v
    }

    /// 最小の ELF32 ビッグエンディアン。値は BE で置く。
    /// e_machine の値は往復確認用である（PowerPC=20）。
    fn minimal32_be() -> Vec<u8> {
        let mut v = vec![0u8; 52 + 32];
        v[0..4].copy_from_slice(&MAGIC);
        v[4] = CLASS_32;
        v[5] = DATA_BE;
        v[6] = 1; // EI_VERSION
        // e_type = ET_EXEC (2), e_machine = 20
        v[16..18].copy_from_slice(&2u16.to_be_bytes());
        v[18..20].copy_from_slice(&20u16.to_be_bytes());
        // e_entry = 0x10000
        v[24..28].copy_from_slice(&0x1_0000u32.to_be_bytes());
        // e_phoff = 52
        v[28..32].copy_from_slice(&52u32.to_be_bytes());
        // e_ehsize = 52, e_phentsize = 32, e_phnum = 1
        v[40..42].copy_from_slice(&52u16.to_be_bytes());
        v[42..44].copy_from_slice(&32u16.to_be_bytes());
        v[44..46].copy_from_slice(&1u16.to_be_bytes());
        let p = 52;
        // p_type = PT_LOAD (1)
        v[p..p + 4].copy_from_slice(&1u32.to_be_bytes());
        // p_offset = 0, p_vaddr = 0x10000
        v[p + 4..p + 8].copy_from_slice(&0u32.to_be_bytes());
        v[p + 8..p + 12].copy_from_slice(&0x1_0000u32.to_be_bytes());
        // p_filesz = p_memsz = 0x1000
        v[p + 16..p + 20].copy_from_slice(&0x1000u32.to_be_bytes());
        v[p + 20..p + 24].copy_from_slice(&0x1000u32.to_be_bytes());
        // p_flags = R|X (5)
        v[p + 24..p + 28].copy_from_slice(&5u32.to_be_bytes());
        v
    }

    #[test]
    fn header_and_phdr_big_endian() {
        let bytes = minimal_be();
        let ehdr = parse_ehdr(&bytes).unwrap();
        assert!(!ehdr.little);
        assert_eq!(ehdr.machine, 243);
        assert_eq!(ehdr.entry, 0x8000_0000);
        assert_eq!(ehdr.phnum, 1);
        let phdrs = parse_phdrs(&bytes, &ehdr).unwrap();
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].seg_type, 1);
        assert_eq!(phdrs[0].vaddr, 0x8000_0000);
        assert_eq!(phdrs[0].flags, 5);
        assert_eq!(phdrs[0].memsz, 0x1000);
    }

    #[test]
    fn header32_and_phdr32_big_endian() {
        let bytes = minimal32_be();
        let ehdr = parse_ehdr32(&bytes).unwrap();
        assert!(!ehdr.little);
        assert_eq!(ehdr.machine, 20);
        assert_eq!(ehdr.entry, 0x1_0000);
        assert_eq!(ehdr.phnum, 1);
        let phdrs = parse_phdrs32(&bytes, &ehdr).unwrap();
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].seg_type, 1);
        assert_eq!(phdrs[0].vaddr, 0x1_0000);
        assert_eq!(phdrs[0].flags, 5);
        assert_eq!(phdrs[0].memsz, 0x1000);
    }

    #[test]
    fn empty_phdr_table_ignores_entry_size() {
        // 項目表を持たない形式（phnum=0）は項目の大きさを見ない。
        let mut bytes = minimal();
        bytes[54..56].copy_from_slice(&0u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&0u16.to_le_bytes());
        let ehdr = parse_ehdr(&bytes).unwrap();
        assert!(parse_phdrs(&bytes, &ehdr).unwrap().is_empty());
        let mut bytes32 = minimal32();
        bytes32[42..44].copy_from_slice(&0u16.to_le_bytes());
        bytes32[44..46].copy_from_slice(&0u16.to_le_bytes());
        let ehdr32 = parse_ehdr32(&bytes32).unwrap();
        assert!(parse_phdrs32(&bytes32, &ehdr32).unwrap().is_empty());
    }

    #[test]
    fn rejects() {
        assert_eq!(parse_ehdr(&[]), Err(Error::Truncated));
        let mut bad = minimal();
        bad[0] = 0;
        assert_eq!(parse_ehdr(&bad), Err(Error::BadMagic));
        let mut be = minimal();
        be[5] = 3; // EI_DATA が LE/BE のいずれでもない。
        assert_eq!(parse_ehdr(&be), Err(Error::Unsupported));
        let mut cut = minimal();
        cut.truncate(100);
        let ehdr = parse_ehdr(&cut).unwrap();
        assert_eq!(parse_phdrs(&cut, &ehdr), Err(Error::Truncated));
        // ヘッダや項目の大きさが想定と違えば受け付けない。
        let mut esz = minimal();
        esz[52..54].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_ehdr(&esz), Err(Error::Unsupported));
        let mut psz = minimal();
        psz[54..56].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_ehdr(&psz), Err(Error::Unsupported));
        let mut esz32 = minimal32();
        esz32[40..42].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_ehdr32(&esz32), Err(Error::Unsupported));
        let mut psz32 = minimal32();
        psz32[42..44].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_ehdr32(&psz32), Err(Error::Unsupported));
    }

    #[test]
    fn interp_path_or_none() {
        let bytes = minimal();
        let ehdr = parse_ehdr(&bytes).unwrap();
        let phdrs = parse_phdrs(&bytes, &ehdr).unwrap();
        assert_eq!(parse_interp(&bytes, &phdrs), None);
        let path = b"/lib/ld-linux-riscv64-lp64d.so.1\0";
        let ph = Phdr {
            seg_type: 3,
            offset: 0,
            vaddr: 0,
            filesz: path.len() as u64,
            memsz: path.len() as u64,
            flags: 4,
            align: 1,
        };
        assert_eq!(
            parse_interp(path, &[ph]),
            Some("/lib/ld-linux-riscv64-lp64d.so.1".to_string())
        );
    }

    #[test]
    fn probe_kind_unknown_for_empty() {
        // 空の入力は ELF ではない。
        assert_eq!(
            super::super::probe_kind(&[]),
            super::super::FileKind::Unknown
        );
    }

    #[test]
    fn load_maps_and_copies() {
        use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
        let mut bytes = minimal();
        bytes.resize(0x200, 0);
        // ファイル先頭に目印を置き、LOAD の写像先から読めることを確かめる。
        bytes[0x100] = 0xAB;
        bytes[0x101] = 0xCD;
        let ehdr = parse_ehdr(&bytes).unwrap();
        let mut phdrs = parse_phdrs(&bytes, &ehdr).unwrap();
        // テスト用にファイル範囲を先頭 0x200 バイト、配置先は 0x10000 とする。
        phdrs[0].offset = 0;
        phdrs[0].filesz = 0x200;
        phdrs[0].memsz = 0x1000;
        let mut mem = polyisa_mem::AddressSpace::new();
        load_segments(&bytes, &phdrs, &mut mem).unwrap();
        let mut buf = [0u8; 2];
        let acc = Access {
            endian: Endian::Le,
            align: Align::Natural,
            kind: AccessKind::DataRead,
        };
        mem.read(VirtAddr(0x1_0100), &mut buf, acc).unwrap();
        assert_eq!(buf, [0xAB, 0xCD]);
        // BSS 部分はゼロである。
        let mut z = [0xFFu8; 4];
        mem.read(VirtAddr(0x1_0800), &mut z, acc).unwrap();
        assert_eq!(z, [0; 4]);
    }

    /// PT_GNU_PROPERTY ノートを 64 ビット ELF 形式で組み立てる。
    fn property_note(props: &[(u32, u32)]) -> Vec<u8> {
        let mut desc = Vec::new();
        for &(ty, val) in props {
            desc.extend_from_slice(&ty.to_le_bytes());
            desc.extend_from_slice(&4u32.to_le_bytes());
            desc.extend_from_slice(&val.to_le_bytes());
            desc.extend_from_slice(&[0; 4]); // 8 バイト整列の埋め草
        }
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes()); // namesz
        note.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        note.extend_from_slice(&NT_GNU_PROPERTY_TYPE_0.to_le_bytes());
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(&desc);
        note
    }

    #[test]
    fn gnu_properties_reads_x86_features() {
        let mut bytes = minimal();
        // ノートはファイル末尾に置き、phdr で指す。
        let note = property_note(&[
            (GNU_PROPERTY_X86_FEATURE_1_AND, 0x3),
            (GNU_PROPERTY_X86_FEATURE_2_USED, 0x8 | 0x10),
        ]);
        bytes[4] = 2; // ELFCLASS64
        let off = bytes.len() as u64;
        bytes.extend_from_slice(&note);
        let ph = Phdr {
            seg_type: PT_GNU_PROPERTY,
            offset: off,
            vaddr: 0,
            filesz: note.len() as u64,
            memsz: note.len() as u64,
            flags: 4,
            align: 8,
        };
        let props = gnu_properties(&bytes, &[ph], true);
        assert_eq!(
            props,
            vec![
                (GNU_PROPERTY_X86_FEATURE_1_AND, 0x3),
                (GNU_PROPERTY_X86_FEATURE_2_USED, 0x18)
            ]
        );
        // PT_GNU_PROPERTY 以外は見ない。
        let mut other = ph;
        other.seg_type = 6; // PT_PHDR
        assert!(gnu_properties(&bytes, &[other], true).is_empty());
    }
}
