// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 のメモリアクセス・ALAT・アトミック命令・投機検査である。

use polyisa_engine::interp::{Ctrl, InterpBackend, InterpExit};
use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend as _, ExceptionKind, GuestException, StateRef, W8, W16, W32, W64};

use crate::{CpuState, Insn};

use super::fp::fr_get;
use super::state::{TRAP_ILL, TRAP_NAT, get64, gr_get, mask, nat_get, set64, sext, trap, wr_gr};

// ==================== IA6: メモリ・ALAT・単一スレッドセマフォ ====================

/// データアクセス属性。IA-64 の整数ロードストアは自然整列必須
/// （違反は Unaligned Data Reference フォールト）でリトル
/// エンディアン（UM.be=0 の Linux モデル）。
pub(super) const DRD: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};
pub(super) const DWR: Access = Access {
    endian: Endian::Le,
    align: Align::Natural,
    kind: AccessKind::DataWrite,
};

/// ALAT の有効エントリ数。`CpuState::alat` は
/// エントリ i の対として `alat[i]`（読み出しアドレス）と
/// `alat[16+i]`（タグ）を使う。タグ = 目的 GR 番号 {6:0} に
/// アクセスサイズの log2 を {10:8} で足す。建築上のエントリ数は
/// 実装依存。本モデルは単一スレッド近似としてアドレス
/// 完全一致の 16 エントリ・挿入順 FIFO で置き換える
/// （spec_multi_thread 派生で要再検討）。
const ALAT_N: usize = 16;
/// `CpuState::alat` 内のタグ領域の先頭 index。
const ALAT_TAG: usize = 16;

/// `alat[i]` を読む。
fn alat_word(b: &InterpBackend, i: usize) -> u64 {
    let off = core::mem::offset_of!(CpuState, alat) + i * 8;
    u64::from_le_bytes(b.state[off..off + 8].try_into().expect("alat w64"))
}

/// `alat[i]` を書く。
fn alat_put(b: &mut InterpBackend, i: usize, v: u64) {
    let off = core::mem::offset_of!(CpuState, alat) + i * 8;
    b.state[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// エントリ i に (addr, tag) を収める。
fn alat_set(b: &mut InterpBackend, i: usize, addr: u64, tag: u64) {
    alat_put(b, i, addr);
    alat_put(b, ALAT_TAG + i, tag);
}

fn alat_valid(b: &InterpBackend) -> u64 {
    get64(
        b,
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, alat_valid)),
    )
}

fn alat_valid_set(b: &mut InterpBackend, v: u64) {
    set64(
        b,
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, alat_valid)),
        v,
    );
}

/// タグの目的 GR 番号。
fn alat_tag_reg(t: u64) -> u64 {
    t & 0x7f
}

/// タグのアクセスサイズ（バイト。log2 は {10:8}）。
fn alat_tag_sz(t: u64) -> u64 {
    1 << ((t >> 8) & 7)
}

/// 目的 GR タグで ALAT を検索（先勝ち）。
fn alat_find(b: &InterpBackend, reg: u64) -> Option<usize> {
    let v = alat_valid(b);
    (0..ALAT_N).find(|&i| v >> i & 1 == 1 && alat_tag_reg(alat_word(b, ALAT_TAG + i)) == reg)
}

/// エントリ i を無効化。
fn alat_clear(b: &mut InterpBackend, i: usize) {
    alat_valid_set(b, alat_valid(b) & !(1u64 << i));
}

/// reg タグのエントリを単一無効化（SDM の
/// alat_inval_single_entry に相当）。
fn alat_inval_reg(b: &mut InterpBackend, reg: u64) {
    if let Some(i) = alat_find(b, reg) {
        alat_clear(b, i);
    }
}

/// ld.a 系と ld.c.nc のエントリ登録（SDM の alat_write）。
/// 同じ reg タグのエントリは再利用し、空きが無ければ最古
/// （index 0）を追い出す FIFO。
pub(super) fn alat_add(b: &mut InterpBackend, reg: u64, addr: u64, sz: u64) {
    let tag = reg | u64::from(sz.trailing_zeros()) << 8;
    if let Some(i) = alat_find(b, reg) {
        alat_set(b, i, addr, tag);
        return;
    }
    let valid = alat_valid(b);
    match (0..ALAT_N).find(|&i| valid >> i & 1 == 0) {
        Some(i) => {
            alat_set(b, i, addr, tag);
            alat_valid_set(b, valid | (1 << i));
        }
        None => {
            for i in 0..ALAT_N - 1 {
                let (a, t) = (alat_word(b, i + 1), alat_word(b, ALAT_TAG + i + 1));
                alat_set(b, i, a, t);
            }
            alat_set(b, ALAT_N - 1, addr, tag);
        }
    }
}

/// [addr, addr+sz) と重なる全エントリを無効化（SDM の
/// alat_inval_multiple_entries。ストア・アトミックの後始末）。
pub(super) fn alat_inval_range(b: &mut InterpBackend, addr: u64, sz: u64) {
    let mut v = alat_valid(b);
    for i in 0..ALAT_N {
        if v >> i & 1 == 1 {
            let ea = alat_word(b, i);
            let esz = alat_tag_sz(alat_word(b, ALAT_TAG + i));
            if ea < addr + sz && addr < ea + esz {
                v &= !(1 << i);
            }
        }
    }
    alat_valid_set(b, v);
}

/// sz バイトの自然整列ロード（戻り値はゼロ拡張済み）。
pub(super) fn mem_ld(b: &mut InterpBackend, addr: u64, sz: u64) -> Result<u64, InterpExit> {
    Ok(match sz {
        1 => u64::from(b.load::<W8>(addr, DRD)?),
        2 => u64::from(b.load::<W16>(addr, DRD)?),
        4 => u64::from(b.load::<W32>(addr, DRD)?),
        _ => b.load::<W64>(addr, DRD)?,
    })
}

/// sz バイトの自然整列ストア。
pub(super) fn mem_st(b: &mut InterpBackend, addr: u64, sz: u64, v: u64) -> Result<(), InterpExit> {
    match sz {
        1 => b.store::<W8>(addr, v as u8, DWR),
        2 => b.store::<W16>(addr, v as u16, DWR),
        4 => b.store::<W32>(addr, v as u32, DWR),
        _ => b.store::<W64>(addr, v, DWR),
    }
}

/// 16 バイト整列違反の Unaligned Data Reference。
pub(super) fn align_fault(addr: u64) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Align,
        code: 0,
        addr: Some(addr),
        in_delay_slot: false,
    })
}

fn csd_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, csd))
}

fn unat_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, unat))
}

fn ccv_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, ccv))
}

/// fetchadd の inc3 場。値は符号 {bit2} と強度 {bit1:0} →
/// {1,4,8,16,-1,-4,-8,-16} の対応（SDM Table 3-x の fetchadd
/// エンコーディング）。
fn fetch_inc(v: u64) -> u64 {
    let mag = [16u64, 8, 4, 1][(v & 3) as usize];
    if v & 4 != 0 { mag.wrapping_neg() } else { mag }
}

/// ロード系ポストインクリメント。imm 形式は r3 の NaT を保持、
/// reg 形式は r3|r2 の NaT を伝播（SDM ld の base-update 節）。
/// imm9b/imm9a の語内配置は {i@36, i@27, imm7}（spec の分割即値
/// 定義と同じ並び）。
pub(super) fn ld_post_inc(b: &mut InterpBackend, w: u64) {
    let r3 = ((w >> 20) & 0x7f) as u32;
    match (w >> 37) & 0xf {
        // imm_base_update_form（Op 5 の整数形と Op 7 の FP 形は
        // 同じ imm9 並び）。NaT は r3 のまま。
        5 | 7 => {
            let i9 = ((w >> 36) & 1) << 8 | ((w >> 27) & 1) << 7 | (w >> 13) & 0x7f;
            let v = gr_get(b, r3).wrapping_add(sext(i9, 9));
            wr_gr(b, r3, v, nat_get(b, r3));
        }
        // reg_base_update_form（Op 4, m=1）。
        _ => {
            let r2 = ((w >> 13) & 0x7f) as u32;
            let v = gr_get(b, r3).wrapping_add(gr_get(b, r2));
            wr_gr(b, r3, v, nat_get(b, r3) || nat_get(b, r2));
        }
    }
}

/// ストア系ポストインクリメント（imm 形式のみ）。SDM st では
/// 更新後の r3.NaT を 0 にする点がロードと異なる。
pub(super) fn st_post_inc(b: &mut InterpBackend, w: u64) {
    let r3 = ((w >> 20) & 0x7f) as u32;
    let i9 = ((w >> 36) & 1) << 8 | ((w >> 27) & 1) << 7 | (w >> 6) & 0x7f;
    let v = gr_get(b, r3).wrapping_add(sext(i9, 9));
    wr_gr(b, r3, v, false);
}

/// X=1 のアトミック・16 バイト系（SDM: xchg/cmpxchg/fetchadd/
/// cmp8xchg16/ld16/st16）。
fn exec_atomic(
    b: &mut InterpBackend,
    w: u64,
    r1: u32,
    r2: u32,
    r3: u32,
    ea: u64,
) -> Result<(), InterpExit> {
    let x6a = (w >> 30) & 0x3f;
    let ea_nat = nat_get(b, r3);
    match x6a {
        // cmpxchg{1,2,4,8}.acq/rel。一致時のみ書き込みと ALAT
        // 無効化。結果は常に「読んだ値」を r1 に返す。
        0x00..=0x07 => {
            let sz = 1u64 << (x6a & 3);
            if ea_nat || nat_get(b, r2) {
                return Err(trap(TRAP_NAT));
            }
            let old = mem_ld(b, ea, sz)?;
            if old == get64(b, ccv_ref()) & mask((sz * 8) as u32) {
                mem_st(b, ea, sz, gr_get(b, r2))?;
                alat_inval_range(b, ea, sz);
            }
            wr_gr(b, r1, old, false);
            Ok(())
        }
        // xchg{1,2,4,8}。常に読み＋書き。
        0x08..=0x0b => {
            let sz = 1u64 << (x6a - 0x08);
            if ea_nat || nat_get(b, r2) {
                return Err(trap(TRAP_NAT));
            }
            let old = mem_ld(b, ea, sz)?;
            mem_st(b, ea, sz, gr_get(b, r2) & mask((sz * 8) as u32))?;
            alat_inval_range(b, ea, sz);
            wr_gr(b, r1, old, false);
            Ok(())
        }
        // fetchadd4/8.acq/rel。
        0x12 | 0x13 | 0x16 | 0x17 => {
            let sz = if x6a & 1 == 1 { 8 } else { 4 };
            if ea_nat {
                return Err(trap(TRAP_NAT));
            }
            let inc = fetch_inc((w >> 13) & 0x7);
            let old = mem_ld(b, ea, sz)?;
            mem_st(b, ea, sz, old.wrapping_add(inc) & mask((sz * 8) as u32))?;
            alat_inval_range(b, ea, sz);
            wr_gr(b, r1, old, false);
            Ok(())
        }
        // cmp8xchg16.acq/rel。[r3] の 8 バイトと ar.ccv を比較し
        // 一致なら (r3 & ~0xf) の 16 バイトを {r2, ar.csd} に書く。
        0x20 | 0x24 => {
            if ea_nat || nat_get(b, r2) {
                return Err(trap(TRAP_NAT));
            }
            let old = mem_ld(b, ea, 8)?;
            if old == get64(b, ccv_ref()) {
                let base = ea & !0xf;
                mem_st(b, base, 8, gr_get(b, r2))?;
                mem_st(b, base + 8, 8, get64(b, csd_ref()))?;
                alat_inval_range(b, base, 16);
            }
            wr_gr(b, r1, old, false);
            Ok(())
        }
        // ld16 / ld16.acq。{r1, ar.csd} = [r3] の 16 バイト。
        0x28 | 0x2c => {
            if ea_nat {
                return Err(trap(TRAP_NAT));
            }
            if !ea.is_multiple_of(16) {
                return Err(align_fault(ea));
            }
            let lo = mem_ld(b, ea, 8)?;
            let hi = mem_ld(b, ea + 8, 8)?;
            set64(b, csd_ref(), hi);
            wr_gr(b, r1, lo, false);
            Ok(())
        }
        // st16 / st16.rel。
        0x30 | 0x34 => {
            if ea_nat || nat_get(b, r2) {
                return Err(trap(TRAP_NAT));
            }
            if !ea.is_multiple_of(16) {
                return Err(align_fault(ea));
            }
            mem_st(b, ea, 8, gr_get(b, r2))?;
            mem_st(b, ea + 8, 8, get64(b, csd_ref()))?;
            alat_inval_range(b, ea, 16);
            Ok(())
        }
        _ => Err(trap(TRAP_ILL)),
    }
}

/// M 系整数ロードストアの意味論（SDM ld/st Operation の単一
/// スレッド版）。word の拡張場からサイズ・ldtype・ベース更新
/// 形を再構成する。ローカリティ/順序ヒント（.acq/.rel/.bias/
/// ldhint/sthint）はコヒーレント単一スレッドでは実効なし。
pub(super) fn exec_mem(b: &mut InterpBackend, w: u64) -> Result<(), InterpExit> {
    let op = (w >> 37) & 0xf;
    let m_bit = (w >> 36) & 1;
    let x_bit = (w >> 27) & 1;
    let x6a = (w >> 30) & 0x3f;
    let r1 = ((w >> 6) & 0x7f) as u32;
    let r2 = ((w >> 13) & 0x7f) as u32;
    let r3 = ((w >> 20) & 0x7f) as u32;
    let ea = gr_get(b, r3);
    let ea_nat = nat_get(b, r3);

    // X=1（アトミック・16 バイト系）へ。X 拡張場は Op4 形にだけ
    // 存在し、Op5 の即値形では語[27]は imm9 の bit7（値には効くが
    // 拡張場ではない）。
    if op == 4 && x_bit == 1 {
        if m_bit == 0 {
            return exec_atomic(b, w, r1, r2, r3, ea);
        }
        return Err(trap(TRAP_ILL));
    }

    // ---- ストア系（x6a 0x30-0x3b。op4 m0 / op5 だけ。
    // m=1 のストア形は建築に存在しない）。
    if (op == 4 && m_bit == 0 || op == 5) && matches!(x6a, 0x30..=0x37 | 0x3b) {
        let spill = x6a == 0x3b;
        let sz = if spill { 8 } else { 1u64 << (x6a & 3) };
        // 消費規則: r3.NaT は全形で、r2.NaT は通常形のみフォールト
        // （spill は NaT をデータとして UNAT へ運ぶ）。
        if ea_nat || (!spill && nat_get(b, r2)) {
            return Err(trap(TRAP_NAT));
        }
        mem_st(b, ea, sz, gr_get(b, r2) & mask((sz * 8) as u32))?;
        if spill {
            // AR[UNAT]{paddr[8:3]} = GR[r2].nat。
            let bit = 1u64 << ((ea >> 3) & 63);
            let u = get64(b, unat_ref());
            let u = if nat_get(b, r2) { u | bit } else { u & !bit };
            set64(b, unat_ref(), u);
        }
        alat_inval_range(b, ea, sz);
        if op == 5 {
            st_post_inc(b, w);
        }
        return Ok(());
    }

    // ld8.fill: NaT を UNAT[paddr[8:3]] から復帰する。非投機
    // ロードと同じ消費規則（r3.NaT はフォールト）。
    if x6a == 0x1b {
        if ea_nat {
            return Err(trap(TRAP_NAT));
        }
        let v = mem_ld(b, ea, 8)?;
        let nat = get64(b, unat_ref()) >> ((ea >> 3) & 63) & 1 != 0;
        wr_gr(b, r1, v, nat);
        if m_bit == 1 || op == 5 {
            ld_post_inc(b, w);
        }
        return Ok(());
    }

    // ---- ロード系。ldtype ごとの
    //   (size, speculative, advanced, check, check_clear) を立てる。
    // x6a 0x18-0x1a・0x1c-0x1f・0x2c-0x2f は X=0 では未割り当て。
    let (sz, spec, adv, chk, chk_clr) = match x6a {
        0x00..=0x03 => (1u64 << x6a, false, false, false, false),
        0x04..=0x07 => (1u64 << (x6a - 0x04), true, false, false, false),
        0x08..=0x0b => (1u64 << (x6a - 0x08), false, true, false, false),
        0x0c..=0x0f => (1u64 << (x6a - 0x0c), true, true, false, false),
        // .bias はアドバンスド・ロードの優先度ヒント（登録は .a と同じ）。
        0x10..=0x13 => (1u64 << (x6a - 0x10), false, true, false, false),
        0x14..=0x17 => (1u64 << (x6a - 0x14), false, false, false, false),
        0x20..=0x23 => (1u64 << (x6a - 0x20), false, false, true, true),
        0x24..=0x27 => (1u64 << (x6a - 0x24), false, false, true, false),
        0x28..=0x2b => (1u64 << (x6a - 0x28), false, false, true, true),
        _ => return Err(trap(TRAP_ILL)),
    };

    // ベース更新形で r1==r3 は Illegal Operation。
    if (m_bit == 1 || op == 5) && r1 == r3 {
        return Err(trap(TRAP_ILL));
    }

    // 消費規則: 非投機形は r3.NaT で Register NaT Consumption
    // フォールト。投機形（.s/.sa）は例外を繰り延べて r1=NaT。
    if !spec && ea_nat {
        return Err(trap(TRAP_NAT));
    }
    let defer = spec && ea_nat;
    // .c.clr 系・.a 系は結果を確定する前に reg タグの旧エントリを
    // 除く（SDM: alat_inval_single_entry(GENERAL, r1)）。
    if chk_clr || adv {
        alat_inval_reg(b, r1 as u64);
    }
    if defer {
        wr_gr(b, r1, 0, true);
    } else {
        let v = mem_ld(b, ea, sz)?;
        wr_gr(b, r1, v, false);
        // .a/.sa と .c.nc は（ヒット有無に関わらず）エントリを
        // 書き込む。.c.clr 系は上で消しただけで終わる。
        if adv || chk && !chk_clr {
            alat_add(b, r1 as u64, ea, sz);
        }
    }
    if m_bit == 1 || op == 5 {
        ld_post_inc(b, w);
    }
    Ok(())
}

/// chk.a（reg タグで ALAT 照合）と chk.s（NaT 検査）の
/// 回復分岐。失敗時はバンドル基準の tgt25 に飛ぶ。GR 版は
/// GR NaT ビットを、FR 版（chk.s f2）は NaTVal を検査する。
/// chk.a.f は FP アドバンスド・ロード（ldf.a）を持たない本
/// モデルではエントリがあり得ず常に失敗とする。
pub(super) fn exec_chk(b: &mut InterpBackend, insn: Insn, ops: &[u64], ip: u64) {
    let target = (ip & !0xf).wrapping_add(sext(ops[2], 25));
    let fail = match insn {
        Insn::ChkANc | Insn::ChkAClr => {
            let r1 = ops[1];
            // r1=0（GR0 は決して ALAT に載らない）は常に失敗。
            let fail = r1 == 0 || !alat_cmp_reg(b, r1);
            if !fail && insn == Insn::ChkAClr {
                alat_inval_reg(b, r1);
            }
            fail
        }
        Insn::ChkANcF | Insn::ChkAClrF => true,
        Insn::ChkSM | Insn::ChkSI => nat_get(b, ops[1] as u32),
        Insn::ChkS => fr_get(b, ops[1] as u32).is_natval(),
        _ => false,
    };
    if fail {
        b.ctrl = Ctrl::Jump(target);
    }
}

/// chk.a の ALAT 照合は reg タグのみ（SDM alat_cmp(GENERAL, r1)
/// の近似。アドレス一致までは問わない）。
fn alat_cmp_reg(b: &InterpBackend, reg: u64) -> bool {
    alat_find(b, reg).is_some()
}
