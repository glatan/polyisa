// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IA-64 の CPU 状態参照・レジスタ回転・AR/PR アクセス補助である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{ExceptionKind, GuestException, StateRef, W64};

use crate::{CpuState, ar, cfm_bit};

use super::mem_alat::mem_ld;
use super::rse::rse_hole;

/// `handle_trap` に渡る内部番号。`break` は即値（immu21/imm62）を
/// そのまま code に載せるため、ぶつからない値を不正命令用に取る。
pub const TRAP_ILL: u64 = u64::MAX;
/// NaT 消費フォールトの仮内部番号。IA6 のメモリ・セマフォ系も
/// この番号を使う（フォールト種別の区別は OS 面の後段の段階）。
pub const TRAP_NAT: u64 = u64::MAX - 1;

pub(super) fn trap(code: u64) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Trap,
        code,
        addr: None,
        in_delay_slot: false,
    })
}

/// 符号拡張（bits は元の幅）。
pub(super) fn sext(v: u64, bits: u32) -> u64 {
    let sh = 64 - bits;
    (((v << sh) as i64) >> sh) as u64
}

/// 下位 bits ビットのマスク。
pub(super) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

pub(super) fn get64(b: &InterpBackend, r: StateRef<W64>) -> u64 {
    let off = r.offset();
    u64::from_le_bytes(b.state[off..off + 8].try_into().expect("w64"))
}

pub(super) fn set64(b: &mut InterpBackend, r: StateRef<W64>, v: u64) {
    let off = r.offset();
    b.state[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// GR r_i の状態面。`i` は物理番号。
#[must_use]
pub fn gr_ref(i: u32) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gr) + (i as usize) * 8)
}

/// CFM の [lo, lo+w) フィールド。
pub(super) fn cf(cfm: u64, lo: u32, w: u32) -> u64 {
    (cfm >> lo) & mask(w)
}

/// CFM の [lo, lo+w) フィールドへ書く。
pub(super) fn cf_put(cfm: u64, lo: u32, w: u32, v: u64) -> u64 {
    (cfm & !(mask(w) << lo)) | ((v & mask(w)) << lo)
}

/// フレーム基底（物理リングの r32 写先オフセット）の面。
pub(super) fn gr_base_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gr_base))
}

/// 仮想 GR r_i → 物理番号。r0-r31 は静的で等番号。フレーム域
/// r32-r(31+sof) は gr_base で写し、末尾 8·sor の回転域ではさらに
/// rrb.gr 分だけ回す（`phys = base+((v-base+rrb) mod 8sor)`）。
/// フレーム外の r_i は等番号に落とす近似（建築上は不定領域）。
/// Ref: SPEC-IA64-SDM (Rev 2.3).
pub(super) fn phys_gr(b: &InterpBackend, i: u32) -> u32 {
    if i < 32 {
        return i;
    }
    let cfm = get64(b, cfm_ref());
    let (sof, sor) = (cf(cfm, cfm_bit::SOF, 7), cf(cfm, cfm_bit::SOR, 4));
    let off = u64::from(i) - 32;
    if off >= sof {
        return i;
    }
    let off = if sor != 0 && off >= sof - 8 * sor {
        let rrb = cf(cfm, cfm_bit::RRB_GR, 7);
        let base = sof - 8 * sor;
        base + (off - base + rrb) % (8 * sor)
    } else {
        off
    };
    32 + ((get64(b, gr_base_ref()) + off) % 96) as u32
}

/// 仮想 GR r_i の値。r0 は常に 0。
#[must_use]
pub fn gr_get(b: &InterpBackend, i: u32) -> u64 {
    if i == 0 {
        0
    } else {
        get64(b, gr_ref(phys_gr(b, i)))
    }
}

/// 仮想 GR r_i への代入。r0 への書き込みは捨てる。
pub fn gr_set(b: &mut InterpBackend, i: u32, v: u64) {
    if i != 0 {
        set64(b, gr_ref(phys_gr(b, i)), v);
    }
}

pub(super) fn nat_off(i: u32) -> (usize, u64) {
    (
        core::mem::offset_of!(CpuState, gr_nat) + (i as usize / 64) * 8,
        1u64 << (i % 64),
    )
}

/// GR r_i の NaT ビット。
#[must_use]
pub fn nat_get(b: &InterpBackend, i: u32) -> bool {
    let (off, mask) = nat_off(phys_gr(b, i));
    let v = u64::from_le_bytes(b.state[off..off + 8].try_into().expect("w64"));
    v & mask != 0
}

/// GR r_i の NaT ビットの代入。r0 分は値と同じく捨てる
/// （r0 は NaT を持たない）。
pub fn nat_set(b: &mut InterpBackend, i: u32, nat: bool) {
    if i == 0 {
        return;
    }
    let (off, mask) = nat_off(phys_gr(b, i));
    let mut v = u64::from_le_bytes(b.state[off..off + 8].try_into().expect("w64"));
    if nat {
        v |= mask;
    } else {
        v &= !mask;
    }
    b.state[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// GR 値と NaT をまとめて書く。
pub(super) fn wr_gr(b: &mut InterpBackend, i: u32, v: u64, nat: bool) {
    gr_set(b, i, v);
    nat_set(b, i, nat);
}

pub(super) fn nat2(b: &InterpBackend, x: u32, y: u32) -> bool {
    nat_get(b, x) || nat_get(b, y)
}

/// 現在フレームの出力レジスタ out_i の値（= 仮想 r_{32+sol+i}）。
/// Linux の syscall 引数規約（out0-out5）が読む面。回転域に
/// 掛かるときの改名は `phys_gr` が担う。
/// Ref: SPEC-IA64-SDM (Rev 2.3).
#[must_use]
pub fn out_get(b: &InterpBackend, i: u32) -> u64 {
    let sol = cf(get64(b, cfm_ref()), cfm_bit::SOL, 7) as u32;
    gr_get(b, 32 + sol + i)
}

/// 述語レジスタの面。
#[must_use]
pub fn pr_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pr))
}

/// 述語レジスタのマスク。p0 は常に 1。
#[must_use]
pub fn pr_get(b: &InterpBackend) -> u64 {
    get64(b, pr_ref()) | 1
}

/// 述語レジスタの代入。p0 は常に 1。
pub fn pr_set(b: &mut InterpBackend, v: u64) {
    set64(b, pr_ref(), v | 1);
}

/// 仮想 PR p_i → 物理番号。p0-p15 は静的で等番号。回転域
/// p16-p63 では rrb.pr 分だけ回す（`phys = 16+((i-16+rrb) mod 48)`）。
/// Ref: SPEC-IA64-SDM (Rev 2.3).
pub(super) fn phys_pr(b: &InterpBackend, i: u32) -> u32 {
    if i < 16 {
        return i;
    }
    let cfm = get64(b, cfm_ref());
    let rrb = cf(cfm, cfm_bit::RRB_PR, 6);
    if rrb == 0 {
        i
    } else {
        16 + ((i - 16 + rrb as u32) % 48)
    }
}

/// 述語 p_i の値。
#[must_use]
pub fn pred(b: &InterpBackend, i: u32) -> bool {
    (pr_get(b) >> phys_pr(b, i)) & 1 != 0
}

/// 述語 p_i への代入（p0 は `pr_set` が 1 に保つ）。`i` は仮想番号。
pub(super) fn pr_bit(b: &mut InterpBackend, i: u32, v: bool) {
    let mut p = pr_get(b);
    let phys = phys_pr(b, i);
    if v {
        p |= 1u64 << phys;
    } else {
        p &= !(1u64 << phys);
    }
    pr_set(b, p);
}

/// BR b_i の状態面。
#[must_use]
pub fn br_ref(i: u32) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, br) + (i as usize) * 8)
}

/// 命令ポインタの面。
#[must_use]
pub fn ip_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, ip))
}

/// CFM の面。
#[must_use]
pub fn cfm_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, cfm))
}

/// ループ分岐（B2）か。これらはスロット 2 限定で、qp を副作用の
/// 抑制には使わない特別系（SPEC-IA64-SDM: cloop/ctop/cexit は
/// PSR{5:0}（ユーザマスク）の面。
#[must_use]
pub fn psr_um_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, psr_um))
}

/// AR 番号 → CpuState 面。ユーザ可視分だけを持つ（残りは後段の
/// 段階で拡張する）。
pub(super) fn ar_ref(i: u64) -> Option<StateRef<W64>> {
    use core::mem::offset_of as off;
    let a = u8::try_from(i).ok()?;
    let off = match a {
        ar::RSC => off!(CpuState, rsc),
        ar::BSP => off!(CpuState, bsp),
        ar::BSPSTORE => off!(CpuState, bspstore),
        ar::RNAT => off!(CpuState, rnat),
        ar::CCV => off!(CpuState, ccv),
        ar::UNAT => off!(CpuState, unat),
        ar::FPSR => off!(CpuState, fpsr),
        ar::ITC => off!(CpuState, itc),
        ar::PFS => off!(CpuState, pfs),
        ar::LC => off!(CpuState, lc),
        ar::EC => off!(CpuState, ec),
        _ => return None,
    };
    Some(StateRef::<W64>::from_offset(off))
}

/// RSC.mode（rsc{1:0}）が非ゼロ。mode!=0 のとき bspstore/rnat の
/// 読み書きは不正命令（mov to/from AR の規則）。
fn rsc_mode_set(b: &InterpBackend) -> bool {
    get64(b, ar_ref(ar::RSC as u64).expect("rsc")) & 3 != 0
}

/// I 形式の mov to/from AR が触れる AR 集合（pfs/lc/ec）。
fn ar_i_ok(i: u64) -> bool {
    matches!(u8::try_from(i).ok(), Some(ar::PFS | ar::LC | ar::EC))
}

/// mov from AR。未収録・不正な AR は TRAP_ILL。
pub(super) fn ar_read(b: &InterpBackend, i: u64, i_form: bool) -> Result<u64, InterpExit> {
    if i_form && !ar_i_ok(i) {
        return Err(trap(TRAP_ILL));
    }
    let a = u8::try_from(i).map_err(|_| trap(TRAP_ILL))?;
    // bspstore/rnat は RSC.mode!=0 で読み出し不可。
    if matches!(a, ar::BSPSTORE | ar::RNAT) && rsc_mode_set(b) {
        return Err(trap(TRAP_ILL));
    }
    match ar_ref(i) {
        Some(r) => Ok(get64(b, r)),
        None => Err(trap(TRAP_ILL)),
    }
}

/// mov to AR。itc は読み取り専用、rsc/bsp はカーネル AR（ユーザ
/// モードでは特権フォールト）、bspstore/rnat は RSC.mode!=0 で
/// 不正、bspstore への書き込みは bsp も更新する（rnat は建築上
/// 不定のため据え置き）。
pub(super) fn ar_write(
    b: &mut InterpBackend,
    i: u64,
    v: u64,
    i_form: bool,
) -> Result<(), InterpExit> {
    if i_form && !ar_i_ok(i) {
        return Err(trap(TRAP_ILL));
    }
    let a = u8::try_from(i).map_err(|_| trap(TRAP_ILL))?;
    if matches!(a, ar::ITC | ar::RSC | ar::BSP) {
        return Err(trap(TRAP_ILL));
    }
    if matches!(a, ar::BSPSTORE | ar::RNAT) && rsc_mode_set(b) {
        return Err(trap(TRAP_ILL));
    }
    match ar_ref(i) {
        Some(r) => {
            set64(b, r, v);
            if a == ar::BSPSTORE {
                set64(b, ar_ref(ar::BSP as u64).expect("bsp"), v);
                // 新しい書き出し位置の NaT 集積を穴から RNAT
                // に読み戻す（正本の mov to ar.bspstore 規則）。
                let r = mem_ld(b, rse_hole(v), 8)?;
                set64(b, ar_ref(ar::RNAT as u64).expect("rnat"), r);
            }
            Ok(())
        }
        None => Err(trap(TRAP_ILL)),
    }
}
