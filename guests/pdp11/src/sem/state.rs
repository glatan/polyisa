// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 の CPU 状態参照・メモリ管理空間経由アクセス・条件コード補助である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{Backend as _, ExceptionKind, GuestException, StateRef, W16};

use crate::specifier::Width;
use crate::{CpuState, MFP_SP2_USER, MfpSp2Param, OddAddrTrapParam, mmu, psw};

/// トラップベクタ（バイトアドレス）。EMT/TRAP のような命令由来と、
/// バスエラーのような fault 由来の双方が同じ配送経路を通る。
// Ref: SPEC-PDP11-ARCH83（付録 A アドレス/ベクタ割付）.
pub mod tv {
    /// バスエラー・奇数アドレス（004）。
    pub const BUS: u16 = 0o004;
    /// 違法・予約命令（010）。
    pub const ILL: u16 = 0o010;
    /// BPT・トレーストラップ（014）。
    pub const BPT: u16 = 0o014;
    /// IOT（020）。
    pub const IOT: u16 = 0o020;
    /// EMT（030）。
    pub const EMT: u16 = 0o030;
    /// TRAP（034）。
    pub const TRAP: u16 = 0o034;
    /// 浮動例外（244。FP11 の浮動割込みと FIS のエラートラップが
    /// 同じ番号で経路は別 —— ARCH83 付録 A・付録 C）。
    pub const FPP: u16 = 0o244;
    /// メモリ管理 abort/trap（250。PAR/PDR の参照不可・長さ違反・
    /// read-only と、mm_trap モデルの trap 条件が届く）。
    pub const MMU: u16 = 0o250;
}

pub(crate) fn get16(b: &InterpBackend, r: StateRef<W16>) -> u16 {
    let off = r.offset();
    u16::from_le_bytes(b.state[off..off + 2].try_into().expect("w16"))
}

pub(crate) fn set16(b: &mut InterpBackend, r: StateRef<W16>, v: u16) {
    let off = r.offset();
    b.state[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

/// 汎用レジスタ r_i の状態面。
#[must_use]
pub fn r_ref(i: u8) -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, r) + usize::from(i) * 2)
}

/// 汎用レジスタ r_i の値。
#[must_use]
pub fn r_get(b: &InterpBackend, i: u8) -> u16 {
    get16(b, r_ref(i))
}

/// 汎用レジスタ r_i への代入。
pub fn r_set(b: &mut InterpBackend, i: u8, v: u16) {
    set16(b, r_ref(i), v);
}

/// PSW の状態面。
#[must_use]
pub fn psw_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, psw))
}

/// PSW の値。
#[must_use]
pub fn psw_get(b: &InterpBackend) -> u16 {
    get16(b, psw_ref())
}

/// PSW への代入。
pub fn psw_put(b: &mut InterpBackend, v: u16) {
    set16(b, psw_ref(), v);
}

/// PSW の 1 ビットを読む。
#[must_use]
pub fn psw_flag(b: &InterpBackend, bit: u16) -> bool {
    psw_get(b) & (1 << bit) != 0
}

/// PSW の 1 ビットを書く。
pub(super) fn psw_flag_set(b: &mut InterpBackend, bit: u16, v: bool) {
    let p = psw_get(b);
    psw_put(b, if v { p | 1 << bit } else { p & !(1 << bit) });
}

/// カーネル SP 退避先（モード切替で r6 と入れ替わる）。
fn ksp_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, ksp))
}

/// スーパーバイザ SP 退避先。
pub(super) fn ssp_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, ssp))
}

/// ユーザー SP 退避先。
fn usp_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, usp))
}

/// モード値 <15:14> が選ぶ SP 退避先。値 2（予約）はカーネル枠に
/// 畳む決定的な選択。
pub(crate) fn mode_sp_ref(mode: u16) -> StateRef<W16> {
    if mode == psw::SUPERVISOR {
        ssp_ref()
    } else if mode == psw::USER {
        usp_ref()
    } else {
        ksp_ref()
    }
}

/// MFPx/MTPx の %6 が指す前モード SP のモード値。前モード値 2
/// （予約）は J-11 でユーザー、他モデルは不定 → カーネル枠に畳む
/// 決定的選択（付録 B 項目 52）。
pub(super) fn sp_pm(b: &mut InterpBackend, pm: u16) -> u16 {
    if pm == 2 && b.param::<MfpSp2Param>() == MFP_SP2_USER {
        psw::USER
    } else {
        pm
    }
}

/// 第 2 レジスタセット r_i′ の状態面（dual_regset モデル）。
pub(crate) fn ralt_ref(i: u8) -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, ralt) + usize::from(i) * 2)
}

pub(super) fn wb_reg_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, wb_reg))
}

pub(super) fn wb_old_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, wb_old))
}

/// MMU 状態レジスタ MMR_i の値（mmu モデル。CSM は MMR3<3> が
/// 有効化を担う —— KDJ11-E UG）。
pub(super) fn mmr_get(b: &InterpBackend, i: u8) -> u16 {
    get16(
        b,
        StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, mmr) + usize::from(i) * 2),
    )
}

/// fault 系の例外（命令を中断。復帰先は命令先頭）。
/// code にはトラップベクタを載せる。
#[must_use]
pub fn fault(vec: u16) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Undefined,
        code: u64::from(vec),
        addr: None,
        in_delay_slot: false,
    })
}

/// trap 系の例外（命令が完結してから届く。復帰先は次の命令）。
#[must_use]
pub fn trap(vec: u16) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Trap,
        code: u64::from(vec),
        addr: None,
        in_delay_slot: false,
    })
}

/// ワードアクセスのアドレス検査。偶数は素通し。奇数は
/// `odd_addr_trap` が立つモデルではバスエラー fault（vector 004）、
/// 立たないモデルでは偶数に揃える（トラップ未実装のモデルの
/// 決定的な表現 —— LSI-11 系のワードサイクルは常に語境界で
/// 行われる。付録 B 項目 15/21）。
// Ref: SPEC-PDP11-ARCH83（付録 B）, SPEC-PDP11-LSI11.
pub(crate) fn waddr(b: &mut InterpBackend, a: u16) -> Result<u16, InterpExit> {
    if a & 1 == 0 {
        Ok(a)
    } else if b.param::<OddAddrTrapParam>() {
        Err(fault(tv::BUS))
    } else {
        Ok(a & !1)
    }
}

/// バイト読み出し（現モードのデータ空間 —— `mmu` が MMU 変換と
/// I/O ページ写像を担う）。
pub fn load_b(b: &mut InterpBackend, a: u16) -> Result<u8, InterpExit> {
    let mode = mmu::cur_mode(b);
    mmu::rd_b(b, a, mode, mmu::Space::D)
}

/// ワード読み出し（奇数アドレスは `waddr` の規則）。
pub fn load_w(b: &mut InterpBackend, a: u16) -> Result<u16, InterpExit> {
    let a = waddr(b, a)?;
    let mode = mmu::cur_mode(b);
    mmu::rd_w(b, a, mode, mmu::Space::D)
}

/// 現モード・空間を選ぶワード読み出し。MFPI/MFPD の前モード参照と
/// 間接指定子の指し先語（I 空間）が使う。
pub fn load_w_as(
    b: &mut InterpBackend,
    a: u16,
    mode: u16,
    sp: mmu::Space,
) -> Result<u16, InterpExit> {
    let a = waddr(b, a)?;
    mmu::rd_w(b, a, mode, sp)
}

/// バイト書き込み。
pub fn store_b(b: &mut InterpBackend, a: u16, v: u8) -> Result<(), InterpExit> {
    let mode = mmu::cur_mode(b);
    mmu::wr_b(b, a, mode, mmu::Space::D, v)
}

/// ワード書き込み（奇数アドレスは `waddr` の規則）。
pub fn store_w(b: &mut InterpBackend, a: u16, v: u16) -> Result<(), InterpExit> {
    let a = waddr(b, a)?;
    let mode = mmu::cur_mode(b);
    mmu::wr_w(b, a, mode, mmu::Space::D, v)
}

/// 現モード・空間を選ぶワード書き込み。トラップ配送のスタック
/// プッシュと MTPI/MTPD の前モード参照が使う。
pub fn store_w_as(
    b: &mut InterpBackend,
    a: u16,
    mode: u16,
    sp: mmu::Space,
    v: u16,
) -> Result<(), InterpExit> {
    let a = waddr(b, a)?;
    mmu::wr_w(b, a, mode, sp, v)
}

/// 命令語のフェッチ（現モードの I 空間。ワード整列は `waddr` の
/// 規則）。
pub fn fetch_w(b: &mut InterpBackend, a: u16) -> Result<u16, InterpExit> {
    let a = waddr(b, a)?;
    let mode = mmu::cur_mode(b);
    mmu::fetch(b, a, mode)
}

// ---- 条件コード ----

/// 幅の符号ビット（最大負 M.N.I.）と値マスク。最大正 M.P.I. は
/// `符号ビット - 1`、全 1 はマスクそのもので幅から導ける。
pub(super) fn sign_mask(w: Width) -> (u16, u16) {
    if w == Width::B {
        (0x80, 0xff)
    } else {
        (0x8000, 0xffff)
    }
}

/// 結果の N（符号）と Z（零）を立てる。V・C は命令ごとの規則が
/// 追記する（保存を含む）。
pub(super) fn cc_nz(b: &mut InterpBackend, v: u16, w: Width) {
    let (sign, mask) = sign_mask(w);
    psw_flag_set(b, psw::N, v & sign != 0);
    psw_flag_set(b, psw::Z, v & mask == 0);
}

/// 幅の値で mov 系の条件コードを立てる（N=符号・Z=零・V=0・C 保存）。
// Ref: SPEC-PDP11-ARCH83（第5章 mov の記述）.
pub(super) fn cc_mov(b: &mut InterpBackend, v: u16, w: Width) {
    cc_nz(b, v, w);
    psw_flag_set(b, psw::V, false);
}

/// 幅の値を調べる命令の条件コード（N=符号・Z=零・V=0・C=0。
/// tst 系。clr は値を見ずに立てるので呼び出し側が定数を渡す）。
/// CIS の検査系が返す「TST R0」にも使う。
pub fn cc_tst(b: &mut InterpBackend, v: u16, w: Width) {
    cc_mov(b, v, w);
    psw_flag_set(b, psw::C, false);
}
