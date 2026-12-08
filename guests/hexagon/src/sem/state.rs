// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon のレジスタ・パケット未確定域・実行文脈・共通演算ヘルパである。

use polyisa_engine::interp::{Ctrl, InterpBackend, InterpExit};
use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{StateRef, W32};

use crate::{CpuState, cnum, packet};

/// `handle_trap` に渡る内部番号。trap0 の即値は 0-63 なので、
/// ぶつからない値を不正命令用に取る。
pub const TRAP_ILL: u64 = u64::MAX;

/// HVX のベクトル幅（V73 系の 128B 固定、u32 32 ワード）。
pub(super) const VL: usize = 32;

pub(super) fn trap(code: u64) -> InterpExit {
    InterpExit::Exception(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Trap,
        code,
        addr: None,
        in_delay_slot: false,
    })
}

/// 符号拡張（`bits` は元の幅）。
pub(super) fn sext(v: u64, bits: u32) -> u32 {
    let sh = 64 - bits;
    (((v << sh) as i64) >> sh) as u32
}

/// データアクセス属性。整数の load/store は自然整列を要求する
/// （違反は例外）。
/// Ref: SPEC-HEXAGON-PRM (V79) memory access.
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

pub(super) fn get32(b: &InterpBackend, r: StateRef<W32>) -> u32 {
    let off = r.offset();
    u32::from_le_bytes(b.state[off..off + 4].try_into().expect("w32"))
}

pub(super) fn set32(b: &mut InterpBackend, r: StateRef<W32>, v: u32) {
    let off = r.offset();
    b.state[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// 汎用レジスタ r_i の状態面。
#[must_use]
pub fn r_ref(i: u32) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, r) + (i as usize) * 4)
}

/// 汎用レジスタ r_i の値（確定済み）。
#[must_use]
pub fn r_get(b: &InterpBackend, i: u32) -> u32 {
    get32(b, r_ref(i))
}

/// 汎用レジスタ r_i への代入（確定済み値の書き込み）。
pub fn r_set(b: &mut InterpBackend, i: u32, v: u32) {
    set32(b, r_ref(i), v);
}

/// 述語レジスタ P3:0 の面。
#[must_use]
pub fn p_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, p))
}

/// 述語レジスタ p_i の 8 ビット値。
#[must_use]
pub fn p_get(b: &InterpBackend, i: u32) -> u8 {
    (get32(b, p_ref()) >> (i * 8)) as u8
}

/// 述語 p_i への 8 ビット値の代入。
pub fn p_set(b: &mut InterpBackend, i: u32, v: u8) {
    let p = (get32(b, p_ref()) & !(0xff << (i * 8))) | (u32::from(v) << (i * 8));
    set32(b, p_ref(), p);
}

/// 述語 p_i の条件判定（LSB を見る。0xff/0x00 の比較結果と
/// バイト単位の値の両方で成り立つ）。
#[must_use]
pub fn pred(b: &InterpBackend, i: u32) -> bool {
    p_get(b, i) & 1 != 0
}

/// プログラムカウンタの面。
#[must_use]
pub fn pc_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// USR の面。
#[must_use]
pub fn usr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, usr))
}

/// HW スレッド状態（hwt）の面。割り当ては `threads::hwt`。
/// Ref: SPEC-HEXAGON-PRM (V79) hardware threads.
#[must_use]
pub fn hwt_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, hwt))
}

/// 制御レジスタ番号 → CpuState 面。ユーザ可視分だけを持つ
/// （UPCYCLE/FRAMELIMIT/FRAMEKEY/PKTCOUNT/UTIMER 等の残りは
/// 未収録）。
pub(super) fn c_ref(i: u64) -> Option<StateRef<W32>> {
    use core::mem::offset_of as off;
    let a = u8::try_from(i).ok()?;
    let off = match a {
        cnum::SA0 => off!(CpuState, sa0),
        cnum::LC0 => off!(CpuState, lc0),
        cnum::SA1 => off!(CpuState, sa1),
        cnum::LC1 => off!(CpuState, lc1),
        cnum::P3_0 => off!(CpuState, p),
        cnum::M0 => off!(CpuState, m0),
        cnum::M1 => off!(CpuState, m1),
        cnum::USR => off!(CpuState, usr),
        cnum::PC => off!(CpuState, pc),
        cnum::UGP => off!(CpuState, ugp),
        cnum::GP => off!(CpuState, gp),
        cnum::CS0 => off!(CpuState, cs0),
        cnum::CS1 => off!(CpuState, cs1),
        _ => return None,
    };
    Some(StateRef::<W32>::from_offset(off))
}

/// 制御レジスタ c_i の値。未収録の番号は不正。
pub fn c_get(b: &InterpBackend, i: u64) -> Result<u32, InterpExit> {
    match c_ref(i) {
        Some(r) => Ok(get32(b, r)),
        None => Err(trap(TRAP_ILL)),
    }
}

/// 制御レジスタ c_i への代入。PC は書き込み不可（読み取り専用）。
pub fn c_set(b: &mut InterpBackend, i: u64, v: u32) -> Result<(), InterpExit> {
    if i == u64::from(cnum::PC) {
        return Err(trap(TRAP_ILL));
    }
    match c_ref(i) {
        Some(r) => {
            set32(b, r, v);
            Ok(())
        }
        None => Err(trap(TRAP_ILL)),
    }
}

// ---- パケットの未確定域（pkt_*） ----

fn pkt_r_ref(i: u32) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_r) + (i as usize) * 4)
}

fn pkt_r_ok_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_r_ok))
}

fn pkt_p_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_p))
}

fn pkt_p_ok_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_p_ok))
}

fn pkt_prod_ref(pos: u32) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_prod) + (pos as usize) * 4)
}

pub(super) fn nv_pos_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, nv_pos))
}

pub(super) fn pkt_vok_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_v_ok))
}

pub(super) fn pkt_qok_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pkt_q_ok))
}

/// スロット命令の r_i への書き込み。パケット終端の commit まで
/// 確定値（r）には反映されない。同じパケット内位置の最初の
/// 書き込みは `.new` ストア値の生産者として pkt_prod に記録
/// する。
pub fn pkt_w(b: &mut InterpBackend, i: u32, v: u32) {
    set32(b, pkt_r_ref(i), v);
    set32(b, pkt_r_ok_ref(), get32(b, pkt_r_ok_ref()) | (1 << i));
    let pos = get32(b, nv_pos_ref());
    if pos < 4 && get32(b, pkt_prod_ref(pos)) & 0x20 == 0 {
        set32(b, pkt_prod_ref(pos), i | 0x20);
    }
}

/// スロット命令の p_i への書き込み（8 ビット値）。
pub fn pkt_pw(b: &mut InterpBackend, i: u32, v: u8) {
    let p = (get32(b, pkt_p_ref()) & !(0xff << (i * 8))) | (u32::from(v) << (i * 8));
    set32(b, pkt_p_ref(), p);
    set32(b, pkt_p_ok_ref(), get32(b, pkt_p_ok_ref()) | (1 << i));
}

/// `.new` オペランドが読むパケット内の一時値。パケット内で
/// 生産済みならその値、なければ None。
#[must_use]
pub fn r_new(b: &InterpBackend, i: u32) -> Option<u32> {
    if get32(b, pkt_r_ok_ref()) >> i & 1 != 0 {
        Some(get32(b, pkt_r_ref(i)))
    } else {
        None
    }
}

/// `.new` 述語（pX.new）。パケット内で生産済みならその値。
#[must_use]
pub fn p_new(b: &InterpBackend, i: u32) -> Option<bool> {
    if get32(b, pkt_p_ok_ref()) >> i & 1 != 0 {
        Some(((get32(b, pkt_p_ref()) >> (i * 8)) as u8) & 1 != 0)
    } else {
        None
    }
}

/// `.new` ストア値（`memXX(...) = Rt.new`）のソース。`pos` は
/// 消費命令のパケット内位置、`nt` はエンコードされた生産距離。
/// 生産命令の最初の gpr 書き込みの未確定値を返す。距離が
/// 無効、生産命令が gpr を書かない、書き込みが未確定域に
/// ないときは illegal。
/// Ref: SPEC-HEXAGON-PRM (V79) new-value stores.
pub(super) fn nv_src(b: &InterpBackend, pos: u32, nt: u64) -> Result<u32, InterpExit> {
    if nt == 0 || nt > u64::from(pos) {
        return Err(trap(TRAP_ILL));
    }
    let e = get32(b, pkt_prod_ref(pos - nt as u32));
    if e & 0x20 == 0 {
        return Err(trap(TRAP_ILL));
    }
    r_new(b, e & 0x1f).ok_or_else(|| trap(TRAP_ILL))
}

/// 現在のパケットがハードウェアループの終端かを保持する面
/// （bit0 = endloop0、bit1 = endloop1）。commit が LC 減算と
/// SA 復帰を行う。
#[must_use]
pub fn endloop_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, endloop))
}

/// 未確定域を捨てる（命令の失敗・illegal パケットで残った
/// 一時値を消す）。
pub fn pkt_clear(b: &mut InterpBackend) {
    set32(b, pkt_r_ok_ref(), 0);
    set32(b, pkt_p_ok_ref(), 0);
    set32(b, pkt_vok_ref(), 0);
    set32(b, pkt_qok_ref(), 0);
    for i in 0..4 {
        set32(b, pkt_prod_ref(i), 0);
    }
}

/// パケットの終わりで書き込みをまとめて反映する。pkt_*_ok の
/// ビットが立つ器だけ確定値へコピーし、未確定域をクリアする。
/// パケットがハードウェアループ終端（endloopN 標識）なら、
/// 対応する LC を検査して `if (LCn > 1) { LCn--; PC = SAn }`
/// を行い、戻り先アドレスを返す（なければ None）。LC<=1 の
/// 終端では減算せず次のパケットへ進む（ループ本体は回数
/// にかかわらず最低 1 回実行される）。両マーカのとき内側の
/// loop0 を先に検査する（loop0 が内側、loop1 が外側）。
/// Ref: SPEC-HEXAGON-PRM (V79) hardware loops.
pub fn commit(b: &mut InterpBackend) -> Result<Option<u32>, InterpExit> {
    let ok = get32(b, pkt_r_ok_ref());
    for i in 0..32 {
        if ok >> i & 1 != 0 {
            r_set(b, i, get32(b, pkt_r_ref(i)));
        }
    }
    set32(b, pkt_r_ok_ref(), 0);
    let pok = get32(b, pkt_p_ok_ref());
    if pok != 0 {
        let mut p = get32(b, p_ref());
        let pn = get32(b, pkt_p_ref());
        for i in 0..4 {
            if pok >> i & 1 != 0 {
                p = (p & !(0xff << (i * 8))) | (pn & 0xff << (i * 8));
            }
        }
        set32(b, p_ref(), p);
    }
    set32(b, pkt_p_ok_ref(), 0);
    // HX9: v/q の未確定域も確定値へコピーする。
    let vok = get32(b, pkt_vok_ref());
    if vok != 0 {
        let v0 = core::mem::offset_of!(CpuState, v);
        let p0 = core::mem::offset_of!(CpuState, pkt_v);
        for i in 0..32usize {
            if vok & (1 << i) != 0 {
                b.state
                    .copy_within(p0 + i * VL * 4..p0 + i * VL * 4 + VL * 4, v0 + i * VL * 4);
            }
        }
    }
    set32(b, pkt_vok_ref(), 0);
    let qok = get32(b, pkt_qok_ref());
    if qok != 0 {
        let q0 = core::mem::offset_of!(CpuState, q);
        let p0 = core::mem::offset_of!(CpuState, pkt_q);
        for i in 0..4usize {
            if qok & (1 << i) != 0 {
                b.state
                    .copy_within(p0 + i * 16..p0 + i * 16 + 16, q0 + i * 16);
            }
        }
    }
    set32(b, pkt_qok_ref(), 0);
    for i in 0..4 {
        set32(b, pkt_prod_ref(i), 0);
    }
    // ハードウェアループ終端の処理。endloop0 標識では LC0 を、
    // endloop1 標識では LC1 を検査する。内側 loop0 を先に評価
    // し、残りがあれば減算して SA への戻り先を返す。
    let el = get32(b, endloop_ref());
    if el & 1 != 0 {
        let lc = c_get(b, u64::from(cnum::LC0))?;
        if lc > 1 {
            c_set(b, u64::from(cnum::LC0), lc - 1)?;
            return Ok(Some(c_get(b, u64::from(cnum::SA0))?));
        }
    }
    if el & 2 != 0 {
        let lc = c_get(b, u64::from(cnum::LC1))?;
        if lc > 1 {
            c_set(b, u64::from(cnum::LC1), lc - 1)?;
            return Ok(Some(c_get(b, u64::from(cnum::SA1))?));
        }
    }
    Ok(None)
}

/// dot-if 修飾の述語条件。呼び出し側（フェッチ層）が命令語の
/// 述語選択桁から解釈して渡す。条件が偽なら意味論を実行しない
/// （qp 抑制に相当）。
#[derive(Clone, Copy, Debug)]
pub struct DotIf {
    /// 述語番号（p0-p3）。
    pub p: u8,
    /// 否定形（`if (!pX)`）。
    pub neg: bool,
    /// `.new` 条件（同一パケット内の一時値を読む）。
    pub new: bool,
}

/// 1 命令ぶんの実行文脈。フェッチ層がパケットから組み立てる。
#[derive(Clone, Copy, Debug, Default)]
pub struct Ctx {
    /// dot-if 修飾（なければ無条件）。
    pub cond: Option<DotIf>,
    /// 直前の constant extender が供給した 26 ビット即値。
    pub ext: Option<u32>,
    /// 現在のパケットの先頭アドレス（PC 相対の基底。extender 語を
    /// 含むパケット先頭）。
    pub pc: u32,
    /// 次のパケットのアドレス（call 系のリンク値）。
    pub next: u32,
    /// パケット内位置（pkt_prod の索引。`.new` ストア値の生産
    /// 距離 Nt の基準点）。
    pub pos: u32,
    /// dual jump で先に分岐が確定した（Section 9.7: 2 個目の
    /// 分岐命令はまるごと無視される。call の LR 更新・frame の
    /// 復帰・pred 書き込みもしない）。
    pub masked: bool,
}

/// extender 併合済みの即値。`raw` は extract_ops の値（zfill
/// 済みなら `shift` で生の桁値へ戻す）、`bits` は非拡張時の
/// 符号拡張幅。
/// Ref: SPEC-HEXAGON-PRM (V79) Section 10.9.
pub(super) fn ximm(ext: Option<u32>, raw: u64, shift: u32, bits: u32) -> u32 {
    match ext {
        Some(e) => packet::apply_ext(e, (raw >> shift) as u32 & 0x3f),
        None => sext(raw, bits),
    }
}

/// M 修飾レジスタの値（mu1: 0=m0, 1=m1）。
pub(super) fn mu(b: &InterpBackend, sel: u64) -> u32 {
    get32(b, c_ref(u64::from(cnum::M0) + sel).expect("m"))
}

// ---- HX5: 整数意味論の共用ヘルパ ----

/// 対レジスタの値（偶数側が下位ワード、奇数側が上位ワード）。
pub(super) fn r64(b: &InterpBackend, i: u32) -> u64 {
    u64::from(r_get(b, i)) | (u64::from(r_get(b, i + 1)) << 32)
}

/// 対レジスタへの書き込み（パケット未確定域経由）。
pub(super) fn pkt_w64(b: &mut InterpBackend, i: u32, v: u64) {
    pkt_w(b, i, v as u32);
    pkt_w(b, i + 1, (v >> 32) as u32);
}

/// USR.OVF（bit0）を立てる。:sat 系・sat 系で飽和が起きた
/// ときに粘着セットする。
pub(super) fn ovf(b: &mut InterpBackend) {
    set32(b, usr_ref(), get32(b, usr_ref()) | 1);
}

/// 符号 n ビット飽和。クランプしたら USR.OVF を立てて
/// 飽和値を返し、収まれば値のまま返す。
pub(super) fn satn(b: &mut InterpBackend, v: i64, n: u32) -> u64 {
    let hi = (1i64 << (n - 1)) - 1;
    let lo = -(1i64 << (n - 1));
    let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
    if v > hi {
        ovf(b);
        hi as u64
    } else if v < lo {
        ovf(b);
        (lo as u64) & mask
    } else {
        (v as u64) & mask
    }
}

/// 符号 n ビット飽和（USR.OVF を立てない内部用）。
pub(super) fn satq(v: i64, n: u32) -> u64 {
    let hi = (1i64 << (n - 1)) - 1;
    let lo = -(1i64 << (n - 1));
    v.clamp(lo, hi) as u64
}

/// 符号なし n ビット飽和。クランプしたら USR.OVF を立てる。
pub(super) fn usatn(b: &mut InterpBackend, v: i64, n: u32) -> u64 {
    let hi = (1i64 << n) - 1;
    if v > hi {
        ovf(b);
        hi as u64
    } else if v < 0 {
        ovf(b);
        0
    } else {
        v as u64
    }
}

/// 32 ビット符号飽和（sat_32）。
pub(super) fn sat32(b: &mut InterpBackend, v: i64) -> u32 {
    satn(b, v, 32) as u32
}

/// 16 ビット符号飽和（sat_16）。
pub(super) fn sat16(b: &mut InterpBackend, v: i64) -> u32 {
    satn(b, v, 16) as u32
}

/// 符号拡張 u32 → i64。
pub(super) fn sx32(v: u32) -> i64 {
    i64::from(v as i32)
}

/// v の i 番目の符号付き半語（h[i]）。
pub(super) fn sh(v: u32, i: u32) -> i64 {
    i64::from(((v >> (16 * i)) & 0xffff) as u16 as i16)
}

/// v の i 番目の符号なし半語（uh[i]）。
pub(super) fn uh(v: u32, i: u32) -> i64 {
    i64::from((v >> (16 * i)) & 0xffff)
}

/// 述語値（真=0xff、偽=0x00）。
pub(super) fn pval(v: bool) -> u8 {
    if v { 0xff } else { 0 }
}

/// シフト量（Rt の下位 7 ビットを符号拡張した -64..63）。
pub(super) fn shamt(t: u32) -> i32 {
    ((t as i32) << 25) >> 25
}

/// duplex subinsn の 4 ビット部分集合符号 → 汎用レジスタ番号
/// （r0-7→0-7、r16-23→8-15）。
/// Ref: SPEC-HEXAGON-PRM (V79) sub-instructions.
pub(super) fn dxr(c: u64) -> u32 {
    let c = c as u32;
    if c < 8 { c } else { c + 8 }
}

/// duplex subinsn の 3 ビット対レジスタ符号 → 偶数側の番号
/// （R1:0..R7:6→0-3、R17:16..R23:22→4-7）。
pub(super) fn dxp(c: u64) -> u32 {
    let c = c as u32;
    if c < 4 { 2 * c } else { 2 * c + 8 }
}

/// subinsn のレジスタ符号 `i` の値（確定済み）。
pub(super) fn dxr_get(b: &InterpBackend, i: u64) -> u32 {
    r_get(b, dxr(i))
}

/// 制御転送を記録する。パケット内の先勝ちはフェッチ層が裁く。
pub(super) fn jump(b: &mut InterpBackend, target: u32) {
    b.ctrl = Ctrl::Jump(u64::from(target));
}

/// 分岐内部の述語条件（`if ([!]Pu[.new])` qualifier）。真なら
/// 分岐側を実行する。
pub(super) fn pq(b: &InterpBackend, p: u64, neg: u64, new: bool) -> bool {
    let v = if new {
        p_new(b, p as u32).unwrap_or_else(|| pred(b, p as u32))
    } else {
        pred(b, p as u32)
    };
    v != (neg != 0)
}
