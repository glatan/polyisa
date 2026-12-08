// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SuperH の CPU 状態参照・SR/FPSCR フラグ・メモリ読み書き補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{
    Backend, Cmp, ExceptionKind, F32, F64, GuestException, StateRef, W8, W16, W32, W64,
};

use crate::CpuState;

/// 汎用レジスタ参照。SH の R0-R15 は全て通常の読み書きレジスタ
/// （SH にはゼロ結線のレジスタはない）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct R(pub u8);

impl R {
    /// 状態の位置。
    #[must_use]
    pub fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, r) + (self.0 as usize) * 4)
    }

    /// 読み出し。
    pub fn get<B: Backend>(self, b: &mut B) -> B::V<W32> {
        b.get(self.state())
    }

    /// 書き込み。
    pub fn set<B: Backend>(self, b: &mut B, v: B::V<W32>) {
        b.set(self.state(), v);
    }
}

/// SR のビット。ユーザ面で立つ T/S/IMASK/Q/M/FD/RC/BL/RB/MD。
/// Ref: SPEC-SUPERH-SH4 §2.4.
pub const SR_T: u32 = 0x1;
pub const SR_S: u32 = 0x2;
pub const SR_IMASK: u32 = 0xf0;
pub const SR_Q: u32 = 0x100;
pub const SR_M: u32 = 0x200;
pub const SR_FD: u32 = 0x8000;
pub const SR_RC: u32 = 0x0fff_0000;
pub const SR_BL: u32 = 0x1000_0000;
pub const SR_RB: u32 = 0x2000_0000;
pub const SR_MD: u32 = 0x4000_0000;

/// FPSCR のビット。RM(0-1)・DN(18)・PR(19)・SZ(20)・FR(21)。
/// PR=倍精度モード、SZ=対転送モード、FR=FP バンク選択。
/// Ref: SPEC-SUPERH-SH4 §6（FPSCR 構成）.
pub const FPSCR_RM: u32 = 0x3;
pub const FPSCR_DN: u32 = 0x4_0000;
pub const FPSCR_PR: u32 = 0x8_0000;
pub const FPSCR_SZ: u32 = 0x10_0000;
pub const FPSCR_FR: u32 = 0x20_0000;

/// Trap コード（`handle_trap` に渡る内部番号）。
/// `trapa` は即値をそのまま code に載せる。
pub const TRAP_PRIV: u64 = 3;
/// 遅延スロット内の分岐（slot-illegal）など不正命令。
pub const TRAP_ILL: u64 = 4;

/// CPU 状態の位置たち。
#[must_use]
pub fn pc_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pc))
}

#[must_use]
pub fn pr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, pr))
}

#[must_use]
pub fn sr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, sr))
}

#[must_use]
pub fn gbr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, gbr))
}

#[must_use]
pub fn vbr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, vbr))
}

#[must_use]
pub fn mach_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, mach))
}

#[must_use]
pub fn macl_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, macl))
}

#[must_use]
pub fn fpul_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpul))
}

#[must_use]
pub fn fpscr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fpscr))
}

#[must_use]
pub fn sgr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, sgr))
}

#[must_use]
pub fn ssr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, ssr))
}

#[must_use]
pub fn spc_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, spc))
}

#[must_use]
pub fn dbr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, dbr))
}

#[must_use]
pub fn tbr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, tbr))
}

/// SH-4 の R_BANK の位置。
#[must_use]
pub fn rbank_ref(i: u8) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, rbank) + (i as usize) * 4)
}

/// FR の位置。
#[must_use]
pub fn fr_ref(i: u8) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, fr) + (i as usize) * 4)
}

/// XF の位置。
#[must_use]
pub fn xf_ref(i: u8) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, xf) + (i as usize) * 4)
}

// ----------------------------------------------------------------
// V<u32>/V<u64> の定数・演算ヘルパ（`b.` 呼出は全て文単位で行い、
// 引数への入れ子を避ける）
// ----------------------------------------------------------------

pub(super) fn k<B: Backend>(b: &mut B, v: u64) -> B::V<W32> {
    b.konst::<W32>(v as u32)
}

pub(super) fn k64<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn rget<B: Backend>(b: &mut B, i: u64) -> B::V<W32> {
    R(i as u8).get(b)
}

pub(super) fn rset<B: Backend>(b: &mut B, i: u64, v: B::V<W32>) {
    R(i as u8).set(b, v);
}

pub(super) fn and_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.and(x, c)
}

pub(super) fn or_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.or(x, c)
}

pub(super) fn add_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.add(x, c)
}

pub(super) fn sub_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.sub(x, c)
}

pub(super) fn shl_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.shl(x, c)
}

pub(super) fn shr_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.shr_l(x, c)
}

pub(super) fn sra_n<B: Backend>(b: &mut B, x: B::V<W32>, n: u32) -> B::V<W32> {
    let c = k(b, u64::from(n));
    b.shr_a(x, c)
}

/// `bits` ビット符号拡張。
pub(super) fn sext_bits<B: Backend>(b: &mut B, x: B::V<W32>, bits: u32) -> B::V<W32> {
    let t = shl_n(b, x, 32 - bits);
    sra_n(b, t, 32 - bits)
}

/// `B::B` を V<u32> の 0/1 にする。
pub(super) fn bval<B: Backend>(b: &mut B, c: B::B) -> B::V<W32> {
    let zero = k(b, 0);
    let one = k(b, 1);
    b.select::<W32>(c, one, zero)
}

/// `B::B` の否定。
pub(super) fn bnot<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let zero = k(b, 0);
    let one = k(b, 1);
    let v = b.select::<W32>(c, zero, one);
    b.cmp(Cmp::Ne, v, zero)
}

/// `B::B` 同士の論理積。
pub(super) fn band<B: Backend>(b: &mut B, a: B::B, c: B::B) -> B::B {
    let av = bval(b, a);
    let cv = bval(b, c);
    let v = b.and(av, cv);
    nz(b, v)
}

/// `B::B` 同士の論理和。
pub(super) fn bor<B: Backend>(b: &mut B, a: B::B, c: B::B) -> B::B {
    let av = bval(b, a);
    let cv = bval(b, c);
    let v = b.or(av, cv);
    nz(b, v)
}

/// `c ? t : f`。
pub(super) fn selv<B: Backend>(b: &mut B, c: B::B, t: B::V<W32>, f: B::V<W32>) -> B::V<W32> {
    b.select::<W32>(c, t, f)
}

// ----------------------------------------------------------------
// SR の T/S/Q/M
// ----------------------------------------------------------------

pub(super) fn get_sr<B: Backend>(b: &mut B) -> B::V<W32> {
    b.get(sr_ref())
}

pub(super) fn set_sr<B: Backend>(b: &mut B, v: B::V<W32>) {
    b.set(sr_ref(), v);
}

/// `mask` のビットを LSB 起算で読む（単一ビットのフラグ用）。
pub(super) fn get_flag<B: Backend>(b: &mut B, mask: u32) -> B::V<W32> {
    let sr = get_sr(b);
    let m = and_n(b, sr, mask);
    shr_n(b, m, mask.trailing_zeros())
}

/// `mask` の最下位位置に `v`（0/1）を書く。
pub(super) fn set_flag<B: Backend>(b: &mut B, mask: u32, v: B::V<W32>) {
    let sr = get_sr(b);
    let sr = and_n(b, sr, !mask);
    let vv = and_n(b, v, 1);
    let vv = shl_n(b, vv, mask.trailing_zeros());
    let sr = b.or(sr, vv);
    set_sr(b, sr);
}

pub(super) fn get_t<B: Backend>(b: &mut B) -> B::V<W32> {
    get_flag(b, SR_T)
}

pub(super) fn set_t<B: Backend>(b: &mut B, v: B::V<W32>) {
    set_flag(b, SR_T, v);
}

/// T に比較結果を書く。
pub(super) fn set_t_cmp<B: Backend>(b: &mut B, c: B::B) {
    let v = bval(b, c);
    set_t(b, v);
}

// ----------------------------------------------------------------
// FPSCR と FP レジスタバンク
// ----------------------------------------------------------------

fn get_fpscr<B: Backend>(b: &mut B) -> B::V<W32> {
    b.get(fpscr_ref())
}

/// `mask` の FPSCR ビットを 0/1 で読む。
pub(super) fn get_fpscr_bit<B: Backend>(b: &mut B, mask: u32) -> B::V<W32> {
    let v = get_fpscr(b);
    let m = and_n(b, v, mask);
    shr_n(b, m, mask.trailing_zeros())
}

/// `mask` の FPSCR ビットに `v`（0/1）を書く。
pub(super) fn set_fpscr_bit<B: Backend>(b: &mut B, mask: u32, v: B::V<W32>) {
    let f = get_fpscr(b);
    let f = and_n(b, f, !mask);
    let vv = and_n(b, v, 1);
    let vv = shl_n(b, vv, mask.trailing_zeros());
    let f = b.or(f, vv);
    b.set(fpscr_ref(), f);
}

/// 建築上の FRn の読み出し。FPSCR.FR=0 は fr[]、1 は xf[] を指す。
/// Ref: SPEC-SUPERH-SH4 §6（FR バンク選択）.
pub(super) fn afr_get<B: Backend>(b: &mut B, i: u64) -> B::V<W32> {
    let sel = get_fpscr_bit(b, FPSCR_FR);
    let a = b.get(fr_ref(i as u8));
    let x = b.get(xf_ref(i as u8));
    let zz = k(b, 0);
    let s = b.cmp(Cmp::Ne, sel, zz);
    selv(b, s, x, a)
}

/// 建築上の FRn への書き込み（`if_then_else` の Exit が伝搬する）。
pub(super) fn afr_set<B: Backend>(b: &mut B, i: u64, v: B::V<W32>) -> Result<(), B::Exit> {
    let sel = get_fpscr_bit(b, FPSCR_FR);
    let zz = k(b, 0);
    let s = b.cmp(Cmp::Ne, sel, zz);
    b.if_then_else(
        s,
        |b| {
            b.set(xf_ref(i as u8), v);
            Ok(())
        },
        |b| {
            b.set(fr_ref(i as u8), v);
            Ok(())
        },
    )
}

/// 建築上の XDn（FR バンクと逆の側）の読み出し。FTRV の行列バンク。
pub(super) fn axd_get<B: Backend>(b: &mut B, i: u64) -> B::V<W32> {
    let sel = get_fpscr_bit(b, FPSCR_FR);
    let a = b.get(fr_ref(i as u8));
    let x = b.get(xf_ref(i as u8));
    let zz = k(b, 0);
    let s = b.cmp(Cmp::Ne, sel, zz);
    selv(b, s, a, x)
}

/// 建築上の XDn への書き込み（FR バンクと逆の側）。
fn axd_set<B: Backend>(b: &mut B, i: u64, v: B::V<W32>) -> Result<(), B::Exit> {
    let sel = get_fpscr_bit(b, FPSCR_FR);
    let zz = k(b, 0);
    let s = b.cmp(Cmp::Ne, sel, zz);
    b.if_then_else(
        s,
        |b| {
            b.set(fr_ref(i as u8), v);
            Ok(())
        },
        |b| {
            b.set(xf_ref(i as u8), v);
            Ok(())
        },
    )
}

/// SZ=1 対転送のペア読み出し（上位語, 下位語）。命令語の 4 ビット
/// レジスタ桁 `field` が奇数のときは XDn（FR バンクと逆の側）の
/// ペアを指し、偶数のときは FR バンクのペアを指す。ペア内の語順は
/// `field & 14` が先・`+1` が後（対転送の並びはエンディアンに
/// 依らない。各 32 ビット半分だけがエンディアン変換される）。
/// Ref: SPEC-SUPERH-SH4 §6（FMOV の SZ=1 対転送と XDn）、
/// SPEC-SUPERH-SH4 §8.6（pair access は半分ごとに変換される）。
pub(super) fn pair_get<B: Backend>(b: &mut B, field: u64) -> (B::V<W32>, B::V<W32>) {
    let i = field & 14;
    if field & 1 != 0 {
        (axd_get(b, i), axd_get(b, i + 1))
    } else {
        (afr_get(b, i), afr_get(b, i + 1))
    }
}

/// SZ=1 対転送のペア書き込み。`field` の奇数ビットで FR↔XD を
/// 切替える（`pair_get` と同じ規則）。
/// Ref: SPEC-SUPERH-SH4 §6.
pub(super) fn pair_set<B: Backend>(
    b: &mut B,
    field: u64,
    hi: B::V<W32>,
    lo: B::V<W32>,
) -> Result<(), B::Exit> {
    let i = field & 14;
    if field & 1 != 0 {
        axd_set(b, i, hi)?;
        axd_set(b, i + 1, lo)
    } else {
        afr_set(b, i, hi)?;
        afr_set(b, i + 1, lo)
    }
}

/// DR ペアを F64 のビット列にする。DRn = FR[n]（上位）:FR[n+1]（下位）、
/// `i` は偶数のペア基底（`n & 14`）。
/// Ref: SPEC-SUPERH-SH4 §6（DR レジスタ）.
pub(super) fn dr_get<B: Backend>(b: &mut B, i: u64) -> B::V<F64> {
    let hi = afr_get(b, i);
    let lo = afr_get(b, i + 1);
    let h64 = b.zext::<W32, W64>(hi);
    let l64 = b.zext::<W32, W64>(lo);
    let c32 = k64(b, 32);
    let hs = b.shl(h64, c32);
    let w = b.or(hs, l64);
    b.trunc::<W64, F64>(w)
}

/// F64 ビット列を DR ペアに書く。
pub(super) fn dr_set<B: Backend>(b: &mut B, i: u64, v: B::V<F64>) -> Result<(), B::Exit> {
    let w: B::V<W64> = b.trunc::<F64, W64>(v);
    let c32 = k64(b, 32);
    let hs = b.shr_l(w, c32);
    let hi = b.trunc::<W64, W32>(hs);
    let lo = b.trunc::<W64, W32>(w);
    afr_set(b, i, hi)?;
    afr_set(b, i + 1, lo)
}

/// `c` が非ゼロか（V32 の真偽値化）。
pub(super) fn nz<B: Backend>(b: &mut B, v: B::V<W32>) -> B::B {
    let zz = k(b, 0);
    b.cmp(Cmp::Ne, v, zz)
}

/// f32 ビット列の定数。
pub(super) fn kf<B: Backend>(b: &mut B, bits: u32) -> B::V<F32> {
    b.konst::<F32>(bits)
}

/// FVn（FR バンクの 4 連）の i 番目を f32 で読む。
pub(super) fn fv_get<B: Backend>(b: &mut B, base: u64, i: u64) -> B::V<F32> {
    let w = afr_get(b, base + i);
    b.trunc(w)
}

/// 2 語ロードの結果（SZ=1 の対転送。上位語・下位語）。
pub(super) type Word2<B> = (<B as Backend>::V<W32>, <B as Backend>::V<W32>);

/// 2 語ロード（SZ=1 の対転送。ea/ea+4）。返す (先, 後) は
/// メモリの昇順の語で、ペアの `&14` 側・`+1` 側にそのまま対応する
/// （対転送の語順はエンディアン不変。LE でも BE でも
/// mem[ea]→ペア先頭、mem[ea+4]→ペア後続）。
/// Ref: SPEC-SUPERH-SH4 §8.6（pair access）.
pub(super) fn load2<B: Backend>(
    b: &mut B,
    ea: B::V<W32>,
    endian: Endian,
) -> Result<Word2<B>, B::Exit> {
    let hi = load_s(b, ea, 4, false, endian)?;
    let ea2 = add_n(b, ea, 4);
    let lo = load_s(b, ea2, 4, false, endian)?;
    Ok((hi, lo))
}

// ----------------------------------------------------------------
// メモリアクセスの属性
// ----------------------------------------------------------------

// データアクセスの整列属性は Unaligned にする。SH-4 Linux の
// カーネルはユーザの非整列アクセスを unaligned fixup で透過的に
// 処理し、glibc の SH-4 memcpy/memset 系はこれを前提に非整列の
// mov.l を使う。整列例外の検出はこのモデルの対象外。
// Ref: SRC-LINUX — arch/sh/kernel/traps.c（unaligned fixup）.
fn data_read(endian: Endian) -> Access {
    Access {
        endian,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    }
}

fn data_write(endian: Endian) -> Access {
    Access {
        endian,
        align: Align::Unaligned,
        kind: AccessKind::DataWrite,
    }
}

/// `movli`/`movco` と `cas.l` の不可分アクセス。
pub(super) fn atomic_rw(endian: Endian) -> Access {
    Access {
        endian,
        align: Align::Natural,
        kind: AccessKind::AtomicRw,
    }
}

/// 例外を投げる。
pub(super) fn raise<B: Backend>(b: &mut B, kind: ExceptionKind, code: u64) -> B::Exit {
    b.raise(GuestException {
        kind,
        code,
        addr: None,
        in_delay_slot: false,
    })
}

// ----------------------------------------------------------------
// 意味論の部品
// ----------------------------------------------------------------

/// `v`（W32）を W64 に 0 拡張してメモリ番地にする。
pub(super) fn ea64<B: Backend>(b: &mut B, v: B::V<W32>) -> B::V<W64> {
    b.zext::<W32, W64>(v)
}

/// サイズ `size`（1/2/4）のロード（`sign` で符号拡張）。
pub(super) fn load_s<B: Backend>(
    b: &mut B,
    ea: B::V<W32>,
    size: u32,
    sign: bool,
    endian: Endian,
) -> Result<B::V<W32>, B::Exit> {
    let a = ea64(b, ea);
    let v = match size {
        1 => {
            let v: B::V<W8> = b.load(a, data_read(endian))?;
            if sign {
                b.sext::<W8, W32>(v)
            } else {
                b.zext::<W8, W32>(v)
            }
        }
        2 => {
            let v: B::V<W16> = b.load(a, data_read(endian))?;
            if sign {
                b.sext::<W16, W32>(v)
            } else {
                b.zext::<W16, W32>(v)
            }
        }
        _ => {
            let v: B::V<W32> = b.load(a, data_read(endian))?;
            v
        }
    };
    Ok(v)
}

/// サイズ `size` のストア。
pub(super) fn store_s<B: Backend>(
    b: &mut B,
    ea: B::V<W32>,
    v: B::V<W32>,
    size: u32,
    endian: Endian,
) -> Result<(), B::Exit> {
    let a = ea64(b, ea);
    match size {
        1 => {
            let t: B::V<W8> = b.trunc::<W32, W8>(v);
            b.store::<W8>(a, t, data_write(endian))
        }
        2 => {
            let t: B::V<W16> = b.trunc::<W32, W16>(v);
            b.store::<W16>(a, t, data_write(endian))
        }
        _ => b.store::<W32>(a, v, data_write(endian)),
    }
}

/// pc+disp*2 の 32 ビット折返し（SH の分岐ターゲット規則。
/// ターゲット = pc + 4 + sext(disp)*2。pc は分岐命令の番地）。
// Ref: SPEC-SUPERH-SH2 §6.4（分岐先計算）.
pub(super) fn rel_target(pc: u64, disp: i64) -> u64 {
    pc.wrapping_add(4).wrapping_add(disp.wrapping_mul(2) as u64) & 0xffff_ffff
}

/// `t` を W64 の分岐ターゲットにする。
pub(super) fn jump32<B: Backend>(b: &mut B, t: B::V<W32>) {
    let a = ea64(b, t);
    b.jump(a);
}

/// フィールド値の符号拡張（ホスト側計算）。
pub(super) fn sext(v: u64, bits: u32) -> i64 {
    let sh = 64 - bits;
    ((v << sh) as i64) >> sh
}

/// MAC（mach:macl の 64 ビット）に `p`（W64）を足す。
/// S ビットの飽和は段階18 の範囲外。
pub(super) fn mac_add<B: Backend>(b: &mut B, p: B::V<W64>) {
    let hi = b.get(mach_ref());
    let lo = b.get(macl_ref());
    let c32 = k64(b, 32);
    let h = b.zext::<W32, W64>(hi);
    let l = b.zext::<W32, W64>(lo);
    let hsh = b.shl(h, c32);
    let cur = b.or(hsh, l);
    let sum = b.add(cur, p);
    let c32b = k64(b, 32);
    let s_hi = b.shr_l(sum, c32b);
    let new_hi = b.trunc::<W64, W32>(s_hi);
    let new_lo = b.trunc::<W64, W32>(sum);
    b.set(mach_ref(), new_hi);
    b.set(macl_ref(), new_lo);
}

/// `c ? f() : g()` — F32 版の 2 路選択。
pub(super) fn if_then_f<B: Backend>(
    b: &mut B,
    c: B::B,
    f: impl FnOnce(&mut B) -> B::V<F32>,
    g: impl FnOnce(&mut B) -> B::V<F32>,
) -> B::V<F32> {
    let tv = f(b);
    let gv = g(b);
    b.select::<F32>(c, tv, gv)
}

/// `c ? f() : g()` — W32 版の 2 路選択。
pub(super) fn if_then_w<B: Backend>(
    b: &mut B,
    c: B::B,
    f: impl FnOnce(&mut B) -> B::V<W32>,
    g: impl FnOnce(&mut B) -> B::V<W32>,
) -> B::V<W32> {
    let tv = f(b);
    let gv = g(b);
    b.select::<W32>(c, tv, gv)
}
