// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSE/AVX のベクタレジスタ参照・転送・論理・並べ替え・ブロードキャスト・ギャザー命令（`mov_x_w`・`vperm*`・`vgather` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, W8, W16, W32, W64, W128, Width};

use super::sse_avx_int::{
    blendp_val, blendv_val, insertps_val, pack_val, pmovx_val, pshufb_val, vbin2, vun2,
};
use super::xsave::madd;
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr, Xmm};

/// ModRM.reg の XMM。
pub(super) fn reg_x(d: &MapDec) -> Xmm {
    Xmm(decode::reg(d).0)
}

/// ModRM.r/m の XMM（mod=11 のみで使う）。
pub(super) fn rm_x(d: &MapDec) -> Xmm {
    Xmm(decode::rm_reg(d).0)
}

/// xmm/m64 の下位 64 ビット（パックシフトのカウント被演算子）。
pub fn xm_lo64<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<B::V<W64>, B::Exit> {
    let v = rx(b, ea, 64)?;
    Ok(b.trunc::<W128, W64>(v))
}

/// xmm/m を読む。メモリは `bits` 幅で読み、上位はゼロ拡張。
pub(super) fn rx<B: Backend>(
    b: &mut B,
    ea: &Rm<B::V<W64>>,
    bits: u32,
) -> Result<B::V<W128>, B::Exit> {
    match ea {
        Rm::Reg(g) => Ok(b.get(sem::xmm_ref(Xmm(g.0)))),
        Rm::Mem { a, .. } => {
            let a = *a;
            match bits {
                8 => {
                    let v: B::V<W8> = b.load::<W8>(a, sem::DATA_READ)?;
                    Ok(b.zext::<W8, W128>(v))
                }
                16 => {
                    let v: B::V<W16> = b.load::<W16>(a, sem::DATA_READ)?;
                    Ok(b.zext::<W16, W128>(v))
                }
                32 => {
                    let v: B::V<W32> = b.load::<W32>(a, sem::DATA_READ)?;
                    Ok(b.zext::<W32, W128>(v))
                }
                64 => {
                    let v: B::V<W64> = b.load::<W64>(a, sem::DATA_READ)?;
                    Ok(b.zext::<W64, W128>(v))
                }
                _ => b.load::<W128>(a, sem::DATA_READ),
            }
        }
    }
}

/// xmm/m に `v` の下位 `bits` を書く。レジスタ直接は 128 ビット全体を
/// `v`（呼び出し側が上位を合成済み）で上書きする。
pub(super) fn wx<B: Backend>(
    b: &mut B,
    ea: &Rm<B::V<W64>>,
    bits: u32,
    v: B::V<W128>,
) -> Result<(), B::Exit> {
    match ea {
        Rm::Reg(g) => {
            b.set(sem::xmm_ref(Xmm(g.0)), v);
            Ok(())
        }
        Rm::Mem { a, .. } => {
            let a = *a;
            match bits {
                32 => {
                    let v32: B::V<W32> = b.trunc::<W128, W32>(v);
                    b.store::<W32>(a, v32, sem::DATA_WRITE)
                }
                64 => {
                    let v64: B::V<W64> = b.trunc::<W128, W64>(v);
                    b.store::<W64>(a, v64, sem::DATA_WRITE)
                }
                _ => b.store::<W128>(a, v, sem::DATA_WRITE),
            }
        }
    }
}

/// 128 ビット値の `at` ビットから `bits` 幅を取り出してゼロ拡張する。
pub(super) fn lane128<B: Backend>(b: &mut B, v: B::V<W128>, at: u32, bits: u32) -> B::V<W128> {
    let sh = b.konst::<W128>(u128::from(at));
    let shifted = b.shr_l::<W128>(v, sh);
    let mask = b.konst::<W128>((1u128 << bits) - 1);
    b.and::<W128>(shifted, mask)
}

/// `dst` の `at` ビットから `bits` 幅を `v` の下位で置き換える。
pub(super) fn put_lane128<B: Backend>(
    b: &mut B,
    dst: B::V<W128>,
    v: B::V<W128>,
    at: u32,
    bits: u32,
) -> B::V<W128> {
    let mask = b.konst::<W128>((1u128 << bits) - 1);
    let lo = b.and::<W128>(v, mask);
    let sh = b.konst::<W128>(u128::from(at));
    let part = b.shl::<W128>(lo, sh);
    let hole = b.shl::<W128>(mask, sh);
    let nhole = b.not::<W128>(hole);
    let keep = b.and::<W128>(dst, nhole);
    b.or::<W128>(keep, part)
}

/// 128 ビット移動の読み込み（movups/movupd/movaps/movapd/movdqa/movdqu）。
pub fn mov_x_w<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rx(b, ea, 128)?;
    b.set(sem::xmm_ref(reg_x(d)), v);
    Ok(())
}

/// 128 ビット移動の書き込み。
pub fn mov_w_x<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    wx(b, ea, 128, v)
}

/// MOVSS/MOVSD の読み込み。mod=11 は下位のみ書き換えて上位を保持、
/// メモリは 32/64 ビットを読んで上位をゼロクリア。
pub fn movs_ld<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    bits: u32,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    if d.modrm >= 0xC0 {
        let s = rx(b, ea, 128)?;
        let old: B::V<W128> = b.get(sem::xmm_ref(dst));
        let v = put_lane128(b, old, s, 0, bits);
        b.set(sem::xmm_ref(dst), v);
    } else {
        let v = rx(b, ea, bits)?;
        b.set(sem::xmm_ref(dst), v);
    }
    Ok(())
}

/// MOVSS/MOVSD の書き込み。mod=11 は下位のみコピー（上位は dst のまま）。
pub fn movs_st<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    bits: u32,
) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    if d.modrm >= 0xC0 {
        let old = rx(b, ea, 128)?;
        let v = put_lane128(b, old, s, 0, bits);
        wx(b, ea, 128, v)
    } else {
        wx(b, ea, bits, s)
    }
}

/// MOVQ xmm, xmm/m64（F3 0F 7E）。下位 64 をコピーし上位はゼロ。
pub fn movq_x_w<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = rx(b, ea, 64)?;
    b.set(sem::xmm_ref(reg_x(d)), v);
    Ok(())
}

/// MOVQ xmm/m64, xmm（66 0F D6）。mod=11 は下位 64 のみ書き換え上位はゼロ。
pub fn movq_w_x<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let lo = lane128(b, s, 0, 64);
    wx(b, ea, if d.modrm >= 0xC0 { 128 } else { 64 }, lo)
}

/// MOVD/MOVQ xmm, r/m（66 0F 6E）。REX.W で 64 ビット。
pub fn movd_x_e<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = if d.rex & 8 != 0 {
        let v: B::V<W64> = decode::rd64(b, ea)?;
        b.zext::<W64, W128>(v)
    } else {
        let v: B::V<W32> = decode::rd32(b, ea)?;
        b.zext::<W32, W128>(v)
    };
    b.set(sem::xmm_ref(reg_x(d)), v);
    Ok(())
}

/// MOVD/MOVQ r/m, xmm（66 0F 7E）。REX.W で 64 ビット。
pub fn movd_e_x<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    if d.rex & 8 != 0 {
        let v: B::V<W64> = b.trunc::<W128, W64>(s);
        decode::wr64(b, ea, v)
    } else {
        let v: B::V<W32> = b.trunc::<W128, W32>(s);
        decode::wr32(b, ea, v)
    }
}

/// MOVLPS/MOVLPD の読み込み（0F 12、メモリ形のみ）。下位 64 を
/// 読み込む。F3 は MOVSLDUP、F2 は MOVDDUP。mod=11 は
/// MOVHLPS/MOVLHPS（別宣言）。
pub fn movl_d<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    if d.rep == 0xF3 {
        // MOVSLDUP: 偶数の 32 ビット要素を複製。
        let s = rx(b, ea, 128)?;
        let l0 = lane128(b, s, 0, 32);
        let l2 = lane128(b, s, 64, 32);
        let mut v = put_lane128(b, s, l0, 32, 32);
        v = put_lane128(b, v, l2, 96, 32);
        b.set(sem::xmm_ref(dst), v);
        return Ok(());
    }
    if d.rep == 0xF2 {
        // MOVDDUP: 下位 64 を両方に複製。
        let s = rx(b, ea, 64)?;
        let lo = lane128(b, s, 0, 64);
        let v = put_lane128(b, s, lo, 64, 64);
        b.set(sem::xmm_ref(dst), v);
        return Ok(());
    }
    let s = rx(b, ea, 64)?;
    let old: B::V<W128> = b.get(sem::xmm_ref(dst));
    let v = put_lane128(b, old, s, 0, 64);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// MOVHLPS（0F 12 mod=11、0x66 は無視される）。dst.lo = src.hi。
pub fn movhlps_d<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    let hi = lane128(b, s, 64, 64);
    let old: B::V<W128> = b.get(sem::xmm_ref(dst));
    let v = put_lane128(b, old, hi, 0, 64);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// MOVLHPS（0F 16 mod=11、0x66 は無視される）。dst.hi = src.lo。
pub fn movlhps_d<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    let old: B::V<W128> = b.get(sem::xmm_ref(dst));
    let v = put_lane128(b, old, s, 64, 64);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// MOVLPS/MOVLPD の書き込み（0F 13）。下位 64 を書く。
pub fn movl_st<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let lo = lane128(b, s, 0, 64);
    wx(b, ea, 64, lo)
}

/// MOVHPS/MOVHPD の読み込み（0F 16、メモリ形のみ）。上位 64 を
/// 読み込む。F3 は MOVSHDUP。mod=11 は MOVLHPS（別宣言）。
pub fn movh_d<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    if d.rep == 0xF3 {
        // MOVSHDUP: 奇数の 32 ビット要素を複製。
        let s = rx(b, ea, 128)?;
        let l1 = lane128(b, s, 32, 32);
        let l3 = lane128(b, s, 96, 32);
        let mut v = put_lane128(b, s, l1, 0, 32);
        v = put_lane128(b, v, l3, 64, 32);
        b.set(sem::xmm_ref(dst), v);
        return Ok(());
    }
    let s = rx(b, ea, 64)?;
    let old: B::V<W128> = b.get(sem::xmm_ref(dst));
    let v = put_lane128(b, old, s, 64, 64);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// MOVHPS/MOVHPD の書き込み（0F 17）。上位 64 を書く。
pub fn movh_st<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let s: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    let hi = lane128(b, s, 64, 64);
    wx(b, ea, 64, hi)
}

/// 128 ビットの論理演算（ANDPS/ANDPD/ANDNPS/ANDNPD/ORPS/ORPD/XORPS/XORPD
/// と PAND/PANDN/POR/PXOR はすべて同じビット演算）。
#[derive(Clone, Copy)]
pub enum Lop {
    And,
    Andn,
    Or,
    Xor,
}

pub fn logic128<B: Backend>(
    b: &mut B,
    op: Lop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let v = lop_lane(b, op, a, c);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// 128 ビットレーンの論理演算（レガシー形の `logic128` と
/// VEX 形の `vlogic` が共有する要素演算）。
pub(super) fn lop_lane<B: Backend>(b: &mut B, op: Lop, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    match op {
        Lop::And => b.and::<W128>(a, c),
        Lop::Andn => {
            let na = b.not::<W128>(a);
            b.and::<W128>(na, c)
        }
        Lop::Or => b.or::<W128>(a, c),
        Lop::Xor => b.xor::<W128>(a, c),
    }
}

/// VEX.vvvv が指す XMM。
pub(super) fn vvv_x(d: &MapDec) -> Xmm {
    Xmm(d.vex_v)
}

/// `ea` が指す YMM の上位 128 ビットを読む。レジスタ直接は
/// `ymm_hi`、メモリは `a + 16` からの 128 ビットロード。
pub(super) fn rx_hi<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<B::V<W128>, B::Exit> {
    match ea {
        Rm::Reg(g) => Ok(b.get(sem::ymm_hi_ref(Xmm(g.0)))),
        Rm::Mem { a, .. } => {
            let a16 = madd(b, *a, 16);
            b.load::<W128>(a16, sem::DATA_READ)
        }
    }
}

/// `ea` が指す YMM の上位 128 ビットへ書く。
fn wx_hi<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, v: B::V<W128>) -> Result<(), B::Exit> {
    match ea {
        Rm::Reg(g) => {
            b.set(sem::ymm_hi_ref(Xmm(g.0)), v);
            sem::clear_zmm_hi(b, (Xmm(g.0)).0);
            Ok(())
        }
        Rm::Mem { a, .. } => {
            let a16 = madd(b, *a, 16);
            b.store::<W128>(a16, v, sem::DATA_WRITE)
        }
    }
}

/// VEX の 128/256 ビット移動ロード（VMOVUPS/VMOVUPD/VMOVDQA/
/// VMOVDQU）。VEX.128 形は YMM 上位をゼロクリアする
/// （VEX 命令共通の不動点規則）。
pub fn vmov_x_w<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let v = rx(b, ea, 128)?;
    b.set(sem::xmm_ref(dst), v);
    let hi = if d.vex_l {
        rx_hi(b, ea)?
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VEX の 128/256 ビット移動ストア。
pub fn vmov_w_x<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    wx(b, ea, 128, v)?;
    if d.vex_l {
        let hi: B::V<W128> = b.get(sem::ymm_hi_ref(reg_x(d)));
        wx_hi(b, ea, hi)?;
    } else if d.modrm >= 0xC0 {
        // L=0 の xmm→xmm ストアは宛先の上位 128 ビットをゼロにする。
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(rm_x(d)), z);
        sem::clear_zmm_hi(b, (rm_x(d)).0);
    }
    Ok(())
}

/// VMOVSS/VMOVSD の読み込み。メモリ形は下位 `fbits` のみ読んで
/// 残りはゼロ。レジスタ形は下位 `fbits` を第 2 ソース（r/m）から、
/// 128 ビット内の残りを第 1 ソース（vvvv）から合成する。
/// YMM 上位は常にゼロクリア。
pub fn vmovs_ld<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    fbits: u32,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    // レジスタ形もメモリ形も、下位 `fbits` に r/m ソースを置き、
    // 128 ビット内の残りは src1（vvvv）とマージする。
    // メモリ形の上位マージはレガシーの MOVSS/MOVSD（0 クリア）と違う
    // VEX 固有の動作。
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = if d.modrm >= 0xC0 {
        rx(b, ea, 128)?
    } else {
        rx(b, ea, fbits)?
    };
    let v = put_lane128(b, s1, s2, 0, fbits);
    b.set(sem::xmm_ref(dst), v);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVSS/VMOVSD の書き込み。メモリ形は下位 `fbits` のみ書く。
/// レジスタ形は r/m のレジスタが第 3 オペランドで、下位を
/// 第 2 ソース（reg）、残りを第 1 ソース（vvvv）から合成する。
pub fn vmovs_st<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    fbits: u32,
) -> Result<(), B::Exit> {
    let s2: B::V<W128> = b.get(sem::xmm_ref(reg_x(d)));
    if d.modrm >= 0xC0 {
        let dst = rm_x(d);
        let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
        let v = put_lane128(b, s1, s2, 0, fbits);
        b.set(sem::xmm_ref(dst), v);
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(dst), z);
        sem::clear_zmm_hi(b, (dst).0);
        Ok(())
    } else {
        wx(b, ea, fbits, s2)
    }
}

/// VEX のパック論理（VANDPS/VPXOR 等）。`vpfloat` と同じ
/// 128/256 のレーン構造。
pub fn vlogic<B: Backend>(
    b: &mut B,
    op: Lop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = lop_lane(b, op, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        lop_lane(b, op, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VZEROUPPER（`all=false`、YMM 上位だけを消す）と
/// VZEROALL（`all=true`、XMM 全体も消す）。
pub fn vzero<B: Backend>(b: &mut B, all: bool) -> Result<(), B::Exit> {
    let z = b.konst::<W128>(0);
    for i in 0..16u8 {
        b.set(sem::ymm_hi_ref(Xmm(i)), z);
        sem::clear_zmm_hi(b, (Xmm(i)).0);
        if all {
            b.set(sem::xmm_ref(Xmm(i)), z);
        }
    }
    Ok(())
}

/// PSHUFD/PSHUFHW/PSHUFLW の 128 ビット処理（値関数）。
fn pshuf_val<B: Backend>(b: &mut B, kind: u8, imm: u8, s: B::V<W128>) -> B::V<W128> {
    match kind {
        // 全 4 dword を imm で並べ替え。
        0 => {
            let mut acc = b.konst::<W128>(0);
            for i in 0..4u32 {
                let sel = u32::from((imm >> (2 * i)) & 3);
                let l = lane128(b, s, sel * 32, 32);
                acc = put_lane128(b, acc, l, i * 32, 32);
            }
            acc
        }
        // 上位 4 word を並べ替え。下位 64 は src のまま。
        1 => {
            let mut acc = s;
            for i in 0..4u32 {
                let sel = u32::from((imm >> (2 * i)) & 3);
                let l = lane128(b, s, 64 + sel * 16, 16);
                acc = put_lane128(b, acc, l, 64 + i * 16, 16);
            }
            acc
        }
        // 下位 4 word を並べ替え。上位 64 は src のまま。
        _ => {
            let mut acc = s;
            for i in 0..4u32 {
                let sel = u32::from((imm >> (2 * i)) & 3);
                let l = lane128(b, s, sel * 16, 16);
                acc = put_lane128(b, acc, l, i * 16, 16);
            }
            acc
        }
    }
}

/// PSHUFD（66）/PSHUFHW（F3）/PSHUFLW（F2）。
pub fn pshuf<B: Backend>(
    b: &mut B,
    kind: u8,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    let v = pshuf_val(b, kind, imm, s);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// SHUFPS/SHUFPD の 128 ビット処理（値関数）。a が下位、
/// c が上位の要素ソース。
fn shufp_val<B: Backend>(b: &mut B, pd: bool, imm: u8, a: B::V<W128>, c: B::V<W128>) -> B::V<W128> {
    if pd {
        let al = lane128(b, a, u32::from(imm & 1) * 64, 64);
        let cl = lane128(b, c, u32::from((imm >> 1) & 1) * 64, 64);
        put_lane128(b, al, cl, 64, 64)
    } else {
        let a0 = lane128(b, a, u32::from(imm & 3) * 32, 32);
        let a1 = lane128(b, a, u32::from((imm >> 2) & 3) * 32, 32);
        let c0 = lane128(b, c, u32::from((imm >> 4) & 3) * 32, 32);
        let c1 = lane128(b, c, u32::from((imm >> 6) & 3) * 32, 32);
        let mut acc = put_lane128(b, a0, a1, 32, 32);
        acc = put_lane128(b, acc, c0, 64, 32);
        put_lane128(b, acc, c1, 96, 32)
    }
}

/// SHUFPS/SHUFPD。
pub fn shufp<B: Backend>(
    b: &mut B,
    pd: bool,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let v = shufp_val(b, pd, imm, a, c);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// PUNPCKL*/PUNPCKH* と UNPCKLPS/PD・UNPCKHPS/PD の 128 ビット
/// 処理（値関数）。`bits` は要素幅（8/16/32/64）、`high` で上半分。
fn punpck_val<B: Backend>(
    b: &mut B,
    bits: u32,
    high: bool,
    a: B::V<W128>,
    c: B::V<W128>,
) -> B::V<W128> {
    let half = 64 / bits;
    let base = if high { half } else { 0 };
    let mut acc = b.konst::<W128>(0);
    for i in 0..half {
        let al = lane128(b, a, (base + i) * bits, bits);
        let cl = lane128(b, c, (base + i) * bits, bits);
        acc = put_lane128(b, acc, al, (2 * i) * bits, bits);
        acc = put_lane128(b, acc, cl, (2 * i + 1) * bits, bits);
    }
    acc
}

/// PUNPCKL*/PUNPCKH* と UNPCKLPS/PD・UNPCKHPS/PD。
/// `bits` は要素幅（8/16/32/64）、`high` で上半分を取る。
pub fn punpck<B: Backend>(
    b: &mut B,
    bits: u32,
    high: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let c = rx(b, ea, 128)?;
    let acc = punpck_val(b, bits, high, a, c);
    b.set(sem::xmm_ref(dst), acc);
    Ok(())
}

/// PINSRW。imm の下位 3 ビットの word を 16 ビットで置き換える。
pub fn pinsrw<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(dst));
    let w16: B::V<W16> = decode::rd16(b, ea)?;
    let w128 = b.zext::<W16, W128>(w16);
    let v = put_lane128(b, a, w128, u32::from(imm & 7) * 16, 16);
    b.set(sem::xmm_ref(dst), v);
    Ok(())
}

/// PEXTRW。imm の下位 3 ビットの word を GPR に書く。
pub fn pextrw<B: Backend>(
    b: &mut B,
    imm: u8,
    _d: &MapDec,
    ea: &Rm<B::V<W64>>,
    dst: Gpr,
) -> Result<(), B::Exit> {
    let s = rx(b, ea, 128)?;
    let l = lane128(b, s, u32::from(imm & 7) * 16, 16);
    let l16: B::V<W16> = b.trunc::<W128, W16>(l);
    let v = b.zext::<W16, W64>(l16);
    sem::write64(b, dst, v);
    Ok(())
}

/// PMOVMSKB（16 バイトの符号ビット）と MOVMSKPS/MOVMSKPD
/// （要素の符号ビットを 4/2 個取る）。
pub fn movmsk<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let s = rx(b, ea, 128)?;
    let mut acc = b.konst::<W64>(0);
    let n = 128 / bits;
    for i in 0..n {
        let l = lane128(b, s, i * bits + bits - 1, 1);
        let l64: B::V<W64> = b.trunc::<W128, W64>(l);
        let sh = b.konst::<W64>(u64::from(i));
        let placed = b.shl::<W64>(l64, sh);
        acc = b.or::<W64>(acc, placed);
    }
    // dst は 32/64 ビット GPR。下位 32 ビットを書き上位はクリア。
    let v32: B::V<W32> = b.trunc::<W64, W32>(acc);
    let v = b.zext::<W32, W64>(v32);
    sem::write64(b, decode::reg(d), v);
    Ok(())
}

/// VMOVLPS/VMOVLPD xmm, xmm, m64（VEX.128 のメモリロード形）。
/// 下位 64 に r/m、上位 64 に src1（vvvv）の上位を残す。
pub fn vmovl_ld<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s = rx(b, ea, 64)?;
    let v = put_lane128(b, s1, s, 0, 64);
    b.set(sem::xmm_ref(dst), v);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVHPS/VMOVHPD xmm, xmm, m64（VEX.128 のメモリロード形）。
/// 上位 64 に r/m、下位 64 に src1（vvvv）の下位を残す。
pub fn vmovh_ld<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s = rx(b, ea, 64)?;
    let v = put_lane128(b, s1, s, 64, 64);
    b.set(sem::xmm_ref(dst), v);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVLHPS xmm, xmm, xmm（0F 16 mod=11）。dst.hi = src2.lo、
/// dst.lo = src1.lo。
pub fn vmovlhps<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = lane128(b, s2, 0, 64);
    let v = put_lane128(b, s1, lo, 64, 64);
    b.set(sem::xmm_ref(dst), v);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVHLPS xmm, xmm, xmm（0F 12 mod=11）。dst.lo = src2.hi、
/// dst.hi = src1.hi。
pub fn vmovhlps<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let hi = lane128(b, s2, 64, 64);
    let v = put_lane128(b, s1, hi, 0, 64);
    b.set(sem::xmm_ref(dst), v);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVSLDUP/VMOVSHDUP の 128 ビット処理。`odd` が真なら奇数
/// （SHDUP）、偽なら偶数（SLDUP）の 32 ビット要素を複製する。
fn vdupps_val<B: Backend>(b: &mut B, odd: bool, s: B::V<W128>) -> B::V<W128> {
    let b0 = if odd { 32 } else { 0 };
    let b2 = if odd { 96 } else { 64 };
    let l0 = lane128(b, s, b0, 32);
    let l2 = lane128(b, s, b2, 32);
    let mut v = b.konst::<W128>(0);
    v = put_lane128(b, v, l0, 0, 32);
    v = put_lane128(b, v, l0, 32, 32);
    v = put_lane128(b, v, l2, 64, 32);
    put_lane128(b, v, l2, 96, 32)
}

/// VMOVSLDUP/VMOVSHDUP。L=1 は上位 128 ビットにも同じ変形を適用。
pub fn vdupps<B: Backend>(
    b: &mut B,
    odd: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s2 = rx(b, ea, 128)?;
    let lo = vdupps_val(b, odd, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h2 = rx_hi(b, ea)?;
        vdupps_val(b, odd, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVDDUP の 128 ビット処理。下位 64 を上下に複製する。
fn vddup_val<B: Backend>(b: &mut B, s: B::V<W128>) -> B::V<W128> {
    let lo = lane128(b, s, 0, 64);
    put_lane128(b, s, lo, 64, 64)
}

/// VMOVDDUP。L=1 は上位 128 ビットにも同じ変形を適用。L=0 は
/// メモリから 64 ビットのみ読む（ページ境界のフォルト差分）。
pub fn vmovddup<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s2 = rx(b, ea, if d.vex_l { 128 } else { 64 })?;
    let lo = vddup_val(b, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h2 = rx_hi(b, ea)?;
        vddup_val(b, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVMSKPS/VMOVMSKPD/VPMOVMSKB。src の各 `bits` 要素の符号
/// ビットを集めて GPR に書く。L=1 は YMM 上位の要素も続けて集める。
pub fn vmovmsk<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let n = 128 / bits;
    let s = rx(b, ea, 128)?;
    let mut acc = b.konst::<W64>(0);
    for i in 0..n {
        let l = lane128(b, s, i * bits + bits - 1, 1);
        let l64: B::V<W64> = b.trunc::<W128, W64>(l);
        let sh = b.konst::<W64>(u64::from(i));
        let placed = b.shl::<W64>(l64, sh);
        acc = b.or::<W64>(acc, placed);
    }
    if d.vex_l {
        let h = rx_hi(b, ea)?;
        for i in 0..n {
            let l = lane128(b, h, i * bits + bits - 1, 1);
            let l64: B::V<W64> = b.trunc::<W128, W64>(l);
            let sh = b.konst::<W64>(u64::from(n + i));
            let placed = b.shl::<W64>(l64, sh);
            acc = b.or::<W64>(acc, placed);
        }
    }
    let v32: B::V<W32> = b.trunc::<W64, W32>(acc);
    let v = b.zext::<W32, W64>(v32);
    sem::write64(b, decode::reg(d), v);
    Ok(())
}

/// VMOVD/VMOVQ xmm, r/m（VEX 66 0F 6E）。レガシーと同じ読み込みに
/// YMM 上位のゼロクリアを足す。
pub fn vmovd_x_e<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    movd_x_e(b, d, ea)?;
    let z = b.konst::<W128>(0);
    let r = reg_x(d);
    b.set(sem::ymm_hi_ref(r), z);
    sem::clear_zmm_hi(b, (r).0);
    // VEX/EVEX 形は 128 ビット書き込みで最大ベクトル幅まで上位を
    // ゼロクリアする。zmm 対応状態では part2/3 も残さない。
    b.set(sem::zreg_ref(r.0, 2), z);
    b.set(sem::zreg_ref(r.0, 3), z);
    Ok(())
}

/// VMOVQ xmm, xmm/m64（VEX F3 0F 7E）。レガシーと同じ読み込みに
/// YMM 上位のゼロクリアを足す。
pub fn vmovq_x_w<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    movq_x_w(b, d, ea)?;
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(reg_x(d)), z);
    sem::clear_zmm_hi(b, (reg_x(d)).0);
    Ok(())
}

/// VMOVQ xmm/m64, xmm（VEX 66 0F D6）。レジスタ形は YMM 上位も
/// ゼロクリアする。
pub fn vmovq_w_x<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    movq_w_x(b, d, ea)?;
    if d.modrm >= 0xC0 {
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(rm_x(d)), z);
        sem::clear_zmm_hi(b, (rm_x(d)).0);
    }
    Ok(())
}

/// VSHUFPS/VSHUFPD。L=1 は各 128 レーンで独立に変形する
/// （VSHUFPS は同じ imm8 フィールド、VSHUFPD は上位レーンが
/// imm8[3:2]）。
pub fn vshufp<B: Backend>(
    b: &mut B,
    pd: bool,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    if !pd {
        return vbin2(b, d, ea, |b, a, c| shufp_val(b, false, imm, a, c));
    }
    // VSHUFPD ymm はレーンごとに別の imm8 ビットを使う
    // （L0 は 1:0、L1 は 3:2）。
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = shufp_val(b, true, imm, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        shufp_val(b, true, imm >> 2, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPUNPCKL*/VPUNPCKH* と VUNPCKLPS/PD・VUNPCKHPS/PD。
pub fn vpunpck<B: Backend>(
    b: &mut B,
    bits: u32,
    high: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| punpck_val(b, bits, high, a, c))
}

/// VPSHUFD/VPSHUFHW/VPSHUFLW。
pub fn vpshuf<B: Backend>(
    b: &mut B,
    kind: u8,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vun2(b, d, ea, |b, s| pshuf_val(b, kind, imm, s))
}

/// VPACKSSWB/W・VPACKUSWB/DW。
pub fn vpack<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    unsig: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| pack_val::<B, W>(b, unsig, a, c))
}

/// VPSHUFB。各 128 レーンの制御バイトで同レーンをシャッフル。
pub fn vpshufb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    vbin2(b, d, ea, pshufb_val)
}

/// VBLENDPS/VBLENDPD/VPBLENDW。256 ビット形で要素数が 8 以下
/// （bits >= 32）のとき上位レーンは imm の上位フィールドを使う。
/// VPBLENDW（bits=16）は imm8 を両レーンで再利用する。
pub fn vblendp<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let lo = blendp_val(b, bits, imm, s1, s2);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        let himm = if bits >= 32 { imm >> (128 / bits) } else { imm };
        blendp_val(b, bits, himm, h1, h2)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VBLENDVPS/VBLENDVPD/VPBLENDVB。マスクは imm8[7:4] の x/ymm レジスタ
/// （VEX 拡張なしの 4 ビット番号）。
pub fn vblendv<B: Backend>(
    b: &mut B,
    elt: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let mx = sem::Xmm((d.imm >> 4 & 0xF) as u8);
    let s1: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s2 = rx(b, ea, 128)?;
    let m: B::V<W128> = b.get(sem::xmm_ref(mx));
    let lo = blendv_val(b, elt, s1, s2, m);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h1: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        let h2 = rx_hi(b, ea)?;
        let mh: B::V<W128> = b.get(sem::ymm_hi_ref(mx));
        blendv_val(b, elt, h1, h2, mh)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VINSERTPS。vvvv ソースへ下位レーンを挿入する。
pub fn vinsertps<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let s = if d.modrm >= 0xC0 {
        let src: B::V<W128> = b.get(sem::xmm_ref(rm_x(d)));
        lane128(b, src, u32::from(imm >> 6 & 3) * 32, 32)
    } else {
        rx(b, ea, 32)?
    };
    let r = insertps_val(b, imm, a, s);
    b.set(sem::xmm_ref(dst), r);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPINSRB/VPINSRW/VPINSRD/VPINSRQ。vvvv ソースへ `bits` 幅を挿入。
pub fn vpinsrx<B: Backend>(
    b: &mut B,
    bits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let a: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let v: B::V<W64> = match bits {
        8 => {
            let x: B::V<W8> = decode::rd8(b, ea, d)?;
            b.zext::<W8, W64>(x)
        }
        16 => {
            let x: B::V<W16> = decode::rd16(b, ea)?;
            b.zext::<W16, W64>(x)
        }
        32 => {
            let x: B::V<W32> = decode::rd32(b, ea)?;
            b.zext::<W32, W64>(x)
        }
        _ => decode::rd64(b, ea)?,
    };
    let v128: B::V<W128> = b.zext::<W64, W128>(v);
    let n = 128 / bits;
    let sel = u32::from(imm) & (n - 1);
    let r = put_lane128(b, a, v128, sel * bits, bits);
    b.set(sem::xmm_ref(dst), r);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPMOVSX*/VPMOVZX*。L=1 は 128 ビットソースの後半を上位レーンに拡張。
pub fn vpmovx<B: Backend>(
    b: &mut B,
    from: u32,
    to: u32,
    signed: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let n = 128 / to;
    let s = rx(b, ea, if d.vex_l { 128 } else { n * from })?;
    let lo = pmovx_val(b, from, to, signed, s, 0);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        pmovx_val(b, from, to, signed, s, n)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VMOVNTDQA。L=1 は 256 ビットロード。
pub fn vmovntdqa<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let v = rx(b, ea, 128)?;
    b.set(sem::xmm_ref(dst), v);
    let hi = if d.vex_l {
        rx_hi(b, ea)?
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPERMILPS/VPERMILPD のレーン内即値並べ替え。
fn permilp_val<B: Backend>(b: &mut B, fbits: u32, imm: u8, s: B::V<W128>) -> B::V<W128> {
    let n = 128 / fbits;
    let mut acc = b.konst::<W128>(0);
    for i in 0..n {
        let sel = if fbits == 32 {
            u32::from(imm >> (2 * i) & 3)
        } else {
            u32::from(imm >> i & 1)
        };
        let l = lane128(b, s, sel * fbits, fbits);
        acc = put_lane128(b, acc, l, i * fbits, fbits);
    }
    acc
}

/// VPERMILPS/VPERMILPD の即値形。PD の ymm 形は上位レーンが imm8[3:2]。
pub fn vpermilp_i<B: Backend>(
    b: &mut B,
    fbits: u32,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    if fbits == 32 {
        return vun2(b, d, ea, |b, s| permilp_val(b, 32, imm, s));
    }
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    let lo = permilp_val(b, 64, imm, s);
    b.set(sem::xmm_ref(dst), lo);
    let hi = if d.vex_l {
        let h = rx_hi(b, ea)?;
        permilp_val(b, 64, imm >> 2, h)
    } else {
        b.konst::<W128>(0)
    };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPERMILPS/VPERMILPD の可変形。制御は第2ソースの要素
/// （ps: dword [1:0]、pd: qword bit1）。
pub fn vpermilp_v<B: Backend>(
    b: &mut B,
    fbits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    vbin2(b, d, ea, |b, a, c| {
        let n = 128 / fbits;
        let shmul = b.konst::<W128>(u128::from(fbits.trailing_zeros()));
        let maskv = b.konst::<W128>((1u128 << fbits) - 1);
        let mut acc = b.konst::<W128>(0);
        for i in 0..n {
            // 制御値（ps: dword[1:0]、pd: qword bit1）を動的シフト量にする。
            let cb = if fbits == 32 {
                lane128(b, c, i * 32, 2)
            } else {
                lane128(b, c, i * 64 + 1, 1)
            };
            let sh = b.shl::<W128>(cb, shmul);
            let sf = b.shr_l::<W128>(a, sh);
            let l = b.and::<W128>(sf, maskv);
            acc = put_lane128(b, acc, l, i * fbits, fbits);
        }
        acc
    })
}

/// VPERM2F128/VPERM2I128。imm で両ソースの 128 半分を選ぶ
/// （imm[1:0]+zero[3] → 下位、imm[5:4]+zero[7] → 上位）。L=1 専用。
pub fn vperm2x128<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let alo: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let ahi: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
    let clo = rx(b, ea, 128)?;
    let chi = rx_hi(b, ea)?;
    let pick = |b: &mut B, sel: u8, zero: u8| -> B::V<W128> {
        if zero != 0 {
            return b.konst::<W128>(0);
        }
        match sel & 3 {
            0 => alo,
            1 => ahi,
            2 => clo,
            _ => chi,
        }
    };
    let lo = pick(b, imm & 3, imm >> 3 & 1);
    b.set(sem::xmm_ref(dst), lo);
    let hi = pick(b, imm >> 4 & 3, imm >> 7 & 1);
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// 256 ビット中の `idx` 番要素をシフト+マスク+選択で取る。
/// `idx` は 0..(256/bits-1) の範囲を仮定（呼び出し側でマスク済み）。
fn perm_elem_dyn<B: Backend>(
    b: &mut B,
    lo: B::V<W128>,
    hi: B::V<W128>,
    bits: u32,
    idx: B::V<W128>,
) -> B::V<W128> {
    let n = 256 / bits;
    // 半分内の位置（idx % (n/2)）で各半分をシフトする（シフト量は < 128）。
    let kloc = b.konst::<W128>(u128::from(n / 2 - 1));
    let local = b.and::<W128>(idx, kloc);
    let shc = b.konst::<W128>(u128::from(bits.trailing_zeros()));
    let sh = b.shl::<W128>(local, shc);
    let maskv = b.konst::<W128>((1u128 << bits) - 1);
    let slo = b.shr_l::<W128>(lo, sh);
    let el = b.and::<W128>(slo, maskv);
    let shi = b.shr_l::<W128>(hi, sh);
    let eh = b.and::<W128>(shi, maskv);
    // idx の上位半分ビットが立っていれば hi 側を選ぶ。
    let khb = b.konst::<W128>(u128::from(n / 2));
    let hib = b.and::<W128>(idx, khb);
    let k0 = b.konst::<W128>(0);
    let pick_hi = b.cmp::<W128>(Cmp::Ne, hib, k0);
    b.select::<W128>(pick_hi, eh, el)
}

/// VPERMD/VPERMPS。dst.d[i] = src2.d[ctrl.d[i] & 7]（256 全域選択）。L=1 専用。
pub fn vpermd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let clo = rx(b, ea, 128)?;
    let chi = rx_hi(b, ea)?;
    let alo: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
    let ahi: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
    let k7 = b.konst::<W128>(7);
    let mut lo = b.konst::<W128>(0);
    let mut hi = b.konst::<W128>(0);
    for i in 0..4u32 {
        let cl = lane128(b, alo, i * 32, 32);
        let cv: B::V<W32> = b.trunc::<W128, W32>(cl);
        let cv128 = b.zext::<W32, W128>(cv);
        let idx = b.and::<W128>(cv128, k7);
        let e = perm_elem_dyn::<B>(b, clo, chi, 32, idx);
        lo = put_lane128(b, lo, e, i * 32, 32);
        let ch = lane128(b, ahi, i * 32, 32);
        let cvh: B::V<W32> = b.trunc::<W128, W32>(ch);
        let cvh128 = b.zext::<W32, W128>(cvh);
        let idxh = b.and::<W128>(cvh128, k7);
        let eh = perm_elem_dyn::<B>(b, clo, chi, 32, idxh);
        hi = put_lane128(b, hi, eh, i * 32, 32);
    }
    b.set(sem::xmm_ref(dst), lo);
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPERMQ（即値形）。dst.q[i] = src.q[imm フィールド]（256 全域選択）。L=1 専用。
pub fn vpermq<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let slo = rx(b, ea, 128)?;
    let shi = rx_hi(b, ea)?;
    for half in 0..2u32 {
        let mut acc = b.konst::<W128>(0);
        for i in 0..2u32 {
            let sel = u32::from(imm >> (2 * (half * 2 + i)) & 3);
            let s = if sel < 2 { slo } else { shi };
            let l = lane128(b, s, (sel & 1) * 64, 64);
            acc = put_lane128(b, acc, l, i * 64, 64);
        }
        if half == 0 {
            b.set(sem::xmm_ref(dst), acc);
        } else {
            b.set(sem::ymm_hi_ref(dst), acc);
            sem::clear_zmm_hi(b, (dst).0);
        }
    }
    Ok(())
}

/// VBROADCASTSS。ソースの下位 32 ビットを全 dword に複製。
pub fn vbcastss<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let e: B::V<W32> = match ea {
        Rm::Reg(g) => {
            let s: B::V<W128> = b.get(sem::xmm_ref(Xmm(g.0)));
            b.trunc::<W128, W32>(s)
        }
        _ => decode::rd32(b, ea)?,
    };
    let e128 = b.zext::<W32, W128>(e);
    let mut v = b.konst::<W128>(0);
    for i in 0..4u32 {
        v = put_lane128(b, v, e128, i * 32, 32);
    }
    b.set(sem::xmm_ref(dst), v);
    let hi = if d.vex_l { v } else { b.konst::<W128>(0) };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VBROADCASTSD。ソースの下位 64 ビットを全 qword に複製（L=1 専用）。
pub fn vbcastsd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let e: B::V<W64> = match ea {
        Rm::Reg(g) => {
            let s: B::V<W128> = b.get(sem::xmm_ref(Xmm(g.0)));
            b.trunc::<W128, W64>(s)
        }
        _ => decode::rd64(b, ea)?,
    };
    let e128 = b.zext::<W64, W128>(e);
    let mut v = b.konst::<W128>(0);
    for i in 0..2u32 {
        v = put_lane128(b, v, e128, i * 64, 64);
    }
    b.set(sem::xmm_ref(dst), v);
    b.set(sem::ymm_hi_ref(dst), v);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VBROADCASTF128/VBROADCASTI128。m128 を両半分に複製（L=1・メモリのみ）。
pub fn vbcastx128<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    b.set(sem::xmm_ref(dst), s);
    b.set(sem::ymm_hi_ref(dst), s);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VPBROADCASTB/W/D/Q。ソースの下位要素を全要素に複製（AVX2）。
pub fn vpbroadcast<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let e: B::V<W64> = match ea {
        Rm::Reg(g) => {
            let s: B::V<W128> = b.get(sem::xmm_ref(Xmm(g.0)));
            b.trunc::<W128, W64>(s)
        }
        _ => match bits {
            8 => {
                let x: B::V<W8> = decode::rd8(b, ea, d)?;
                b.zext::<W8, W64>(x)
            }
            16 => {
                let x: B::V<W16> = decode::rd16(b, ea)?;
                b.zext::<W16, W64>(x)
            }
            32 => {
                let x: B::V<W32> = decode::rd32(b, ea)?;
                b.zext::<W32, W64>(x)
            }
            _ => decode::rd64(b, ea)?,
        },
    };
    let e128 = b.zext::<W64, W128>(e);
    let mut v = b.konst::<W128>(0);
    for i in 0..128 / bits {
        v = put_lane128(b, v, e128, i * bits, bits);
    }
    b.set(sem::xmm_ref(dst), v);
    let hi = if d.vex_l { v } else { b.konst::<W128>(0) };
    b.set(sem::ymm_hi_ref(dst), hi);
    sem::clear_zmm_hi(b, (dst).0);
    Ok(())
}

/// VINSERTF128/VINSERTI128。vvvv の imm[0] で選んだ 128 半分を
/// r/m の 128 ビットで置き換える。L=1 専用。
pub fn vinsertx128<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let s = rx(b, ea, 128)?;
    if imm & 1 == 1 {
        let keep: B::V<W128> = b.get(sem::xmm_ref(vvv_x(d)));
        b.set(sem::xmm_ref(dst), keep);
        b.set(sem::ymm_hi_ref(dst), s);
        sem::clear_zmm_hi(b, (dst).0);
    } else {
        let keep: B::V<W128> = b.get(sem::ymm_hi_ref(vvv_x(d)));
        b.set(sem::xmm_ref(dst), s);
        b.set(sem::ymm_hi_ref(dst), keep);
        sem::clear_zmm_hi(b, (dst).0);
    }
    Ok(())
}

/// VEXTRACTF128/VEXTRACTI128。ymm の imm[0] で選んだ 128 半分を書く。
pub fn vextractx128<B: Backend>(
    b: &mut B,
    imm: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v: B::V<W128> = if imm & 1 == 1 {
        b.get(sem::ymm_hi_ref(reg_x(d)))
    } else {
        b.get(sem::xmm_ref(reg_x(d)))
    };
    wx(b, ea, 128, v)?;
    if let Rm::Reg(g) = ea {
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(Xmm(g.0)), z);
        sem::clear_zmm_hi(b, (Xmm(g.0)).0);
    }
    Ok(())
}

/// マスクベクトルの要素 `i`（`elt` ビット幅）の MSB が立つか。
fn vmask_bit<B: Backend>(b: &mut B, m: B::V<W128>, i: u32, elt: u32) -> B::B {
    let e = lane128(b, m, i * elt, elt);
    let sh = b.konst::<W128>(u128::from(elt - 1));
    let t = b.shr_l::<W128>(e, sh);
    let z = b.konst::<W128>(0);
    b.cmp::<W128>(Cmp::Ne, t, z)
}

/// `elt` 幅の条件付きロード。`pos` は出力レーン位置。
fn vmask_load<B: Backend>(
    b: &mut B,
    ad: B::V<W64>,
    cur: B::V<W128>,
    pos: u32,
    elt: u32,
) -> Result<B::V<W128>, B::Exit> {
    if elt == 32 {
        let v: B::V<W32> = b.load::<W32>(ad, sem::DATA_READ)?;
        let e = b.zext::<W32, W128>(v);
        Ok(put_lane128(b, cur, e, pos, 32))
    } else {
        let v: B::V<W64> = b.load::<W64>(ad, sem::DATA_READ)?;
        let e = b.zext::<W64, W128>(v);
        Ok(put_lane128(b, cur, e, pos, 64))
    }
}

/// VMASKMOVPS/PD・VPMASKMOVD/Q のロード形。マスク MSB の立つ
/// 要素だけ読み、残りはゼロ（フォールト抑制）。メモリ形のみ。
pub fn vmaskmov_ld<B: Backend>(
    b: &mut B,
    elt: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = reg_x(d);
    let mx = vvv_x(d);
    let a = match ea {
        Rm::Mem { a, .. } => *a,
        Rm::Reg(_) => return Ok(()),
    };
    let per = 128 / elt;
    let n = if d.vex_l { per * 2 } else { per };
    // dst とマスクが同じレジスタでも正しく動くよう、
    // dst のゼロ化前にマスクを両半分読んでおく。
    let mlo: B::V<W128> = b.get(sem::xmm_ref(mx));
    let mhi: B::V<W128> = if d.vex_l {
        b.get(sem::ymm_hi_ref(mx))
    } else {
        mlo
    };
    let z = b.konst::<W128>(0);
    b.set(sem::xmm_ref(dst), z);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(dst), z);
    sem::clear_zmm_hi(b, (dst).0);
    for i in 0..n {
        let (m, li) = if i < per { (mlo, i) } else { (mhi, i - per) };
        let on = vmask_bit(b, m, li, elt);
        b.if_then(on, |b| {
            let off = b.konst::<W64>(u64::from(i * (elt / 8)));
            let ad = b.add::<W64>(a, off);
            let cur: B::V<W128> = if i < per {
                b.get(sem::xmm_ref(dst))
            } else {
                b.get(sem::ymm_hi_ref(dst))
            };
            let r = vmask_load(b, ad, cur, li * elt, elt)?;
            if i < per {
                b.set(sem::xmm_ref(dst), r);
            } else {
                b.set(sem::ymm_hi_ref(dst), r);
                sem::clear_zmm_hi(b, (dst).0);
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// VMASKMOVPS/PD・VPMASKMOVD/Q のストア形。マスク MSB の立つ
/// 要素だけ書く（フォールト抑制）。メモリ形のみ。
pub fn vmaskmov_st<B: Backend>(
    b: &mut B,
    elt: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let src = reg_x(d);
    let mx = vvv_x(d);
    let a = match ea {
        Rm::Mem { a, .. } => *a,
        Rm::Reg(_) => return Ok(()),
    };
    let per = 128 / elt;
    let n = if d.vex_l { per * 2 } else { per };
    let mlo: B::V<W128> = b.get(sem::xmm_ref(mx));
    let mhi: B::V<W128> = if d.vex_l {
        b.get(sem::ymm_hi_ref(mx))
    } else {
        mlo
    };
    let shi: B::V<W128> = if d.vex_l {
        b.get(sem::ymm_hi_ref(src))
    } else {
        mlo
    };
    for i in 0..n {
        let (m, li) = if i < per { (mlo, i) } else { (mhi, i - per) };
        let on = vmask_bit(b, m, li, elt);
        b.if_then(on, |b| {
            let s = if i < per {
                b.get(sem::xmm_ref(src))
            } else {
                shi
            };
            let off = b.konst::<W64>(u64::from(i * (elt / 8)));
            let ad = b.add::<W64>(a, off);
            let l = lane128(b, s, li * elt, elt);
            if elt == 32 {
                let v: B::V<W32> = b.trunc::<W128, W32>(l);
                b.store::<W32>(ad, v, sem::DATA_WRITE)
            } else {
                let v: B::V<W64> = b.trunc::<W128, W64>(l);
                b.store::<W64>(ad, v, sem::DATA_WRITE)
            }
        })?;
    }
    Ok(())
}

/// VGATHER*/VPGATHER*。VSIB（SIB.index のベクトル）の要素ごとに
/// base + sext(index)*scale + disp を計算して条件ロードする。
/// マスクされなかった要素は dst の旧値を残し、マスクレジスタは
/// 最後に全要素クリアされる。`idx_q` は index 要素が 64 ビットか
/// （オペコード bit0）。収集幅は VEX.W（`d.vex_w`）で 32/64。
/// 実機では dst/index/mask が重なるエンコードは #UD だが、ここでは
/// 検査せず事前に読んだ値で処理する（合法コードには影響しない）。
pub fn vgather<B: Backend>(b: &mut B, idx_q: bool, d: &MapDec, seg: u64) -> Result<(), B::Exit> {
    // VSIB は SIB 必須。rm!=4 のメモリ形は非合法エンコードなので
    // 何もしない（フォールトはモデル化しない）。
    if !d.has_sib {
        return Ok(());
    }
    let dbits = if d.vex_w { 64 } else { 32 };
    let dst = reg_x(d);
    let mx = vvv_x(d);
    let (base, scale, disp, iv) = decode::vsib(b, d);
    let ibits = if idx_q { 64 } else { 32 };
    let per = 128 / dbits;
    let iper = 128 / ibits;
    // 収集要素数。qword index・dword 収集（QPS/QD）は 128 ビット
    // 形のみで 2 要素。dword index・dword 収集は全幅。qword 収集は半幅。
    let n = if dbits == 32 && idx_q {
        2
    } else if dbits == 32 {
        if d.vex_l { 8 } else { 4 }
    } else if d.vex_l {
        4
    } else {
        2
    };
    let mlo: B::V<W128> = b.get(sem::xmm_ref(mx));
    let mhi: B::V<W128> = if d.vex_l {
        b.get(sem::ymm_hi_ref(mx))
    } else {
        mlo
    };
    let ilo: B::V<W128> = b.get(sem::xmm_ref(Xmm(iv)));
    let ihi: B::V<W128> = if d.vex_l {
        b.get(sem::ymm_hi_ref(Xmm(iv)))
    } else {
        ilo
    };
    for i in 0..n {
        let (m, li) = if i < per { (mlo, i) } else { (mhi, i - per) };
        let on = vmask_bit(b, m, li, dbits);
        let (ivv, ii) = if i < iper { (ilo, i) } else { (ihi, i - iper) };
        b.if_then(on, |b| {
            let iev = lane128(b, ivv, ii * ibits, ibits);
            let i64v: B::V<W64> = if idx_q {
                b.trunc::<W128, W64>(iev)
            } else {
                let t: B::V<W32> = b.trunc::<W128, W32>(iev);
                b.sext::<W32, W64>(t)
            };
            let sc = b.konst::<W64>(u64::from(scale));
            let sh = b.shl::<W64>(i64v, sc);
            let mut ad = b.add::<W64>(base, sh);
            let dv = b.konst::<W64>(disp as u64);
            ad = b.add::<W64>(ad, dv);
            if d.asize == 32 {
                let m32 = b.konst::<W64>(0xFFFF_FFFF);
                ad = b.and::<W64>(ad, m32);
            }
            if seg != 0 {
                let s = b.konst::<W64>(seg);
                ad = b.add::<W64>(ad, s);
            }
            let cur: B::V<W128> = if i < per {
                b.get(sem::xmm_ref(dst))
            } else {
                b.get(sem::ymm_hi_ref(dst))
            };
            let pos = (i - if i < per { 0 } else { per }) * dbits;
            let r = vmask_load(b, ad, cur, pos, dbits)?;
            if i < per {
                b.set(sem::xmm_ref(dst), r);
            } else {
                b.set(sem::ymm_hi_ref(dst), r);
                sem::clear_zmm_hi(b, (dst).0);
            }
            Ok(())
        })?;
    }
    // 収集対象外の残り要素はゼロ（QPS/QD は 2 要素のみ）。
    // 128 ビット形では上位半分もゼロ。
    let full = if d.vex_l { per * 2 } else { per };
    for i in n..full {
        let z = b.konst::<W128>(0);
        if i < per {
            let cur: B::V<W128> = b.get(sem::xmm_ref(dst));
            let r = put_lane128(b, cur, z, i * dbits, dbits);
            b.set(sem::xmm_ref(dst), r);
        } else {
            let cur: B::V<W128> = b.get(sem::ymm_hi_ref(dst));
            let r = put_lane128(b, cur, z, (i - per) * dbits, dbits);
            b.set(sem::ymm_hi_ref(dst), r);
            sem::clear_zmm_hi(b, (dst).0);
        }
    }
    if !d.vex_l {
        let z = b.konst::<W128>(0);
        b.set(sem::ymm_hi_ref(dst), z);
        sem::clear_zmm_hi(b, (dst).0);
    }
    // 終了時にマスクは全要素クリアされる。
    let z = b.konst::<W128>(0);
    b.set(sem::xmm_ref(mx), z);
    let z = b.konst::<W128>(0);
    b.set(sem::ymm_hi_ref(mx), z);
    sem::clear_zmm_hi(b, (mx).0);
    Ok(())
}

/// MOVNTSS/MOVNTSD。reg ソースの下位 32/64 ビットをメモリへ
/// ノンテンポラルに書き出す（NT ヒントはメモリモデルに現れない
/// ので通常ストアと同じ）。
pub fn movnts<B: Backend>(
    b: &mut B,
    dword: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let src = reg_x(d);
    let v: B::V<W128> = b.get(sem::xmm_ref(src));
    match ea {
        Rm::Mem { a, .. } => {
            let a = *a;
            if dword {
                let v32: B::V<W32> = b.trunc::<W128, W32>(v);
                b.store::<W32>(a, v32, sem::DATA_WRITE)
            } else {
                let v64: B::V<W64> = b.trunc::<W128, W64>(v);
                b.store::<W64>(a, v64, sem::DATA_WRITE)
            }
        }
        Rm::Reg(_) => Ok(()),
    }
}

/// 定数 0。
pub(super) fn k0<B: Backend, W: Width>(b: &mut B) -> B::V<W> {
    b.konst::<W>(W::from_u128(0))
}

/// v != 0。
pub(super) fn nez<B: Backend, W: Width>(b: &mut B, v: B::V<W>) -> B::B {
    let z = b.konst::<W>(W::from_u128(0));
    b.cmp::<W>(Cmp::Ne, v, z)
}

/// v == 0。
pub(super) fn eqz<B: Backend, W: Width>(b: &mut B, v: B::V<W>) -> B::B {
    let z = b.konst::<W>(W::from_u128(0));
    b.cmp::<W>(Cmp::Eq, v, z)
}

/// v < k（符号なし、定数比較）。
pub(super) fn ltu_k<B: Backend, W: Width>(b: &mut B, v: B::V<W>, k: u128) -> B::B {
    let kk = b.konst::<W>(W::from_u128(k));
    b.cmp::<W>(Cmp::LtU, v, kk)
}

/// Backend の真偽値を 0/1 の整数へ。
pub(super) fn zext_b<B: Backend, W: Width>(b: &mut B, v: B::B) -> B::V<W> {
    let one = b.konst::<W>(W::from_u128(1));
    let zero = b.konst::<W>(W::from_u128(0));
    b.select::<W>(v, one, zero)
}

/// 2つの 0/1 整数の AND。
pub(super) fn band32<B: Backend>(b: &mut B, x: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    b.and::<W32>(x, y)
}

/// 2つの 0/1 整数の OR。
pub(super) fn bor32<B: Backend>(b: &mut B, x: B::V<W32>, y: B::V<W32>) -> B::V<W32> {
    b.or::<W32>(x, y)
}
