// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX-512 のマスク補助および opmask 操作・マスク比較命令（`ekmov`・`eklogic`・`evcmp` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, W8, W32, W64, W128, Width};

use super::fma_xop::x86_rm;
use super::sse_avx_fp::fcmp_pred;
use super::sse_avx_move::lane128;
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self};

/// 要素幅 W 粒度のマージ。ev_merge は 32/64 固定なので汎用版。
pub(super) fn ev_merge_w<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    k: B::V<W64>,
    dst: u8,
    r: B::V<W128>,
    p: usize,
) -> B::V<W128> {
    if d.evex_aaa == 0 {
        return r;
    }
    let m = ev_kmask128w(b, k, p, W::BITS);
    let keep = if d.evex_z {
        b.konst::<W128>(W128::from_u128(0))
    } else {
        b.get(sem::zreg_ref(dst, p))
    };
    let masked = b.and::<W128>(r, m);
    let nm = b.not::<W128>(m);
    let kept = b.and::<W128>(keep, nm);
    b.or::<W128>(masked, kept)
}

/// 要素幅 ebits 粒度のマスク展開。k のビット p*nelem+e が要素 e を制御。
pub(super) fn ev_kmask128w<B: Backend>(
    b: &mut B,
    k: B::V<W64>,
    p: usize,
    ebits: u32,
) -> B::V<W128> {
    let nelem = (128 / ebits) as usize;
    let z64 = b.konst::<W64>(W64::from_u128(0));
    let eones = b.konst::<W64>(W64::from_u128(if ebits >= 64 {
        u64::MAX as u128
    } else {
        (1u64 << ebits) as u128 - 1
    }));
    let mut m = b.konst::<W128>(W128::from_u128(0));
    for e in 0..nelem {
        let bit = ev_kbit(b, k, p * nelem + e);
        let m64 = b.sub::<W64>(z64, bit);
        let m64 = b.and::<W64>(m64, eones);
        let m128 = b.zext::<W64, W128>(m64);
        let sh = b.konst::<W128>(W128::from_u128((e as u32 * ebits) as u128));
        let m128 = b.shl::<W128>(m128, sh);
        m = b.or::<W128>(m, m128);
    }
    m
}

/// バイト粒度のマスクマージ。k のビット idx が要素 idx を制御する。
pub(super) fn ev_merge8<B: Backend>(
    b: &mut B,
    d: &MapDec,
    k: B::V<W64>,
    dst: u8,
    r: B::V<W128>,
    p: usize,
) -> B::V<W128> {
    if d.evex_aaa == 0 {
        return r;
    }
    let m = ev_kmask128w(b, k, p, 8);
    let keep = if d.evex_z {
        b.konst::<W128>(W128::from_u128(0))
    } else {
        b.get(sem::zreg_ref(dst, p))
    };
    let masked = b.and::<W128>(r, m);
    let nm = b.not::<W128>(m);
    let kept = b.and::<W128>(keep, nm);
    b.or::<W128>(masked, kept)
}

/// KMOV の k←src 形（0x90：k/mem ソース、0x92：GPR ソース）。
/// width バイト読んでゼロ拡張し k に書く。
pub fn ekmov_ld<B: Backend>(
    b: &mut B,
    width: usize,
    gpr_src: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let v: B::V<W64> = if gpr_src {
        let g = decode::rm_reg(d);
        sem::read64(b, g)
    } else {
        match ea {
            Rm::Reg(_) => {
                let ksrc = d.modrm & 7;
                b.get(sem::kref(ksrc))
            }
            Rm::Mem { a, .. } => {
                let mut acc = b.konst::<W64>(W64::from_u128(0));
                for i in 0..width {
                    let off = b.konst::<W64>(W64::from_u128(i as u128));
                    let ad = b.add::<W64>(*a, off);
                    let byte: B::V<W8> = b.load::<W8>(ad, sem::DATA_READ)?;
                    let b64 = b.zext::<W8, W64>(byte);
                    let sh = b.konst::<W64>(W64::from_u128((i * 8) as u128));
                    let placed = b.shl::<W64>(b64, sh);
                    acc = b.or::<W64>(acc, placed);
                }
                acc
            }
        }
    };
    let mask = if width >= 8 {
        u64::MAX as u128
    } else {
        (1u128 << (width * 8)) - 1
    };
    let mk = b.konst::<W64>(W64::from_u128(mask));
    let v = b.and::<W64>(v, mk);
    b.set(sem::kref(kdst), v);
    Ok(())
}

/// KMOV の dst←k 形（0x91：mem/k 宛、0x93：GPR 宛）。
pub fn ekmov_st<B: Backend>(
    b: &mut B,
    width: usize,
    gpr_dst: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let ksrc = if gpr_dst {
        // 0x93 では reg フィールドが GPR 宛で、rm 側が k ソース。
        d.modrm & 7
    } else {
        // 0x91 では reg フィールドが k ソース。
        (d.modrm >> 3) & 7
    };
    let v: B::V<W64> = b.get(sem::kref(ksrc));
    if gpr_dst {
        let g = decode::reg(d);
        if width >= 8 {
            // kmovq は r64 宛で 64 ビット全体を書く。
            sem::write64(b, g, v);
        } else {
            // r32 宛はゼロ拡張され上位 32 ビットがクリアされる。
            let v32 = b.trunc::<W64, W32>(v);
            let v64 = b.zext::<W32, W64>(v32);
            sem::write64(b, g, v64);
        }
        return Ok(());
    }
    match ea {
        Rm::Reg(_) => {
            let kdst = d.modrm & 7;
            b.set(sem::kref(kdst), v);
        }
        Rm::Mem { a, .. } => {
            for i in 0..width {
                let sh = b.konst::<W64>(W64::from_u128((i * 8) as u128));
                let s = b.shr_l::<W64>(v, sh);
                let byte = b.trunc::<W64, W8>(s);
                let off = b.konst::<W64>(W64::from_u128(i as u128));
                let ad = b.add::<W64>(*a, off);
                b.store::<W8>(ad, byte, sem::DATA_WRITE)?;
            }
        }
    }
    Ok(())
}

/// k マスクの幅マスク（バイト数→ビットマスク）。
fn kwidth_mask<B: Backend>(b: &mut B, bytes: usize) -> B::V<W64> {
    let bits = bytes * 8;
    let m: u128 = if bits >= 64 {
        u64::MAX as u128
    } else {
        ((1u64 << bits) - 1) as u128
    };
    b.konst::<W64>(W64::from_u128(m))
}

/// KSHIFTL/R b/w/d/q。dst=(modrm>>3)&7、src=modrm&7、imm8 はシフト量。
/// 狭い幅では上位がゼロになる（マスクして書く）。
pub fn ekshift<B: Backend>(
    b: &mut B,
    right: bool,
    width: usize,
    d: &MapDec,
) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let ksrc = d.modrm & 7;
    let x = b.get(sem::kref(ksrc));
    // 狭い幅では入力もその幅だけが意味を持つ。上位ビットは
    // シフトに参加しない（kshiftrd の 64 ビット k 値で検証済み）。
    let wmask = kwidth_mask(b, width);
    let xw = b.and::<W64>(x, wmask);
    let sh = b.konst::<W64>(W64::from_u128((d.imm as u8) as u128));
    let v = if right {
        b.shr_l::<W64>(xw, sh)
    } else {
        b.shl::<W64>(xw, sh)
    };
    let masked = b.and::<W64>(v, wmask);
    b.set(sem::kref(kdst), masked);
    Ok(())
}

/// k 2項論理/加算。dst=reg、src1=vvvv、src2=rm。
/// op: 0=and 1=andn 2=or 3=xnor 4=xor 5=add
pub fn eklogic<B: Backend>(b: &mut B, op: u8, width: usize, d: &MapDec) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let s1 = d.vex_v & 7;
    let s2 = d.modrm & 7;
    let x = b.get(sem::kref(s1));
    let y = b.get(sem::kref(s2));
    let r = match op {
        0 => b.and::<W64>(x, y),
        1 => {
            let nx = b.not::<W64>(x);
            b.and::<W64>(nx, y)
        }
        2 => b.or::<W64>(x, y),
        3 => {
            let xr = b.xor::<W64>(x, y);
            b.not::<W64>(xr)
        }
        4 => b.xor::<W64>(x, y),
        _ => b.add::<W64>(x, y),
    };
    let mask = kwidth_mask(b, width);
    let masked = b.and::<W64>(r, mask);
    b.set(sem::kref(kdst), masked);
    Ok(())
}

/// KTEST/KORTEST — 2 つの k レジスタから ZF/CF を設定する。
/// ktest：ZF = (x AND y) == 0、CF = (~x AND y) == 0（実機検証済み）。
/// kortest：ZF = (x OR y) == 0、CF = (x OR y) == 幅全 1。
/// その他の算術フラグ（OF/SF/AF/PF）はクリアする。
pub fn ektest<B: Backend>(
    b: &mut B,
    or_form: bool,
    width: usize,
    d: &MapDec,
) -> Result<(), B::Exit> {
    let k1 = (d.modrm >> 3) & 7;
    let k2 = d.modrm & 7;
    let x = b.get(sem::kref(k1));
    let y = b.get(sem::kref(k2));
    let mask = kwidth_mask(b, width);
    let xm = b.and::<W64>(x, mask);
    let ym = b.and::<W64>(y, mask);
    let zero = b.konst::<W64>(W64::from_u128(0));
    let (zval, cval) = if or_form {
        let o = b.or::<W64>(xm, ym);
        let zf_is = b.cmp::<W64>(Cmp::Eq, o, zero);
        // CF は OR が幅全体で全 1 のとき立つ。
        let cf_is = b.cmp::<W64>(Cmp::Eq, o, mask);
        (zf_is, cf_is)
    } else {
        let a = b.and::<W64>(xm, ym);
        let zf_is = b.cmp::<W64>(Cmp::Eq, a, zero);
        let nx = b.not::<W64>(xm);
        let na = b.and::<W64>(nx, ym);
        // CF は (~x AND y) == 0 のとき立つ（実機検証済み）。
        let cf_is = b.cmp::<W64>(Cmp::Eq, na, zero);
        (zf_is, cf_is)
    };
    // フラグを更新：OSZPCA をクリアして ZF/CF を設定する。
    let old: B::V<W32> = b.get(sem::eflags_ref());
    let clear = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear);
    // zf/cf は論理値（B）なので select でフラグビットを作る。
    let zfv = b.konst::<W32>(sem::FLAG_ZF);
    let cfv = b.konst::<W32>(sem::FLAG_CF);
    let zw = b.konst::<W32>(0);
    let zsel = b.select::<W32>(zval, zfv, zw);
    let csel = b.select::<W32>(cval, cfv, zw);
    f = b.or::<W32>(f, zsel);
    f = b.or::<W32>(f, csel);
    b.set(sem::eflags_ref(), f);
    Ok(())
}

/// KNOT — dst = ~src を幅でマスク。
pub fn eknot<B: Backend>(b: &mut B, width: usize, d: &MapDec) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let ksrc = d.modrm & 7;
    let x = b.get(sem::kref(ksrc));
    let nx = b.not::<W64>(x);
    let mask = kwidth_mask(b, width);
    let masked = b.and::<W64>(nx, mask);
    b.set(sem::kref(kdst), masked);
    Ok(())
}

/// KUNPCK — 下位半分同士の連結。bw: dst[7:0]=src2[7:0]、dst[15:8]=src1[7:0]。
/// wd: dst[15:0]=src2[15:0], dst[31:16]=src1[15:0]。dq も同様。
pub fn ekunpck<B: Backend>(b: &mut B, half: usize, d: &MapDec) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let s1 = d.vex_v & 7;
    let s2 = d.modrm & 7;
    let x = b.get(sem::kref(s1));
    let y = b.get(sem::kref(s2));
    let hbits = (half * 8) as u32;
    let hm = kwidth_mask(b, half);
    let xlo = b.and::<W64>(x, hm);
    let ylo = b.and::<W64>(y, hm);
    let sh = b.konst::<W64>(W64::from_u128(hbits as u128));
    let xhi = b.shl::<W64>(xlo, sh);
    let r = b.or::<W64>(xhi, ylo);
    b.set(sem::kref(kdst), r);
    Ok(())
}

/// VPMOVM2B/W/D/Q。マスクレジスタ（modrm.rm）のビット i を、要素 i の
/// 全 1/0 に展開してベクタ（modrm.reg）に書く。
pub fn epmovm2<B: Backend, W: polyisa_sem::Width>(b: &mut B, d: &MapDec) -> Result<(), B::Exit> {
    let dst = decode::reg_x5(d);
    let ksrc = d.modrm & 7;
    let n = ev_parts(d, true);
    let k: B::V<W64> = b.get(sem::kref(ksrc));
    let per_part = (128 / W::BITS) as usize;
    let z64 = b.konst::<W64>(W64::from_u128(0));
    let eones = b.konst::<W64>(W64::from_u128(if W::BITS == 64 {
        u64::MAX as u128
    } else {
        (1u128 << W::BITS) - 1
    }));
    for p in 0..4 {
        let mut part = b.konst::<W128>(W128::from_u128(0));
        if p < n {
            for i in 0..per_part {
                let idx = p * per_part + i;
                let bit = ev_kbit(b, k, idx);
                let m64 = b.sub::<W64>(z64, bit);
                let m64 = b.and::<W64>(m64, eones);
                let m128 = b.zext::<W64, W128>(m64);
                let sh = b.konst::<W128>(W128::from_u128((i as u32 * W::BITS) as u128));
                let m128 = b.shl::<W128>(m128, sh);
                part = b.or::<W128>(part, m128);
            }
        }
        b.set(sem::zreg_ref(dst, p), part);
    }
    Ok(())
}

/// VPMOVB2M/W2M/D2M/Q2M。ベクタ（modrm.rm）の要素 i の符号ビットを
/// マスクレジスタ（modrm.reg）のビット i に集める。
pub fn epmov2m<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let kdst = (d.modrm >> 3) & 7;
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let per_part = (128 / W::BITS) as usize;
    let mut acc = b.konst::<W64>(W64::from_u128(0));
    for p in 0..4 {
        if p >= n {
            continue;
        }
        let x = ev_src(b, d, ea, p, false)?;
        for i in 0..per_part {
            let at = (i as u32) * W::BITS + W::BITS - 1;
            let lane = lane128(b, x, at, 1);
            let bit = b.trunc::<W128, W64>(lane);
            let idx = p * per_part + i;
            let sh = b.konst::<W64>(W64::from_u128(idx as u128));
            let placed = b.shl::<W64>(bit, sh);
            acc = b.or::<W64>(acc, placed);
        }
    }
    // EVEX の比較は writemask でフィルタされる。マスク外のビットは
    // ゼロになる（merge ではなく zeroing）。
    let k = ev_k(b, d);
    acc = b.and::<W64>(acc, k);
    b.set(sem::kref(kdst), acc);
    Ok(())
}

/// VPTESTM/VPTESTNM の EVEX 形。要素ごとに src1 AND src2 を計算し、
/// 非ゼロ（test）またはゼロ（testn）ならマスクビットを立てる。
pub fn evtestm<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    neg: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let kdst = (d.modrm >> 3) & 7;
    let src1 = d.vex_v;
    let mut acc = b.konst::<W64>(W64::from_u128(0));
    let per_part = (128 / W::BITS) as usize;
    let one = b.konst::<W64>(W64::from_u128(1));
    for p in 0..4 {
        if p >= n {
            continue;
        }
        let x = b.get(sem::zreg_ref(src1, p));
        let y = ev_src(b, d, ea, p, W::BITS == 64)?;
        for i in 0..per_part {
            let at = (i as u32) * W::BITS;
            let xl = lane128(b, x, at, W::BITS);
            let yl = lane128(b, y, at, W::BITS);
            let xw = b.trunc::<W128, W>(xl);
            let yw = b.trunc::<W128, W>(yl);
            let and = b.and::<W>(xw, yw);
            let z = b.konst::<W>(W::from_u128(0));
            use polyisa_sem::Cmp;
            let is_ne = cmp_bit::<B, W>(b, Cmp::Ne, and, z);
            let bit = if neg { b.xor::<W64>(is_ne, one) } else { is_ne };
            let idx = p * per_part + i;
            let sh = b.konst::<W64>(W64::from_u128(idx as u128));
            let placed = b.shl::<W64>(bit, sh);
            acc = b.or::<W64>(acc, placed);
        }
    }
    // EVEX の比較は writemask でフィルタされる。マスク外のビットは
    // ゼロになる（merge ではなく zeroing）。
    let k = ev_k(b, d);
    acc = b.and::<W64>(acc, k);
    b.set(sem::kref(kdst), acc);
    Ok(())
}

/// VCMPPS/PD/SS/SD の EVEX 形（0F.C2）。要素ごとに浮動小数点を比較し
/// 結果ビットを k レジスタに書く。imm[4:0] は 32 述語だが bit3/4 は
/// quiet/signaling の違いのみで、例外をモデル化しない本実装では
/// 意味に影響しない（fcmp_pred の下位 3 ビット分解で真偽値が決まる）。
/// スカラ形（ss/sd）は要素 0 のみ比較し上位ビットは 0。
pub fn evcmpf<B: Backend>(
    b: &mut B,
    fbits: u32,
    scalar: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let pred = d.imm as u8;
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let kdst = (d.modrm >> 3) & 7;
    let src1 = d.vex_v;
    let w64 = fbits == 64;
    let per_part = if scalar {
        1usize
    } else {
        (128 / fbits) as usize
    };
    let one = b.konst::<W64>(W64::from_u128(1));
    let zero64 = b.konst::<W64>(W64::from_u128(0));
    let mut acc = zero64;
    for p in 0..4 {
        if p >= n {
            continue;
        }
        let x = b.get(sem::zreg_ref(src1, p));
        let y = ev_src(b, d, ea, p, w64)?;
        for i in 0..per_part {
            if scalar && (p != 0 || i != 0) {
                continue;
            }
            let at = (i as u32) * fbits;
            let xl = lane128(b, x, at, fbits);
            let yl = lane128(b, y, at, fbits);
            let m = if w64 {
                let xw = b.trunc::<W128, W64>(xl);
                let yw = b.trunc::<W128, W64>(yl);
                let af = b.trunc::<W64, polyisa_sem::F64>(xw);
                let cf = b.trunc::<W64, polyisa_sem::F64>(yw);
                fcmp_pred::<B, polyisa_sem::F64>(b, pred, true, af, cf)
            } else {
                let xw = b.trunc::<W128, W32>(xl);
                let yw = b.trunc::<W128, W32>(yl);
                let af = b.trunc::<W32, polyisa_sem::F32>(xw);
                let cf = b.trunc::<W32, polyisa_sem::F32>(yw);
                fcmp_pred::<B, polyisa_sem::F32>(b, pred, true, af, cf)
            };
            let bit = b.select::<W64>(m, one, zero64);
            let idx = p * per_part + i;
            let sh = b.konst::<W64>(W64::from_u128(idx as u128));
            let placed = b.shl::<W64>(bit, sh);
            acc = b.or::<W64>(acc, placed);
        }
    }
    let k = ev_k(b, d);
    acc = b.and::<W64>(acc, k);
    b.set(sem::kref(kdst), acc);
    Ok(())
}

/// VPCMP/VPCMPU の EVEX 形。要素ごとに src1/src2 を比較し、結果ビットを
/// マスクレジスタに書く。imm8[2:0] は述語（0=EQ, 1=LT, 2=LE, 3=FALSE,
/// 4=NEQ, 5=NLT, 6=NLE, 7=TRUE）。signed は符号付き比較かどうか。
pub fn evcmp<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    signed: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let pred = (d.imm as u8) & 7;
    evcmp_pred::<B, W>(b, signed, pred, d, ea)
}

/// VPCMPEQ*/VPCMPGT* の EVEX 0F/0F38 形。述語は imm ではなく固定
/// （eq=0、gt=6）。
pub fn evcmp_fix<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    pred: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    evcmp_pred::<B, W>(b, true, pred, d, ea)
}

fn evcmp_pred<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    signed: bool,
    pred: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::Cmp;
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let kdst = (d.modrm >> 3) & 7;
    let src1 = d.vex_v;
    let mut acc = b.konst::<W64>(W64::from_u128(0));
    let per_part = (128 / W::BITS) as usize;
    for p in 0..4 {
        if p >= n {
            continue;
        }
        let x = b.get(sem::zreg_ref(src1, p));
        let y = ev_src(b, d, ea, p, W::BITS == 64)?;
        for i in 0..per_part {
            let at = (i as u32) * W::BITS;
            let xl = lane128(b, x, at, W::BITS);
            let yl = lane128(b, y, at, W::BITS);
            let xw = b.trunc::<W128, W>(xl);
            let yw = b.trunc::<W128, W>(yl);
            let idx = p * per_part + i;
            // 述語ごとの比較。LT/LE は signed/unsigned で Cmp を切り替える。
            let bit = match pred {
                0 => cmp_bit::<B, W>(b, Cmp::Eq, xw, yw),
                1 => cmp_bit::<B, W>(b, if signed { Cmp::LtS } else { Cmp::LtU }, xw, yw),
                2 => cmp_bit::<B, W>(b, if signed { Cmp::LeS } else { Cmp::LeU }, xw, yw),
                4 => cmp_bit::<B, W>(b, Cmp::Ne, xw, yw),
                5 => cmp_bit::<B, W>(b, if signed { Cmp::GeS } else { Cmp::GeU }, xw, yw),
                6 => cmp_bit::<B, W>(b, if signed { Cmp::GtS } else { Cmp::GtU }, xw, yw),
                7 => b.konst::<W64>(W64::from_u128(1)),
                _ => b.konst::<W64>(W64::from_u128(0)),
            };
            let sh = b.konst::<W64>(W64::from_u128(idx as u128));
            let placed = b.shl::<W64>(bit, sh);
            acc = b.or::<W64>(acc, placed);
        }
    }
    // EVEX の比較は writemask でフィルタされる。マスク外のビットは
    // ゼロになる（merge ではなく zeroing）。
    let k = ev_k(b, d);
    acc = b.and::<W64>(acc, k);
    b.set(sem::kref(kdst), acc);
    Ok(())
}

/// W 幅の比較をして 0/1 の W64 を返す。
fn cmp_bit<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    op: polyisa_sem::Cmp,
    x: B::V<W>,
    y: B::V<W>,
) -> B::V<W64> {
    let c = b.cmp::<W>(op, x, y);
    let one = b.konst::<W64>(W64::from_u128(1));
    let zero = b.konst::<W64>(W64::from_u128(0));
    b.select::<W64>(c, one, zero)
}

/// EVEX のベクタ長（128 ビット部分の個数。ll=0→1、1→2、2→4）。
pub(super) fn ev_n(d: &MapDec) -> usize {
    1usize << d.evex_ll
}

/// aaa が選ぶ k マスクを読む（0 はマスクなし＝全 1）。
pub(super) fn ev_k<B: Backend>(b: &mut B, d: &MapDec) -> B::V<W64> {
    if d.evex_aaa == 0 {
        b.konst::<W64>(W64::from_u128(u64::MAX as u128))
    } else {
        b.get(sem::kref(d.evex_aaa))
    }
}

/// k マスクの `idx` ビット目（0/1 の値）。
pub(super) fn ev_kbit<B: Backend>(b: &mut B, k: B::V<W64>, idx: usize) -> B::V<W64> {
    let sh = b.konst::<W64>(W64::from_u128(idx as u128));
    let s = b.shr_l::<W64>(k, sh);
    let one = b.konst::<W64>(W64::from_u128(1));
    b.and::<W64>(s, one)
}

/// part `p`（128 ビット）に対応する要素マスクを 0/全 1 で展開する。
/// `w64` なら 64 ビット要素×2、偽なら 32 ビット要素×4。
fn ev_kmask128<B: Backend>(b: &mut B, k: B::V<W64>, p: usize, w64: bool) -> B::V<W128> {
    let (nelem, ebits) = if w64 { (2usize, 64u32) } else { (4, 32) };
    let z64 = b.konst::<W64>(W64::from_u128(0));
    let eones = b.konst::<W64>(W64::from_u128(if w64 {
        u64::MAX as u128
    } else {
        0xFFFF_FFFF
    }));
    let mut m = b.konst::<W128>(W128::from_u128(0));
    for e in 0..nelem {
        let bit = ev_kbit(b, k, p * nelem + e);
        // 0 → 0、1 → 要素幅の全 1（0-1 の桁借りを要素幅に絞る。
        // 64 ビット幅のままだと隣接要素へはみ出す）。
        let m64 = b.sub::<W64>(z64, bit);
        let m64 = b.and::<W64>(m64, eones);
        let m128 = b.zext::<W64, W128>(m64);
        let sh = b.konst::<W128>(W128::from_u128((e as u32 * ebits) as u128));
        let m128 = b.shl::<W128>(m128, sh);
        m = b.or::<W128>(m, m128);
    }
    m
}

/// {k}/{z} マージ。`src` の part 値を、`dst` の現在値（{z} なら
/// 0）と要素マスクで合成する。`w64` は要素幅。
pub(super) fn ev_merge<B: Backend>(
    b: &mut B,
    d: &MapDec,
    k: B::V<W64>,
    dst: u8,
    src: B::V<W128>,
    p: usize,
    w64: bool,
) -> B::V<W128> {
    let m = ev_kmask128(b, k, p, w64);
    let keep = if d.evex_z {
        b.konst::<W128>(W128::from_u128(0))
    } else {
        b.get(sem::zreg_ref(dst, p))
    };
    let masked = b.and::<W128>(src, m);
    let nm = b.not::<W128>(m);
    let kept = b.and::<W128>(keep, nm);
    b.or::<W128>(masked, kept)
}

/// {er} エンコード（b=1 のレジスタ形）なら L'L は丸め指定。
/// softfloat の `Rm` 番号で返し、それ以外は 0（RNE。
/// MXCSR.RC の反映と {sae} の例外抑制は未モデル化の近似）。
pub(super) fn ev_rc(d: &MapDec, reg_form: bool) -> u8 {
    if d.evex_b && reg_form {
        x86_rm(u64::from(d.evex_ll))
    } else {
        0
    }
}

/// {er} 形を含めたベクタの part 数。{er} は 512 ビット固定で、
/// レジスタ形の b=1 では L'L が丸め指定になるため `ev_n` は
/// 使えない。
pub(super) fn ev_parts(d: &MapDec, reg_form: bool) -> usize {
    if d.evex_b && reg_form { 4 } else { ev_n(d) }
}

/// 要素を 128 ビット全幅に複製する（埋め込み broadcast 用）。
/// `v` は下位 `ebits`（32 または 64）に要素値を持つ W128。
pub(super) fn ev_splat128<B: Backend>(b: &mut B, v: B::V<W128>, ebits: u32) -> B::V<W128> {
    assert!(
        matches!(ebits, 8 | 16 | 32 | 64),
        "ev_splat128: ebits={ebits}"
    );
    // 入力を ebits 幅にマスクして正規化する（GPR 形は上位バイトに
    // 不要な値が残っており、マスクしないとレーン複製に混入する）。
    // （vpbroadcastb %eax で eax 上位に非ゼロ値がある実例で検出）。
    let v = if ebits < 128 {
        let m = b.konst::<W128>(W128::from_u128((1u128 << ebits) - 1));
        b.and::<W128>(v, m)
    } else {
        v
    };
    let mut v = v;
    let mut w = ebits;
    while w < 128 {
        let sh = b.konst::<W128>(W128::from_u128(u128::from(w)));
        let hi = b.shl::<W128>(v, sh);
        v = b.or::<W128>(v, hi);
        w *= 2;
    }
    v
}

/// EVEX r/m ソースの part `p`（128 ビット単位）を読む。
/// メモリ形で b=1 なら埋め込み broadcast：要素（`edisp` バイト）
/// を読んで全レーンに複製する。`w64` は要素幅。
///
/// 近似：実機では opmask で全要素が無効のときメモリ読み出し
/// 自体が抑制される（フォールトしない）が、本実装は
/// アクティブな part を無条件で読む。
pub(super) fn ev_src<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    p: usize,
    w64: bool,
) -> Result<B::V<W128>, B::Exit> {
    match ea {
        Rm::Reg(_) => Ok(b.get(sem::zreg_ref(decode::rm_reg_x5(d), p))),
        Rm::Mem { a, .. } => {
            if d.evex_b {
                // 埋め込み broadcast。要素を読んで全レーンへ複製
                // する。ベクタ長に依らず要素アクセスは 1 回だけ。
                let v = if w64 {
                    let v = b.load::<W64>(*a, sem::DATA_READ)?;
                    b.zext::<W64, W128>(v)
                } else {
                    let v = b.load::<W32>(*a, sem::DATA_READ)?;
                    b.zext::<W32, W128>(v)
                };
                Ok(ev_splat128(b, v, if w64 { 64 } else { 32 }))
            } else {
                let off = b.konst::<W64>(W64::from_u128((p * 16) as u128));
                let a = b.add::<W64>(*a, off);
                b.load::<W128>(a, sem::DATA_READ)
            }
        }
    }
}
