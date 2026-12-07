// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AVX-512（EVEX）のベクタ転送・算術・論理・順列・ブロードキャスト・シフト命令（`emovdqu`・`efloat`・`eint`・`eperm2` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, W8, W16, W32, W64, W128, Width};

use super::avx512_mask::{
    ev_k, ev_kbit, ev_kmask128w, ev_merge, ev_merge_w, ev_merge8, ev_n, ev_parts, ev_rc,
    ev_splat128, ev_src,
};
use super::sse_avx_fp::{Fop, flane32, flane64, put_flane32, put_flane64};
use super::sse_avx_int::{Iop, Psh, iop_op, pabs_val, pshift_val, pshufb_val, pvshift_val};
use super::sse_avx_move::{Lop, lane128, lop_lane, put_lane128};
use crate::MapDec;
use crate::decode::{self, Rm};
use crate::sem::{self};

/// VMOVSS/VMOVSD の EVEX 形。レジスタ形は 3 オペランドで elem0 のみ
/// マスク適用、上位レーンは vvvv 由来。メモリ形は上位レーンゼロで
/// elem0 にのみマスク。`store` は 0F.11 形。
pub fn emovs<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    bits: u32,
    store: bool,
) -> Result<(), B::Exit> {
    let k = ev_k(b, d);
    let k0 = ev_kbit(b, k, 0);
    let z64 = b.konst::<W64>(W64::from_u128(0));
    let on = b.cmp::<W64>(Cmp::Ne, k0, z64);
    let regform = d.modrm >= 0xC0;
    if !store {
        let dst = decode::reg_x5(d);
        let old = b.get(sem::zreg_ref(dst, 0));
        let merged = if regform {
            // dst = vvvv のコピー、elem0 は rm の elem0
            let s1 = b.get(sem::zreg_ref(d.vex_v, 0));
            let s2 = b.get(sem::zreg_ref(decode::rm_reg_x5(d), 0));
            let lo = lane128(b, s2, 0, bits);
            put_lane128(b, s1, lo, 0, bits)
        } else {
            // メモリ: elem0 にロード、上位レーンはゼロ
            let a = match ea {
                Rm::Mem { a, .. } => *a,
                Rm::Reg(_) => unreachable!(),
            };
            if bits == 64 {
                let x = b.load::<W64>(a, sem::DATA_READ)?;
                b.zext::<W64, W128>(x)
            } else {
                let x = b.load::<W32>(a, sem::DATA_READ)?;
                b.zext::<W32, W128>(x)
            }
        };
        // elem0 のみマスクを適用する。k0 が立てば merged、そうでなければ
        // z に応じて 0 または旧値を選ぶ。上位レーンは merged をそのまま使う
        // （レジスタ形は vvvv 由来、メモリ形はゼロでマスク対象外）。
        let e0m = lane_one_mask(b, bits);
        let bitmask = ev_kmask128w(b, k, 0, bits);
        let on_mask = b.and::<W128>(bitmask, e0m);
        let zv = b.konst::<W128>(W128::from_u128(0));
        let keep0 = if d.evex_z { zv } else { old };
        let not_on = b.not::<W128>(on_mask);
        let keep_sel = b.and::<W128>(not_on, e0m);
        let merged_on = b.and::<W128>(merged, on_mask);
        let keep_part = b.and::<W128>(keep0, keep_sel);
        let elem0 = b.or::<W128>(merged_on, keep_part);
        let upper = {
            let nm = b.not::<W128>(e0m);
            b.and::<W128>(merged, nm)
        };
        let out = b.or::<W128>(elem0, upper);
        let z128 = b.konst::<W128>(W128::from_u128(0));
        for p in 0..4 {
            b.set(sem::zreg_ref(dst, p), if p == 0 { out } else { z128 });
        }
        return Ok(());
    }
    // ストア形: elem0 をマスク付きで書く
    let src = b.get(sem::zreg_ref(decode::reg_x5(d), 0));
    let elem = lane128(b, src, 0, bits);
    if regform {
        // rm レジスタの elem0 にマージする（稀だが仕様上定義されている）。
        let r = decode::rm_reg_x5(d);
        let old = b.get(sem::zreg_ref(r, 0));
        let e0m = lane_one_mask(b, bits);
        let bitmask = ev_kmask128w(b, k, 0, bits);
        let on_mask = b.and::<W128>(bitmask, e0m);
        let zv = b.konst::<W128>(W128::from_u128(0));
        let keep = if d.evex_z { zv } else { old };
        let placed = put_lane128(b, old, elem, 0, bits);
        let on_part = b.and::<W128>(placed, on_mask);
        let not_on = b.not::<W128>(on_mask);
        let keep_sel = b.and::<W128>(not_on, e0m);
        let keep_part = b.and::<W128>(keep, keep_sel);
        let elem0 = b.or::<W128>(on_part, keep_part);
        let upper = {
            let nm = b.not::<W128>(e0m);
            b.and::<W128>(old, nm)
        };
        let out = b.or::<W128>(elem0, upper);
        b.set(sem::zreg_ref(r, 0), out);
        return Ok(());
    }
    if let Rm::Mem { a, .. } = ea {
        let a = *a;
        b.if_then(on, |b| {
            if bits == 64 {
                let v = b.trunc::<W128, W64>(elem);
                b.store::<W64>(a, v, sem::DATA_WRITE)
            } else {
                let v = b.trunc::<W128, W32>(elem);
                b.store::<W32>(a, v, sem::DATA_WRITE)
            }
        })?;
    }
    Ok(())
}

/// elem0 だけが立つ 128 ビットマスク（bits 幅）。
fn lane_one_mask<B: Backend>(b: &mut B, bits: u32) -> B::V<W128> {
    let m: u128 = if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    b.konst::<W128>(W128::from_u128(m))
}

/// 動的インデックスによるテーブル参照。flat_idx（0..total）番目の
/// 要素を parts 配列（各 128 ビット）から線形スキャンで選択する。
fn perm_pick<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    idx64: B::V<W64>,
    parts: &[B::V<W128>; 4],
    total: usize,
) -> B::V<W> {
    let per_part = (128 / W::BITS) as usize;
    let mut acc: Option<B::V<W>> = None;
    for c in 0..total {
        let cc = b.konst::<W64>(W64::from_u128(c as u128));
        let eq = b.cmp::<W64>(polyisa_sem::Cmp::Eq, idx64, cc);
        let cand = perm_elem_read::<B, W>(b, parts[c / per_part], (c % per_part) as u32);
        acc = Some(match acc {
            None => {
                // 最初の候補: eq なら cand、そうでなければ 0
                let z = b.konst::<W>(W::from_u128(0));
                b.select::<W>(eq, cand, z)
            }
            Some(prev) => b.select::<W>(eq, cand, prev),
        });
    }
    acc.unwrap()
}

/// parts[p] の e 番目の要素を読む。
fn perm_elem_read<B: Backend, W: polyisa_sem::Width>(b: &mut B, v: B::V<W128>, e: u32) -> B::V<W> {
    let l = lane128(b, v, e * W::BITS, W::BITS);
    b.trunc::<W128, W>(l)
}

/// EVEX VPERMI2/VPERMT2 — 2 ソーステーブルの permute。
/// i2: インデックスは dst 元値、テーブルは concat(vvvv, rm)。
/// t2: インデックスは rm、テーブルは concat(dst 元値, vvvv)。
#[allow(clippy::needless_range_loop)]
pub fn eperm2<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    tform: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let per_part = (128 / W::BITS) as usize;
    let total = 2 * n * per_part;
    let zero = b.konst::<W128>(W128::from_u128(0));
    // 3 入力をすべて先読みする（dst エイリアス対策）。
    let mut dorig: [B::V<W128>; 4] = [zero; 4];
    let mut s1: [B::V<W128>; 4] = [zero; 4];
    let mut s2: [B::V<W128>; 4] = [zero; 4];
    for p in 0..n {
        dorig[p] = b.get(sem::zreg_ref(dst, p));
        s1[p] = b.get(sem::zreg_ref(src1, p));
        s2[p] = ev_src(b, d, ea, p, w64)?;
    }
    // テーブルとインデックスの配置を形式で分ける。
    // t2: idx=vvvv・テーブル=concat(dst 元値, rm) — 実機で検証済み。
    // i2: idx=dst 元値・テーブル=concat(vvvv, rm)。
    let (lo, hi, idxv) = if tform {
        (dorig, s2, s1)
    } else {
        (s1, s2, dorig)
    };
    // テーブルを 2n part の配列に並べる: idx < n*per_part は lo、以上は hi
    let mut tbl: [B::V<W128>; 8] = [zero; 8];
    for (p, (lv, hv)) in lo.iter().zip(hi.iter()).enumerate().take(n) {
        tbl[p] = *lv;
        tbl[n + p] = *hv;
    }
    for p in 0..4 {
        let v = if p < n {
            let mut r = zero;
            for e in 0..per_part {
                let il = lane128(b, idxv[p], (e as u32) * W::BITS, W::BITS);
                let iw64 = b.trunc::<W128, W64>(il);
                let mask64 = b.konst::<W64>(W64::from_u128((total - 1) as u128));
                let sel64 = b.and::<W64>(iw64, mask64);
                // 8 part 版の perm_pick — 線形スキャン
                let picked = perm_pick8::<B, W>(b, sel64, &tbl, total);
                let p128 = b.zext::<W, W128>(picked);
                r = put_lane128(b, r, p128, (e as u32) * W::BITS, W::BITS);
            }
            ev_merge_w::<B, W>(b, d, k, dst, r, p)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// 8 part テーブル版の perm_pick。
fn perm_pick8<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    idx64: B::V<W64>,
    parts: &[B::V<W128>; 8],
    total: usize,
) -> B::V<W> {
    let per_part = (128 / W::BITS) as usize;
    let mut acc: Option<B::V<W>> = None;
    for c in 0..total {
        let cc = b.konst::<W64>(W64::from_u128(c as u128));
        let eq = b.cmp::<W64>(polyisa_sem::Cmp::Eq, idx64, cc);
        let cand = perm_elem_read::<B, W>(b, parts[c / per_part], (c % per_part) as u32);
        acc = Some(match acc {
            None => {
                let z = b.konst::<W>(W::from_u128(0));
                b.select::<W>(eq, cand, z)
            }
            Some(prev) => b.select::<W>(eq, cand, prev),
        });
    }
    acc.unwrap()
}

/// EVEX VPMOV（truncate 系）— 狭め変換。store クラスで
/// modrm.reg がソース・rm が宛先（レジスタまたはメモリ）。
/// dst 要素 j = src 要素 j の下位ビット。writemask は dst 要素粒度。
/// レジスタ宛は狭い幅に書いて上位をゼロ、メモリ宛はマスク外の要素を書かない。
#[allow(clippy::needless_range_loop)]
pub fn edownc<B: Backend, SW: polyisa_sem::Width, DW: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let k = ev_k(b, d);
    let src = decode::reg_x5(d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    let mut ss: [B::V<W128>; 4] = [zero; 4];
    for p in 0..n {
        ss[p] = b.get(sem::zreg_ref(src, p));
    }
    let src_per_part = (128 / SW::BITS) as usize;
    let dst_per_part = (128 / DW::BITS) as usize;
    let total_elems = n * src_per_part;
    let dst_parts = total_elems.div_ceil(dst_per_part);
    // 狭め変換した値を dst part ごとに構築する
    let mut out: [B::V<W128>; 4] = [zero; 4];
    for p in 0..dst_parts {
        let mut r = zero;
        for e in 0..dst_per_part {
            let g = p * dst_per_part + e;
            if g >= total_elems {
                break;
            }
            let sp = g / src_per_part;
            let se = g % src_per_part;
            let l = lane128(b, ss[sp], (se as u32) * SW::BITS, SW::BITS);
            let sv = b.trunc::<W128, SW>(l);
            let dv = b.trunc::<SW, DW>(sv);
            let d128 = b.zext::<DW, W128>(dv);
            r = put_lane128(b, r, d128, (e as u32) * DW::BITS, DW::BITS);
        }
        out[p] = r;
    }
    match ea {
        Rm::Reg(_) => {
            let dst = decode::rm_reg_x5(d);
            let mut dorig: [B::V<W128>; 4] = [zero; 4];
            for p in 0..dst_parts {
                dorig[p] = b.get(sem::zreg_ref(dst, p));
            }
            for p in 0..4 {
                let v = if p < dst_parts {
                    let r = out[p];
                    if d.evex_aaa == 0 {
                        r
                    } else {
                        let m = ev_kmask128w(b, k, p, DW::BITS);
                        let keep = if d.evex_z { zero } else { dorig[p] };
                        let masked = b.and::<W128>(r, m);
                        let nm = b.not::<W128>(m);
                        let kept = b.and::<W128>(keep, nm);
                        b.or::<W128>(masked, kept)
                    }
                } else {
                    zero
                };
                b.set(sem::zreg_ref(dst, p), v);
            }
        }
        Rm::Mem { a, .. } => {
            // メモリ宛: マスク無しなら part 単位、マスク付きなら有効な
            // 要素のみを要素単位で書く（無効要素はメモリ不変）。
            if d.evex_aaa == 0 {
                for p in 0..dst_parts {
                    let off = b.konst::<W64>(W64::from_u128((p * 16) as u128));
                    let a2 = b.add::<W64>(*a, off);
                    b.store::<W128>(a2, out[p], sem::DATA_WRITE)?;
                }
            } else {
                for g in 0..total_elems {
                    let one = b.konst::<W64>(W64::from_u128(1));
                    let sh = b.konst::<W64>(W64::from_u128(g as u128));
                    let kk = b.shr_l::<W64>(k, sh);
                    let bit = b.and::<W64>(kk, one);
                    let z = b.konst::<W64>(W64::from_u128(0));
                    let on = b.cmp::<W64>(polyisa_sem::Cmp::Ne, bit, z);
                    let p = g / dst_per_part;
                    let e = g % dst_per_part;
                    let l = lane128(b, out[p], (e as u32) * DW::BITS, DW::BITS);
                    let dv = b.trunc::<W128, DW>(l);
                    let off = b.konst::<W64>(W64::from_u128((g * (DW::BITS as usize) / 8) as u128));
                    let a2 = b.add::<W64>(*a, off);
                    b.if_then(on, |b| {
                        b.store::<DW>(a2, dv, sem::DATA_WRITE)?;
                        Ok(())
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// EVEX VPSHLD/VPSHRD — ファネルシフト（ダブルシフト）。
/// 即値形（`imm = Some(c)`）は `(x1, x2) = (vvvv, rm)`・カウント `c % bits`、
/// 可変形（`imm = None`）は `(x1, x2) = (dst 元値, vvvv)`・カウント `rm`（実機検証済み）。
/// `left`（shld）は `(x1 << c) | (x2 >> (bits - c))`、右（shrd）は `(x1 >> c) | (x2 << (bits - c))`。
#[allow(clippy::needless_range_loop)]
pub fn eshld<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    left: bool,
    imm: Option<u8>,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let vv = d.vex_v;
    let per_part = (128 / W::BITS) as usize;
    let bits = W::BITS as u128;
    let zero = b.konst::<W128>(W128::from_u128(0));
    // 全入力を先読みする。即値形は (x1, x2) = (vvvv, rm)、
    // 可変形は (x1, x2) = (dst 元値, vvvv)・カウント rm（実機検証済み）。
    let mut s1: [B::V<W128>; 4] = [zero; 4];
    let mut s2: [B::V<W128>; 4] = [zero; 4];
    let mut cc: [B::V<W128>; 4] = [zero; 4];
    for p in 0..n {
        if imm.is_some() {
            // imm 形: 上位=vvvv・下位=rm（実機検証済み）。
            s1[p] = b.get(sem::zreg_ref(vv, p));
            s2[p] = ev_src(b, d, ea, p, w64)?;
        } else {
            // 可変形: 上位=dst 元値・下位=vvvv・カウント rm（実機検証済み）。
            s1[p] = b.get(sem::zreg_ref(dst, p));
            s2[p] = b.get(sem::zreg_ref(vv, p));
            cc[p] = ev_src(b, d, ea, p, w64)?;
        }
    }
    for p in 0..4 {
        let v = if p < n {
            let mut r = zero;
            for e in 0..per_part {
                let x1 = {
                    let l = lane128(b, s1[p], (e as u32) * W::BITS, W::BITS);
                    b.trunc::<W128, W>(l)
                };
                let x2 = {
                    let l = lane128(b, s2[p], (e as u32) * W::BITS, W::BITS);
                    b.trunc::<W128, W>(l)
                };
                let cnt = match imm {
                    Some(c) => b.konst::<W>(W::from_u128((c as u128) % bits)),
                    None => {
                        let l = lane128(b, cc[p], (e as u32) * W::BITS, W::BITS);
                        let cv = b.trunc::<W128, W>(l);
                        let m = b.konst::<W>(W::from_u128(bits - 1));
                        b.and::<W>(cv, m)
                    }
                };
                let bw = b.konst::<W>(W::from_u128(bits));
                let comp = b.sub::<W>(bw, cnt);
                let val = if left {
                    // shld: 上位=x1 を左へ、下位=x2 の高位ビットを埋める
                    let hi = b.shl::<W>(x1, cnt);
                    let lo = b.shr_l::<W>(x2, comp);
                    b.or::<W>(hi, lo)
                } else {
                    // shrd: 下位=x1 を右へ、上位=x2 の低位ビットを埋める
                    // （実機検証：x1 が下位側）。
                    let lo = b.shr_l::<W>(x1, cnt);
                    let hi = b.shl::<W>(x2, comp);
                    b.or::<W>(hi, lo)
                };
                let v128 = b.zext::<W, W128>(val);
                r = put_lane128(b, r, v128, (e as u32) * W::BITS, W::BITS);
            }
            ev_merge_w::<B, W>(b, d, k, dst, r, p)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX VPBLENDM — マスクビットで rm/vvvv を要素ごとに選択。
/// dst[i] = k[i] ? rm[i] : vvvv[i]（writemask によるマージは発生しない）。
/// k ビットを要素幅に展開したビットマスクで選択する。
pub fn eblendm<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let a = b.get(sem::zreg_ref(src, p));
            let c = ev_src(b, d, ea, p, w64)?;
            let m = ev_kmask128w(b, k, p, W::BITS);
            let nm = b.not::<W128>(m);
            let hi = b.and::<W128>(c, m);
            let lo = b.and::<W128>(a, nm);
            b.or::<W128>(hi, lo)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX ローテート — imm 形と可変形。
/// `left`: 左ローテート。`imm` は `Some(c)`（定数）か `None`（可変＝rm がカウント）。
#[allow(clippy::needless_range_loop)]
pub fn erot<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    left: bool,
    imm: Option<u8>,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    // imm 形は modrm.reg がグループ選択子なので宛先は vvvv、
    // 可変形は通常の reg 宛先。
    let dst = if imm.is_some() {
        d.vex_v
    } else {
        decode::reg_x5(d)
    };
    let src = d.vex_v;
    let per_part = (128 / W::BITS) as usize;
    let bits = W::BITS as u128;
    let mut ss: [B::V<W128>; 4] = [b.konst::<W128>(W128::from_u128(0)); 4];
    let mut cc: [B::V<W128>; 4] = [b.konst::<W128>(W128::from_u128(0)); 4];
    for p in 0..n {
        if imm.is_some() {
            // imm 形: ソースは rm、カウントは定数
            ss[p] = ev_src(b, d, ea, p, w64)?;
        } else {
            // 可変形: ソースは vvvv、カウントは rm
            ss[p] = b.get(sem::zreg_ref(src, p));
            cc[p] = ev_src(b, d, ea, p, w64)?;
        }
    }
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let mut r = zero;
            for e in 0..per_part {
                let x = {
                    let l = lane128(b, ss[p], (e as u32) * W::BITS, W::BITS);
                    b.trunc::<W128, W>(l)
                };
                // カウントを幅で mod する。bits - c = bits のとき
                // シフト結果は 0 になる（IR の幅以上シフトは 0）ので
                // 既存のスカラーローテートと同じ構成で正しい。
                let cnt = match imm {
                    Some(c) => b.konst::<W>(W::from_u128((c as u128) % bits)),
                    None => {
                        let l = lane128(b, cc[p], (e as u32) * W::BITS, W::BITS);
                        let cv = b.trunc::<W128, W>(l);
                        let m = b.konst::<W>(W::from_u128(bits - 1));
                        b.and::<W>(cv, m)
                    }
                };
                let bw = b.konst::<W>(W::from_u128(bits));
                let cmp2 = b.sub::<W>(bw, cnt);
                let (lo, hi) = if left {
                    (b.shl::<W>(x, cnt), b.shr_l::<W>(x, cmp2))
                } else {
                    (b.shr_l::<W>(x, cnt), b.shl::<W>(x, cmp2))
                };
                let val = b.or::<W>(lo, hi);
                let v128 = b.zext::<W, W128>(val);
                r = put_lane128(b, r, v128, (e as u32) * W::BITS, W::BITS);
            }
            ev_merge_w::<B, W>(b, d, k, dst, r, p)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX VPERMW/VPERMB — 単一テーブルの全幅 permute。
/// インデックスは src1（vvvv）、テーブルは src2（rm）。幅は全ベクタにまたがる。
#[allow(clippy::needless_range_loop)]
pub fn eperm<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let per_part = (128 / W::BITS) as usize;
    let total = n * per_part;
    let zero = b.konst::<W128>(W128::from_u128(0));
    // テーブルとインデックスの全 part を先に読む（dst==src エイリアス対策）。
    let mut tbl: [B::V<W128>; 4] = [zero; 4];
    let mut idx: [B::V<W128>; 4] = [zero; 4];
    for p in 0..n {
        idx[p] = b.get(sem::zreg_ref(src1, p));
        tbl[p] = ev_src(b, d, ea, p, w64)?;
    }
    for p in 0..4 {
        let v = if p < n {
            let mut r = zero;
            for e in 0..per_part {
                let il = lane128(b, idx[p], (e as u32) * W::BITS, W::BITS);
                // インデックス値は小さい（63 以下）ので W64 への trunc で
                // 要素幅によらず取り出せる。有効ビットは log2(total)。
                let iw64 = b.trunc::<W128, W64>(il);
                let mask64 = b.konst::<W64>(W64::from_u128((total - 1) as u128));
                let sel64 = b.and::<W64>(iw64, mask64);
                let picked = perm_pick::<B, W>(b, sel64, &tbl, total);
                let p128 = b.zext::<W, W128>(picked);
                r = put_lane128(b, r, p128, (e as u32) * W::BITS, W::BITS);
            }
            ev_merge_w::<B, W>(b, d, k, dst, r, p)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX VPSHUFB — 128 ビットレーン内のバイトシャッフル。
/// マスク粒度はバイト。
pub fn eshufb<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let x = b.get(sem::zreg_ref(src1, p));
            let y = ev_src(b, d, ea, p, false)?;
            let r = pshufb_val(b, x, y);
            ev_merge8(b, d, k, dst, r, p)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX の可変シフト（VPSLLV/PSRLV/PSRAV の w/d/q）。レーンごとに
/// 第 2 ソースのシフト量で動かす。マスク粒度は要素幅。
pub fn eshiftv<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let x = b.get(sem::zreg_ref(src1, p));
            let y = ev_src(b, d, ea, p, w64)?;
            let r = pvshift_val::<B, W>(b, dir, x, y);
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// VPMOVZX/SX の EVEX 形。入力要素は出力要素より狭く、全出力要素は
/// 入力の先頭から順に並ぶ。dst==src ハザードがあるため入力を先読みする。
#[allow(clippy::needless_range_loop)]
pub fn epmovx<B: Backend, I: polyisa_sem::Width, O: polyisa_sem::Width>(
    b: &mut B,
    signed: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let n = ev_n(d);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    let out_per_part = (128 / O::BITS) as usize;
    let in_bits_total = n * 128 * I::BITS as usize / O::BITS as usize;
    let in_parts = in_bits_total.div_ceil(128);
    // 入力をすべて先読みする（dst==src ハザード回避）。
    let mut cache: [Option<B::V<W128>>; 4] = [None, None, None, None];
    for sp in 0..in_parts.min(4) {
        let v = match ea {
            Rm::Reg(_) => b.get(sem::zreg_ref(decode::rm_reg_x5(d), sp)),
            Rm::Mem { a, .. } => {
                let off = b.konst::<W64>(W64::from_u128((sp * 16) as u128));
                let a = b.add::<W64>(*a, off);
                b.load::<W128>(a, sem::DATA_READ)?
            }
        };
        cache[sp] = Some(v);
    }
    let mut results: [Option<B::V<W128>>; 4] = [None, None, None, None];
    for p in 0..n {
        let mut r = zero;
        for e in 0..out_per_part {
            let idx = p * out_per_part + e;
            let bit = idx * I::BITS as usize;
            let sp = bit / 128;
            let at = (bit % 128) as u32;
            let empty = b.konst::<W128>(W128::from_u128(0));
            let chunk = cache.get(sp).copied().flatten().unwrap_or(empty);
            let l = lane128(b, chunk, at, I::BITS);
            let iv = b.trunc::<W128, I>(l);
            let ov: B::V<O> = if signed {
                b.sext::<I, O>(iv)
            } else {
                b.zext::<I, O>(iv)
            };
            let ov128 = b.zext::<O, W128>(ov);
            r = put_lane128(b, r, ov128, (e as u32) * O::BITS, O::BITS);
        }
        results[p] = Some(r);
    }
    for (p, r) in results.iter().enumerate() {
        let out = match r {
            Some(r) => ev_merge(b, d, k, dst, *r, p, O::BITS == 64),
            None => zero,
        };
        b.set(sem::zreg_ref(dst, p), out);
    }
    Ok(())
}

/// EVEX の imm シフト。VEX と同じく dst は vvvv、ソースは modrm。
pub fn epshift_i<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    dir: Psh,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let k = ev_k(b, d);
    let cnt = b.konst::<W64>(u64::from(d.imm as u8));
    let dst = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let s = ev_src(b, d, ea, p, false)?;
            let r = pshift_val::<B, W>(b, dir, cnt, s);
            ev_merge(b, d, k, dst, r, p, W::BITS == 64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// VEXTRACTI32X8/64X4/32X4/64X2。ソースの imm 番のチャンクを宛先に写す。
/// chunk_parts はチャンクの 128 ビット part 数（2=256 ビット、1=128 ビット）。
#[allow(clippy::needless_range_loop)]
pub fn eextractx<B: Backend>(
    b: &mut B,
    chunk_parts: usize,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let src = decode::reg_x5(d);
    let base = (d.imm as usize) % (4 / chunk_parts) * chunk_parts;
    let mut parts = [None; 4];
    for i in 0..chunk_parts {
        parts[i] = Some(b.get(sem::zreg_ref(src, base + i)));
    }
    match ea {
        Rm::Reg(_) => {
            let dst = decode::rm_reg_x5(d);
            let zero = b.konst::<W128>(W128::from_u128(0));
            for (p, v) in parts.iter().enumerate() {
                let v = match v {
                    Some(v) => *v,
                    None => zero,
                };
                b.set(sem::zreg_ref(dst, p), v);
            }
        }
        Rm::Mem { a, .. } => {
            for (i, v) in parts.iter().enumerate() {
                if let Some(v) = v {
                    let off = b.konst::<W64>(W64::from_u128((i * 16) as u128));
                    let a = b.add::<W64>(*a, off);
                    b.store::<W128>(a, *v, sem::DATA_WRITE)?;
                }
            }
        }
    }
    Ok(())
}

/// VINSERTI32X4/64X4/32X8/64X2 の EVEX 形。vvvv のベクタの imm で
/// 選んだ位置へ rm の 128/256 ビット片を挿入する。マスクは要素
/// 単位のマージ（w64 で粒度を指定）。dst=src1 でも part 単位で独立に
/// 読み書きするので逐次で壊れない。
pub fn einsertx<B: Backend>(
    b: &mut B,
    chunk_parts: usize,
    w64: bool,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    let slots = n / chunk_parts;
    let base = if slots > 1 {
        (d.imm as usize) % slots * chunk_parts
    } else {
        0
    };
    let mut piece: [B::V<W128>; 2] = [zero, zero];
    match ea {
        Rm::Reg(_) => {
            let r = decode::rm_reg_x5(d);
            for (i, slot) in piece.iter_mut().enumerate().take(chunk_parts) {
                *slot = b.get(sem::zreg_ref(r, i));
            }
        }
        Rm::Mem { a, .. } => {
            for (i, slot) in piece.iter_mut().enumerate().take(chunk_parts) {
                let off = b.konst::<W64>(W64::from_u128((i * 16) as u128));
                let a2 = b.add::<W64>(*a, off);
                *slot = b.load::<W128>(a2, sem::DATA_READ)?;
            }
        }
    }
    for p in 0..4 {
        let v = if p < n {
            let raw = if p >= base && p < base + chunk_parts {
                piece[p - base]
            } else {
                b.get(sem::zreg_ref(src1, p))
            };
            ev_merge(b, d, k, dst, raw, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// VCVTDQ2PD の EVEX 形。出力 part p の 2 個の double は入力 part p/2 の
/// dword レーン (p%2)*2 と (p%2)*2+1 から変換される。メモリ形では要素
/// ごとに dword を読む。broadcast は未対応。
pub fn ecvtdq2pd<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    use polyisa_sem::F64;
    let n = ev_n(d);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    // dst と src が同じレジスタのとき逐次書き込みで未読の入力 part が
    // 壊れるので、変換結果を全部先に計算してから書く。
    let mut results: [Option<B::V<W128>>; 4] = [None, None, None, None];
    let mut cache: [Option<B::V<W128>>; 4] = [None, None, None, None];
    for (p, slot) in results.iter_mut().enumerate().take(n) {
        let mut r = zero;
        for e in 0..2u32 {
            let dword_idx = (p as u32 % 2) * 2 + e;
            let dw: B::V<W32> = match ea {
                Rm::Reg(_) => {
                    let sp = p / 2;
                    let chunk = match cache[sp] {
                        Some(c) => c,
                        None => {
                            let c = b.get(sem::zreg_ref(decode::rm_reg_x5(d), sp));
                            cache[sp] = Some(c);
                            c
                        }
                    };
                    let l = lane128(b, chunk, dword_idx * 32, 32);
                    b.trunc::<W128, W32>(l)
                }
                Rm::Mem { a, .. } => {
                    let idx = (p as u32) * 2 + e;
                    let off = b.konst::<W64>(W64::from_u128((idx * 4) as u128));
                    let a = b.add::<W64>(*a, off);
                    b.load::<W32>(a, sem::DATA_READ)?
                }
            };
            let f = b.fcvt_from_s32::<F64>(dw, 0);
            let f64 = b.trunc::<F64, W64>(f);
            let f128 = b.zext::<W64, W128>(f64);
            r = put_lane128(b, r, f128, e * 64, 64);
        }
        *slot = Some(r);
    }
    for (p, r) in results.iter().enumerate() {
        let out = match r {
            Some(r) => ev_merge(b, d, k, dst, *r, p, true),
            None => zero,
        };
        b.set(sem::zreg_ref(dst, p), out);
    }
    Ok(())
}

/// VBROADCASTSS/SD と VPBROADCASTB/W/D/Q の EVEX 形（xmm/mem ソース）。
/// 下位要素を全レーンに複製する。
pub fn ebroadcast<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let n = ev_n(d);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let e128: B::V<W128> = match ea {
        Rm::Reg(_) => b.get(sem::zreg_ref(decode::rm_reg_x5(d), 0)),
        Rm::Mem { a, .. } => match bits {
            8 => {
                let x: B::V<W8> = b.load::<W8>(*a, sem::DATA_READ)?;
                b.zext::<W8, W128>(x)
            }
            16 => {
                let x: B::V<W16> = b.load::<W16>(*a, sem::DATA_READ)?;
                b.zext::<W16, W128>(x)
            }
            32 => {
                let x: B::V<W32> = b.load::<W32>(*a, sem::DATA_READ)?;
                b.zext::<W32, W128>(x)
            }
            _ => {
                let x: B::V<W64> = b.load::<W64>(*a, sem::DATA_READ)?;
                b.zext::<W64, W128>(x)
            }
        },
    };
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let out = if p < n {
            let mut r = b.konst::<W128>(W128::from_u128(0));
            for i in 0..128 / bits {
                r = put_lane128(b, r, e128, i * bits, bits);
            }
            ev_merge(b, d, k, dst, r, p, bits == 64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), out);
    }
    Ok(())
}

/// VPBROADCASTB/W/D/Q の EVEX 形（GPR ソース）。レジスタ形ではソースは GPR で、
/// メモリ形では幅分を読む。全レーンに複製する。
pub fn ebroadcast_gpr<B: Backend>(
    b: &mut B,
    bits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let n = ev_parts(d, false);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let v: B::V<W64> = match ea {
        Rm::Reg(g) => {
            if bits == 64 {
                sem::read64(b, *g)
            } else {
                let g64 = sem::read64(b, *g);
                let x: B::V<W32> = b.trunc::<W64, W32>(g64);
                b.zext::<W32, W64>(x)
            }
        }
        _ => {
            if bits == 64 {
                decode::rd64(b, ea)?
            } else {
                let x: B::V<W32> = decode::rd32(b, ea)?;
                b.zext::<W32, W64>(x)
            }
        }
    };
    let w64 = bits == 64;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let out = if p < n {
            let vz = b.zext::<W64, W128>(v);
            let r = ev_splat128(b, vz, bits);
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), out);
    }
    Ok(())
}

/// VMOVDQU32/64（EVEX.0F 6F/7F）。`store` が真なら r/m 宛ての 7F、
/// `w64` は要素幅（dqu64）。{k} マージと {z} ゼロイングに対応する。
/// メモリ読みは部分幅で行うため、非アクティブ要素のフォールト抑制は
/// 128 ビット単位の近似（ストアは要素単位に書かないので厳密）。
/// `ea` の実モード限界検査（wseg）は落とす。EVEX は 64 ビット
/// モード専用で wseg は常に無いため到達しない。
pub fn emovdqu<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    store: bool,
    w64: bool,
) -> Result<(), B::Exit> {
    let n = ev_n(d);
    let k = ev_k(b, d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    let merge = |b: &mut B, dst: u8, src: B::V<W128>, p: usize| ev_merge(b, d, k, dst, src, p, w64);
    if !store {
        let dst = decode::reg_x5(d);
        for p in 0..4 {
            let v = if p < n {
                let src = match ea {
                    Rm::Reg(_) => b.get(sem::zreg_ref(decode::rm_reg_x5(d), p)),
                    Rm::Mem { a, .. } => {
                        let off = b.konst::<W64>(W64::from_u128((p * 16) as u128));
                        let a = b.add::<W64>(*a, off);
                        b.load::<W128>(a, sem::DATA_READ)?
                    }
                };
                merge(b, dst, src, p)
            } else {
                // ベクタ長より上は常に 0。
                zero
            };
            b.set(sem::zreg_ref(dst, p), v);
        }
        return Ok(());
    }
    let src_r = decode::reg_x5(d);
    match ea {
        Rm::Reg(_) => {
            let dst = decode::rm_reg_x5(d);
            for p in 0..4 {
                let v = if p < n {
                    let src = b.get(sem::zreg_ref(src_r, p));
                    merge(b, dst, src, p)
                } else {
                    zero
                };
                b.set(sem::zreg_ref(dst, p), v);
            }
        }
        Rm::Mem { a, .. } => {
            let a = *a;
            let (nelem, ebytes) = if w64 { (2usize, 8u32) } else { (4, 4) };
            let z64 = b.konst::<W64>(W64::from_u128(0));
            for p in 0..n {
                let part = b.get(sem::zreg_ref(src_r, p));
                for e in 0..nelem {
                    let bit = ev_kbit(b, k, p * nelem + e);
                    let on = b.cmp::<W64>(Cmp::Ne, bit, z64);
                    let off = (p * 16 + e * ebytes as usize) as u128;
                    let elem = lane128(b, part, (e as u32) * ebytes * 8, ebytes * 8);
                    b.if_then(on, |b| {
                        let off = b.konst::<W64>(W64::from_u128(off));
                        let ad = b.add::<W64>(a, off);
                        if w64 {
                            let v64 = b.trunc::<W128, W64>(elem);
                            b.store::<W64>(ad, v64, sem::DATA_WRITE)
                        } else {
                            let v32 = b.trunc::<W128, W32>(elem);
                            b.store::<W32>(ad, v32, sem::DATA_WRITE)
                        }
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// VMOVDQU8/16（EVEX.F2/F3 幅形）— バイト/ワード粒度のマスクが
/// 必要な移動。`emovdqu` は d/q 粒度なので別実装。ストアは
/// 要素単位にマスクされ、粒度を間違えるとヒープを破壊する。
pub fn emovdqu_bw<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    store: bool,
    ebits: u32,
) -> Result<(), B::Exit> {
    let n = ev_n(d);
    let k = ev_k(b, d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    let merge = |b: &mut B, dst: u8, src: B::V<W128>, p: usize| {
        let m = ev_kmask128w(b, k, p, ebits);
        let keep = if d.evex_z {
            b.konst::<W128>(W128::from_u128(0))
        } else {
            b.get(sem::zreg_ref(dst, p))
        };
        let masked = b.and::<W128>(src, m);
        let nm = b.not::<W128>(m);
        let kept = b.and::<W128>(keep, nm);
        b.or::<W128>(masked, kept)
    };
    if !store {
        let dst = decode::reg_x5(d);
        for p in 0..4 {
            let v = if p < n {
                let src = match ea {
                    Rm::Reg(_) => b.get(sem::zreg_ref(decode::rm_reg_x5(d), p)),
                    Rm::Mem { a, .. } => {
                        let off = b.konst::<W64>(W64::from_u128((p * 16) as u128));
                        let a = b.add::<W64>(*a, off);
                        b.load::<W128>(a, sem::DATA_READ)?
                    }
                };
                merge(b, dst, src, p)
            } else {
                zero
            };
            b.set(sem::zreg_ref(dst, p), v);
        }
        return Ok(());
    }
    let src_r = decode::reg_x5(d);
    match ea {
        Rm::Reg(_) => {
            let dst = decode::rm_reg_x5(d);
            for p in 0..4 {
                let v = if p < n {
                    let src = b.get(sem::zreg_ref(src_r, p));
                    merge(b, dst, src, p)
                } else {
                    zero
                };
                b.set(sem::zreg_ref(dst, p), v);
            }
        }
        Rm::Mem { a, .. } => {
            let a = *a;
            let nelem = (128 / ebits) as usize;
            let z64 = b.konst::<W64>(W64::from_u128(0));
            for p in 0..n {
                let part = b.get(sem::zreg_ref(src_r, p));
                for e in 0..nelem {
                    let bit = ev_kbit(b, k, p * nelem + e);
                    let on = b.cmp::<W64>(Cmp::Ne, bit, z64);
                    let ebytes = ebits / 8;
                    let off = (p * 16 + e * ebytes as usize) as u128;
                    let elem = lane128(b, part, (e as u32) * ebits, ebits);
                    b.if_then(on, |b| {
                        let off = b.konst::<W64>(W64::from_u128(off));
                        let ad = b.add::<W64>(a, off);
                        if ebits == 8 {
                            let v8 = b.trunc::<W128, W8>(elem);
                            b.store::<W8>(ad, v8, sem::DATA_WRITE)
                        } else {
                            let v16 = b.trunc::<W128, W16>(elem);
                            b.store::<W16>(ad, v16, sem::DATA_WRITE)
                        }
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// EVEX の FVM パック浮動小数点演算（VADD/VSUB/VMUL/VDIV/
/// VMIN/VMAX/VSQRT の ps/pd）。dst{zk} = src1 op src2 で、
/// `d.vex_w` が要素幅（W=0 は f32、W=1 は f64）。メモリ形の
/// b=1 は m32bcst/m64bcst、レジスタ形の b=1 は {er}/{sae}
/// （L'L=丸め指定、512 固定）。Sqrt は Vv 未使用の単項で
/// r/m 側を取る。{k} マージと {z} ゼロイングは要素単位。
pub fn efloat<B: Backend>(
    b: &mut B,
    op: Fop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    use polyisa_sem::{F32, F64};
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = d.vex_w;
    let rc = ev_rc(d, reg_form);
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    let una = matches!(op, Fop::Sqrt);
    for p in 0..4 {
        let v = if p < n {
            let y = ev_src(b, d, ea, p, w64)?;
            let x = if una {
                zero
            } else {
                b.get(sem::zreg_ref(src1, p))
            };
            let mut r = zero;
            if w64 {
                for e in 0..2 {
                    let xf = flane64(b, x, e);
                    let yf = flane64(b, y, e);
                    let g = efl_bin::<B, F64>(b, op, xf, yf, rc);
                    r = put_flane64(b, r, g, e);
                }
            } else {
                for e in 0..4 {
                    let xf = flane32(b, x, e);
                    let yf = flane32(b, y, e);
                    let g = efl_bin::<B, F32>(b, op, xf, yf, rc);
                    r = put_flane32(b, r, g, e);
                }
            }
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// `efloat` のレーン演算本体。{er} の丸め指定 `rc` は丸めの
/// 効く演算（四則・sqrt）にだけ渡し、min/max は丸め無し。
/// Sqrt は単項なので r/m 側の `c` を取る（`fop64` と同じ）。
fn efl_bin<B: Backend, F: polyisa_sem::Width>(
    b: &mut B,
    op: Fop,
    a: B::V<F>,
    c: B::V<F>,
    rc: u8,
) -> B::V<F> {
    match op {
        Fop::Add => b.fadd_r::<F>(a, c, rc),
        Fop::Sub => b.fsub_r::<F>(a, c, rc),
        Fop::Mul => b.fmul_r::<F>(a, c, rc),
        Fop::Div => b.fdiv_r::<F>(a, c, rc),
        Fop::Min => b.fmin::<F>(a, c),
        Fop::Max => b.fmax::<F>(a, c),
        Fop::Sqrt => b.fsqrt_r::<F>(c, rc),
        Fop::Cmp(_) => a,
    }
}

/// EVEX のパック整数演算（VPADD/VPSUB/VPMIN/VPMAX 等の
/// dword/qword 形）。`d.vex_w` が要素幅、メモリ形の b=1 は
/// m32bcst/m64bcst。整数形なので {er} はない。
pub fn eint<B: Backend>(
    b: &mut B,
    kind: Iop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    if d.vex_w {
        eintw::<B, W64>(b, kind, d, ea)
    } else {
        eintw::<B, W32>(b, kind, d, ea)
    }
}

/// EVEX 整数演算の幅明示版。byte/word 系（AVX512BW）は W ビットに
/// 要素幅が出ないのでオペコード由来の幅を直接指定する。
pub fn eintw<B: Backend, W: polyisa_sem::Width>(
    b: &mut B,
    kind: Iop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = W::BITS == 64;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    let per_part = (128 / W::BITS) as usize;
    for p in 0..4 {
        let v = if p < n {
            let x = b.get(sem::zreg_ref(src1, p));
            let y = ev_src(b, d, ea, p, w64)?;
            let mut r = zero;
            for e in 0..per_part {
                let at = (e as u32) * W::BITS;
                let xl = lane128(b, x, at, W::BITS);
                let yl = lane128(b, y, at, W::BITS);
                let xw = b.trunc::<W128, W>(xl);
                let yw = b.trunc::<W128, W>(yl);
                let g = iop_op::<B, W>(b, kind, xw, yw);
                let g128 = b.zext::<W, W128>(g);
                r = put_lane128(b, r, g128, at, W::BITS);
            }
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX のパック論理（VPAND/VPANDN/VPOR/VPXOR の d/q 形）。
/// レーン演算は 128 ビット単位、マスク粒度は `d.vex_w` の
/// 要素幅。メモリ形の b=1 は m32bcst/m64bcst。
pub fn elogic<B: Backend>(
    b: &mut B,
    op: Lop,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = d.vex_w;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let x = b.get(sem::zreg_ref(src1, p));
            let y = ev_src(b, d, ea, p, w64)?;
            let r = lop_lane(b, op, x, y);
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// VPTERNLOGD/Q のレーン演算。ビットごとに idx = dst*4 + src1*2 + src2 を
/// 立てて imm8 の idx ビットを出力とする（imm8=0x96 で 3 入力 xor になる
/// 規約）。imm は翻訳時定数なので、立っているビットの minterm だけを
/// 生成する。
fn ternlog_lane<B: Backend>(
    b: &mut B,
    z: B::V<W128>,
    x: B::V<W128>,
    y: B::V<W128>,
    imm: u8,
) -> B::V<W128> {
    let nz = b.not::<W128>(z);
    let nx = b.not::<W128>(x);
    let ny = b.not::<W128>(y);
    let mut acc: Option<B::V<W128>> = None;
    for i in 0..8u8 {
        if imm & (1 << i) == 0 {
            continue;
        }
        let zz = if i & 4 != 0 { z } else { nz };
        let xx = if i & 2 != 0 { x } else { nx };
        let yy = if i & 1 != 0 { y } else { ny };
        let xy = b.and::<W128>(xx, yy);
        let t = b.and::<W128>(zz, xy);
        acc = Some(match acc {
            None => t,
            Some(a) => b.or::<W128>(a, t),
        });
    }
    match acc {
        Some(v) => v,
        None => b.konst::<W128>(W128::from_u128(0)),
    }
}

/// VPTERNLOGD/Q。dst は破壊的で、演算の入力にもなる。
pub fn eternlog<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = d.vex_w;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let src1 = d.vex_v;
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let z = b.get(sem::zreg_ref(dst, p));
            let x = b.get(sem::zreg_ref(src1, p));
            let y = ev_src(b, d, ea, p, w64)?;
            let r = ternlog_lane::<B>(b, z, x, y, d.imm as u8);
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}

/// EVEX の PABS（VPABSD/VPABSQ）。Vv 未使用の単項で、
/// 要素幅は `d.vex_w`（VPABSQ は avx512dq）。
pub fn eabs<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let reg_form = matches!(ea, Rm::Reg(_));
    let n = ev_parts(d, reg_form);
    let w64 = d.vex_w;
    let k = ev_k(b, d);
    let dst = decode::reg_x5(d);
    let zero = b.konst::<W128>(W128::from_u128(0));
    for p in 0..4 {
        let v = if p < n {
            let y = ev_src(b, d, ea, p, w64)?;
            let r = if w64 {
                pabs_val::<B, W64>(b, y)
            } else {
                pabs_val::<B, W32>(b, y)
            };
            ev_merge(b, d, k, dst, r, p, w64)
        } else {
            zero
        };
        b.set(sem::zreg_ref(dst, p), v);
    }
    Ok(())
}
