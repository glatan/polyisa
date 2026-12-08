// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC のシフト対・抽出・挿入と MAX-1/MAX-2 半語並列演算である。

use polyisa_sem::{Backend, Cmp, W64};

use super::super::Insn;
use super::cond::sed_cond;
use super::state::{Cr, Gr, and_n, bval, im5, k, set_psw_n, sext_bits, shl_n, shr_n, sra_n};

// ----------------------------------------------------------------
// shift pair / extract / deposit の共通部品。
// HP の bit 記法（左端=0）の位置 pos は、LSB 起算では
// (31-pos) / (63-pos) のシフト量に対応する。
// Ref: SPEC-PARISC-11 §5-122〜5-135（VSHD/SHD/VEXTR*/EXTR*/
// VDEP*/DEP*/ZVDEP*/ZDEP*/VDEPI*/DEPI*/ZVDEPI/ZDEPI）、
// SPEC-PARISC-20 §7-38〜45（DEPD/DEPDI/DEPW/DEPWI）、
// §7-48〜50（EXTRD/EXTRW）、§7-122〜124（SHRPD/SHRPW）、
// 付録E Table E-1（assemble_6）。
// ----------------------------------------------------------------

/// `assemble_6(cl,clen)` = `32*cl + 32 - clen`。`len6` は
/// cat(cl,clen) の連結値（cl は len6 の bit5）。
/// Ref: SPEC-PARISC-20 付録E Table E-1.
fn assemble_6(len6: u64) -> u64 {
    32 * (len6 >> 5) + 32 - (len6 & 31)
}

/// `w` ビット分のマスク（w >= 64 は全 1）。
const fn mask64w(w: u64) -> u64 {
    if w >= 64 { !0 } else { (1u64 << w) - 1 }
}

/// extract 共通部。`tpos` は HP 位置の実行時値（可変形は SAR、
/// 固定形は語の pos 桁をそのまま）。`len` は復元済みの実長
/// （1..=64 のデコード時定数）。`se` は符号拡張選択。
/// `d`=false は 32 ビット形で結果を下位 32 ビットに揃える。
///
/// 可変形でフィールドが左端（HP bit0）を超える場合、
/// EXTR*/EXTRD,U 系は超えた分が 0 になり、EXTRS/EXTRD,S 系は
/// フィールド幅 `min(len, tpos+1)` の最上位ビットで符号拡張される
/// （SPEC-PARISC-20 EXTRD operation の `tlen` 処理。入力側の
/// 符号拡張と併せて、32 ビット形では sext64 入力→len 幅の抽出→
/// `pext = min(len-1, tpos)` からの再拡張で spec と同じ結果に
/// なる）。固定形の `pos < len-1` は未定義だが、同じ式の結果を
/// そのまま書く（切り詰めとして読める決定的な値）。
fn do_extr<B: Backend>(
    b: &mut B,
    r: B::V<W64>,
    tpos: B::V<W64>,
    len: u64,
    se: bool,
    d: bool,
) -> B::V<W64> {
    let msb: u64 = if d { 63 } else { 31 };
    let sh = {
        let m = k(b, msb);
        b.sub(m, tpos)
    };
    // 32 ビット形の符号付き可変抽出は、左端を超えた分に元語の
    // 符号ビットが入るので入力を先に 64 ビット符号拡張する
    // （SPEC-PARISC-11 VEXTRS operation の sign_ext_64 入力）。
    let src = if d {
        r
    } else if se {
        sext_bits(b, r, 32)
    } else {
        and_n(b, r, 0xffff_ffff)
    };
    let shifted = b.shr_l(src, sh);
    let field = and_n(b, shifted, mask64w(len));
    let res = if se {
        // 動的幅の符号拡張: フィールド最上位位置 pext =
        // min(len-1, tpos) を符号ビットとして上を埋める。
        // shl/sra の対で任意幅の符号拡張を作る。
        let l1 = k(b, len - 1);
        let lt = b.cmp(Cmp::LtU, tpos, l1);
        let pext = b.select::<W64>(lt, tpos, l1);
        let m63 = k(b, 63u64);
        let s = b.sub(m63, pext);
        let f = b.shl(field, s);
        b.shr_a(f, s)
    } else {
        field
    };
    if d { res } else { and_n(b, res, 0xffff_ffff) }
}

/// deposit 共通部。`old_t` は併合先（nz=1 のときだけ読む）、
/// `tpos` は HP 位置の実行時値、`src` は右詰めフィールド源
/// （depi は low_sign_ext 済みの 5 ビット即値）。`len` は実長。
/// `nz`=false（Z 完語）は `old_t` を 0 として併合する。
///
/// 可変形でフィールドが左端を超える場合は `tpos+1` ビットに
/// 切り詰めて最上端に置く（SPEC-PARISC-11 VDEP/VDEPI、
/// SPEC-PARISC-20 DEPD/DEPDI の `tpos-len+1 < 0` 側）。
/// 固定形の超過は未定義だが同じ式で決定的に評価する。
fn do_dep<B: Backend>(
    b: &mut B,
    old_t: B::V<W64>,
    tpos: B::V<W64>,
    src: B::V<W64>,
    len: u64,
    nz: bool,
    d: bool,
) -> B::V<W64> {
    let msb: u64 = if d { 63 } else { 31 };
    // 32 ビット形（DEPW/DEPWI と PA1.1 DEP/DEPI 系）の併合元は
    // 下位 32 ビットだけを見る（SPEC-PARISC-20 DEPW: 左半は
    // undeﬁned → zext32 を正準形として採用）。
    let base = if nz {
        if d {
            old_t
        } else {
            and_n(b, old_t, 0xffff_ffff)
        }
    } else {
        k(b, 0)
    };
    let shl = {
        let m = k(b, msb);
        b.sub(m, tpos)
    };
    let fmask = k(b, mask64w(len));
    // 通常側: len ビットを shl 位置へ挿入し、残りを base から残す。
    let src_f = b.and(src, fmask);
    let ins = b.shl(src_f, shl);
    let win = {
        let w = b.shl(fmask, shl);
        b.not(w)
    };
    let kept = b.and(base, win);
    let merged = b.or(kept, ins);
    // 上端はみ出し側（可変形のみ到達）: LSB 位置 shl より上を
    // `src` の右詰め tpos+1 ビットで、以下を base で埋める。
    // src の上位は 64 ビット境界で落ちるのでマスク不要。
    let l1 = k(b, len - 1);
    let over = b.cmp(Cmp::LtU, tpos, l1);
    let low_mask = {
        let all = k(b, !0u64);
        let s = b.shl(all, shl);
        b.not(s)
    };
    let low = b.and(base, low_mask);
    let hi = b.shl(src, shl);
    let over_res = b.or(low, hi);
    let res = b.select::<W64>(over, over_res, merged);
    if d { res } else { and_n(b, res, 0xffff_ffff) }
}

/// extract/deposit/shift の条件適用。c!=0 のときだけ PSW.N を
/// 結果に応じて立てる（N は消費済みで 0 から始まるので
/// `cond` 値の代入でよい）。`d` は条件表の幅選択
/// （SPEC-PARISC-11 Table 5-7 / SPEC-PARISC-20 Table D-13/D-14）。
fn sed_nullify<B: Backend>(b: &mut B, c: u64, d: bool, res: B::V<W64>) {
    if c != 0 {
        let cond = sed_cond(b, c, d, res);
        let cv = bval(b, cond);
        set_psw_n(b, cv);
    }
}

// ----------------------------------------------------------------
// MAX-1/MAX-2 半語並列演算・再配置
// ----------------------------------------------------------------

/// `v` の下位 16 ビットを符号拡張する。半語の符号つき評価は
/// 64 ビット（i64 領域）の中間表現で行う。
fn sext16<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    sext_bits(b, v, 16)
}

/// 符号つき半語飽和（sat=1 の `,ss` 完語と hshladd/hshradd）。
/// `v` は i64 領域の中間結果で、>0x7fff なら 0x7fff、
/// <-0x8000 なら 0x8000 に強制する。
// Ref: SPEC-PARISC-20 §6-5 Table 6-3.
fn sat_s16<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let max = k(b, 0x7fff);
    let min = k(b, 0xffff_ffff_ffff_8000);
    let over = b.cmp(Cmp::GtS, v, max);
    let under = b.cmp(Cmp::LtS, v, min);
    let w = and_n(b, v, 0xffff);
    let lo = k(b, 0x8000);
    let w = b.select::<W64>(under, lo, w);
    b.select::<W64>(over, max, w)
}

/// 符号なし半語飽和（sat=0 の `,us` 完語）。`v` は i64 領域の
/// 中間結果（r1 側は符号なし、r2 側は符号ありとして評価済み）
/// で、>0xffff なら 0xffff、<0 なら 0 に強制する。
// Ref: SPEC-PARISC-20 §6-5 Table 6-4.
fn sat_u16<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let max = k(b, 0xffff);
    let zero = k(b, 0);
    let over = b.cmp(Cmp::GtS, v, max);
    let under = b.cmp(Cmp::LtS, v, zero);
    let w = b.select::<W64>(under, zero, v);
    b.select::<W64>(over, max, w)
}

/// 半語×4 の 1 入力並列演算。`x` のレーン j（j=0 が最上位
/// ＝HP{0..15}）の符号なし値から `f` で結果レーンを作り、
/// GR[t] に並べて書く（結果は下位 16 ビットだけを使う）。
fn hpar1<B: Backend>(b: &mut B, x: B::V<W64>, t: u64, f: impl Fn(&mut B, B::V<W64>) -> B::V<W64>) {
    let mut acc = k(b, 0);
    for j in 0..4u64 {
        let sh = 48 - 16 * j;
        let a = shr_n(b, x, sh);
        let a = and_n(b, a, 0xffff);
        let res = f(b, a);
        let res = and_n(b, res, 0xffff);
        let res = shl_n(b, res, sh);
        acc = b.or(acc, res);
    }
    Gr(t as u8).set(b, acc);
}

/// 半語×4 の 2 入力並列演算。`f` はレーンごとの 2 つの
/// 符号なし値（0..0xffff）から結果レーンを作る。残りは
/// hpar1 と同じ。
fn hpar2<B: Backend>(
    b: &mut B,
    x: B::V<W64>,
    y: B::V<W64>,
    t: u64,
    f: impl Fn(&mut B, B::V<W64>, B::V<W64>) -> B::V<W64>,
) {
    let mut acc = k(b, 0);
    for j in 0..4u64 {
        let sh = 48 - 16 * j;
        let a = shr_n(b, x, sh);
        let a = and_n(b, a, 0xffff);
        let c = shr_n(b, y, sh);
        let c = and_n(b, c, 0xffff);
        let res = f(b, a, c);
        let res = and_n(b, res, 0xffff);
        let res = shl_n(b, res, sh);
        acc = b.or(acc, res);
    }
    Gr(t as u8).set(b, acc);
}

/// シフト対・抽出・挿入・MAX-1/MAX-2 半語演算命令の実行。
pub(super) fn exec_shift_max<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
) -> Result<(), B::Exit> {
    match insn {
        // ---- shift pair（SHRPW/SHRPD = VSHD/SHD）----
        Insn::ShrpSar => {
            // ops = [r2, r1, c, d, t]。d=0 は 32 ビット形
            // （cat(GR[r1]{1..31},GR[r2]{32..63}) >> sar{0..4} の
            // 下位 32 ビット）、d=1 は SHRPD 可変
            // （cat(GR[r1]{1..63},GR[r2]) >> sar の下位 64 ビット）。
            // Ref: SPEC-PARISC-11 §VSHD, SPEC-PARISC-20 §SHRPD/SHRPW.
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let sar = Cr(11).get(b);
            if ops[3] == 0 {
                let sar5 = and_n(b, sar, 31);
                let hi = {
                    let m = and_n(b, r1, 0x7fff_ffff);
                    shl_n(b, m, 32)
                };
                let lo = and_n(b, r2, 0xffff_ffff);
                let cat = b.or(hi, lo);
                let v = b.shr_l(cat, sar5);
                let res = and_n(b, v, 0xffff_ffff);
                Gr(ops[4] as u8).set(b, res);
                sed_nullify(b, ops[2], false, res);
            } else {
                let sar6 = and_n(b, sar, 63);
                let hi = and_n(b, r1, 0x7fff_ffff_ffff_ffff);
                let z = k(b, 0);
                let is0 = b.cmp(Cmp::Eq, sar6, z);
                let s64 = {
                    let m = k(b, 64);
                    b.sub(m, sar6)
                };
                let h = b.shl(hi, s64);
                let l = b.shr_l(r2, sar6);
                let shifted = b.or(h, l);
                let res = b.select::<W64>(is0, r2, shifted);
                Gr(ops[4] as u8).set(b, res);
                sed_nullify(b, ops[2], true, res);
            }
        }
        Insn::ShrpImm => {
            // ops = [r2, r1, c, cpos, t]。SHD/SHRPW 固定:
            // sa = 31 - cpos（cpos は語の値のまま渡される）。
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let sh = 31 - ops[3];
            let hi = {
                let m = and_n(b, r1, 0x7fff_ffff);
                shl_n(b, m, 32)
            };
            let lo = and_n(b, r2, 0xffff_ffff);
            let cat = b.or(hi, lo);
            let v = shr_n(b, cat, sh);
            let res = and_n(b, v, 0xffff_ffff);
            Gr(ops[4] as u8).set(b, res);
            sed_nullify(b, ops[2], false, res);
        }
        Insn::ShrpImmD => {
            // ops = [r2, r1, c, cpos6, t]。SHRPD 固定:
            // sa = 63 - cpos6（cat(cp,cpos) = 63-sa の連結）。
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let sh = 63 - ops[3];
            let hi = and_n(b, r1, 0x7fff_ffff_ffff_ffff);
            let res = if sh == 0 {
                r2
            } else {
                let h = shl_n(b, hi, 64 - sh);
                let l = shr_n(b, r2, sh);
                b.or(h, l)
            };
            Gr(ops[4] as u8).set(b, res);
            sed_nullify(b, ops[2], true, res);
        }
        // ---- extract（EXTR*/EXTRD）----
        Insn::ExtrSar | Insn::ExtrSarD => {
            // ops = [r, t, c, se, clen]。可変形は pos = SAR
            // （32 ビット形は {1..5} の 5 ビットだけを見る）。
            let r = Gr(ops[0] as u8).get(b);
            let sar = Cr(11).get(b);
            let d = insn == Insn::ExtrSarD;
            let len = if d { assemble_6(ops[4]) } else { 32 - ops[4] };
            let pos = and_n(b, sar, if d { 63 } else { 31 });
            let res = do_extr(b, r, pos, len, ops[3] != 0, d);
            Gr(ops[1] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        Insn::ExtrImm | Insn::ExtrImmD => {
            // ops = [r, t, c, se, pos, clen]。pos は HP 位置を
            // そのまま持つ（EXTR*/EXTRD 固定形は補数でない。
            // SPEC-PARISC-11 付録D Table D-8、SPEC-PARISC-20 §EXTRD）。
            let r = Gr(ops[0] as u8).get(b);
            let d = insn == Insn::ExtrImmD;
            let len = if d { assemble_6(ops[5]) } else { 32 - ops[5] };
            let pos = k(b, ops[4]);
            let res = do_extr(b, r, pos, len, ops[3] != 0, d);
            Gr(ops[1] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        // ---- deposit（VDEP/DEP/ZVDEP/ZDEP、DEPD/DEPW）----
        Insn::DepSar | Insn::DepSarD => {
            // ops = [t, r, c, nz, clen]。可変形は tpos = SAR。
            // nz=0 は ZVDEP/ZDEP 系（併合先を先に 0 化）。
            let t = Gr(ops[0] as u8).get(b);
            let r = Gr(ops[1] as u8).get(b);
            let sar = Cr(11).get(b);
            let d = insn == Insn::DepSarD;
            let len = if d { assemble_6(ops[4]) } else { 32 - ops[4] };
            let tpos = and_n(b, sar, if d { 63 } else { 31 });
            let res = do_dep(b, t, tpos, r, len, ops[3] != 0, d);
            Gr(ops[0] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        Insn::DepImm | Insn::DepImmD => {
            // ops = [t, r, c, nz, cpos, clen]。語の位置桁は
            // cp = 31-p / cat(cp,cpos) = 63-pos をそのまま持つので、
            // HP 位置へ戻すと LSB シフト量と一致する。
            let t = Gr(ops[0] as u8).get(b);
            let r = Gr(ops[1] as u8).get(b);
            let d = insn == Insn::DepImmD;
            let len = if d { assemble_6(ops[5]) } else { 32 - ops[5] };
            let tpos = k(b, if d { 63 - ops[4] } else { 31 - ops[4] });
            let res = do_dep(b, t, tpos, r, len, ops[3] != 0, d);
            Gr(ops[0] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        Insn::DepiSar => {
            // ops = [t, i, c, nz, d, len6a]。d=0 は ZVDEPI/VDEPI
            // （32 ビット形）、d=1 は DEPDI 可変（len6a の cl が
            // 立つ）。i は im5_16 の low_sign_ext 即値。
            // 語形は `len ← assemble_6(0,clen)`（SPEC-PARISC-20
            // §DEPWI operation）なので len6a の cl 桁は見ない
            // （d=0 かつ cl=1 は未定義だが、spec 式どおり cl を
            // 無視する決定的な値として評価する）。
            // Ref: SPEC-PARISC-20 §7-43 DEPWI.
            let t = Gr(ops[0] as u8).get(b);
            let src = k(b, im5(ops[1]));
            let sar = Cr(11).get(b);
            let d = ops[4] != 0;
            let len = if d {
                assemble_6(ops[5])
            } else {
                32 - (ops[5] & 31)
            };
            let tpos = and_n(b, sar, if d { 63 } else { 31 });
            let res = do_dep(b, t, tpos, src, len, ops[3] != 0, d);
            Gr(ops[0] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        Insn::DepiImm | Insn::DepiImmD => {
            // ops = [t, i, c, nz, cpos, clen]。ZDEPI/DEPI 系と
            // DEPDI 固定形。
            let t = Gr(ops[0] as u8).get(b);
            let src = k(b, im5(ops[1]));
            let d = insn == Insn::DepiImmD;
            let len = if d { assemble_6(ops[5]) } else { 32 - ops[5] };
            let tpos = k(b, if d { 63 - ops[4] } else { 31 - ops[4] });
            let res = do_dep(b, t, tpos, src, len, ops[3] != 0, d);
            Gr(ops[0] as u8).set(b, res);
            sed_nullify(b, ops[2], d, res);
        }
        // ---- MAX-1/MAX-2 半語並列演算・再配置 ----
        // opd1 = GR[r1]（ops[1] = fb 桁）、opd2 = GR[r2]
        // （ops[0] = fa 桁）の取り決めは FRRR 形の整数演算と
        // 同じ（spec の `HADD,cmplt r1,r2,t` は r1 が fb 側）。
        // 半語加減算と hshladd/hshradd/permh は MAX-1 と
        // MAX-2 の両方にあり、hshl/hshr/mixh/mixw は MAX-2
        // 限定（デコード側の機能旗で制御済み）。
        // Ref: SPEC-PARISC-20 §7-58..§7-64（半語算術・シフト）、
        // §7-94..§7-95（mix）、§7-108..§7-109（permh）、
        // §6-5 Table 6-3/6-4（飽和の定義）、
        // 付録C Table C-5/C-12（エンコーディング）。
        Insn::Hadd
        | Insn::HaddSs
        | Insn::HaddUs
        | Insn::Hsub
        | Insn::HsubSs
        | Insn::HsubUs
        | Insn::Havg => {
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            hpar2(b, r1, r2, ops[2], |b, x, y| {
                match insn {
                    // 剰余演算（sat=3）。レーンの 16 ビット和は
                    // hpar2 側で切り詰める。
                    Insn::Hadd => b.add(x, y),
                    // ,ss は両オペランド符号ありで飽和。
                    Insn::HaddSs => {
                        let xs = sext16(b, x);
                        let ys = sext16(b, y);
                        let s = b.add(xs, ys);
                        sat_s16(b, s)
                    }
                    // ,us は r1 が符号なし・r2 が符号ありで、
                    // 結果を符号なしに飽和。
                    Insn::HaddUs => {
                        let ys = sext16(b, y);
                        let s = b.add(x, ys);
                        sat_u16(b, s)
                    }
                    Insn::Hsub => b.sub(x, y),
                    Insn::HsubSs => {
                        let xs = sext16(b, x);
                        let ys = sext16(b, y);
                        let s = b.sub(xs, ys);
                        sat_s16(b, s)
                    }
                    Insn::HsubUs => {
                        let ys = sext16(b, y);
                        let s = b.sub(x, ys);
                        sat_u16(b, s)
                    }
                    _ => {
                        // havg：17 ビット和の桁上がりを結果の
                        // 最上位へ回して 1 右シフトする。端数は
                        // 非バイアス丸めで奇数側へ寄せる
                        // （new_lsb = sum{14}|sum{15} で、
                        // (sum>>1)|(sum&1) と同値）。
                        // Ref: SPEC-PARISC-20 §7-59 HAVG
                        // Operation.
                        let s = b.add(x, y);
                        let q = shr_n(b, s, 1);
                        let lsb = and_n(b, s, 1);
                        b.or(q, lsb)
                    }
                }
            });
        }
        Insn::Hshladd | Insn::Hshradd => {
            // GR[r1]（ops[1]）を sa=1..3（ops[2]。wne(sh,0) で
            // 0 は排除済み）シフトして GR[r2]（ops[0]）を足す。
            // hshladd は lshift で、符号飽和はシフト段でも判定
            // する（Table 6-3: シフトアウトしたビットがシフト後の
            // 最上位と異なれば、被演算子の最上位ビットの向きへ
            // 飽和 — i64 領域の sext16(r1)<<sa が i16 に収まら
            // ないのと同値で、方向は s の符号＝r1 の符号）。
            // hshradd は符号つき右シフトなのでシフト段の結果は
            // 常に i16 に収まり、加算側の飽和だけを見る。
            // Ref: SPEC-PARISC-20 §7-61, §7-63.
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let sa = ops[2];
            hpar2(b, r1, r2, ops[3], |b, x, y| {
                let xs = sext16(b, x);
                let ys = sext16(b, y);
                if insn == Insn::Hshladd {
                    let s = shl_n(b, xs, sa);
                    // s が i16 に収まるなら加算の飽和へ。
                    let s16 = sext16(b, s);
                    let ok = b.cmp(Cmp::Eq, s, s16);
                    let sum = b.add(s, ys);
                    let sat_sum = sat_s16(b, sum);
                    let sat_shl = sat_s16(b, s);
                    b.select::<W64>(ok, sat_sum, sat_shl)
                } else {
                    let s = sra_n(b, xs, sa);
                    let sum = b.add(s, ys);
                    sat_s16(b, sum)
                }
            });
        }
        Insn::Hshl => {
            // ops = [r, i, t]（r は fb 桁）。各半語を sa=0..15
            // 左シフトし、境界を越えるビットは捨てる。
            // Ref: SPEC-PARISC-20 §7-60.
            let r = Gr(ops[0] as u8).get(b);
            let sa = ops[1];
            hpar1(b, r, ops[2], |b, x| shl_n(b, x, sa));
        }
        Insn::HshrS | Insn::HshrU => {
            // ops = [r, i, t]（r は fa 桁で hshl と桁が違う）。
            // ,u は論理シフト、,s は半語の符号による算術シフト。
            // Ref: SPEC-PARISC-20 §7-62.
            let r = Gr(ops[0] as u8).get(b);
            let sa = ops[1];
            hpar1(b, r, ops[2], |b, x| {
                if insn == Insn::HshrU {
                    shr_n(b, x, sa)
                } else {
                    let xs = sext16(b, x);
                    sra_n(b, xs, sa)
                }
            });
        }
        Insn::MixhL | Insn::MixhR | Insn::MixwL | Insn::MixwR => {
            // 入力は r1=ops[1]（fb）、r2=ops[0]（fa）。`,l` は
            // 各入力ワードの左半語を、`,r` は右半語を交互に
            // 並べる（MIXH,L は r1h0|r2h0|r1h2|r2h2）。
            // MIXW は語単位で同じ選択をする（§6-5 の再配置命令
            // の記述「a word from the first operand is merged
            // with a word from the second」）。
            // Ref: SPEC-PARISC-20 §6-5, §7-94/§7-95 Operation.
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let v = match insn {
                Insn::MixhL => {
                    let a = and_n(b, r1, 0xffff_0000_ffff_0000);
                    let c = shr_n(b, r2, 16);
                    let c = and_n(b, c, 0x0000_ffff_0000_ffff);
                    b.or(a, c)
                }
                Insn::MixhR => {
                    let a = shl_n(b, r1, 16);
                    let a = and_n(b, a, 0xffff_0000_ffff_0000);
                    let c = and_n(b, r2, 0x0000_ffff_0000_ffff);
                    b.or(a, c)
                }
                Insn::MixwL => {
                    let a = and_n(b, r1, 0xffff_ffff_0000_0000);
                    let c = shr_n(b, r2, 32);
                    b.or(a, c)
                }
                _ => {
                    let a = shl_n(b, r1, 32);
                    let c = and_n(b, r2, 0xffff_ffff);
                    b.or(a, c)
                }
            };
            Gr(ops[2] as u8).set(b, v);
        }
        Insn::Permh => {
            // ops = [r1(fa), r2(fb), c0, c1, c2, c3, t]。
            // 4 桁の完語 c0..c3 が結果の各半語（左から順）に置く
            // ソース半語の番号（0 が最上位）。spec の形式は
            // `PERMH,c r,t` でソースは 1 個で、語の fa/fb 両桁に
            // 同じ r が入る（付録C Figure C-9 の `3E r r`）。
            // 両桁が一致しない符号化は spec が黙っているので、
            // 本モデルは fa 桁（ops[0]）をソースに取る決定的扱い。
            // Ref: SPEC-PARISC-20 §7-108/§7-109, 付録C Figure C-9.
            let r = Gr(ops[0] as u8).get(b);
            let mut acc = k(b, 0);
            for (i, c) in [ops[2], ops[3], ops[4], ops[5]].into_iter().enumerate() {
                let src = shr_n(b, r, 48 - 16 * c);
                let src = and_n(b, src, 0xffff);
                let dst = shl_n(b, src, 48 - 16 * i as u64);
                acc = b.or(acc, dst);
            }
            Gr(ops[6] as u8).set(b, acc);
        }
        _ => unreachable!(),
    }
    Ok(())
}
