// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の文字列反復命令（MVCL/CLCL/MVST/CLST）と SS 形式命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W64};

use super::state::*;

// ======================== MVCL/CLCL 系 ========================

/// MVCL: 1 ステップに CHUNK バイトまで進め、未完は jump(pc) で再実行。
/// r1/r1+1 = 宛先アドレス/長さ、r2/r2+1 = 元アドレス/長さ（上位バイトが
/// 埋めバイト）。
pub(super) fn mvcl<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let (r, x) = (rr1(w), rr2(w));
    if r & 1 != 0 || x & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let __h129 = g(b, x + 1);
    let __h130 = k(b, 56);

    let __h128 = b.shr_l::<W64>(__h129, __h130);
    let __h131 = k(b, 0xff);

    let pad = b.and(__h128, __h131);
    let __h132 = g(b, x + 1);
    let __h133 = k(b, 0x00ff_ffff_ffff_ffff);

    let slen = b.and(__h132, __h133);
    let __h134 = g(b, r);
    let __h135 = g(b, r + 1);
    let __h136 = g(b, x);

    mvcl_body(b, r, x, __h134, __h135, __h136, slen, pad, pc)
}

/// MVCLE（RS 形式）: 元ペアが r3、埋めバイトは d2(b2) のメモリ内容。
pub(super) fn mvcle<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let (r, s, b2, d) = (r1(w), f3(w), b2f(w), d2(w));
    if r & 1 != 0 || s & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let paddr = ea(b, 0, b2, d as i64);
    let __h137 = b.load::<W8>(paddr, RD)?;

    let pad = b.zext::<W8, W64>(__h137);
    let __h138 = g(b, r);
    let __h139 = g(b, r + 1);
    let __h140 = g(b, s);
    let __h141 = g(b, s + 1);

    mvcl_body(b, r, s, __h138, __h139, __h140, __h141, pad, pc)
}

#[allow(clippy::too_many_arguments)]
fn mvcl_body<B: Backend>(
    b: &mut B,
    r: u8,
    s: u8,
    mut dst: B::V<W64>,
    mut dlen: B::V<W64>,
    mut src: B::V<W64>,
    mut slen: B::V<W64>,
    pad: B::V<W64>,
    pc: u64,
) -> Flow<B> {
    let __h142 = b.cmp(Cmp::LtU, dlen, slen);

    // 破壊的重複チェック（dst が (src, src+len) に入る場合は CC3）。
    let span = b.select(__h142, dlen, slen);
    {
        let gt = b.cmp(Cmp::GtU, dst, src);
        let end = b.add(src, span);
        let lt = b.cmp(Cmp::LtU, dst, end);
        let __h143 = k(b, 0);

        let nz = b.cmp(Cmp::Ne, span, __h143);
        let __h144 = band(b, gt, lt);

        let ov = band(b, __h144, nz);
        let mut skip = false;
        b.if_then_else(
            ov,
            |bb| {
                skip = true;
                let __h145 = bb.konst::<W64>(3);

                bb.set(cc_ref(), __h145);
                Ok(())
            },
            |_| Ok(()),
        )?;
        if skip {
            return Ok(());
        }
    }
    let __h146 = k(b, CHUNK);

    // 最終ステップの CC は処理前の len 関係から決める。
    let last = b.cmp(Cmp::LeU, dlen, __h146);
    let ccv = {
        let eq = b.cmp(Cmp::Eq, dlen, slen);
        let lt = b.cmp(Cmp::LtU, dlen, slen);
        let __h147 = k(b, 0);
        let __h149 = k(b, 2);
        let __h150 = k(b, 1);

        let __h148 = b.select(lt, __h149, __h150);

        b.select(eq, __h147, __h148)
    };
    for _ in 0..CHUNK {
        let __h151 = k(b, 0);

        let active = b.cmp(Cmp::Ne, dlen, __h151);
        b.if_then_else(
            active,
            |bb| {
                let __h152 = bb.konst::<W64>(0);

                let has_src = bb.cmp(Cmp::Ne, slen, __h152);
                // 元が尽きたら読み先を dst に向ける（常に写像済み）。値は
                // 使わず pad を選ぶので、0 番地読みのフォルトを避ける。
                let raddr = bb.select(has_src, src, dst);
                let __h153 = bb.load::<W8>(raddr, RD)?;

                let sb = bb.zext::<W8, W64>(__h153);
                let byte = bb.select(has_src, sb, pad);
                let __h154 = bb.trunc::<W64, W8>(byte);

                bb.store::<W8>(dst, __h154, WR)?;
                let __h155 = bb.konst::<W64>(1);

                dst = bb.add(dst, __h155);
                let __h156 = bb.konst::<W64>(1);

                dlen = bb.sub(dlen, __h156);
                let __h157 = bb.konst::<W64>(1);
                let __h158 = bb.konst::<W64>(0);

                let adv = bb.select(has_src, __h157, __h158);
                src = bb.add(src, adv);
                slen = bb.sub(slen, adv);
                Ok(())
            },
            |_| Ok(()),
        )?;
    }
    set_g(b, r, dst);
    set_g(b, r + 1, dlen);
    set_g(b, s, src);
    let __h159 = g(b, s + 1);
    let __h160 = k(b, 0xff00_0000_0000_0000);

    let kp = b.and(__h159, __h160);
    let __h161 = b.or(kp, slen);

    set_g(b, s + 1, __h161);
    b.if_then_else(
        last,
        |bb| {
            bb.set(cc_ref(), ccv);
            Ok(())
        },
        |bb| {
            let __h162 = bb.konst::<W64>(pc);

            bb.jump(__h162);
            Ok(())
        },
    )
}

/// CLCL: メモリ比較。短い側は埋めバイトで延長して比較する。
pub(super) fn clcl<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let (r, x) = (rr1(w), rr2(w));
    if r & 1 != 0 || x & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let __h164 = g(b, x + 1);
    let __h165 = k(b, 56);

    let __h163 = b.shr_l::<W64>(__h164, __h165);
    let __h166 = k(b, 0xff);

    let pad = b.and(__h163, __h166);
    let __h167 = g(b, x + 1);
    let __h168 = k(b, 0x00ff_ffff_ffff_ffff);

    let blen = b.and(__h167, __h168);
    let __h169 = g(b, r);
    let __h170 = g(b, r + 1);
    let __h171 = g(b, x);

    clcl_body(b, r, x, __h169, __h170, __h171, blen, pad, pc)
}

pub(super) fn clcle<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let (r, s, b2, d) = (r1(w), f3(w), b2f(w), d2(w));
    if r & 1 != 0 || s & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let paddr = ea(b, 0, b2, d as i64);
    let __h172 = b.load::<W8>(paddr, RD)?;

    let pad = b.zext::<W8, W64>(__h172);
    let __h173 = g(b, r);
    let __h174 = g(b, r + 1);
    let __h175 = g(b, s);
    let __h176 = g(b, s + 1);

    clcl_body(b, r, s, __h173, __h174, __h175, __h176, pad, pc)
}

#[allow(clippy::too_many_arguments)]
fn clcl_body<B: Backend>(
    b: &mut B,
    r: u8,
    s: u8,
    mut a: B::V<W64>,
    mut alen: B::V<W64>,
    mut x: B::V<W64>,
    mut blen: B::V<W64>,
    pad: B::V<W64>,
    pc: u64,
) -> Flow<B> {
    let mut hit = false;
    let mut done = false;
    for _ in 0..CHUNK {
        if hit {
            break;
        }
        let rem = b.or(alen, blen);
        let __h177 = k(b, 0);

        let active = b.cmp(Cmp::Ne, rem, __h177);
        b.if_then_else(
            active,
            |bb| {
                let __h179 = bb.konst::<W64>(0);
                let __h178 = bb.cmp(Cmp::Ne, alen, __h179);
                let __h181 = bb.load::<W8>(a, RD)?;
                let __h180 = bb.zext::<W8, W64>(__h181);

                let ab = bb.select(__h178, __h180, pad);
                let __h183 = bb.konst::<W64>(0);
                let __h182 = bb.cmp(Cmp::Ne, blen, __h183);
                let __h185 = bb.load::<W8>(x, RD)?;
                let __h184 = bb.zext::<W8, W64>(__h185);

                let cb = bb.select(__h182, __h184, pad);
                let ne = bb.cmp(Cmp::Ne, ab, cb);
                bb.if_then_else(
                    ne,
                    |b2| {
                        hit = true;
                        let lt = b2.cmp(Cmp::LtU, ab, cb);
                        let __h187 = b2.konst::<W64>(1);
                        let __h188 = b2.konst::<W64>(2);

                        let __h186 = b2.select(lt, __h187, __h188);

                        b2.set(cc_ref(), __h186);
                        Ok(())
                    },
                    |b2| {
                        let __h190 = b2.konst::<W64>(0);
                        let __h189 = b2.cmp(Cmp::Ne, alen, __h190);
                        let __h191 = b2.konst::<W64>(1);
                        let __h192 = b2.konst::<W64>(0);

                        let ad = b2.select(__h189, __h191, __h192);
                        let __h194 = b2.konst::<W64>(0);
                        let __h193 = b2.cmp(Cmp::Ne, blen, __h194);
                        let __h195 = b2.konst::<W64>(1);
                        let __h196 = b2.konst::<W64>(0);

                        let bd = b2.select(__h193, __h195, __h196);
                        a = b2.add(a, ad);
                        alen = b2.sub(alen, ad);
                        x = b2.add(x, bd);
                        blen = b2.sub(blen, bd);
                        Ok(())
                    },
                )?;
                Ok(())
            },
            |_| {
                done = true;
                Ok(())
            },
        )?;
        if hit || done {
            break;
        }
    }
    set_g(b, r, a);
    set_g(b, r + 1, alen);
    set_g(b, s, x);
    let __h197 = g(b, s + 1);
    let __h198 = k(b, 0xff00_0000_0000_0000);

    let kp = b.and(__h197, __h198);
    let __h199 = b.or(kp, blen);

    set_g(b, s + 1, __h199);
    if hit {
        return Ok(());
    }
    // 全バイト一致なら CC0 で終了、まだ残るなら再実行。
    let rem = b.or(alen, blen);
    let __h200 = k(b, 0);

    let fin = b.cmp(Cmp::Eq, rem, __h200);
    b.if_then_else(
        fin,
        |bb| {
            let __h201 = bb.konst::<W64>(0);

            bb.set(cc_ref(), __h201);
            Ok(())
        },
        |bb| {
            let __h202 = bb.konst::<W64>(pc);

            bb.jump(__h202);
            Ok(())
        },
    )
}

// ======================== SS 形式 ========================

/// SS 形式（l8 + b1d1 + b2d2）。`w` は 48 ビット。
pub fn ss<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, _pc: u64) -> Flow<B> {
    use crate::Insn::*;
    // SS の長さフィールドは byte 1（l-1 なので 0 でも 1 バイト処理）。
    let l = (w >> 32) & 0xff;
    let a1 = ea(b, 0, b1_48(w), d1_48(w) as i64);
    let a2 = ea(b, 0, b2_48(w), d2_48(w) as i64);
    match insn {
        Mvc | Mvn | Mvz | Nc | Oc | Xc => {
            for i in 0..=l {
                let off = k(b, i);
                let __h371 = b.add(a2, off);

                let s = b.load::<W8>(__h371, RD)?;
                let d_addr = b.add(a1, off);
                let v = match insn {
                    Mvc | Mvn | Mvz => {
                        if insn == Mvn {
                            // MVN は数字部（下位ニブル）のみ運ぶ。
                            let d = b.zext::<W8, W64>(s);
                            let __h372 = b.load::<W8>(d_addr, RD)?;

                            let cur = b.zext::<W8, W64>(__h372);
                            let __h374 = k(b, 0xf0);
                            let __h373 = b.and(cur, __h374);
                            let __h376 = k(b, 0x0f);
                            let __h375 = b.and(d, __h376);

                            b.or(__h373, __h375)
                        } else if insn == Mvz {
                            let d = b.zext::<W8, W64>(s);
                            let __h377 = b.load::<W8>(d_addr, RD)?;

                            let cur = b.zext::<W8, W64>(__h377);
                            let __h379 = k(b, 0x0f);
                            let __h378 = b.and(cur, __h379);
                            let __h381 = k(b, 0xf0);
                            let __h380 = b.and(d, __h381);

                            b.or(__h378, __h380)
                        } else {
                            b.zext::<W8, W64>(s)
                        }
                    }
                    Nc => {
                        let __h382 = b.load::<W8>(d_addr, RD)?;

                        let dv = b.zext::<W8, W64>(__h382);
                        let __h383 = b.zext::<W8, W64>(s);

                        b.and(dv, __h383)
                    }
                    Oc => {
                        let __h384 = b.load::<W8>(d_addr, RD)?;

                        let dv = b.zext::<W8, W64>(__h384);
                        let __h385 = b.zext::<W8, W64>(s);

                        b.or(dv, __h385)
                    }
                    _ => {
                        let __h386 = b.load::<W8>(d_addr, RD)?;

                        let dv = b.zext::<W8, W64>(__h386);
                        let __h387 = b.zext::<W8, W64>(s);

                        b.xor(dv, __h387)
                    }
                };
                let __h388 = b.trunc::<W64, W8>(v);

                b.store::<W8>(d_addr, __h388, WR)?;
            }
            // NC/OC/XC は結果が全部ゼロかで CC。バイトを OR 畳み込みで検査する。
            if matches!(insn, Nc | Oc | Xc) {
                let mut acc = k(b, 0);
                for i in 0..=l {
                    let __h391 = k(b, i);
                    let __h390 = b.add(a1, __h391);
                    let __h389 = b.load::<W8>(__h390, RD)?;

                    let v = b.zext::<W8, W64>(__h389);
                    acc = b.or(acc, v);
                }
                let __h392 = k(b, 0);

                let is0 = b.cmp(Cmp::Eq, acc, __h392);
                let __h394 = k(b, 0);
                let __h395 = k(b, 1);

                let __h393 = b.select(is0, __h394, __h395);

                b.set(cc_ref(), __h393);
            }
            Ok(())
        }
        Clc => {
            for i in 0..=l {
                let off = k(b, i);
                let __h397 = b.add(a2, off);
                let __h396 = b.load::<W8>(__h397, RD)?;

                let s = b.zext::<W8, W64>(__h396);
                let __h399 = b.add(a1, off);
                let __h398 = b.load::<W8>(__h399, RD)?;

                let d = b.zext::<W8, W64>(__h398);
                let ne = b.cmp(Cmp::Ne, d, s);
                let mut hit = false;
                b.if_then_else(
                    ne,
                    |bb| {
                        hit = true;
                        let lt = bb.cmp(Cmp::LtU, d, s);
                        let __h401 = bb.konst::<W64>(1);
                        let __h402 = bb.konst::<W64>(2);

                        let __h400 = bb.select(lt, __h401, __h402);

                        bb.set(cc_ref(), __h400);
                        Ok(())
                    },
                    |_| Ok(()),
                )?;
                if hit {
                    return Ok(());
                }
            }
            set_cc(b, 0);
            Ok(())
        }
        Tr => {
            // TR: l+1 バイトを a2 の 256 バイト表で写像する。
            for i in 0..=l {
                let off = k(b, i);
                let __h404 = b.add(a1, off);
                let __h403 = b.load::<W8>(__h404, RD)?;

                let idx = b.zext::<W8, W64>(__h403);
                let __h405 = b.add(a2, idx);

                let tv = b.load::<W8>(__h405, RD)?;
                let __h406 = b.add(a1, off);

                b.store::<W8>(__h406, tv, WR)?;
            }
            Ok(())
        }
        Trt | Ed | Edmk => unimp(b, w >> 40), // 変換・編集は範囲外。
        // 10 進演算（SRP/MVO/PACK/UNPK/ZAP/CP/AP/SP/MP/DP）は範囲外（GAP）。
        _ => unimp(b, w >> 40),
    }
}

// ======================== MVST/CLST ========================

/// MVST（B255）: GR0 下位バイトの終端文字までバイトコピー。
/// r1=宛先、r2=元。
/// PoP: 終端文字を移し終えたら CC1、R1 には第 1 オペランド側の
/// 終端文字のアドレス（格納した NUL の位置）を、R2 は不変のまま
/// 残す。CPU 規定バイト数を移しただけなら CC3、R1/R2 は次に処理
/// するバイトを指す。
// Ref: SPEC-S390-ZARCH-POP — MOVE STRING。
pub(super) fn mvst<B: Backend>(b: &mut B, r: u8, x: u8, pc: u64) -> Flow<B> {
    let mut dst = g(b, r);
    let mut src = g(b, x);
    let r0 = g(b, 0);
    let end = b.trunc::<W64, W8>(r0);
    let mut hit = false;
    for _ in 0..CHUNK {
        if hit {
            break;
        }
        let byte = b.load::<W8>(src, RD)?;
        let is_end = b.cmp(Cmp::Eq, byte, end);
        b.store::<W8>(dst, byte, WR)?;
        b.if_then_else(
            is_end,
            |bb| {
                hit = true;
                let __h408 = bb.konst::<W64>(1);

                bb.set(cc_ref(), __h408);
                Ok(())
            },
            |_| Ok(()),
        )?;
        if hit {
            // PoP: R1 は格納した終端文字の位置を指す（dst は進めない）。
            // R2 は不変なので書き戻さない。
            break;
        }
        let __h409 = k(b, 1);

        dst = b.add(dst, __h409);
        let __h410 = k(b, 1);

        src = b.add(src, __h410);
    }
    set_g(b, r, dst);
    if !hit {
        set_g(b, x, src);
        // チャンク分だけ処理した: CC3 にして命令先頭から継続。
        let __h411 = k(b, 3);
        b.set(cc_ref(), __h411);
        let __h412 = k(b, pc);
        b.jump(__h412);
    }
    Ok(())
}

/// CLST（B25D）: NUL までバイト比較。不一致で CC1/2、一致で CC0。
/// r1/r2 は最終比較位置に更新される。
pub(super) fn clst<B: Backend>(b: &mut B, r: u8, x: u8, pc: u64) -> Flow<B> {
    let mut a = g(b, r);
    let mut c = g(b, x);
    let mut done = false;
    for _ in 0..CHUNK {
        if done {
            break;
        }
        let __h412 = b.load::<W8>(a, RD)?;

        let ab = b.zext::<W8, W64>(__h412);
        let __h413 = b.load::<W8>(c, RD)?;

        let cb = b.zext::<W8, W64>(__h413);
        let ne = b.cmp(Cmp::Ne, ab, cb);
        // ネストしたクロージャでの多重借用を避けるため、ゼロ一致の判定は
        // 別変数 `donez` に書く。
        let mut donez = false;
        b.if_then_else(
            ne,
            |bb| {
                done = true;
                let lt = bb.cmp(Cmp::LtU, ab, cb);
                let __h415 = bb.konst::<W64>(1);
                let __h416 = bb.konst::<W64>(2);

                let __h414 = bb.select(lt, __h415, __h416);

                bb.set(cc_ref(), __h414);
                Ok(())
            },
            |bb| {
                let __h417 = bb.konst::<W64>(0);

                let both0 = bb.cmp(Cmp::Eq, ab, __h417);
                bb.if_then_else(
                    both0,
                    |b2| {
                        donez = true;
                        let __h418 = b2.konst::<W64>(0);

                        b2.set(cc_ref(), __h418);
                        Ok(())
                    },
                    |_| Ok(()),
                )?;
                Ok(())
            },
        )?;
        done = done || donez;
        if done {
            break;
        }
        let __h419 = k(b, 1);

        a = b.add(a, __h419);
        let __h420 = k(b, 1);

        c = b.add(c, __h420);
    }
    set_g(b, r, a);
    set_g(b, x, c);
    if !done {
        let __h421 = k(b, pc);

        b.jump(__h421);
    }
    Ok(())
}
