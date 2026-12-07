// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の 6 バイト拡張形式（0xE3/0xEB/0xEC/0xE5）命令の意味論である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W8, W16, W32, W64};

use super::rx_rs_si::bx_body;
use super::state::*;
use super::sys_rre::{bswap, div_step, dsg_body};

// ======================== E3/EB/EC/ED/E5 ========================

/// RXY 形式（0xE3）。func が下位バイト。
pub fn e3<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = func(w);
    let r = r1_48(w);
    let x2 = f3_48(w);
    let b2 = ((w >> 28) & 0xf) as u8;
    let a = ea(b, x2, b2, disp20(w));
    match f {
        // ロード。
        0x04 | 0x14 | 0x15 | 0x77 | 0x76 | 0x16 | 0x17 | 0x90 | 0x91 | 0x94 | 0x95 | 0x58
        | 0x78 | 0x1e | 0x1f | 0x0f | 0x02 | 0x12 | 0x06 | 0x26 => {
            let (bytes, sign, g64) = match f {
                0x04 => (8, false, true),  // LG
                0x14 => (4, true, true),   // LGF
                0x15 => (2, true, true),   // LGH
                0x77 => (1, true, true),   // LGB
                0x76 => (1, true, false),  // LB
                0x16 => (4, false, true),  // LLGF
                0x17 => (4, false, true),  // LLGT
                0x90 => (1, false, true),  // LLGC
                0x91 => (2, false, true),  // LLGH
                0x94 => (1, false, false), // LLC
                0x95 => (2, false, false), // LLH
                0x58 => (4, false, false), // LY
                0x78 => (2, true, false),  // LHY
                0x1e => (4, false, false), // LRV
                0x1f => (2, false, false), // LRVH
                0x0f => (8, false, true),  // LRVG
                0x02 => (8, false, true),  // LTG
                0x12 => (4, false, false), // LT
                0x06 => (4, false, false), // CVBY
                _ => (8, false, true),     // CVDY は別扱い
            };
            match f {
                0x1e => {
                    let __h596 = b.load::<W32>(a, RD)?;

                    let v = b.zext::<W32, W64>(__h596);
                    let __h597 = bswap(b, v, 4);

                    // LRV は下位 32 ビットのみ書き戻す。
                    let v32 = b.trunc::<W64, W32>(__h597);
                    set_g32(b, r, v32);
                    return Ok(());
                }
                0x1f => {
                    let __h598 = b.load::<W16>(a, RD)?;

                    let v = b.zext::<W16, W64>(__h598);
                    let __h599 = bswap(b, v, 2);

                    // LRVH も下位 32 ビットのみ書き戻す。
                    let v32 = b.trunc::<W64, W32>(__h599);
                    set_g32(b, r, v32);
                    return Ok(());
                }
                0x0f => {
                    let v = b.load::<W64>(a, RD)?;
                    let __h600 = bswap(b, v, 8);

                    set_g(b, r, __h600);
                    return Ok(());
                }
                0x06 | 0x0e | 0x26 | 0x2e => {
                    // CVB/CVD の Y 形式は 10 進変換で範囲外。
                    return unimp(b, 0xe300 + u64::from(f));
                }
                _ => {}
            }
            let v = ldx(b, a, bytes, sign)?;
            let v = if f == 0x17 {
                let __h601 = k(b, 0x7fff_ffff);

                b.and(v, __h601)
            } else {
                v
            };
            if g64 {
                set_g(b, r, v);
            } else {
                let __h602 = b.trunc::<W64, W32>(v);

                set_g32(b, r, __h602);
            }
            if f == 0x02 {
                cc_test(b, v);
            } else if f == 0x12 {
                // LT: CC は 32 ビット結果の符号から判定する（格納値は
                // ゼロ拡張だが、CC 判定では符号拡張した値を見る）。
                let v32 = b.trunc::<W64, W32>(v);
                let s = b.sext::<W32, W64>(v32);
                cc_test(b, s);
            }
            Ok(())
        }
        // ストア。
        0x24 | 0x50 | 0x70 | 0x72 | 0x2f | 0x3e | 0x3f => {
            let bytes = match f {
                0x24 => 8, // STG
                0x50 => 4, // STY
                0x70 => 2, // STHY
                0x72 => 1, // STCY
                0x2f => 8, // STRVG
                0x3e => 4, // STRV
                _ => 2,    // STRVH
            };
            let v = g(b, r);
            match f {
                0x2f => {
                    let __h603 = bswap(b, v, 8);

                    b.store::<W64>(a, __h603, WR)?;
                }
                0x3e => {
                    let __h605 = bswap(b, v, 4);
                    let __h604 = b.trunc::<W64, W32>(__h605);

                    b.store::<W32>(a, __h604, WR)?;
                }
                0x3f => {
                    let __h607 = bswap(b, v, 2);
                    let __h606 = b.trunc::<W64, W16>(__h607);

                    b.store::<W16>(a, __h606, WR)?;
                }
                _ => {
                    store_r(b, r, a, bytes)?;
                    return Ok(());
                }
            }
            Ok(())
        }
        0x73 => {
            let __h608 = b.load::<W8>(a, RD)?;

            // ICY: ビット 56–63（最下位バイト）だけを更新する。
            let byte = b.zext::<W8, W64>(__h608);
            let old = g(b, r);
            let __hk = k(b, 0xffff_ffff_ffff_ff00);
            let hi = b.and(old, __hk);
            let v = b.or(hi, byte);
            set_g(b, r, v);
            Ok(())
        }
        0x71 => {
            // LAY。
            set_g(b, r, a);
            Ok(())
        }
        // 算術。
        0x08 | 0x09 | 0x0a | 0x0b | 0x18 | 0x19 | 0x1a | 0x1b => {
            // 0x18-0x1b（AGF/SGF/ALGF/SLGF）は 64 ビット宛先からみた
            // 32 ビット被演算数。符号ありは符号拡張、論理はゼロ拡張。
            let m = match f {
                0x08..=0x0b => b.load::<W64>(a, RD)?,
                0x1a | 0x1b => {
                    let __h610 = b.load::<W32>(a, RD)?;
                    b.zext::<W32, W64>(__h610)
                }
                _ => {
                    let __h610 = b.load::<W32>(a, RD)?;
                    b.sext::<W32, W64>(__h610)
                }
            };
            let sub = matches!(f, 0x09 | 0x0b | 0x19 | 0x1b);
            let logical = matches!(f, 0x0a | 0x0b | 0x1a | 0x1b);
            if logical {
                arith64l(b, r, m, sub)
            } else {
                arith64(b, r, m, sub)
            }
        }
        0x0c | 0x1c => {
            // MSG/MSGF。
            let m = if f == 0x0c {
                b.load::<W64>(a, RD)?
            } else {
                let __h611 = b.load::<W32>(a, RD)?;

                b.sext::<W32, W64>(__h611)
            };
            let v = g(b, r);
            let __h612 = b.mul::<W64>(v, m);

            set_g(b, r, __h612);
            Ok(())
        }
        0x0d => {
            // DSG。
            let m = b.load::<W64>(a, RD)?;
            dsg_body(b, r, m)
        }
        0x1d => {
            // DSGF。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let __h613 = b.load::<W32>(a, RD)?;

            let m = b.sext::<W32, W64>(__h613);
            let dvd = g(b, r + 1);
            div_step(b, r, dvd, m, false)
        }
        0x86 => {
            // MLG: 64×64 → 128。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let m = b.load::<W64>(a, RD)?;
            let __h614 = g(b, r + 1);

            let hi = b.mulhu::<W64>(__h614, m);
            let __h615 = g(b, r + 1);

            let lo = b.mul::<W64>(__h615, m);
            set_g(b, r, hi);
            set_g(b, r + 1, lo);
            Ok(())
        }
        0x96 => {
            // ML: 32×32 → 64 ペア。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let __h616 = b.load::<W32>(a, RD)?;

            let m = b.zext::<W32, W64>(__h616);
            let __h618 = g(b, r + 1);
            let __h617 = b.trunc::<W64, W32>(__h618);

            let v = b.zext::<W32, W64>(__h617);
            let p = b.mul::<W64>(v, m);
            // 積はペアの下位 32 ビットずつに置く（上位 32 ビットは保持）。
            let __h621 = k(b, 32);
            let __h620 = b.shr_l::<W64>(p, __h621);
            let __h619 = b.trunc::<W64, W32>(__h620);
            let lo = b.trunc::<W64, W32>(p);
            set_g32(b, r, __h619);
            set_g32(b, r + 1, lo);
            Ok(())
        }
        0x87 => {
            // DLG: 128/64。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let m = b.load::<W64>(a, RD)?;
            let (hi, lo) = (g(b, r), g(b, r + 1));
            dl128(b, r, hi, lo, m)
        }
        0x97 => {
            // DL: ペア 64/32。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let __h622 = b.load::<W32>(a, RD)?;

            let m = b.zext::<W32, W64>(__h622);
            let __h626 = g(b, r);
            let __h625 = b.trunc::<W64, W32>(__h626);
            let __h624 = b.zext::<W32, W64>(__h625);
            let __h627 = k(b, 32);

            let __h623 = b.shl::<W64>(__h624, __h627);
            let __h630 = g(b, r + 1);
            let __h629 = b.trunc::<W64, W32>(__h630);
            let __h628 = b.zext::<W32, W64>(__h629);

            let dvd = b.or(__h623, __h628);
            div_step(b, r, dvd, m, true)
        }
        // 比較。
        0x20 => {
            let m = b.load::<W64>(a, RD)?;
            cmp64(b, r, m, true)
        }
        0x21 => {
            let m = b.load::<W64>(a, RD)?;
            cmp64(b, r, m, false)
        }
        0x30 => {
            let __h631 = b.load::<W32>(a, RD)?;

            let m = b.sext::<W32, W64>(__h631);
            cmp64(b, r, m, true)
        }
        0x31 => {
            let __h632 = b.load::<W32>(a, RD)?;

            let m = b.zext::<W32, W64>(__h632);
            cmp64(b, r, m, false)
        }
        // 論理 Y 形式。
        0x54..=0x57 => {
            let m = b.load::<W64>(a, RD)?;
            match f {
                0x55 => {
                    // CLY。
                    let m32 = b.trunc::<W64, W32>(m);
                    cmp32(b, r, m32, false)
                }
                _ => {
                    let op = match f {
                        0x54 => 0,
                        0x56 => 1,
                        _ => 2,
                    };
                    let __h633 = b.trunc::<W64, W32>(m);

                    log32(b, r, __h633, op)
                }
            }
        }
        0x80..=0x82 => {
            let m = b.load::<W64>(a, RD)?;
            let op = f - 0x80;
            log64(b, r, m, op)
        }
        0x98 | 0x99 => {
            // ALG/SLG: 64 ビット論理加減算（メモリ 8 バイト）。
            let m = b.load::<W64>(a, RD)?;
            arith64l(b, r, m, f == 0x99)
        }
        0x88 | 0x89 => {
            // ALCG/SLBG: 論理加減算＋キャリー/ボロー伝搬。
            // 直前 CC の bit1 が carry/borrow を運ぶ（cc>=2 で有り）。
            let m = b.load::<W64>(a, RD)?;
            let cc = b.get(cc_ref());
            let __hc = k(b, 2);
            let cin = b.cmp(Cmp::GeU, cc, __hc);
            let a0 = g(b, r);
            let m2 = if f == 0x88 { m } else { b.not(m) };
            let (v, c, _o) = b.add_with_carry(a0, m2, cin);
            set_g(b, r, v);
            cc_logical(b, v, c);
            Ok(())
        }
        0x46 => {
            let __h634 = g(b, r);
            let __h635 = k(b, 1);

            // BCTG。
            let v = b.sub(__h634, __h635);
            set_g(b, r, v);
            let __h636 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, v, __h636);
            b.if_then_else(
                nz,
                |bb| {
                    bb.jump(a);
                    Ok(())
                },
                |_| Ok(()),
            )
        }
        0x8e | 0x8f => {
            // STPQ/LPQ（ペア）。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            if f == 0x8f {
                let hi = b.load::<W64>(a, RD)?;
                let __h638 = k(b, 8);
                let __h637 = b.add(a, __h638);

                let lo = b.load::<W64>(__h637, RD)?;
                set_g(b, r, hi);
                set_g(b, r + 1, lo);
            } else {
                let __h639 = g(b, r);

                b.store::<W64>(a, __h639, WR)?;
                let __h641 = k(b, 8);
                let __h640 = b.add(a, __h641);
                let __h642 = g(b, r + 1);

                b.store::<W64>(__h640, __h642, WR)?;
            }
            Ok(())
        }
        _ => unimp(b, 0xe300 + u64::from(f)),
    }
}

/// 128/64 の符号なし除算（DLG/DLGR）。hi,lo が 128 ビット被除数。
fn dl128<B: Backend>(b: &mut B, r: u8, hi: B::V<W64>, lo: B::V<W64>, dvs: B::V<W64>) -> Flow<B> {
    let __h643 = k(b, 0);

    let dz = b.cmp(Cmp::Eq, dvs, __h643);
    b.if_then_else(
        dz,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::DivZero,
                code: 0xe387,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |bb| {
            // 1 ビットずつの復元除算（64 回）。
            let mut rem = lo;
            let mut hi_r = hi;
            for _ in 0..64 {
                let __h645 = bb.konst::<W64>(1);
                let __h644 = bb.shl::<W64>(hi_r, __h645);
                let __h647 = bb.konst::<W64>(63);
                let __h646 = bb.shr_l::<W64>(rem, __h647);

                hi_r = bb.or(__h644, __h646);
                let __h648 = bb.konst::<W64>(1);

                rem = bb.shl::<W64>(rem, __h648);
                let ge = bb.cmp(Cmp::GeU, hi_r, dvs);
                let __h649 = bb.sub(hi_r, dvs);

                hi_r = bb.select(ge, __h649, hi_r);
                let __h651 = bb.konst::<W64>(1);
                let __h652 = bb.konst::<W64>(0);

                let __h650 = bb.select(ge, __h651, __h652);

                rem = bb.or(rem, __h650);
            }
            bb.set(Gpr(r + 1).state(), rem);
            bb.set(Gpr(r).state(), hi_r);
            Ok(())
        },
    )
}

/// RSY/SIY 形式（0xEB）。func が下位バイト。
pub fn eb<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = func(w);
    let r = r1_48(w);
    let r3 = f3_48(w);
    let b2 = ((w >> 28) & 0xf) as u8;
    let a = ea(b, 0, b2, disp20(w));
    match f {
        0x04 | 0x24 => {
            // LMG/STMG: r3–r1 を 8 バイトずつ。
            let mut i = r;
            loop {
                let off = k(b, u64::from((i.wrapping_sub(r)) & 15) * 8);
                let aa = b.add(a, off);
                if f == 0x24 {
                    let __h653 = g(b, i);

                    b.store::<W64>(aa, __h653, WR)?;
                } else {
                    let v = b.load::<W64>(aa, RD)?;
                    set_g(b, i, v);
                }
                if i == r3 {
                    break;
                }
                i = (i + 1) & 15;
            }
            Ok(())
        }
        0x26 => {
            // STMH: r3–r1 の上位 32 を 4 バイトずつ。
            let mut i = r;
            loop {
                let off = k(b, u64::from((i.wrapping_sub(r)) & 15) * 4);
                let aa = b.add(a, off);
                let __h656 = g(b, i);
                let __h657 = k(b, 32);

                let __h655 = b.shr_l::<W64>(__h656, __h657);
                let __h654 = b.trunc::<W64, W32>(__h655);

                b.store::<W32>(aa, __h654, WR)?;
                if i == r3 {
                    break;
                }
                i = (i + 1) & 15;
            }
            Ok(())
        }
        0x0a | 0x0b | 0x0c | 0x0d | 0x1c | 0x1d => {
            let __h658 = k(b, 63);

            // SRAG/SLAG/SRLG/SLLG/RLLG/RLL。元は r3 ではなく第 2 オペランド
            // レジスタは byte1 上位（r 側）。シフト量は addr&63。
            let n = b.and(a, __h658);
            let v = g(b, r1_48_src(w));
            match f {
                0x1c => {
                    // RLLG: 左回転。
                    let out = rotl(b, v, n, 64);
                    set_g(b, r, out);
                }
                0x1d => {
                    let __h659 = b.trunc::<W64, W32>(v);

                    // RLL: 下位 32 の左回転。
                    let v32 = b.zext::<W32, W64>(__h659);
                    let out = rotl(b, v32, n, 32);
                    let __h660 = b.trunc::<W64, W32>(out);

                    set_g32(b, r, __h660);
                }
                0x0c => {
                    let __h661 = b.shr_l::<W64>(v, n);

                    set_g(b, r, __h661);
                }
                0x0d => {
                    let __h662 = b.shl::<W64>(v, n);

                    set_g(b, r, __h662);
                }
                0x0a => {
                    let __h663 = b.shr_a::<W64>(v, n);

                    set_g(b, r, __h663);
                }
                _ => {
                    // SLAG。
                    let sh = b.shl::<W64>(v, n);
                    let back = b.shr_a::<W64>(sh, n);
                    let neq = b.cmp(Cmp::Ne, back, v);
                    set_g(b, r, sh);
                    cc_signed(b, sh, neq);
                }
            }
            Ok(())
        }
        0x51 => {
            // TMY。
            let i2 = (w >> 16) & 0xfff;
            let _ = i2;
            unimp(b, 0xeb51)
        }
        0x52 => {
            // MVIY。
            let i2 = ((w >> 16) & 0xff) as u8;
            let __h664 = b.konst::<W8>(i2);

            b.store::<W8>(a, __h664, WR)?;
            Ok(())
        }
        0x54 | 0x56 | 0x57 => {
            // NIY/OIY/XIY。
            let i2 = k(b, ((w >> 40) & 0xff00) >> 8 | ((w >> 16) & 0xff));
            let _ = i2;
            unimp(b, 0xeb00 + u64::from(f))
        }
        0x55 => {
            // CLIY。
            let i2 = k(b, (w >> 16) & 0xff);
            let __h665 = b.load::<W8>(a, RD)?;

            let v = b.zext::<W8, W64>(__h665);
            cc_cmp(b, v, i2, false);
            Ok(())
        }
        0x6e | 0x7e => {
            // ALSI/ALGSI: メモリ += 即値。
            let i2 = k(
                b,
                ((w >> 40) & 0xff) << 56 | (((w >> 40) & 0xff) as i8 as i64 as u64) >> 8,
            );
            let _ = i2;
            unimp(b, 0xeb00 + u64::from(f))
        }
        0x20 | 0x21 => {
            // CLMH（上位 32 ビット）/CLMY（下位 32 ビット）。マスクは 4 ビット。
            let m3 = r3;
            clm_body(b, r, m3, a, 4, f == 0x20)
        }
        0x80 | 0x81 => {
            // ICMH/ICMY（マスクは 4 ビット固定）。
            let m3 = r3;
            icm_body(b, r, m3, a, 4, f == 0x80)
        }
        0x2c | 0x2d => {
            // STCMH/STCMY（マスクは 4 ビット固定）。
            let m3 = r3;
            stcm_body(b, r, m3, a, 4, f == 0x2c)
        }
        0x44 | 0x45 => {
            // BXHG/BXLEG（RSY、64 ビット版）: 分岐先は絶対 D2(B2)。
            bx_body(b, r, r3, a, true, f == 0x44)
        }
        0x30 | 0x31 | 0x3e | 0x14 => {
            // CSG/CDSY/CDSG/CSY。
            cs_op(b, w, a)
        }
        0x4c => {
            // ECAG（EXTRACT CPU ATTRIBUTE）: ASI/AI/LI で属性を選ぶ。
            // 指定がすべて有効でもモデルがそのデータを提供しない場合、
            // 仕様は R1 を全 1 にすると定める。polyisa はキャッシュ
            // 属性も CPU 速度も提供しないので常に全 1 を返す。
            // Ref: SPEC-S390-ZARCH-POP — EXTRACT CPU ATTRIBUTE。
            let v = k(b, u64::MAX);
            set_g(b, r, v);
            let _ = a;
            Ok(())
        }
        _ => unimp(b, 0xeb00 + u64::from(f)),
    }
}

/// EB 系の「第 2 レジスタ」は byte1 上位ニブル（r1 フィールドと同じ位置、
/// シフト系では r3 に値、r1 に結果）。PoP: SRLG r1,r3,d2(b2)。
fn r1_48_src(w: u64) -> u8 {
    ((w >> 32) & 0xf) as u8
}

fn rotl<B: Backend>(b: &mut B, v: B::V<W64>, n: B::V<W64>, width: u64) -> B::V<W64> {
    let w = k(b, width);
    let nn = if width == 32 {
        let __h670 = k(b, 31);

        b.and(n, __h670)
    } else {
        n
    };
    let l = b.shl::<W64>(v, nn);
    let __h671 = b.sub(w, nn);

    let rr = b.shr_l::<W64>(v, __h671);
    b.or(l, rr)
}

/// CS 系（CS/CSY/CSG/CDS/CDSY/CDSG）。CS: r1==mem → mem=r3、CC0;
/// そうでなければ r1=mem、CC1。
fn cs_op<B: Backend>(b: &mut B, w: u64, a: B::V<W64>) -> Flow<B> {
    let f = func(w);
    let r = r1_48(w);
    let r3 = f3_48(w);
    match f {
        0x30 => {
            // CSG: 64 ビット CAS。
            let old = g(b, r);
            let new = g(b, r3);
            let got = b.cmpxchg::<W64>(a, old, new, WR)?;
            let eq = b.cmp(Cmp::Eq, got, old);
            b.if_then_else(
                eq,
                |bb| {
                    let __h672 = bb.konst::<W64>(0);

                    bb.set(cc_ref(), __h672);
                    Ok(())
                },
                |bb| {
                    bb.set(Gpr(r).state(), got);
                    let __h673 = bb.konst::<W64>(1);

                    bb.set(cc_ref(), __h673);
                    Ok(())
                },
            )
        }
        0x14 => {
            let __h674 = g(b, r);

            // CSY: 32 ビット CAS。
            let old = b.trunc::<W64, W32>(__h674);
            let __h675 = g(b, r3);

            let new = b.trunc::<W64, W32>(__h675);
            let got = b.cmpxchg::<W32>(a, old, new, WR)?;
            let eq = b.cmp(Cmp::Eq, got, old);
            b.if_then_else(
                eq,
                |bb| {
                    let __h676 = bb.konst::<W64>(0);

                    bb.set(cc_ref(), __h676);
                    Ok(())
                },
                |bb| {
                    set_g32(bb, r, got);
                    let __h677 = bb.konst::<W64>(1);

                    bb.set(cc_ref(), __h677);
                    Ok(())
                },
            )
        }
        // CDS/CDSY/CDSG（ペア CAS）は順次版で実装する。
        // CDS/CDSY はペアの下位 32 ビットずつ（64 ビット CAS）、CDSG は
        // 全 64 ビットずつ（128 ビット相当）。
        0x31 | 0x3e => {
            if r & 1 != 0 || r3 & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            // 旧値の一致を確認してから新値 2 語を書く（cmpxchg は 1 語単位）。
            if f == 0x31 {
                let __h678 = g(b, r);

                let old0 = b.trunc::<W64, W32>(__h678);
                let __h679 = g(b, r + 1);

                let old1 = b.trunc::<W64, W32>(__h679);
                let m0 = b.load::<W32>(a, RD)?;
                let __h681 = k(b, 4);
                let __h680 = b.add(a, __h681);

                let m1 = b.load::<W32>(__h680, RD)?;
                let same = {
                    let e0 = b.cmp(Cmp::Eq, m0, old0);
                    let e1 = b.cmp(Cmp::Eq, m1, old1);
                    band(b, e0, e1)
                };
                b.if_then_else(
                    same,
                    |bb| {
                        let __h683 = g(bb, r3);
                        let __h682 = bb.trunc::<W64, W32>(__h683);

                        bb.store::<W32>(a, __h682, WR)?;
                        let __h685 = bb.konst::<W64>(4);
                        let __h684 = bb.add(a, __h685);
                        let __h687 = g(bb, r3 + 1);
                        let __h686 = bb.trunc::<W64, W32>(__h687);

                        bb.store::<W32>(__h684, __h686, WR)?;
                        let __h688 = bb.konst::<W64>(0);

                        bb.set(cc_ref(), __h688);
                        Ok(())
                    },
                    |bb| {
                        set_g32(bb, r, m0);
                        set_g32(bb, r + 1, m1);
                        let __h689 = bb.konst::<W64>(1);

                        bb.set(cc_ref(), __h689);
                        Ok(())
                    },
                )
            } else {
                let old0 = g(b, r);
                let old1 = g(b, r + 1);
                let m0 = b.load::<W64>(a, RD)?;
                let __h691 = k(b, 8);
                let __h690 = b.add(a, __h691);

                let m1 = b.load::<W64>(__h690, RD)?;
                let same = {
                    let e0 = b.cmp(Cmp::Eq, m0, old0);
                    let e1 = b.cmp(Cmp::Eq, m1, old1);
                    band(b, e0, e1)
                };
                b.if_then_else(
                    same,
                    |bb| {
                        let __h692 = g(bb, r3);

                        bb.store::<W64>(a, __h692, WR)?;
                        let __h694 = bb.konst::<W64>(8);
                        let __h693 = bb.add(a, __h694);
                        let __h695 = g(bb, r3 + 1);

                        bb.store::<W64>(__h693, __h695, WR)?;
                        let __h696 = bb.konst::<W64>(0);

                        bb.set(cc_ref(), __h696);
                        Ok(())
                    },
                    |bb| {
                        bb.set(Gpr(r).state(), m0);
                        bb.set(Gpr(r + 1).state(), m1);
                        let __h697 = bb.konst::<W64>(1);

                        bb.set(cc_ref(), __h697);
                        Ok(())
                    },
                )
            }
        }
        _ => unimp(b, 0xeb00 + u64::from(f)),
    }
}

/// CLM/CLMH/CLMY: マスクで選んだバイト列をメモリと比較。
/// `hi` なら上位 32 ビット（バイト 0–3）、なら下位 32 ビット（4–7）。
/// 比較は最初に異なったバイトで打ち切る（それより右は見ない）。
pub(super) fn clm_body<B: Backend>(
    b: &mut B,
    r: u8,
    m3: u8,
    a: B::V<W64>,
    n: u8,
    hi: bool,
) -> Flow<B> {
    // マスクビット m0 は対象の左端バイト。メモリ側は選択バイトを
    // 詰めた連続領域（選択順の番号 j）。
    let mut res = k(b, 0);
    let mut diff: Option<B::B> = None;
    let mut j = 0u64;
    for i in 0..n {
        if (m3 >> (3 - i)) & 1 != 0 {
            let idx = if hi { i } else { i + 4 };
            let __h699 = g(b, r);
            let __h700 = k(b, (7 - u64::from(idx)) * 8);

            let __h698 = b.shr_l::<W64>(__h699, __h700);
            let __h701 = k(b, 0xff);

            let rb = b.and(__h698, __h701);
            let __h704 = k(b, j);
            j += 1;
            let __h703 = b.add(a, __h704);
            let __h702 = b.load::<W8>(__h703, RD)?;

            let mb = b.zext::<W8, W64>(__h702);
            let ne = b.cmp(Cmp::Ne, rb, mb);
            let lt = b.cmp(Cmp::LtU, rb, mb);
            let __h705 = k(b, 1);
            let __h707 = k(b, 2);
            let ccv = b.select(lt, __h705, __h707);
            let cand = b.select(ne, ccv, res);
            // 一度差が出たら以降の結果は捨てる（最初の不一致で確定）。
            res = match diff {
                Some(d) => b.select(d, res, cand),
                None => cand,
            };
            diff = Some(match diff {
                Some(d) => bor(b, d, ne),
                None => ne,
            });
        }
    }
    b.set(cc_ref(), res);
    Ok(())
}

/// ICM/ICMH/ICMY: マスクビットごとにレジスタの該当バイトへロード。
/// `hi` なら上位 32 ビット（バイト 0–3）、なら下位 32 ビット（4–7）。
/// CC: 0=挿入値すべて 0（マスク 0 も）、1=左端挿入バイトの最上位ビットが
/// 1、2=その他。マスク 0 でも第 1 バイトへのアクセスチェックは行う。
pub(super) fn icm_body<B: Backend>(
    b: &mut B,
    r: u8,
    m3: u8,
    a: B::V<W64>,
    n: u8,
    hi: bool,
) -> Flow<B> {
    let mut v = g(b, r);
    let mut acc = k(b, 0);
    let mut first = k(b, 0);
    let mut seen = false;
    // メモリ側は選択バイトを詰めた連続領域。選択順の番号 j で読む。
    let mut j = 0u64;
    for i in 0..n {
        if (m3 >> (3 - i)) & 1 != 0 {
            let base: u64 = if hi { 0 } else { 4 };
            let pos = base + u64::from(i);
            let __h710 = k(b, j);
            j += 1;
            let __h709 = b.add(a, __h710);
            let __h708 = b.load::<W8>(__h709, RD)?;

            let mv = b.zext::<W8, W64>(__h708);
            if !seen {
                first = mv;
                seen = true;
            }
            let sh = k(b, (7 - pos) * 8);
            let __h714 = k(b, 0xff);
            let __h713 = b.shl::<W64>(__h714, sh);
            let __h712 = b.not(__h713);
            let __h711 = b.and(v, __h712);
            let __h715 = b.shl::<W64>(mv, sh);

            v = b.or(__h711, __h715);
            acc = b.or(acc, mv);
        }
    }
    if m3 == 0 {
        // アクセスチェックのため先頭バイトを読む（値は使わない）。
        let _ = b.load::<W8>(a, RD)?;
    }
    set_g(b, r, v);
    let __hz = k(b, 0);
    let is0 = b.cmp(Cmp::Eq, acc, __hz);
    let __hb = k(b, 0x80);
    let top = b.and(first, __hb);
    let __hz2 = k(b, 0);
    let neg = b.cmp(Cmp::Ne, top, __hz2);
    let __h1 = k(b, 1);
    let __h2 = k(b, 2);
    let c12 = b.select(neg, __h1, __h2);
    let __h0 = k(b, 0);
    let ccv = b.select(is0, __h0, c12);
    b.set(cc_ref(), ccv);
    Ok(())
}

/// STCM/STCMH/STCMY。`hi` なら上位 32 ビット（バイト 0–3）。
pub(super) fn stcm_body<B: Backend>(
    b: &mut B,
    r: u8,
    m3: u8,
    a: B::V<W64>,
    n: u8,
    hi: bool,
) -> Flow<B> {
    let v = g(b, r);
    let mut j = 0u64;
    for i in 0..n {
        if (m3 >> (3 - i)) & 1 != 0 {
            let base: u64 = if hi { 0 } else { 4 };
            let pos = base + u64::from(i);
            let __h717 = k(b, (7 - pos) * 8);
            let __h716 = b.shr_l::<W64>(v, __h717);
            let __h718 = k(b, 0xff);

            let byte = b.and(__h716, __h718);
            let __h720 = k(b, j);
            j += 1;
            let __h719 = b.add(a, __h720);
            let __h721 = b.trunc::<W64, W8>(byte);

            b.store::<W8>(__h719, __h721, WR)?;
        }
    }
    Ok(())
}

/// RIE 形式（0xEC）。func が下位バイト。
pub fn ec<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let f = func(w);
    let r = r1_48(w);
    let r2 = f3_48(w);
    let i2 = ((w >> 16) & 0xffff) as i16 as i64;
    let m3 = ((w >> 12) & 0xf) as u8;
    match f {
        0x64 | 0x65 | 0x76 | 0x77 | 0xe4 | 0xe5 | 0xf6 | 0xf7 => {
            // CGRJ/CLGRJ/CRJ/CLRJ（RIE、PC+I2*2）と
            // CGRB/CLGRB/CRB/CLRB（RRS、絶対 D4(B4)）。
            let target = if matches!(f, 0xe4 | 0xe5 | 0xf6 | 0xf7) {
                // RRS では bytes 2-3 が b4|d4（絶対アドレス）。
                let b4 = ((w >> 28) & 0xf) as u8;
                let d4 = ((w >> 16) & 0xfff) as i64;
                ea(b, 0, b4, d4)
            } else {
                k(b, pc.wrapping_add((i2 << 1) as u64))
            };
            let signed = matches!(f, 0x64 | 0x76 | 0xe4 | 0xf6);
            let wide = matches!(f, 0x64 | 0x65 | 0xe4 | 0xe5);
            let (a, x) = if wide {
                (g(b, r), g(b, r2))
            } else {
                let __h723 = g(b, r);
                let __h722 = b.trunc::<W64, W32>(__h723);
                let __h725 = g(b, r2);
                let __h724 = b.trunc::<W64, W32>(__h725);

                (b.sext::<W32, W64>(__h722), b.sext::<W32, W64>(__h724))
            };
            let (a, x) = if !signed && !wide {
                let __h726 = b.trunc::<W64, W32>(a);
                let __h727 = b.trunc::<W64, W32>(x);

                (b.zext::<W32, W64>(__h726), b.zext::<W32, W64>(__h727))
            } else {
                (a, x)
            };
            cc_cmp(b, a, x, signed);
            cjump(b, m3, target)
        }
        0x7c | 0x7d | 0x7e | 0x7f | 0xfc | 0xfd | 0xfe | 0xff => {
            // CGIJ/CLGIJ/CIJ/CLIJ と CIB 系。
            // マスクは byte1 下位 nibble（r1|m3）。byte4 の i2 が比較即値。
            let m3i = f3_48(w);
            let target = k(b, pc.wrapping_add((i2 << 1) as u64));
            let i3 = ((w >> 8) & 0xff) as i8 as i64;
            let signed = matches!(f, 0x7c | 0x7e | 0xfc | 0xfe);
            let wide = matches!(f, 0x7c | 0x7d | 0xfc | 0xfd);
            let (a, x) = if wide {
                (g(b, r), k(b, i3 as u64))
            } else {
                let __h729 = g(b, r);
                let __h728 = b.trunc::<W64, W32>(__h729);

                (b.sext::<W32, W64>(__h728), k(b, i3 as u64))
            };
            cc_cmp(b, a, x, signed);
            cjump(b, m3i, target)
        }
        0x44 | 0x45 => {
            // BRXHG/BRXLG（RIE、64 ビット版）: byte1 下位 nibble が r3 で、
            // 増分=r3、比較値=r3|1。分岐先は PC+I2*2。
            let target = k(b, pc.wrapping_add((i2 << 1) as u64));
            bx_body(b, r, r2, target, true, f == 0x44)
        }
        0x70..=0x73 => {
            // CGIT/CLGIT/CIT/CLIT: r1 と符号拡張した i2 を比較し、
            // 結果が m3 のビットに合えば trap。CC は参照しない。
            let wide = f < 0x72;
            let signed = matches!(f, 0x70 | 0x72);
            let immv = k(b, i2 as u64);
            let (a, x2) = if wide {
                (g(b, r), immv)
            } else {
                let av = g(b, r);
                let a32 = b.trunc::<W64, W32>(av);
                let x32 = b.trunc::<W64, W32>(immv);
                if signed {
                    (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(x32))
                } else {
                    (b.zext::<W32, W64>(a32), b.zext::<W32, W64>(x32))
                }
            };
            trap_if(b, m3, a, x2, signed, 0xec00 + u64::from(f))
        }
        0x54..=0x57 => {
            // RNSBG/ROSBG/RXSBG/RISBG 系（回転＋選択挿入）。
            risb(b, f, r, w)
        }
        0x59 | 0x5d | 0x51 => {
            // RISBLG/RISBHG/RISBMZ は低・高位グラフトで別形式。未対応。
            unimp(b, 0xec00 + u64::from(f))
        }
        _ => unimp(b, 0xec00 + u64::from(f)),
    }
}

/// RISB 系（回転＋選択挿入）。
/// i3[5:0]=開始ビット（PoP の左からの番号）、i4[5:0]=終了ビット、
/// i4[7]=ゼロ化フラグ、i5[5:0]=回転量。
/// 0x54=RNSBG(AND), 0x55=RISBG(挿入), 0x56=ROSBG(OR), 0x57=RXSBG(XOR)。
// Ref: SPEC-S390-ZARCH-POP — RNSBG/ROSBG/RXSBG/RISBG の選択回転挿入。
fn risb<B: Backend>(b: &mut B, f: u8, r: u8, w: u64) -> Flow<B> {
    let r2 = f3_48(w);
    let i3 = (w >> 24) & 0xff;
    let i4 = (w >> 16) & 0xff;
    let i5 = (w >> 8) & 0xff;
    let v2 = g(b, r2);
    let __h730 = k(b, i5 & 0x3f);
    let rot = rotl(b, v2, __h730, 64);
    let lo = i3 & 0x3f;
    let hi_i = i4 & 0x3f;
    let zeroed = i4 & 0x80 != 0;
    // PoP ビット i は u64 の LSB 側 (63-i)。範囲 lo..hi の選択マスク。
    // hi_i < lo はビット 63→0 を跨ぐ折返し選択。
    let mask: u64 = if hi_i >= lo {
        let width = hi_i - lo + 1;
        if width >= 64 {
            u64::MAX
        } else {
            ((1u64 << width) - 1) << (63 - hi_i)
        }
    } else {
        (u64::MAX >> lo) | (u64::MAX << (63 - hi_i))
    };
    let __h731 = k(b, mask);
    let sel = b.and(rot, __h731);
    let old = g(b, r);
    // 選択ビットでの演算結果。
    let ins = match f {
        0x54 => b.and(old, sel),
        0x56 => b.or(old, sel),
        0x57 => b.xor(old, sel),
        _ => sel,
    };
    let out = if zeroed {
        ins
    } else {
        let __h732 = b.not(__h731);
        let __h733 = b.and(old, __h732);
        b.or(__h733, ins)
    };
    // i3 のビット 0（最上位ビット）は「テストのみ」指定で結果を捨てる
    // （RNSBGT/ROSBGT/RXSBGT）。
    let test_only = i3 & 0x80 != 0;
    if !test_only {
        set_g(b, r, out);
    }
    // RNSBG/ROSBG/RXSBG は 0/1 の論理 CC（選択ビット内での非ゼロ判定）。
    // RISBG（0x55）は CC を変えない。
    if f != 0x55 {
        let res = b.and(out, __h731);
        cc_zero1(b, res);
    }
    Ok(())
}

/// SIL/SSE 形式（0xE5）。`E5 f | b1 d1 | i2`: byte1 が機能、
/// b1/d1 が被演算数アドレス、後半 16 ビットが即値。
pub fn e5<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = ((w >> 32) & 0xff) as u8;
    let b1 = ((w >> 28) & 0xf) as u8;
    let d1 = ((w >> 16) & 0xfff) as i64;
    let i2 = (w & 0xffff) as i16 as i64;
    match f {
        0x44 | 0x48 | 0x4c => {
            // MVHHI/MVGHI/MVHI: メモリに 16 ビット即値を書く。
            let a = ea(b, 0, b1, d1);
            let v = k(b, i2 as u64);
            match f {
                0x44 => {
                    let __h762 = b.trunc::<W64, W16>(v);

                    b.store::<W16>(a, __h762, WR)?;
                }
                0x4c => {
                    let __h763 = b.trunc::<W64, W32>(v);

                    b.store::<W32>(a, __h763, WR)?;
                }
                _ => {
                    b.store::<W64>(a, v, WR)?;
                }
            }
            Ok(())
        }
        _ => unimp(b, 0xe500 + u64::from(f)),
    }
}
