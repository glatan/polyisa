// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の 0xB2（S 形式・制御）および 0xB9（整数 RRE/RRF）命令の意味論である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W8, W16, W32, W64};

use super::state::*;
use super::string_ss::{clst, mvst};

// ======================== S 形式（0xB2） ========================

/// 0xB2 系（S 形式 + 拡張 RRE）。byte1 が機能。
pub fn s_b2<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let f = ((w >> 16) & 0xff) as u8;
    let r1f = ((w >> 4) & 0xf) as u8;
    let r2f = (w & 0xf) as u8;
    match f {
        0x05 | 0x78 | 0x7c => {
            // STCK/STCKE/STCKF: 時計をメモリへ。clk フィールドを単調に進める。
            let a = ea(b, 0, b2f(w), d2(w) as i64);
            let cur = b.get(clk_ref());
            let __h422 = k(b, 0x1000);

            let v = b.add(cur, __h422);
            b.set(clk_ref(), v);
            b.store::<W64>(a, v, WR)?;
            Ok(())
        }
        0x22 => {
            // IPM: CC と PM を r1 の bits 24-31 に挿入する。
            let cc = b.get(cc_ref());
            let pm = b.get(pm_ref());
            let __h424 = k(b, 4);
            let __h423 = b.shl::<W64>(cc, __h424);

            let field = b.or(__h423, pm);
            let old = g(b, r1f);
            let __h426 = k(b, 0xffff_ffff_00ff_ffff);
            let __h425 = b.and(old, __h426);
            let __h429 = k(b, 0xff);
            let __h428 = b.and(field, __h429);
            let __h430 = k(b, 24);

            let __h427 = b.shl::<W64>(__h428, __h430);

            let v = b.or(__h425, __h427);
            set_g(b, r1f, v);
            Ok(())
        }
        0x4e => {
            let __h432 = g(b, r2f);
            let __h431 = b.trunc::<W64, W32>(__h432);

            // SAR: ar[r1] = r2 の下位 32。
            let v = b.zext::<W32, W64>(__h431);
            b.set(Acr(r1f).state(), v);
            Ok(())
        }
        0x4f => {
            // EAR: r1 の下位 32 = ar[r2]。
            let v = b.get(Acr(r2f).state());
            let __h433 = b.trunc::<W64, W32>(v);

            set_g32(b, r1f, __h433);
            Ok(())
        }
        0x99 => {
            // SRNM: 丸めモードを d2(b2) の下位 2 ビットから FPC にセット。
            let a = ea(b, 0, b2f(w), d2(w) as i64);
            let cur = b.get(fpc_ref());
            let __h434 = k(b, 3);

            let rm = b.and(a, __h434);
            let __h437 = k(b, !3u64);
            let __h436 = b.and(cur, __h437);
            let __h435 = b.or(__h436, rm);

            b.set(fpc_ref(), __h435);
            Ok(())
        }
        0xb9 => unimp(b, 0xb2b9), // SRNMT（DFP 丸め）は範囲外。
        0x9c => {
            // STFPC: FPC をメモリへ。
            let a = ea(b, 0, b2f(w), d2(w) as i64);
            let v = b.get(fpc_ref());
            let __h438 = b.trunc::<W64, W32>(v);

            b.store::<W32>(a, __h438, WR)?;
            Ok(())
        }
        0x9d => {
            // LFPC: メモリから FPC へ。
            let a = ea(b, 0, b2f(w), d2(w) as i64);
            let __h439 = b.load::<W32>(a, RD)?;

            let v = b.zext::<W32, W64>(__h439);
            b.set(fpc_ref(), v);
            Ok(())
        }
        0x52 => {
            // MSR: 32×32 → 64 符号付き積。
            let __ha = g(b, r1f);
            let a32 = b.trunc::<W64, W32>(__ha);
            let av = b.sext::<W32, W64>(a32);
            let __hb = g(b, r2f);
            let b32 = b.trunc::<W64, W32>(__hb);
            let bv = b.sext::<W32, W64>(b32);
            let p = b.mul::<W64>(av, bv);
            set_g(b, r1f, p);
            Ok(())
        }
        0x55 => mvst(b, r1f, r2f, pc),
        0x5d => clst(b, r1f, r2f, pc),
        0x5e => {
            // SRST: r2 から始まるバイト列を走査し、r0 の bits 56-63 と
            // 一致するバイトを探す。発見 → r1=一致アドレス、r2=次アドレス、
            // CC1。CHUNK 打ち切り → 継続位置に更新して CC3（再実行）。
            let mut cur = g(b, r2f);
            let needle = {
                let __h434 = g(b, 0);
                let __h435 = k(b, 0xff);
                b.and(__h434, __h435)
            };
            let mut hit = false;
            for _ in 0..CHUNK {
                if hit {
                    break;
                }
                let byte = b.load::<W8>(cur, RD)?;
                let zb = b.zext::<W8, W64>(byte);
                let eq = b.cmp(Cmp::Eq, zb, needle);
                b.if_then_else(
                    eq,
                    |bb| {
                        hit = true;
                        let __h436 = bb.konst::<W64>(1);
                        bb.set(cc_ref(), __h436);
                        Ok(())
                    },
                    |_| Ok(()),
                )?;
                if hit {
                    // cur は一致バイトのアドレス。r1=cur、r2=cur+1。
                    set_g(b, r1f, cur);
                    let __h437 = k(b, 1);
                    let nx = b.add(cur, __h437);
                    set_g(b, r2f, nx);
                    return Ok(());
                }
                let __h438 = k(b, 1);
                cur = b.add(cur, __h438);
            }
            // 打ち切り: 継続位置に更新して CC3、命令を再実行。
            set_g(b, r1f, cur);
            set_g(b, r2f, cur);
            let __h439 = k(b, 3);
            b.set(cc_ref(), __h439);
            let __h440 = k(b, pc);
            b.jump(__h440);
            Ok(())
        }
        0x2d => {
            // DXR（HFP 拡張除算）は範囲外。
            unimp(b, 0xb22d)
        }
        _ => unimp(b, 0xb200 + u64::from(f)),
    }
}

// ======================== B9/B3（RRE/RRF） ========================

/// 0xB9 系の整数 RRE/RRF。byte1 が機能。
pub fn b9<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let f = ((w >> 16) & 0xff) as u8;
    let m3 = ((w >> 12) & 0xf) as u8;
    let r = ((w >> 4) & 0xf) as u8;
    let x = (w & 0xf) as u8;
    let v2 = g(b, x);
    match f {
        // 符号・テスト系。
        0x00 | 0x01 | 0x02 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 => {
            // 絶対値・負の絶対値は符号付き max/min として計算する。
            // `x | sign` では 0 が INT_MIN になる誤りが起きる
            // （LNGR(0) = 0 が正しい）。
            let v = if f >= 0x10 {
                // F 系は下位 32 ビットを符号付きで扱い、結果を符号拡張する。
                let x32 = b.trunc::<W64, W32>(v2);
                let z32 = b.konst::<W32>(0);
                let neg = b.sub(z32, x32);
                let lt = b.cmp(Cmp::LtS, x32, z32);
                let v32 = match f {
                    0x10 => b.select(lt, neg, x32),
                    0x11 => b.select(lt, x32, neg),
                    0x12 => x32,
                    _ => neg,
                };
                b.sext::<W32, W64>(v32)
            } else {
                let z = k(b, 0);
                let neg = b.sub(z, v2);
                let lt = b.cmp(Cmp::LtS, v2, z);
                match f {
                    0x00 => b.select(lt, neg, v2),
                    0x01 => b.select(lt, v2, neg),
                    0x02 => v2,
                    _ => neg,
                }
            };
            set_g(b, r, v);
            if matches!(f, 0x02 | 0x12) {
                // LTGR/LTGFR: 0/1/2 のみ。
                cc_test(b, v);
            } else {
                // LPGR/LNGR/LCGR（および F 版）: 0/1/2 で、
                // INT_MIN の入力（結果が INT_MIN のまま）は CC3。
                let __h444 = k(
                    b,
                    if f >= 0x10 {
                        0xffff_ffff_8000_0000
                    } else {
                        0x8000_0000_0000_0000
                    },
                );

                let min = b.cmp(Cmp::Eq, v, __h444);
                cc_signed(b, v, min);
            }
            Ok(())
        }
        // ロード系。
        0x04 | 0x14 => {
            // LGR / LGFR。
            let v = if f == 0x14 {
                let __h445 = b.trunc::<W64, W32>(v2);

                b.sext::<W32, W64>(__h445)
            } else {
                v2
            };
            set_g(b, r, v);
            Ok(())
        }
        0x06 | 0x07 | 0x26 | 0x27 | 0x16 | 0x17 | 0x84 | 0x85 | 0x94 | 0x95 => {
            // LGBR/LGHR/LBR/LHR/LLGFR/LLGTR/LLGCR/LLGHR/LLCR/LLHR。
            let (bits, sign) = match f {
                0x06 | 0x26 => (1, true),
                0x07 | 0x27 => (2, true),
                0x84 => (1, false),
                0x85 => (2, false),
                0x94 => (1, false),
                0x95 => (2, false),
                0x16 => (4, false),
                _ => (4, false),
            };
            let v = match (bits, sign) {
                (1, true) => {
                    let __h446 = b.trunc::<W64, W8>(v2);
                    b.sext::<W8, W64>(__h446)
                }
                (2, true) => {
                    let __h447 = b.trunc::<W64, W16>(v2);
                    b.sext::<W16, W64>(__h447)
                }
                (1, false) => {
                    let __h448 = b.trunc::<W64, W8>(v2);
                    b.zext::<W8, W64>(__h448)
                }
                (2, false) => {
                    let __h449 = b.trunc::<W64, W16>(v2);
                    b.zext::<W16, W64>(__h449)
                }
                (4, true) => {
                    let __h450 = b.trunc::<W64, W32>(v2);
                    b.sext::<W32, W64>(__h450)
                }
                _ => {
                    let __h451 = b.trunc::<W64, W32>(v2);
                    b.zext::<W32, W64>(__h451)
                }
            };
            if f == 0x17 {
                let __h453 = k(b, 0x7fff_ffff);
                let __h452 = b.and(v, __h453);

                // LLGTR は上位 31 ビットクリア。
                set_g(b, r, __h452);
            } else if matches!(f, 0x26 | 0x27 | 0x94 | 0x95) {
                // LBR/LHR/LLCR/LLHR: 結果は下位 32 ビットのみ
                // （上位 32 ビットは保持）。
                let v32 = b.trunc::<W64, W32>(v);
                set_g32(b, r, v32);
            } else {
                set_g(b, r, v);
            }
            Ok(())
        }
        0x0f | 0x1f => {
            // LRVGR/LRVR: バイト反転ロード。
            let v = if f == 0x1f {
                let __h454 = b.trunc::<W64, W32>(v2);

                b.zext::<W32, W64>(__h454)
            } else {
                v2
            };
            let __h455 = bswap(b, v, if f == 0x1f { 4 } else { 8 });

            if f == 0x1f {
                // LRVR: 下位 32 ビットのみ書き戻す。
                let v32 = b.trunc::<W64, W32>(__h455);
                set_g32(b, r, v32);
            } else {
                set_g(b, r, __h455);
            }
            Ok(())
        }
        0x08 => arith64(b, r, v2, false),
        0x09 => arith64(b, r, v2, true),
        0x0a => arith64l(b, r, v2, false),
        0x0b => arith64l(b, r, v2, true),
        0x0c => {
            let __h457 = g(b, r);
            let __h456 = b.trunc::<W64, W32>(__h457);

            // MSGR。
            let a = b.sext::<W32, W64>(__h456);
            let __h458 = b.trunc::<W64, W32>(v2);

            let y = b.sext::<W32, W64>(__h458);
            let p = b.mul::<W64>(a, y);
            let __h460 = b.trunc::<W64, W32>(p);
            let __h459 = b.sext::<W32, W64>(__h460);

            set_g(b, r, __h459);
            Ok(())
        }
        0x0d => dsg_body(b, r, v2),
        0x1c => {
            let __h462 = g(b, r);
            let __h461 = b.trunc::<W64, W32>(__h462);

            // MSGFR。
            let a = b.sext::<W32, W64>(__h461);
            let __h463 = b.trunc::<W64, W32>(v2);

            let y = b.sext::<W32, W64>(__h463);
            let p = b.mul::<W64>(a, y);
            let __h465 = b.trunc::<W64, W32>(p);
            let __h464 = b.sext::<W32, W64>(__h465);

            set_g(b, r, __h464);
            Ok(())
        }
        0x1d => {
            // DSGFR: ペアの下位 64/32。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let dvd = g(b, r + 1);
            let __h466 = b.trunc::<W64, W32>(v2);

            let dvs = b.sext::<W32, W64>(__h466);
            div_step(b, r, dvd, dvs, false)
        }
        0x88 | 0x89 => {
            // ALCGR/SLBGR: 論理加減算＋直前 CC のキャリー/ボロー伝搬。
            let cc = b.get(cc_ref());
            let __hc = k(b, 2);
            let cin = b.cmp(Cmp::GeU, cc, __hc);
            let a0 = g(b, r);
            let m2 = if f == 0x88 { v2 } else { b.not(v2) };
            let (v, c, _o) = b.add_with_carry(a0, m2, cin);
            set_g(b, r, v);
            cc_logical(b, v, c);
            Ok(())
        }
        0x18..=0x1b => {
            // AGFR/SGFR/ALGFR/SLGFR: 32 ビット符号拡張して 64 ビット演算。
            let __h4 = b.trunc::<W64, W32>(v2);
            let x32 = b.sext::<W32, W64>(__h4);
            if matches!(f, 0x1a | 0x1b) {
                arith64l(b, r, x32, f == 0x1b)
            } else {
                arith64(b, r, x32, f == 0x19)
            }
        }
        0x20 | 0x21 => cmp64(b, r, v2, f == 0x20),
        0x30 | 0x31 => {
            let y = b.trunc::<W64, W32>(v2);
            if f == 0x30 {
                cmp32(b, r, y, true)
            } else {
                cmp32(b, r, y, false)
            }
        }
        0x60 | 0x61 | 0x72 | 0x73 => {
            // CGRT/CLGRT/CRT/CLRT: r1 と r2 を比較し、結果が m3 の
            // ビットに合えば trap。CC は参照しない（自分で比較する）。
            let wide = f < 0x70;
            let signed = matches!(f, 0x60 | 0x72);
            let (a, x2) = if wide {
                (g(b, r), v2)
            } else {
                let av = g(b, r);
                let a32 = b.trunc::<W64, W32>(av);
                let x32 = b.trunc::<W64, W32>(v2);
                if signed {
                    (b.sext::<W32, W64>(a32), b.sext::<W32, W64>(x32))
                } else {
                    (b.zext::<W32, W64>(a32), b.zext::<W32, W64>(x32))
                }
            };
            trap_if(b, m3, a, x2, signed, 0xb900 + u64::from(f))
        }
        0x80 => log64(b, r, v2, 0),
        0x81 => log64(b, r, v2, 1),
        0x82 => log64(b, r, v2, 2),
        0x83 => {
            // FLOGR: r（偶数ペア）= 先頭 1 ビットの位置（ゼロなら 64）、
            // r+1 = そのビットを落とした元の値。CC は元の値から
            // （0 → CC0、それ以外 → CC2）。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            let __h467 = k(b, 0);

            let is0 = b.cmp(Cmp::Eq, v2, __h467);
            let mut bit = k(b, 0);
            for i in 0..64 {
                let __h469 = k(b, 63 - i);
                let __h468 = b.shr_l::<W64>(v2, __h469);
                let __h470 = k(b, 1);

                let top = b.and(__h468, __h470);
                let __h471 = k(b, 0);

                let one = b.cmp(Cmp::Ne, top, __h471);
                let __h472 = k(b, 0);

                let cur = b.cmp(Cmp::Eq, bit, __h472);
                let upd = band(b, one, cur);
                let __h473 = k(b, i);

                bit = b.select(upd, __h473, bit);
            }
            let __h474 = k(b, 64);

            let idx = b.select(is0, __h474, bit);
            // 最初に見つかった 1 ビット（左から idx 番目）を落とす。
            let __hm = k(b, 0x8000_0000_0000_0000);
            let bmask = b.shr_l::<W64>(__hm, idx);
            let nb = b.not(bmask);
            let cleared = b.and(v2, nb);
            set_g(b, r, idx);
            set_g(b, r + 1, cleared);
            let __h477 = k(b, 0);
            let __h478 = k(b, 2);

            let __h476 = b.select(is0, __h477, __h478);

            b.set(cc_ref(), __h476);
            Ok(())
        }
        0x86 | 0x87 | 0x96 | 0x97 => {
            // MLGR/DLGR/MLR/DLR。
            if r & 1 != 0 {
                return unimp(b, 0x5ec1);
            }
            match f {
                0x86 => {
                    let __h479 = g(b, r + 1);

                    // MLGR: 64×64 → 128。
                    let hi = b.mulhu::<W64>(__h479, v2);
                    let __h480 = g(b, r + 1);

                    let lo = b.mul::<W64>(__h480, v2);
                    set_g(b, r, hi);
                    set_g(b, r + 1, lo);
                    Ok(())
                }
                0x96 => {
                    let __h482 = g(b, r + 1);
                    let __h481 = b.trunc::<W64, W32>(__h482);

                    // MLR: 32×32 → 64。
                    let a = b.zext::<W32, W64>(__h481);
                    let __h483 = b.trunc::<W64, W32>(v2);

                    let y = b.zext::<W32, W64>(__h483);
                    let p = b.mul::<W64>(a, y);
                    // 積はペアの下位 32 ビットずつに置く（上位は保持）。
                    let __h486 = k(b, 32);
                    let __h485 = b.shr_l::<W64>(p, __h486);
                    let __h484 = b.trunc::<W64, W32>(__h485);
                    let lo = b.trunc::<W64, W32>(p);
                    set_g32(b, r, __h484);
                    set_g32(b, r + 1, lo);
                    Ok(())
                }
                0x87 => {
                    // DLGR: 128 / 64 → 商 r+1、余り r。
                    let (hi, lo) = (g(b, r), g(b, r + 1));
                    let __h487 = k(b, 0);

                    let dz = b.cmp(Cmp::Eq, v2, __h487);
                    b.if_then_else(
                        dz,
                        |bb| {
                            Err(bb.raise(GuestException {
                                kind: ExceptionKind::DivZero,
                                code: 0xb987,
                                addr: None,
                                in_delay_slot: false,
                            }))
                        },
                        |bb| {
                            let __h488 = bb.konst::<W64>(0);

                            // 128/64 除算の近似: hi==0 なら 64/64、hi!=0 は未対応。
                            let h0 = bb.cmp(Cmp::Eq, hi, __h488);
                            bb.if_then_else(
                                h0,
                                |b2| {
                                    let q = b2.udiv::<W64>(lo, v2);
                                    let rm = b2.urem::<W64>(lo, v2);
                                    b2.set(Gpr(r + 1).state(), q);
                                    b2.set(Gpr(r).state(), rm);
                                    Ok(())
                                },
                                |b2| {
                                    // 逐次引き算で 64 回回す。
                                    let mut rem = lo;
                                    let mut hi_r = hi;
                                    for i in 0..64 {
                                        let __h489 = b2.konst::<W64>(63);

                                        let msb = b2.shr_l::<W64>(hi_r, __h489);
                                        let __h491 = b2.konst::<W64>(1);
                                        let __h490 = b2.shl::<W64>(hi_r, __h491);
                                        let __h493 = b2.konst::<W64>(63);
                                        let __h492 = b2.shr_l::<W64>(rem, __h493);

                                        hi_r = b2.or(__h490, __h492);
                                        let __h494 = b2.konst::<W64>(1);

                                        rem = b2.shl::<W64>(rem, __h494);
                                        let ge = b2.cmp(Cmp::GeU, hi_r, v2);
                                        let __h495 = b2.sub(hi_r, v2);

                                        hi_r = b2.select(ge, __h495, hi_r);
                                        let __h497 = b2.konst::<W64>(1);
                                        let __h498 = b2.konst::<W64>(0);

                                        let __h496 = b2.select(ge, __h497, __h498);

                                        rem = b2.or(rem, __h496);
                                        let _ = msb;
                                        let _ = i;
                                    }
                                    b2.set(Gpr(r + 1).state(), rem);
                                    b2.set(Gpr(r).state(), hi_r);
                                    Ok(())
                                },
                            )
                        },
                    )
                }
                _ => {
                    let __h502 = g(b, r);
                    let __h501 = b.trunc::<W64, W32>(__h502);
                    let __h500 = b.zext::<W32, W64>(__h501);
                    let __h503 = k(b, 32);

                    let __h499 = b.shl::<W64>(__h500, __h503);
                    let __h506 = g(b, r + 1);
                    let __h505 = b.trunc::<W64, W32>(__h506);
                    let __h504 = b.zext::<W32, W64>(__h505);

                    // DLR: ペア下位 64/32。
                    let dvd = b.or(__h499, __h504);
                    let __h507 = b.trunc::<W64, W32>(v2);

                    let dvs = b.zext::<W32, W64>(__h507);
                    div_step(b, r, dvd, dvs, true)
                }
            }
        }
        0xe1 => {
            // POPCNT: 各バイトの 1 ビット数を各バイトに書く。
            let mut acc = k(b, 0);
            for i in 0..8 {
                let __h509 = k(b, i * 8);
                let __h508 = b.shr_l::<W64>(v2, __h509);
                let __h510 = k(b, 0xff);

                let byte = b.and(__h508, __h510);
                let mut cnt = k(b, 0);
                for j in 0..8 {
                    let __h512 = k(b, j);
                    let __h511 = b.shr_l::<W64>(byte, __h512);
                    let __h513 = k(b, 1);

                    let one = b.and(__h511, __h513);
                    cnt = b.add(cnt, one);
                }
                let __h515 = k(b, i * 8);
                let __h514 = b.shl::<W64>(cnt, __h515);

                acc = b.or(acc, __h514);
            }
            set_g(b, r, acc);
            Ok(())
        }
        _ => unimp(b, 0xb900 + u64::from(f)),
    }
}

/// バイト反転。`bytes` 分だけ見る。
pub(super) fn bswap<B: Backend>(b: &mut B, v: B::V<W64>, bytes: u64) -> B::V<W64> {
    let mut acc = k(b, 0);
    for i in 0..bytes {
        let __h517 = k(b, i * 8);
        let __h516 = b.shr_l::<W64>(v, __h517);
        let __h518 = k(b, 0xff);

        let byte = b.and(__h516, __h518);
        let __h520 = k(b, (bytes - 1 - i) * 8);
        let __h519 = b.shl::<W64>(byte, __h520);

        acc = b.or(acc, __h519);
    }
    acc
}

/// DSG（64÷64）の共通処理。
pub(super) fn dsg_body<B: Backend>(b: &mut B, r: u8, dvs: B::V<W64>) -> Flow<B> {
    if r & 1 != 0 {
        return unimp(b, 0x5ec1);
    }
    let dvd = g(b, r + 1);
    div_step(b, r, dvd, dvs, false)
}

/// 除算ステップ。商→r+1、余り→r（DSG は 64、DLR は 32）。
pub(super) fn div_step<B: Backend>(
    b: &mut B,
    r: u8,
    dvd: B::V<W64>,
    dvs: B::V<W64>,
    narrow: bool,
) -> Flow<B> {
    let __h521 = k(b, 0);

    let dz = b.cmp(Cmp::Eq, dvs, __h521);
    b.if_then_else(
        dz,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::DivZero,
                code: 0xd500,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |bb| {
            let q = bb.sdiv::<W64>(dvd, dvs);
            let rm = bb.srem::<W64>(dvd, dvs);
            if narrow {
                let keep = bb.konst::<W64>(0xffff_ffff_0000_0000);
                let __h524 = g(bb, r + 1);
                let __h523 = bb.and(__h524, keep);
                let __h527 = bb.trunc::<W64, W32>(q);
                let __h526 = bb.sext::<W32, W64>(__h527);
                let __h528 = bb.konst::<W64>(0xffff_ffff);

                let __h525 = bb.and(__h526, __h528);

                let __h522 = bb.or(__h523, __h525);

                bb.set(Gpr(r + 1).state(), __h522);
                let __h531 = g(bb, r);
                let __h530 = bb.and(__h531, keep);
                let __h534 = bb.trunc::<W64, W32>(rm);
                let __h533 = bb.sext::<W32, W64>(__h534);
                let __h535 = bb.konst::<W64>(0xffff_ffff);

                let __h532 = bb.and(__h533, __h535);

                let __h529 = bb.or(__h530, __h532);

                bb.set(Gpr(r).state(), __h529);
            } else {
                bb.set(Gpr(r + 1).state(), q);
                bb.set(Gpr(r).state(), rm);
            }
            Ok(())
        },
    )
}
