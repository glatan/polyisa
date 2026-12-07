// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! s390/zArchitecture の RI/RIL 形式（即値演算・相対分岐・相対ロードストア）命令の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W16, W32, W64};

use super::state::*;

// ======================== RI/RIL ========================

/// RI 形式（A5/A7。下位ニブルが機能）。
pub fn ri<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    let r = r1(w);
    let imm = i16f(w);
    match insn {
        Lhi | Lghi => {
            let v = k(b, imm as u64);
            if insn == Lhi {
                let __h295 = b.trunc::<W64, W32>(v);

                set_g32(b, r, __h295);
            } else {
                set_g(b, r, v);
            }
            Ok(())
        }
        Ahi | Aghi => {
            let v = k(b, imm as u64);
            if insn == Ahi {
                let __h296 = b.trunc::<W64, W32>(v);

                arith32(b, r, __h296, false)
            } else {
                arith64(b, r, v, false)
            }
        }
        Mhi | Mghi => {
            let a = if insn == Mhi {
                let __h298 = g(b, r);
                let __h297 = b.trunc::<W64, W32>(__h298);

                b.sext::<W32, W64>(__h297)
            } else {
                g(b, r)
            };
            let __h299 = k(b, imm as u64);

            let p = b.mul::<W64>(a, __h299);
            if insn == Mhi {
                let __h300 = b.trunc::<W64, W32>(p);

                set_g32(b, r, __h300);
            } else {
                set_g(b, r, p);
            }
            Ok(())
        }
        Chi | Cghi => {
            let v = k(b, imm as u64);
            if insn == Chi {
                let __h301 = b.trunc::<W64, W32>(v);

                cmp32(b, r, __h301, true)
            } else {
                cmp64(b, r, v, true)
            }
        }
        Tmlh | Tmll | Tmhh | Tmhl => {
            let shift = match insn {
                Tmhh => 48,
                Tmhl => 32,
                Tmlh => 16,
                _ => 0,
            };
            let __h303 = g(b, r);
            let __h304 = k(b, shift);

            let __h302 = b.shr_l::<W64>(__h303, __h304);
            let __h305 = k(b, 0xffff);

            let v = b.and(__h302, __h305);
            let __h306 = k(b, (imm as u64) & 0xffff);

            let t = b.and(v, __h306);
            let __h307 = k(b, 0);

            let is0 = b.cmp(Cmp::Eq, t, __h307);
            // 全部 1 = マスク選択ビットがすべて立つ（v&mask == mask）。
            let all = b.cmp(Cmp::Eq, t, __h306);
            let __h311 = k(b, 0);
            let __h313 = k(b, 3);
            let __h314 = k(b, 1);

            let __h312 = b.select(all, __h313, __h314);

            let __h310 = b.select(is0, __h311, __h312);

            b.set(cc_ref(), __h310);
            Ok(())
        }
        Brc => {
            let t = k(b, pc.wrapping_add((imm << 1) as u64));
            cjump(b, r, t)
        }
        Bras => {
            let t = k(b, pc.wrapping_add((imm << 1) as u64));
            let ret = k(b, pc.wrapping_add(4));
            set_g(b, r, ret);
            b.jump(t);
            Ok(())
        }
        Brct | Brctg => {
            let __h315 = g(b, r);
            let __h316 = k(b, 1);

            let v = b.sub(__h315, __h316);
            if insn == Brct {
                let __h317 = b.trunc::<W64, W32>(v);

                set_g32(b, r, __h317);
            } else {
                set_g(b, r, v);
            }
            let m = if insn == Brct {
                k(b, 0xffff_ffff)
            } else {
                k(b, u64::MAX)
            };
            let __h318 = b.and(v, m);
            let __h319 = k(b, 0);

            let nz = b.cmp(Cmp::Ne, __h318, __h319);
            let t = k(b, pc.wrapping_add((imm << 1) as u64));
            b.if_then_else(
                nz,
                |bb| {
                    bb.jump(t);
                    Ok(())
                },
                |_| Ok(()),
            )
        }
        // A5: 16 ビット即値を上半・下半の各 16 ビットに挿入/論理。
        Llihh | Llihl | Llilh | Llill | Nihh | Nihl | Nilh | Nill | Oihh | Oihl | Oilh | Oill => {
            ri_imm(b, insn, r, imm as u64)
        }
        _ => unimp(b, w & 0xffff_ffff),
    }
}

/// A5 系の 16 ビット即値操作。挿入位置は命令の種類で決まる。
fn ri_imm<B: Backend>(b: &mut B, insn: crate::Insn, r: u8, imm: u64) -> Flow<B> {
    use crate::Insn::*;
    let (shift, op) = match insn {
        Llihh => (48, 0),
        Llihl => (32, 0),
        Llilh => (16, 0),
        Llill => (0, 0),
        Nihh => (48, 1),
        Nihl => (32, 1),
        Nilh => (16, 1),
        Nill => (0, 1),
        Oihh => (48, 2),
        Oihl => (32, 2),
        Oilh => (16, 2),
        _ => (0, 2), // Oill
    };
    let sh = k(b, shift);
    let __h320 = k(b, 0xffff);

    let fmask = b.shl::<W64>(__h320, sh);
    let __h321 = k(b, imm);

    let fv = b.shl::<W64>(__h321, sh);
    let old = g(b, r);
    let v = match op {
        0 => {
            let __h324 = b.not(fmask);
            let __h323 = b.and(old, __h324);

            let __h322 = b.or(fv, __h323);
            let __h325 = k(b, u64::MAX);

            b.and(__h322, __h325)
        }
        1 => {
            let t = b.and(old, fmask);
            let nv = b.and(t, fv);
            let __h327 = b.not(fmask);
            let __h326 = b.and(old, __h327);

            b.or(__h326, nv)
        }
        _ => {
            let t = b.and(old, fmask);
            let nv = b.or(t, fv);
            let __h329 = b.not(fmask);
            let __h328 = b.and(old, __h329);

            b.or(__h328, nv)
        }
    };
    set_g(b, r, v);
    if op != 0 {
        // AND/OR IMMEDIATE: CC は操作した 16 ビット領域の結果で 0/1。
        let fv2 = b.and(v, fmask);
        cc_zero1(b, fv2);
    }
    Ok(())
}

/// RIL 形式（C0/C2/C4/C5/C6。下位ニブルが機能）。
pub fn ril<B: Backend>(b: &mut B, insn: crate::Insn, w: u64, pc: u64) -> Flow<B> {
    use crate::Insn::*;
    let r = r1_48(w);
    let imm32 = ril_i2(w);
    match insn {
        Larl => {
            let t = k(b, pc.wrapping_add((imm32 << 1) as u64));
            set_g(b, r, t);
            Ok(())
        }
        Brcl => {
            let t = k(b, pc.wrapping_add((imm32 << 1) as u64));
            cjump(b, r & 0xf, t)
        }
        Bprp => {
            // BPRP（C5）: 分枝予測ヒント。ユーザーモードでは no-op。
            Ok(())
        }
        Brasl => {
            let t = k(b, pc.wrapping_add((imm32 << 1) as u64));
            let ret = k(b, pc.wrapping_add(6));
            set_g(b, r, ret);
            b.jump(t);
            Ok(())
        }
        Iihf | Iilf | Nihf | Nilf | Oihf | Oilf | Llihf | Llilf | Xihf | Xilf => {
            ril_imm(b, insn, r, ril_u2(w))
        }
        Lgfi => {
            let __h330 = k(b, imm32 as u64);

            set_g(b, r, __h330);
            Ok(())
        }
        Agfi | Afi => arith64_or32(b, insn, r, imm32, false, true),
        Algfi | Alfi => arith64_or32(b, insn, r, imm32, false, false),
        Slgfi | Slfi => arith64_or32(b, insn, r, imm32, true, false),
        Cgfi | Cfi => {
            let v = k(b, imm32 as u64);
            if insn == Cgfi {
                cmp64(b, r, v, true)
            } else {
                let __h331 = b.trunc::<W64, W32>(v);

                cmp32(b, r, __h331, true)
            }
        }
        Clgfi | Clfi => {
            // CLGFI の i2 はゼロ拡張（他の 32 ビット即値は符号拡張）。
            let v = k(
                b,
                if insn == Clgfi {
                    ril_u2(w)
                } else {
                    imm32 as u64
                },
            );
            if insn == Clgfi {
                cmp64(b, r, v, false)
            } else {
                let __h332 = b.trunc::<W64, W32>(v);

                cmp32(b, r, __h332, false)
            }
        }
        Msgfi | Msfi => {
            let a = if insn == Msfi {
                let __h334 = g(b, r);
                let __h333 = b.trunc::<W64, W32>(__h334);

                b.sext::<W32, W64>(__h333)
            } else {
                g(b, r)
            };
            let __h335 = k(b, imm32 as u64);

            let p = b.mul::<W64>(a, __h335);
            if insn == Msfi {
                let __h336 = b.trunc::<W64, W32>(p);

                set_g32(b, r, __h336);
            } else {
                set_g(b, r, p);
            }
            Ok(())
        }
        // C4: 相対ロード/ストア。
        Lgrl | Lgfrl | Lghrl | Lhrl | Llhrl | Llghrl | Lrl | Llgfrl | Stgrl | Strl | Sthrl => {
            let a = k(b, pc.wrapping_add((imm32 << 1) as u64));
            let __h337 = b.get(amask_ref());

            let ea_v = b.and(a, __h337);
            match insn {
                Stgrl => store_r(b, r, ea_v, 8),
                Strl => store_r(b, r, ea_v, 4),
                Sthrl => store_r(b, r, ea_v, 2),
                Lgrl => {
                    let v = b.load::<W64>(ea_v, RD)?;
                    set_g(b, r, v);
                    Ok(())
                }
                Lgfrl => {
                    let __h338 = b.load::<W32>(ea_v, RD)?;

                    let v = b.sext::<W32, W64>(__h338);
                    set_g(b, r, v);
                    Ok(())
                }
                Lghrl => {
                    let __h339 = b.load::<W16>(ea_v, RD)?;

                    let v = b.sext::<W16, W64>(__h339);
                    set_g(b, r, v);
                    Ok(())
                }
                Lhrl => {
                    let __h340 = b.load::<W16>(ea_v, RD)?;

                    let v = b.sext::<W16, W64>(__h340);
                    let __h341 = b.trunc::<W64, W32>(v);

                    set_g32(b, r, __h341);
                    Ok(())
                }
                Llhrl => {
                    let __h342 = b.load::<W16>(ea_v, RD)?;

                    let v = b.zext::<W16, W64>(__h342);
                    let __h343 = b.trunc::<W64, W32>(v);

                    set_g32(b, r, __h343);
                    Ok(())
                }
                Llghrl => {
                    let __h344 = b.load::<W16>(ea_v, RD)?;

                    let v = b.zext::<W16, W64>(__h344);
                    set_g(b, r, v);
                    Ok(())
                }
                Lrl => {
                    let __h345 = b.load::<W32>(ea_v, RD)?;

                    let v = b.zext::<W32, W64>(__h345);
                    let __h346 = b.trunc::<W64, W32>(v);

                    set_g32(b, r, __h346);
                    Ok(())
                }
                Llgfrl => {
                    let __h347 = b.load::<W32>(ea_v, RD)?;

                    let v = b.zext::<W32, W64>(__h347);
                    set_g(b, r, v);
                    Ok(())
                }
                _ => unimp(b, w),
            }
        }
        // C6: 相対比較と EXRL。
        Exrl => {
            // EXRL: ターゲット命令を実行する。試作では 1 命令ぶん実行する
            // 複雑なので未対応（GAP）。
            unimp(b, 0xc600)
        }
        Crl | Cgrl | Cghrl | Chrl | Clrl | Clgrl | Clghrl | Clhrl | Cgfrl | Clgfrl => {
            let a = k(b, pc.wrapping_add((imm32 << 1) as u64));
            let __h348 = b.get(amask_ref());

            let ea_v = b.and(a, __h348);
            let signed = !matches!(insn, Clrl | Clgrl | Clghrl | Clhrl | Clgfrl);
            let v = match insn {
                Cghrl | Clghrl => {
                    let __h349 = b.load::<W16>(ea_v, RD)?;
                    b.sext::<W16, W64>(__h349)
                }
                Chrl | Clhrl => {
                    let __h350 = b.load::<W16>(ea_v, RD)?;
                    b.sext::<W16, W64>(__h350)
                }
                Cgfrl | Clgfrl => {
                    if signed {
                        let __h351 = b.load::<W32>(ea_v, RD)?;

                        b.sext::<W32, W64>(__h351)
                    } else {
                        let __h352 = b.load::<W32>(ea_v, RD)?;

                        b.zext::<W32, W64>(__h352)
                    }
                }
                Crl | Clrl => {
                    let __h353 = b.load::<W32>(ea_v, RD)?;
                    b.zext::<W32, W64>(__h353)
                }
                _ => b.load::<W64>(ea_v, RD)?,
            };
            match insn {
                Crl | Chrl => {
                    let m = b.trunc::<W64, W32>(v);
                    cmp32(b, r, m, true)
                }
                Clrl | Clhrl => {
                    let m = b.trunc::<W64, W32>(v);
                    cmp32(b, r, m, false)
                }
                _ => cmp64(b, r, v, signed),
            }
        }
        _ => unimp(b, w),
    }
}

/// AGFI/AFI/ALGFI/ALFI/SLGFI/SLFI の共通処理。
fn arith64_or32<B: Backend>(
    b: &mut B,
    insn: crate::Insn,
    r: u8,
    imm: i64,
    sub: bool,
    signed_arith: bool,
) -> Flow<B> {
    use crate::Insn::*;
    let v = k(b, imm as u64);
    match insn {
        Agfi | Algfi | Slgfi => {
            if signed_arith {
                arith64(b, r, v, sub)
            } else {
                arith64l(b, r, v, sub)
            }
        }
        _ => {
            if signed_arith {
                let __h354 = b.trunc::<W64, W32>(v);

                arith32(b, r, __h354, sub)
            } else {
                let __h355 = b.trunc::<W64, W32>(v);

                arith32l(b, r, __h355, sub)
            }
        }
    }
}

/// C0 系の 32 ビット即値挿入/論理。対象は上位 32 または下位 32。
fn ril_imm<B: Backend>(b: &mut B, insn: crate::Insn, r: u8, imm: u64) -> Flow<B> {
    use crate::Insn::*;
    let (hi, op) = match insn {
        Iihf => (true, 0),
        Iilf => (false, 0),
        Nihf => (true, 1),
        Nilf => (false, 1),
        Oihf => (true, 2),
        Oilf => (false, 2),
        Llihf => (true, 3),
        Llilf => (false, 3),
        Xihf => (true, 4),
        _ => (false, 4), // Xilf
    };
    let sh = if hi { 32 } else { 0 };
    let __h356 = k(b, 0xffff_ffff);
    let __h357 = k(b, sh);

    let fmask = b.shl::<W64>(__h356, __h357);
    let __h358 = k(b, imm);
    let __h359 = k(b, sh);

    let fv = b.shl::<W64>(__h358, __h359);
    let old = g(b, r);
    let v = match op {
        0 | 3 => {
            // II/LLI は対象 32 ビットを置き換える（LLI は他を保持しない）。
            if op == 3 {
                fv
            } else {
                let __h361 = b.not(fmask);
                let __h360 = b.and(old, __h361);

                b.or(__h360, fv)
            }
        }
        1 => {
            let t = b.and(old, fmask);
            let __h363 = b.not(fmask);
            let __h362 = b.and(old, __h363);
            let __h364 = b.and(t, fv);

            b.or(__h362, __h364)
        }
        2 => {
            let t = b.and(old, fmask);
            let __h366 = b.not(fmask);
            let __h365 = b.and(old, __h366);
            let __h367 = b.or(t, fv);

            b.or(__h365, __h367)
        }
        _ => {
            let t = b.and(old, fmask);
            let __h369 = b.not(fmask);
            let __h368 = b.and(old, __h369);
            let __h370 = b.xor(t, fv);

            b.or(__h368, __h370)
        }
    };
    set_g(b, r, v);
    if matches!(op, 1 | 2 | 4) {
        // AND/OR/XOR IMMEDIATE: CC は操作した 32 ビット領域の結果で 0/1。
        let fv2 = b.and(v, fmask);
        cc_zero1(b, fv2);
    }
    Ok(())
}
