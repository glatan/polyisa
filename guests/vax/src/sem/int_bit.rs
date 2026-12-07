// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX のデータ転送・整数演算・論理・可変長ビットフィールド・ループ分岐命令である。

use polyisa_engine::interp::{InterpBackend, InterpExit};

use crate::specifier::{self, Fetched, Width};
use crate::{Insn, psl, reg};

use super::operand::{
    Loc, bit_op, br_displ, branch, eval, eval_a, fault, load, loc_addr, mask_w, push, read, store,
    trap, write,
};
use super::state::{
    add_op, cc_arith, cc_mov, cc_nzv, cc_nzvc, div_op, fits_s, iv_trap, psl_flag, psl_get, r_get,
    r_set, scb, sext_w, sub_op,
};

// ---- 可変長ビットフィールド ----

/// `size` ビットのマスク（size <= 32）。
fn fmask(size: u32) -> u64 {
    (1u64 << size) - 1
}

/// FIELD(pos, size, base) の予約オペランド検査。size > 32、または
/// レジスタ基底で size != 0 かつ pos が 0-31 を越えると fault
/// （pos は符号なし比較 —— 負値は 31 超として弾かれる）。
// Ref: SPEC-VAX-ARM（可変長ビットフィールド命令の節）.
fn field_check(loc: &Loc, pos: i32, size: u32) -> Result<(), InterpExit> {
    if size > 32 || (size != 0 && matches!(loc, Loc::Reg(_)) && pos as u32 > 31) {
        return Err(fault(scb::RESERVED_OPERAND, None));
    }
    Ok(())
}

/// FIELD(pos, size, base) の読み出し（size <= 32 で検査済み。
/// size=0 は 0 を返しバイトを参照しない）。レジスタ基底は
/// {R[n+1]'Rn} の連結、メモリ基底は base + pos<31:3> のバイト列の
/// pos<2:0> ビット目から。
// Ref: SPEC-VAX-ARM（FIELD マクロの定義）.
fn field_get(b: &mut InterpBackend, loc: &Loc, pos: i32, size: u32) -> Result<u32, InterpExit> {
    if size == 0 {
        return Ok(0);
    }
    match *loc {
        Loc::Reg(r) => {
            let hi = r_get(b, r.wrapping_add(1) & 0xf);
            let pair = u64::from(r_get(b, r)) | u64::from(hi) << 32;
            Ok(((pair >> pos as u32) & fmask(size)) as u32)
        }
        _ => {
            let a = loc_addr(loc)?.wrapping_add((pos >> 3) as u32);
            let bit = (pos & 7) as u32;
            let n = 1 + (size - 1 + bit) / 8;
            let mut v = 0u64;
            for i in 0..n {
                v |= (load(b, a.wrapping_add(i), 1)? as u64) << (8 * i);
            }
            Ok(((v >> bit) & fmask(size)) as u32)
        }
    }
}

/// FIELD(pos, size, base) への `v` の下位 `size` ビットの書き込み
/// （size <= 32 で検査済み。size=0 は何もしない）。
fn field_put(
    b: &mut InterpBackend,
    loc: &Loc,
    pos: i32,
    size: u32,
    v: u32,
) -> Result<(), InterpExit> {
    if size == 0 {
        return Ok(());
    }
    match *loc {
        Loc::Reg(r) => {
            let hi = r_get(b, r.wrapping_add(1) & 0xf);
            let pair = u64::from(r_get(b, r)) | u64::from(hi) << 32;
            let m = fmask(size) << pos as u32;
            let new = pair & !m | u64::from(v) << pos as u32 & m;
            r_set(b, r, new as u32);
            r_set(b, r.wrapping_add(1) & 0xf, (new >> 32) as u32);
            Ok(())
        }
        _ => {
            let a = loc_addr(loc)?.wrapping_add((pos >> 3) as u32);
            let bit = (pos & 7) as u32;
            let n = 1 + (size - 1 + bit) / 8;
            let mut old = 0u64;
            for i in 0..n {
                old |= (load(b, a.wrapping_add(i), 1)? as u64) << (8 * i);
            }
            let m = fmask(size) << bit;
            let new = old & !m | u64::from(v) << bit & m;
            for i in 0..n {
                store(b, a.wrapping_add(i), 1, u128::from((new >> (8 * i)) as u8))?;
            }
            Ok(())
        }
    }
}

/// データ転送・整数演算・論理/ビット/フィールド・分岐補助命令を実行する。
/// 処理したら `Ok(true)` を返す。
pub(super) fn try_exec_int_bit(
    b: &mut InterpBackend,
    f: &Fetched,
    pos: &[(u32, u32)],
) -> Result<bool, InterpExit> {
    match f.insn {
        Insn::Nop => {}
        Insn::Movb | Insn::Movw | Insn::Movl | Insn::Movq | Insn::Movo => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, w)?;
            let d = eval(b, f, pos, 1)?;
            write(b, &d, w, v)?;
            cc_mov(b, v, w);
        }
        Insn::Clrb | Insn::Clrw | Insn::Clrl | Insn::Clrq => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let d = eval(b, f, pos, 0)?;
            write(b, &d, w, 0)?;
            cc_nzv(b, false, true, false);
        }
        Insn::Mcomb | Insn::Mcomw | Insn::Mcoml => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let v = !read(b, &s, w)? & mask_w(w);
            let d = eval(b, f, pos, 1)?;
            write(b, &d, w, v)?;
            cc_mov(b, v, w);
        }
        Insn::Movzbl | Insn::Movzbw | Insn::Movzwl => {
            let tys = specifier::insn_ops(f.insn);
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, tys[0].width)?;
            let d = eval(b, f, pos, 1)?;
            write(b, &d, tys[1].width, v)?;
            // ゼロ拡張なので N は立たない。
            cc_nzv(b, false, v == 0, false);
        }
        Insn::Movab | Insn::Movaw | Insn::Moval | Insn::Movaq | Insn::Movah => {
            let s = eval(b, f, pos, 0)?;
            let a = loc_addr(&s)?;
            let d = eval(b, f, pos, 1)?;
            write(b, &d, Width::L, u128::from(a))?;
            cc_mov(b, u128::from(a), Width::L);
        }
        Insn::Pushab | Insn::Pushaw | Insn::Pushal | Insn::Pushaq | Insn::Pushah => {
            let s = eval(b, f, pos, 0)?;
            let a = loc_addr(&s)?;
            push(b, u128::from(a))?;
        }
        Insn::Pushl => {
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, Width::L)?;
            push(b, v)?;
        }
        Insn::Movpsl => {
            // PSL の読み出しは非特権（setjmp のコンテキスト保存が使う）。
            // 条件コードは変わらない。
            let d = eval(b, f, pos, 0)?;
            write(b, &d, Width::L, u128::from(psl_get(b)))?;
        }
        // ---- 整数演算（VX5）----
        // 加算: 2 項は sum.mx = sum + add、3 項は sum.wx = add1 + add2。
        // adwc は C を桁入れとして足す。C は桁出し、V は符号付き
        // あふれ。V=1 で PSL<IV>=1 なら算術 trap。
        Insn::Addb2 | Insn::Addw2 | Insn::Addl2 | Insn::Adwc => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let cin = u128::from(f.insn == Insn::Adwc && psl_flag(b, psl::C));
            let s = eval(b, f, pos, 0)?;
            let sv = read(b, &s, w)?;
            let d = eval(b, f, pos, 1)?;
            let dv = read(b, &d, w)?;
            let (r, v, c) = add_op(sv, dv, cin, w);
            write(b, &d, w, r)?;
            cc_arith(b, r, v, c, w);
            iv_trap(b)?;
        }
        Insn::Addb3 | Insn::Addw3 | Insn::Addl3 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let a = read(b, &s0, w)?;
            let s1 = eval(b, f, pos, 1)?;
            let s = read(b, &s1, w)?;
            let d = eval(b, f, pos, 2)?;
            let (r, v, c) = add_op(a, s, 0, w);
            write(b, &d, w, r)?;
            cc_arith(b, r, v, c, w);
            iv_trap(b)?;
        }
        // 減算: 2 項は dif.mx = dif - sub、3 項は dif.wx = min - sub。
        // sbwc は C を借り入れとして引く。C は借り（符号なし減算の
        // 負化）、V は符号付きあふれ。
        Insn::Subb2 | Insn::Subw2 | Insn::Subl2 | Insn::Sbwc => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let bin = u128::from(f.insn == Insn::Sbwc && psl_flag(b, psl::C));
            let s = eval(b, f, pos, 0)?;
            let sv = read(b, &s, w)?;
            let d = eval(b, f, pos, 1)?;
            let dv = read(b, &d, w)?;
            let (r, v, c) = sub_op(dv, sv, bin, w);
            write(b, &d, w, r)?;
            cc_arith(b, r, v, c, w);
            iv_trap(b)?;
        }
        Insn::Subb3 | Insn::Subw3 | Insn::Subl3 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let a = read(b, &s0, w)?;
            let s1 = eval(b, f, pos, 1)?;
            let s = read(b, &s1, w)?;
            let d = eval(b, f, pos, 2)?;
            let (r, v, c) = sub_op(s, a, 0, w);
            write(b, &d, w, r)?;
            cc_arith(b, r, v, c, w);
            iv_trap(b)?;
        }
        // 増減: +1/-1。V はあふれ（最大正→負・最大負→正）、C は保存。
        Insn::Incb | Insn::Incw | Insn::Incl | Insn::Decb | Insn::Decw | Insn::Decl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let d = eval(b, f, pos, 0)?;
            let dv = read(b, &d, w)?;
            let inc = matches!(f.insn, Insn::Incb | Insn::Incw | Insn::Incl);
            let (r, v, _) = if inc {
                add_op(dv, 1, 0, w)
            } else {
                sub_op(dv, 1, 0, w)
            };
            write(b, &d, w, r)?;
            cc_arith(b, r, v, psl_flag(b, psl::C), w);
            iv_trap(b)?;
        }
        // 符号反転。C=0、V は最負値の反転（結果が表せない）。
        Insn::Mnegb | Insn::Mnegw | Insn::Mnegl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let sv = sext_w(read(b, &s, w)?, w);
            let neg = -sv;
            let d = eval(b, f, pos, 1)?;
            let r = neg as u128 & mask_w(w);
            write(b, &d, w, r)?;
            cc_arith(b, r, !fits_s(neg, w), false, w);
            iv_trap(b)?;
        }
        // 乗算: 真の積の幅ぶんへの切り詰め。C=0、V は幅に収まら
        // ない積（結果は切り詰めた値）。
        Insn::Mulb2 | Insn::Mulw2 | Insn::Mull2 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let sv = sext_w(read(b, &s, w)?, w);
            let d = eval(b, f, pos, 1)?;
            let dv = sext_w(read(b, &d, w)?, w);
            let p = dv * sv;
            write(b, &d, w, p as u128)?;
            cc_arith(b, p as u128, !fits_s(p, w), false, w);
            iv_trap(b)?;
        }
        Insn::Mulb3 | Insn::Mulw3 | Insn::Mull3 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let a = sext_w(read(b, &s0, w)?, w);
            let s1 = eval(b, f, pos, 1)?;
            let s = sext_w(read(b, &s1, w)?, w);
            let d = eval(b, f, pos, 2)?;
            let p = a * s;
            write(b, &d, w, p as u128)?;
            cc_arith(b, p as u128, !fits_s(p, w), false, w);
            iv_trap(b)?;
        }
        // 除算: 2 項は quo.mx = quo / divr、3 項は quo.wx =
        // divd / divr。商は 0 方向切り詰め。除数 0 は整数ゼロ除算
        // trap（指定子は評価済み、書き戻しと条件コードは行わない）。
        // 商のあふれ（最負値 / -1）は V=1＋IV で算術 trap。C=0。
        Insn::Divb2 | Insn::Divw2 | Insn::Divl2 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let divr = sext_w(read(b, &s, w)?, w);
            let d = eval(b, f, pos, 1)?;
            let divd = sext_w(read(b, &d, w)?, w);
            let (q, v) = div_op(divd, divr, w)?;
            write(b, &d, w, q as u128)?;
            cc_arith(b, q as u128, v, false, w);
            iv_trap(b)?;
        }
        Insn::Divb3 | Insn::Divw3 | Insn::Divl3 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let divr = sext_w(read(b, &s, w)?, w);
            let dd = eval(b, f, pos, 1)?;
            let divd = sext_w(read(b, &dd, w)?, w);
            let d = eval(b, f, pos, 2)?;
            let (q, v) = div_op(divd, divr, w)?;
            write(b, &d, w, q as u128)?;
            cc_arith(b, q as u128, v, false, w);
            iv_trap(b)?;
        }
        // emul: prod.wq = mulr * muld + add（64 ビットの真の積和。
        // あふれなし。C=0・V=0）。
        Insn::Emul => {
            let s0 = eval(b, f, pos, 0)?;
            let a = sext_w(read(b, &s0, Width::L)?, Width::L);
            let s1 = eval(b, f, pos, 1)?;
            let m = sext_w(read(b, &s1, Width::L)?, Width::L);
            let s2 = eval(b, f, pos, 2)?;
            let add = sext_w(read(b, &s2, Width::L)?, Width::L);
            let d = eval(b, f, pos, 3)?;
            let p = a * m + add;
            write(b, &d, Width::Q, p as u128)?;
            cc_arith(b, p as u128, false, false, Width::Q);
        }
        // ediv: quo.wl / rem.wl = divd.rq / divr.rl（商は 0 方向
        // 切り詰め、剰余は被除数と同符号）。商が longword に収まら
        // ないと V=1（書き戻しは切り詰めた商 —— 決定的な選択）。
        Insn::Ediv => {
            let s = eval(b, f, pos, 0)?;
            let divr = sext_w(read(b, &s, Width::L)?, Width::L);
            let dd = eval(b, f, pos, 1)?;
            let divd = sext_w(read(b, &dd, Width::Q)?, Width::Q);
            let q = eval(b, f, pos, 2)?;
            let m = eval(b, f, pos, 3)?;
            let (quo, v) = div_op(divd, divr, Width::L)?;
            let rem = divd - quo * divr;
            write(b, &q, Width::L, quo as u128)?;
            write(b, &m, Width::L, rem as u128)?;
            cc_arith(b, quo as u128, v, false, Width::L);
            iv_trap(b)?;
        }
        // index: indexout.wl = (indexin + subscript) * size。
        // subscript が low..high の外なら結果と条件コードを書いた
        // うえで添字範囲 trap（算術型 7）。加算・乗算のあふれは
        // 通知せず下位 32 ビットを取る。N=indexout LSS 0・Z=等値・
        // V=0・C=0。
        // Ref: SPEC-VAX-ARM（index の項）.
        Insn::Index => {
            let s = eval(b, f, pos, 0)?;
            let sub = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 1)?;
            let low = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 2)?;
            let high = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 3)?;
            let size = read(b, &s, Width::L)? as u32;
            let s = eval(b, f, pos, 4)?;
            let indexin = read(b, &s, Width::L)? as u32;
            let out = indexin.wrapping_add(sub as u32).wrapping_mul(size);
            let d = eval(b, f, pos, 5)?;
            write(b, &d, Width::L, u128::from(out))?;
            cc_nzvc(b, (out as i32) < 0, out == 0, false, false);
            if sub < low || sub > high {
                return Err(trap(scb::arith(scb::at::SUBSCRIPT)));
            }
        }
        // 比較・テスト: cmp は N=op1<op2（真の符号付き比較。
        // 差の符号ではない）、Z=等値、V=0、C=op1 <u op2（借り）。
        // tst は 0 との比較で C=0。
        Insn::Cmpb | Insn::Cmpw | Insn::Cmpl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let a = read(b, &s0, w)?;
            let s1 = eval(b, f, pos, 1)?;
            let s = read(b, &s1, w)?;
            cc_nzvc(
                b,
                sext_w(a, w) < sext_w(s, w),
                a & mask_w(w) == s & mask_w(w),
                false,
                a & mask_w(w) < s & mask_w(w),
            );
        }
        Insn::Tstb | Insn::Tstw | Insn::Tstl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, w)?;
            cc_nzvc(b, sext_w(v, w) < 0, v & mask_w(w) == 0, false, false);
        }
        // 整数変換: 符号拡張（広げ）または切り詰め（縮小）。
        // 縮小で表せない値は V=1、結果は下位ぶん。C=0。
        Insn::Cvtbw | Insn::Cvtbl | Insn::Cvtwb | Insn::Cvtwl | Insn::Cvtlb | Insn::Cvtlw => {
            let tys = specifier::insn_ops(f.insn);
            let s = eval(b, f, pos, 0)?;
            let sv = sext_w(read(b, &s, tys[0].width)?, tys[0].width);
            let dw = tys[1].width;
            let d = eval(b, f, pos, 1)?;
            write(b, &d, dw, sv as u128)?;
            cc_arith(b, sv as u128, !fits_s(sv, dw), false, dw);
            iv_trap(b)?;
        }
        // ---- 論理・ビット・フィールド・分岐複合（VX6）----
        // bis/bic/xor: 2 項は dst.mx を mask で変形、3 項は
        // src を変形して dst.wx へ。N=結果の符号・Z=零・V=0・C 保存。
        Insn::Bisb2
        | Insn::Bisw2
        | Insn::Bisl2
        | Insn::Bicb2
        | Insn::Bicw2
        | Insn::Bicl2
        | Insn::Xorb2
        | Insn::Xorw2
        | Insn::Xorl2 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let m = read(b, &s, w)?;
            let d = eval(b, f, pos, 1)?;
            let dv = read(b, &d, w)?;
            let r = bit_op(f.insn, dv, m) & mask_w(w);
            write(b, &d, w, r)?;
            cc_mov(b, r, w);
        }
        Insn::Bisb3
        | Insn::Bisw3
        | Insn::Bisl3
        | Insn::Bicb3
        | Insn::Bicw3
        | Insn::Bicl3
        | Insn::Xorb3
        | Insn::Xorw3
        | Insn::Xorl3 => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let m = read(b, &s0, w)?;
            let s1 = eval(b, f, pos, 1)?;
            let sv = read(b, &s1, w)?;
            let d = eval(b, f, pos, 2)?;
            let r = bit_op(f.insn, sv, m) & mask_w(w);
            write(b, &d, w, r)?;
            cc_mov(b, r, w);
        }
        // bit: src AND mask で条件コードだけ立てる（書き戻しなし）。
        Insn::Bitb | Insn::Bitw | Insn::Bitl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s0 = eval(b, f, pos, 0)?;
            let m = read(b, &s0, w)?;
            let s1 = eval(b, f, pos, 1)?;
            let t = read(b, &s1, w)? & m & mask_w(w);
            cc_mov(b, t, w);
        }
        // ash: 算術シフト。正のカウントは左（0 補充）、負は右
        // （符号複製）。カウントが幅を越えると結果は 0（左）または
        // 符号の複製（右）。V は左シフトで符号位置に入ったビットが
        // 元の符号と異なるとき（幅を越える左カウントでは src≠0 なら
        // 必ず立つ）。C=0。
        Insn::Ashl | Insn::Ashq => {
            let w = specifier::insn_ops(f.insn)[1].width;
            let s = eval(b, f, pos, 0)?;
            let cnt = sext_w(read(b, &s, Width::B)?, Width::B) as i32;
            let s1 = eval(b, f, pos, 1)?;
            let sv = read(b, &s1, w)?;
            let bits = (w.bytes() * 8) as i32;
            let (r, v) = if cnt > bits {
                (0, sv & mask_w(w) != 0)
            } else if cnt >= 0 {
                let t = sext_w(sv, w) << cnt;
                (t as u128 & mask_w(w), !fits_s(t, w))
            } else if cnt <= 1 - bits {
                (if sext_w(sv, w) < 0 { mask_w(w) } else { 0 }, false)
            } else {
                ((sext_w(sv, w) >> -cnt) as u128 & mask_w(w), false)
            };
            let d = eval(b, f, pos, 2)?;
            write(b, &d, w, r)?;
            cc_arith(b, r, v, false, w);
            iv_trap(b)?;
        }
        // rotl: 32 ビットの左回転（負のカウントは右）。V=0・C 保存。
        Insn::Rotl => {
            let s = eval(b, f, pos, 0)?;
            let cnt = sext_w(read(b, &s, Width::B)?, Width::B) as i32;
            let s1 = eval(b, f, pos, 1)?;
            let sv = read(b, &s1, Width::L)? as u32;
            let d = eval(b, f, pos, 2)?;
            let r = sv.rotate_left(cnt.rem_euclid(32) as u32);
            write(b, &d, Width::L, u128::from(r))?;
            cc_mov(b, u128::from(r), Width::L);
        }
        // extv/extzv: FIELD(pos,size,base) を符号/ゼロ拡張して
        // dst.wl へ。size=0 は dst=0。N=結果の符号・Z=零・V=0・C 保存。
        Insn::Extv | Insn::Extzv => {
            let s = eval(b, f, pos, 0)?;
            let p = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 1)?;
            let size = read(b, &s, Width::B)? as u32;
            let base = eval(b, f, pos, 2)?;
            field_check(&base, p, size)?;
            let d = eval(b, f, pos, 3)?;
            let fv = field_get(b, &base, p, size)?;
            let r = if f.insn == Insn::Extv && size != 0 {
                (((fv << (32 - size)) as i32) >> (32 - size)) as u32
            } else {
                fv
            };
            write(b, &d, Width::L, u128::from(r))?;
            cc_mov(b, u128::from(r), Width::L);
        }
        // cmpv/cmpzv: FIELD と src の比較のみ。フィールドが第 1 項
        // （N=field LSS src・C=field LSSU src）。V=0。
        Insn::Cmpv | Insn::Cmpzv => {
            let s = eval(b, f, pos, 0)?;
            let p = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 1)?;
            let size = read(b, &s, Width::B)? as u32;
            let base = eval(b, f, pos, 2)?;
            field_check(&base, p, size)?;
            let s = eval(b, f, pos, 3)?;
            let src = read(b, &s, Width::L)? as u32;
            let fv = field_get(b, &base, p, size)?;
            let t = if f.insn == Insn::Cmpv && size != 0 {
                (((fv << (32 - size)) as i32) >> (32 - size)) as u32
            } else {
                fv
            };
            cc_nzvc(b, (t as i32) < (src as i32), t == src, false, t < src);
        }
        // insv: src の下位 size ビットを FIELD へ。size=0 は何も
        // しない。条件コードは変えない。
        Insn::Insv => {
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, Width::L)? as u32;
            let s = eval(b, f, pos, 1)?;
            let p = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 2)?;
            let size = read(b, &s, Width::B)? as u32;
            let base = eval(b, f, pos, 3)?;
            field_check(&base, p, size)?;
            field_put(b, &base, p, size, v)?;
        }
        // ffs/ffc: フィールド内を下位ビットから走査し、指定状態の
        // 最初のビットの位置（base 基準の絶対位置）を findpos へ。
        // 見つからなければ Z=1 で findpos=startpos+size、size=0
        // なら findpos=startpos・Z=1。N=0・V=0・C=0。
        Insn::Ffs | Insn::Ffc => {
            let s = eval(b, f, pos, 0)?;
            let p = read(b, &s, Width::L)? as u32 as i32;
            let s = eval(b, f, pos, 1)?;
            let size = read(b, &s, Width::B)? as u32;
            let base = eval(b, f, pos, 2)?;
            field_check(&base, p, size)?;
            let d = eval(b, f, pos, 3)?;
            let fv = field_get(b, &base, p, size)?;
            let bits = fv & fmask(size) as u32;
            // 探す状態に合わせて畳む（ffc はフィールド内の 0 ビット）。
            let cand = if f.insn == Insn::Ffs {
                bits
            } else {
                !bits & fmask(size) as u32
            };
            let found = cand != 0;
            let at = if found {
                cand.trailing_zeros() as i32
            } else {
                size as i32
            };
            write(b, &d, Width::L, p.wrapping_add(at) as u32 as u128)?;
            cc_nzvc(b, false, !found, false, false);
        }
        // bb 系: FIELD(pos,1,base) を試して分岐。ss/cs/sc/cc/i 系は
        // 試したビットを新しい状態に書き換える（bbssi/bbcci の
        // インターロックは単一スレッドの近似で非インターロック版と
        // 同じ）。条件コードは変えない。
        Insn::Bbs
        | Insn::Bbc
        | Insn::Bbss
        | Insn::Bbcs
        | Insn::Bbsc
        | Insn::Bbcc
        | Insn::Bbssi
        | Insn::Bbcci => {
            let s = eval(b, f, pos, 0)?;
            let p = read(b, &s, Width::L)? as u32 as i32;
            let base = eval(b, f, pos, 1)?;
            field_check(&base, p, 1)?;
            let old = field_get(b, &base, p, 1)?;
            // (試す状態, 新しい状態)。bbs/bbc は書き換えない。
            let (test, new): (u32, Option<u32>) = match f.insn {
                Insn::Bbs => (1, None),
                Insn::Bbc => (0, None),
                Insn::Bbss | Insn::Bbssi => (1, Some(1)),
                Insn::Bbcs => (0, Some(1)),
                Insn::Bbsc => (1, Some(0)),
                _ => (0, Some(0)), // bbcc, bbcci
            };
            if let Some(n) = new {
                field_put(b, &base, p, 1, n)?;
            }
            if old == test {
                branch(b, br_displ(f, 2));
            }
        }
        // blbs/blbc: src の最下位ビットを試して分岐。
        Insn::Blbs | Insn::Blbc => {
            let s = eval(b, f, pos, 0)?;
            let v = read(b, &s, Width::L)?;
            if v & 1 == u128::from(f.insn == Insn::Blbs) {
                branch(b, br_displ(f, 1));
            }
        }
        // case: tmp = selector - base（幅の減算）。tmp <=u limit なら
        // 命令終端（=displ[0] の位置）を基準に語変位表で分岐、
        // 越えれば表の直後（2+2*limit 先）へ。CC は tmp と limit の
        // 比較（N=tmp LSS limit・Z=等値・V=0・C=tmp LSSU limit）。
        Insn::Caseb | Insn::Casew | Insn::Casel => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let sel = read(b, &s, w)?;
            let s = eval(b, f, pos, 1)?;
            let bas = read(b, &s, w)?;
            let s = eval(b, f, pos, 2)?;
            let lim = read(b, &s, w)?;
            let t = sel.wrapping_sub(bas) & mask_w(w);
            let table = r_get(b, reg::PC as u8); // = displ[0] の位置
            if t <= lim {
                let d = load(b, table.wrapping_add(2 * t as u32), 2)? as u16;
                branch(b, i32::from(d as i16));
            } else {
                r_set(b, reg::PC as u8, table.wrapping_add(2 + 2 * lim as u32));
            }
            cc_nzvc(b, sext_w(t, w) < sext_w(lim, w), t == lim, false, t < lim);
        }
        // acb: index += add。add の符号が比較の向きを決める
        // （add>=0 → index<=limit、add<0 → index>=limit で分岐）。
        // N/Z/V は新しい index、C は保存。
        Insn::Acbb | Insn::Acbw | Insn::Acbl => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval(b, f, pos, 0)?;
            let lim = sext_w(read(b, &s, w)?, w);
            let s = eval(b, f, pos, 1)?;
            let add = sext_w(read(b, &s, w)?, w);
            let d = eval(b, f, pos, 2)?;
            let idx = read(b, &d, w)?;
            let (r, v, _) = add_op(idx, add as u128, 0, w);
            write(b, &d, w, r)?;
            let ni = sext_w(r, w);
            if (add >= 0 && ni <= lim) || (add < 0 && ni >= lim) {
                branch(b, br_displ(f, 3));
            }
            cc_arith(b, r, v, psl_flag(b, psl::C), w);
            iv_trap(b)?;
        }
        // aob: index += 1。aoblss は index<limit、aobleq は
        // index<=limit で分岐。C 保存、V はあふれ。
        Insn::Aoblss | Insn::Aobleq => {
            let s = eval(b, f, pos, 0)?;
            let lim = sext_w(read(b, &s, Width::L)?, Width::L);
            let d = eval(b, f, pos, 1)?;
            let idx = read(b, &d, Width::L)?;
            let (r, v, _) = add_op(idx, 1, 0, Width::L);
            write(b, &d, Width::L, r)?;
            let ni = sext_w(r, Width::L);
            if ni < lim || (f.insn == Insn::Aobleq && ni == lim) {
                branch(b, br_displ(f, 2));
            }
            cc_arith(b, r, v, psl_flag(b, psl::C), Width::L);
            iv_trap(b)?;
        }
        // sob: index -= 1。sobgeq は index>=0、sobgtr は index>0
        // で分岐。C 保存、V はあふれ。
        Insn::Sobgeq | Insn::Sobgtr => {
            let d = eval(b, f, pos, 0)?;
            let idx = read(b, &d, Width::L)?;
            let (r, v, _) = sub_op(idx, 1, 0, Width::L);
            write(b, &d, Width::L, r)?;
            let ni = sext_w(r, Width::L);
            if ni > 0 || (f.insn == Insn::Sobgeq && ni == 0) {
                branch(b, br_displ(f, 1));
            }
            cc_arith(b, r, v, psl_flag(b, psl::C), Width::L);
            iv_trap(b)?;
        }
        Insn::Bpt => return Err(trap(scb::BPT)),
        // prober/probew: mode.rb の下位 2 ビットと PSL の直前モード
        // のうち小さい特権側で、base から len バイトの先頭と末尾が
        // 読めるか（prober）/書けるか（probew）を調べる。結果は
        // Z=1 が「アクセス不可」（BEQL で違反へ分岐する用法）、
        // N=0・V=0・C 保存。この裸モデルにはページ保護がないので、
        // 両端バイトがアドレス空間で読めるかで近似する（写像の許可
        // 属性は読み書き一体とみなす）。モード値の上限検査
        // （実機の TNV fault 経路）はモデルしない。
        // Ref: SPEC-VAX-ARM（probe の項）.
        // ページ保護なし近似の記録。
        Insn::Prober | Insn::Probew => {
            let s = eval(b, f, pos, 0)?;
            let _mode = read(b, &s, Width::B)?;
            let s = eval(b, f, pos, 1)?;
            let len = read(b, &s, Width::W)? as u32;
            let base = eval_a(b, f, pos, 2)?;
            let last = base.wrapping_add(len.wrapping_sub(1));
            let ok = len == 0 || (load(b, base, 1).is_ok() && load(b, last, 1).is_ok());
            cc_nzvc(b, false, !ok, false, psl_flag(b, psl::C));
        }
        _ => return Ok(false),
    }
    Ok(true)
}
