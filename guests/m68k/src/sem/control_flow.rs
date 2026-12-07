// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k の分岐・ジャンプ・サブルーチン復帰・条件設定命令である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W32, W64};

use super::super::ea::{self, Ea};
use super::state::{D, ccr_ref, illegal, pop, push_l, sr_bit, write_ea};

/// 変位の評価。disp8=0 は 16bit 拡張語、それ以外は sext8
///（0xFF は byte 変位 -1。32bit 変位は 020 以降の仕様）。
/// 戻り値は (符号付き変位, 消費拡張語数)。
// Ref: SPEC-M68K-PRM (Rev 1) §BRA/BSR/Bcc.
fn disp_val<B: Backend>(b: &mut B, w: u64, pc: u64) -> Result<(B::V<W32>, u32), B::Exit> {
    let d8 = (w & 0xFF) as u8;
    if d8 == 0 {
        let (e, ni) = ea::eval(b, 7, 4, 2, pc + 2)?;
        let v = match e {
            Ea::Imm(v) => v,
            _ => unreachable!("mode7 reg4 は Imm"),
        };
        // 符号拡張は W32 内で 16 ビット左→算術右。
        let k = b.konst::<W32>(16);
        let s = b.shl(v, k);
        let sv = b.shr_a(s, k);
        Ok((sv, ni))
    } else if d8 == 0xFF && b.param::<crate::Bdisp32Param>() {
        // 68020+: 32 ビット変位（2 拡張語）。
        let (e, ni) = ea::eval(b, 7, 4, 4, pc + 2)?;
        let v = match e {
            Ea::Imm(v) => v,
            _ => unreachable!("mode7 reg4 は Imm"),
        };
        Ok((v, ni))
    } else {
        let sv = b.konst::<W32>((d8 as i8) as i32 as u32);
        Ok((sv, 0))
    }
}

/// 条件評価。cc=0/1 は T/F（常に真/偽）、2..15 は C/V/Z/N の論理合成。
// Ref: SPEC-M68K-PRM (Rev 1) §Condition Code Computation.
fn cond_eval<B: Backend>(b: &mut B, cc: u8) -> B::B {
    // bcc では 2..=15、scc/dbcc では 0（T=真）と 1（F=偽）も来る。
    if cc < 2 {
        // cc=0 は常に真、cc=1 は常に偽。
        let c = b.konst::<W32>(u32::from(1 - cc));
        let z = b.konst::<W32>(0);
        return b.cmp(Cmp::Ne, c, z);
    }
    let ccr = b.get(ccr_ref());
    let c32 = b.zext::<W8, W32>(ccr);
    let one = b.konst::<W32>(1);
    let bit = |b: &mut B, k: u32| {
        let kk = b.konst::<W32>(k);
        let s = b.shr_l(c32, kk);
        b.and(s, one)
    };
    let c0 = bit(b, sr_bit::C);
    let v1 = bit(b, sr_bit::V);
    let z2 = bit(b, sr_bit::Z);
    let n3 = bit(b, sr_bit::N);
    let nc = b.xor(c0, one);
    let nv = b.xor(v1, one);
    let nz = b.xor(z2, one);
    let nn = b.xor(n3, one);
    // n==v は n^v の否定。
    let nxv = b.xor(n3, v1);
    let eqnv = b.xor(nxv, one);
    let cv = match cc {
        2 => b.and(nc, nz),    // hi: !c && !z
        3 => b.or(c0, z2),     // ls: c || z
        4 => nc,               // cc/hs: !c
        5 => c0,               // cs/lo: c
        6 => nz,               // ne
        7 => z2,               // eq
        8 => nv,               // vc
        9 => v1,               // vs
        10 => nn,              // pl
        11 => n3,              // mi
        12 => eqnv,            // ge: n==v
        13 => nxv,             // lt: n!=v
        14 => b.and(eqnv, nz), // gt: n==v && !z
        _ => b.or(z2, nxv),    // le: z || n!=v
    };
    let zero = b.konst::<W32>(0);
    b.cmp(Cmp::Ne, cv, zero)
}

/// bra/bsr/bcc。分岐先は pc+2+変位（32bit 折り返し）。
/// bsr は戻りアドレス（命令の次）を push してから飛ぶ。
// Ref: SPEC-M68K-PRM (Rev 1) §BRA/BSR/Bcc.
pub(super) fn branch_rel<B: Backend>(
    b: &mut B,
    w: u64,
    pc: u64,
    cc: Option<u8>,
    link: bool,
) -> Flow<B> {
    let (dv, ni) = disp_val(b, w, pc)?;
    let base = b.konst::<W32>(pc.wrapping_add(2) as u32);
    let t32 = b.add(base, dv);
    let t64 = b.zext::<W32, W64>(t32);
    if link {
        let ret = b.konst::<W32>(pc.wrapping_add(2 + u64::from(ni) * 2) as u32);
        push_l(b, ret)?;
    }
    if let Some(cc) = cc {
        let c = cond_eval(b, cc);
        b.if_then_else(
            c,
            |bb| {
                bb.jump(t64);
                Ok(())
            },
            |_| Ok(()),
        )
    } else {
        b.jump(t64);
        Ok(())
    }
}

/// jmp/jsr。EA は制御モードのみ（indirect/disp/絶対/PC 相対）。
// Ref: SPEC-M68K-PRM (Rev 1) §JMP/JSR.
pub(super) fn jmp_jsr<B: Backend>(b: &mut B, w: u64, pc: u64, link: bool) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let ctrl = emode == 2 || emode == 5 || emode == 6 || (emode == 7 && ereg <= 3);
    if !ctrl {
        return Err(illegal(b));
    }
    let extv = b.konst::<W64>(pc + 2);
    let (e, _ni, cnt) = ea::eval_full_v(b, emode, ereg, 4, extv)?;
    let a = match e {
        Ea::Addr(a) => a,
        _ => unreachable!("制御 EA は Addr"),
    };
    if link {
        // リンク先は命令末尾。full 形式 EA で語数が動的なので
        // シンボリック語数から求める。
        let two = b.konst::<W32>(2);
        let nbytes = b.mul(cnt, two);
        let base = b.konst::<W32>((pc + 2) as u32);
        let ret = b.add(base, nbytes);
        push_l(b, ret)?;
    }
    b.jump(a);
    Ok(())
}

/// rts。(SP)+ の long を PC へ。
// Ref: SPEC-M68K-PRM (Rev 1) §RTS.
pub(super) fn rts<B: Backend>(b: &mut B) -> Flow<B> {
    let v = pop(b, 4)?;
    let v64 = b.zext::<W32, W64>(v);
    b.jump(v64);
    Ok(())
}

/// rtr。(SP)+ の word を CCR へ、続く long を PC へ。
// Ref: SPEC-M68K-PRM (Rev 1) §RTR.
pub(super) fn rtr<B: Backend>(b: &mut B) -> Flow<B> {
    let cc = pop(b, 2)?;
    let cc8 = b.trunc::<W32, W8>(cc);
    // CCR は 5 ビットのみ実装。スタックの上位 3 ビットは捨てる。
    let m = b.konst::<W8>(0x1F);
    let v = b.and(cc8, m);
    b.set(ccr_ref(), v);
    let v = pop(b, 4)?;
    let v64 = b.zext::<W32, W64>(v);
    b.jump(v64);
    Ok(())
}

/// scc。条件が真なら EA byte=0xFF、偽なら 0x00。旗不変。
/// EA は data alterable（emode=1 は dbcc 空間として decode で排他済み）。
// Ref: SPEC-M68K-PRM (Rev 1) §Scc.
pub(super) fn scc<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    debug_assert!(emode != 1);
    if emode == 7 && ereg >= 2 {
        return Err(illegal(b));
    }
    let (e, _n) = ea::eval(b, emode, ereg, 1, pc + 2)?;
    let c = cond_eval(b, ((w >> 8) & 0xF) as u8);
    let ff = b.konst::<W32>(0xFF);
    let zz = b.konst::<W32>(0);
    let v = b.select(c, ff, zz);
    write_ea(b, &e, 1, v)
}

/// dbcc。条件が真なら何もしない。偽なら Dn の下位 word を 1 減らし、
/// 結果が 0xFFFF でなければ pc+2+disp16 へ分岐する。
// Ref: SPEC-M68K-PRM (Rev 1) §DBcc.
pub(super) fn dbcc<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let (e, _i) = ea::eval(b, 7, 4, 2, pc + 2)?;
    let v = match e {
        Ea::Imm(v) => v,
        _ => unreachable!("mode7 reg4 は Imm"),
    };
    let k = b.konst::<W32>(16);
    let s = b.shl(v, k);
    let disp = b.shr_a(s, k);
    let c = cond_eval(b, ((w >> 8) & 0xF) as u8);
    let base = b.konst::<W32>(pc.wrapping_add(2) as u32);
    let t32 = b.add(base, disp);
    let t64 = b.zext::<W32, W64>(t32);
    b.if_then_else(
        c,
        |_| Ok(()),
        |bb| {
            let d = bb.get(D(rn).state());
            let mk = bb.konst::<W32>(0xFFFF);
            let hik = bb.konst::<W32>(0xFFFF_0000);
            let hi = bb.and(d, hik);
            let lo = bb.and(d, mk);
            let one = bb.konst::<W32>(1);
            let lm1 = bb.sub(lo, one);
            let lo1 = bb.and(lm1, mk);
            let d2 = bb.or(hi, lo1);
            bb.set(D(rn).state(), d2);
            let not_ff = bb.cmp(Cmp::Ne, lo1, mk);
            bb.if_then_else(
                not_ff,
                |bbb| {
                    bbb.jump(t64);
                    Ok(())
                },
                |_| Ok(()),
            )
        },
    )
}
