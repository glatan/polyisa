// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k のデータ転送・アドレス操作・MOVEM/MOVEP 命令である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::super::ea::{self, Ea};
use super::state::{
    D, areg, ctrl_ea, drd, dwr, illegal, pop, push_l, read_ea, set_areg, set_nzvc, write_ea,
};

/// move/movea の source 読み出し → destination 書き込み。
/// movea は word source を 32 ビットに符号拡張し、旗を更新しない。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVE/MOVEA.
pub(super) fn move_<B: Backend>(b: &mut B, w: u64, pc: u64, size: u32, is_movea: bool) -> Flow<B> {
    // 宛先の legality は静的に決まるので先に弾く（実機は EA の
    // 副作用・バスアクセスより先に illegal を取る）。
    let dmode = ea::dest_mode(w);
    let dreg = ea::dest_reg(w);
    if !is_movea && dmode == 7 && dreg >= 2 {
        return Err(illegal(b));
    }
    let extv = b.konst::<W64>(pc + 2);
    let (src, _n1, cnt1) = ea::eval_full_v(b, ea::ea_mode(w), ea::ea_reg(w), size, extv)?;
    let v = read_ea(b, &src, size)?;
    if is_movea {
        let vv = if size == 2 {
            let lo = b.trunc::<W32, W16>(v);
            b.sext::<W16, W32>(lo)
        } else {
            v
        };
        return set_areg(b, dreg, vv);
    }
    // full 形式 EA は語数が動的なので、宛先拡張語の位置は
    // シンボリック語数から計算する（ext + cnt*2）。
    let c1_64 = b.zext::<W32, W64>(cnt1);
    let two = b.konst::<W64>(2);
    let cbytes = b.mul(c1_64, two);
    let dext = b.add(extv, cbytes);
    let (dst, _n2, _c2) = ea::eval_full_v(b, dmode, dreg, size, dext)?;
    write_ea(b, &dst, size, v)?;
    set_nzvc(b, v, size);
    Ok(())
}

/// moveq: 8 ビット即値を符号拡張して Dn に置く。旗は N/Z 更新・V/C 0。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVEQ.
pub(super) fn moveq<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    let dreg = ea::dest_reg(w);
    let imm = b.konst::<W8>((w & 0xFF) as u8);
    let v = b.sext::<W8, W32>(imm);
    b.set(D(dreg).state(), v);
    set_nzvc(b, v, 4);
    Ok(())
}

/// lea。制御 EA のアドレスを An へ。旗不変。
// Ref: SPEC-M68K-PRM (Rev 1) §LEA.
pub(super) fn lea<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let a = ctrl_ea(b, w, pc)?;
    let a32 = b.trunc::<W64, W32>(a);
    set_areg(b, ea::dest_reg(w), a32)
}

/// pea。制御 EA のアドレスを long で push する。
// Ref: SPEC-M68K-PRM (Rev 1) §PEA.
pub(super) fn pea<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let a = ctrl_ea(b, w, pc)?;
    let a32 = b.trunc::<W64, W32>(a);
    push_l(b, a32)
}

/// link An,#d16: SP-=4; [SP]=An; An=SP; SP+=d16（符号付き）。
// Ref: SPEC-M68K-PRM (Rev 1) §LINK.
pub(super) fn link<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let (e, _i) = ea::eval(b, 7, 4, 2, pc + 2)?;
    let v = match e {
        Ea::Imm(v) => v,
        _ => unreachable!("mode7 reg4 は Imm"),
    };
    let rn = ea::ea_reg(w);
    let an = areg(b, rn);
    push_l(b, an)?;
    let sp = areg(b, 7);
    set_areg(b, rn, sp)?;
    let k = b.konst::<W32>(16);
    let sv = b.shl(v, k);
    let d = b.shr_a(sv, k);
    let sp2 = b.add(sp, d);
    set_areg(b, 7, sp2)
}

/// unlk An: SP=An; An=[SP]+。rn=7 は最後の書き込み（pop 値）が残る。
// Ref: SPEC-M68K-PRM (Rev 1) §UNLK.
pub(super) fn unlk<B: Backend>(b: &mut B, w: u64, _pc: u64) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let an = areg(b, rn);
    set_areg(b, 7, an)?;
    let v = pop(b, 4)?;
    set_areg(b, rn, v)
}

/// C9: exg。32 ビット全体を交換する。旗不変。
// Ref: SPEC-M68K-PRM (Rev 1) §EXG.
pub(super) fn exg<B: Backend>(b: &mut B, w: u64, src_is_a: bool, dst_is_a: bool) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let dn = ea::dest_reg(w);
    let (sx, dx) = if src_is_a && dst_is_a {
        (areg(b, dn), areg(b, rn))
    } else if dst_is_a {
        (b.get(D(dn).state()), areg(b, rn))
    } else {
        (b.get(D(dn).state()), b.get(D(rn).state()))
    };
    if src_is_a {
        set_areg(b, dn, dx)?;
    } else {
        b.set(D(dn).state(), dx);
    }
    if dst_is_a {
        set_areg(b, rn, sx)
    } else {
        b.set(D(rn).state(), sx);
        Ok(())
    }
}

/// swap Dn。上位 word と下位 word を交換。N/Z 更新・V/C 0・X 不変。
// Ref: SPEC-M68K-PRM (Rev 1) §SWAP.
pub(super) fn swap_<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let d = b.get(D(rn).state());
    let k = b.konst::<W32>(16);
    let hi = b.shl(d, k);
    let lo = b.shr_l(d, k);
    let r = b.or(hi, lo);
    b.set(D(rn).state(), r);
    set_nzvc(b, r, 4);
    Ok(())
}

/// ext.w/ext.l。byte→word / word→long の符号拡張。
/// ext.w は上位 word を保持する。N/Z 更新・V/C 0・X 不変。
// Ref: SPEC-M68K-PRM (Rev 1) §EXT.
pub(super) fn ext_<B: Backend>(b: &mut B, w: u64, long: bool) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let d = b.get(D(rn).state());
    let r = if long {
        let lo = b.trunc::<W32, W16>(d);
        b.sext::<W16, W32>(lo)
    } else {
        let lo = b.trunc::<W32, W8>(d);
        let sw = b.sext::<W8, W16>(lo);
        let zw = b.zext::<W16, W32>(sw);
        let mk = b.konst::<W32>(0xFFFF_0000);
        let hi = b.and(d, mk);
        b.or(hi, zw)
    };
    b.set(D(rn).state(), r);
    set_nzvc(b, r, if long { 4 } else { 2 });
    Ok(())
}

/// マスクビット i に対応するレジスタ値（i<8 なら D、8-15 なら A）。
fn mask_reg<B: Backend>(b: &mut B, i: u8) -> B::V<W32> {
    if i < 8 {
        b.get(D(i).state())
    } else {
        areg(b, i - 8)
    }
}

/// マスクビット i に対応するレジスタへ書く。
fn set_mask_reg<B: Backend>(b: &mut B, i: u8, v: B::V<W32>) -> Flow<B> {
    if i < 8 {
        b.set(D(i).state(), v);
        Ok(())
    } else {
        set_areg(b, i - 8, v)
    }
}

/// 拡張語のレジスタマスクを読む（命令語の直後、EA 拡張語より先）。
fn movem_mask<B: Backend>(b: &mut B, pc: u64) -> Result<B::V<W32>, B::Exit> {
    let (e, _x) = ea::eval(b, 7, 4, 2, pc + 2)?;
    match e {
        Ea::Imm(v) => Ok(v),
        _ => unreachable!("mode7 reg4 は Imm"),
    }
}

/// C10: movem reg→mem。EA は (An),-(An),d16(An),d8(An,Xn),abs のみ。
/// -(An) ではマスクを反転解釈（bit0=A7…bit15=D0）し、1語ごとに
/// アドレスを減らしながら書く。終了時に An を更新する。旗不変。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVEM.
pub(super) fn movem_r2m<B: Backend>(b: &mut B, w: u64, pc: u64, size: u32) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let legal = matches!(emode, 2 | 4 | 5 | 6) || (emode == 7 && ereg <= 1);
    if !legal {
        return Err(illegal(b));
    }
    // -(An) の EA 評価には An の自動デクリメント副作用があるが、
    // movem は転送全体を自前で進めるため副作用なしの mode2 で
    // 基底を読む（格納される An 自身の値も減算前のものになる）。
    let (e, _ni) = ea::eval(b, if emode == 4 { 2 } else { emode }, ereg, 4, pc + 4)?;
    let base = match e {
        Ea::Addr(a) => a,
        _ => unreachable!("memory EA は Addr"),
    };
    let mask = movem_mask(b, pc)?;
    // アドレス列を純演算で先に決め、ビットごとの probe で全範囲の
    // アクセス可否を確かめてから書き込む（例外一貫性規約）。
    let mut sets = Vec::with_capacity(16);
    let mut addrs = Vec::with_capacity(16);
    let mut addr = base;
    for i in 0..16u8 {
        let bit = b.konst::<W32>(1 << i);
        let bi = b.and(mask, bit);
        let z = b.konst::<W32>(0);
        let set = b.cmp(Cmp::Ne, bi, z);
        let sz = b.konst::<W64>(u64::from(size));
        let z64 = b.konst::<W64>(0);
        let dv = b.select(set, sz, z64);
        if emode == 4 {
            addr = b.sub(addr, dv);
            addrs.push(addr);
        } else {
            addrs.push(addr);
            addr = b.add(addr, dv);
        }
        sets.push(set);
    }
    for i in 0..16usize {
        b.if_then_else(
            sets[i],
            |bb| {
                let __da0 = dwr(bb);
                bb.probe(addrs[i], size, __da0)?;
                Ok(())
            },
            |_| Ok(()),
        )?;
    }
    for i in 0..16usize {
        let rn = if emode == 4 { 15 - i as u8 } else { i as u8 };
        // -(An) で基底の An がマスクに含まれるとき、68000/68010 は
        // 初期値を、68020 以降は初期値 - オペランドサイズを格納する
        // （movem_base パラメータ）。An の更新は転送後に行うため
        // mask_reg で読める値はどちらの世代でも初期値。
        // Ref: SPEC-M68K-PRM (Rev 1) §MOVEM.
        let rv = if emode == 4 && rn == ereg + 8 && b.param::<crate::MovemBaseParam>() == 1 {
            let sz = b.konst::<W64>(u64::from(size));
            let v = b.sub(base, sz);
            b.trunc::<W64, W32>(v)
        } else {
            mask_reg(b, rn)
        };
        let a = addrs[i];
        b.if_then_else(
            sets[i],
            |bb| {
                if size == 2 {
                    let v = bb.trunc::<W32, W16>(rv);
                    let __da0 = dwr(bb);
                    bb.store::<W16>(a, v, __da0)
                } else {
                    let sh = bb.konst::<W32>(16);
                    let hi32 = bb.shr_l(rv, sh);
                    let hi = bb.trunc::<W32, W16>(hi32);
                    let __da0 = dwr(bb);
                    bb.store::<W16>(a, hi, __da0)?;
                    let lo = bb.trunc::<W32, W16>(rv);
                    let two = bb.konst::<W64>(2);
                    let a2 = bb.add(a, two);
                    let __da0 = dwr(bb);
                    bb.store::<W16>(a2, lo, __da0)
                }
            },
            |_| Ok(()),
        )?;
    }
    if emode == 4 {
        let a32 = b.trunc::<W64, W32>(addr);
        set_areg(b, ereg, a32)?;
    }
    Ok(())
}

/// C10: movem mem→reg。EA は (An),(An)+,d16,d8,abs,PC相対。
/// .w は word を符号拡張して格納する。(An)+ は終了時に An を更新。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVEM.
pub(super) fn movem_m2r<B: Backend>(b: &mut B, w: u64, pc: u64, size: u32) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let legal = matches!(emode, 2 | 3 | 5 | 6) || (emode == 7 && ereg <= 3);
    if !legal {
        return Err(illegal(b));
    }
    // (An)+ も同じく自動インクリメントの副作用を避けて mode2 で読む。
    let (e, _ni) = ea::eval(b, if emode == 3 { 2 } else { emode }, ereg, 4, pc + 4)?;
    let base = match e {
        Ea::Addr(a) => a,
        _ => unreachable!("memory EA は Addr"),
    };
    let mask = movem_mask(b, pc)?;
    // ロードをすべて先に済ませてからレジスタを書く（例外一貫性規約）。
    let mut sets = Vec::with_capacity(16);
    let mut addrs = Vec::with_capacity(16);
    let mut addr = base;
    for i in 0..16u8 {
        let bit = b.konst::<W32>(1 << i);
        let bi = b.and(mask, bit);
        let z = b.konst::<W32>(0);
        let set = b.cmp(Cmp::Ne, bi, z);
        let sz = b.konst::<W64>(u64::from(size));
        let z64 = b.konst::<W64>(0);
        let dv = b.select(set, sz, z64);
        addrs.push(addr);
        sets.push(set);
        addr = b.add(addr, dv);
    }
    let zero = b.konst::<W32>(0);
    let mut vals = [zero; 16];
    for i in 0..16usize {
        let a = addrs[i];
        b.if_then_else(
            sets[i],
            |bb| {
                vals[i] = if size == 2 {
                    let __da0 = drd(bb);
                    let w16 = bb.load::<W16>(a, __da0)?;
                    bb.sext::<W16, W32>(w16)
                } else {
                    let __da0 = drd(bb);
                    let hi = bb.load::<W16>(a, __da0)?;
                    let two = bb.konst::<W64>(2);
                    let a2 = bb.add(a, two);
                    let __da0 = drd(bb);
                    let lo = bb.load::<W16>(a2, __da0)?;
                    let hi32 = bb.zext::<W16, W32>(hi);
                    let sh = bb.konst::<W32>(16);
                    let hs = bb.shl(hi32, sh);
                    let lo32 = bb.zext::<W16, W32>(lo);
                    bb.or(hs, lo32)
                };
                Ok(())
            },
            |_| Ok(()),
        )?;
    }
    for i in 0..16usize {
        let v = vals[i];
        b.if_then_else(sets[i], |bb| set_mask_reg(bb, i as u8, v), |_| Ok(()))?;
    }
    if emode == 3 {
        let a32 = b.trunc::<W64, W32>(addr);
        set_areg(b, ereg, a32)?;
    }
    Ok(())
}

/// C10: movep。交互 byte 転送（a+0,+2,+4,+6 の byte アクセス）。
/// .w は Dx の下位 word のみ、.l は全体。旗不変。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVEP.
pub(super) fn movep<B: Backend>(
    b: &mut B,
    w: u64,
    pc: u64,
    size: u32,
    mem_to_reg: bool,
) -> Flow<B> {
    let dx = ea::dest_reg(w);
    let ay = ea::ea_reg(w);
    let (e, _i) = ea::eval(b, 7, 4, 2, pc + 2)?;
    let dv = match e {
        Ea::Imm(v) => v,
        _ => unreachable!("mode7 reg4 は Imm"),
    };
    let k = b.konst::<W32>(16);
    let sv = b.shl(dv, k);
    let sd = b.shr_a(sv, k);
    let base = areg(b, ay);
    let ea32 = b.add(base, sd);
    let addr = b.zext::<W32, W64>(ea32);
    let d = b.get(D(dx).state());
    if mem_to_reg {
        let mut acc = if size == 2 {
            let mk = b.konst::<W32>(0xFFFF_0000);
            b.and(d, mk)
        } else {
            b.konst::<W32>(0)
        };
        for i in 0..size {
            let off = b.konst::<W64>(u64::from(i) * 2);
            let a = b.add(addr, off);
            let __da0 = drd(b);
            let byte = b.load::<W8>(a, __da0)?;
            let b32 = b.zext::<W8, W32>(byte);
            let sh = b.konst::<W32>((size - 1 - i) * 8);
            let part = b.shl(b32, sh);
            acc = b.or(acc, part);
        }
        b.set(D(dx).state(), acc);
        Ok(())
    } else {
        for i in 0..size {
            let sh = b.konst::<W32>((size - 1 - i) * 8);
            let v = b.shr_l(d, sh);
            let v8 = b.trunc::<W32, W8>(v);
            let off = b.konst::<W64>(u64::from(i) * 2);
            let a = b.add(addr, off);
            let __da0 = dwr(b);
            b.store::<W8>(a, v8, __da0)?;
        }
        Ok(())
    }
}

/// extb.l dn（0x49C0+n）。byte→long 符号拡張。68020+。
// Ref: SPEC-M68K-UM (MC68020) §EXTB.
pub(super) fn extb_l<B: Backend>(b: &mut B, w: u64) -> Flow<B> {
    let rn = ea::ea_reg(w);
    let d = b.get(D(rn).state());
    let lo = b.trunc::<W32, W8>(d);
    let r = b.sext::<W8, W32>(lo);
    b.set(D(rn).state(), r);
    set_nzvc(b, r, 4);
    Ok(())
}
