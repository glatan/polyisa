// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k の特権制御・ステータスレジスタ・例外配送処理である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W8, W16, W32, W64};

use super::super::ea;
use super::state::{
    D, Ssp, Usp, areg, ccr_ref, drd, dwr, illegal, read_ea, set_areg, sr_bit, sr_ref, write_ea,
};

/// C13: trapv。V 旗が立っていればベクタ 7。
// Ref: SPEC-M68K-PRM (Rev 1) §TRAPV.
pub(super) fn trapv<B: Backend>(b: &mut B) -> Flow<B> {
    let sr = b.get(sr_ref());
    let vm = b.konst::<W32>(1 << sr_bit::V);
    let vb = b.and(sr, vm);
    let z = b.konst::<W32>(0);
    let has_v = b.cmp(Cmp::Ne, vb, z);
    b.if_then_else(
        has_v,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::Trap,
                code: 7,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |_| Ok(()),
    )
}

/// 特権違反（ベクタ 8）を発生させる。
// Ref: SPEC-M68K-PRM (Rev 1) §Exception Processing.
fn privilege<B: Backend>(b: &mut B) -> B::Exit {
    b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 8,
        addr: None,
        in_delay_slot: false,
    })
}

/// S 旗が立っているかを返す。
fn is_super<B: Backend>(b: &mut B) -> B::B {
    let sr = b.get(sr_ref());
    let sm = b.konst::<W32>(1 << sr_bit::S);
    let sb = b.and(sr, sm);
    let z = b.konst::<W32>(0);
    b.cmp(Cmp::Ne, sb, z)
}

/// C13: reset。特権命令。ユーザモードではベクタ 8。
/// S=1 では外部リセット線を下げるが、CPU 状態への影響はない。
// Ref: SPEC-M68K-PRM (Rev 1) §RESET.
pub(super) fn reset<B: Backend>(b: &mut B) -> Flow<B> {
    let sup = is_super(b);
    b.if_then_else(sup, |_| Ok(()), |bb| Err(privilege(bb)))
}

/// C13: chk <ea>,Dn。Dn の下位 word を符号付きで上限と比較する。
/// Dn<0 なら N=1 でベクタ 6、Dn>上限なら N=0 でベクタ 6。
// Ref: SPEC-M68K-PRM (Rev 1) §CHK.
pub(super) fn chk<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 {
        return Err(illegal(b));
    }
    let dn = ea::dest_reg(w);
    let (e, _n) = ea::eval(b, emode, ereg, 2, pc + 2)?;
    let ub16 = read_ea(b, &e, 2)?;
    let dw = {
        let v = b.get(D(dn).state());
        let m = b.konst::<W32>(0xFFFF);
        b.and(v, m)
    };
    let ubw = b.trunc::<W32, W16>(ub16);
    let ub = b.sext::<W16, W32>(ubw);
    let d16 = b.trunc::<W32, W16>(dw);
    let d = b.sext::<W16, W32>(d16);
    let z = b.konst::<W32>(0);
    let neg = b.cmp(Cmp::LtS, d, z);
    let over = b.cmp(Cmp::GtS, d, ub);
    // SST 実測: CHK は通過・トラップに関わらず NZVC=0 にし、
    // Dn<0 のときだけ N=1 になる（トラップ時に積まれる SR も
    // この値）。X のみ保持する。
    let ccr = b.get(ccr_ref());
    let xm = b.konst::<W8>(1 << sr_bit::X);
    let kept = b.and(ccr, xm);
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zw = b.konst::<W8>(0);
    let nbit = b.select(neg, nk, zw);
    let out = b.or(kept, nbit);
    b.set(ccr_ref(), out);
    b.if_then_else(
        neg,
        |bb| {
            Err(bb.raise(GuestException {
                kind: ExceptionKind::Trap,
                // m68k 例外ベクタ 6（CHK）。
                code: 6,
                addr: None,
                in_delay_slot: false,
            }))
        },
        |bb| {
            bb.if_then_else(
                over,
                |cb| {
                    Err(cb.raise(GuestException {
                        kind: ExceptionKind::Trap,
                        code: 6,
                        addr: None,
                        in_delay_slot: false,
                    }))
                },
                |_| Ok(()),
            )
        },
    )
}

/// C13: move <ea>,ccr。ソース byte の下位5ビットを CCR へ。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVE to CCR.
pub(super) fn mv2ccr<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 {
        return Err(illegal(b));
    }
    // 実機は word 読み（奇数 EA でアドレスエラー）。下位 byte のみ使う。
    let (e, _n) = ea::eval(b, emode, ereg, 2, pc + 2)?;
    let v = read_ea(b, &e, 2)?;
    let m = b.konst::<W32>(0x1F);
    let v5 = b.and(v, m);
    let ccr = b.get(ccr_ref());
    let km = b.konst::<W8>(0xE0);
    let keep = b.and(ccr, km);
    let v8 = b.trunc::<W32, W8>(v5);
    let out = b.or(keep, v8);
    b.set(ccr_ref(), out);
    Ok(())
}

/// C13: move <ea>,sr。特権命令。S=1 なら word を SR へ（実装ビットのみ）。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVE to SR.
pub(super) fn mv2sr<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    // An 上限の illegal は特権検査より先（エミュレータ慣習の
    // デコード時判定に合わせる。実機の例外優先順位は SST 非検証）。
    if emode == 1 {
        return Err(illegal(b));
    }
    let sup = is_super(b);
    b.if_then_else(
        sup,
        |bb| {
            let (e, _n) = ea::eval(bb, emode, ereg, 2, pc + 2)?;
            let v = read_ea(bb, &e, 2)?;
            let m = bb.konst::<W32>(0xA71F);
            let out = bb.and(v, m);
            bb.set(sr_ref(), out);
            Ok(())
        },
        |bb| Err(privilege(bb)),
    )
}

/// C14: rte。特権命令。スタックから [sr][pc] を復元する。
/// 実装ビットのみ復元（0xA71F）。復元後の SR.S で A7 が切り替わる。
// Ref: SPEC-M68K-PRM (Rev 1) §RTE.
pub(super) fn rte<B: Backend>(b: &mut B) -> Flow<B> {
    let sup = is_super(b);
    b.if_then_else(
        sup,
        |bb| {
            let ssp = bb.get(Ssp.state());
            let a = bb.zext::<W32, W64>(ssp);
            let __da0 = drd(bb);
            let sr16 = bb.load::<W16>(a, __da0)?;
            let two = bb.konst::<W64>(2);
            let a2 = bb.add(a, two);
            let __da0 = drd(bb);
            let phi = bb.load::<W16>(a2, __da0)?;
            let four = bb.konst::<W64>(4);
            let a4 = bb.add(a, four);
            let __da0 = drd(bb);
            let plo = bb.load::<W16>(a4, __da0)?;
            let six = bb.konst::<W32>(6);
            let ns = bb.add(ssp, six);
            bb.set(Ssp.state(), ns);
            let sr32 = bb.zext::<W16, W32>(sr16);
            let m = bb.konst::<W32>(0xA71F);
            let sr = bb.and(sr32, m);
            bb.set(sr_ref(), sr);
            let phi32 = bb.zext::<W16, W32>(phi);
            let sh = bb.konst::<W32>(16);
            let hi_sh = bb.shl(phi32, sh);
            let plo32 = bb.zext::<W16, W32>(plo);
            let pc = bb.or(hi_sh, plo32);
            let pc64 = bb.zext::<W32, W64>(pc);
            bb.jump(pc64);
            Ok(())
        },
        |bb| Err(privilege(bb)),
    )
}

/// C14: stop #imm。特権命令。即値語を SR に読み込み CPU を停止する。
/// 停止は pc を進めないことで表す（割り込みで目覚める経路は OS 層）。
// Ref: SPEC-M68K-PRM (Rev 1) §STOP.
pub(super) fn stop<B: Backend>(b: &mut B, _w: u64, pc: u64) -> Flow<B> {
    let sup = is_super(b);
    b.if_then_else(
        sup,
        |bb| {
            let a = bb.konst::<W64>(pc + 2);
            let imm = bb.load::<W16>(a, ea::FETCH)?;
            let imm32 = bb.zext::<W16, W32>(imm);
            let m = bb.konst::<W32>(0xA71F);
            let out = bb.and(imm32, m);
            bb.set(sr_ref(), out);
            let h64 = bb.konst::<W64>(pc);
            bb.jump(h64);
            Ok(())
        },
        |bb| Err(privilege(bb)),
    )
}

/// C14: move usp,An / move An,usp。特権命令。`to_usp` なら An→USP。
/// An=7 は実行時の SR.S が選ぶ側（S=1 で来るので SSP）を指す。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVE USP.
pub(super) fn mvusp<B: Backend>(b: &mut B, w: u64, to_usp: bool) -> Flow<B> {
    let sup = is_super(b);
    b.if_then_else(
        sup,
        |bb| {
            let n = ea::ea_reg(w);
            if to_usp {
                let v = areg(bb, n);
                bb.set(Usp.state(), v);
            } else {
                let v = bb.get(Usp.state());
                set_areg(bb, n, v)?;
            }
            Ok(())
        },
        |bb| Err(privilege(bb)),
    )
}

/// 例外配送: 6 バイトフレーム [sr][pc hi][pc lo] を SSP に積み、
/// S=1/T=0 にしてベクタを読みハンドラへジャンプする。
/// `exec` が `Err(Trap)` で返したときドライバが呼ぶ。
/// 積み PC はベクタ番号で規則が分かれる:
///   5（ゼロ除算）/6（CHK）/7（TRAPV）/32-47（TRAP）→ 次命令先頭
///   4（illegal）/8（特権）/10-11（line）→ 命令自身の先頭
/// 上記以外のベクタ（trace=9・割り込み 24-31 等）も実機では次命令
/// 先頭だが、それらを発生させる経路はまだない。アドレスエラー
/// （14 バイトフレーム）は未接続。
// Ref: SPEC-M68K-PRM (Rev 1) §Exception Processing.
pub fn deliver<B: Backend>(b: &mut B, code: u32, head: u64, len: u64) -> Flow<B> {
    let stacked = if matches!(code, 5 | 6 | 7 | 32..=47) {
        head + len
    } else {
        head
    };
    let sr = b.get(sr_ref());
    let ssp = b.get(Ssp.state());
    let six = b.konst::<W32>(6);
    let ns = b.sub(ssp, six);
    let na = b.zext::<W32, W64>(ns);
    let sr16 = b.trunc::<W32, W16>(sr);
    let __da0 = dwr(b);
    b.store::<W16>(na, sr16, __da0)?;
    let sp64 = b.konst::<W64>(stacked);
    let sixteen = b.konst::<W64>(16);
    let phi64 = b.shr_l(sp64, sixteen);
    let phi = b.trunc::<W64, W16>(phi64);
    let two = b.konst::<W64>(2);
    let a2 = b.add(na, two);
    let __da0 = dwr(b);
    b.store::<W16>(a2, phi, __da0)?;
    let plo = b.trunc::<W64, W16>(sp64);
    let four = b.konst::<W64>(4);
    let a4 = b.add(na, four);
    let __da0 = dwr(b);
    b.store::<W16>(a4, plo, __da0)?;
    b.set(Ssp.state(), ns);
    // 例外エントリは S=1・T=0（フレームには配送前の sr を積んだ）。
    let tm = b.konst::<W32>(0xFFFF & !0x8000);
    let cleared = b.and(sr, tm);
    let sm = b.konst::<W32>(0x2000);
    let new_sr = b.or(cleared, sm);
    b.set(sr_ref(), new_sr);
    // ベクタ読み出し（code*4、68000 は word×2）。
    let vc = b.konst::<W64>(u64::from(code) * 4);
    let __da0 = drd(b);
    let vhi = b.load::<W16>(vc, __da0)?;
    let vc2 = b.add(vc, two);
    let __da0 = drd(b);
    let vlo = b.load::<W16>(vc2, __da0)?;
    let vhi32 = b.zext::<W16, W32>(vhi);
    let sh = b.konst::<W32>(16);
    let hi_sh = b.shl(vhi32, sh);
    let vlo32 = b.zext::<W16, W32>(vlo);
    let target = b.or(hi_sh, vlo32);
    let t64 = b.zext::<W32, W64>(target);
    b.jump(t64);
    Ok(())
}

/// C13: move sr,<ea>。68000 ではユーザでも可。実装ビットのみ書き出す。
// Ref: SPEC-M68K-PRM (Rev 1) §MOVE from SR.
pub(super) fn mvfrsr<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    if emode == 1 || (emode == 7 && ereg >= 2) {
        return Err(illegal(b));
    }
    // 68010 以降は特権命令（mvfrsr_priv）。68000 ではユーザでも読める。
    if b.param::<crate::MvfrsrPrivParam>() {
        let sup = is_super(b);
        return b.if_then_else(sup, |bb| mvfrsr_move(bb, w, pc), |bb| Err(privilege(bb)));
    }
    mvfrsr_move(b, w, pc)
}

fn mvfrsr_move<B: Backend>(b: &mut B, w: u64, pc: u64) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let sr = b.get(sr_ref());
    let m = b.konst::<W32>(0xA71F);
    let v = b.and(sr, m);
    let (e, _n) = ea::eval(b, emode, ereg, 2, pc + 2)?;
    write_ea(b, &e, 2, v)?;
    Ok(())
}
