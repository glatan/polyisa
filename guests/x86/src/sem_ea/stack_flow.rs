// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! スタック操作・制御フロー・実モード far 転移・文字列命令（`push`・`pop`・`call`・`ret`・`jcc`・`str_op` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::gpr_alu::{cc, rd_any, rd_w, wr_w};
use crate::MapDec;
use crate::decode::{self, Hw, Rm};
use crate::sem::{self, Gpr, eflags_ref, eip_ref, read_of, read_zf, update_sub_flags};

/// PUSH r/m（v は値幅。スタックは osize 幅）。
/// PUSH。被演算子は w 幅、スタックポインタの演算は `sa` 幅（16=SP/32=ESP/64=RSP）。
/// `sseg` は SS の基底（実モードではセレクタ<<4、フラットでは 0）。
pub fn push_v<B: Backend>(b: &mut B, w: u8, v64: B::V<W64>, sa: u8, sseg: u64) -> Flow<B> {
    let sp = Gpr(4);
    let sz = u64::from(w / 8);
    let sg = b.konst::<W64>(sseg);
    // sa==16 では SP の更新をストアの後に遅らせる（限界例外で SP が
    // 変わらないようにするため）。
    let (a, np16, off) = match sa {
        16 => {
            let k = b.konst::<W32>(sz as u32);
            let cur: B::V<W32> = b.get(sp.state());
            let np32 = b.sub::<W32>(cur, k);
            // SP は下位 16 ビットだけ。上位は保持する。
            let m16 = b.konst::<W32>(0xFFFF);
            let lo = b.and::<W32>(np32, m16);
            let nm = b.konst::<W32>(0xFFFF_0000);
            let hi = b.and::<W32>(cur, nm);
            let np = b.or::<W32>(hi, lo);
            let off = b.zext::<W32, W64>(lo);
            (b.add::<W64>(off, sg), Some(np), off)
        }
        64 => {
            let k = b.konst::<W64>(sz);
            let cur = sem::read64(b, sp);
            let np = b.sub::<W64>(cur, k);
            sem::write64(b, sp, np);
            (b.add::<W64>(np, sg), None, np)
        }
        _ => {
            let k = b.konst::<W32>(sz as u32);
            let cur: B::V<W32> = b.get(sp.state());
            let np = b.sub::<W32>(cur, k);
            b.set(sp.state(), np);
            let off = b.zext::<W32, W64>(np);
            (b.add::<W64>(off, sg), None, off)
        }
    };
    // 80386 のスタック書き込みも折り返したオフセットの跨ぎで
    // #SS になる（PUSHAD の逐次 push が 0xFFFE の双語で例外になる
    // SST 80386 実測）。折り返しそのものはアクセス側が行う。
    // 第 2 要素はオフセットの生値（SP は 16 ビット幅なので
    // 桁上げは起きない）。
    let wseg = (sa == 16).then_some((sseg | decode::WSEG_SS, off));
    match w {
        16 => {
            let v: B::V<W16> = b.trunc::<W64, W16>(v64);
            decode::mem_store(b, a, wseg, v)?
        }
        64 => decode::mem_store::<B, W64>(b, a, wseg, v64)?,
        _ => {
            let v: B::V<W32> = b.trunc::<W64, W32>(v64);
            decode::mem_store(b, a, wseg, v)?
        }
    }
    if let Some(np) = np16 {
        b.set(sp.state(), np);
    }
    Ok(())
}

/// PUSHA/POPA のようにスタックへ `n` 語連続アクセスする命令の限界
/// 事前検査。80286 実測では系列中のいずれかのアクセスが限界に触れる
/// とアクセス前の部分副作用は残らない（ENTER のように push を
/// 逐次コミットする命令とは異なり不可分）。`pop` なら SP から
/// +2k 目（k=0..n-1）、そうでなければ -2k 目（k=1..n）のオフセットを
/// 検査する。
pub fn stack_span_chk<B: Backend>(
    b: &mut B,
    w: u8,
    n: u32,
    pop: bool,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    // 80386 系（`fault_atomic` = ATOMIC）の PUSHA は各書き込みを
    // 個別に検査しながら逐次コミットするのでここでは検査しない
    // （POPA 側はこの関数を呼ばず、読み込みを個別に検査する）。
    if sa != 16 || (!pop && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC) {
        return Ok(());
    }
    let sp = Gpr(4);
    let cur: B::V<W32> = b.get(sp.state());
    let m16 = b.konst::<W32>(0xFFFF);
    let lo = b.and::<W32>(cur, m16);
    let lo64 = b.zext::<W32, W64>(lo);
    let lim = b.konst::<W64>(0xFFFF);
    let wseg = sseg | decode::WSEG_SS;
    let sz = u64::from(w / 8);
    for k in 0..n {
        let kk = b.konst::<W64>(u64::from(if pop { k } else { k + 1 }) * sz);
        let o = if pop {
            b.add::<W64>(lo64, kk)
        } else {
            b.sub::<W64>(lo64, kk)
        };
        // SP は 16 ビット幅なのでオフセットは 64K で折る。
        let off = b.and::<W64>(o, lim);
        match w {
            16 => decode::seg_limit_chk::<B, W16>(b, off, wseg)?,
            64 => decode::seg_limit_chk::<B, W64>(b, off, wseg)?,
            _ => decode::seg_limit_chk::<B, W32>(b, off, wseg)?,
        }
    }
    Ok(())
}

/// PUSHA/PUSHAD。`w` はオペランドサイズ。80286 系では系列中の
/// いずれかの限界違反で全書き込みが無効になる不可分検査
/// （`stack_span_chk`）。80386 系では書き込みは低位番地
/// （EDI 側）から昇順に行われ、各書き込みは個別に限界検査
/// される。違反時はそこまでの書き込みが残り、SP は命令前の
/// 値のままになる（SST 80386 実測）。
pub fn pusha<B: Backend>(b: &mut B, w: u8, sa: u8, sseg: u64) -> Flow<B> {
    if sa == 16 && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC {
        let sz = u64::from(w / 8);
        let m = b.konst::<W64>(0xFFFF);
        let nm = b.konst::<W64>(!0xFFFFu64);
        let sg = b.konst::<W64>(sseg);
        let wseg = sseg | decode::WSEG_SS;
        let cur = sem::read64(b, Gpr(4));
        let total = b.konst::<W64>(sz * 8);
        let base0 = b.sub::<W64>(cur, total);
        let base = b.and::<W64>(base0, m);
        // 格納順は EDI, ESI, EBP, 元の ESP, EBX, EDX, ECX, EAX。
        for (k, g) in [7u8, 6, 5, 4, 3, 2, 1, 0].iter().enumerate() {
            let kk = b.konst::<W64>(k as u64 * sz);
            let o = b.add::<W64>(base, kk);
            let off = b.and::<W64>(o, m);
            let a = b.add::<W64>(off, sg);
            let ws = Some((wseg, off));
            let v64 = if *g == 4 {
                cur
            } else {
                sem::read64(b, Gpr(*g))
            };
            match w {
                16 => {
                    let v: B::V<W16> = b.trunc::<W64, W16>(v64);
                    decode::mem_store(b, a, ws, v)?;
                }
                _ => {
                    let v: B::V<W32> = b.trunc::<W64, W32>(v64);
                    decode::mem_store(b, a, ws, v)?;
                }
            }
        }
        // 全書き込みの成功後に SP の下位 16 ビットだけを更新する。
        let nsp = b.sub::<W64>(cur, total);
        let lo = b.and::<W64>(nsp, m);
        let hi = b.and::<W64>(cur, nm);
        let np = b.or::<W64>(hi, lo);
        sem::write64(b, Gpr(4), np);
        return Ok(());
    }
    // EAX, ECX, EDX, EBX, 元の ESP, EBP, ESI, EDI の順。
    // ESP 枠は命令実行前の値なので push 前に採取する。
    stack_span_chk(b, w, 8, false, sa, sseg)?;
    let sp0 = sem::read64(b, Gpr(4));
    for g in 0..4u8 {
        let v = sem::read64(b, Gpr(g));
        push_v(b, w, v, sa, sseg)?;
    }
    push_v(b, w, sp0, sa, sseg)?;
    for g in 5..8u8 {
        let v = sem::read64(b, Gpr(g));
        push_v(b, w, v, sa, sseg)?;
    }
    Ok(())
}

/// POPA/POPAD。`w` はオペランドサイズ。80286 系では読み込み系列を
/// 不可分に事前検査する（違反時はレジスタ・SP を一切更新しない）。
/// 80386 系では各 pop の読み込みが個別に限界検査され、成功した
/// 分のレジスタはコミットされるが SP は最後の pop が成功するまで
/// 更新されない（SST 80386 実測）。
pub fn popa<B: Backend>(b: &mut B, w: u8, sa: u8, sseg: u64) -> Flow<B> {
    if sa == 16 && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC {
        let sz = u64::from(w / 8);
        let m = b.konst::<W64>(0xFFFF);
        let nm = b.konst::<W64>(!0xFFFFu64);
        let sg = b.konst::<W64>(sseg);
        let wseg = sseg | decode::WSEG_SS;
        let cur = sem::read64(b, Gpr(4));
        // 読み出し順は EDI, ESI, EBP, ESP(捨てる), EBX, EDX, ECX, EAX。
        let mut esp_hi: Option<B::V<W64>> = None;
        for (k, g) in [7u8, 6, 5, 4, 3, 2, 1, 0].iter().enumerate() {
            let kk = b.konst::<W64>(k as u64 * sz);
            let lo = b.and::<W64>(cur, m);
            let o = b.add::<W64>(lo, kk);
            let off = b.and::<W64>(o, m);
            let a = b.add::<W64>(off, sg);
            let ws = Some((wseg, off));
            let v = match w {
                16 => {
                    let v: B::V<W16> = decode::mem_load(b, a, ws)?;
                    b.zext::<W16, W64>(v)
                }
                _ => {
                    let v: B::V<W32> = decode::mem_load(b, a, ws)?;
                    b.zext::<W32, W64>(v)
                }
            };
            if *g == 4 {
                esp_hi = Some(v);
                continue;
            }
            match w {
                16 => {
                    let old = sem::read64(b, Gpr(*g));
                    let hi = b.and::<W64>(old, nm);
                    let nv = b.or::<W64>(hi, v);
                    sem::write64(b, Gpr(*g), nv);
                }
                _ => {
                    let v32: B::V<W32> = b.trunc::<W64, W32>(v);
                    b.set(Gpr(*g).state(), v32);
                }
            }
        }
        // 全読み出しの成功後に SP の下位 16 ビットだけを進める。
        // POPAD では ESP スロットの双語の上位 16 ビットが ESP の
        // 上位に載る（下位は SP+32 のまま。SST 80386 実測）。
        let total = b.konst::<W64>(sz * 8);
        let nsp = b.add::<W64>(cur, total);
        let lo = b.and::<W64>(nsp, m);
        let hi = match (w, esp_hi) {
            (32, Some(v)) => b.and::<W64>(v, nm),
            _ => b.and::<W64>(cur, nm),
        };
        let np = b.or::<W64>(hi, lo);
        sem::write64(b, Gpr(4), np);
        return Ok(());
    }
    // EDI, ESI, EBP, (ESP は捨てる), EBX, EDX, ECX, EAX。
    stack_span_chk(b, w, 8, true, sa, sseg)?;
    for g in [7u8, 6, 5, 4, 3, 2, 1, 0] {
        let v = pop_v(b, w, sa, sseg)?;
        if g == 4 {
            continue;
        }
        match w {
            16 => {
                let m = b.konst::<W64>(0xFFFF_0000);
                let old = sem::read64(b, Gpr(g));
                let hi = b.and::<W64>(old, m);
                let nv = b.or::<W64>(hi, v);
                sem::write64(b, Gpr(g), nv);
            }
            64 => {
                let v64: B::V<W64> = v;
                sem::write64(b, Gpr(g), v64);
            }
            _ => {
                let v32: B::V<W32> = b.trunc::<W64, W32>(v);
                b.set(Gpr(g).state(), v32);
            }
        }
    }
    Ok(())
}

/// POP → 値幅 w で返す。ポインタ演算は `sa` 幅、読み込み番地は `sseg`+SP。
pub fn pop_v<B: Backend>(b: &mut B, w: u8, sa: u8, sseg: u64) -> Result<B::V<W64>, B::Exit> {
    let sp = Gpr(4);
    let sz = u64::from(w / 8);
    let sg = b.konst::<W64>(sseg);
    // sa==16 では SP の更新をロードの後に遅らせる（限界例外で SP が
    // 変わらないようにするため）。
    let (a, np_done, off) = match sa {
        16 => {
            let cur: B::V<W32> = b.get(sp.state());
            let m16 = b.konst::<W32>(0xFFFF);
            let lo = b.and::<W32>(cur, m16);
            let off = b.zext::<W32, W64>(lo);
            let a = b.add::<W64>(off, sg);
            let k = b.konst::<W32>(sz as u32);
            let nlo0 = b.add::<W32>(lo, k);
            // SP は下位 16 ビットで折り返す（加算の桁上りは捨てる）。
            let nlo = b.and::<W32>(nlo0, m16);
            let nm = b.konst::<W32>(0xFFFF_0000);
            let hi = b.and::<W32>(cur, nm);
            let np = b.or::<W32>(hi, nlo);
            (a, np, off)
        }
        64 => {
            let cur = sem::read64(b, sp);
            let a = b.add::<W64>(cur, sg);
            let k = b.konst::<W64>(sz);
            let np = b.add::<W64>(cur, k);
            let np64 = np;
            sem::write64(b, sp, np64);
            (a, b.trunc::<W64, W32>(np), a)
        }
        _ => {
            let cur: B::V<W32> = b.get(sp.state());
            let off = b.zext::<W32, W64>(cur);
            let a = b.add::<W64>(off, sg);
            let k = b.konst::<W32>(sz as u32);
            let np = b.add::<W32>(cur, k);
            (a, np, off)
        }
    };
    if sa != 64 && sa != 16 {
        b.set(sp.state(), np_done);
    }
    let wseg = (sa == 16).then_some((sseg | decode::WSEG_SS, off));
    let v = match w {
        16 => {
            let v: B::V<W16> = decode::mem_load(b, a, wseg)?;
            b.zext::<W16, W64>(v)
        }
        64 => decode::mem_load::<B, W64>(b, a, wseg)?,
        _ => {
            let v: B::V<W32> = decode::mem_load(b, a, wseg)?;
            b.zext::<W32, W64>(v)
        }
    };
    if sa == 16 {
        b.set(sp.state(), np_done);
    }
    Ok(v)
}

/// PUSH2 Ev, vvvv（APX）。第1被演算子（vvvv）→第2被演算子（rm）の順に
/// 64 ビット値を push する。push2p の p はペアリング性能ヒントで、
/// 結果の順序は変わらない。例外条件（APX 仕様書 Table 3.4 と
/// exception class APX-EVEX-PP2）:
/// - B/V のいずれかのレジスタ id が 4（RSP）なら #UD
/// - エントリ時の RSP が 16 バイト整列でなければ #GP（書き込む
///   16 バイトがスタック上で整列する必要がある）
/// - fault 時は 2 つの書き込みのどちらもコミットされない。
///   ここでは両番地を読み probe してから書き込むことで不可分性を
///   近似し、RSP の更新は最後に一度だけ行う。
pub fn push2<B: Backend>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    sa: u8,
    sseg: u64,
    pp: bool,
) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    // RSP 被演算子の禁止は encoding 条件なので無条件に #UD。
    if d.vex_v == 4 || matches!(rm, Rm::Reg(g) if g.0 == 4) {
        return Err(b.raise(GuestException {
            kind: ExceptionKind::Undefined,
            code: 0x06,
            addr: None,
            in_delay_slot: false,
        }));
    }
    let v_rm = rd_w::<B, W64>(b, rm, d)?;
    let v_nd = sem::read64(b, Gpr(d.vex_v));
    let _ = pp;
    if sa != 64 {
        push_v(b, 64, v_nd, sa, sseg)?;
        return push_v(b, 64, v_rm, sa, sseg);
    }
    let rsp = sem::read64(b, Gpr(4));
    // 16 バイト整列の検査。違反なら #GP で、何もコミットしない。
    let align_mask = b.konst::<W64>(15);
    let low = b.and::<W64>(rsp, align_mask);
    let z64 = b.konst::<W64>(0);
    let misaligned = b.cmp::<W64>(Cmp::Ne, low, z64);
    b.if_then(misaligned, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 0x0D,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let sixteen = b.konst::<W64>(16);
    let np = b.sub::<W64>(rsp, sixteen);
    let sg = b.konst::<W64>(sseg);
    let a_lo = b.add::<W64>(np, sg);
    let eight = b.konst::<W64>(8);
    let np8 = b.add::<W64>(np, eight);
    let a_hi = b.add::<W64>(np8, sg);
    // 書き込み不可分性の近似: 両番地を先に読み probe し、
    // fault はどの書き込みより前に起こす。
    let _p1 = b.load::<W64>(a_lo, sem::DATA_READ)?;
    let _p2 = b.load::<W64>(a_hi, sem::DATA_READ)?;
    b.store::<W64>(a_hi, v_nd, sem::DATA_WRITE)?;
    b.store::<W64>(a_lo, v_rm, sem::DATA_WRITE)?;
    sem::write64(b, Gpr(4), np);
    Ok(())
}

/// POP2 Ev, vvvv（APX）。スタックトップから第1被演算子（vvvv）→
/// 第2被演算子（rm）の順に pop する。pop2p の p はペアリング性能
/// ヒントで、結果の順序は変わらない。
pub fn pop2<B: Backend>(
    b: &mut B,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    sa: u8,
    sseg: u64,
    pp: bool,
) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    // RSP 被演算子の禁止と、POP2 では B/V が同一でないこと。
    // 違反は encoding 条件なので無条件に #UD。
    let dup = matches!(rm, Rm::Reg(g) if g.0 == d.vex_v);
    if d.vex_v == 4 || matches!(rm, Rm::Reg(g) if g.0 == 4) || dup {
        return Err(b.raise(GuestException {
            kind: ExceptionKind::Undefined,
            code: 0x06,
            addr: None,
            in_delay_slot: false,
        }));
    }
    let _ = pp;
    if sa != 64 {
        let v_nd = pop_v(b, 64, sa, sseg)?;
        let v_rm = pop_v(b, 64, sa, sseg)?;
        wr_w::<B, W64>(b, rm, d, v_rm)?;
        W64::put(b, Gpr(d.vex_v), d, v_nd);
        return Ok(());
    }
    let rsp = sem::read64(b, Gpr(4));
    // 16 バイト整列の検査。違反なら #GP で、何もコミットしない。
    let align_mask = b.konst::<W64>(15);
    let low = b.and::<W64>(rsp, align_mask);
    let z64 = b.konst::<W64>(0);
    let misaligned = b.cmp::<W64>(Cmp::Ne, low, z64);
    b.if_then(misaligned, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 0x0D,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let sg = b.konst::<W64>(sseg);
    let a0 = b.add::<W64>(rsp, sg);
    let eight = b.konst::<W64>(8);
    let rsp8 = b.add::<W64>(rsp, eight);
    let a1 = b.add::<W64>(rsp8, sg);
    // 両方の値を先に読み、レジスタと RSP の更新はすべての
    // 読み込みが成功した後に一度だけ行う（fault 非 commit）。
    let v_nd = b.load::<W64>(a0, sem::DATA_READ)?;
    let v_rm = b.load::<W64>(a1, sem::DATA_READ)?;
    wr_w::<B, W64>(b, rm, d, v_rm)?;
    W64::put(b, Gpr(d.vex_v), d, v_nd);
    let sixteen = b.konst::<W64>(16);
    let np = b.add::<W64>(rsp, sixteen);
    sem::write64(b, Gpr(4), np);
    Ok(())
}

/// 条件付き相対分岐（eip は命令先頭、len は命令長）。
pub fn jcc<B: Backend>(b: &mut B, n: u8, eip: u32, len: u32, rel: i64) -> Flow<B> {
    let take = cc(b, n);
    jcc_take(b, eip, len, rel, take)
}

fn jcc_take<B: Backend>(b: &mut B, eip: u32, len: u32, rel: i64, take: B::B) -> Flow<B> {
    let target = eip.wrapping_add(len).wrapping_add(rel as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(u64::from(target));
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// 無条件相対分岐。
pub fn jmp_rel<B: Backend>(b: &mut B, eip: u32, len: u32, rel: i64) -> Flow<B> {
    let target = eip.wrapping_add(len).wrapping_add(rel as i32 as u32);
    let t32 = b.konst::<W32>(target);
    b.set(eip_ref(), t32);
    let t64 = b.konst::<W64>(u64::from(target));
    b.jump(t64);
    Ok(())
}

/// 間接分岐（r/m の値へ）。
pub fn jmp_rm<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, d: &MapDec, sa: u8) -> Flow<B> {
    let t = rd_any::<B>(b, w, rm, d)?;
    xfer_eip_chk(b, t, sa, w)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(t);
    b.set(eip_ref(), t32);
    b.jump(t);
    Ok(())
}

/// CALL rel。戻り番地（次の命令）を積んで分岐。
pub fn call_rel<B: Backend>(
    b: &mut B,
    eip: u32,
    len: u32,
    rel: i64,
    stack_w: u8,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let next = eip.wrapping_add(len);
    let nv = b.konst::<W64>(u64::from(next));
    push_v(b, stack_w, nv, sa, sseg)?;
    jmp_rel(b, eip, len, rel)
}

/// CALL r/m。
#[allow(clippy::too_many_arguments)]
pub fn call_rm<B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let next = eip.wrapping_add(len);
    let t = rd_any::<B>(b, w, rm, d)?;
    xfer_eip_chk(b, t, sa, w)?;
    let nv = b.konst::<W64>(u64::from(next));
    push_v(b, w, nv, sa, sseg)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(t);
    b.set(eip_ref(), t32);
    b.jump(t);
    Ok(())
}

/// SP に iw を積み増しする。ポインタ更新はスタックアドレス幅 sa に従う。
pub(super) fn sp_add_iw<B: Backend>(b: &mut B, iw: u16, sa: u8) {
    let sp = Gpr(4);
    match sa {
        64 => {
            let cur = sem::read64(b, sp);
            let k = b.konst::<W64>(u64::from(iw));
            let np = b.add::<W64>(cur, k);
            sem::write64(b, sp, np);
        }
        16 => {
            let cur: B::V<W32> = b.get(sp.state());
            let k = b.konst::<W32>(u32::from(iw));
            let np32 = b.add::<W32>(cur, k);
            let m16 = b.konst::<W32>(0xFFFF);
            let lo = b.and::<W32>(np32, m16);
            let nm = b.konst::<W32>(0xFFFF_0000);
            let hi = b.and::<W32>(cur, nm);
            let np = b.or::<W32>(hi, lo);
            b.set(sp.state(), np);
        }
        _ => {
            let cur: B::V<W32> = b.get(sp.state());
            let k = b.konst::<W32>(u32::from(iw));
            let np = b.add::<W32>(cur, k);
            b.set(sp.state(), np);
        }
    }
}

/// sa==16 のスタック読み込み（SP は更新しない）。`plus` は SP
/// からのオフセット（ワード境界で 64K 折り返し）。ret 系の
/// 移転先検査で値だけ先に読むために使う。
fn stack_peek<B: Backend>(b: &mut B, w: u8, plus: u64, sseg: u64) -> Result<B::V<W64>, B::Exit> {
    let sp = Gpr(4);
    let cur: B::V<W32> = b.get(sp.state());
    let m16 = b.konst::<W32>(0xFFFF);
    let lo = b.and::<W32>(cur, m16);
    let k = b.konst::<W32>(plus as u32);
    let o = b.add::<W32>(lo, k);
    let o16 = b.and::<W32>(o, m16);
    let off = b.zext::<W32, W64>(o16);
    let sg = b.konst::<W64>(sseg);
    let a = b.add::<W64>(off, sg);
    let wseg = Some((sseg | decode::WSEG_SS, off));
    match w {
        16 => {
            let v: B::V<W16> = decode::mem_load(b, a, wseg)?;
            Ok(b.zext::<W16, W64>(v))
        }
        64 => decode::mem_load::<B, W64>(b, a, wseg),
        _ => {
            let v: B::V<W32> = decode::mem_load(b, a, wseg)?;
            Ok(b.zext::<W32, W64>(v))
        }
    }
}

/// 80386 実モードでは、制御移転でロードした EIP が CS 限界を
/// 越えると移転自体が #GP になる（積まれる IP は移転命令の
/// 番地。SST 80386 実測）。16 ビットの移転先は常に範囲内。
fn xfer_eip_chk<B: Backend>(b: &mut B, eip: B::V<W64>, sa: u8, w: u8) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    if sa != 16 || w != 32 || b.param::<crate::StackWrapParam>() != crate::STACK_WRAP_WRAP {
        return Ok(());
    }
    let lim = b.konst::<W64>(0xFFFF);
    let over = b.cmp::<W64>(Cmp::GtU, eip, lim);
    b.if_then(over, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            code: 13,
            addr: None,
            in_delay_slot: false,
        }))
    })
}

/// RET。pop で戻る。iw は積み増し。
pub fn ret<B: Backend>(b: &mut B, w: u8, iw: u16, sa: u8, sseg: u64) -> Flow<B> {
    // 80386 実モード: 移転先が限界を越えれば RET 自体が #GP
    // になり、SP の更新はコミットされない（SST 80386 実測）。
    if sa == 16 && b.param::<crate::StackWrapParam>() == crate::STACK_WRAP_WRAP {
        let v = stack_peek(b, w, 0, sseg)?;
        xfer_eip_chk(b, v, sa, w)?;
        let bump = (u64::from(w / 8) + u64::from(iw)) as u16;
        sp_add_iw(b, bump, sa);
        let t32: B::V<W32> = b.trunc::<W64, W32>(v);
        b.set(eip_ref(), t32);
        b.jump(v);
        return Ok(());
    }
    let v = pop_v(b, w, sa, sseg)?;
    if iw != 0 {
        sp_add_iw(b, iw, sa);
    }
    let t32: B::V<W32> = b.trunc::<W64, W32>(v);
    b.set(eip_ref(), t32);
    b.jump(v);
    Ok(())
}

/// far 分岐先 (off, sel) へ CS:IP を設定し、実モードの物理番地
/// `sel<<4 + off` へ分岐する。
fn jmp_far<B: Backend>(b: &mut B, off: B::V<W64>, sel: B::V<W16>) -> Flow<B> {
    b.set(sem::sreg_ref(1), sel);
    let ip: B::V<W32> = b.trunc::<W64, W32>(off);
    b.set(eip_ref(), ip);
    let sel64 = b.zext::<W16, W64>(sel);
    let sh = b.konst::<W64>(4);
    let base = b.shl::<W64>(sel64, sh);
    let target = b.add::<W64>(base, off);
    b.jump(target);
    Ok(())
}

/// JMPF ptr16:v（直値 far ポインタ）。実モードでは移転先が
/// CS 限界を越えると JMPF 自体が #GP（SST 80386 実測）。
pub fn jmpf_ptr<B: Backend>(b: &mut B, off: u64, sel: u64) -> Flow<B> {
    let o = b.konst::<W64>(off);
    xfer_eip_chk(b, o, 16, 32)?;
    let s = b.konst::<W16>(sel as u16);
    jmp_far(b, o, s)
}

/// CALLF ptr16:v。CS、次の IP の順に積んで far 分岐する。`w` は
/// オペランドサイズ（積む CS/EIP の幅とターゲットオフセット幅）。
#[allow(clippy::too_many_arguments)]
pub fn callf_ptr<B: Backend>(
    b: &mut B,
    w: u8,
    off: u64,
    sel: u64,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let o = b.konst::<W64>(off);
    xfer_eip_chk(b, o, sa, w)?;
    let cs: B::V<W16> = b.get(sem::sreg_ref(1));
    let cs64 = b.zext::<W16, W64>(cs);
    push_v(b, w, cs64, sa, sseg)?;
    let next = if w == 16 {
        eip.wrapping_add(len) & 0xFFFF
    } else {
        eip.wrapping_add(len)
    };
    let nv = b.konst::<W64>(u64::from(next));
    push_v(b, w, nv, sa, sseg)?;
    let s = b.konst::<W16>(sel as u16);
    jmp_far(b, o, s)
}

/// RETF。IP、CS の順に戻す。`w` はオペランドサイズ、iw は積み増し。
pub fn retf<B: Backend>(b: &mut B, w: u8, iw: u16, sa: u8, sseg: u64) -> Flow<B> {
    // 80386 実モード: 移転先 EIP が限界を越えれば RETF 自体が
    // #GP で、どちらのポップもコミットされない（SST 80386 実測）。
    if sa == 16 && b.param::<crate::StackWrapParam>() == crate::STACK_WRAP_WRAP {
        let sz = u64::from(w / 8);
        let ip = stack_peek(b, w, 0, sseg)?;
        let cs64 = stack_peek(b, w, sz, sseg)?;
        xfer_eip_chk(b, ip, sa, w)?;
        let bump = (sz * 2 + u64::from(iw)) as u16;
        sp_add_iw(b, bump, sa);
        let sel: B::V<W16> = b.trunc::<W64, W16>(cs64);
        return jmp_far(b, ip, sel);
    }
    let ip = pop_v(b, w, sa, sseg)?;
    let cs64 = pop_v(b, w, sa, sseg)?;
    if iw != 0 {
        sp_add_iw(b, iw, sa);
    }
    let sel: B::V<W16> = b.trunc::<W64, W16>(cs64);
    jmp_far(b, ip, sel)
}

/// far ポインタ（オフセット、セレクタ）。
type FarPtr<B> = (<B as Backend>::V<W64>, <B as Backend>::V<W16>);

/// m16:v の far ポインタ（off は v 幅、seg は 16 ビット）を読む。
/// レジスタ形は far ポインタを構成できないので None。
pub(super) fn load_far_ptr<B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
) -> Result<Option<FarPtr<B>>, B::Exit> {
    let Rm::Mem { a, wseg } = rm else {
        return Ok(None);
    };
    let off: B::V<W64> = match w {
        16 => {
            let v: B::V<W16> = decode::mem_load(b, *a, *wseg)?;
            b.zext::<W16, W64>(v)
        }
        _ => {
            let v: B::V<W32> = decode::mem_load(b, *a, *wseg)?;
            b.zext::<W32, W64>(v)
        }
    };
    let adv = b.konst::<W64>(u64::from(w / 8));
    let a2 = b.add::<W64>(*a, adv);
    let seg: B::V<W16> = decode::mem_load(b, a2, *wseg)?;
    Ok(Some((off, seg)))
}

/// CALLF/JMPF m16:v。far ポインタを読み、`is_call` なら CS と
/// 次の IP を積んでから分岐する。
#[allow(clippy::too_many_arguments)]
pub fn far_rm<B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    is_call: bool,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let Some((off, sel)) = load_far_ptr(b, w, rm)? else {
        return Ok(());
    };
    xfer_eip_chk(b, off, sa, w)?;
    if is_call {
        let cs: B::V<W16> = b.get(sem::sreg_ref(1));
        let cs64 = b.zext::<W16, W64>(cs);
        push_v(b, w, cs64, sa, sseg)?;
        let next = if w == 16 {
            eip.wrapping_add(len) & 0xFFFF
        } else {
            eip.wrapping_add(len)
        };
        let nv = b.konst::<W64>(u64::from(next));
        push_v(b, w, nv, sa, sseg)?;
    }
    jmp_far(b, off, sel)
}

/// 実モード割り込み。FLAGS、CS、次の IP の順に積み、IF=TF=0 に
/// して IVT[vec] へ far 分岐する。divide error もこの経路で、
/// 積まれる IP は除算命令の次を指す（8088 の実動作）。
pub fn int_real<B: Backend>(b: &mut B, eip: u32, len: u32, vec: u8, sa: u8, sseg: u64) -> Flow<B> {
    // IVT エントリはフレームを積む前に読む。SS と IVT が重なる
    // とき、フレームの書き込みがベクタを上書きしても配送先は
    // 元のエントリになる（SST 80386 実測）。
    let va = b.konst::<W64>(u64::from(vec) * 4);
    let ip: B::V<W16> = decode::mem_load(b, va, None)?;
    let adv = b.konst::<W64>(2);
    let ca = b.add::<W64>(va, adv);
    let cs2: B::V<W16> = decode::mem_load(b, ca, None)?;
    let fl: B::V<W32> = b.get(eflags_ref());
    // `flags_top` = ones（8086/80186）では積まれる FLAGS の bit12-15 が 1。
    let mut fl64 = b.zext::<W32, W64>(fl);
    if b.param::<crate::FlagsTopParam>() == crate::FLAGS_TOP_ONES {
        let hi = b.konst::<W64>(0xF000);
        fl64 = b.or::<W64>(fl64, hi);
    }
    push_v(b, 16, fl64, sa, sseg)?;
    // IF(bit9) と TF(bit8) を落とす。
    let m = b.konst::<W32>(!0x300u32);
    let n = b.and::<W32>(fl, m);
    b.set(eflags_ref(), n);
    let cs: B::V<W16> = b.get(sem::sreg_ref(1));
    let cs64 = b.zext::<W16, W64>(cs);
    push_v(b, 16, cs64, sa, sseg)?;
    let next = eip.wrapping_add(len) & 0xFFFF;
    let nv = b.konst::<W64>(u64::from(next));
    push_v(b, 16, nv, sa, sseg)?;
    let off = b.zext::<W16, W64>(ip);
    jmp_far(b, off, cs2)
}

/// INTO。OF が立っていれば割り込み 4。
pub fn into_real<B: Backend>(b: &mut B, eip: u32, len: u32, sa: u8, sseg: u64) -> Flow<B> {
    let of = read_of(b);
    b.if_then(of, |b| int_real(b, eip, len, 4, sa, sseg))
}

/// IRET（実モード）。IP、CS、FLAGS を pop する。`w` は
/// オペランドサイズ（iretd では 32 ビット双語を pop する）。
pub fn iret_real<B: Backend>(b: &mut B, w: u8, sa: u8, sseg: u64) -> Flow<B> {
    // 80386 実モード: 移転先 EIP が限界を越えれば IRET 自体が
    // #GP で、どのポップもコミットされない（SST 80386 実測）。
    let (ip, cs64, fl64) =
        if sa == 16 && b.param::<crate::StackWrapParam>() == crate::STACK_WRAP_WRAP {
            let sz = u64::from(w / 8);
            let ip = stack_peek(b, w, 0, sseg)?;
            let cs = stack_peek(b, w, sz, sseg)?;
            let fl = stack_peek(b, w, sz * 2, sseg)?;
            xfer_eip_chk(b, ip, sa, w)?;
            sp_add_iw(b, (sz * 3) as u16, sa);
            (ip, cs, fl)
        } else {
            let ip = pop_v(b, w, sa, sseg)?;
            let cs = pop_v(b, w, sa, sseg)?;
            let fl = pop_v(b, w, sa, sseg)?;
            (ip, cs, fl)
        };
    let fl32: B::V<W32> = b.trunc::<W64, W32>(fl64);
    // POPF と同じ強制ビット（bit1=1、bit3/5=0）。bit12-15 は
    // `flags_top` = ones（8086/80186）で常に 1、zero（80286 以降）では
    // 積まれた値をそのまま採用する。
    let m = b.konst::<W32>(0x0FD5);
    let low = b.and::<W32>(fl32, m);
    let top = if b.param::<crate::FlagsTopParam>() == crate::FLAGS_TOP_ONES {
        0xF002
    } else {
        0x0002
    };
    let forced = b.konst::<W32>(top);
    let low = b.or::<W32>(low, forced);
    let cur = b.get(eflags_ref());
    let him = b.konst::<W32>(0xFFFF_0000);
    let hi = b.and::<W32>(cur, him);
    let merged = b.or::<W32>(hi, low);
    b.set(eflags_ref(), merged);
    let sel: B::V<W16> = b.trunc::<W64, W16>(cs64);
    jmp_far(b, ip, sel)
}

/// LOOPNE/LOOPE/LOOP/JcXZ。カウンタ幅はアドレスサイズ（CX/ECX/RCX）に従う。
/// kind: 0=LOOPNE 1=LOOPE 2=LOOP 3=JcXZ。
pub fn loopcc<B: Backend>(
    b: &mut B,
    kind: u8,
    eip: u32,
    len: u32,
    rel: i64,
    d: &MapDec,
) -> Flow<B> {
    let m: u64 = match d.asize {
        16 => 0xffff,
        32 => 0xffff_ffff,
        _ => u64::MAX,
    };
    let c0 = sem::read64(b, Gpr(1));
    let mm = b.konst::<W64>(m);
    let c0m = b.and::<W64>(c0, mm);
    let one = b.konst::<W64>(1);
    let zero64 = b.konst::<W64>(0);
    let dec = b.sub::<W64>(c0m, one);
    let c1 = b.and::<W64>(dec, mm);
    if kind != 3 {
        // 32 ビットのカウンタ結果は 64 ビットへゼロ拡張し、16 ビットでは上位を残す。
        let nv2 = if m == 0xffff {
            let nmm = b.konst::<W64>(!m);
            let rest = b.and::<W64>(c0, nmm);
            b.or::<W64>(rest, c1)
        } else {
            c1
        };
        sem::write64(b, Gpr(1), nv2);
    }
    let nz = b.cmp::<W64>(Cmp::Ne, c1, zero64);
    let zf = read_zf(b);
    let zv = b.select::<W64>(zf, one, zero64);
    let nv = b.select::<W64>(nz, one, zero64);
    let take_v = match kind {
        0 => {
            let zinv = b.xor::<W64>(zv, one);
            b.and::<W64>(nv, zinv)
        }
        1 => b.and::<W64>(nv, zv),
        2 => nv,
        _ => {
            let is_z = b.cmp::<W64>(Cmp::Eq, c0m, zero64);
            b.select::<W64>(is_z, one, zero64)
        }
    };
    let take = b.cmp::<W64>(Cmp::Ne, take_v, zero64);
    jcc_take(b, eip, len, rel, take)
}

/// ENTER imm16, imm8（レベルは下位 5 ビット）。非 64 ビットモードのみ。
/// ENTER の仮想 SP プッシュ。ss:off に値を書き込むだけで SP
/// レジスタは更新しない。80286 は ENTER 全体を仮想 SP で処理し、
/// SP へのコミットは最後に行う（SST 実測。限界例外では SP が
/// 初期値のまま残り、例外フレームは元の SP-6 に積まれる。ただし
/// コミット済みの push のメモリ書き込みは残る）。
fn enter_store<B: Backend>(
    b: &mut B,
    w: u8,
    sg: B::V<W64>,
    off: B::V<W64>,
    wseg: Option<u64>,
    v64: B::V<W64>,
) -> Flow<B> {
    let a = b.add::<W64>(off, sg);
    let ws = wseg.map(|s| (s, off));
    match w {
        16 => {
            let v: B::V<W16> = b.trunc::<W64, W16>(v64);
            decode::mem_store(b, a, ws, v)?
        }
        64 => decode::mem_store::<B, W64>(b, a, ws, v64)?,
        _ => {
            let v: B::V<W32> = b.trunc::<W64, W32>(v64);
            decode::mem_store(b, a, ws, v)?
        }
    }
    Ok(())
}

pub fn enter<B: Backend>(b: &mut B, w: u8, frame: u64, level: u64, sa: u8, sseg: u64) -> Flow<B> {
    let lvl = level & 31;
    // ポインタ演算（SP/フレーム）はスタックアドレスサイズ `sa` 幅、
    // push する値の幅は `w`（オペランドサイズ）。
    let m: u64 = match sa {
        16 => 0xffff,
        64 => u64::MAX,
        _ => 0xffff_ffff,
    };
    let mm = b.konst::<W64>(m);
    let nmm = b.konst::<W64>(!m);
    let sz = u64::from(w / 8);
    let bytes = b.konst::<W64>(sz);
    let sg = b.konst::<W64>(sseg);
    // push する BP は被演算子幅の全値（o32 では EBP の上位語も
    // 積まれる。SST 80386 実測）。鎖の番地は `sa` 幅に潰す。
    let rbp = sem::read64(b, Gpr(5));
    let bp = b.and::<W64>(rbp, mm);
    let sp0 = sem::read64(b, Gpr(4));
    let sp0 = b.and::<W64>(sp0, mm);
    // sa==16 では読み書きとも SS の限界例外が効く（80286/80386
    // 実測。コミット済みの push は例外後も残る）。
    let wseg = (sa == 16).then_some(sseg | decode::WSEG_SS);
    let wseg_r = wseg;
    let mut vsp = b.sub::<W64>(sp0, bytes);
    vsp = b.and::<W64>(vsp, mm);
    enter_store(b, w, sg, vsp, wseg, rbp)?;
    let framep = vsp;
    if lvl > 0 {
        let mut p = bp;
        for _ in 1..lvl {
            let pv = b.sub::<W64>(p, bytes);
            p = b.and::<W64>(pv, mm);
            let pa = b.add::<W64>(p, sg);
            let ws = wseg_r.map(|s| (s, p));
            let v = match w {
                16 => {
                    let v: B::V<W16> = decode::mem_load(b, pa, ws)?;
                    b.zext::<W16, W64>(v)
                }
                64 => decode::mem_load::<B, W64>(b, pa, ws)?,
                _ => {
                    let v: B::V<W32> = decode::mem_load(b, pa, ws)?;
                    b.zext::<W32, W64>(v)
                }
            };
            // 鎖要素は値幅 `w` のまま積む。`mm`（スタック番地幅）
            // を被演算子に掛けると o32 の双語要素の上位が消える
            // （SST 80386 実測）。
            let sub = b.sub::<W64>(vsp, bytes);
            vsp = b.and::<W64>(sub, mm);
            enter_store(b, w, sg, vsp, wseg, v)?;
        }
        let sub = b.sub::<W64>(vsp, bytes);
        vsp = b.and::<W64>(sub, mm);
        enter_store(b, w, sg, vsp, wseg, framep)?;
    }
    // フレームポインタは被演算子幅で書く。sa==16 の 386 実測では
    // o32 enter の EBP に折り返した SP が零拡張で入る。
    let nbp = if w == 16 {
        let rbp = sem::read64(b, Gpr(5));
        let bhi = b.and::<W64>(rbp, nmm);
        b.or::<W64>(bhi, framep)
    } else {
        framep
    };
    sem::write64(b, Gpr(5), nbp);
    let cur = sem::read64(b, Gpr(4));
    let fv = b.konst::<W64>(frame & m);
    let sub = b.sub::<W64>(vsp, fv);
    let lo = b.and::<W64>(sub, mm);
    let shi = b.and::<W64>(cur, nmm);
    let nsp = b.or::<W64>(shi, lo);
    sem::write64(b, Gpr(4), nsp);
    Ok(())
}

/// LEAVE（16 ビットスタックアドレッシング）。SP:=BP のコミットは
/// pop の読み込み成功後に行う（80286 実測。pop が限界例外を起こすと
/// SP は元値のまま残り、例外フレームは元の SP-6 に積まれる）。
/// 戻り値は新しい BP（値幅 `w`）。
pub fn leave16<B: Backend>(b: &mut B, w: u8, sseg: u64) -> Result<B::V<W64>, B::Exit> {
    let m16 = b.konst::<W64>(0xffff);
    let rbp = sem::read64(b, Gpr(5));
    let off = b.and::<W64>(rbp, m16);
    let sg = b.konst::<W64>(sseg);
    let a = b.add::<W64>(off, sg);
    let wseg = Some((sseg | decode::WSEG_SS, off));
    let v: B::V<W64> = if w == 16 {
        let v: B::V<W16> = decode::mem_load(b, a, wseg)?;
        b.zext::<W16, W64>(v)
    } else {
        let v: B::V<W32> = decode::mem_load(b, a, wseg)?;
        b.zext::<W32, W64>(v)
    };
    // SP = BP + w/8（16 ビット折り返し、上位保持）。
    let sz = b.konst::<W64>(u64::from(w / 8));
    let add = b.add::<W64>(off, sz);
    let nlo = b.and::<W64>(add, m16);
    let rsp = sem::read64(b, Gpr(4));
    let hm = b.konst::<W64>(!0xffffu64);
    let hi = b.and::<W64>(rsp, hm);
    let nsp = b.or::<W64>(hi, nlo);
    sem::write64(b, Gpr(4), nsp);
    Ok(v)
}

/// XLAT: AL = [seg:BX/EBX/RBX + AL]（asize 幅のベース）。
pub fn xlat<B: Backend>(b: &mut B, d: &MapDec, seg: u64) -> Flow<B> {
    let bx = sem::read64(b, Gpr(3));
    let base = match d.asize {
        16 => {
            let m16 = b.konst::<W64>(0xffff);
            b.and::<W64>(bx, m16)
        }
        32 => {
            let m32 = b.konst::<W64>(0xffff_ffff);
            b.and::<W64>(bx, m32)
        }
        _ => bx,
    };
    let al = sem::read8(b, Gpr(0), false);
    let al64 = b.zext::<W8, W64>(al);
    let addr = b.add::<W64>(base, al64);
    // オフセットはアドレスサイズに折り返す（8088 の XLAT は
    // BX+AL が 0xFFFF を越えるとセグメント内で巻き戻る）。
    let addr = match d.asize {
        16 => {
            let m16 = b.konst::<W64>(0xffff);
            b.and::<W64>(addr, m16)
        }
        32 => {
            let m32 = b.konst::<W64>(0xffff_ffff);
            b.and::<W64>(addr, m32)
        }
        _ => addr,
    };
    let sb = b.konst::<W64>(seg);
    let addr = b.add::<W64>(addr, sb);
    let v = b.load::<W8>(addr, sem::DATA_READ)?;
    sem::write8(b, Gpr(0), false, v);
    Ok(())
}

/// 文字列命令の種別。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Str {
    Movs,
    Stos,
    Lods,
    Scas,
    Cmps,
    Ins,
    Outs,
}

pub(super) fn asize_mask(asize: u8) -> u64 {
    match asize {
        16 => 0xffff,
        32 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// 文字列ポインタ（ESI/EDI 系）を asize 幅で読む。
fn sptr<B: Backend>(b: &mut B, g: Gpr, asize: u8) -> B::V<W64> {
    let v = sem::read64(b, g);
    let m = b.konst::<W64>(asize_mask(asize));
    b.and::<W64>(v, m)
}

fn sptr_put<B: Backend>(b: &mut B, g: Gpr, asize: u8, v: B::V<W64>) {
    let m = asize_mask(asize);
    let cur = sem::read64(b, g);
    let nm = b.konst::<W64>(!m);
    let hi = b.and::<W64>(cur, nm);
    let mm = b.konst::<W64>(m);
    let lo = b.and::<W64>(v, mm);
    let nv = b.or::<W64>(hi, lo);
    sem::write64(b, g, nv);
}

/// DF を見て文字列ポインタを ±sz 進める。
fn str_bump<B: Backend>(b: &mut B, g: Gpr, asize: u8, sz: u64) {
    let flags: B::V<W32> = b.get(eflags_ref());
    let dfm = b.konst::<W32>(0x400);
    let bit = b.and::<W32>(flags, dfm);
    let z = b.konst::<W32>(0);
    let down = b.cmp::<W32>(Cmp::Ne, bit, z);
    let pos = b.konst::<W64>(sz);
    let neg = b.konst::<W64>((sz as i64).wrapping_neg() as u64);
    let d = b.select::<W64>(down, neg, pos);
    let v = sptr(b, g, asize);
    let nv = b.add::<W64>(v, d);
    sptr_put(b, g, asize, nv);
}

/// 繰り返し判定とカウンタ減算。cond_zf: 0=なし, 1=ZF==1(REPE), 2=ZF==0(REPNE)。
/// REP の CX デクリメント。イテレーションの先頭で行う（80286
/// 実測。アクセスが限界例外を起こしてもデクリメントは残る）。
fn rep_dec<B: Backend>(b: &mut B, d: &MapDec) {
    let m = asize_mask(d.asize);
    let mm = b.konst::<W64>(m);
    let c0 = sem::read64(b, Gpr(1));
    let c0m = b.and::<W64>(c0, mm);
    let one = b.konst::<W64>(1);
    let dec = b.sub::<W64>(c0m, one);
    let c1 = b.and::<W64>(dec, mm);
    let nm = b.konst::<W64>(!m);
    let hi = b.and::<W64>(c0, nm);
    let nv = b.or::<W64>(hi, c1);
    sem::write64(b, Gpr(1), nv);
}

/// REP イテレーション末尾の分岐。`cond_zf` は REPE/REPNE の ZF 条件。
fn rep_tail<B: Backend>(b: &mut B, d: &MapDec, eip: u32, cond_zf: u8) -> Flow<B> {
    let m = asize_mask(d.asize);
    let mm = b.konst::<W64>(m);
    let c0 = sem::read64(b, Gpr(1));
    let c1 = b.and::<W64>(c0, mm);
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    let nz = b.cmp::<W64>(Cmp::Ne, c1, zero);
    let nzv = b.select::<W64>(nz, one, zero);
    let again_v = match cond_zf {
        1 => {
            let zf = read_zf(b);
            let zv = b.select::<W64>(zf, one, zero);
            b.and::<W64>(nzv, zv)
        }
        2 => {
            let zf = read_zf(b);
            let zv = b.select::<W64>(zf, one, zero);
            let zinv = b.xor::<W64>(zv, one);
            b.and::<W64>(nzv, zinv)
        }
        _ => nzv,
    };
    let again = b.cmp::<W64>(Cmp::Ne, again_v, zero);
    let t = b.konst::<W32>(eip);
    let tj = b.konst::<W64>(u64::from(eip));
    b.if_then(again, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn str_w<B: Backend, W: Hw>(
    b: &mut B,
    kind: Str,
    d: &MapDec,
    eip: u32,
    seg: u64,
    seg_ss: bool,
    es: u64,
    rep: bool,
    zf_cond: u8,
    real16: bool,
    atomic: bool,
) -> Flow<B> {
    let asize = d.asize;
    // 実モードの文字列アクセスはオフセット（SI/DI）を 64K で折り返す
    // か限界例外（`seg_limit`）。DS 上書き側は SS のとき例外が #SS。
    // `d.asize` は保護モードの 0x67 でも 16 になるので実モードを
    // 併せて要求する。
    let mut si = sptr(b, Gpr(6), asize);
    let mut di = sptr(b, Gpr(7), asize);
    let wseg_at = |seg: u64, off: B::V<W64>| {
        if !real16 {
            return None;
        }
        match asize {
            16 => Some((seg, off)),
            32 => Some((seg | decode::WSEG_32, off)),
            _ => None,
        }
    };
    let sf = seg | if seg_ss { decode::WSEG_SS } else { 0 };
    let wseg_s = wseg_at(sf, si);
    let wseg_d = wseg_at(es, di);
    let sg = b.konst::<W64>(seg);
    si = b.add::<W64>(si, sg);
    let eg = b.konst::<W64>(es);
    di = b.add::<W64>(di, eg);
    let sz = u64::from(W::BITS / 8);
    // 80286 系は要素ごとのポインタ更新をアクセスより先にコミット
    // する（アクセスが限界例外を起こしても更新が残る。SST 実測）。
    // 80386 系は全アクセスの限界を事前検査するので違反時は更新も
    // デクリメントも起きない（str_op 側で検査済み）。
    // REP 実行中のストアが限界例外を起こすと、80286 はイテレーション
    // の後始末として CX をもう一度デクリメントしてから例外を取る
    // （合計 -2。ロード系の失敗ではイテレーション先頭の -1 のみ。
    // SST 実測）。最終アクセスになるストアにだけ適用する。
    let done = |b: &mut B, r: Flow<B>| -> Flow<B> {
        if rep && !atomic && r.is_err() {
            rep_dec(b, d);
        }
        r
    };
    match kind {
        Str::Movs => {
            str_bump(b, Gpr(6), asize, sz);
            let v: B::V<W> = decode::mem_load(b, si, wseg_s)?;
            str_bump(b, Gpr(7), asize, sz);
            let r = decode::mem_store(b, di, wseg_d, v);
            done(b, r)?;
        }
        Str::Stos => {
            str_bump(b, Gpr(7), asize, sz);
            let acc = W::get(b, Gpr(0), d);
            let r = decode::mem_store(b, di, wseg_d, acc);
            done(b, r)?;
        }
        Str::Lods => {
            str_bump(b, Gpr(6), asize, sz);
            let v: B::V<W> = decode::mem_load(b, si, wseg_s)?;
            W::put(b, Gpr(0), d, v);
        }
        Str::Scas => {
            str_bump(b, Gpr(7), asize, sz);
            let acc = W::get(b, Gpr(0), d);
            let t: B::V<W> = decode::mem_load(b, di, wseg_d)?;
            let v = b.sub::<W>(acc, t);
            update_sub_flags(b, acc, t, v);
        }
        Str::Cmps => {
            // 80286 実測: CMPS は DI 側（ES）の更新とロードが先、
            // SI 側の更新とロードが後（DI ロードが限界例外でも SI は
            // 未更新、SI ロードの例外では両方更新済み）。また REP の
            // CX デクリメントは DI ロードの後に置かれる（DI ロードの
            // 例外ではデクリメントされない）。
            str_bump(b, Gpr(7), asize, sz);
            let t: B::V<W> = decode::mem_load(b, di, wseg_d)?;
            if rep && !atomic {
                rep_dec(b, d);
            }
            str_bump(b, Gpr(6), asize, sz);
            let x: B::V<W> = decode::mem_load(b, si, wseg_s)?;
            let v = b.sub::<W>(x, t);
            update_sub_flags(b, x, t, v);
        }
        Str::Ins => {
            // INS: DX のポートから読み ES:(E)DI へ書く（80186）。
            str_bump(b, Gpr(7), asize, sz);
            let dx = decode::grd16(b, Gpr(2));
            let port: B::V<W64> = b.zext::<W16, W64>(dx);
            let v = b.port_in::<W>(port)?;
            let r = decode::mem_store(b, di, wseg_d, v);
            done(b, r)?;
        }
        Str::Outs => {
            // OUTS: DS:(E)SI から読み DX のポートへ書く（80186）。
            str_bump(b, Gpr(6), asize, sz);
            let dx = decode::grd16(b, Gpr(2));
            let port: B::V<W64> = b.zext::<W16, W64>(dx);
            let v: B::V<W> = decode::mem_load(b, si, wseg_s)?;
            b.port_out::<W>(port, v)?;
        }
    }
    if rep {
        rep_tail(b, d, eip, zf_cond)
    } else {
        Ok(())
    }
}

/// 文字列命令（MOVS/STOS/LODS/SCAS/CMPS）。rep≠0 で要素ごとの繰り返し。
#[allow(clippy::too_many_arguments)]
pub fn str_op<B: Backend>(
    b: &mut B,
    kind: Str,
    w: u8,
    d: &MapDec,
    eip: u32,
    seg: u64,
    seg_ss: bool,
    es: u64,
    real16: bool,
) -> Flow<B> {
    let rep = d.rep != 0;
    // REPE/REPNE の ZF 条件は SCAS/CMPS にだけ効く。
    let zf_cond = match kind {
        Str::Scas | Str::Cmps if d.rep == 0xF3 => 1,
        Str::Scas | Str::Cmps if d.rep == 0xF2 => 2,
        _ => 0,
    };
    // 80386 系は全アクセスのセグメント限界を事前検査し、違反では
    // CX デクリメントも SI/DI 更新も起きない（SST 80386 実測）。
    let atomic = real16
        && matches!(d.asize, 16 | 32)
        && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC;
    let precheck = |b: &mut B| -> Flow<B> {
        if !atomic {
            return Ok(());
        }
        let sz = u64::from(w / 8);
        let w32 = if d.asize == 32 { decode::WSEG_32 } else { 0 };
        let sf = seg | if seg_ss { decode::WSEG_SS } else { 0 } | w32;
        let esw = es | w32;
        let si_hit = matches!(kind, Str::Movs | Str::Lods | Str::Cmps | Str::Outs);
        let di_hit = matches!(
            kind,
            Str::Movs | Str::Stos | Str::Scas | Str::Cmps | Str::Ins
        );
        // 検査順はアクセス順（CMPS は DI 側が先）。
        if matches!(kind, Str::Cmps) && di_hit {
            let di = sptr(b, Gpr(7), d.asize);
            decode::seg_limit_chk_n(b, di, esw, sz)?;
        }
        if si_hit {
            let si = sptr(b, Gpr(6), d.asize);
            decode::seg_limit_chk_n(b, si, sf, sz)?;
        }
        if di_hit && !matches!(kind, Str::Cmps) {
            let di = sptr(b, Gpr(7), d.asize);
            decode::seg_limit_chk_n(b, di, esw, sz)?;
        }
        Ok(())
    };
    let iter = |b: &mut B| -> Flow<B> {
        match w {
            16 => str_w::<B, W16>(
                b, kind, d, eip, seg, seg_ss, es, rep, zf_cond, real16, atomic,
            ),
            64 => str_w::<B, W64>(
                b, kind, d, eip, seg, seg_ss, es, rep, zf_cond, real16, atomic,
            ),
            8 => str_w::<B, W8>(
                b, kind, d, eip, seg, seg_ss, es, rep, zf_cond, real16, atomic,
            ),
            _ => str_w::<B, W32>(
                b, kind, d, eip, seg, seg_ss, es, rep, zf_cond, real16, atomic,
            ),
        }
    };
    if rep {
        // カウンタが 0 なら何もせず次へ進む。
        let c = sptr(b, Gpr(1), d.asize);
        let z = b.konst::<W64>(0);
        let active = b.cmp::<W64>(Cmp::Ne, c, z);
        b.if_then(active, |b| {
            if atomic {
                // 限界違反では CX も SI/DI も変わらない（80386 実測）。
                precheck(b)?;
                rep_dec(b, d);
            } else if !matches!(kind, Str::Cmps) {
                // CMPS だけは CX デクリメントが DI ロードの後に置かれる
                // （80286 実測。DI ロードの限界例外では減らない）。
                rep_dec(b, d);
            }
            iter(b)
        })
    } else {
        precheck(b)?;
        iter(b)
    }
}
