// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! スタック操作および文字列反復命令（PUSH・POP・LEAVE・CLD・STD・REP MOVS・REP STOS）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W32, W64};

use super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, eflags_ref, eip_ref, esp_ref, read, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write64,
};

/// LEAVE (C9)。ESP=EBP として POP EBP と等価。
pub fn leave<B: Backend>(b: &mut B) -> Flow<B> {
    let ebp = read(b, Gpr(5));
    b.set(esp_ref(), ebp);
    pop_reg(b, Gpr(5))
}

/// PUSH r32。ESP を 4 減じてから積む（x86 は下向きスタック）。
/// PUSH ESP は減算前の値を積むため、先に値を読む。
pub fn push_reg<B: Backend>(b: &mut B, rs: Gpr) -> Flow<B> {
    let v: B::V<W32> = read(b, rs);
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let addr = b.zext::<W32, W64>(next);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// POP r32。読んでから ESP を 4 進める。
/// POP ESP の行き先は加算結果ではなく取り出した値そのものである（実機通り）。
pub fn pop_reg<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let esp = read(b, Gpr(4));
    let addr = b.zext::<W32, W64>(esp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    if rd.0 == 4 {
        b.set(esp_ref(), v);
    } else {
        write(b, rd, v);
        let four = b.konst::<W32>(4);
        let next = b.add::<W32>(esp, four);
        b.set(esp_ref(), next);
    }
    Ok(())
}

/// PUSH r64。RSP を 8 減じてから積む。
pub fn push_reg64<B: Backend>(b: &mut B, rs: Gpr) -> Flow<B> {
    let v = read64(b, rs);
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [base+disp8] (FF /6 SIB mod=01, no_index)。番地は減算前の RSP。seq 0x4d1a81 対応。
pub fn push_m64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [base+index*scale+disp8] (FF /6 SIB mod=01)。
pub fn push_m64_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [base+disp8] (FF /6 SIB mod=01, no_index、32ビット)。
pub fn push_m32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [base+index*scale+disp8] (FF /6 SIB mod=01、32ビット)。
pub fn push_m32_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [base+disp32] (FF /6 SIB mod=10, no_index)。番地は減算前の RSP。
pub fn push_m64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [base+index*scale+disp32] (FF /6 SIB mod=10)。
pub fn push_m64_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [base+disp32] (FF /6 SIB mod=10, no_index、32ビット)。
pub fn push_m32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [base+index*scale+disp32] (FF /6 SIB mod=10、32ビット)。
pub fn push_m32_sibd32<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [RIP+disp32] (FF /6 mod=00 rm=101、64ビット)。番地は減算前の RSP。
pub fn push_m64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [disp32] 絶対番地 (FF /6 mod=00 rm=101、32ビット)。busybox 0x804c95c 対応。
pub fn push_m32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m32 [index*scale+disp32] (FF /6 SIB mod=00 base=直接番地、32ビット)。i386 ifconfig 対応。
pub fn push_m32_sibabs<B: Backend>(b: &mut B, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let slot = b.zext::<W32, W64>(next);
    b.store::<W32>(slot, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH m64 [index*scale+disp32] (FF /6 SIB mod=00 base=直接番地、64ビット)。
pub fn push_m64_sibabs<B: Backend>(b: &mut B, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// POP r64。読んでから RSP を 8 進める。
pub fn pop_reg64<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let rsp = read64(b, Gpr(4));
    let v: B::V<W64> = b.load::<W64>(rsp, DATA_READ)?;
    if rd.0 == 4 {
        write64(b, Gpr(4), v);
    } else {
        write64(b, rd, v);
        let eight = b.konst::<W64>(8);
        let next = b.add::<W64>(rsp, eight);
        write64(b, Gpr(4), next);
    }
    Ok(())
}

/// POP m64 [base+disp8] (8F /0 mod=01)。スタックから 8 バイトを変位付きの番地へ書き、RSP を 8 進める。
/// ベースが RSP のときは進めた後の値で番地を計算する。
pub fn pop_m64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let rsp = read64(b, Gpr(4));
    let v: B::V<W64> = b.load::<W64>(rsp, DATA_READ)?;
    let eight = b.konst::<W64>(8);
    let next = b.add::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let addr = eff_addr(b, base, disp);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// POP m32 [base+disp8] (8F /0 mod=01)。32ビットでは 4 バイト進める。
pub fn pop_m32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let esp = read(b, Gpr(4));
    let src = b.zext::<W32, W64>(esp);
    let v: B::V<W32> = b.load::<W32>(src, DATA_READ)?;
    let four = b.konst::<W32>(4);
    let next = b.add::<W32>(esp, four);
    b.set(esp_ref(), next);
    let addr = if base.0 == 4 {
        b.zext::<W32, W64>(next)
    } else {
        let base_v = read(b, base);
        b.zext::<W32, W64>(base_v)
    };
    let disp_v = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(addr, disp_v);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// LEAVE (64ビット)。RSP=RBP として POP RBP と等価。
pub fn leave64<B: Backend>(b: &mut B) -> Flow<B> {
    let rbp = read64(b, Gpr(5));
    write64(b, Gpr(4), rbp);
    pop_reg64(b, Gpr(5))
}

/* ===== REP string 操作（F3 接頭辞）。DF=0（順方向）のみ。 ===== */

/// RSI/RSI・RDI/RDI を全64ビットで読み書きする（32ビット時は上位ゼロのため等価）。
fn bump64<B: Backend>(b: &mut B, r: Gpr, delta: i64) {
    // DF=1 のとき文字列命令はアドレスを減らす。
    let flags: B::V<W32> = b.get(eflags_ref());
    let df = b.konst::<W32>(0x400);
    let bit = b.and::<W32>(flags, df);
    let zero = b.konst::<W32>(0);
    let down = b.cmp::<W32>(Cmp::Ne, bit, zero);
    let v = read64(b, r);
    let pos = b.konst::<W64>(delta as u64);
    let neg = b.konst::<W64>(delta.wrapping_neg() as u64);
    let d = b.select::<W64>(down, neg, pos);
    let w = b.add::<W64>(v, d);
    write64(b, r, w);
}

/// CLD。DF を消す。
pub fn cld<B: Backend>(b: &mut B) -> Flow<B> {
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!0x400);
    let cleared = b.and::<W32>(f, mask);
    b.set(eflags_ref(), cleared);
    Ok(())
}

/// STD。DF を立てる。
pub fn std<B: Backend>(b: &mut B) -> Flow<B> {
    let f: B::V<W32> = b.get(eflags_ref());
    let df = b.konst::<W32>(0x400);
    let set = b.or::<W32>(f, df);
    b.set(eflags_ref(), set);
    Ok(())
}

/// REP のカウンタ（ECX/RCX）を1減らし、0でなければ eip に戻る。
fn rep_continue<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let one = b.konst::<W64>(1);
    let next = b.sub::<W64>(c, one);
    write64(b, Gpr(1), next);
    let zero = b.konst::<W64>(0);
    let again = b.cmp::<W64>(Cmp::Ne, next, zero);
    let t = b.konst::<W32>(eip);
    let tj = b.konst::<W64>(eip as u64);
    b.if_then(again, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// REP MOVSB。1バイト転送して繰り返す。
/// count==0 では何もせず Fallthrough (od 0x5ad076 対応)。
pub fn rep_movsb<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let src = read64(b, Gpr(6));
        let dst = read64(b, Gpr(7));
        let v: B::V<W8> = b.load::<W8>(src, DATA_READ)?;
        b.store::<W8>(dst, v, DATA_WRITE)?;
        bump64(b, Gpr(6), 1);
        bump64(b, Gpr(7), 1);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// REP MOVSD。4バイト転送して繰り返す。
/// count==0 では何もせず Fallthrough。
pub fn rep_movsd<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let src = read64(b, Gpr(6));
        let dst = read64(b, Gpr(7));
        let v: B::V<W32> = b.load::<W32>(src, DATA_READ)?;
        b.store::<W32>(dst, v, DATA_WRITE)?;
        bump64(b, Gpr(6), 4);
        bump64(b, Gpr(7), 4);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// REP MOVSQ。8バイト転送して繰り返す（REX.W）。
/// count==0 では何もせず Fallthrough。
pub fn rep_movsq<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let src = read64(b, Gpr(6));
        let dst = read64(b, Gpr(7));
        let v: B::V<W64> = b.load::<W64>(src, DATA_READ)?;
        b.store::<W64>(dst, v, DATA_WRITE)?;
        bump64(b, Gpr(6), 8);
        bump64(b, Gpr(7), 8);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// REP STOSB。AL を1バイト格納して繰り返す。
/// count==0 では何もせず Fallthrough (od 0x5ad076 対応)。
pub fn rep_stosb<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let dst = read64(b, Gpr(7));
        let eax = read(b, Gpr(0));
        let al: B::V<W8> = b.trunc::<W32, W8>(eax);
        b.store::<W8>(dst, al, DATA_WRITE)?;
        bump64(b, Gpr(7), 1);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// REP STOSD。EAX を4バイト格納して繰り返す。
/// count==0 では何もせず Fallthrough。
pub fn rep_stosd<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let dst = read64(b, Gpr(7));
        let v = read(b, Gpr(0));
        b.store::<W32>(dst, v, DATA_WRITE)?;
        bump64(b, Gpr(7), 4);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// REP STOSQ。RAX を8バイト格納して繰り返す（REX.W）。
/// count==0 では何もせず Fallthrough。
pub fn rep_stosq<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let c = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let active = b.cmp::<W64>(Cmp::Ne, c, zero);
    b.if_then(active, |b| {
        let dst = read64(b, Gpr(7));
        let v = read64(b, Gpr(0));
        b.store::<W64>(dst, v, DATA_WRITE)?;
        bump64(b, Gpr(7), 8);
        rep_continue(b, eip)
    })?;
    Ok(())
}

/// MOVSB 単発。F3 なしの1バイト転送（RCX を触らず分岐しない）。
pub fn movsb_single<B: Backend>(b: &mut B) -> Flow<B> {
    let src = read64(b, Gpr(6));
    let dst = read64(b, Gpr(7));
    let v: B::V<W8> = b.load::<W8>(src, DATA_READ)?;
    b.store::<W8>(dst, v, DATA_WRITE)?;
    bump64(b, Gpr(6), 1);
    bump64(b, Gpr(7), 1);
    Ok(())
}

/// MOVSD 単発。F3 なしの4バイト転送。
pub fn movsd_single<B: Backend>(b: &mut B) -> Flow<B> {
    let src = read64(b, Gpr(6));
    let dst = read64(b, Gpr(7));
    let v: B::V<W32> = b.load::<W32>(src, DATA_READ)?;
    b.store::<W32>(dst, v, DATA_WRITE)?;
    bump64(b, Gpr(6), 4);
    bump64(b, Gpr(7), 4);
    Ok(())
}

/// MOVSQ 単発。F3 なしの8バイト転送（REX.W）。
pub fn movsq_single<B: Backend>(b: &mut B) -> Flow<B> {
    let src = read64(b, Gpr(6));
    let dst = read64(b, Gpr(7));
    let v: B::V<W64> = b.load::<W64>(src, DATA_READ)?;
    b.store::<W64>(dst, v, DATA_WRITE)?;
    bump64(b, Gpr(6), 8);
    bump64(b, Gpr(7), 8);
    Ok(())
}

/// STOSB 単発。F3 なしの1バイト格納。
pub fn stosb_single<B: Backend>(b: &mut B) -> Flow<B> {
    let dst = read64(b, Gpr(7));
    let eax = read(b, Gpr(0));
    let al: B::V<W8> = b.trunc::<W32, W8>(eax);
    b.store::<W8>(dst, al, DATA_WRITE)?;
    bump64(b, Gpr(7), 1);
    Ok(())
}

/// STOSD 単発。F3 なしの4バイト格納。
pub fn stosd_single<B: Backend>(b: &mut B) -> Flow<B> {
    let dst = read64(b, Gpr(7));
    let v = read(b, Gpr(0));
    b.store::<W32>(dst, v, DATA_WRITE)?;
    bump64(b, Gpr(7), 4);
    Ok(())
}

/// STOSQ 単発。F3 なしの8バイト格納（REX.W）。
pub fn stosq_single<B: Backend>(b: &mut B) -> Flow<B> {
    let dst = read64(b, Gpr(7));
    let v = read64(b, Gpr(0));
    b.store::<W64>(dst, v, DATA_WRITE)?;
    bump64(b, Gpr(7), 8);
    Ok(())
}

/// PUSH imm8 (6A ib、32ビット)。4バイト積む。
pub fn push_imm8_32<B: Backend>(b: &mut B, imm: i8) -> Flow<B> {
    let v = b.konst::<W32>(imm as i32 as u32);
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let addr = b.zext::<W32, W64>(next);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH imm8 (6A ib、64ビット)。符号拡張して8バイト積む。
pub fn push_imm8_64<B: Backend>(b: &mut B, imm: i8) -> Flow<B> {
    let v = b.konst::<W64>(imm as i64 as u64);
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH imm32 (68 id、32ビット)。4バイト積む。
pub fn push_imm32_32<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let v = b.konst::<W32>(imm);
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let addr = b.zext::<W32, W64>(next);
    b.store::<W32>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// PUSH imm32 (68 id、64ビット)。符号拡張して8バイト積む。
pub fn push_imm32_64<B: Backend>(b: &mut B, imm: u32) -> Flow<B> {
    let v = b.konst::<W64>(imm as i32 as i64 as u64);
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    b.store::<W64>(next, v, DATA_WRITE)?;
    Ok(())
}
