// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Power（ppc64）の分岐・即値演算・トラップ・回転マスク命令の意味論である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W32, W64};

use super::state::*;

// ---------------- 即値演算 ----------------

/// addi/addis/li/lis。
fn addi_i<B: Backend>(b: &mut B, rt: u8, r: u8, imm: i64, shifted: bool) -> Flow<B> {
    let v = if shifted { imm << 16 } else { imm };
    let a = ra(b, r);
    let x = k(b, v as u64);
    let res = b.add(a, x);
    s(b, rt, res);
    Ok(())
}

/// addic/addic.。CA 記録、Rc で CR0 も。
fn addic_i<B: Backend>(b: &mut B, rt: u8, r: u8, imm: i64, rc: bool) -> Flow<B> {
    let a = ra(b, r);
    let x = k(b, imm as u64);
    let res = b.add(a, x);
    let cry = b.cmp(Cmp::LtU, res, a);
    set_ca(b, cry);
    s(b, rt, res);
    if rc {
        record_cr0(b, res);
    }
    Ok(())
}

/// subfic: rT = imm - rA。CA は imm >=u rA。
fn subfic_i<B: Backend>(b: &mut B, rt: u8, r: u8, imm: i64) -> Flow<B> {
    let a = ra(b, r);
    let x = k(b, imm as u64);
    let res = b.sub(x, a);
    let cry = b.cmp(Cmp::LeU, a, x);
    set_ca(b, cry);
    s(b, rt, res);
    Ok(())
}

/// mulli。
fn mulli_i<B: Backend>(b: &mut B, rt: u8, r: u8, imm: i64) -> Flow<B> {
    let a = ra(b, r);
    let x = k(b, imm as u64);
    let res = b.mul(a, x);
    s(b, rt, res);
    Ok(())
}

/// ori/oris/xori/xoris（op: 1=or, 2=xor。imm は既シフト済みで渡す）。
fn log_imm<B: Backend>(b: &mut B, ra_d: u8, rs: u8, imm: u64, op: u8) -> Flow<B> {
    let a = g(b, rs);
    let x = k(b, imm);
    let v = if op == 1 { b.or(a, x) } else { b.xor(a, x) };
    s(b, ra_d, v);
    Ok(())
}

/// andi./andis.。
fn andi_rc_i<B: Backend>(b: &mut B, ra_d: u8, rs: u8, imm: u64) -> Flow<B> {
    let a = g(b, rs);
    let x = k(b, imm);
    let v = b.and(a, x);
    s(b, ra_d, v);
    record_cr0(b, v);
    Ok(())
}

/// cmpwi/cmpdi。cmpi の被演算子は (RA) で、r0 は格納値を読む
/// （(RA|0) 規約は cmpi には適用されない。Ref: SPEC-POWER-ISA Book I）。
fn cmp_imm<B: Backend>(b: &mut B, bf: u8, l: bool, r: u8, imm: i64) -> Flow<B> {
    let a = g(b, r);
    let x = k(b, imm as u64);
    do_cmp(b, bf, l, false, a, x);
    Ok(())
}

/// cmplwi/cmpldi。cmpli も (RA)。r0 は格納値を読む。
fn cmpl_imm<B: Backend>(b: &mut B, bf: u8, l: bool, r: u8, imm: u64) -> Flow<B> {
    let a = g(b, r);
    let x = k(b, imm);
    do_cmp(b, bf, l, true, a, x);
    Ok(())
}

/// TO 条件が成立すれば Trap 例外を上げる。
pub(super) fn trap_if<B: Backend>(
    b: &mut B,
    to: u8,
    l: bool,
    a: B::V<W64>,
    x: B::V<W64>,
) -> Flow<B> {
    let (as_, au) = if l {
        (a, a)
    } else {
        let a32 = b.trunc::<W64, W32>(a);
        (b.sext::<W32, W64>(a32), b.zext::<W32, W64>(a32))
    };
    let (xs, xu) = if l {
        (x, x)
    } else {
        let x32 = b.trunc::<W64, W32>(x);
        (b.sext::<W32, W64>(x32), b.zext::<W32, W64>(x32))
    };
    let ff = zero_b(b);
    let c1 = if to & 16 != 0 {
        b.cmp(Cmp::LtS, as_, xs)
    } else {
        ff
    };
    let c2 = if to & 8 != 0 {
        b.cmp(Cmp::GtS, as_, xs)
    } else {
        ff
    };
    let c3 = if to & 4 != 0 {
        b.cmp(Cmp::Eq, au, xu)
    } else {
        ff
    };
    let c4 = if to & 2 != 0 {
        b.cmp(Cmp::LtU, au, xu)
    } else {
        ff
    };
    let c5 = if to & 1 != 0 {
        b.cmp(Cmp::GtU, au, xu)
    } else {
        ff
    };
    let o1 = bor(b, c1, c2);
    let o2 = bor(b, c3, c4);
    let o3 = bor(b, o1, o2);
    let hit = bor(b, o3, c5);
    b.if_then(hit, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Trap,
            code: 0,
            addr: None,
            in_delay_slot: false,
        }))
    })
}

/// tdi/twi。trap 即値形式の被演算子も (RA)。r0 は格納値を読む。
fn trap_imm<B: Backend>(b: &mut B, to: u8, l: bool, r: u8, imm: i64) -> Flow<B> {
    let a = g(b, r);
    let x = k(b, imm as u64);
    trap_if(b, to, l, a, x)
}

// ---------------- 分岐 ----------------

/// b/bl。
fn branch_i<B: Backend>(b: &mut B, pc: u64, li: i64, aa: bool, lk: bool) -> Flow<B> {
    if lk {
        let ret = k(b, pc + 4);
        b.set(lr_ref(), ret);
    }
    let t = if aa {
        (li << 2) as u64
    } else {
        pc.wrapping_add((li << 2) as u64)
    };
    let tv = k(b, t);
    b.jump(tv);
    Ok(())
}

/// bc/bcl。
fn branch_cond_i<B: Backend>(
    b: &mut B,
    pc: u64,
    bo: u8,
    bi: u8,
    bd: i64,
    aa: bool,
    lk: bool,
) -> Flow<B> {
    let t = if aa {
        (bd << 2) as u64
    } else {
        pc.wrapping_add((bd << 2) as u64)
    };
    let ok = bo_ok(b, bo, bi);
    if lk {
        let ret = k(b, pc + 4);
        b.set(lr_ref(), ret);
    }
    b.branch(ok, t);
    Ok(())
}

/// op19（XL 形式）。bclr/bcctr/CR 論理/mcrf/isync。
fn xl19<B: Backend>(b: &mut B, pc: u64, word: u32) -> Flow<B> {
    let xo = (word >> 1) & 0x3ff;
    let bo = ((word >> 21) & 31) as u8;
    let bi = ((word >> 16) & 31) as u8;
    let lk = word & 1 != 0;
    match xo {
        // bclr/bclrl。
        16 => {
            let ok = bo_ok(b, bo, bi);
            let t0 = b.get(lr_ref());
            if lk {
                let ret = k(b, pc + 4);
                b.set(lr_ref(), ret);
            }
            let __h32 = k(b, !3u64);
            let t = b.and(t0, __h32);
            b.if_then(ok, |b| {
                b.jump(t);
                Ok(())
            })
        }
        // bcctr/bcctrl。
        528 => {
            // CTR デクリメントは行わない（BO0 を立てる）。CTR 検査は
            // 生の CTR に対して行われる。
            let ok = bo_ok(b, bo | 0x10, bi);
            if lk {
                let ret = k(b, pc + 4);
                b.set(lr_ref(), ret);
            }
            let t0 = b.get(ctr_ref());
            let __h33 = k(b, !3u64);
            let t = b.and(t0, __h33);
            b.if_then(ok, |b| {
                b.jump(t);
                Ok(())
            })
        }
        // isync。
        150 => Ok(()),
        // mcrf。
        0 => {
            let dst = ((word >> 23) & 7) as u8;
            let src = ((word >> 18) & 7) as u8;
            let v = crf(b, src);
            set_crf(b, dst, v);
            Ok(())
        }
        // CR 論理（crnor=33,crandc=129,crxor=193,crnand=225,
        // crand=257,creqv=289,crorc=417,cror=449）。
        33 | 129 | 193 | 225 | 257 | 289 | 417 | 449 => {
            let bt = ((word >> 21) & 31) as u8;
            let ba = ((word >> 16) & 31) as u8;
            let bb = ((word >> 11) & 31) as u8;
            let __h34 = cr_bit(b, ba);
            let av = bsel64(b, __h34, 1, 0);
            let __h35 = cr_bit(b, bb);
            let bv = bsel64(b, __h35, 1, 0);
            let r = match xo {
                33 => {
                    let __h36 = b.or(av, bv);
                    b.not(__h36)
                }
                129 => {
                    let __h37 = b.not(bv);
                    b.and(av, __h37)
                }
                193 => b.xor(av, bv),
                225 => {
                    let __h38 = b.and(av, bv);
                    b.not(__h38)
                }
                257 => b.and(av, bv),
                289 => {
                    let __h39 = b.xor(av, bv);
                    b.not(__h39)
                }
                417 => {
                    let __h40 = b.not(bv);
                    b.or(av, __h40)
                }
                _ => b.or(av, bv),
            };
            set_cr_bit(b, bt, r);
            Ok(())
        }
        _ => unimp(b, u64::from(xo)),
    }
}

// ---------------- 回転・マスク ----------------

fn mask32(begin: u8, end: u8) -> u64 {
    let (x, y) = (u64::from(begin & 31), u64::from(end & 31));
    let all = 0xffff_ffffu64;
    if x <= y {
        (all >> x) & (all << (31 - y))
    } else {
        (all >> x) | (all << (31 - y))
    }
}

fn mask64(begin: u8, end: u8) -> u64 {
    let (x, y) = (u64::from(begin & 63), u64::from(end & 63));
    if x <= y {
        (u64::MAX >> x) & (u64::MAX << (63 - y))
    } else {
        (u64::MAX >> x) | (u64::MAX << (63 - y))
    }
}

/// 32 ビットの左回転（W64 の中の下位 32 ビットを回転）。
fn rotl32<B: Backend>(b: &mut B, v: B::V<W64>, n: B::V<W64>) -> B::V<W64> {
    let __h43 = k(b, 0xffff_ffff);
    let w = b.and(v, __h43);
    let __h44 = k(b, 32);
    let hi = b.shl(w, __h44);
    let w2 = b.or(w, hi);
    let __h45 = k(b, 31);
    let n32 = b.and(n, __h45);
    let l = b.shl(w2, n32);
    let __h46 = k(b, 0xffff_ffff);
    let lm = b.and(l, __h46);
    let __h47 = k(b, 32);
    let inv = b.sub(__h47, n32);
    let r = b.shr_l(w2, inv);
    b.or(lm, r)
}

/// rlwinm/rlwimi/rlwnm。`insert` ならマスク外は RA を残す。
fn rlm<B: Backend>(
    b: &mut B,
    ra_d: u8,
    rs: u8,
    n: B::V<W64>,
    mbe: (u8, u8),
    insert: bool,
    rc: bool,
) -> Flow<B> {
    let (mb, me) = mbe;
    let src = g(b, rs);
    let r = rotl32(b, src, n);
    let m = k(b, mask32(mb, me));
    let __h49 = b.not(m);
    let __h48 = g(b, ra_d);
    let v = if insert {
        let keep = b.and(__h48, __h49);
        let ins = b.and(r, m);
        b.or(ins, keep)
    } else {
        b.and(r, m)
    };
    s(b, ra_d, v);
    if rc {
        record_cr0(b, v);
    }
    Ok(())
}

/// rlwinm（sldi/clrlwi/clrrwi/rotlwi 等の別名を含む）。
fn rlwinm_i<B: Backend>(b: &mut B, ra_d: u8, rs: u8, sh: u8, mb: u8, me: u8, rc: bool) -> Flow<B> {
    let n = k(b, u64::from(sh));
    rlm(b, ra_d, rs, n, (mb, me), false, rc)
}

/// rlwimi。
fn rlwimi_i<B: Backend>(b: &mut B, ra_d: u8, rs: u8, sh: u8, mb: u8, me: u8, rc: bool) -> Flow<B> {
    let n = k(b, u64::from(sh));
    rlm(b, ra_d, rs, n, (mb, me), true, rc)
}

/// rlwnm。
fn rlwnm_i<B: Backend>(b: &mut B, ra_d: u8, rs: u8, rb: u8, mb: u8, me: u8, rc: bool) -> Flow<B> {
    let n = g(b, rb);
    rlm(b, ra_d, rs, n, (mb, me), false, rc)
}

/// 64 ビットの左回転（シンボリック n）。n=0 は素通し。
/// n=0 のとき `v >> (64-n)` が 64 ビットシフトになるので 1 に詰める。
fn rotl64<B: Backend>(b: &mut B, v: B::V<W64>, n: B::V<W64>) -> B::V<W64> {
    let __h50 = k(b, 63);
    let n6 = b.and(n, __h50);
    let lo = b.shl(v, n6);
    let __h51 = k(b, 0);
    let nz = b.cmp(Cmp::Eq, n6, __h51);
    let __h52 = k(b, 64);
    let inv0 = b.sub(__h52, n6);
    let __h53 = k(b, 1);
    let inv = b.select(nz, __h53, inv0);
    let hi = b.shr_l(v, inv);
    let rot = b.or(lo, hi);
    b.select(nz, v, rot)
}

/// op30（MD 形式）。rldicl/rldicr/rldic/rldimi。
fn rld<B: Backend>(b: &mut B, ra_d: u8, rs: u8, word: u32, rc: bool) -> Flow<B> {
    let sh = (((word >> 11) & 31) | (((word >> 1) & 1) << 5)) as u8;
    let m6 = (((word >> 6) & 31) | (((word >> 5) & 1) << 5)) as u8;
    let xo3 = (word >> 2) & 7;
    let src = g(b, rs);
    // MDS 形式（rldcl/rldcr、xo3=4|5）はシフト量を RB レジスタから取る。
    // sh フィールドの位置が RB 番号になる。
    let n = if xo3 >= 4 {
        let rb = ((word >> 11) & 31) as u8;
        g(b, rb)
    } else {
        k(b, u64::from(sh))
    };
    let r = rotl64(b, src, n);
    let v = match xo3 {
        // rldicl/rldcl: rotl(n) & mask(mb,63)。
        0 | 4 => {
            let m = k(b, mask64(m6, 63));
            b.and(r, m)
        }
        // rldicr/rldcr: rotl(n) & mask(0,me)。
        1 | 5 => {
            let m = k(b, mask64(0, m6));
            b.and(r, m)
        }
        // rldic: rotl(sh) & mask(mb,63-sh)。sh=0 は mask(mb,63)。
        2 => {
            let end = (63u8).wrapping_sub(sh) & 63;
            let m = k(b, mask64(m6, end));
            b.and(r, m)
        }
        // rldimi: マスク内は回転値、外は RA を残す。mask(mb,63-sh)。
        3 => {
            let end = (63u8).wrapping_sub(sh) & 63;
            let mm = k(b, mask64(m6, end));
            let __h55 = b.not(mm);
            let __h54 = g(b, ra_d);
            let keep = b.and(__h54, __h55);
            let ins = b.and(r, mm);
            b.or(ins, keep)
        }
        _ => return unimp(b, u64::from(xo3)),
    };
    s(b, ra_d, v);
    if rc {
        record_cr0(b, v);
    }
    Ok(())
}

/// op0: attn（XO=256）。ヒントなので通過する。
pub fn x0<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let xo = (word >> 1) & 0x3ff;
    if xo == 256 {
        Ok(())
    } else {
        unimp(b, u64::from(xo))
    }
}

/// op2: tdi（64 ビット罠）。
pub fn tdi<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let to = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    trap_imm(b, to, true, r, simm16(word))
}

/// op3: twi（32 ビット罠）。
pub fn twi<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let to = ((word >> 21) & 31) as u8;
    let r = ((word >> 16) & 31) as u8;
    trap_imm(b, to, false, r, simm16(word))
}

/// op7: mulli。
pub fn mulli<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    mulli_i(b, t, r, d)
}

/// op8: subfic。
pub fn subfic<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    subfic_i(b, t, r, d)
}

/// op10: cmpli。L は bit21。
pub fn cmpli<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let bf = ((word >> 23) & 7) as u8;
    let l = word & 0x20_0000 != 0;
    let r = ((word >> 16) & 31) as u8;
    cmpl_imm(b, bf, l, r, (word & 0xffff) as u64)
}

/// op11: cmpwi。
pub fn cmpwi<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let bf = ((word >> 23) & 7) as u8;
    let l = word & 0x20_0000 != 0;
    let r = ((word >> 16) & 31) as u8;
    cmp_imm(b, bf, l, r, simm16(word))
}

/// op12/13: addic/addic.。
pub fn addic<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    addic_i(b, t, r, d, false)
}

/// addic.（CR0 を記録）。
pub fn addic_rc<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    addic_i(b, t, r, d, true)
}

/// op14: addi。rA=0 は値 0。
pub fn addi<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    addi_i(b, t, r, d, false)
}

/// op15: addis（即値を 16 左シフト）。
pub fn addis<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (t, r, d) = d_fields(word);
    addi_i(b, t, r, d, true)
}

/// op16: bc/bcl（B 形式）。bd は 14 ビット符号つき <<2。
pub fn bc<B: Backend>(b: &mut B, word: u32, pc: u64, _le: bool) -> Flow<B> {
    let bo = ((word >> 21) & 31) as u8;
    let bi = ((word >> 16) & 31) as u8;
    // BD は bits[15:2] の 14 ビット符号つき。バイトオフセットへの <<2 は
    // branch_cond_i が行う。
    let bd = i64::from(((word >> 2) as i32) << 18 >> 18);
    branch_cond_i(b, pc, bo, bi, bd, word & 2 != 0, word & 1 != 0)
}

/// op18: b/bl（I 形式）。li は 24 ビット符号つき <<2。
pub fn b_<B: Backend>(b: &mut B, word: u32, pc: u64, _le: bool) -> Flow<B> {
    // LI は bits[25:2] の 24 ビット符号つき。バイトオフセットへの <<2 は
    // branch_i が行う。
    let li = i64::from(((word >> 2) as i32) << 8 >> 8);
    branch_i(b, pc, li, word & 2 != 0, word & 1 != 0)
}

/// op19: XL 形式（bclr/bcctr/CR 論理/isync）。
pub fn x19<B: Backend>(b: &mut B, word: u32, pc: u64, _le: bool) -> Flow<B> {
    xl19(b, pc, word)
}

/// op20: rlwimi。
pub fn rlwimi<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (ra_d, rs, sh, mb, me, rc) = m_fields(word);
    rlwimi_i(b, ra_d, rs, sh, mb, me, rc)
}

/// op21: rlwinm。
pub fn rlwinm<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (ra_d, rs, sh, mb, me, rc) = m_fields(word);
    rlwinm_i(b, ra_d, rs, sh, mb, me, rc)
}

/// op23: rlwnm。
pub fn rlwnm<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (ra_d, rs, rb, mb, me, rc) = m_fields(word);
    rlwnm_i(b, ra_d, rs, rb, mb, me, rc)
}

/// op24/25: ori/oris。op は log_imm の 1=or。
pub fn ori<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    log_imm(b, r, s_, u64::from(word & 0xffff), 1)
}

/// oris（即値 <<16）。
pub fn oris<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    log_imm(b, r, s_, u64::from(word & 0xffff) << 16, 1)
}

/// op26/27: xori/xoris。
pub fn xori<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    log_imm(b, r, s_, u64::from(word & 0xffff), 2)
}

/// xoris（即値 <<16）。
pub fn xoris<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    log_imm(b, r, s_, u64::from(word & 0xffff) << 16, 2)
}

/// op28/29: andi./andis.（CR0 を記録）。
pub fn andi_rc<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    andi_rc_i(b, r, s_, u64::from(word & 0xffff))
}

/// andis.（即値 <<16、CR0 を記録）。
pub fn andis_rc<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let (s_, r, _) = d_fields(word);
    andi_rc_i(b, r, s_, u64::from(word & 0xffff) << 16)
}

/// op30: rldicl/rldicr/rldic/rldimi/rldcl/rldcr（MD/MDS）。
pub fn x30<B: Backend>(b: &mut B, word: u32, _pc: u64, _le: bool) -> Flow<B> {
    let ra_d = ((word >> 16) & 31) as u8;
    let rs = ((word >> 21) & 31) as u8;
    let rc = word & 1 != 0;
    rld(b, ra_d, rs, word, rc)
}
