// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC の分岐・条件評価・レジスタウィンドウ制御・システム命令・遅延スロットである。

use polyisa_sem::{Backend, Cmp, Flow, StateRef, W32, W64};

use super::fp::fp_check;
use super::state::{
    Gpr, Src2, amask, annul_ref, asi_ref, canrestore_ref, cansave_ref, ccr_ref, const_w64, false_b,
    fprs_ref, fsr_ref, gsr_ref, inv_b, npc_ref, nwindows, pc_ref, psr_ref, read, src2, step_cwp,
    tstate_ref, tt_ref, wmask, write, y_ref,
};

/// JMPL。遅延スロット付きの間接分岐。戻り（pc）を `rd` に書き、
/// npc だけを書き換える。飛び先が 4 の倍数でないときの
/// mem_address_not_aligned トラップは後続ステップで検出する。
/// Ref: SPEC-SPARC-V8 (Version 8) §JMPL.
pub fn jmpl<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, pc: u64) -> Flow<B> {
    let base = read(b, rs1);
    let off = src2(b, s);
    let sum = b.add::<W64>(base, off);
    let m = wmask(b, sum);
    let target = amask(b, m);
    // PSTATE.AM 有効時は rd に書く戻り PC も上位 32 ビットが落ちる
    // (UltraSPARC impdep#125)。
    let ret = const_w64(b, pc);
    let ret = amask(b, ret);
    write(b, rd, ret);
    b.set(npc_ref(), target);
    Ok(())
}

/// CALL。遅延スロット付きの直接呼び出し。戻り（pc）を %o7 に書く。
/// `target` は pc + sign_extend(disp30 << 2)。
/// Ref: SPEC-SPARC-V8 (Version 8) §CALL.
pub fn call<B: Backend>(b: &mut B, pc: u64, target: u64) -> Flow<B> {
    let ret = const_w64(b, pc);
    let ret = amask(b, ret);
    write(b, Gpr(15), ret);
    let k = const_w64(b, target);
    let t = wmask(b, k);
    let t = amask(b, t);
    b.set(npc_ref(), t);
    Ok(())
}

/// 分岐の共通部。`val` は条件の評価値（0/1）。成立すれば npc は
/// `target`（pc + sign_extend(disp << 2)）、不成立なら pc + 8。
/// 不成立でも npc を進めるのは、遅延スロットが pc + 4 にあって
/// commit が pc を npc に写すためで、書き換えないと遅延スロットの
/// 命令を二度実行することになる。
/// `a` が立っているときの取り消し（annul）規則は 2 通りある。
/// 条件分岐は不成立のときだけ遅延スロットを取り消し、成立したら
/// `a` にかかわらず実行する。`always`（BA/BPA/FBA）は常に成立
/// するので `a` が立てば常に遅延スロットを取り消す。
/// Ref: SPEC-SPARC-V8 (Version 8) §Bicc; SPEC-SPARC-V9 §Branch.
fn branch_to<B: Backend>(
    b: &mut B,
    a: u8,
    val: B::V<W64>,
    always: bool,
    pc: u64,
    target: u64,
) -> Flow<B> {
    let zero = b.konst::<W64>(0);
    let taken = b.cmp::<W64>(Cmp::Ne, val, zero);
    let t = const_w64(b, target);
    let fall = const_w64(b, pc.wrapping_add(8));
    let s = b.select::<W64>(taken, t, fall);
    let npc = wmask(b, s);
    let npc = amask(b, npc);
    b.set(npc_ref(), npc);
    if a != 0 {
        // always は成立が確定しているので、annul の条件として
        // `taken`（常に真）をそのまま使う。それ以外は不成立のときだけ。
        let annul = if always {
            taken
        } else {
            b.cmp::<W64>(Cmp::Eq, val, zero)
        };
        b.if_then(annul, |bb| {
            let one = bb.konst::<W64>(1);
            bb.set(annul_ref(), one);
            Ok(())
        })?;
    }
    Ok(())
}

/// Bicc。ICC を評価して npc を書き換える。
/// Ref: SPEC-SPARC-V8 (Version 8) §Bicc.
pub fn bicc<B: Backend>(b: &mut B, a: u8, cond: u8, pc: u64, target: u64) -> Flow<B> {
    let val = cond_val(b, cond);
    branch_to(b, a, val, cond == 0b1000, pc, target)
}

/// BPcc。`cc` のビット 1（ビット 21）で XCC/ICC を選ぶ。
/// Ref: SPEC-SPARC-V9 §BPcc.
pub fn bpcc<B: Backend>(b: &mut B, a: u8, cond: u8, cc: u8, pc: u64, target: u64) -> Flow<B> {
    let val = cond_val_cc(b, cond, cc & 0b10 != 0);
    branch_to(b, a, val, cond == 0b1000, pc, target)
}

/// BPr。rs1 を符号付き 64 ビットの値として評価する。rcond は
/// 001=brz, 010=brlez, 011=brlz, 101=brnz, 110=brgz, 111=brgez。
/// 000/100 は予約で illegal instruction。
/// Ref: SPEC-SPARC-V9 §BPr.
pub fn bpr<B: Backend>(b: &mut B, a: u8, rcond: u8, rs1: Gpr, pc: u64, target: u64) -> Flow<B> {
    let r = read(b, rs1);
    let zero = b.konst::<W64>(0);
    let t = match rcond {
        0b001 => b.cmp::<W64>(Cmp::Eq, r, zero),
        0b010 => b.cmp::<W64>(Cmp::LeS, r, zero),
        0b011 => b.cmp::<W64>(Cmp::LtS, r, zero),
        0b101 => b.cmp::<W64>(Cmp::Ne, r, zero),
        0b110 => b.cmp::<W64>(Cmp::GtS, r, zero),
        0b111 => b.cmp::<W64>(Cmp::GeS, r, zero),
        _ => return Err(unimp(b, u64::from(rcond))),
    };
    let one = b.konst::<W64>(1);
    let val = b.select::<W64>(t, one, zero);
    branch_to(b, a, val, false, pc, target)
}

/// FBfcc。fcc0 を評価する。Bicc と同じ annul 規則。
/// Ref: SPEC-SPARC-V8 (Version 8) §FBfcc.
pub fn fbfcc<B: Backend>(b: &mut B, a: u8, cond: u8, pc: u64, target: u64) -> Flow<B> {
    let val = cond_val_f(b, cond, 0);
    branch_to(b, a, val, cond == 0b1000, pc, target)
}

/// FBPfcc。`bfcc`（0-3）が選ぶ fcc を評価する。
/// Ref: SPEC-SPARC-V9 §FBPfcc.
pub fn fbpfcc<B: Backend>(b: &mut B, a: u8, cond: u8, fcc: u8, pc: u64, target: u64) -> Flow<B> {
    let val = cond_val_f(b, cond, fcc);
    branch_to(b, a, val, cond == 0b1000, pc, target)
}

/// (n, z, v, c) の並び。
type CcBits<B> = (
    <B as Backend>::V<W64>,
    <B as Backend>::V<W64>,
    <B as Backend>::V<W64>,
    <B as Backend>::V<W64>,
);

/// 整数条件コードの (n, z, v, c) ビット。`xcc` が真なら V9 の
/// %ccr.xcc（ビット 7-4）、偽なら ICC。ICC は V9 では %ccr の
/// ビット 3-0、V7/V8 では PSR の ICC（23-20）を読む。
/// Ref: SPEC-SPARC-V9 §Condition Codes.
fn cc_bits<B: Backend>(b: &mut B, xcc: bool) -> CcBits<B> {
    let bit = |bb: &mut B, v: B::V<W64>, s: u64| -> B::V<W64> {
        let sh = bb.konst::<W64>(s);
        let one = bb.konst::<W64>(1);
        let x = bb.shr_l::<W64>(v, sh);
        bb.and::<W64>(x, one)
    };
    if xcc {
        let ccr = b.get(ccr_ref());
        (
            bit(b, ccr, 7),
            bit(b, ccr, 6),
            bit(b, ccr, 5),
            bit(b, ccr, 4),
        )
    } else if b.param::<super::super::Word64Param>() {
        let ccr = b.get(ccr_ref());
        (
            bit(b, ccr, 3),
            bit(b, ccr, 2),
            bit(b, ccr, 1),
            bit(b, ccr, 0),
        )
    } else {
        let psr = b.get(psr_ref());
        let p64 = b.zext::<W32, W64>(psr);
        (
            bit(b, p64, 23),
            bit(b, p64, 22),
            bit(b, p64, 21),
            bit(b, p64, 20),
        )
    }
}

/// 条件の評価値（ICC 選択）。0/1 の値で、0 なら不成立。
/// Ref: SPEC-SPARC-V8 (Version 8) §Instruction Descriptions (Bicc).
fn cond_val<B: Backend>(b: &mut B, cond: u8) -> B::V<W64> {
    cond_val_cc(b, cond, false)
}

/// 条件の評価値。`xcc` で V9 の XCC/ICC を選ぶ。各条件は値演算で
/// 組み立てる。
/// Ref: SPEC-SPARC-V8 (Version 8) §Instruction Descriptions (Bicc);
/// SPEC-SPARC-V9 §Condition Codes.
pub(super) fn cond_val_cc<B: Backend>(b: &mut B, cond: u8, xcc: bool) -> B::V<W64> {
    let (n, z, v, c) = cc_bits(b, xcc);
    let one = b.konst::<W64>(1);
    let inv = |x: B::V<W64>, bb: &mut B| -> B::V<W64> {
        let o = bb.konst::<W64>(1);
        bb.xor::<W64>(x, o)
    };
    let zero = b.konst::<W64>(0);
    let nxv = b.xor::<W64>(n, v);
    let nz = b.not::<W64>(z); // 下位ビット以外も立つので and で 1 に留める
    let not_z = b.and::<W64>(nz, one);
    let nc = b.not::<W64>(c);
    let not_c = b.and::<W64>(nc, one);
    let not_nxv = inv(nxv, b);
    let not_n = inv(n, b);
    let not_v = inv(v, b);
    let le = b.or::<W64>(nxv, z);
    let bleu = b.or::<W64>(z, c);
    let g = b.and::<W64>(not_nxv, not_z);
    let gu = b.and::<W64>(not_c, not_z);
    match cond {
        0b0000 => zero,    // bn
        0b0001 => z,       // be
        0b0010 => le,      // ble
        0b0011 => nxv,     // bl
        0b0100 => bleu,    // bleu
        0b0101 => c,       // bcs
        0b0110 => n,       // bneg
        0b0111 => v,       // bvs
        0b1000 => one,     // ba
        0b1001 => not_z,   // bne
        0b1010 => g,       // bg
        0b1011 => not_nxv, // bge
        0b1100 => gu,      // bgu
        0b1101 => not_c,   // bcc
        0b1110 => not_n,   // bpos
        _ => not_v,        // bvc
    }
}

/// FCC の評価値。`fcc` は使用する条件コード（0-3 で fcc0-3）。
/// FCC は FSR のビット 10-11（fcc0）と 32-37（fcc1-3）。FCC 値は
/// 0=等しい、1=小さい、2=大きい、3=順序なし。`fcond` の下位 3 ビットで
/// 関係を選び、ビット 3 で否定する。FPU 演算は未実装だが FCC 桁は
/// 状態としてあるので評価だけは正確に行う。
/// Ref: SPEC-SPARC-V9 §Floating-Point Condition Codes.
pub(super) fn cond_val_f<B: Backend>(b: &mut B, fcond: u8, fcc: u8) -> B::V<W64> {
    let fsr = b.get(fsr_ref());
    let sel = if fcc == 0 {
        10
    } else {
        30 + u64::from(fcc) * 2
    };
    let sh = b.konst::<W64>(sel);
    let x = b.shr_l::<W64>(fsr, sh);
    let three = b.konst::<W64>(3);
    let f = b.and::<W64>(x, three);
    let zero = b.konst::<W64>(0);
    let one = b.konst::<W64>(1);
    let two = b.konst::<W64>(2);
    let fm1 = b.sub::<W64>(f, one);
    let fand1 = b.and::<W64>(f, one);
    let t = match fcond & 7 {
        0 => false_b(b),
        1 => b.cmp::<W64>(Cmp::Ne, f, zero),     // fne: f != 0
        2 => b.cmp::<W64>(Cmp::LeU, fm1, one),   // flg: f in {1,2}
        3 => b.cmp::<W64>(Cmp::Ne, fand1, zero), // ful: f in {1,3}
        4 => b.cmp::<W64>(Cmp::Eq, f, one),      // fl:  f == 1
        5 => b.cmp::<W64>(Cmp::GeU, f, two),     // fug: f in {2,3}
        6 => b.cmp::<W64>(Cmp::Eq, f, two),      // fg:  f == 2
        _ => b.cmp::<W64>(Cmp::Eq, f, three),    // fu:  f == 3
    };
    let t = if fcond & 8 == 0 { t } else { inv_b(b, t) };
    b.select::<W64>(t, one, zero)
}

/// ウィンドウあふれ・不足トラップを上げる。tt は
/// V8 の window_overflow=0x05 / window_underflow=0x06、
/// V9 の spill_0_normal=0x80 / fill_0_normal=0xc0 とする。
/// WSTATE/OTHERWIN の区別は持たず、パーソナリティは tt の
/// 範囲（V9 では 0x80-0x9f / 0xc0-0xdf）で判定する。
/// Ref: SPEC-SPARC-V8 (Version 8) §Trap Type;
/// SPEC-SPARC-V9 §Trap Type.
fn window_trap<B: Backend>(b: &mut B, tt: u64) -> B::Exit {
    let v = b.konst::<W64>(tt);
    b.set(tt_ref(), v);
    b.raise(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Trap,
        code: tt,
        addr: None,
        in_delay_slot: false,
    })
}

/// ウィンドウカウンタを読み、0 のとき `tt` のトラップを上げる。
fn window_guard<B: Backend>(b: &mut B, counter: StateRef<W64>, tt: u64) -> Flow<B> {
    let n = b.get(counter);
    let zero = b.konst::<W64>(0);
    let empty = b.cmp::<W64>(Cmp::Eq, n, zero);
    b.if_then(empty, |bb| Err(window_trap(bb, tt)))?;
    Ok(())
}

/// ウィンドウカウンタを `delta` だけ増減する。
fn step_counter<B: Backend>(b: &mut B, counter: StateRef<W64>, delta: i64) {
    let n = b.get(counter);
    let d = b.konst::<W64>(delta as u64);
    let v = b.add::<W64>(n, d);
    b.set(counter, v);
}

/// SAVE。現ウィンドウで加算してから次のウィンドウへ移り、
/// 結果は移った先の rd へ書く。CANSAVE が 0 なら CWP を動かす前に
/// window_overflow（V9 では spill_*_normal）トラップを上げ、
/// 退避したパーソナリティが PC を戻して再実行する。
/// CWP の進行方向はモデルで逆で、V7/V8 では SAVE で減少、
/// V9 では SAVE で増加する。
/// Ref: SPEC-SPARC-V8 (Version 8) §SAVE; SPEC-SPARC-V9 §SAVE.
pub fn save<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let v9 = b.param::<super::super::Word64Param>();
    window_guard(b, cansave_ref(), if v9 { 0x80 } else { 0x05 })?;
    let x = read(b, rs1);
    let y = src2(b, s);
    let sum = b.add::<W64>(x, y);
    let v = wmask(b, sum);
    let nw = nwindows(b);
    let delta = if v9 { 1 } else { nw - 1 };
    step_cwp(b, delta);
    step_counter(b, cansave_ref(), -1);
    step_counter(b, canrestore_ref(), 1);
    write(b, rd, v);
    Ok(())
}

/// RESTORE。現ウィンドウで加算し、CWP を SAVE とは逆方向に 1 進めて
/// から戻ったウィンドウへ書く（V7/V8 では増加、V9 では減少）。
/// CANRESTORE が 0 なら window_underflow（V9 では fill_*_normal）
/// トラップを上げる。
/// Ref: SPEC-SPARC-V8 (Version 8) §RESTORE; SPEC-SPARC-V9 §RESTORE.
pub fn restore<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let v9 = b.param::<super::super::Word64Param>();
    window_guard(b, canrestore_ref(), if v9 { 0xc0 } else { 0x06 })?;
    let x = read(b, rs1);
    let y = src2(b, s);
    let sum = b.add::<W64>(x, y);
    let v = wmask(b, sum);
    let nw = nwindows(b);
    let delta = if v9 { nw - 1 } else { 1 };
    step_cwp(b, delta);
    step_counter(b, canrestore_ref(), -1);
    step_counter(b, cansave_ref(), 1);
    write(b, rd, v);
    Ok(())
}

/// SAVED。窓の退避を終えたことをカーネルが知らせる命令で、
/// CANSAVE を 1 増やし CANRESTORE を 1 減らす（otherwin は
/// モデルしないので常に 0 扱い）。
/// Ref: SPEC-SPARC-V9 §SAVED.
pub fn saved<B: Backend>(b: &mut B) -> Flow<B> {
    step_counter(b, cansave_ref(), 1);
    step_counter(b, canrestore_ref(), -1);
    Ok(())
}

/// RESTORED。窓の埋め戻しを終えたことをカーネルが知らせる命令で、
/// CANRESTORE を 1 増やし CANSAVE を 1 減らす。
/// Ref: SPEC-SPARC-V9 §RESTORED.
pub fn restored<B: Backend>(b: &mut B) -> Flow<B> {
    step_counter(b, canrestore_ref(), 1);
    step_counter(b, cansave_ref(), -1);
    Ok(())
}

/// UNIMP。illegal instruction トラップとして表す。
/// tt は V8 の 2、V9 の 0x10。code にはオペランドの imm22 を載せる。
/// Ref: SPEC-SPARC-V8 (Version 8) §UNIMP; SPEC-SPARC-V9 §Trap Type.
pub fn unimp<B: Backend>(b: &mut B, imm22: u64) -> B::Exit {
    let v9 = b.param::<super::super::Word64Param>();
    let two = b.konst::<W64>(if v9 { 0x10 } else { 2 });
    b.set(tt_ref(), two);
    b.raise(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Trap,
        code: u64::from(imm22 as u32),
        addr: None,
        in_delay_slot: false,
    })
}

/// Ticc。条件が成立すれば trap_instruction。トラップ番号は
/// 128 + ((rs1 + operand2) & 0x7f) で、実機では TBR の tt
/// フィールドに積まれる（V9 の Tcc は 0x100 + N）。例外の code は
/// 定数しか持てないため、番号は `tt` 状態に置いてから Trap を
/// 上げる。遅延スロットは持たない。
/// Ref: SPEC-SPARC-V8 (Version 8) §Ticc; SPEC-SPARC-V9 §Tcc.
pub fn ticc<B: Backend>(b: &mut B, cond: u8, xcc: bool, rs1: Gpr, s: Src2) -> Flow<B> {
    let val = cond_val_cc(b, cond, xcc);
    let zero = b.konst::<W64>(0);
    let taken = b.cmp::<W64>(Cmp::Ne, val, zero);
    let x = read(b, rs1);
    let y = src2(b, s);
    let sum = b.add::<W64>(x, y);
    let m = b.konst::<W64>(0x7f);
    let num = b.and::<W64>(sum, m);
    let v9 = b.param::<super::super::Word64Param>();
    let base = b.konst::<W64>(if v9 { 0x100 } else { 0x80 });
    let tt = b.add::<W64>(base, num);
    b.if_then(taken, |bb| {
        bb.set(tt_ref(), tt);
        Err(bb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Trap,
            code: 0,
            addr: None,
            in_delay_slot: false,
        }))
    })
}

/// RDY（rd %y, rd）。Y は 32 ビット。
/// Ref: SPEC-SPARC-V8 (Version 8) §RDY.
pub fn rdy<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let y = b.get(y_ref());
    let m = wmask(b, y);
    write(b, rd, m);
    Ok(())
}

/// WRY（wr rs1, operand2, %y）。書き込み値は XOR。Y は 32 ビット。
/// Ref: SPEC-SPARC-V8 (Version 8) §WRY.
pub fn wry<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let xored = b.xor::<W64>(x, y);
    let lo = b.trunc::<W64, W32>(xored);
    let v = b.zext::<W32, W64>(lo);
    b.set(y_ref(), v);
    Ok(())
}

/// RDCCR（rd %ccr, rd）。%ccr は 8 ビット（XCC+ICC）。
/// Ref: SPEC-SPARC-V9 §RDASR.
pub fn rdccr<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let c = b.get(ccr_ref());
    let m = b.konst::<W64>(0xff);
    let v = b.and::<W64>(c, m);
    write(b, rd, v);
    Ok(())
}

/// WRCCR（wr rs1, operand2, %ccr）。書き込み値は XOR の下位 8 ビット。
/// Ref: SPEC-SPARC-V9 §WRASR.
pub fn wrccr<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let xored = b.xor::<W64>(x, y);
    let m = b.konst::<W64>(0xff);
    let v = b.and::<W64>(xored, m);
    b.set(ccr_ref(), v);
    Ok(())
}

/// RDPC（rd %pc, rd）。命令自身の番地を rd に書く。
/// Ref: SPEC-SPARC-V9 §RDASR.
pub fn rdpc<B: Backend>(b: &mut B, rd: Gpr, pc: u64) -> Flow<B> {
    let v = const_w64(b, pc);
    let v = amask(b, v);
    write(b, rd, v);
    Ok(())
}

/// MOVcc。整数条件コード（cc=0 は ICC、cc=1 は XCC）で条件評価し、
/// 成立すれば operand2 を rd に転送する。オペランドは全幅。
/// Ref: SPEC-SPARC-V9 §MOVcc.
pub(super) fn movcc<B: Backend>(b: &mut B, rd: Gpr, cond: u8, cc: u8, s: Src2) -> Flow<B> {
    let val = cond_val_cc(b, cond, cc != 0);
    let y = src2(b, s);
    let zero = b.konst::<W64>(0);
    let t = b.cmp::<W64>(Cmp::Ne, val, zero);
    let cur = read(b, rd);
    let v = b.select::<W64>(t, y, cur);
    write(b, rd, v);
    Ok(())
}

/// MOVfcc。浮動小数点条件コード（fcc0-3、2 ビットの `fcc` で選択）
/// で条件評価し、成立すれば operand2 を rd に転送する。
/// Ref: SPEC-SPARC-V9 §MOVfcc.
pub(super) fn movfcc<B: Backend>(b: &mut B, rd: Gpr, fcond: u8, fcc: u8, s: Src2) -> Flow<B> {
    let val = cond_val_f(b, fcond, fcc);
    let y = src2(b, s);
    let zero = b.konst::<W64>(0);
    let t = b.cmp::<W64>(Cmp::Ne, val, zero);
    let cur = read(b, rd);
    let v = b.select::<W64>(t, y, cur);
    write(b, rd, v);
    Ok(())
}

/// MOVr/FMOVr の rcond 評価。`x` と 0 の比較。rcond:
/// 1=RZ, 2=RLEZ, 3=RLZ, 5=RNZ, 6=RGZ, 7=RGEZ。
/// Ref: SPEC-SPARC-V9 §MOVr.
pub(super) fn rcond_cmp<B: Backend>(b: &mut B, x: B::V<W64>, rcond: u8) -> B::B {
    let zero = b.konst::<W64>(0);
    match rcond {
        1 => b.cmp::<W64>(Cmp::Eq, x, zero),
        2 => b.cmp::<W64>(Cmp::LeS, x, zero),
        3 => b.cmp::<W64>(Cmp::LtS, x, zero),
        5 => b.cmp::<W64>(Cmp::Ne, x, zero),
        6 => b.cmp::<W64>(Cmp::GtS, x, zero),
        _ => b.cmp::<W64>(Cmp::GeS, x, zero),
    }
}

/// MOVr。rs1 と 0 の比較結果で転送する。
/// rcond の 0 と 4 は予約で、exec 側で illegal instruction トラップに振る。
/// Ref: SPEC-SPARC-V9 §MOVr.
pub(super) fn movr<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, rcond: u8, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let t = rcond_cmp(b, x, rcond);
    let y = src2(b, s);
    let cur = read(b, rd);
    let v = b.select::<W64>(t, y, cur);
    write(b, rd, v);
    Ok(())
}

/// V9 の RETURN。JMPL と同じく rs1 + operand2 へ飛ぶ遅延スロット
/// 付き CTI だが、rd への戻り書き込みはしない。非特権命令。
/// Ref: SPEC-SPARC-V9 §RETURN.
pub fn ret<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    // V9 の RETURN は RESTORE を内蔵する（遅延スロットは戻った窓で
    // 実行される）。CANRESTORE が 0 なら window_underflow（fill_*_normal）
    // トラップを上げる。
    // Ref: SPEC-SPARC-V9 §RETURN, §RESTORE.
    window_guard(b, canrestore_ref(), 0xc0)?;
    let base = read(b, rs1);
    let off = src2(b, s);
    let sum = b.add::<W64>(base, off);
    let m = wmask(b, sum);
    let target = amask(b, m);
    let nw = nwindows(b);
    step_cwp(b, nw - 1);
    step_counter(b, canrestore_ref(), -1);
    step_counter(b, cansave_ref(), 1);
    b.set(npc_ref(), target);
    Ok(())
}

/// 観測可能な効果のない命令群。no-op で済ませる。
/// STBAR/MEMBAR は本モデルのストアが常に順序どおり見えるため、
/// FLUSH は命令キャッシュを持たないため、SAVED/RESTORED は
/// ウィンドウの帳尻管理が OS 側の約束で観測不能なため、
/// FLUSHW はウィンドウのメモリ退避をモデル化していないため、
/// いずれも状態を動かさない。
/// Ref: SPEC-SPARC-V9 §STBAR, §MEMBAR, §FLUSH, §SAVED, §FLUSHW.
pub fn nop<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// 特権系トラップの送出。V8 ではすべて privileged_instruction=3。
/// V9 は `action` で分け、特権命令の実行は privileged_opcode=0x11、
/// ユーザーモードからの特権操作（restricted ASI アクセスなど）は
/// privileged_action=0x37 を使う。
/// Ref: SPEC-SPARC-V8 (Version 8) §Trap Categories;
/// SPEC-SPARC-V9 §Trap Type.
fn privileged_trap<B: Backend>(b: &mut B, action: bool) -> B::Exit {
    let v9 = b.param::<super::super::Word64Param>();
    let code = if v9 {
        if action { 0x37 } else { 0x11 }
    } else {
        3
    };
    let t = b.konst::<W64>(code);
    b.set(tt_ref(), t);
    b.raise(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Trap,
        code,
        addr: None,
        in_delay_slot: false,
    })
}

/// 特権命令をユーザーモードで実行したときの privileged トラップ。
/// tt は V8 の privileged_instruction=3、V9 の
/// privileged_opcode=0x11。このモデルはユーザーモードだけを扱うので、
/// rd/wr psr・wim・tbr、rett、V9 の done/retry は無条件にここへ来る。
/// Ref: SPEC-SPARC-V8 (Version 8) §Privileged Instructions;
/// SPEC-SPARC-V9 §Trap Type.
pub fn privileged<B: Backend>(b: &mut B) -> B::Exit {
    privileged_trap(b, false)
}

/// 特権レベルの判定。V7/V8 は PSR.S（ビット 7）、V9 は PSTATE.PRIV
/// （tstate ビット 10）を見る。非特権なら privileged トラップを上げる
/// （V8 の privileged_instruction=3、V9 の privileged_action=0x37）。
/// ASI 指定形が使う。
/// Ref: SPEC-SPARC-V8 (Version 8) §Privileged Instructions;
/// SPEC-SPARC-V9 §PSTATE.
fn privileged_check<B: Backend>(b: &mut B) -> Flow<B> {
    let sup = if b.param::<super::super::Word64Param>() {
        // TSTATE: GL|CCR|ASI|pil|PSTATE|CWP で、PSTATE.PRIV は
        // TSTATE ビット 10（PSTATE 桁のビット 2）にある。
        let ts = b.get(tstate_ref());
        let sh = b.konst::<W64>(10);
        let s = b.shr_l::<W64>(ts, sh);
        let one = b.konst::<W64>(1);
        b.and::<W64>(s, one)
    } else {
        let p = b.get(psr_ref());
        let p64 = b.zext::<W32, W64>(p);
        let sh = b.konst::<W64>(7);
        let s = b.shr_l::<W64>(p64, sh);
        let one = b.konst::<W64>(1);
        b.and::<W64>(s, one)
    };
    let zero = b.konst::<W64>(0);
    let user = b.cmp::<W64>(Cmp::Eq, sup, zero);
    b.if_then(user, |bb| Err(privileged_trap(bb, true)))
}

/// ASI 指定形の権限判定。V7/V8 はすべて特権。V9 は ASI が 0x80
/// 未満（restricted）のときだけ特権が要り、0x80 以上の
/// nonrestricted ASI はユーザーモードでもアクセスできる。
/// Ref: SPEC-SPARC-V9 §Address Space Identifiers.
pub(super) fn asi_priv_check<B: Backend>(b: &mut B, asi: B::V<W64>) -> Flow<B> {
    if !b.param::<super::super::Word64Param>() {
        return privileged_check(b);
    }
    let lim = b.konst::<W64>(0x80);
    let restr = b.cmp::<W64>(Cmp::LtU, asi, lim);
    b.if_then(restr, |bb| privileged_check(bb))
}

/// 遅延スロット 1 命令ぶん。annul が 0 のときだけ `slot` を実行する。
/// annul ビットは実行前に消費するため、スロットが制御転送命令の
/// ときにその命令自身が立てる annul（DCTI couple）が残る。
/// commit は呼び出し側が行う。
pub fn delay_slot_exec<B: Backend>(b: &mut B, slot: impl FnOnce(&mut B) -> Flow<B>) -> Flow<B> {
    let annul = b.get(annul_ref());
    let zero = b.konst::<W64>(0);
    let run = b.cmp::<W64>(Cmp::Eq, annul, zero);
    b.set(annul_ref(), zero);
    b.if_then(run, slot)
}

/// 遅延スロットのステップ。annul が 0 のときだけ `slot` を実行し、
/// commit する。
pub fn delay_slot<B: Backend>(b: &mut B, slot: impl FnOnce(&mut B) -> Flow<B>) -> Flow<B> {
    delay_slot_exec(b, slot)?;
    commit(b)
}

/// 遅延スロットの実行後に pc を npc に進め、npc を +4 する。
pub fn commit<B: Backend>(b: &mut B) -> Flow<B> {
    let npc: B::V<W64> = b.get(npc_ref());
    b.set(pc_ref(), npc);
    let four = b.konst::<W64>(4);
    let sum = b.add::<W64>(npc, four);
    let m = wmask(b, sum);
    let next = amask(b, m);
    b.set(npc_ref(), next);
    Ok(())
}

/// RDASI/WRASI（V9、非特権）。%asi は 8 ビット。
/// Ref: SPEC-SPARC-V9 §Read/Write Ancillary State Register.
pub(super) fn rdasi<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let v = b.get(asi_ref());
    write(b, rd, v);
    Ok(())
}

pub(super) fn wrasi<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let v = b.xor::<W64>(x, y);
    let m = b.konst::<W64>(0xff);
    let w = b.and::<W64>(v, m);
    b.set(asi_ref(), w);
    Ok(())
}

/// RDGSR/WRGSR（V9、非特権）。%gsr は ASR 19 で V9 の実装依存
/// ASR（impl. dep. #47/#48）。FPU 無効時に fp_disabled とするのは
/// UltraSPARC 系の拡張の扱いで、一次資料に根拠のない設計判断。
/// Ref: SPEC-SPARC-V9 §Read State Register, §Write State Register.
pub(super) fn rdgsr<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    fp_check(b)?;
    let v = b.get(gsr_ref());
    write(b, rd, v);
    Ok(())
}

pub(super) fn wrgsr<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    fp_check(b)?;
    let x = read(b, rs1);
    let y = src2(b, s);
    let v = b.xor::<W64>(x, y);
    b.set(gsr_ref(), v);
    Ok(())
}

/// RDFPRS/WRFPRS。FPRS は 3 ビット（DU|DL|FEF）。
pub(super) fn rdfprs<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let v = b.get(fprs_ref());
    write(b, rd, v);
    Ok(())
}

pub(super) fn wrfprs<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> Flow<B> {
    let x = read(b, rs1);
    let y = src2(b, s);
    let v = b.xor::<W64>(x, y);
    // 定義ビットは DU|DL|FEF の 3 ビットだけだが、予約ビットの
    // 読み戻しは仕様書が黙っているので、下位 32 ビットをそのまま
    // 保持する設計判断とする。
    let m = b.konst::<W64>(0xffff_ffff);
    let w = b.and::<W64>(v, m);
    b.set(fprs_ref(), w);
    Ok(())
}
