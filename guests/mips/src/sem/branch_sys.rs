// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS の分岐（遅延スロット・R6 コンパクト分岐）・トラップ・RDHWR 命令である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, Flow, GuestException, W64};

use super::state::{
    Gpr, const_w64, hwr_ref, is64_ref, mask32, npc_ref, nullify_ref, pc_ref, raise_trap, read,
    sext_w, sext32, write,
};

/// BEQZALC。R6 の遅延スロットなし分岐・リンク。rt==0 のときだけ飛び、
/// $31 へのリンク（pc+4）は無条件に書く。不成立でも pc は次の命令へ進む。
/// npc は変えない。
pub fn beqzalc<B: Backend>(b: &mut B, _rs: Gpr, rt: Gpr, pc: u64, disp: i32) -> Flow<B> {
    // デコードが rs==0 を保証する。分岐条件 rt==0 はここで調べる。
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(polyisa_sem::Cmp::Eq, y, zero);
    let fall = const_w64(b, pc.wrapping_add(4));
    write(b, Gpr(31), fall);
    let target = pc
        .wrapping_add(4)
        .wrapping_add((disp as i64 as u64).wrapping_mul(4));
    let dest = const_w64(b, target);
    let next = b.select::<W64>(take, dest, fall);
    b.set(pc_ref(), next);
    Ok(())
}

/// BEQ。遅延スロット付き。成立時のみ npc を書き換える。
/// fallthrough は pc+8 を内部で計算する（呼び出し側の事前設定に依存しない）。
pub fn beq_delay<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let eq = b.cmp::<W64>(polyisa_sem::Cmp::Eq, x, y);
    let target = pc
        .wrapping_add(4)
        .wrapping_add((disp as i64 as u64).wrapping_mul(4));
    let t = const_w64(b, target);
    let fall = const_w64(b, pc.wrapping_add(8));
    let chosen = b.select::<W64>(eq, t, fall);
    b.set(npc_ref(), chosen);
    Ok(())
}

/// J。遅延スロット付きの無条件ジャンプ。
/// target は (PC+4)[31:28] 合成済みの完成形を呼び出し側が渡す（本格実装で合成する）。
pub fn j_delay<B: Backend>(b: &mut B, target: u64) -> Flow<B> {
    let t = const_w64(b, target);
    b.set(npc_ref(), t);
    Ok(())
}

/// 遅延スロットの実行後に pc を npc に進め、npc を +4 する。
pub fn commit<B: Backend>(b: &mut B) -> Flow<B> {
    let npc: B::V<W64> = b.get(npc_ref());
    b.set(pc_ref(), npc);
    let four = b.konst::<W64>(4);
    let next = b.add::<W64>(npc, four);
    b.set(npc_ref(), next);
    Ok(())
}

fn delay_branch<B: Backend>(b: &mut B, pc: u64, disp: i32, take: B::B, link: bool) -> Flow<B> {
    if link {
        let linked = const_w64(b, pc.wrapping_add(8));
        write(b, Gpr(31), linked);
    }
    let target = pc
        .wrapping_add(4)
        .wrapping_add((disp as i64 as u64).wrapping_mul(4));
    let taken = const_w64(b, target);
    let fall = const_w64(b, pc.wrapping_add(8));
    let chosen = b.select::<W64>(take, taken, fall);
    b.set(npc_ref(), chosen);
    Ok(())
}

fn cmp_regs<B: Backend>(b: &mut B, op: Cmp, rs: Gpr, rt: Gpr) -> B::B {
    match op {
        Cmp::LtS | Cmp::GtS | Cmp::LeS | Cmp::GeS => {
            let x = read(b, rs);
            let x = sext_w(b, x);
            let y = read(b, rt);
            let y = sext_w(b, y);
            b.cmp::<W64>(op, x, y)
        }
        _ => {
            let x = read(b, rs);
            let y = read(b, rt);
            // 64 ビットモデルはレジスタが正規化済みなので生の比較が HW と一致する。
            // 32 ビットモデルは下位 32 ビットで比較する。
            let flag: B::V<W64> = b.get(is64_ref());
            let zero = b.konst::<W64>(0);
            let is64 = b.cmp::<W64>(Cmp::Ne, flag, zero);
            let xm = mask32(b, x);
            let ym = mask32(b, y);
            let xsel = b.select::<W64>(is64, x, xm);
            let ysel = b.select::<W64>(is64, y, ym);
            b.cmp::<W64>(op, xsel, ysel)
        }
    }
}

fn cmp_zero<B: Backend>(b: &mut B, op: Cmp, rs: Gpr) -> B::B {
    let x = read(b, rs);
    let x = sext_w(b, x);
    let zero = b.konst::<W64>(0);
    b.cmp::<W64>(op, x, zero)
}

/// BNE。遅延スロット付き。
pub fn bne_delay<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_regs(b, Cmp::Ne, rs, rt);
    delay_branch(b, pc, disp, take, false)
}

/// BLEZ。
pub fn blez_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LeS, rs);
    delay_branch(b, pc, disp, take, false)
}

/// BGTZ。
pub fn bgtz_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GtS, rs);
    delay_branch(b, pc, disp, take, false)
}

/// BLTZ。
pub fn bltz_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LtS, rs);
    delay_branch(b, pc, disp, take, false)
}

/// BGEZ。
pub fn bgez_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GeS, rs);
    delay_branch(b, pc, disp, take, false)
}

/// BLTZAL。リンクは遅延スロットの次（pc+8）。
pub fn bltzal_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LtS, rs);
    delay_branch(b, pc, disp, take, true)
}

/// BGEZAL。
pub fn bgezal_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GeS, rs);
    delay_branch(b, pc, disp, take, true)
}

/// JAL。リンクは pc+8。
pub fn jal_delay<B: Backend>(b: &mut B, pc: u64, target: u64) -> Flow<B> {
    let linked = const_w64(b, pc.wrapping_add(8));
    write(b, Gpr(31), linked);
    let dest = const_w64(b, target);
    b.set(npc_ref(), dest);
    Ok(())
}

/// branch-likely の共通処理。成立すれば遅延スロットを実行して target へ、
/// 不成立なら遅延スロットを無効化して pc+8 へ進む。
/// `link` が立つ *all 形式は成立・不成立にかかわらず ra=pc+8 にリンクする。
pub(super) fn likely_delay<B: Backend>(
    b: &mut B,
    pc: u64,
    disp: i32,
    take: B::B,
    link: bool,
) -> Flow<B> {
    if link {
        let linked = const_w64(b, pc.wrapping_add(8));
        write(b, Gpr(31), linked);
    }
    let target = pc
        .wrapping_add(4)
        .wrapping_add((disp as i64 as u64).wrapping_mul(4));
    let taken = const_w64(b, target);
    let fall = const_w64(b, pc.wrapping_add(8));
    let chosen = b.select::<W64>(take, taken, fall);
    b.set(npc_ref(), chosen);
    let one = b.konst::<W64>(1);
    let zero = b.konst::<W64>(0);
    let flag = b.select::<W64>(take, zero, one);
    b.set(nullify_ref(), flag);
    Ok(())
}

/// BEQL。不成立なら遅延スロットを無効化する。
pub fn beql_delay<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_regs(b, Cmp::Eq, rs, rt);
    likely_delay(b, pc, disp, take, false)
}

/// BNEL。
pub fn bnel_delay<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_regs(b, Cmp::Ne, rs, rt);
    likely_delay(b, pc, disp, take, false)
}

/// BLEZL。rs<=0 で成立。
pub fn blezl_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LeS, rs);
    likely_delay(b, pc, disp, take, false)
}

/// BGTZL。rs>0 で成立。
pub fn bgtzl_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GtS, rs);
    likely_delay(b, pc, disp, take, false)
}

/// BLTZL。
pub fn bltzl_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LtS, rs);
    likely_delay(b, pc, disp, take, false)
}

/// BGEZL。
pub fn bgezl_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GeS, rs);
    likely_delay(b, pc, disp, take, false)
}

/// BLTZALL。成立・不成立にかかわらずリンクする。
pub fn bltzall_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::LtS, rs);
    likely_delay(b, pc, disp, take, true)
}

/// BGEZALL。
pub fn bgezall_delay<B: Backend>(b: &mut B, rs: Gpr, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GeS, rs);
    likely_delay(b, pc, disp, take, true)
}

/// JR。32 ビットモデルでは飛び先は rs の下位 32 ビットを語境界に揃えた値、
/// 64 ビットモデルでは rs 全体を語境界に揃えた値。
pub fn jr_delay<B: Backend>(b: &mut B, rs: Gpr, is64: bool) -> Flow<B> {
    let dest = read(b, rs);
    let dest = if is64 { dest } else { mask32(b, dest) };
    let align = b.konst::<W64>(if is64 {
        0xffff_ffff_ffff_fffc
    } else {
        0xffff_fffc
    });
    let target = b.and::<W64>(dest, align);
    b.set(npc_ref(), target);
    Ok(())
}

/// JALR。リンクは pc+8。飛び先は書き込み前の rs を語境界に揃えた値。
/// `is64` では rs 全体を使う。
pub fn jalr_delay<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, pc: u64, is64: bool) -> Flow<B> {
    let dest = read(b, rs);
    let dest = if is64 { dest } else { mask32(b, dest) };
    let align = b.konst::<W64>(if is64 {
        0xffff_ffff_ffff_fffc
    } else {
        0xffff_fffc
    });
    let target = b.and::<W64>(dest, align);
    let linked = const_w64(b, pc.wrapping_add(8));
    write(b, rd, linked);
    b.set(npc_ref(), target);
    Ok(())
}

fn raise_code<B: Backend>(b: &mut B, code: u64) -> Flow<B> {
    Err(b.raise(GuestException {
        kind: ExceptionKind::Break,
        code,
        addr: None,
        in_delay_slot: false,
    }))
}

/// SYSCALL。番号の解釈は呼び出し側。ここでは終了の印だけを返す。
pub fn syscall<B: Backend>(b: &mut B) -> Flow<B> {
    raise_code(b, 1)
}

/// BREAK。
pub fn break_<B: Backend>(b: &mut B) -> Flow<B> {
    raise_code(b, 2)
}

/// RDHWR rt,rd。ユーザーの HW レジスタを読む。
/// rd=0〜3 は HWREna 対応の hwr[rd]、rd=29 は ULR（TLS ポインタ）で、
/// `set_thread_area` が hwr[3] に置く値を返す。rd=30/31 は 0 を返す。
pub fn rdhwr<B: Backend>(b: &mut B, rt: Gpr, rd: u32) -> Flow<B> {
    let raw: B::V<W64> = match rd {
        0..=3 => b.get(hwr_ref(rd as u8)),
        // $29 (ULR) は TLS ポインタ。64 ビットモデルでは全幅で返す。
        29 => b.get(hwr_ref(3)),
        _ => b.konst::<W64>(0),
    };
    let v = if rd <= 3 { sext32(b, raw) } else { raw };
    write(b, rt, v);
    Ok(())
}

/// TEQ rs,rt。等しければトラップ。
pub fn teq<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let eq = b.cmp::<W64>(Cmp::Eq, x, y);
    b.if_then(eq, |b| raise_trap(b))
}

/// BC off26。遅延スロットなしの無条件分岐。pc を直接書き換える。
pub fn bc<B: Backend>(b: &mut B, target: u64) -> Flow<B> {
    let t = const_w64(b, target);
    b.set(pc_ref(), t);
    Ok(())
}

/// BALC off26。リンク（pc+4）して飛ぶ。
pub fn balc<B: Backend>(b: &mut B, pc: u64, target: u64) -> Flow<B> {
    let l = const_w64(b, pc.wrapping_add(4));
    write(b, Gpr(31), l);
    let t = const_w64(b, target);
    b.set(pc_ref(), t);
    Ok(())
}

/// JIC rt,off。遅延スロットなしのレジスタジャンプ（pc<-rt+off）。
pub fn jic<B: Backend>(b: &mut B, rt: Gpr, off: i32) -> Flow<B> {
    let v = read(b, rt);
    let o = b.konst::<W64>(off as i64 as u64);
    let t = b.add::<W64>(v, o);
    b.set(pc_ref(), t);
    Ok(())
}

/// JIALC rt,off。リンクして飛ぶ。
pub fn jialc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, off: i32) -> Flow<B> {
    let l = const_w64(b, pc.wrapping_add(4));
    write(b, Gpr(31), l);
    let v = read(b, rt);
    let o = b.konst::<W64>(off as i64 as u64);
    let t = b.add::<W64>(v, o);
    b.set(pc_ref(), t);
    Ok(())
}

/// BEQZC rs,off21。遅延スロットなし。rs==0 で飛ぶ。
pub fn beqzc<B: Backend>(b: &mut B, rs: Gpr, pc: u64, target: u64) -> Flow<B> {
    let v = read(b, rs);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Eq, v, zero);
    let fall = const_w64(b, pc.wrapping_add(4));
    let t = const_w64(b, target);
    let n = b.select::<W64>(take, t, fall);
    b.set(pc_ref(), n);
    Ok(())
}

/// BNEZC。
pub fn bnezc<B: Backend>(b: &mut B, rs: Gpr, pc: u64, target: u64) -> Flow<B> {
    let v = read(b, rs);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Ne, v, zero);
    let fall = const_w64(b, pc.wrapping_add(4));
    let t = const_w64(b, target);
    let n = b.select::<W64>(take, t, fall);
    b.set(pc_ref(), n);
    Ok(())
}

// ---- R6 のコンパクト分岐（比較・リンク・ゼロ比較）----
// フィールド値の分解（rs==0 / rs==rt / rs<rt 等）はデコードで保証される。
// pc に次の実行先を直接置き、npc は変えない（step が npc=pc+4 を張る）。
// Ref: SPEC-MIPS-R6 (Rev 6.06).

/// 条件 take なら target、不成立なら pc+4。link は無条件に $31=pc+4。
fn cbranch<B: Backend>(b: &mut B, take: B::B, pc: u64, target: u64, link: bool) -> Flow<B> {
    let fall = const_w64(b, pc.wrapping_add(4));
    if link {
        write(b, Gpr(31), fall);
    }
    let t = const_w64(b, target);
    let n = b.select::<W64>(take, t, fall);
    b.set(pc_ref(), n);
    Ok(())
}

/// BEQC。rs==rt で飛ぶ。
pub fn beqc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::Eq, x, y);
    cbranch(b, take, pc, target, false)
}

/// BNEC。rs!=rt で飛ぶ。
pub fn bnec<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::Ne, x, y);
    cbranch(b, take, pc, target, false)
}

/// 32 ビット加算の符号付き溢れ。低 32 ビットの和が i32 に収まらなければ真。
fn ovf32<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> B::B {
    let x = read(b, rs);
    let y = read(b, rt);
    let sx = sext32(b, x);
    let sy = sext32(b, y);
    let ss = b.add::<W64>(sx, sy);
    let back = sext32(b, ss);
    b.cmp::<W64>(Cmp::Ne, ss, back)
}

/// BOVC。rs+rt が 32 ビット符号付き溢れなら飛ぶ。
pub fn bovc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let take = ovf32(b, rs, rt);
    cbranch(b, take, pc, target, false)
}

/// BNVC。溢れなければ飛ぶ。
pub fn bnvc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let sx = sext32(b, x);
    let sy = sext32(b, y);
    let ss = b.add::<W64>(sx, sy);
    let back = sext32(b, ss);
    let take = b.cmp::<W64>(Cmp::Eq, ss, back);
    cbranch(b, take, pc, target, false)
}

/// BNEZALC。rt!=0 でリンクして飛ぶ。
pub fn bnezalc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Ne, y, zero);
    cbranch(b, take, pc, target, true)
}

/// BLEZALC。rt<=0（符号付き）でリンクして飛ぶ。
pub fn blezalc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::LeS, y, zero);
    cbranch(b, take, pc, target, true)
}

/// BGEZALC。rt>=0 でリンクして飛ぶ。
pub fn bgezalc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::GeS, y, zero);
    cbranch(b, take, pc, target, true)
}

/// BGEUC。rs>=rt（符号なし）で飛ぶ。
pub fn bgeuc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::GeU, x, y);
    cbranch(b, take, pc, target, false)
}

/// BGTZALC。rt>0 でリンクして飛ぶ。
pub fn bgtzalc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::GtS, y, zero);
    cbranch(b, take, pc, target, true)
}

/// BLTZALC。rt<0 でリンクして飛ぶ。
pub fn bltzalc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::LtS, y, zero);
    cbranch(b, take, pc, target, true)
}

/// BLTUC。rs<rt（符号なし）で飛ぶ。
pub fn bltuc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::LtU, x, y);
    cbranch(b, take, pc, target, false)
}

/// BLEZC。rt<=0 で飛ぶ。
pub fn blezc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::LeS, y, zero);
    cbranch(b, take, pc, target, false)
}

/// BGEZC。rt>=0 で飛ぶ。
pub fn bgezc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::GeS, y, zero);
    cbranch(b, take, pc, target, false)
}

/// BGEC。rs>=rt（符号付き）で飛ぶ。
pub fn bgec<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::GeS, x, y);
    cbranch(b, take, pc, target, false)
}

/// BGTZC。rt>0 で飛ぶ。
pub fn bgtzc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::GtS, y, zero);
    cbranch(b, take, pc, target, false)
}

/// BLTZC。rt<0 で飛ぶ。
pub fn bltzc<B: Backend>(b: &mut B, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::LtS, y, zero);
    cbranch(b, take, pc, target, false)
}

/// BLTC。rs<rt（符号付き）で飛ぶ。
pub fn bltc<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, pc: u64, target: u64) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let take = b.cmp::<W64>(Cmp::LtS, x, y);
    cbranch(b, take, pc, target, false)
}

// ---- R6 の REGIMM 系（NAL/BAL/DAHI/DATI）と上位即値（AUI/DAUI）----
// Ref: SPEC-MIPS-R6 (Rev 6.06).

/// BAL。常に飛ぶリンク分岐（遅延スロット付き）。BGEZAL $0 と同じ意味論。
pub fn bal_delay<B: Backend>(b: &mut B, pc: u64, disp: i32) -> Flow<B> {
    let take = cmp_zero(b, Cmp::GeS, Gpr(0));
    delay_branch(b, pc, disp, take, true)
}

/// NAL。リンクのみ（$31=pc+8）。分岐しない。
pub fn nal<B: Backend>(b: &mut B, pc: u64) -> Flow<B> {
    let linked = const_w64(b, pc.wrapping_add(8));
    write(b, Gpr(31), linked);
    Ok(())
}
