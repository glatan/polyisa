// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の整数演算（定数形成・加減算・論理・除算ステップ・BCD 訂正）である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, W64};

use super::super::Insn;
use super::cond::{
    arith_cond, ds_sub_cond, false_cond, log_cond, sub_cond, unit_add_cond, unit_zero_cond,
};
use super::state::{
    Gr, PSW_V, TRAP_COND, TRAP_OVERFLOW, and_n, assemble_21, bval, cb_ref, expand_16, is_neg, k,
    lowsign_11, psw_ref, raise, set_psw_n, shl_n, shr_n, sra_n,
};

// ----------------------------------------------------------------
// add/sub のオーバーフロー・キャリ
// Ref: SPEC-PARISC-11 §5-2（carry_borrows ベクトルと SV/UV 条件）、
// SPEC-PARISC-20 付録E.
// ----------------------------------------------------------------

/// `add` の符号付きオーバーフロー。`in1` はシフト済み。
pub(super) fn add_sv<B: Backend>(
    b: &mut B,
    res: B::V<W64>,
    in1: B::V<W64>,
    in2: B::V<W64>,
    orig_in1: B::V<W64>,
    shift: u64,
    d: bool,
) -> B::V<W64> {
    let mut sv = b.xor(res, in1);
    let t = b.xor(in1, in2);
    let t = b.not(t);
    sv = b.and(sv, t);
    match shift {
        0 => {}
        1 => {
            let t2 = b.add(orig_in1, orig_in1);
            let t2 = b.xor(t2, orig_in1);
            sv = b.or(sv, t2);
        }
        _ => {
            let sign_bit = if d { 63 } else { 31 };
            let s = sra_n(b, orig_in1, sign_bit);
            let t2 = b.xor(s, orig_in1);
            let t2 = shr_n(b, t2, sign_bit - shift);
            let t2 = and_n(b, t2, (1u64 << shift) - 1);
            let zero2 = k(b, 0);
            let nz = b.cmp(Cmp::Ne, t2, zero2);
            let all = k(b, !0);
            sv = b.select::<W64>(nz, all, sv);
        }
    }
    sv
}

/// `add` の符号なしオーバーフロー（キャリアウト 0/1）。
/// `carry` はシフト済み加算の d 幅キャリ（0/1）。
pub(super) fn add_uv<B: Backend>(
    b: &mut B,
    carry: B::V<W64>,
    orig_in1: B::V<W64>,
    shift: u64,
    d: bool,
) -> B::V<W64> {
    if shift == 0 {
        carry
    } else {
        let sign_bit = if d { 63 } else { 31 };
        let t = shr_n(b, orig_in1, sign_bit - shift);
        let t = and_n(b, t, (1u64 << shift) - 1);
        b.or(t, carry)
    }
}

/// `sub` の符号付きオーバーフロー。
pub(super) fn sub_sv<B: Backend>(
    b: &mut B,
    res: B::V<W64>,
    in1: B::V<W64>,
    in2: B::V<W64>,
) -> B::V<W64> {
    let sv = b.xor(res, in1);
    let t = b.xor(in1, in2);
    b.and(sv, t)
}

/// 64 ビット加算のキャリアウト（0/1）。res = in1+in2+cin（cin∈{0,1}）。
/// res <u in1 なら確定。cin=1 で res == in1 のときも繰り上がり
/// （この場合 in2+cin が 2^64 に達するので carry=1）。
fn carry64_cin<B: Backend>(b: &mut B, res: B::V<W64>, in1: B::V<W64>, cin: B::V<W64>) -> B::V<W64> {
    let lt = b.cmp(Cmp::LtU, res, in1);
    let lt = bval(b, lt);
    let eq = b.cmp(Cmp::Eq, res, in1);
    let eq = bval(b, eq);
    let eq = b.and(eq, cin);
    b.or(lt, eq)
}

/// 32 ビット加算のキャリアウト（0/1）。cin は V（0/1）。
pub(super) fn carry32_cin<B: Backend>(
    b: &mut B,
    in1: B::V<W64>,
    in2: B::V<W64>,
    cin: B::V<W64>,
) -> B::V<W64> {
    let a = and_n(b, in1, 0xffff_ffff);
    let c = and_n(b, in2, 0xffff_ffff);
    let s = b.add(a, c);
    let s = b.add(s, cin);
    shr_n(b, s, 32)
}

/// PSW[C/B] の桁キャリベクトルを `cb` 状態へ保存する。
/// `x = in1 ^ in2 ^ dest` の bit i は「bit i へのキャリ」なので、
/// x を 4 ビット右シフト（`x >> 4`）すると各 4 ビット桁の出口
/// キャリが bit 4j（= C/B{15-j}）に揃う。bit60（C/B{0}）は全体の
/// キャリアウトを別計算で入れる。`in2` は実効の第 2 加数
/// （減算なら ~in2 + cin の ~in2 側）。
/// Ref: SPEC-PARISC-20 §7-5（C/B は各 BCD 桁のキャリ）.
fn save_carry<B: Backend>(
    b: &mut B,
    in1: B::V<W64>,
    in2: B::V<W64>,
    dest: B::V<W64>,
    c64: B::V<W64>,
) {
    let x = b.xor(in1, in2);
    let x = b.xor(x, dest);
    let xs = shr_n(b, x, 4);
    let cbv = and_n(b, xs, 0x1111_1111_1111_1111);
    let top = shl_n(b, c64, 60);
    let cbv = b.or(cbv, top);
    b.set(cb_ref(), cbv);
}

/// `add,c`/`sub,b`/`ds` が参照する語形・dw 形の桁キャリ
/// （0/1 の V）。d=false は C/B{8}（語のキャリ＝bit32 への
/// キャリ）、d=true は C/B{0}（64 ビットのキャリアウト）。
/// Ref: SPEC-PARISC-20 §7-5.
fn psw_carry<B: Backend>(b: &mut B, d: bool) -> B::V<W64> {
    let cbv = b.get(cb_ref());
    let sh = if d { 60 } else { 28 };
    let v = shr_n(b, cbv, sh);
    and_n(b, v, 1)
}

// ----------------------------------------------------------------
// 算術・論理命令の共通処理
// ----------------------------------------------------------------

/// dest = (in1 << shift) + in2 (+carry)。
/// `is_c` は `add,c`（psw キャリを足し込む）。
/// Ref: SPEC-PARISC-11 §ADD/ADDO/ADDC/SHnADD, SPEC-PARISC-20 付録D.
/// トラップは結果・キャリの公表より先に評価する（オーバーフロー
/// 形式・条件トラップ形式とも、トラップした命令は GR[t] も
/// PSW[C/B] も更新しない）。
#[allow(clippy::too_many_arguments)]
fn do_add<B: Backend>(
    b: &mut B,
    rt: u64,
    orig_in1: B::V<W64>,
    in2: B::V<W64>,
    shift: u64,
    is_l: bool,
    is_tsv: bool,
    is_tc: bool,
    is_c: bool,
    cf: u64,
    d: bool,
) -> Result<(), B::Exit> {
    let in1 = if shift != 0 {
        let s = k(b, shift);
        b.shl(orig_in1, s)
    } else {
        orig_in1
    };
    let cin = if is_c { psw_carry(b, d) } else { k(b, 0) };
    let mut dest = b.add(in1, in2);
    if is_c {
        dest = b.add(dest, cin);
    }
    let c = cf >> 1;
    let need_sv = is_tsv || c == 2 || c == 3 || c == 6;
    let zero = k(b, 0);
    let mut sv = zero;
    if need_sv {
        sv = add_sv(b, dest, in1, in2, orig_in1, shift, d);
    }
    // cin 込みの幅内キャリアウト（0/1）。cb{0} に対応。
    let c32 = carry32_cin(b, in1, in2, cin);
    let c64 = carry64_cin(b, dest, in1, cin);
    let cout = if d { c64 } else { c32 };
    let uv = if c == 4 || c == 5 {
        add_uv(b, cout, orig_in1, shift, d)
    } else {
        zero
    };
    let cond = arith_cond(b, cf, d, dest, uv, sv);
    // トラップは結果・キャリの公表に先立つ。
    if is_tsv {
        let over = is_neg(b, sv, d);
        b.if_then(over, |b| {
            Err(raise::<B>(b, ExceptionKind::Trap, TRAP_OVERFLOW))
        })?;
    }
    if is_tc {
        b.if_then(cond, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_COND)))?;
    }
    if !is_l {
        // PSW[C/B] の桁キャリ列を保存。
        save_carry(b, in1, in2, dest, c64);
    }
    Gr(rt as u8).set(b, dest);
    if !is_tc && cf != 0 {
        // 条件完語は次命令を無効化する（PSW.N ← cond）。
        let condv = bval(b, cond);
        set_psw_n(b, condv);
    }
    Ok(())
}

/// dest = in1 - in2（is_b ならさらに !borrow を引く）。
/// spec: SUB は `GR[r1] + ~GR[r2] + 1`、SUBB は
/// `GR[r1] + ~GR[r2] + PSW[C/B]{0}`。
/// Ref: SPEC-PARISC-11 §SUB/SUBB, SPEC-PARISC-20 付録D.
/// トラップは結果・キャリの公表に先立つ。
#[allow(clippy::too_many_arguments)]
fn do_sub<B: Backend>(
    b: &mut B,
    rt: u64,
    in1: B::V<W64>,
    in2: B::V<W64>,
    is_tsv: bool,
    is_b: bool,
    is_tc: bool,
    cf: u64,
    d: bool,
) -> Result<(), B::Exit> {
    // cin_eff = is_b ? psw_carry : 1。dest = in1 + ~in2 + cin_eff。
    let cin = if is_b { psw_carry(b, d) } else { k(b, 1) };
    let not2 = b.not(in2);
    let dest = b.add(in1, not2);
    let dest = b.add(dest, cin);
    let c = cf >> 1;
    let need_sv = is_tsv || c == 2 || c == 3 || c == 6;
    let sv = if need_sv {
        sub_sv(b, dest, in1, in2)
    } else {
        k(b, 0)
    };
    // carry-out（借りなし=1）を cin 込みで計算。
    let c32 = carry32_cin(b, in1, not2, cin);
    let c64 = carry64_cin(b, dest, in1, cin);
    let cout = if d { c64 } else { c32 };
    let cond = if is_b {
        // SUBB の条件は、cin を含めた結果と cout で評価する。
        // Table 5-3/D-3 の字義は「opd1 vs opd2（GR の生値）」の
        // 被演算子比較だが、その表は cin=1 固定の SUB 系で書かれた
        // もので、cin=0（borrow 継続）の等号縁では字義とはずれる
        // （`=` が in1==in2+1、`<<` が in1<=in2 となる）。cin を含む
        // 実効減数で評価する読みは、多語の borrow 連鎖の条件として
        // 意味を持つ（`<<` が「この語でも借りが残る」を表す）唯一の
        // 読みで、spec 自身の `<<`＝「unsigned overflow（減算結果
        // が 0 未満）」の定義とも整合する。cin=1 では両読み一致。
        // Ref: SPEC-PARISC-11 §5 Table 5-3, SPEC-PARISC-20 付録D
        // Table D-3.
        arith_cond(b, cf, d, dest, cout, sv)
    } else {
        sub_cond(b, cf, d, dest, in1, in2, sv)
    };
    if is_tsv {
        let over = is_neg(b, sv, d);
        b.if_then(over, |b| {
            Err(raise::<B>(b, ExceptionKind::Trap, TRAP_OVERFLOW))
        })?;
    }
    if is_tc {
        b.if_then(cond, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_COND)))?;
    }
    save_carry(b, in1, not2, dest, c64);
    Gr(rt as u8).set(b, dest);
    if !is_tc && cf != 0 {
        let condv = bval(b, cond);
        set_psw_n(b, condv);
    }
    Ok(())
}

/// COMCLR/COMICLR：比較結果を条件に使い、rt は必ず 0 にする。
/// PSW[C/B] は更新しない（SPEC-PARISC-11 §COMCLR）。
fn do_cmpclr<B: Backend>(
    b: &mut B,
    rt: u64,
    in1: B::V<W64>,
    in2: B::V<W64>,
    cf: u64,
    d: bool,
) -> Result<(), B::Exit> {
    let dest = b.sub(in1, in2);
    let sv = {
        let need = matches!(cf >> 1, 2 | 3 | 6);
        if need {
            sub_sv(b, dest, in1, in2)
        } else {
            k(b, 0)
        }
    };
    let cond = sub_cond(b, cf, d, dest, in1, in2, sv);
    let zero = k(b, 0);
    Gr(rt as u8).set(b, zero);
    if cf != 0 {
        let condv = bval(b, cond);
        set_psw_n(b, condv);
    }
    Ok(())
}

/// 整数定数形成・算術・論理・補助命令の実行。
pub(super) fn exec_alu<B: Backend>(b: &mut B, insn: Insn, ops: &[u64]) -> Result<(), B::Exit> {
    match insn {
        // ---- 即値 ----
        Insn::Ldil => {
            let v = k(b, assemble_21(ops[1]));
            Gr(ops[0] as u8).set(b, v);
        }
        Insn::Addil => {
            // addil i,r → r1 = gr[r] + i21。
            let src = Gr(ops[0] as u8).get(b);
            let im = k(b, assemble_21(ops[1]));
            let v = b.add(src, im);
            Gr(1).set(b, v);
        }
        Insn::Ldo => {
            let rb = ops[0];
            let i = expand_16(ops[2]);
            let v = if rb == 0 {
                k(b, i)
            } else {
                let src = Gr(rb as u8).get(b);
                let im = k(b, i);
                b.add(src, im)
            };
            Gr(ops[1] as u8).set(b, v);
        }
        // ---- FRRICD 即値算術 ----
        Insn::Addi | Insn::AddiTsv | Insn::AddiTc | Insn::AddiTcTsv => {
            let is_tsv = matches!(insn, Insn::AddiTsv | Insn::AddiTcTsv);
            let is_tc = matches!(insn, Insn::AddiTc | Insn::AddiTcTsv);
            let im = k(b, lowsign_11(ops[3]));
            let r = Gr(ops[0] as u8).get(b);
            do_add(
                b, ops[1], im, r, 0, false, is_tsv, is_tc, false, ops[2], false,
            )?;
        }
        Insn::Subi | Insn::SubiTsv => {
            let im = k(b, lowsign_11(ops[3]));
            let r = Gr(ops[0] as u8).get(b);
            do_sub(
                b,
                ops[1],
                im,
                r,
                insn == Insn::SubiTsv,
                false,
                false,
                ops[2],
                false,
            )?;
        }
        Insn::Cmpiclr => {
            let im = k(b, lowsign_11(ops[4]));
            let r = Gr(ops[0] as u8).get(b);
            do_cmpclr(b, ops[1], im, r, ops[2], ops[3] != 0)?;
        }
        // ---- FRRICD 論理・補助 ----
        Insn::Andcm | Insn::And | Insn::Or | Insn::Xor | Insn::Uxor => {
            // opd1 = GR[r1]（ops[1]）、opd2 = GR[r2]（ops[0]）。
            // ANDCM は GR[r1] AND ~GR[r2] で可換でないので注意。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            let (cf, d, t) = (ops[2], ops[3] != 0, ops[4]);
            let dest = match insn {
                Insn::Andcm => {
                    let n = b.not(r2);
                    b.and(r1, n)
                }
                Insn::And => b.and(r1, r2),
                Insn::Or => b.or(r1, r2),
                _ => b.xor(r1, r2),
            };
            Gr(t as u8).set(b, dest);
            if cf != 0 {
                let cond = if insn == Insn::Uxor {
                    unit_zero_cond(b, cf, d, dest)
                } else {
                    log_cond(b, cf, d, dest)
                };
                let condv = bval(b, cond);
                set_psw_n(b, condv);
            }
        }
        Insn::Cmpclr => {
            // COMCLR: opd1 = GR[r1]（ops[1]）、opd2 = GR[r2]（ops[0]）。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            do_cmpclr(b, ops[4], r1, r2, ops[2], ops[3] != 0)?;
        }
        Insn::Uaddcm | Insn::UaddcmTc => {
            // UADDCM: GR[t] ← GR[r1] + ~GR[r2]。条件はユニット条件
            // （Table 5-6/D-11：SBZ/SHZ/SDC/SBC/SHC とその否定）。
            // opd1 = GR[r1]（ops[1]）、opd2 = GR[r2]（ops[0]）。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            let (cf, d, t) = (ops[2], ops[3] != 0, ops[4]);
            let n2 = b.not(r2);
            let dest = b.add(r1, n2);
            // 条件・キャリ評価はトラップの前に行う（uaddcmt は
            // トラップしたら GR[t] を更新しない）。
            let cond = if cf != 0 {
                // xsum = in1 ^ ~in2 ^ dest = 各ビット位置への
                // キャリーイン。ユニット境界のビットがユニット
                // キャリーアウト。
                let xa = b.xor(r1, n2);
                let xsum = b.xor(xa, dest);
                let zero = k(b, 0);
                let cin = zero;
                let cout = if d {
                    carry64_cin(b, dest, r1, cin)
                } else {
                    carry32_cin(b, r1, n2, cin)
                };
                unit_add_cond(b, cf, d, dest, xsum, cout)
            } else {
                false_cond(b)
            };
            if insn == Insn::UaddcmTc {
                b.if_then(cond, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_COND)))?;
            }
            Gr(t as u8).set(b, dest);
            if insn != Insn::UaddcmTc && cf != 0 {
                let condv = bval(b, cond);
                set_psw_n(b, condv);
            }
        }
        Insn::Ds => {
            // DS,cond r1,r2,t：非回復除算の 1 ビットステップ。
            // ops = [r2, r1, cf, t]。
            //   partial = cat(lshift(GR[r1],1), PSW[C/B]{8})
            //   if (PSW[V]) GR[t] ← partial + ~GR[r2] + 1
            //   else        GR[t] ← partial + GR[r2]
            //   PSW[C/B] ← carry_borrows（本演算の桁キャリ列）
            //   PSW[V] ← xor(carry_borrows{8}, GR[r2]{32})
            // 商ビットが語の桁キャリ C/B{8} になる。
            // Ref: SPEC-PARISC-11 §5-111, SPEC-PARISC-20 §7-47.
            let r2 = Gr(ops[0] as u8).get(b);
            let r1 = Gr(ops[1] as u8).get(b);
            let (cf, t) = (ops[2], ops[3]);
            // シフトインする商ビット候補は語の桁キャリ C/B{8}。
            let cb8 = psw_carry(b, false);
            let r1s = shl_n(b, r1, 1);
            let partial = b.or(r1s, cb8);
            // 旧 PSW[V] で加算/減算を切り替える。
            let p = b.get(psw_ref());
            let pv = and_n(b, p, PSW_V);
            let zero = k(b, 0);
            let v_set = b.cmp(Cmp::Ne, pv, zero);
            let not2 = b.not(r2);
            let in2 = b.select::<W64>(v_set, not2, r2);
            let cin = bval(b, v_set);
            let dest = b.add(partial, in2);
            let dest = b.add(dest, cin);
            // 桁キャリ列（C/B{0..15}）と 64 ビットの出口キャリ。
            let c64 = carry64_cin(b, dest, partial, cin);
            save_carry(b, partial, in2, dest, c64);
            // PSW[V] ← carry_borrows{8}（語の出口キャリ＝
            // bit32 へのキャリ）xor GR[r2]{32}（語の符号 = LSB
            // bit31）。
            let x = b.xor(partial, in2);
            let x = b.xor(x, dest);
            let xs = shr_n(b, x, 32);
            let cb8_new = and_n(b, xs, 1);
            let r2sh = shr_n(b, r2, 31);
            let r2s = and_n(b, r2sh, 1);
            let vnew = b.xor(cb8_new, r2s);
            let p = and_n(b, p, !PSW_V);
            let vbit = shl_n(b, vnew, 6);
            let p = b.or(p, vbit);
            b.set(psw_ref(), p);
            Gr(t as u8).set(b, dest);
            if cf != 0 {
                // sv: 「シフトアウトした語最上位ビットとシフト後の
                // 語最上位ビットが異なる（r1{31} != r1{30}）」に
                // 加減算の通常の符号付きオーバーフローを OR したもの。
                // uv: 「語最上位のシフトアウトが 1」に語演算の
                // 符号なしオーバーフローを OR したもの。
                // 条件表は旧 PSW.V で切り替わる（V=0 は加算条件、
                // V=1 は減算条件。SPEC-PARISC-11 §5.1）。
                let sv = add_sv(b, dest, partial, in2, r1, 1, false);
                let carry32 = cb8_new;
                let r1m = shr_n(b, r1, 31);
                let shifted_out = and_n(b, r1m, 1);
                let uv_add = b.or(carry32, shifted_out);
                let one = k(b, 1);
                let borrow = b.xor(carry32, one);
                let uv_sub = b.or(borrow, shifted_out);
                let c_add = arith_cond(b, cf, false, dest, uv_add, sv);
                let c_sub = ds_sub_cond(b, cf, dest, partial, r2, uv_sub, sv);
                let c_add = bval(b, c_add);
                let c_sub = bval(b, c_sub);
                let c = b.select::<W64>(v_set, c_sub, c_add);
                set_psw_n(b, c);
            }
        }
        Insn::Dcor | Insn::DcorI => {
            // DCOR/DCOR,I：16 桁 BCD 訂正。ops = [r, cf, d, t]。
            // C/B{0..15} は cb 状態の bit4j ベクトル
            // （C/B{15-j} が bit4j）。中間訂正（dcor,i）は
            // C/B=1 の桁に +6、最終訂正（dcor）は C/B=0 の桁に -6
            // （cat の n 番目の 4 ビット項が C/B{n} 対応）。
            // sel<<1 | sel<<2 で各桁に 0x6 を立てる。
            // PSW[C/B] は更新しない。条件はユニット条件
            // （Table D-11/D-12）。
            // Ref: SPEC-PARISC-20 §7-36, SPEC-PARISC-11
            // §5-113/§5-114.
            let r = Gr(ops[0] as u8).get(b);
            let (cf, d, t) = (ops[1], ops[2] != 0, ops[3]);
            let cbv = b.get(cb_ref());
            let sel = and_n(b, cbv, 0x1111_1111_1111_1111);
            let (res, xsum, cout) = if insn == Insn::DcorI {
                let c1 = shl_n(b, sel, 1);
                let c2 = shl_n(b, sel, 2);
                let corr = b.or(c1, c2);
                let res = b.add(r, corr);
                let x = b.xor(r, corr);
                let x = b.xor(x, res);
                let zero = k(b, 0);
                let cout = carry64_cin(b, res, r, zero);
                (res, x, cout)
            } else {
                let nsel = b.not(sel);
                let nsel = and_n(b, nsel, 0x1111_1111_1111_1111);
                let c1 = shl_n(b, nsel, 1);
                let c2 = shl_n(b, nsel, 2);
                let corr = b.or(c1, c2);
                // res = r - corr = r + ~corr + 1
                let ncorr = b.not(corr);
                let res = b.add(r, ncorr);
                let one_v = k(b, 1);
                let res = b.add(res, one_v);
                let x = b.xor(r, ncorr);
                let x = b.xor(x, res);
                let cout = carry64_cin(b, res, r, one_v);
                (res, x, cout)
            };
            Gr(t as u8).set(b, res);
            if cf != 0 {
                let cond = unit_add_cond(b, cf, d, res, xsum, cout);
                let condv = bval(b, cond);
                set_psw_n(b, condv);
            }
        }
        // ---- FRRICD sub ----
        Insn::Sub | Insn::SubTsv | Insn::SubTc | Insn::SubTsvTc => {
            // SUB: GR[t] ← GR[r1] + ~GR[r2] + 1。opd1 = r1（ops[1]）、
            // opd2 = r2（ops[0]）。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            do_sub(
                b,
                ops[4],
                r1,
                r2,
                insn == Insn::SubTsv || insn == Insn::SubTsvTc,
                false,
                insn == Insn::SubTc || insn == Insn::SubTsvTc,
                ops[2],
                ops[3] != 0,
            )?;
        }
        // ---- FRRCCDS add（sh 付き）----
        Insn::Add | Insn::AddL | Insn::AddTsv | Insn::AddC | Insn::AddCTsv => {
            // SHnADD: GR[t] ← lshift(GR[r1], n) + GR[r2]。
            // opd1（シフトされる側）= r1（ops[1]）、opd2 = r2（ops[0]）。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            do_add(
                b,
                ops[5],
                r1,
                r2,
                ops[3],
                insn == Insn::AddL,
                insn == Insn::AddTsv || insn == Insn::AddCTsv,
                false,
                insn == Insn::AddC || insn == Insn::AddCTsv,
                ops[2],
                ops[4] != 0,
            )?;
        }
        Insn::SubB | Insn::SubBTsv => {
            // SUBB: GR[t] ← GR[r1] + ~GR[r2] + PSW[C/B]{0}。
            // opd1 = r1（ops[1]）、opd2 = r2（ops[0]）。
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            do_sub(
                b,
                ops[5],
                r1,
                r2,
                insn == Insn::SubBTsv,
                true,
                false,
                ops[2],
                ops[4] != 0,
            )?;
        }
        _ => unreachable!(),
    }
    Ok(())
}
