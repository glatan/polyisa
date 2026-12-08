// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の分岐・条件分岐・システム命令・特権トラップである。

use polyisa_sem::{Backend, Cmp, ExceptionKind, W64};

use super::super::Insn;
use super::alu::{add_sv, add_uv, carry32_cin, sub_sv};
use super::cond::{arith_cond, sed_cond, sub_cond};
use super::state::{
    Cr, DATA_READ, DATA_WRITE, Gr, PSW_B, Sr, TRAP_ILL, TRAP_PRIV, add_n, and_n, assemble_3,
    disp12, disp17, disp22, im5, k, or_n, psw_ref, raise, set_psw_n, set_psw_n_const, shl_n, shr_n,
};

// ----------------------------------------------------------------
// 分岐。意味論は `b.jump`/`b.branch` で Ctrl を立てるだけで、
// キュー（iaoq_f/iaoq_b）の遷移と PSW.B は実行ループ側が行う。
// リンク値は iaoq_f+8（遅延スロットの次）。priv(=3) が下位 2 ビットに
// 乗っているのは iaoq 値全体の規約。
// ----------------------------------------------------------------

/// 直接分岐（do_dbranch）：target = iaoq_f + 8 + disp。
fn dbranch<B: Backend>(b: &mut B, pc: u64, disp: u64, link: u64, n: u64) {
    if link != 0 {
        let v = k(b, pc.wrapping_add(8));
        Gr(link as u8).set(b, v);
    }
    if n != 0 {
        set_psw_n_const(b, true);
    }
    let t = k(b, pc.wrapping_add(8).wrapping_add(disp));
    b.jump(t);
}

/// 間接分岐の共通処理。`base` はベースレジスタ（bv/be/bve の
/// GR[b]）の値で、IAOQ 下位2ビットの特権決定に使う。
/// SPEC-PARISC-20 §7（BV/BE/BVE 操作）: `IAOQ_Front{62..63}` が
/// `GR[b]{62..63}` より小さいときだけ新特権は `GR[b]` の下位2ビット、
/// さもなければ現特権を維持（特権は下げる方向にのみ変わる）。
/// `pc` は IAOQ_Front の値（下位2ビットが現特権）。
fn ibranch<B: Backend>(b: &mut B, target: B::V<W64>, base: B::V<W64>, link: u64, n: u64, pc: u64) {
    if link != 0 {
        let v = k(b, pc.wrapping_add(8));
        Gr(link as u8).set(b, v);
    }
    if n != 0 {
        set_psw_n_const(b, true);
    }
    let bp = and_n(b, base, 3);
    let fp = k(b, pc & 3);
    let demote = b.cmp(Cmp::GtU, bp, fp);
    let plvl = b.select::<W64>(demote, bp, fp);
    let hi = and_n(b, target, !3u64);
    let tgt = b.or(hi, plvl);
    b.jump(tgt);
}

/// 条件分岐（do_cbranch）。`cond` 成立で taken。
/// `,n` の無効化は方向で変わる: taken で disp>=0（前方）、
/// not-taken で disp<0（後方）のときだけ PSW.N を立てる
/// （仕様記述は `if (disp < 0) PSW[N] ← !cond_satisfied;
/// else PSW[N] ← cond_satisfied` で、disp=0 は前方扱い）。
/// Ref: SPEC-PARISC-11 §5 COMIBF Operation.
fn cbranch<B: Backend>(b: &mut B, cond: B::B, pc: u64, disp: u64, n: u64) {
    let target = pc.wrapping_add(8).wrapping_add(disp);
    if n != 0 {
        let fwd = k(b, if (disp as i64) >= 0 { 1 } else { 0 });
        let back = k(b, if (disp as i64) < 0 { 1 } else { 0 });
        let nv = b.select::<W64>(cond, fwd, back);
        set_psw_n(b, nv);
    }
    b.branch(cond, target);
}

/// 分岐・条件分岐・システム命令・特権トラップの実行。
pub(super) fn exec_control<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    pc: u64,
) -> Result<(), B::Exit> {
    match insn {
        // ---- 分岐 ----
        Insn::Be | Insn::Ble => {
            // be/ble disp(sr,b)：間接。be は l=0、ble は l=r31。
            // spec は `IASQ_Next ← SR[assemble_3(s)]`（ops[2]）と
            // ble では `SR[0] ← IASQ_Back` を書くが、本モデルは
            // IASQ/空間レジスタ選択を持たないので読まない
            // （PSW.C=0 の Level 0 近似）。
            let link = if insn == Insn::Ble { 31 } else { 0 };
            let disp = disp17(ops[1], ops[3]);
            let base = Gr(ops[0] as u8).get(b);
            let di = k(b, disp);
            let t = b.add(base, di);
            ibranch(b, t, base, link, ops[4], pc);
        }
        Insn::Bl | Insn::BlPush | Insn::Gate => {
            // bl/gate/bl,push：直接。l=0 ならリンクなし。
            // bl,push の BTS 投入は分岐予測器の内部状態で
            // アーキテクチャ的には不可視（PA2.0 §B,PUSH）。
            if insn == Insn::Gate {
                // gate は PSW.B なら不正（遅延スロット内 gate。
                // SPEC-PARISC-20 §B,GATE operation）。
                let p = b.get(psw_ref());
                let t = and_n(b, p, PSW_B);
                let z = k(b, 0);
                let has = b.cmp(Cmp::Ne, t, z);
                b.if_then(has, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_ILL)))?;
                // GR[t] ← cat(GR[t]{0..61}, IAOQ_Front{62..63})：
                // 上位 62 ビットは旧値のまま、下位 2 ビットに
                // IAOQ_Front の特権ビットを書く。
                let old = Gr(ops[0] as u8).get(b);
                let hi = and_n(b, old, !3u64);
                let privbits = k(b, pc & 3);
                let v = b.or(hi, privbits);
                Gr(ops[0] as u8).set(b, v);
                if ops[3] != 0 {
                    // `,n` は B,GATE,n として仕様の擬似命令表にも
                    // ある（SPEC-PARISC-20 擬似命令一覧）。
                    set_psw_n_const(b, true);
                }
                let disp = disp17(ops[1], ops[2]);
                // IAOQ_Next{62..63} ← priv。PSW[C]=0（本モデルの
                // 簡約）では priv=0 なのでターゲットの下位 2 ビット
                // は 0（SPEC-PARISC-20 §B,GATE Operation）。
                let target = pc.wrapping_add(8).wrapping_add(disp) & !3;
                let target = k(b, target);
                b.jump(target);
            } else {
                dbranch(b, pc, disp17(ops[1], ops[2]), ops[0], ops[3]);
            }
        }
        Insn::BlLong => {
            // bl.long disp → リンクは r2。
            dbranch(b, pc, disp22(ops[0], ops[1]), 2, ops[2]);
        }
        Insn::Blr => {
            // blr x,l：x!=0 → target = iaoq_f+8 + (x<<3)。x==0 は
            // pc+8 への直接分岐（link は常に pc+8）。
            if ops[1] != 0 {
                let x = Gr(ops[1] as u8).get(b);
                let t = shl_n(b, x, 3);
                let t = add_n(b, t, pc.wrapping_add(8));
                // blr は priv 変更なし（|3 は base 由来で維持）。
                if ops[0] != 0 {
                    let v = k(b, pc.wrapping_add(8));
                    Gr(ops[0] as u8).set(b, v);
                }
                if ops[2] != 0 {
                    set_psw_n_const(b, true);
                }
                b.jump(t);
            } else {
                dbranch(b, pc, 0, ops[0], ops[2]);
            }
        }
        Insn::Bv => {
            // bv x(b)：target = GR[b] + (GR[x]<<3)（SPEC-PARISC-20
            // §7-19）。特権は GR[b] の下位2ビットで決まる。
            let base = Gr(ops[0] as u8).get(b);
            let t = if ops[1] != 0 {
                let x = Gr(ops[1] as u8).get(b);
                let s = shl_n(b, x, 3);
                b.add(s, base)
            } else {
                base
            };
            ibranch(b, t, base, 0, ops[2], pc);
        }
        Insn::Bve | Insn::BveL => {
            // bve (b)：target = gr[b]。BveL はリンク r2。
            let link = if insn == Insn::BveL { 2 } else { 0 };
            let t = Gr(ops[0] as u8).get(b);
            ibranch(b, t, t, link, ops[1], pc);
        }
        // ---- 条件分岐 ----
        Insn::Cmpb | Insn::CmpbF | Insn::CmpbD | Insn::CmpbDf => {
            // comb,c(,f) r1,r2,disp → dest = GR[r1] - GR[r2]。
            // フィールドは fa=r2, fb=r1（ops[1] が r1）。
            let f = matches!(insn, Insn::CmpbF | Insn::CmpbDf) as u64;
            let d = matches!(insn, Insn::CmpbD | Insn::CmpbDf);
            let r1 = Gr(ops[1] as u8).get(b);
            let r2 = Gr(ops[0] as u8).get(b);
            let dest = b.sub(r1, r2);
            let c3 = ops[2];
            let sv = if matches!(c3, 2 | 3 | 6) {
                sub_sv(b, dest, r1, r2)
            } else {
                k(b, 0)
            };
            let cond = sub_cond(b, c3 * 2 + f, d, dest, r1, r2, sv);
            cbranch(b, cond, pc, disp12(ops[3]), ops[4]);
        }
        Insn::Cmpbi | Insn::CmpbiF | Insn::CmpbiD => {
            // comib,c i,r,disp → dest = imm - gr[r]。
            // f は COMIBT=0・COMIBF=1 の固定（taken の向き）だが、
            // COMIB,D では bit15 が条件表（Table D-5）の一部で、
            // FRIBD 形式の f 桁（ops[2]）から取る。
            let f = if insn == Insn::CmpbiD {
                ops[2]
            } else {
                matches!(insn, Insn::CmpbiF) as u64
            };
            let d = insn == Insn::CmpbiD;
            let im = k(b, im5(ops[1]));
            let r = Gr(ops[0] as u8).get(b);
            let dest = b.sub(im, r);
            // CmpbiD の c は 2 ビットの %cmpbid_c（0→4=*<<）。
            let c3 = if insn == Insn::CmpbiD {
                if ops[3] == 0 { 4 } else { ops[3] }
            } else {
                ops[2]
            };
            let sv = if matches!(c3, 2 | 3 | 6) {
                sub_sv(b, dest, im, r)
            } else {
                k(b, 0)
            };
            let cond = sub_cond(b, c3 * 2 + f, d, dest, im, r, sv);
            let (disp, n) = if insn == Insn::CmpbiD {
                (disp12(ops[4]), ops[5])
            } else {
                (disp12(ops[3]), ops[4])
            };
            cbranch(b, cond, pc, disp, n);
        }
        Insn::Movb | Insn::Movbi => {
            // movb,c r1,r2,disp / movib,c i,r,disp。
            let (c3, disp, n) = (ops[2], disp12(ops[3]), ops[4]);
            if insn == Insn::Movb {
                // movb r1,r2,disp → GR[r2] ← GR[r1]（ops[0]=r2 が
                // 書き先、ops[1]=r1 が読み元）。
                let v = Gr(ops[1] as u8).get(b);
                Gr(ops[0] as u8).set(b, v);
                let cond = sed_cond(b, c3, false, v);
                cbranch(b, cond, pc, disp, n);
            } else {
                let v = k(b, im5(ops[1]));
                Gr(ops[0] as u8).set(b, v);
                let cond = sed_cond(b, c3, false, v);
                cbranch(b, cond, pc, disp, n);
            }
        }
        Insn::Addb | Insn::AddbF | Insn::Addbi | Insn::AddbiF => {
            // addb(,f),c r1,r2 / addib(,f),c i,r：加算して条件分岐。
            let f = matches!(insn, Insn::AddbF | Insn::AddbiF) as u64;
            let c3 = ops[2];
            let (dest, in1, in2, rt);
            if matches!(insn, Insn::Addb | Insn::AddbF) {
                // addb r1,r2 → GR[r2] ← GR[r1] + GR[r2]（ops[0]=r2）。
                in1 = Gr(ops[1] as u8).get(b);
                in2 = Gr(ops[0] as u8).get(b);
                rt = ops[0];
            } else {
                // addib i,r → GR[r] ← im5 + GR[r]。
                in1 = k(b, im5(ops[1]));
                in2 = Gr(ops[0] as u8).get(b);
                rt = ops[0];
            };
            dest = b.add(in1, in2);
            Gr(rt as u8).set(b, dest);
            let zero = k(b, 0);
            let (uv, sv);
            if matches!(c3, 4 | 5) {
                let c = carry32_cin(b, in1, in2, zero);
                uv = add_uv(b, c, in1, 0, false);
            } else {
                uv = zero;
            }
            if matches!(c3, 2 | 3 | 6) {
                sv = add_sv(b, dest, in1, in2, in1, 0, false);
            } else {
                sv = zero;
            }
            let cond = arith_cond(b, c3 * 2 + f, false, dest, uv, sv);
            cbranch(b, cond, pc, disp12(ops[3]), ops[4]);
        }
        Insn::BbSar => {
            // bb,<c> r,%sar,disp：bit pos = SAR（d=0 で 32 幅）。
            let r = Gr(ops[0] as u8).get(b);
            let sar = Cr(11).get(b);
            let d = ops[2] != 0;
            let s = if d { sar } else { or_n(b, sar, 32) };
            let tmp = b.shl(r, s);
            let zero = k(b, 0);
            let cond = if ops[1] != 0 {
                b.cmp(Cmp::GeS, tmp, zero)
            } else {
                b.cmp(Cmp::LtS, tmp, zero)
            };
            cbranch(b, cond, pc, disp12(ops[3]), ops[4]);
        }
        Insn::BbImm => {
            // bb p,r：d=0 で pos = p|32 → test bit (63-pos) = 31-p。
            let p = ops[0] | if ops[3] != 0 { 0 } else { 32 };
            let r = Gr(ops[1] as u8).get(b);
            let mask = k(b, 1u64 << (63 - p));
            let t = b.and(r, mask);
            let zero = k(b, 0);
            let cond = if ops[2] != 0 {
                b.cmp(Cmp::Eq, t, zero)
            } else {
                b.cmp(Cmp::Ne, t, zero)
            };
            cbranch(b, cond, pc, disp12(ops[4]), ops[5]);
        }
        // ---- システム系（ユーザが使えるもの）----
        Insn::Sync | Insn::Fdc => {}
        Insn::Fdcx | Insn::Fdce | Insn::Fic | Insn::Fic4f | Insn::Fice | Insn::Pdc => {
            // nop_addrx：メモリ管理命令は nop。`,m` でベース更新だけ。
            if ops[3] != 0 {
                let a = Gr(ops[0] as u8).get(b);
                let c = Gr(ops[1] as u8).get(b);
                let v = b.add(a, c);
                Gr(ops[0] as u8).set(b, v);
            }
        }
        Insn::Ldsid => {
            // LDSID: GR[t] ← space_select(s, GR[b])。s!=0 は
            // SR[s]、s=0 は GR[b] の上位 2 ビット + 4 の SR を読む。
            // PSW.W=0 モデルでは空間選択は 32 ビットオフセットの
            // 最上位 2 ビット（base{32..33}＝LSB 起算の bits30-31）
            // を見る（SPEC-PARISC-11 §space_select,
            // SPEC-PARISC-20 付録E space_select）。本モデルは
            // SR 上位 32 ビットに空間番号を格納する。
            let id = if ops[1] != 0 {
                Sr(ops[1] as u8).get(b)
            } else {
                let base = Gr(ops[0] as u8).get(b);
                let hi = shr_n(b, base, 30);
                let hi = and_n(b, hi, 3);
                let two = k(b, 2);
                let s4 = Sr(4).get(b);
                let s5 = Sr(5).get(b);
                let s6 = Sr(6).get(b);
                let s7 = Sr(7).get(b);
                let one = k(b, 1);
                let is1 = b.cmp(Cmp::Eq, hi, one);
                let lo = b.select::<W64>(is1, s5, s4);
                let three = k(b, 3);
                let is3 = b.cmp(Cmp::Eq, hi, three);
                let hi2 = b.select::<W64>(is3, s7, s6);
                let low = b.cmp(Cmp::LtU, hi, two);
                b.select::<W64>(low, lo, hi2)
            };
            let v = shr_n(b, id, 32);
            Gr(ops[2] as u8).set(b, v);
        }
        Insn::Mfia => {
            // mfia t → iaoq_f & ~3（priv ビットを除く命令番地）。
            let v = k(b, pc & !3);
            Gr(ops[0] as u8).set(b, v);
        }
        Insn::Mfsp => {
            // mfsp sr,t → sr[sp] >> 32。sp の 3 ビット桁は
            // `sr ← assemble_3(s)` で復元（SPEC-PARISC-20 §7-93
            // MFSP Operation、付録E Table E-1）。
            let v = Sr(assemble_3(ops[0]) as u8).get(b);
            let v = shr_n(b, v, 32);
            Gr(ops[1] as u8).set(b, v);
        }
        Insn::Mtsp => {
            // mtsp r,sr → sr[i] = r << 32。sp の 3 ビット桁は
            // `sr ← assemble_3(s)` で復元（SPEC-PARISC-20 §7-102
            // MTSP Operation、付録E Table E-1）。`sr >= 5 && priv
            // != 0` の privileged_register_trap は本モデルの
            // 特権レベル固定（IAOQ 下位 2 ビット = 0＝最上位）で
            // 発生しない。
            let s = Gr(ops[0] as u8).get(b);
            let v = shl_n(b, s, 32);
            Sr(assemble_3(ops[1]) as u8).set(b, v);
        }
        Insn::Mtsm => {
            // MTSM は PSW システムマスクへの移動で、SAR とは無関係。
            // 最上位特権のみ実行可のためユーザモデルでは privileged
            // operation trap とする（SPEC-PARISC-11 §MTSM:
            // `if (priv != 0) privileged_operation_trap`、
            // SPEC-PARISC-20 §MTSM 同文）。
            return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_PRIV));
        }
        Insn::Mtsarcm => {
            // CR[11] ← ~GR[r]{26..31}：SAR は 6 ビットレジスタ。
            // Ref: SPEC-PARISC-20 §MTSARCM.
            let s = Gr(ops[0] as u8).get(b);
            let n = b.not(s);
            let v = and_n(b, n, 63);
            Cr(11).set(b, v);
        }
        Insn::Mfctl => {
            // ops = [ctl, e(,w), t]。SAR は ,w なしで 5 ビット形
            // `GR[t] ← CR[11]{1..5}`（6 ビット SAR の下位 5 ビット）、
            // ,w 付きでは SAR 全体を返す。cr1・26/27 は読める。
            // Ref: SPEC-PARISC-20 §MFCTL.
            let (ctl, e, t) = (ops[0], ops[1] != 0, ops[2]);
            match ctl {
                11 => {
                    let v = Cr(11).get(b);
                    let v = if e { v } else { and_n(b, v, 31) };
                    Gr(t as u8).set(b, v);
                }
                1 | 26 | 27 => {
                    let v = Cr(ctl as u8).get(b);
                    Gr(t as u8).set(b, v);
                }
                _ => return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_PRIV)),
            }
        }
        Insn::Mtctl => {
            // ops = [ctl, r]。SAR だけユーザから書ける。
            // `CR[11] ← GR[r]{26..31}`：SAR は 6 ビットレジスタ。
            // PA 1.1 では SAR は 5 ビット（CR[11] ← GR[r]{27..31}）
            // だが、語形の読み手は全て下位 5 ビットだけ見るので、
            // 6 ビット格納でも PA 1.1 の観測可能な動作は変わらない。
            // Ref: SPEC-PARISC-20 §MTCTL, SPEC-PARISC-11 §MTCTL.
            let (ctl, r) = (ops[0], ops[1]);
            if ctl == 11 {
                let s = Gr(r as u8).get(b);
                let v = and_n(b, s, 63);
                Cr(11).set(b, v);
            } else {
                return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_PRIV));
            }
        }
        // ---- PROBE / BREAK / DIAG ----
        Insn::Probe => {
            // ops = [b, ri, sp, imm, w, t]。4 形式を 1 宣言で受ける:
            //   prober/probew   … imm=0 で ri は GR 番号
            //   proberi/probewi … imm=1 で ri は 5 ビット即値フィールド
            //   prober/proberi  … w=0 で読み許可を検査
            //   probew/probewi  … w=1 で書き許可を検査
            // spec の番地は offset ← GR[b] だけで、ri/i は番地に
            // 加えない（「two rightmost bits of the GRr / immediate
            // value」で与える検査対象特権レベル）。spec の意味論は
            // 対象ページのアクセス権（access rights / protection ID）
            // と PSW・TLB の組で「この権限・特権でアクセス可能か」
            // を問い合わせる。本モデルはフラットメモリで access-right
            // メタデータも特権遷移も持たないので「マップされていて
            // 要求した R/W 許可を持つ」なら 1、さもなければ 0 と近似
            // する（結果 GR への書き込み自体は spec どおり）。
            // Ref: SPEC-PARISC-11 §5-154..§5-157 Operation,
            // SPEC-PARISC-20 §7-113/§7-114.
            let (rb, w, t) = (ops[0], ops[4], ops[5]);
            let ea = Gr(rb as u8).get(b);
            let acc = if w != 0 { DATA_WRITE } else { DATA_READ };
            // 1 バイト分プローブする（ページ境界またぎは本モデルの
            // 近似範囲外。先頭バイトの許可で代表させる）。
            let ok = match b.probe(ea, 1, acc) {
                Ok(()) => k(b, 1),
                Err(_) => k(b, 0),
            };
            Gr(t as u8).set(b, ok);
        }
        Insn::Break => {
            // ops = [im5, im13]（構文 `BREAK im5,im13` の順）。
            // 2 つの即値オペランドはトラップ
            // ハンドラへのソフトウェア引数で、ハードウェアは
            // break instruction trap を起こすだけ。現在の例外
            // モデルは kind+code しか持たず即値を渡せないので、
            // 種別 Break に code=0 で畳む。
            // Ref: SPEC-PARISC-11 §BREAK, SPEC-PARISC-20 §7-18.
            return Err(raise::<B>(b, ExceptionKind::Break, 0));
        }
        // ---- 特権・未対応の命令は Trap へ ----
        Insn::Rsm
        | Insn::Ssm
        | Insn::Rfi
        | Insn::RfiR
        | Insn::IxtlbxD
        | Insn::IxtlbxI
        | Insn::Ixtlbt
        | Insn::Pxtlb
        | Insn::PxtlbS
        | Insn::PxtlbL
        | Insn::PxtlbLs
        | Insn::Pxtlbe
        | Insn::PxtlbeS
        | Insn::Lpa
        | Insn::Lci
        | Insn::Diag => {
            // diag は implementation-defined な診断命令で
            // priv != 0 では privileged_operation_trap。ユーザ
            // 専用モデルでは常に TRAP_PRIV。
            // Ref: SPEC-PARISC-11 §DIAG, SPEC-PARISC-20 §7-46.
            return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_PRIV));
        }
        _ => unreachable!(),
    }
    Ok(())
}
