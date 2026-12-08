// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 のトラップ配送および命令実行ディスパッチである。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::Backend as _;

use crate::specifier::{self, Acc, Fetched, Width};
use crate::{
    FEAT_ID_SPLIT, HALT_VEC_POWERUP, HALT_VEC_VEC004, HaltVecParam, Insn, MODE_ENC_NONE,
    MTPS_MAP_MAPPED, MfptCodeParam, ModeEncParam, MtpsMapParam, SWAB_V_KEEP, SwabVParam,
    WAIT_T_SEQ, WaitTParam, cis, mmu, ops_fcm, ops_ff, ops_fn3, ops_fn6, ops_fr, ops_frd, ops_frn,
    psw, reg,
};

use super::fp11::fp11_exec;
use super::int_eis_fis::{alu1, alu2, ashift, fis_exec, shift_cnt, shift1};
use super::operand::{Loc, eval_op, loc_addr, read, write};
use super::state::{
    cc_mov, cc_nz, cc_tst, fault, get16, load_w, load_w_as, mmr_get, mode_sp_ref, psw_flag,
    psw_flag_set, psw_get, psw_put, r_get, r_set, set16, sp_pm, ssp_ref, store_w, store_w_as, trap,
    tv,
};

// ---- トラップ配送 ----

/// トラップの配送。古い PSW と PC を（この順に）ベクタの新 PSW が
/// 指すモードのスタックに積み、新しい PC/PSW を読む実機の形。
/// `stacked` は積む PC（trap は次の命令、fault は命令先頭 ——
/// 呼び出し側の規則）。ベクタの読み出しはカーネルデータ空間、
/// プッシュは新モードのデータ空間（`mmu` 経由 —— ARCH83 第9章の
/// メモリ管理制御下の割込み条件）。現在の SP は現モードの退避先へ
/// 保存してから新モードの退避先を読み、新 PSW の prev モードには
/// 旧モードを挿入する。モード値 2（予約）はカーネル枠に畳む
/// 決定的な選択。
// Ref: SPEC-PDP11-ARCH83（第8章 トラップと割込み・第9章 メモリ管理
// 制御下の割込み条件）。
pub fn deliver(b: &mut InterpBackend, vec: u16, stacked: u16) -> Result<(), InterpExit> {
    let old_psw = psw_get(b);
    // ベクタの 2 語はカーネルデータ空間から読む（MMR3<2> が立って
    // いれば D、無ければ I —— ARCH83 第9章・simh の calc_ds(K)）。
    let new_pc = mmu::rd_w(b, vec, psw::KERNEL, mmu::Space::D)?;
    let new_psw = mmu::rd_w(b, vec.wrapping_add(2), psw::KERNEL, mmu::Space::D)?;
    let old_mode = old_psw >> psw::CUR_MOD & psw::MOD_MASK;
    // モード桁を持たないモデル（mode_enc=none）ではベクタ PSW の
    // モード値も 0 に畳む —— モード切替自体が起きない。
    let new_mode = if b.param::<ModeEncParam>() == MODE_ENC_NONE {
        psw::KERNEL
    } else {
        new_psw >> psw::CUR_MOD & psw::MOD_MASK
    };
    set16(b, mode_sp_ref(old_mode), r_get(b, reg::SP as u8));
    r_set(b, reg::SP as u8, get16(b, mode_sp_ref(new_mode)));
    // -(SP) ← PSW、-(SP) ← PC —— 新モードのデータ空間に積む
    // （RTI が PC→PSW の順に戻す形）。
    let mut sp = r_get(b, reg::SP as u8);
    sp = sp.wrapping_sub(2);
    r_set(b, reg::SP as u8, sp);
    store_w_as(b, sp, new_mode, mmu::Space::D, old_psw)?;
    sp = sp.wrapping_sub(2);
    r_set(b, reg::SP as u8, sp);
    store_w_as(b, sp, new_mode, mmu::Space::D, stacked)?;
    r_set(b, reg::PC as u8, new_pc);
    // prev モードには旧モードを入れる（ベクタの PSW<13:12> は
    // 捨てる —— ARCH83 第8章・simh の PM 挿入規則）。
    let merged = (new_psw & !(psw::MOD_MASK << psw::PRV_MOD)) | old_mode << psw::PRV_MOD;
    let merged = if b.param::<ModeEncParam>() == MODE_ENC_NONE {
        merged & !0o17_0000
    } else {
        merged
    };
    psw_put(b, merged);
    if b.param::<crate::DualRegsetParam>() && (old_psw ^ merged) >> psw::RS & 1 != 0 {
        mmu::rs_swap(b);
    }
    // トラップ経路の MMU 簿記: 命令トラップ群（ILL/BPT/IOT/EMT/
    // TRAP）以外は MMR2 ← ベクタ・MMR1 ← 0（simh の
    // trap_load_mmr2 規則）。
    mmu::ops::trap_load(b, vec);
    // カーネルスタックのイエローゾーン —— プッシュで限界を割った
    // ら vector 004 を引き継ぐ（赤ゾーン化してもう一度踏んだら
    // 配送自体が失敗して終端する）。
    if vec != tv::BUS && new_mode == psw::KERNEL && mmu::stk_below(b) {
        return deliver(b, tv::BUS, stacked);
    }
    Ok(())
}

// ---- 命令本体（PD4 の最小形）----

/// Bcc の条件。変位の解釈は呼び出し側。
fn bcc(b: &InterpBackend, insn: Insn) -> bool {
    let n = psw_flag(b, psw::N);
    let z = psw_flag(b, psw::Z);
    let v = psw_flag(b, psw::V);
    let c = psw_flag(b, psw::C);
    match insn {
        Insn::Br => true,
        Insn::Bne => !z,
        Insn::Beq => z,
        Insn::Bge => n == v,
        Insn::Blt => n != v,
        Insn::Bgt => !z && n == v,
        Insn::Ble => z || n != v,
        Insn::Bpl => !n,
        Insn::Bmi => n,
        Insn::Bhi => !c && !z,
        Insn::Blos => c || z,
        Insn::Bvc => !v,
        Insn::Bvs => v,
        Insn::Bcc => !c,
        Insn::Bcs => c,
        _ => unreachable!("bcc の対象外"),
    }
}

/// 命令 1 個の意味論。実行中の r7 は命令の終端（次の命令 —
/// 呼び出し側が `pc0 + f.len` に設定済み）。制御転送は r7 への
/// 書き込みとして表れ、呼び出し側が実行後の r7 を読む。
/// `pc0` は命令の先頭アドレス。`feats` は生成デコーダの機能
/// ビット（命令の有無はデコード側が裁くので、ここでは同じ命令語が
/// モデルで振る舞いを分ける効果 —— RS 桁の実効 —— にだけ使う）。
// Ref: SPEC-PDP11-ARCH83（第5章 各命令の意味論）.
pub fn exec(b: &mut InterpBackend, f: &Fetched, pc0: u16, feats: u128) -> Result<(), InterpExit> {
    match f.insn {
        Insn::Nop => {}
        Insn::Mov | Insn::Movb => {
            let tys = specifier::insn_ops(f.insn);
            let s = eval_op(b, f, pc0, 0)?;
            let v = read(b, &s, tys[0].width)?;
            let d = eval_op(b, f, pc0, 1)?;
            write(b, &d, tys[1].width, v)?;
            cc_mov(b, v, tys[0].width);
        }
        Insn::Clr | Insn::Clrb => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let d = eval_op(b, f, pc0, 0)?;
            write(b, &d, w, 0)?;
            // N=0・Z=1・V=0・C=0。
            cc_tst(b, 0, w);
        }
        Insn::Tst | Insn::Tstb => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let s = eval_op(b, f, pc0, 0)?;
            let v = read(b, &s, w)?;
            cc_tst(b, v, w);
        }
        // 二重オペランド: ソースの評価・読み出しが宛先の評価に先立つ
        // （オート増減が同じレジスタに掛かるときの順序規則）。宛先が
        // 読み出し専用の cmp/bit は書き戻さない。
        Insn::Cmp
        | Insn::Cmpb
        | Insn::Bit
        | Insn::Bitb
        | Insn::Bic
        | Insn::Bicb
        | Insn::Bis
        | Insn::Bisb
        | Insn::Add
        | Insn::Sub => {
            let tys = specifier::insn_ops(f.insn);
            let s = eval_op(b, f, pc0, 0)?;
            let sv = read(b, &s, tys[0].width)?;
            let d = eval_op(b, f, pc0, 1)?;
            let dv = read(b, &d, tys[1].width)?;
            let (r, v_f, c_f) = alu2(f.insn, sv, dv, tys[1].width);
            if tys[1].acc == Acc::M {
                write(b, &d, tys[1].width, r)?;
            }
            cc_nz(b, r, tys[1].width);
            psw_flag_set(b, psw::V, v_f);
            if let Some(cf) = c_f {
                psw_flag_set(b, psw::C, cf);
            }
        }
        // 単一オペランド算術（adc/sbc は C を読み込む）。
        Insn::Com
        | Insn::Comb
        | Insn::Inc
        | Insn::Incb
        | Insn::Dec
        | Insn::Decb
        | Insn::Neg
        | Insn::Negb
        | Insn::Adc
        | Insn::Adcb
        | Insn::Sbc
        | Insn::Sbcb => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let d = eval_op(b, f, pc0, 0)?;
            let v = read(b, &d, w)?;
            let (r, v_f, c_f) = alu1(f.insn, v, w, psw_flag(b, psw::C));
            write(b, &d, w, r)?;
            cc_nz(b, r, w);
            if let Some(vf) = v_f {
                psw_flag_set(b, psw::V, vf);
            }
            if let Some(cf) = c_f {
                psw_flag_set(b, psw::C, cf);
            }
        }
        // シフト・回転: C = シフトアウトした桁、V = N xor C（新しい
        // 両ビット）。byte 形は下位バイトで演算し符号拡張で書き戻す。
        Insn::Asr
        | Insn::Asrb
        | Insn::Asl
        | Insn::Aslb
        | Insn::Ror
        | Insn::Rorb
        | Insn::Rol
        | Insn::Rolb => {
            let w = specifier::insn_ops(f.insn)[0].width;
            let d = eval_op(b, f, pc0, 0)?;
            let v = read(b, &d, w)?;
            let (r, cout) = shift1(f.insn, v, w, psw_flag(b, psw::C));
            write(b, &d, w, r)?;
            cc_nz(b, r, w);
            psw_flag_set(b, psw::C, cout);
            psw_flag_set(b, psw::V, psw_flag(b, psw::N) != cout);
        }
        // バイト交換（語専用）。N=結果の下位バイトの最上位桁、
        // Z=下位バイトが 0、V・C は消える。
        Insn::Swab => {
            let d = eval_op(b, f, pc0, 0)?;
            let v = read(b, &d, Width::W)?;
            let r = v.rotate_left(8);
            write(b, &d, Width::W, r)?;
            psw_flag_set(b, psw::N, r & 0x80 != 0);
            psw_flag_set(b, psw::Z, r & 0xff == 0);
            // V: ほとんどのモデルは 0 に消す。11/15・11/20 だけ保存
            // （付録 B 項目 6 —— 現モデル集合は全て clear）。
            if b.param::<SwabVParam>() != SWAB_V_KEEP {
                psw_flag_set(b, psw::V, false);
            }
            psw_flag_set(b, psw::C, false);
        }
        // 符号拡張: N が立っていれば −1、消えていれば 0 を書く。
        // N・C は変えない。Z=N が消えている（結果が 0）と立ち、V=0。
        Insn::Sxt => {
            let d = eval_op(b, f, pc0, 0)?;
            let n = psw_flag(b, psw::N);
            write(b, &d, Width::W, if n { 0o177777 } else { 0 })?;
            psw_flag_set(b, psw::Z, !n);
            psw_flag_set(b, psw::V, false);
        }
        // 排他的論理和（レジスタ形）: dst ← reg ^ dst。V=0・C 不変。
        Insn::Xor => {
            let tys = specifier::insn_ops(f.insn);
            let n = ops_frd(u128::from(f.word)).reg as u8;
            let d = eval_op(b, f, pc0, 0)?;
            let dv = read(b, &d, tys[0].width)?;
            let r = r_get(b, n) ^ dv;
            write(b, &d, tys[0].width, r)?;
            cc_mov(b, r, tys[0].width);
        }
        // ---- EIS（PD9）----
        // レジスタ対は R（上位）と Rv1 = R OR 1（下位）—— 奇数 R
        // では両者が同じレジスタになる（mul は「低位積のみ格納」に
        // 一致。div は偶数 R が建前で、奇数 R の Rv1=R 読みは文字
        // どおりの規則に沿う決定的な選択）。FRD 形の宛先スロット
        // にはソース指定子が入る（読み出し側）。
        // Ref: SPEC-PDP11-ARCH83（第5章 EIS）.
        Insn::Mul => {
            let n = ops_frd(u128::from(f.word)).reg as u8;
            let s = eval_op(b, f, pc0, 0)?;
            let sv = i32::from(read(b, &s, Width::W)? as i16);
            let prod = i32::from(r_get(b, n) as i16) * sv;
            // R ← 積の上位、Rv1 ← 下位（奇数 R では同じレジスタへ
            // 上位→下位の順に書くので下位が残る）。
            r_set(b, n, (prod >> 16) as u16);
            r_set(b, n | 1, prod as u16);
            // CC は R が奇数でも 32 ビット積全体で立つ。
            psw_flag_set(b, psw::N, prod < 0);
            psw_flag_set(b, psw::Z, prod == 0);
            psw_flag_set(b, psw::V, false);
            // C = 積が符号付き 16 ビットに収まらない。
            psw_flag_set(b, psw::C, !(-0x8000..0x8000).contains(&prod));
        }
        // 奇数 R・例外経路の不定域は決定的選択
        Insn::Div => {
            let n = ops_frd(u128::from(f.word)).reg as u8;
            let s = eval_op(b, f, pc0, 0)?;
            let sv = i32::from(read(b, &s, Width::W)? as i16);
            let dvd = (u32::from(r_get(b, n)) << 16 | u32::from(r_get(b, n | 1))) as i32;
            if sv == 0 {
                // 0 除算: V=1・C=1。レジスタと N・Z は変えない。
                psw_flag_set(b, psw::V, true);
                psw_flag_set(b, psw::C, true);
            } else if let Some(q) = dvd
                .checked_div(sv)
                .filter(|q| (-0x8000..0x8000).contains(q))
            {
                // 商は 0 方向への切詰、剰余は被除数と同符号
                // （Rust の /・% と同じ向き）。i32::MIN / -1 は
                // Rust では panic する組 —— checked_div が None
                // を返しオーバーフロー経路に畳まれる。
                let rem = dvd % sv;
                // R ← 商、Rv1 ← 剰余（奇数 R では剰余が残る）。
                r_set(b, n, q as u16);
                r_set(b, n | 1, rem as u16);
                psw_flag_set(b, psw::N, q < 0);
                psw_flag_set(b, psw::Z, q == 0);
                psw_flag_set(b, psw::V, false);
                psw_flag_set(b, psw::C, false);
            } else {
                // 商が 16 ビット 2 の補数に収まらない → V=1・C=0
                // で命令は中断される。R,Rv1 と N・Z は不定 —
                // 変えない決定的な選択。
                psw_flag_set(b, psw::V, true);
                psw_flag_set(b, psw::C, false);
            }
        }
        Insn::Ash | Insn::Ashc => {
            let n = ops_frd(u128::from(f.word)).reg as u8;
            let s = eval_op(b, f, pc0, 0)?;
            let sv = read(b, &s, Width::W)?;
            let cnt = shift_cnt(sv);
            if f.insn == Insn::Ash {
                let (v, cout, schg) = ashift(u64::from(r_get(b, n)), 16, cnt);
                r_set(b, n, v as u16);
                cc_nz(b, v as u16, Width::W);
                // C=最後に出た桁、V=シフト中に符号が変わったか。
                // どちらも NN=0 では消える。
                psw_flag_set(b, psw::C, cnt != 0 && cout);
                psw_flag_set(b, psw::V, cnt != 0 && schg);
            } else {
                // 32 ビット対 R:R|1 をシフト。奇数 R では被演算が
                // R:R —— 右シフトは 16 ビットの回転になる規則と
                // 一致する（KE11-E/BLUEFISH の奇数 R 記述どおり）。
                let pair = u64::from(r_get(b, n)) << 16 | u64::from(r_get(b, n | 1));
                let (v, cout, schg) = ashift(pair, 32, cnt);
                // R ← 結果 <31:16>、次に Rv1 ← <15:0>（奇数 R では
                // 下位の書き込みが残る）。
                r_set(b, n, (v >> 16) as u16);
                r_set(b, n | 1, v as u16);
                // CC は常に 32 ビット結果で立つ。
                psw_flag_set(b, psw::N, v & 0x8000_0000 != 0);
                psw_flag_set(b, psw::Z, v == 0);
                psw_flag_set(b, psw::V, cnt != 0 && schg);
                psw_flag_set(b, psw::C, cnt != 0 && cout);
            }
        }
        // ---- FIS（PD9）----
        // 0750xR。汎用レジスタがフレームを指す（詳しくは fis_exec）。
        // FMUL/FDIV は実機（LSI-11 系 KEV11）で R6 スタックへ
        // 1 語 push/pop する —— SP は書き込み可能メモリを指す必要
        // がある（付録 C 注記・付録 B 項目 22）。中断の規則
        // （BR 要求で命令をやり直す）は裸実行では割込みが起きない。
        // 中断規則は push/pop のみ再現
        Insn::Fadd | Insn::Fsub | Insn::Fmul | Insn::Fdiv => {
            let n = ops_ff(u128::from(f.word)).freg as u8;
            let scratch = matches!(f.insn, Insn::Fmul | Insn::Fdiv);
            if scratch {
                // -(SP) に作業語。書き込みを先に済ませてから SP を
                // 進める —— バスエラーなら SP は元のまま fault。
                let sp = r_get(b, reg::SP as u8).wrapping_sub(2);
                store_w(b, sp, 0)?;
                r_set(b, reg::SP as u8, sp);
            }
            let r = fis_exec(b, n, f.insn);
            if scratch {
                let sp = r_get(b, reg::SP as u8).wrapping_add(2);
                r_set(b, reg::SP as u8, sp);
            }
            r?;
        }
        // ---- FP11（PD10）----
        // 17xxxx 空間。状態・例外・丸めの規則は fp11_exec 周辺。
        Insn::Cfcc
        | Insn::Setf
        | Insn::Setd
        | Insn::Seti
        | Insn::Setl
        | Insn::Ldfps
        | Insn::Stfps
        | Insn::Stst
        | Insn::Clrf
        | Insn::Tstf
        | Insn::Absf
        | Insn::Negf
        | Insn::Mulf
        | Insn::Modf
        | Insn::Addf
        | Insn::Ldf
        | Insn::Subf
        | Insn::Cmpf
        | Insn::Stf
        | Insn::Divf
        | Insn::Stexp
        | Insn::Stcfi
        | Insn::Stcfd
        | Insn::Ldexp
        | Insn::Ldcif
        | Insn::Ldcff => return fp11_exec(b, f, pc0),
        // 条件コード操作: マスク <3:0> の各桁が NZVC に対応する。
        // ccc 族（000240+m）は選択桁を消し、scc 族（000260+m）は立てる
        // —— clc/sec などの個別名は m=1,2,4,8 の特例で、複数桁を一度に
        // 触れる。マスク 0（nop・scc+0）は何もしない。
        Insn::Ccc => {
            let m = ops_fcm(u128::from(f.word)).ccm as u16;
            psw_put(b, psw_get(b) & !m);
        }
        Insn::Scc => {
            let m = ops_fcm(u128::from(f.word)).ccm as u16;
            psw_put(b, psw_get(b) | m);
        }
        // 分岐: off8 は符号付き 8 ビットで語単位（×2）。基準は命令の
        // 次の語 —— 実行中の r7 はそこを指す。
        Insn::Br
        | Insn::Bne
        | Insn::Beq
        | Insn::Bge
        | Insn::Blt
        | Insn::Bgt
        | Insn::Ble
        | Insn::Bpl
        | Insn::Bmi
        | Insn::Bhi
        | Insn::Blos
        | Insn::Bvc
        | Insn::Bvs
        | Insn::Bcc
        | Insn::Bcs => {
            if bcc(b, f.insn) {
                let off = (f.word & 0xff) as i8 as i32 * 2;
                let t = (i32::from(r_get(b, reg::PC as u8) as i16) + off) as u16;
                r_set(b, reg::PC as u8, t);
            }
        }
        Insn::Jmp => {
            let d = eval_op(b, f, pc0, 0)?;
            r_set(b, reg::PC as u8, loc_addr(&d));
        }
        // SOB: reg ← reg − 1。結果が非零なら PC − 2×off6 へ（変位は
        // 語単位の正数で後方向きのみ。基準は次の語 —— 実行中の r7）。
        Insn::Sob => {
            let o = ops_frn(u128::from(f.word));
            let n = o.reg as u8;
            let v = r_get(b, n).wrapping_sub(1);
            r_set(b, n, v);
            if v != 0 {
                let pc = r_get(b, reg::PC as u8);
                r_set(b, reg::PC as u8, pc.wrapping_sub(2 * o.off6 as u16));
            }
        }
        // JSR: tmp ← dst（A アクセス — モード 0 は jmp_reg_trap に
        // fault）、-(SP) ← link、link ← PC（次の命令のアドレス）、
        // PC ← tmp。link が dst 評価のオート増減で変わるときは
        // 変更後の値を積む（jsr r5,@(r5)+ の規則 — 指定子評価の
        // 書き戻しが push の読み出しに先立つ）。link=PC は戻り
        // アドレスを積んで tmp へ跳ぶだけで、rts pc と対になる。
        Insn::Jsr => {
            let n = ops_frd(u128::from(f.word)).reg as u8;
            let d = eval_op(b, f, pc0, 0)?;
            let t = loc_addr(&d);
            let sp = r_get(b, reg::SP as u8).wrapping_sub(2);
            r_set(b, reg::SP as u8, sp);
            store_w(b, sp, r_get(b, n))?;
            mmu::ops::mmr1_raw(b, 0o366);
            mmu::ops::stk_chk(b);
            r_set(b, n, r_get(b, reg::PC as u8));
            r_set(b, reg::PC as u8, t);
        }
        // RTS: PC ← reg、reg ← (SP)+。reg は SP 更新の前に読む
        // （reg=SP でも旧値が PC になる規則）。reg=PC（rts pc）は
        // 積まれた戻りアドレスがそのまま PC に入る。
        Insn::Rts => {
            let n = ops_fr(u128::from(f.word)).rreg as u8;
            let link = r_get(b, n);
            let sp = r_get(b, reg::SP as u8);
            let v = load_w(b, sp)?;
            r_set(b, reg::SP as u8, sp.wrapping_add(2));
            mmu::ops::mmr1_raw(b, 0o26);
            r_set(b, reg::PC as u8, link);
            r_set(b, n, v);
        }
        // MARK: SP ← PC + 2×nn（PC は mark の次の語 — 標準規約では
        // mark 語がスタック上に置かれるので、ここがスタック内の
        // 引数ブロックの先頭になる）、PC ← r5、r5 ← (SP)+
        // （新しい SP からの pop。rti 類似の手順除去形）。
        Insn::Mark => {
            let nn = ops_fn6(u128::from(f.word)).off6 as u16;
            let sp = r_get(b, reg::PC as u8).wrapping_add(2 * nn);
            r_set(b, reg::SP as u8, sp);
            r_set(b, reg::PC as u8, r_get(b, 5));
            let v = load_w(b, sp)?;
            r_set(b, reg::SP as u8, sp.wrapping_add(2));
            r_set(b, 5, v);
        }
        // RTI/RTT: (SP)+ → PC、(SP)+ → PSW でスタックから復元する。
        // カーネル以外で実行したときの PSW は保護規則が掛かる ——
        // 優先度 <7:5> は現値のまま、モード桁 <15:12> は旧値との OR
        // でしか下がらない（supervisor から kernel へは戻れない、
        // user からは user のみ）、RS <11> は消せない（ARCH83 第5章
        // RTI/RTT の記述）。モードが変われば SP もモード別退避先経由で
        // 切替わる。T ビットトラップの発火点は run 側が裁く（RTT は
        // 次の命令の実行後まで抑止、RTI は `rti_ttrap` パラメータ）。
        Insn::Rti | Insn::Rtt => {
            let old_psw = psw_get(b);
            let sp0 = r_get(b, reg::SP as u8);
            // pop は現モードのデータ空間（RTI は SP+4 を旧モード枠に
            // 退避してから切替える）。
            let new_pc = load_w(b, sp0)?;
            let new_psw = load_w(b, sp0.wrapping_add(2))?;
            mmu::ops::mmr1_raw(b, 0o26);
            mmu::ops::mmr1_raw(b, 0o26);
            let cur_mode = old_psw >> psw::CUR_MOD & psw::MOD_MASK;
            let merged = if cur_mode == psw::KERNEL {
                new_psw
            } else {
                // 非カーネルの PSW 書き込み保護（上記コメント）。
                (new_psw & !(psw::PRI_MASK | 0o17_0000 | 1 << psw::RS))
                    | (old_psw & psw::PRI_MASK)
                    | ((old_psw | new_psw) & (0o17_0000 | 1 << psw::RS))
            };
            r_set(b, reg::SP as u8, sp0.wrapping_add(4));
            mmu::psw_apply(b, merged);
            r_set(b, reg::PC as u8, new_pc);
        }
        // SPL: PSW<7:5> ← n3。カーネルモードでのみ効き、他のモードでは
        // NOP（CC は不変）。
        Insn::Spl => {
            if psw_get(b) >> psw::CUR_MOD & psw::MOD_MASK == psw::KERNEL {
                let n = ops_fn3(u128::from(f.word)).n3 as u16;
                psw_put(b, psw_get(b) & !psw::PRI_MASK | n << psw::PRI);
            }
        }
        // MTPS: PSW<7:0> ← src.byte。T <4> はこの命令では書けない
        // （保存 —— ARCH83 第5章 MTPS の記述・付録 B 項目 14）。カーネル
        // 以外では NZVC <3:0> だけが書き換わる。
        Insn::Mtps => {
            let s = eval_op(b, f, pc0, 0)?;
            let v = read(b, &s, Width::B)? & 0xff;
            let p = psw_get(b);
            let mode = p >> psw::CUR_MOD & psw::MOD_MASK;
            if b.param::<MtpsMapParam>() == MTPS_MAP_MAPPED && mode == psw::USER {
                // ユーザーモードの MTPS は PSW 写像（177776）経由の
                // バイト書き込み —— メモリ管理トラップを起こし得る。
                // 成立すれば PS<7:5>+<3:0> に効く（付録 B 項目 40。
                // 11/34 のみ）。
                mmu::psw_io(b, true)?;
                psw_put(b, p & !0o357 | v & 0o357);
            } else {
                psw_put(
                    b,
                    if mode == psw::KERNEL {
                        p & !(0xff & !(1 << psw::T)) | v & !(1 << psw::T)
                    } else {
                        p & !0xf | v & 0xf
                    },
                );
            }
        }
        // MFPI/MFPD: 前モード（PSW<13:12>）の空間から dst を読んで
        // 現スタックに -(SP) で積む。MFPI は前モード I 空間、MFPD は
        // 前モード D 空間 —— ただし前・現ともに user のとき MFPI は
        // user D 空間を読む（user から I 空間は見えない —
        // ARCH83 第9章 Table の注記。MTPI も同じ規則で D を書く）。
        // モード 0 の r6 は前モードの SP 退避先を指す。CC: N・Z
        // （値による）・V=0・C 不変。
        Insn::Mfpi | Insn::Mfpd => {
            // MFPD/MTPD は分離 I/D を持つモデルのみ（spec の注記 —
            // デコードは mmu 群として受けてからここで弾く）。
            if f.insn == Insn::Mfpd && feats & FEAT_ID_SPLIT == 0 {
                return Err(fault(tv::ILL));
            }
            let d = eval_op(b, f, pc0, 0)?;
            let (cm, pm) = (mmu::cur_mode(b), mmu::prev_mode(b));
            let d_space = f.insn == Insn::Mfpd || (cm == pm && pm == psw::USER);
            let v = match d {
                Loc::Reg(n) => {
                    if n == reg::SP as u8 && cm != pm {
                        // 前モード値 2（予約）は J-11 でユーザー
                        // スタック、他モデルは不定 → カーネル枠
                        // （付録 B 項目 52）。
                        let p = sp_pm(b, pm);
                        get16(b, mode_sp_ref(p))
                    } else {
                        r_get(b, n)
                    }
                }
                Loc::Mem(a) => load_w_as(
                    b,
                    a,
                    pm,
                    if d_space {
                        mmu::Space::D
                    } else {
                        mmu::Space::I
                    },
                )?,
                Loc::Imm { v, .. } => v,
            };
            let sp = r_get(b, reg::SP as u8).wrapping_sub(2);
            r_set(b, reg::SP as u8, sp);
            store_w(b, sp, v)?;
            mmu::ops::mmr1_raw(b, 0o366);
            mmu::ops::stk_chk(b);
            psw_flag_set(b, psw::N, v & 0o100000 != 0);
            psw_flag_set(b, psw::Z, v == 0);
            psw_flag_set(b, psw::V, false);
        }
        // MTPI/MTPD: (SP)+ で積まれた値を前モードの空間の dst へ
        // 書く。空間規則は MFPx と同じ（MFPI 対の user-user 特例を
        // MTPI も持つ —— ARCH83 第9章）。
        Insn::Mtpi | Insn::Mtpd => {
            if f.insn == Insn::Mtpd && feats & FEAT_ID_SPLIT == 0 {
                return Err(fault(tv::ILL));
            }
            let d = eval_op(b, f, pc0, 0)?;
            let (cm, pm) = (mmu::cur_mode(b), mmu::prev_mode(b));
            let d_space = f.insn == Insn::Mtpd || (cm == pm && pm == psw::USER);
            let sp0 = r_get(b, reg::SP as u8);
            let v = load_w(b, sp0)?;
            r_set(b, reg::SP as u8, sp0.wrapping_add(2));
            mmu::ops::mmr1_raw(b, 0o26);
            match d {
                Loc::Reg(n) => {
                    if n == reg::SP as u8 && cm != pm {
                        let p = sp_pm(b, pm);
                        set16(b, mode_sp_ref(p), v);
                    } else {
                        r_set(b, n, v);
                    }
                }
                Loc::Mem(a) | Loc::Imm { addr: a, .. } => store_w_as(
                    b,
                    a,
                    pm,
                    if d_space {
                        mmu::Space::D
                    } else {
                        mmu::Space::I
                    },
                    v,
                )?,
            }
            psw_flag_set(b, psw::N, v & 0o100000 != 0);
            psw_flag_set(b, psw::Z, v == 0);
            psw_flag_set(b, psw::V, false);
        }
        // MFPS: dst.byte ← PS<7:0>。N=PS bit7・Z=PS<7:0>=0・V=0・C 不変
        // （モード 0 宛ては bit7 の符号拡張 —— `write` の byte→レジスタ
        // 規則が担う）。
        Insn::Mfps => {
            let d = eval_op(b, f, pc0, 0)?;
            // mtps_map=mapped モデルのユーザーモード MFPS は PSW
            // 写像経由 —— MM トラップを起こし得る（付録 B 項目 41）。
            if b.param::<MtpsMapParam>() == MTPS_MAP_MAPPED && mmu::cur_mode(b) == psw::USER {
                mmu::psw_io(b, false)?;
            }
            let v = psw_get(b) & 0xff;
            write(b, &d, Width::B, v)?;
            cc_mov(b, v, Width::B);
        }
        // MFPT: R0 ← プロセッサ型番（`mfpt_code` パラメータ。上位バイトは
        // サブコードで現行全モデル 0 —— ARCH83 第5章 MFPT の記述）。
        Insn::Mfpt => {
            let code = b.param::<MfptCodeParam>() as u16;
            r_set(b, 0, code);
        }
        // CSM: MMR3<3> が立ち現モードがカーネル以外なら、スーパーバイザ
        // モードへ移って引数語呼出を行う（KDJ11-E UG 8.7.5・ARCH83 第5章
        // CSM の記述）。SSP ← 現 SP、積む PSW は CC 消し、prev ← cur、
        // cur ← supervisor、T ← 0、-(SP) に PSW・PC・(dst) の順、PC ← (10)。
        // 条件が合わなければ vector 010 に fault。
        Insn::Csm => {
            let mode = psw_get(b) >> psw::CUR_MOD & psw::MOD_MASK;
            if mode == psw::KERNEL || mmr_get(b, 3) & 0o10 == 0 {
                return Err(fault(tv::ILL));
            }
            let d = eval_op(b, f, pc0, 0)?;
            let dv = read(b, &d, Width::W)?;
            let p = psw_get(b);
            // 「supervisor SP ← 現モード SP」—— 呼出し側のスタックが
            // スーパーバイザスタックになる。モード切替の退避規則で現
            // モードの退避先にも同じ値を残す（RTI の復帰が取る面）。
            let sp = r_get(b, reg::SP as u8);
            set16(b, ssp_ref(), sp);
            set16(b, mode_sp_ref(mode), sp);
            let temp = p & 0o177_760;
            psw_put(
                b,
                p & !(0o17 << psw::PRV_MOD | 1 << psw::T)
                    | mode << psw::PRV_MOD
                    | psw::SUPERVISOR << psw::CUR_MOD,
            );
            // -(SP) ← temp(PSW 形)、-(SP) ← PC、-(SP) ← 引数語 ——
            // 復帰は引数語を捨ててから RTI（PC→PSW の順に pop）。
            let mut sp = r_get(b, reg::SP as u8);
            for v in [temp, r_get(b, reg::PC as u8), dv] {
                sp = sp.wrapping_sub(2);
                r_set(b, reg::SP as u8, sp);
                store_w(b, sp, v)?;
            }
            mmu::ops::stk_chk(b);
            let target = load_w(b, 0o10)?;
            r_set(b, reg::PC as u8, target);
        }
        // TSTSET: R0 ← (dst)、(dst) ← (dst) ∨ 1 の読み書き不可分
        // （バスロック —— 単一スレッド近似）。N・Z は読み出した値、
        // V=0、C=旧 dst の bit0。モード 0 は vector 010 に fault。
        Insn::Tstset => {
            let d = eval_op(b, f, pc0, 0)?;
            if let Loc::Reg(_) = d {
                return Err(fault(tv::ILL));
            }
            let dv = read(b, &d, Width::W)?;
            r_set(b, 0, dv);
            write(b, &d, Width::W, dv | 1)?;
            cc_nz(b, dv, Width::W);
            psw_flag_set(b, psw::V, false);
            psw_flag_set(b, psw::C, dv & 1 != 0);
        }
        // WRTLCK: (dst) ← R0 の書き込みロック（読み側の語は捨てる。
        // 単一スレッド近似）。N・Z は R0 の値、V=0、C 不変。モード 0 は
        // vector 010 に fault。
        Insn::Wrtlck => {
            let d = eval_op(b, f, pc0, 0)?;
            if let Loc::Reg(_) = d {
                return Err(fault(tv::ILL));
            }
            let v = r_get(b, 0);
            write(b, &d, Width::W, v)?;
            cc_mov(b, v, Width::W);
        }
        // RESET: システムバスへ INIT を出す（カーネルモード。他のモード
        // では NOP —— KDJ11-E UG）。バス装置を持たない裸モデルでは
        // 効果が起きないので NOP として決定的に振る舞う。
        Insn::Reset => {}
        Insn::Bpt => return Err(trap(tv::BPT)),
        Insn::Iot => return Err(trap(tv::IOT)),
        Insn::Emt => return Err(trap(tv::EMT)),
        Insn::Trap => return Err(trap(tv::TRAP)),
        // halt は CPU 停止（カーネルモード）。停止状態の表現がない
        // 裸モデルでは実行の終端として Unimplemented に写す決定的な
        // 選択。スーパーバイザ・ユーザーモードでは location 4 に
        // トラップする（KDJ11-E UG 8.4.1）。wait は割込み待ち ——
        // 割込みは裸実行で発生しない。
        Insn::Halt => {
            if psw_get(b) >> psw::CUR_MOD & psw::MOD_MASK != psw::KERNEL {
                // 非カーネルの HALT はモデルでトラップ先が分かれる
                // （付録 B 項目 43）。powerup（T-11）は起動ベクタを
                // 持たない裸モデルでは終端に畳む。
                return match b.param::<HaltVecParam>() {
                    HALT_VEC_VEC004 => Err(trap(tv::BUS)),
                    HALT_VEC_POWERUP => Err(InterpExit::Unimplemented(format!("{:?}", f.insn))),
                    _ => Err(trap(tv::ILL)),
                };
            }
            return Err(InterpExit::Unimplemented(format!("{:?}", f.insn)));
        }
        Insn::Wait => {
            // WAIT は割込み待ち —— 裸実行で割込みは来ないので止まる
            // 以外ない。ただし wait_t=seq のモデルで T が立つと
            // 命令として抜けて trace trap へ進む（付録 B 項目 13）。
            if b.param::<WaitTParam>() == WAIT_T_SEQ && psw_flag(b, psw::T) {
                return Ok(());
            }
            return Err(InterpExit::Unimplemented(format!("{:?}", f.insn)));
        }
        // LSI-11 の保守命令 00021x（付録 B 項目 33）。マイクロコード
        // 内部の診断動作で建築状態への効果は正本に未規定 —— NOP と
        // する決定的近似。
        Insn::Maint => {}
        // CIS（PD11 —— 076nnn。記述子形と in-line 形の文字列・
        // 数値・パック文字列命令）。中断可能な命令は cis.rs 側で
        // 記述子の進行を書き戻して命令先頭へ再入する。
        Insn::L2d
        | Insn::L3d
        | Insn::Movc
        | Insn::Movrc
        | Insn::Movtc
        | Insn::Locc
        | Insn::Skpc
        | Insn::Scanc
        | Insn::Spanc
        | Insn::Cmpc
        | Insn::Matc
        | Insn::Addn
        | Insn::Subn
        | Insn::Cmpn
        | Insn::Cvtnl
        | Insn::Cvtpn
        | Insn::Cvtnp
        | Insn::Ashn
        | Insn::Cvtln
        | Insn::Addp
        | Insn::Subp
        | Insn::Cmpp
        | Insn::Cvtpl
        | Insn::Mulp
        | Insn::Divp
        | Insn::Ashp
        | Insn::Cvtlp
        | Insn::Movci
        | Insn::Movrci
        | Insn::Movtci
        | Insn::Locci
        | Insn::Skpci
        | Insn::Scanci
        | Insn::Spanci
        | Insn::Cmpci
        | Insn::Matci
        | Insn::Addni
        | Insn::Subni
        | Insn::Cmpni
        | Insn::Cvtnli
        | Insn::Cvtpni
        | Insn::Cvtnpi
        | Insn::Ashni
        | Insn::Cvtlni
        | Insn::Addpi
        | Insn::Subpi
        | Insn::Cmppi
        | Insn::Cvtpli
        | Insn::Mulpi
        | Insn::Divpi
        | Insn::Ashpi
        | Insn::Cvtlpi => return cis::exec(b, f, pc0),
        // 全 Insn に腕がある —— デコード表を将来拡げたときの予備
        // として残す（網羅なのでコンパイラは到達不能と警告する）。
        #[allow(unreachable_patterns)]
        _ => return Err(InterpExit::Unimplemented(format!("{:?}", f.insn))),
    }
    Ok(())
}
