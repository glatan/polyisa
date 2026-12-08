// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 の命令意味論（PD5 の整数群 + PD6 の論理・シフト・CC 操作
//! + PD7 のサブルーチン命令 + PD8 の特権・システム命令 + PD9 の
//! EIS/FIS）。
//!
//! 指定子評価の実効版（`eval_op` — `specifier::eval` が返す EA と
//! オート増減の書き戻しに、間接形の指し先語の読み出しと byte/word
//! の読み書きを足す）と、整数命令群を実装する。二重オペランドは
//! mov/movb・cmp/cmpb・add・sub・bit/bitb・bic/bicb・bis/bisb、
//! 単一オペランドは clr/clrb・com/comb・inc/incb・dec/decb・
//! neg/negb・adc/adcb・sbc/sbcb・tst/tstb・ror/rorb・rol/rolb・
//! asr/asrb・asl/aslb・swab・sxt、レジスタ形は xor、条件コード操作は
//! ccc/scc（マスク <3:0> が NZVC に対応し複数桁を同時に消す/立てる）。
//! 条件コードの規則は命令ごとに ARCH83 第5章から写す（sbc の V は
//! 「dst が最大負」のみで C 入力を問わない、com は C=1、inc/dec は
//! C 不変、シフト・回転は C=シフトアウト桁で V=N xor C、sxt は N/C
//! 不変、swab は結果の下位バイトで N/Z を見て V/C は消える等）。
//! 分岐・jmp・トラップ命令は PD4 の形のまま、サブルーチン命令は
//! jsr（一時=宛先アドレス→link を -(SP) へ→link=次の命令→PC=一時）・
//! rts（PC=link→link=(SP)+）・sob（レジスタ減算・非零なら PC−2×off6）・
//! mark（SP=PC+2×nn→PC=r5→r5=(SP)+。rti 類似の手順除去）を持つ。
//! 特権・システム命令は rti/rtt（スタックからの PC/PSW 復元とモード
//! 切替、非カーネルの PSW 保護）・spl・mtps/mfps・mfpt（`mfpt_code`
//! のモデル値）・csm（MMR3<3> 条件のスーパーバイザ呼出）・
//! tstset/wrtlck（バスロックの単一スレッド近似）・reset（裸モデル
//! では NOP）を持つ。
//! EIS は mul（R,Rv1 の 32 ビット積・奇数 R は低位積のみ）・div
//! （商 R・剰余 Rv1・0 除算と商溢れの CC）・ash（符号付き 6 ビット
//! カウントの算術シフト）・ashc（R:R|1 の 32 ビット対シフト ——
//! 奇数 R の右シフトは回転）を持つ。FIS は 0750xR の fadd/fsub/
//! fmul/fdiv —— 汎用レジスタが指すフレームの A±B を A 位置へ
//! 格納して R+4、例外は vector 244 へ fault と CC の再解釈を
//! 行う（KEV11。FMUL/FDIV は R6 への作業語 push/pop つき）。
//!
//! ワードアクセスの奇数アドレスは `odd_addr_trap` パラメータに従う:
//! 立つモデルでは vector 004（バスエラー）に落ち、立たないモデル
//! （LSI-11・F-11・T-11 系 —— 付録 B 項目 15/21 の「奇数アドレス
//! トラップ未実装」）では偶数アドレスに揃えたワードサイクルとして
//! 振る舞う決定的な選択を取る。
//!
//! 例外の形は trap/fault で分ける（run 側の復帰先の規則）: trap
//! （emt/trap/bpt/iot）は命令が完結してから届き積む PC は次の命令、
//! fault（バスエラー・奇数アドレス・予約命令・違法な指定子）は
//! 中断した命令の先頭を積む。トラップの配送 `deliver` は実機の形
//! —— 古い PSW と PC をカーネルスタックに積み、ベクタの 2 語から
//! 新しい PC/PSW を読む。
//!
//! 出典は SPEC-PDP11-ARCH83（第4・5・8章・付録 A/B）である。
//! Ref: SPEC-PDP11-ARCH83.

mod dispatch;
mod fp11;
mod int_eis_fis;
mod operand;
mod state;

pub use dispatch::{deliver, exec};
pub use fp11::{fp_imm_extra, fp11_illop};
pub use operand::{Loc, eval_op, loc_addr, read, write};
pub use state::{
    cc_tst, fault, fetch_w, load_b, load_w, load_w_as, psw_flag, psw_get, psw_put, psw_ref, r_get,
    r_ref, r_set, store_b, store_w, store_w_as, trap, tv,
};
pub(crate) use state::{get16, mode_sp_ref, ralt_ref, set16};
