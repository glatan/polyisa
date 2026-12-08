// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC 裸実行テスト用の共通ハーネスと補助関数群である（CPU 状態・ステップ実行・デコード補助）。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::Ctrl;
use polyisa_guest_parisc::sem;
use polyisa_guest_parisc::*;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend as _;

pub(crate) const ALL: u128 = FEAT_PA11 | FEAT_PA20 | FEAT_MAX1 | FEAT_MAX2;

pub(crate) const PA11: u128 = FEAT_PA11;

pub(crate) const PA11_MAX1: u128 = FEAT_PA11 | FEAT_MAX1;

// pa8000 モデルの機能集合（PA 2.0 + MAX-2、MAX-1 なし）。
pub(crate) const PA8000: u128 = FEAT_PA11 | FEAT_PA20 | FEAT_MAX2;

pub(crate) fn dec(word: u32) -> Option<Insn> {
    decode_model_ex(word as u128, 32, false, ALL)
}

pub(crate) fn decf(word: u32, feats: u128) -> Option<Insn> {
    decode_model_ex(word as u128, 32, false, feats)
}

// ---- 裸実行検査（段階17・PR4）----
// IAOQ 前後キューと PSW.N/PSW.B を、cli の実行ループと同じ
// 規則でテスト側から遷移させる（SPEC-PARISC-11 §4/§5-4）。

pub(crate) fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

pub(crate) fn gpr(env: &mut BareEnv, n: u8) -> u64 {
    env.backend.get(sem::Gr(n).state())
}

pub(crate) fn set_gpr(env: &mut BareEnv, n: u8, v: u64) {
    env.backend.set(sem::Gr(n).state(), v);
}

pub(crate) fn set_q(env: &mut BareEnv, front: u64) {
    env.backend.set(sem::iaoq_f_ref(), front);
    env.backend.set(sem::iaoq_b_ref(), front.wrapping_add(4));
}

pub(crate) fn iaoq_f(env: &mut BareEnv) -> u64 {
    env.backend.get(sem::iaoq_f_ref())
}

pub(crate) fn iaoq_b(env: &mut BareEnv) -> u64 {
    env.backend.get(sem::iaoq_b_ref())
}

/// 1 命令語を実行し、キュー遷移（run_parisc の step_parisc と同じ
/// 規則）を行う。PSW.N 時は実行せずキューだけ進める。
pub(crate) fn step(env: &mut BareEnv, word: u32) {
    let f = env.backend.get(sem::iaoq_f_ref());
    let bck = env.backend.get(sem::iaoq_b_ref());
    let psw = env.backend.get(sem::psw_ref());
    if psw & sem::PSW_N != 0 {
        env.backend
            .set(sem::psw_ref(), psw & !(sem::PSW_N | sem::PSW_B));
        env.backend.set(sem::iaoq_f_ref(), bck);
        env.backend.set(sem::iaoq_b_ref(), bck.wrapping_add(4));
        return;
    }
    env.backend.set(sem::psw_ref(), psw & !sem::PSW_N);
    let insn = decode_model_ex(u128::from(word), 32, false, ALL).unwrap();
    env.backend.ctrl = Ctrl::Fallthrough;
    let ok = sem::exec(&mut env.backend, insn, word, f).unwrap();
    assert!(ok, "insn {word:#x} unimplemented");
    let target = match env.backend.ctrl {
        Ctrl::Jump(t) => Some(t),
        Ctrl::Fallthrough => None,
    };
    let mut p = env.backend.get(sem::psw_ref());
    p = (p & !sem::PSW_B) | if target.is_some() { sem::PSW_B } else { 0 };
    env.backend.set(sem::psw_ref(), p);
    env.backend.set(sem::iaoq_f_ref(), bck);
    env.backend.set(
        sem::iaoq_b_ref(),
        target.unwrap_or_else(|| bck.wrapping_add(4)),
    );
}

// ---- 分岐監査の回帰（段階17・PR7）----
// `,n` 無効化は方向×条件成立の 4 象限で検査する。spec の規則は
// `if (n) { if (disp<0) PSW[N] ← !cond; else PSW[N] ← cond }` で、
// 前方成立・後方不成立のとき遅延スロットが無効化される。
// Ref: SPEC-PARISC-11 §5-67〜§5-81（BE/BLE/MOVB/MOVIB/COMB/
// COMIB/ADDB/ADDIB/BB Operation）、SPEC-PARISC-20 付録D
// Table D-3..D-15.

/// 遅延スロットは `ldo 5(r0),r6`。分岐命令や setup が触らない
/// レジスタ r6 の書き込み有無で無効化を観測する。
pub(crate) const DSLOT: u32 = 0x3406_000a;

/// `,n` 分岐の 4 象限。word_ft/word_ff は前方 +4、word_bt/word_bf
/// は後方 -4 の語（真/偽で即値桁が変わる族は別語を渡す）。
/// 後方 -4 は assemble_12 で i=-1：w=1（bit0）、w1=0x7FF
/// （bit2=w1{10}=1、bits3-12=0x3FF）、n=1（bit1）→ bits0-12=0x1FFF。
/// setup がレジスタを用意して条件の真偽を決める。
pub(crate) fn check_quadrants(
    word_ft: u32,
    word_ff: u32,
    word_bt: u32,
    word_bf: u32,
    setup_t: &dyn Fn(&mut BareEnv),
    setup_f: &dyn Fn(&mut BareEnv),
) {
    for (word, setup, nullify, want_b) in [
        (word_ft, setup_t, true, 0x100c_u64), // 前方・成立 → 無効化・pc+8+4
        (word_ff, setup_f, false, 0x1008),    // 前方・不成立 → 実行・pc+8
        (word_bt, setup_t, false, 0x1004),    // 後方・成立 → 実行・pc+8-4
        (word_bf, setup_f, true, 0x1008),     // 後方・不成立 → 無効化・pc+8
    ] {
        let mut env = env();
        set_q(&mut env, 0x1000);
        setup(&mut env);
        step(&mut env, word);
        assert_eq!(iaoq_b(&mut env), want_b, "branch {word:#x}");
        step(&mut env, DSLOT);
        let nulled = gpr(&mut env, 6) == 0;
        assert_eq!(nulled, nullify, "branch {word:#x} nullify={nullify}");
        // 無効化の消費後・通常実行後ともキューは want_b 側へ進む。
        assert_eq!(iaoq_f(&mut env), want_b, "branch {word:#x}");
    }
}

// ---- shift/extract/deposit 意味論検査（段階17・Step0）----
// busybox の起動コードが extru/depi/zdepi を使う（0xd3351bf8 で
// 未実装停止したことから発覚）。位置は HP の左端起算で、語には
// 32-len（clen）や 31-p（cp）の形で入る。
// Ref: SPEC-PARISC-11 §5-122〜135, SPEC-PARISC-20 §7-38〜50・§7-122〜124.

pub(crate) fn set_sar(env: &mut BareEnv, v: u64) {
    env.backend.set(sem::Cr(11).state(), v);
}

pub(crate) fn fpr(env: &mut BareEnv, n: u8) -> u64 {
    env.backend.get(sem::Fpr(n).state())
}

pub(crate) fn set_fpr(env: &mut BareEnv, n: u8, v: u64) {
    env.backend.set(sem::Fpr(n).state(), v);
}

// ---- stby/stdby・FP ロード/ストア検査（段階17・Step0）----
// memcpy が fldd/fstd と stby を使うので、ビット移動だけ実装する。

pub(crate) const MEM_READ: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};

pub(crate) fn mem_bytes(env: &mut BareEnv, addr: u64, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    env.backend
        .mem
        .read(VirtAddr(addr), &mut buf, MEM_READ)
        .unwrap();
    buf
}

// ---- ds / dcor 意味論検査（段階17）----
// 出典: SPEC-PARISC-11 §5-111（DS）・§5-113/§5-114（DCOR/IDCOR）、
// SPEC-PARISC-20 §7-47（DS）・§7-36（DCOR）・§7-5（PSW C/B/V）。
// 語形は `02 r2 r1 c f 010001 0 t`（ds）、`02 r 0 c f 10111 e1 d t`
// （dcor: e1=2、dcor,i: e1=3）。

/// PSW[C/B] の桁キャリベクトル（cb 状態）を読む。
pub(crate) fn cb(env: &mut BareEnv) -> u64 {
    env.backend.get(sem::cb_ref())
}

/// PSW.V（除算訂正ビット）を読む。
pub(crate) fn psw_v(env: &mut BareEnv) -> u64 {
    env.backend.get(sem::psw_ref()) & sem::PSW_V
}

// ---- add,c / sub,b の桁キャリ消費と SAR 幅（段階17・PR5 レビュー #2）----
// cb 状態の語の桁キャリ C/B{8}（bit28）と dw の C/B{0}（bit60）を
// add で作り、add,c/sub,b が cin として正しく消費することを見る。
// add,c/sub,b は自身も cb を更新するので、消費側の直前には都度
// cb を立て直す。
// Ref: SPEC-PARISC-20 §7-5（C/B）・§7-3（ADDC/SUBB の Operation）.

/// cb 状態（PSW[C/B] ベクトル）を直接書くテスト用ヘルパ。
pub(crate) fn set_cb(env: &mut BareEnv, v: u64) {
    env.backend.set(sem::cb_ref(), v);
}

// ---- FP 演算（段階17 PR9a）----
// 出典: SPEC-PARISC-11 §6 Table 6-5（RM）、§6-23（NaN/符号）、
// §6-49..§6-56（class 0/3）、Figure 6-6（FPSR フィールド）、
// SPEC-PARISC-20 §8 Table 8-1（frNL/frNR 規則）・§9。
// FPSR（f[0] の上位 32 ビット）のフラグは u64 の bits63..59
// （V,Z,O,U,I の順）、RM は bits42..41。

/// FPSR の丸めモードをセットする（その他の status ビットは 0）。
pub(crate) fn set_rm(env: &mut BareEnv, rm: u64) {
    set_fpr(env, 0, rm << 41);
}

/// FPSR 例外フラグ 5 個を [V,Z,O,U,I] の 0x10..0x01 として取り出す。
pub(crate) fn fpsr_flags(env: &mut BareEnv) -> u64 {
    (fpr(env, 0) >> 59) & 0x1f
}

// ---- FP 変換/比較/多重・融合演算（段階17 PR9b）----
// 出典: SPEC-PARISC-11 §6-45..§6-48（FCNV 系）・§6-23（NaN/
// 例外）・§6-19 Table 6-17（多重演算の半レジスタ指定）・
// §6-57..§6-59、SPEC-PARISC-20 §8-16 Table 8-11/8-12・
// Table 8-13..8-17・§9-4 FCMP・§9-16/§9-17 FMPYFADD/
// FMPYNFADD・§9-28 FTEST・§9-30 XMPYU・§10（例外結果）。
// エンコードは生成された encode() を使い、オペランド順は
// ISADL の extract_ops と同じ。

pub(crate) fn enc(i: Insn, ops: &[u64]) -> u32 {
    encode(i, ops).unwrap() as u32
}
