// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC 浮動小数点演算・変換・比較・FMA および例外フラグの実行テストである。

use crate::harness::{enc, env, fpr, fpsr_flags, mem_bytes, set_fpr, set_gpr, set_q, set_rm, step};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_parisc::*;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;

// class 0（0C 形: `0C r 0 sub fmt 0 0 t`。`f` は左半分の単精度、
// `d` は全幅の倍精度）と class 3（`0C r1 r2 sub fmt 3 0 t`）。
#[test]
fn exec_fp_class0_nonarith_moves_bits() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // fcpy,f fr4,fr5: 左半分だけコピーし右半分は保持。
    set_fpr(&mut env, 4, 0xbfc0_0000_1122_3344);
    set_fpr(&mut env, 5, 0xdead_beef_cafe_f00d);
    step(&mut env, 0x3080_4005);
    assert_eq!(fpr(&mut env, 5), 0xbfc0_0000_cafe_f00d);
    // fabs,f fr4,fr6: 符号ビットを落とす。
    step(&mut env, 0x3080_6006);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x3fc0_0000);
    // fneg,f fr4,fr7: 符号を反転。
    step(&mut env, 0x3080_c007);
    assert_eq!(fpr(&mut env, 7) >> 32, 0x3fc0_0000);
    // fnegabs,f fr4,fr8: 符号を 1 にする。
    set_fpr(&mut env, 4, 0x3fc0_0000_0000_0000);
    step(&mut env, 0x3080_e008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0xbfc0_0000);
    // fcpy,d は全 64 ビットをペイロード込みで写す（NaN でも
    // 例外を起こさずビットを保存する）。
    set_fpr(&mut env, 4, 0x7ff4_dead_beef_1234);
    step(&mut env, 0x3080_480b);
    assert_eq!(fpr(&mut env, 11), 0x7ff4_dead_beef_1234);
    // 非算術の符号操作は NaN 入力でも例外フラグを立てない。
    set_fpr(&mut env, 4, 0x7fc0_0000_0000_0000); // PA の通知型 NaN（fr4L）
    step(&mut env, 0x3080_600c); // fabs,f fr4,fr12
    step(&mut env, 0x3080_c00d); // fneg,f fr4,fr13
    step(&mut env, 0x3080_e010); // fnegabs,f fr4,fr16
    assert_eq!(fpsr_flags(&mut env), 0);
    assert_eq!(fpr(&mut env, 16) >> 32, 0xffc0_0000);
    // `,d`（fmt=01・全幅）の非算術 NaN でも同じ規則:
    // ペイロードを保存し例外フラグは立たない。
    set_fpr(&mut env, 4, 0xfff4_dead_beef_1234); // 負の通知型 NaN
    step(&mut env, 0x3080_680c); // fabs,d fr4,fr12
    assert_eq!(fpr(&mut env, 12), 0x7ff4_dead_beef_1234);
    step(&mut env, 0x3080_c80d); // fneg,d fr4,fr13
    assert_eq!(fpr(&mut env, 13), 0x7ff4_dead_beef_1234);
    step(&mut env, 0x3080_e810); // fnegabs,d fr4,fr16
    assert_eq!(fpr(&mut env, 16), 0xfff4_dead_beef_1234);
    assert_eq!(fpsr_flags(&mut env), 0);
}

// RM（FPSR bits42..41）ごとの算術結果。1/3 と -1/3 の無限二進
// 分数が 4 モードで IEEE どおりに分岐する。
#[test]
fn exec_fp_arith_rounding_modes() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000); // fr4L = 1.0
    set_fpr(&mut env, 5, 0x4040_0000_0000_0000); // fr5L = 3.0
    // fdiv,f fr4,fr5,fr6 = 0x3085_6606。
    for (rm, want) in [
        (0u64, 0x3eaa_aaabu64), // 最近接
        (1, 0x3eaa_aaaa),       // 0 方向
        (2, 0x3eaa_aaab),       // +∞ 方向
        (3, 0x3eaa_aaaa),       // -∞ 方向
    ] {
        set_rm(&mut env, rm);
        step(&mut env, 0x3085_6606);
        assert_eq!(fpr(&mut env, 6) >> 32, want, "rm={rm}");
        assert_eq!(fpsr_flags(&mut env), 0x01, "rm={rm}: inexact");
    }
    // 負の商では +∞/-∞ が入れ替わる。
    set_fpr(&mut env, 4, 0xbf80_0000_0000_0000); // fr4L = -1.0
    for (rm, want) in [
        (0u64, 0xbeaa_aaabu64),
        (1, 0xbeaa_aaaa),
        (2, 0xbeaa_aaaa),
        (3, 0xbeaa_aaab),
    ] {
        set_rm(&mut env, rm);
        step(&mut env, 0x3085_6606);
        assert_eq!(fpr(&mut env, 6) >> 32, want, "neg rm={rm}");
    }
    // オーバーフローはモードで +∞ か最大有限値に分岐する。
    set_fpr(&mut env, 4, 0x7f7f_ffff_0000_0000); // fr4L = FLT_MAX
    set_fpr(&mut env, 5, 0x4000_0000_0000_0000); // fr5L = 2.0
    set_rm(&mut env, 0);
    step(&mut env, 0x3085_4606); // fmpy,f
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f80_0000); // +inf
    assert_eq!(fpsr_flags(&mut env), 0x04 | 0x01); // O + I
    set_fpr(&mut env, 0, 1 << 41); // RM = RTZ
    step(&mut env, 0x3085_4606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f7f_ffff); // 最大有限値
    assert_eq!(fpsr_flags(&mut env), 0x04 | 0x01);
}

// FRND は丸めて整数値の浮動小数点にする（SPEC-PARISC-11 §6-52）。
// 語形は fcpy と同じで sub=101。
#[test]
fn exec_fp_frnd_rounding_modes() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_fpr(&mut env, 4, 0x3fc0_0000_0000_0000); // fr4L = 1.5
    // frnd,f fr4,fr8 = 0x3080_a008。
    for (rm, want) in [
        (0u64, 0x4000_0000u64), // RNE → 2.0
        (1, 0x3f80_0000),       // RTZ → 1.0
        (2, 0x4000_0000),       // RUP → 2.0
        (3, 0x3f80_0000),       // RDN → 1.0
    ] {
        set_rm(&mut env, rm);
        step(&mut env, 0x3080_a008);
        assert_eq!(fpr(&mut env, 8) >> 32, want, "1.5 rm={rm}");
        assert_eq!(fpsr_flags(&mut env), 0x01, "1.5 rm={rm}: inexact");
    }
    // 同距離は偶数へ（2.5 → 2.0）。
    set_fpr(&mut env, 4, 0x4020_0000_0000_0000); // fr4L = 2.5
    set_rm(&mut env, 0);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0x4000_0000); // 2.0
    set_fpr(&mut env, 0, 2 << 41); // RUP
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0x4040_0000); // 3.0
    // 0.5 は RNE で +0.0（偶数側）。RUP では +1.0。
    set_fpr(&mut env, 4, 0x3f00_0000_0000_0000);
    set_rm(&mut env, 0);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0);
    set_fpr(&mut env, 0, 2 << 41);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0x3f80_0000); // +1.0
    // -0.25 は RUP で -0.0（符号は保持）、RDN で -1.0。
    set_fpr(&mut env, 4, 0xbe80_0000_0000_0000);
    set_fpr(&mut env, 0, 2 << 41);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0x8000_0000); // -0.0
    set_fpr(&mut env, 0, 3 << 41);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0xbf80_0000); // -1.0
    // 既に整数の値（2.0）は正確に戻る。
    set_fpr(&mut env, 4, 0x4000_0000_0000_0000);
    set_rm(&mut env, 0);
    step(&mut env, 0x3080_a008);
    assert_eq!(fpr(&mut env, 8) >> 32, 0x4000_0000);
    assert_eq!(fpsr_flags(&mut env), 0);
}

// NaN の極性は IEEE 754-2008 と逆（仮数 b1=1 が通知型、0 が
// 静止型）。結果の NaN 選択は SPEC-PARISC-11 §6-23 の規則。
#[test]
fn exec_fp_nan_polarity_and_quieting() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000); // fr4L = 1.0
    // PA 静止型 NaN（b1=0）は IEEE の通知型に見えるが、PA では
    // 例外なしにそのまま伝搬する。
    set_fpr(&mut env, 5, 0x7f80_0001_0000_0000); // fr5L = qNaN
    set_rm(&mut env, 0);
    step(&mut env, 0x3085_0606); // fadd,f fr4,fr5,fr6
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f80_0001);
    assert_eq!(fpsr_flags(&mut env), 0);
    // PA 通知型 NaN（b1=1）は静止化（b1→0。残り仮数が全 0 なら
    // b2→1）して V を立てる。
    set_fpr(&mut env, 5, 0x7fc0_0000_0000_0000); // fr5L = sNaN
    step(&mut env, 0x3085_0606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10); // V
    // 第 1 オペランド側の通知型も同じ静止化を受ける。
    set_fpr(&mut env, 4, 0x7fd0_0000_0000_0000); // fr4L = sNaN(残り仮数あり)
    set_fpr(&mut env, 5, 0x3f80_0000_0000_0000);
    step(&mut env, 0x3085_0606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f90_0000);
    // sNaN は qNaN より優先して選ばれる。
    set_fpr(&mut env, 4, 0x7f80_0001_0000_0000); // qNaN
    set_fpr(&mut env, 5, 0x7fc0_0000_0000_0000); // sNaN
    step(&mut env, 0x3085_0606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    // 非 NaN オペランドの無効演算（∞-∞、0×∞、0/0、sqrt(負)）は
    // 既定 NaN（b2=1、他は 0）と V フラグになる。
    set_fpr(&mut env, 4, 0x7f80_0000_0000_0000); // fr4L = +inf
    set_fpr(&mut env, 5, 0x7f80_0000_0000_0000); // fr5L = +inf
    set_fpr(&mut env, 0, 0); // フラグをクリアして確認しやすくする
    step(&mut env, 0x3085_2606); // fsub,f inf-inf
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    set_fpr(&mut env, 5, 0x0000_0000_0000_0000); // fr5L = +0.0
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_4606); // fmpy,f inf*0
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    // 0/0 も無効演算。1/0 は 0 除算（Z）。
    set_fpr(&mut env, 4, 0x0000_0000_0000_0000);
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_6606); // fdiv,f 0/0
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000); // 1.0
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_6606); // fdiv,f 1.0/0.0
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f80_0000); // +inf
    assert_eq!(fpsr_flags(&mut env), 0x08); // Z
    // fsqrt(-1.0) → 既定 NaN + V。fsqrt(-0.0) は -0.0 のまま。
    set_fpr(&mut env, 4, 0xbf80_0000_0000_0000);
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3080_8007); // fsqrt,f fr4,fr7
    assert_eq!(fpr(&mut env, 7) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    set_fpr(&mut env, 4, 0x8000_0000_0000_0000);
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3080_8007);
    assert_eq!(fpr(&mut env, 7) >> 32, 0x8000_0000);
    assert_eq!(fpsr_flags(&mut env), 0);
    // 倍精度でも同じ極性。fr4 = dbl sNaN。
    set_fpr(&mut env, 4, 0x7ff8_0000_0000_0000);
    set_fpr(&mut env, 5, 0x3ff0_0000_0000_0000); // 1.0
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_0e06); // fadd,d
    assert_eq!(fpr(&mut env, 6), 0x7ff4_0000_0000_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
}

// 非正規化数（denormal）はフル精度で扱う（D ビット高速モードは
// モデル化しない）。UF は「結果が微小かつ不正確」のときだけ立つ。
#[test]
fn exec_fp_denormals_and_underflow() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_rm(&mut env, 0);
    // 最小 denormal + denormal は正確な denormal（UF なし）。
    set_fpr(&mut env, 4, 0x0000_0001_0000_0000);
    set_fpr(&mut env, 5, 0x0000_0002_0000_0000);
    step(&mut env, 0x3085_0606); // fadd,f
    assert_eq!(fpr(&mut env, 6) >> 32, 0x0000_0003);
    assert_eq!(fpsr_flags(&mut env), 0);
    // denormal のまま最大値: 0x007fffff + 0x00000001。
    set_fpr(&mut env, 4, 0x007f_ffff_0000_0000);
    set_fpr(&mut env, 5, 0x0000_0001_0000_0000);
    step(&mut env, 0x3085_0606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0x0080_0000); // 最小正規数
    // denormal × 0.75 → 0.75ulp → 1ulp に丸まるが微小かつ
    // 不正確なので U + I。
    set_fpr(&mut env, 4, 0x0000_0001_0000_0000);
    set_fpr(&mut env, 5, 0x3f40_0000_0000_0000); // 0.75
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_4606); // fmpy,f
    assert_eq!(fpr(&mut env, 6) >> 32, 0x0000_0001);
    assert_eq!(fpsr_flags(&mut env), 0x02 | 0x01); // U + I
    // denormal × 0.5 は 0.5ulp → RNE では +0（タイを偶数側へ）。
    set_fpr(&mut env, 5, 0x3f00_0000_0000_0000); // 0.5
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3085_4606);
    assert_eq!(fpr(&mut env, 6) >> 32, 0);
    assert_eq!(fpsr_flags(&mut env), 0x02 | 0x01); // U + I
    // フラグは sticky：直後の正確な演算では消えない。
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000);
    set_fpr(&mut env, 5, 0x3f80_0000_0000_0000);
    step(&mut env, 0x3085_0606); // 1.0 + 1.0 = 2.0 正確
    assert_eq!(fpr(&mut env, 6) >> 32, 0x4000_0000);
    assert_eq!(fpsr_flags(&mut env), 0x02 | 0x01); // U+I は保持
    // 非正規化オペランドの fsqrt も扱える。sqrt(0x00000002)
    // = sqrt(2·2^-149) = 2^-74（正規数、正確）。
    set_fpr(&mut env, 4, 0x0000_0002_0000_0000);
    set_fpr(&mut env, 0, 0);
    step(&mut env, 0x3080_8007); // fsqrt,f
    assert_eq!(fpr(&mut env, 7) >> 32, 0x1a80_0000);
    assert_eq!(fpsr_flags(&mut env), 0);
}

// L/R 半レジスタ選択（0E 形）。`fw` は 6 ビット番号（bit5=R）、
// `dw` は 5 ビット全レジスタ。0C の `,f` は左半分。
#[test]
fn exec_fp_lr_half_selection() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_rm(&mut env, 0);
    set_fpr(&mut env, 4, 0x3f80_0000_4000_0000); // fr4L=1.0 fr4R=2.0
    set_fpr(&mut env, 5, 0x4040_0000_4080_0000); // fr5L=3.0 fr5R=4.0
    set_fpr(&mut env, 6, 0xdead_beef_cafe_babe);
    // fadd,fw fr4R,fr5R,fr6R: 2.0+4.0=6.0 を右半分へ。左は保持。
    step(&mut env, 0x3885_16c6);
    assert_eq!(fpr(&mut env, 6), 0xdead_beef_40c0_0000);
    // fadd,fw fr4L,fr5L,fr6L: 1.0+3.0=4.0 を左半分へ。
    step(&mut env, 0x3885_0606);
    assert_eq!(fpr(&mut env, 6), 0x4080_0000_40c0_0000);
    // fcpy,fw fr4R,fr7L: 右→左の交差コピー。
    set_fpr(&mut env, 7, 0x1111_2222_3333_4444);
    step(&mut env, 0x3880_4087);
    assert_eq!(fpr(&mut env, 7), 0x4000_0000_3333_4444);
    // fsqrt,fw fr5R,fr9R: sqrt(4.0)=2.0。
    set_fpr(&mut env, 9, 0xa5a5_a5a5_5a5a_5a5a);
    step(&mut env, 0x38a0_80c9);
    assert_eq!(fpr(&mut env, 9), 0xa5a5_a5a5_4000_0000);
    // fmpy,fw fr4R,fr5R,fr8R: 2.0*4.0=8.0。
    set_fpr(&mut env, 8, 0x0123_4567_89ab_cdef);
    step(&mut env, 0x3885_56c8);
    assert_eq!(fpr(&mut env, 8), 0x0123_4567_4100_0000);
    // 0C の `,d` 形と 0E の `,dw` 形は同じ全幅演算。
    set_fpr(&mut env, 4, 0x3ff0_0000_0000_0000); // 1.0
    set_fpr(&mut env, 5, 0x4008_0000_0000_0000); // 3.0
    step(&mut env, 0x3085_0e06); // fadd,d
    assert_eq!(fpr(&mut env, 6), 0x4010_0000_0000_0000); // 4.0
    set_fpr(&mut env, 6, 0);
    step(&mut env, 0x3885_0e06); // fadd,dw
    assert_eq!(fpr(&mut env, 6), 0x4010_0000_0000_0000);
    // fcpy,dw fr4,fr11: 全 64 ビットのコピー。
    step(&mut env, 0x3880_480b);
    assert_eq!(fpr(&mut env, 11), 0x3ff0_0000_0000_0000);
    // fr0 は非 load/store のソースとして +0.0 を供給する。
    // fadd,f fr0,fr4,fr6（r1=0）→ fr6L = fr4L。
    set_fpr(&mut env, 4, 0x3f80_0000_1234_5678); // fr4L = 1.0
    set_fpr(&mut env, 6, 0);
    step(&mut env, 0x3004_0606);
    assert_eq!(fpr(&mut env, 6), 0x3f80_0000_0000_0000);
}

// FPSR（f[0] 上位）: FID の model/revision、fstd fr0 の T クリア、
// enable ビットはフラグ集約のみ（トラップ配送なし、GAP-0057）。
#[test]
fn exec_fp_status_register() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // FID: model/revision 以外の status ビットは不定（モデルでは
    // 0）、model=0（ソフトウェアエミュレーション予約）・
    // revision=4。下位半分（例外レジスタ 1）は保持。
    set_fpr(&mut env, 0, 0xa5a5_a5a5_5a5a_5a5a);
    step(&mut env, 0x3000_0000); // fid
    assert_eq!(fpr(&mut env, 0), 0x0000_2000_5a5a_5a5a);
    // fstd fr0,0(r6): 格納される値は T 込みの現値で、完了後に
    // FPSR.T ← 0。
    set_fpr(
        &mut env,
        0,
        sem::FPSR_T | (2u64 << 41) | 0x0000_0000_1234_5678,
    );
    set_gpr(&mut env, 6, 0x2000);
    step(&mut env, 0x2cc0_1200); // fstd fr0,0(r6)
    assert_eq!(
        mem_bytes(&mut env, 0x2000, 8),
        [0x00, 0x00, 0x04, 0x40, 0x12, 0x34, 0x56, 0x78]
    );
    assert_eq!(fpr(&mut env, 0) & sem::FPSR_T, 0);
    // enable ビットが立っていても例外はフラグ集約のみ（トラップ
    // 配送経路がない設計判断）。
    set_fpr(&mut env, 0, sem::FPSR_ENA); // 全 enable = 1
    set_fpr(&mut env, 4, 0x0000_0000_0000_0000);
    set_fpr(&mut env, 5, 0x0000_0000_0000_0000);
    step(&mut env, 0x3085_6606); // fdiv,f 0/0
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(
        fpr(&mut env, 0) & sem::FPSR_FLAG_V,
        sem::FPSR_FLAG_V,
        "enable でもフラグ集約のみ"
    );
    // fr0 宛の書き込みは非 load/store では捨てられる
    // （undefined op の決定的評価）。
    set_fpr(&mut env, 0, 0x5a5a_5a5a_5a5a_5a5a);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000);
    step(&mut env, 0x3085_0600); // fadd,f fr4,fr5,fr0
    assert_eq!(fpr(&mut env, 0), 0x5a5a_5a5a_5a5a_5a5a);
}

// f32/d32 の相互変換と丸め・例外フラグ。
#[test]
fn exec_fcnv_float_float() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // fcnv,d_f fr5,fr6: 1.5d → 0x3fc0_0000（正確、例外なし）。
    set_fpr(&mut env, 5, 0x3ff8_0000_0000_0000);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x3fc0_0000);
    assert_eq!(fpsr_flags(&mut env), 0);
    // fcnv,f_d fr6,fr7: 単精度→倍精度は常に正確。
    step(&mut env, enc(Insn::FcnvFD, &[6, 7]));
    assert_eq!(fpr(&mut env, 7), 0x3ff8_0000_0000_0000);
    assert_eq!(fpsr_flags(&mut env), 0);
    // 1+2^-52 を単精度へ: 最近接は 1.0、+∞ 方向は 1.0+ulp。
    // どちらも inexact。
    set_fpr(&mut env, 5, 0x3ff0_0000_0000_0001);
    set_rm(&mut env, 0);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x3f80_0000);
    assert_eq!(fpsr_flags(&mut env), 0x01);
    set_rm(&mut env, 2);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x3f80_0001);
    assert_eq!(fpsr_flags(&mut env), 0x01);
    // 2^130 は単精度の範囲外: 最近接は +∞（O+I）、0 方向は
    // 最大有限値 0x7f7f_ffff（O+I）。SPEC-PARISC-20 Table 10-7。
    set_fpr(&mut env, 5, 0x4810_0000_0000_0000);
    set_rm(&mut env, 0);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f80_0000);
    assert_eq!(fpsr_flags(&mut env), 0x04 | 0x01);
    set_rm(&mut env, 1);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7f7f_ffff);
    assert_eq!(fpsr_flags(&mut env), 0x04 | 0x01);
    // NaN 変換: 倍精度通知 NaN（b1=1）→ 単精度では静止化
    // （b1→0・残り 0 なので b2=1）して V を立てる。
    // Ref: SPEC-PARISC-11 §6-23, SPEC-PARISC-20 §8-23.
    set_rm(&mut env, 0);
    set_fpr(&mut env, 5, 0x7ff8_0000_0000_0000);
    step(&mut env, enc(Insn::FcnvDF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fa0_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    // 逆方向でも同じ規則: 通知 NaN → 静止 NaN + V。
    set_fpr(&mut env, 0, 0);
    set_fpr(&mut env, 6, 0x7fc0_0000_dead_beef);
    step(&mut env, enc(Insn::FcnvFD, &[6, 7]));
    assert_eq!(fpr(&mut env, 7), 0x7ff4_0000_0000_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
}

// 整数→浮動小数点（w/q/uw/uq）。
#[test]
fn exec_fcnv_int_to_float() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_rm(&mut env, 0);
    // fcnv,w_f fr4,fr6: fr4L の int 7 → 7.0f。
    set_fpr(&mut env, 4, 0x0000_0007_dead_beef);
    step(&mut env, enc(Insn::FcnvWF, &[4, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x40e0_0000);
    // fcnv,w_d fr4,fr7: int -3 → -3.0d（符号つき）。
    set_fpr(&mut env, 4, 0xffff_fffd_0000_0000);
    step(&mut env, enc(Insn::FcnvWD, &[4, 7]));
    assert_eq!(fpr(&mut env, 7), 0xc008_0000_0000_0000);
    // fcnv,uw_d fr4,fr7: 0xffff_fffd を符号なしで 4294967293.0d。
    step(&mut env, enc(Insn::FcnvUwD, &[4, 7]));
    assert_eq!(fpr(&mut env, 7), 0x41ef_ffff_ffa0_0000);
    // fcnv,q_f fr5,fr6: i64 9 → 9.0f。
    set_fpr(&mut env, 5, 0x0000_0000_0000_0009);
    step(&mut env, enc(Insn::FcnvQF, &[5, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x4110_0000);
    // fcnv,uq_d fr5,fr7: u64::MAX → 2^64 = 0x43f0...（inexact）。
    set_fpr(&mut env, 5, 0xffff_ffff_ffff_ffff);
    step(&mut env, enc(Insn::FcnvUqD, &[5, 7]));
    assert_eq!(fpr(&mut env, 7), 0x43f0_0000_0000_0000);
    assert_eq!(fpsr_flags(&mut env), 0x01);
    // fcnv,q_d fr5,fr7: -1 → -1.0d（符号つき 64 ビット）。
    step(&mut env, enc(Insn::FcnvQD, &[5, 7]));
    assert_eq!(fpr(&mut env, 7), 0xbff0_0000_0000_0000);
    // fcnv,uw_f fr4,fr6: u32::MAX → 2^32（inexact）。
    set_fpr(&mut env, 4, 0xffff_ffff_0000_0000);
    step(&mut env, enc(Insn::FcnvUwF, &[4, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x4f80_0000);
    assert_eq!(fpsr_flags(&mut env), 0x01);
}

// 浮動小数点→整数（T 完語と符号なし形を含む）。
#[test]
fn exec_fcnv_float_to_int() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // fcnv,f_w fr4,fr6: 2.5f は RM で分岐。
    set_fpr(&mut env, 4, 0x4020_0000_0000_0000);
    for (rm, want) in [(0u64, 2u64), (1, 2), (2, 3), (3, 2)] {
        set_rm(&mut env, rm);
        step(&mut env, enc(Insn::FcnvFW, &[4, 6]));
        assert_eq!(fpr(&mut env, 6) >> 32, want, "rm={rm}");
        assert_eq!(fpsr_flags(&mut env), 0x01, "rm={rm}: inexact");
    }
    // -2.5f の T 完語（fcnv_t_f_w）は RM に依らず -2。
    set_fpr(&mut env, 4, 0xc020_0000_0000_0000);
    for rm in [0u64, 1, 2, 3] {
        set_rm(&mut env, rm);
        step(&mut env, enc(Insn::FcnvTFW, &[4, 6]));
        assert_eq!(fpr(&mut env, 6) >> 32, 0xffff_fffe, "rm={rm}");
        assert_eq!(fpsr_flags(&mut env), 0x01);
    }
    // fcnv,d_q fr5,fr7: -3.7d を T 完語で i64 -3。
    set_fpr(&mut env, 5, 0xc00d_9999_9999_999a);
    set_rm(&mut env, 0);
    step(&mut env, enc(Insn::FcnvTDQ, &[5, 7]));
    assert_eq!(fpr(&mut env, 7), 0xffff_ffff_ffff_fffd);
    assert_eq!(fpsr_flags(&mut env), 0x01);
    // fcnv,f_uw fr4,fr6: 3.5f → 符号なし 4。
    set_fpr(&mut env, 4, 0x4060_0000_0000_0000);
    step(&mut env, enc(Insn::FcnvFUw, &[4, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 4);
    // fcnv,d_uq fr5,fr7: 2.9d T 完語 → u64 2。
    set_fpr(&mut env, 5, 0x4007_3333_3333_3333);
    step(&mut env, enc(Insn::FcnvTDUq, &[5, 7]));
    assert_eq!(fpr(&mut env, 7), 2);
    // NaN→整数は invalid で「最大整数」を配達 + V フラグ。
    // Ref: SPEC-PARISC-20 Table 10-6。累積した inexact を
    // 先に掃いてから見る。
    set_fpr(&mut env, 0, 0);
    set_fpr(&mut env, 4, 0x7f80_0001_0000_0000); // PA 静止 NaN
    step(&mut env, enc(Insn::FcnvFW, &[4, 6]));
    assert_eq!(fpr(&mut env, 6) >> 32, 0x7fff_ffff);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    // ±∞ → int も invalid + V（値は飽和）。
    set_fpr(&mut env, 0, 0);
    set_fpr(&mut env, 4, 0x7f80_0000_0000_0000); // +inf
    step(&mut env, enc(Insn::FcnvFW, &[4, 6]));
    assert_eq!(fpsr_flags(&mut env), 0x10);
}

// FCMP: キュー比較の C/CQ 更新・的付け CA 書き込み・
// unordered と invalid の扱い。
#[test]
fn exec_fcmp_queue_and_target() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000); // fr4L = 1.0
    set_fpr(&mut env, 5, 0x4040_0000_0000_0000); // fr5L = 3.0
    // fcmp,f fr4,fr5,`<`=9（<、unordered で invalid）:
    // 1.0<3.0 なので C←1、CQ は右シフト。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 9]));
    assert_ne!(fpr(&mut env, 0) & sem::FPSR_C, 0);
    assert_eq!(fpsr_flags(&mut env), 0);
    // 直後の fcmp,d fr6,fr7 `=`=4: 2.0==2.0 → C=1、CQ{0} に
    // 前の C=1 が入る（u64 bit53）。
    set_fpr(&mut env, 6, 0x4000_0000_0000_0000);
    set_fpr(&mut env, 7, 0x4000_0000_0000_0000);
    step(&mut env, enc(Insn::FcmpD, &[6, 7, 0, 4]));
    let s = fpr(&mut env, 0);
    assert_ne!(s & sem::FPSR_C, 0);
    assert_ne!(s & (1 << 53), 0, "CQ{{0}} ← 前 C");
    assert_eq!(fpsr_flags(&mut env), 0);
    // 今度は 1.0<3.0 に `>`=17（invalid 要求あり、gt のみ）:
    // 結果 0 で C=0、CQ{0}←前 C=1。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 17]));
    let s = fpr(&mut env, 0);
    assert_eq!(s & sem::FPSR_C, 0);
    // unordered: qNaN 同士を `,<=`=13（lt|eq + invalid 要求）。
    // 結果は 0、V フラグが立つ。
    set_fpr(&mut env, 4, 0x7f80_0001_0000_0000); // PA 静止 NaN
    step(&mut env, enc(Insn::FcmpF, &[4, 4, 0, 13]));
    assert_eq!(fpr(&mut env, 0) & sem::FPSR_C, 0);
    assert_eq!(fpsr_flags(&mut env), 0x10);
    // `,?`=2（unordered のみ・invalid 要求なし）なら C=1、
    // V は立たない。
    set_fpr(&mut env, 0, 0);
    step(&mut env, enc(Insn::FcmpF, &[4, 4, 0, 2]));
    assert_ne!(fpr(&mut env, 0) & sem::FPSR_C, 0);
    assert_eq!(fpsr_flags(&mut env), 0);
    // `,!?`=28（ordered、invalid 要求なし）は unordered で
    // C=0・V なし。
    set_fpr(&mut env, 0, 0);
    step(&mut env, enc(Insn::FcmpF, &[4, 4, 0, 28]));
    assert_eq!(fpr(&mut env, 0) & sem::FPSR_C, 0);
    assert_eq!(fpsr_flags(&mut env), 0);
    // 的付け比較: y=1 → CA{0}（HP bit10=u64 bit53。CQ{0}
    // と同一物理ビット）に `>=`=21 の結果。通知 NaN 入力なら
    // V も立つ。
    set_fpr(&mut env, 0, 0);
    set_fpr(&mut env, 4, 0x7fc0_0000_0000_0000); // 通知 NaN
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 1, 21]));
    assert_eq!(fpsr_flags(&mut env), 0x10, "sNaN は常に invalid");
    // 普通の値での的付け: 3.0>=1.0 → CA{0}=1。
    set_fpr(&mut env, 0, 0);
    set_fpr(&mut env, 4, 0x4040_0000_0000_0000);
    set_fpr(&mut env, 5, 0x3f80_0000_0000_0000);
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 1, 21]));
    assert_ne!(fpr(&mut env, 0) & (1 << 53), 0, "CA{{0}}=1");
    assert_eq!(fpsr_flags(&mut env), 0);
}

// 的付け比較の CA 位置を fstd fr0 で外部観測する回帰検査。
// Figure 8-6 第 2 形式では CA{0..6} は CQ{0..6} と同一物理
// ビット（HP bits10-16 = u64 bits53-47）にある。
// Ref: SPEC-PARISC-20 §8-9 Figure 8-6.
#[test]
fn exec_fcmp_targeted_ca_observed_via_fstd() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    set_gpr(&mut env, 6, 0x2000);
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000); // fr4L = 1.0
    set_fpr(&mut env, 5, 0x4040_0000_0000_0000); // fr5L = 3.0
    let stored = |env: &mut BareEnv| -> u64 {
        step(env, enc(Insn::Fstd, &[6, 0, 2])); // fstd fr0,0(r6)
        let b = mem_bytes(env, 0x2000, 8);
        u64::from_be_bytes(b.try_into().unwrap())
    };
    // y=3 → CA{2}（u64 bit51）へ `<`=8（invalid 要求なし）の
    // 結果: 1.0<3.0 → CA{2}=1。CA{0..6} は CQ{0..6} と同じ
    // u64 bits53-47 に現れ、それ以外の status ビットは 0。
    set_fpr(&mut env, 0, 0);
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 3, 8]));
    let s = stored(&mut env);
    assert_eq!(s & sem::FPSR_CA, 1 << 51, "CA{{2}}=1 は u64 bit51");
    assert_eq!(
        s & (1 << 55),
        0,
        "旧実装位置（y=3 では u64 bit55=HP bit8）には書かない"
    );
    // y=7 → CA{6}（u64 bit47）へ `=`=4: 1.0==3.0 は偽で 0。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 7, 4]));
    let s = stored(&mut env);
    assert_eq!(s & sem::FPSR_CA, 1 << 51, "CA{{6}}=0、CA{{2}}=1 のまま");
    // fr4L=fr5L にして y=1 → CA{0}（u64 bit53）が立つ。
    set_fpr(&mut env, 5, 0x3f80_0000_0000_0000); // fr5L = 1.0
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 1, 4]));
    let s = stored(&mut env);
    assert_eq!(
        s & sem::FPSR_CA,
        (1 << 53) | (1 << 51),
        "CA{{0}}=1（u64 bit53）、CA{{2}}=1"
    );
}

// FTEST: キューテスト/的付けテストが PSW.N を立てる。
#[test]
fn exec_ftest_sets_psw_n() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // C=1 を作ってから簡易テスト（c=0、y=1）→ PSW.N=1。
    set_fpr(&mut env, 4, 0x3f80_0000_0000_0000);
    set_fpr(&mut env, 5, 0x3f80_0000_0000_0000);
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 4])); // `=` → C=1
    step(&mut env, enc(Insn::Ftest, &[1, 0]));
    assert_ne!(
        env.backend.get(sem::psw_ref()) & sem::PSW_N,
        0,
        "Simple Test で PSW.N"
    );
    // ACC（c=1）: C=0 && CQ{0..10}==0 のとき真。
    // 直前の C は 1 なので、まず C=0 の比較を入れて CQ を
    // 進める: `,false?`=0 は必ず 0 → C=0、CQ{0}=1 が残り
    // ACC は偽のはず。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 0]));
    step(&mut env, enc(Insn::Ftest, &[1, 1]));
    assert_eq!(env.backend.get(sem::psw_ref()) & sem::PSW_N, 0);
    // CQ を空にするため C=0 の比較を 12 回回してから ACC
    // （キューの古い C=1 が CQ{10} まで流れて排出される）。
    for _ in 0..12 {
        step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 0]));
    }
    step(&mut env, enc(Insn::Ftest, &[1, 1]));
    assert_ne!(env.backend.get(sem::psw_ref()) & sem::PSW_N, 0);
    // 的付けテスト: CA{0} に 1 を置く的付け比較（y=1）後、
    // y=0（xor(0+1,1)=0 で CA{0} を指す）の FTEST → N=1。
    // 直前の ACC テストで立った N はこの fcmp を nullify
    // するので、先に空ステップで消費しておく。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 0])); // nullify 消費
    set_fpr(&mut env, 0, 0);
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 1, 4])); // CA{0} ← (1.0==1.0)
    step(&mut env, enc(Insn::Ftest, &[0, 0]));
    assert_ne!(
        env.backend.get(sem::psw_ref()) & sem::PSW_N,
        0,
        "CA{{0}}=1 の的付けテスト"
    );
    // CA{2} が 0 なら対応する的付けテスト（y=(2+1)^1=2）は
    // N を立てない。ここでも立った N を空ステップで消費する。
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 0, 0])); // nullify 消費
    set_fpr(&mut env, 0, 0);
    step(&mut env, enc(Insn::FcmpF, &[4, 5, 1, 4])); // CA{0}=1 のみ
    step(&mut env, enc(Insn::Ftest, &[2, 0]));
    assert_eq!(env.backend.get(sem::psw_ref()) & sem::PSW_N, 0);
}

// FTEST の REJ（c=2）/REJ8（c=6）回帰検査。条件式の先頭項
// `C==1 && CQ{g}==1`（REJ は CQ{5}、REJ8 は CQ{3}）とペア項
// の OR を分けて見る。CQ{i} は u64 bit(53-i)。
// Ref: SPEC-PARISC-11 Table 6-14, SPEC-PARISC-20 Table 8-13.
#[test]
fn exec_ftest_rej_rej8() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    let psw_n = |env: &mut BareEnv| env.backend.get(sem::psw_ref()) & sem::PSW_N;
    // REJ: C=1 だけでは成立しない（CQ{5}=0・ペアなし）。
    set_fpr(&mut env, 0, sem::FPSR_C);
    step(&mut env, enc(Insn::Ftest, &[1, 2]));
    assert_eq!(psw_n(&mut env), 0, "C のみでは REJ は偽");
    // REJ: CQ{5}=1（u64 bit48）だけでも C=0 なら偽。
    set_fpr(&mut env, 0, 1 << 48);
    step(&mut env, enc(Insn::Ftest, &[1, 2]));
    assert_eq!(psw_n(&mut env), 0, "CQ{{5}} のみでは REJ は偽");
    // REJ: C=1 && CQ{5}=1 → 真（C 項のみ。CQ{6}=0 で全ペア偽）。
    set_fpr(&mut env, 0, sem::FPSR_C | (1 << 48));
    step(&mut env, enc(Insn::Ftest, &[1, 2]));
    assert_ne!(psw_n(&mut env), 0, "C && CQ{{5}} で REJ は真");
    step(&mut env, enc(Insn::FcmpF, &[0, 0, 0, 0])); // nullify 消費
    // REJ: C=0 でも CQ{0}&&CQ{6}（bit53+bit47）のペア項で真。
    set_fpr(&mut env, 0, (1 << 53) | (1 << 47));
    step(&mut env, enc(Insn::Ftest, &[1, 2]));
    assert_ne!(psw_n(&mut env), 0, "CQ{{0}}&&CQ{{6}} のペアで REJ は真");
    step(&mut env, enc(Insn::FcmpF, &[0, 0, 0, 0])); // nullify 消費
    // REJ: CQ{0}=1・CQ{5}=1 ではどのペアも不成立で偽。
    set_fpr(&mut env, 0, (1 << 53) | (1 << 48));
    step(&mut env, enc(Insn::Ftest, &[1, 2]));
    assert_eq!(psw_n(&mut env), 0, "ペア不成立なら REJ は偽");
    // REJ8: C=1 && CQ{3}=1（u64 bit50）→ 真（C 項のみ。
    // CQ{0}=0 なので全ペア偽）。
    set_fpr(&mut env, 0, sem::FPSR_C | (1 << 50));
    step(&mut env, enc(Insn::Ftest, &[1, 6]));
    assert_ne!(psw_n(&mut env), 0, "C && CQ{{3}} で REJ8 は真");
    step(&mut env, enc(Insn::FcmpF, &[0, 0, 0, 0])); // nullify 消費
    // REJ8: C=0 でも CQ{0}&&CQ{4}（bit53+bit49）のペアで真。
    set_fpr(&mut env, 0, (1 << 53) | (1 << 49));
    step(&mut env, enc(Insn::Ftest, &[1, 6]));
    assert_ne!(psw_n(&mut env), 0, "CQ{{0}}&&CQ{{4}} のペアで REJ8 は真");
    step(&mut env, enc(Insn::FcmpF, &[0, 0, 0, 0])); // nullify 消費
    // REJ8: C=1 && CQ{2}=1（bit51）のみ → CQ{3}=0 で C 項は偽、
    // CQ{2}&&CQ{6} も CQ{6}=0 で偽 → 全体偽。
    set_fpr(&mut env, 0, sem::FPSR_C | (1 << 51));
    step(&mut env, enc(Insn::Ftest, &[1, 6]));
    assert_eq!(psw_n(&mut env), 0, "CQ{{3}}=0 なら REJ8 は偽");
}

// 多重演算（fmpyadd/fmpysub: 分解型）と融合 fmpyfadd。
#[test]
fn exec_fmpy_multi_and_fused() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_rm(&mut env, 0);
    // fmpyadd,f: 5 ビット指定子は上位 16 レジスタの半分選択
    // （Table 8-17: spec 0→16L, 16→16R, 1→17L …）。
    // rm1=0(fr16L=2.0f)*rm2=1(fr17L=3.0f) → tm=2(fr18L)=6.0f。
    // ta=3(fr19L=10.0f)+ra=4(fr20L=4.0f) → ta=14.0f。
    set_fpr(&mut env, 16, 0x4000_0000_1234_5678);
    set_fpr(&mut env, 17, 0x4040_0000_0000_0000);
    set_fpr(&mut env, 18, 0xdead_beef_dead_beef);
    set_fpr(&mut env, 19, 0x4120_0000_0000_0000);
    set_fpr(&mut env, 20, 0x4080_0000_0000_0000);
    step(&mut env, enc(Insn::FmpyaddF, &[0, 1, 3, 4, 2]));
    assert_eq!(fpr(&mut env, 18) >> 32, 0x40c0_0000, "tm=6.0");
    assert_eq!(fpr(&mut env, 19) >> 32, 0x4160_0000, "ta=14.0");
    assert_eq!(fpsr_flags(&mut env), 0);
    // spec 16 は右半分（fr16R）を選ぶ: rm1=16 → fr16R。
    set_fpr(&mut env, 16, 0x0000_0000_4000_0000); // fr16R = 2.0f
    step(&mut env, enc(Insn::FmpyaddF, &[16, 1, 3, 4, 2]));
    assert_eq!(fpr(&mut env, 18) >> 32, 0x40c0_0000);
    // fmpysub,d: 5 ビット指定子は全レジスタ。
    // rm1=5(4.0d)*rm2=6(2.0d) → tm=7 = 8.0d。
    // ta=8(20.0d)-ra=9(5.0d) → ta = 15.0d。
    set_fpr(&mut env, 5, 0x4010_0000_0000_0000);
    set_fpr(&mut env, 6, 0x4000_0000_0000_0000);
    set_fpr(&mut env, 7, 0);
    set_fpr(&mut env, 8, 0x4034_0000_0000_0000);
    set_fpr(&mut env, 9, 0x4014_0000_0000_0000);
    step(&mut env, enc(Insn::FmpysubD, &[5, 6, 8, 9, 7]));
    assert_eq!(fpr(&mut env, 7), 0x4020_0000_0000_0000, "tm=8.0");
    assert_eq!(fpr(&mut env, 8), 0x402e_0000_0000_0000, "ta=15.0");
    // fmpyadd,d も独立 2 演算: 積と和が別々に丸められる。
    // ta は直前の fmpysub で 15.0d に更新済みで、ra=20.0d を
    // 足して 35.0d。
    set_fpr(&mut env, 9, 0x4034_0000_0000_0000); // ra=20.0d
    step(&mut env, enc(Insn::FmpyaddD, &[5, 6, 8, 9, 7]));
    assert_eq!(fpr(&mut env, 7), 0x4020_0000_0000_0000);
    assert_eq!(fpr(&mut env, 8), 0x4041_8000_0000_0000, "ta=35.0");
    // fmpyfadd,f: 全オペランド 6 ビット半レジスタ指定。
    // r64 の 0-31 が各レジスタの左半分、32-63 が右半分。
    // rm1=4(fr4L=2.0f)*rm2=36(fr4R=3.0f)+ra3=10(fr10L=4.0f)
    // → t=12(fr12L) = 10.0f。
    set_fpr(&mut env, 4, 0x4000_0000_4040_0000);
    set_fpr(&mut env, 10, 0x4080_0000_0000_0000);
    set_fpr(&mut env, 12, 0);
    step(&mut env, enc(Insn::FmpyfaddF, &[4, 36, 10, 0, 12]));
    assert_eq!(fpr(&mut env, 12) >> 32, 0x4120_0000);
    // fmpyfadd,d は融合: 中間積は無限精度。
    // (2^53+1)*1.0 - 2^53 は、積を先に丸めると 0 だが融合では
    // 正確に 1.0。Ref: SPEC-PARISC-20 §9-16。
    set_fpr(&mut env, 5, 0x4330_0000_0000_0001); // 2^53+1
    set_fpr(&mut env, 6, 0x3ff0_0000_0000_0000); // 1.0
    set_fpr(&mut env, 7, 0xc330_0000_0000_0000); // -2^53
    step(&mut env, enc(Insn::FmpyfaddD, &[5, 6, 7, 0, 8]));
    assert_eq!(fpr(&mut env, 8), 0x3ff0_0000_0000_0000, "1.0");
    assert_eq!(fpsr_flags(&mut env), 0);
    // fmpynfadd,d（neg=1）は積の符号を反転:
    // -(4.0*0.5)+1.0 = -1.0。
    set_fpr(&mut env, 5, 0x4010_0000_0000_0000); // 4.0
    set_fpr(&mut env, 6, 0x3fe0_0000_0000_0000); // 0.5
    set_fpr(&mut env, 7, 0x3ff0_0000_0000_0000); // 1.0
    step(&mut env, enc(Insn::FmpyfaddD, &[5, 6, 7, 1, 8]));
    assert_eq!(fpr(&mut env, 8), 0xbff0_0000_0000_0000, "-1.0");
    // invalid 列挙: 0×∞ → 既定 NaN + V（フラグ経路の近似）。
    set_fpr(&mut env, 5, 0x0000_0000_0000_0000); // +0.0
    set_fpr(&mut env, 6, 0x7ff0_0000_0000_0000); // +inf
    set_fpr(&mut env, 7, 0x3ff0_0000_0000_0000);
    step(&mut env, enc(Insn::FmpyfaddD, &[5, 6, 7, 0, 8]));
    assert_eq!(fpr(&mut env, 8), 0x7ff4_0000_0000_0000);
    assert_eq!(fpsr_flags(&mut env), 0x10);
}

// XMPYU: 半レジスタの 32 ビットを符号なし乗算し全レジスタへ。
#[test]
fn exec_xmpyu() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // fr4L=0xffff_ffff, fr5L=0xffff_ffff → 0xffff_fffe_0000_0001。
    set_fpr(&mut env, 4, 0xffff_ffff_1111_1111);
    set_fpr(&mut env, 5, 0xffff_ffff_2222_2222);
    step(&mut env, enc(Insn::Xmpyu, &[4, 5, 6]));
    assert_eq!(fpr(&mut env, 6), 0xffff_fffe_0000_0001);
    // 右半分も選べる: r64=36+... fr4R（r64=36）=0x1111_1111。
    step(&mut env, enc(Insn::Xmpyu, &[36, 5, 7]));
    assert_eq!(fpr(&mut env, 7), 0x1111_1110_eeee_eeef);
    // 例外フラグは立たない（固定小数点）。
    assert_eq!(fpsr_flags(&mut env), 0);
}
