// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 の整数演算（単一・二重・シフト）および EIS/FIS 命令補助である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_softfloat::decfp::VaxFF;
use polyisa_softfloat::{FP_DZ, FP_OF, FP_UF, Rm};

use crate::specifier::Width;
use crate::{Insn, psw};

use super::state::{fault, load_w, psw_flag_set, r_get, r_set, sign_mask, store_w, tv};

// ---- 整数演算 ----

/// 単一オペランド算術（com/inc/dec/neg/adc/sbc と byte 形）。
/// （結果, V, C）を返す。`None` はその条件コードを変えない
/// （inc/dec の C）。
// Ref: SPEC-PDP11-ARCH83（第5章 各命令の条件コード）.
pub(super) fn alu1(insn: Insn, v: u16, w: Width, c: bool) -> (u16, Option<bool>, Option<bool>) {
    let (sgn, m) = sign_mask(w);
    let v = v & m;
    match insn {
        // 1 の補数。V=0・C=1。
        Insn::Com | Insn::Comb => (!v & m, Some(false), Some(true)),
        // V=旧値が最大正（M.P.I.）。C 不変。
        Insn::Inc | Insn::Incb => (v.wrapping_add(1) & m, Some(v == sgn - 1), None),
        // V=旧値が最大負（M.N.I.）。C 不変。
        Insn::Dec | Insn::Decb => (v.wrapping_sub(1) & m, Some(v == sgn), None),
        // 2 の補数。V=結果が最大負。C=結果が非零。
        Insn::Neg | Insn::Negb => {
            let r = (!v).wrapping_add(1) & m;
            (r, Some(r == sgn), Some(r != 0))
        }
        // C を足す。V=旧値が最大正かつ C 入力。C=旧値が全 1 かつ C 入力。
        Insn::Adc | Insn::Adcb => (
            v.wrapping_add(u16::from(c)) & m,
            Some(v == sgn - 1 && c),
            Some(v == m && c),
        ),
        // C を引く。V=旧値が最大負 —— C 入力の有無を問わない
        // （ARCH83 第5章の規則。C=0 のとき dst−0 で算術的な溢れは
        // ないが、V は dst=M.N.I. で立つ）。C=旧値が 0 かつ C 入力（借り）。
        Insn::Sbc | Insn::Sbcb => (
            v.wrapping_sub(u16::from(c)) & m,
            Some(v == sgn),
            Some(v == 0 && c),
        ),
        _ => unreachable!("alu1 の対象外"),
    }
}

/// 二重オペランドの演算結果と条件コード。`s`・`d` はソース・
/// 宛先の読み出し値。V は常に定まり（bit/bic/bis は 0）、
/// C の `None` は C 不変（bit/bic/bis）。sub は dst−src、
/// cmp は src−dst の向きで溢れと借りを見る（cmp は dst を書かない）。
// Ref: SPEC-PDP11-ARCH83（第5章 各命令の条件コード）.
pub(super) fn alu2(insn: Insn, s: u16, d: u16, w: Width) -> (u16, bool, Option<bool>) {
    let (sgn, m) = sign_mask(w);
    let (s, d) = (s & m, d & m);
    match insn {
        // dst ← dst + src。V=同符号の被演算から異符号の結果へ。
        // C=最上位桁からの桁出し。
        Insn::Add => {
            let r = d.wrapping_add(s) & m;
            (
                r,
                (s ^ r) & (d ^ r) & sgn != 0,
                Some(u32::from(d) + u32::from(s) > u32::from(m)),
            )
        }
        // dst ← dst − src。V=被演算が異符号で結果が src の符号。
        // C=借り（dst + ~src + 1 < 2^幅 ⟺ dst < src）。
        Insn::Sub => {
            let r = d.wrapping_sub(s) & m;
            (r, (d ^ s) & (d ^ r) & sgn != 0, Some(d < s))
        }
        // src − dst を調べる（書き戻しなし）。V=被演算が異符号で
        // 結果が dst の符号。C=借り（src < dst）。
        Insn::Cmp | Insn::Cmpb => {
            let r = s.wrapping_sub(d) & m;
            (r, (s ^ d) & (s ^ r) & sgn != 0, Some(s < d))
        }
        // dst ← dst ∧ ~src。
        Insn::Bic | Insn::Bicb => (d & !s & m, false, None),
        // dst ← dst ∨ src。
        Insn::Bis | Insn::Bisb => (d | s, false, None),
        // src ∧ dst を調べる（書き戻しなし）。
        Insn::Bit | Insn::Bitb => (s & d, false, None),
        _ => unreachable!("alu2 の対象外"),
    }
}

/// 1 桁のシフト・回転。（結果, シフトアウトした桁 = 新しい C）を返す。
/// asr は右へ 1 桁シフトして符号桁を複写、asl は左へ 1 桁シフトして
/// 0 を挿入、ror/rol は C を桁列の一部に含む 17/9 桁の回転。
// Ref: SPEC-PDP11-ARCH83（第5章 各命令の条件コード）.
pub(super) fn shift1(insn: Insn, v: u16, w: Width, c: bool) -> (u16, bool) {
    let (sgn, m) = sign_mask(w);
    let v = v & m;
    match insn {
        Insn::Asr | Insn::Asrb => (v >> 1 | v & sgn, v & 1 != 0),
        Insn::Asl | Insn::Aslb => (v << 1 & m, v & sgn != 0),
        Insn::Ror | Insn::Rorb => (v >> 1 | if c { sgn } else { 0 }, v & 1 != 0),
        Insn::Rol | Insn::Rolb => (v << 1 & m | u16::from(c), v & sgn != 0),
        _ => unreachable!("shift1 の対象外"),
    }
}

// ---- EIS（PD9）----

/// ASH/ASHC のシフトカウント（src<5:0> を符号付き 6 ビットと
/// して読む、-32..+31。負=右・正=左）。
// Ref: SPEC-PDP11-ARCH83（第5章 ASH）.
pub(super) fn shift_cnt(sv: u16) -> i32 {
    let c = i32::from(sv & 0x3f);
    if c & 0x20 != 0 { c - 0x40 } else { c }
}

/// `bits` 幅の算術シフトを 1 桁ずつ行う。`cnt` は符号付きで
/// 負=右（符号複写）・正=左（0 挿入）。（結果, 最後にシフト
/// アウトした桁, シフト中に符号桁が初期値と違ったことがあるか）。
// Ref: SPEC-PDP11-ARCH83（第5章 ASH/ASHC）.
pub(super) fn ashift(v: u64, bits: u32, cnt: i32) -> (u64, bool, bool) {
    let mask = (1u64 << bits) - 1;
    let sign = 1u64 << (bits - 1);
    let mut v = v & mask;
    let sign0 = v & sign != 0;
    let mut cout = false;
    let mut schg = false;
    if cnt >= 0 {
        for _ in 0..cnt {
            cout = v & sign != 0;
            v = v << 1 & mask;
            schg |= (v & sign != 0) != sign0;
        }
    } else {
        for _ in 0..-cnt {
            cout = v & 1 != 0;
            v = v >> 1 | v & sign;
        }
    }
    (v, cout, schg)
}

// ---- FIS（PD9）----

/// FIS のオペランドフレームから F 形式 1 個を読む。メモリ配置は
/// 「+0 の語が符号・指数・仮数上位」（ARCH83 第3章 —— 浮動の
/// 「3412」語順）なので、2 語を 上位:下位 に並べると decfp の
/// 正準形（`bits()` の形）になる。
fn fis_f_get(b: &mut InterpBackend, a: u16) -> Result<VaxFF, InterpExit> {
    let hi = load_w(b, a)?;
    let lo = load_w(b, a.wrapping_add(2))?;
    Ok(VaxFF::from_bits(u128::from(hi) << 16 | u128::from(lo)))
}

/// FIS 命令本体。`n` はオペランドフレームを指すレジスタ:
/// (R)/(R+2) が B 引数、(R+4)/(R+6) が A 引数。結果は A 位置へ
/// 書き、成功なら R ← R+4（結果の上位語を指す）。
/// 例外（オーバーフロー・アンダーフロー・ゼロ除算）は条件コードを
/// 再解釈して vector 244 に fault —— 積む PC は命令先頭で、
/// R とオペランドは不変のまま再実行できる。例外時 CC:
/// overflow → V=1・Z=0、underflow → V=1・N=1・Z=0、
/// 0 除算 → V=1・N=1・C=1・Z=0。成功時は N=結果<0・Z=結果=0・
/// V=0・C=0。
// Ref: SPEC-PDP11-ARCH83（付録 C）.
// 指数 0 を零へ畳む選択・decfp VaxF の借用
pub(super) fn fis_exec(b: &mut InterpBackend, n: u8, insn: Insn) -> Result<(), InterpExit> {
    let r = r_get(b, n);
    let a = fis_f_get(b, r.wrapping_add(4))?;
    let bb = fis_f_get(b, r)?;
    // 指数部 0 のオペランドは符号・仮数を問わず 0（KE11-F の規則
    // —— decfp の予約オペランド（指数 0・符号 1）は FIS では零と
    // して読む決定的な選択。dirty zero は decfp が零として扱う）。
    let a = if a.is_reserved() { VaxFF::zero() } else { a };
    let bb = if bb.is_reserved() { VaxFF::zero() } else { bb };
    // FIS の丸めは「常に絶対値を増やす方向」（KE11-F —— ガード桁
    // が立っていれば仮数を丸め上げる `Rm::Rmm` と一致）。
    let (v, fl) = match insn {
        Insn::Fadd => a.add(bb, Rm::Rmm),
        Insn::Fsub => a.sub(bb, Rm::Rmm),
        Insn::Fmul => a.mul(bb, Rm::Rmm),
        Insn::Fdiv => a.div(bb, Rm::Rmm),
        _ => unreachable!("fis_exec の対象外"),
    };
    if fl & (FP_OF | FP_UF | FP_DZ) != 0 {
        // 例外 CC の再解釈。N=UF か 0 除算、C=0 除算のみ。
        let (nf, cf) = if fl & FP_DZ != 0 {
            (true, true)
        } else if fl & FP_UF != 0 {
            (true, false)
        } else {
            (false, false)
        };
        psw_flag_set(b, psw::V, true);
        psw_flag_set(b, psw::N, nf);
        psw_flag_set(b, psw::C, cf);
        psw_flag_set(b, psw::Z, false);
        return Err(fault(tv::FPP));
    }
    let bits = v.bits() as u32;
    store_w(b, r.wrapping_add(4), (bits >> 16) as u16)?;
    store_w(b, r.wrapping_add(6), bits as u16)?;
    r_set(b, n, r.wrapping_add(4));
    psw_flag_set(b, psw::N, v.is_neg());
    psw_flag_set(b, psw::Z, v.is_zero());
    psw_flag_set(b, psw::V, false);
    psw_flag_set(b, psw::C, false);
    Ok(())
}
