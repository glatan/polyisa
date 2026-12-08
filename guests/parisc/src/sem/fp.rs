// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の FPSR 制御と浮動小数点基本演算（class 0/3）である。

use polyisa_sem::{Backend, Cmp, F32, F64, W64};

use super::super::Insn;
use super::state::{Fpr, and_n, bval, fpr_get_w, fpr_set_w, k, or_n, shl_n, shr_n};

// ----------------------------------------------------------------
// FPSR（f[0] の上位 32 ビット）と FP 演算（class 0/3）
// ----------------------------------------------------------------

/// FPSR のフィールド位置（u64 `f[0]` 上のビット）。SPEC の
/// status word は FPR[0] の bits0..31（HP 記法）で、本モデルの
/// u64 では上位半分に置く。HP bit i は u64 bit (63-i) に対応する。
/// フィールド構成（HP → u64）:
///   flags V Z O U I : bits0..4  → 63..59
///   C               : bit5      → 58
///   reserved        : bits6..9  → 57..54
///   CQ{0..10}       : bits10..20→ 53..43
///   RM{0..1}        : bits21..22→ 42..41
///   reserved        : bits23..24→ 40..39
///   T               : bit25     → 38
///   D               : bit26     → 37
///   enables VZ OUI  : bits27..31→ 36..32
/// PA 2.0 の的付け比較では CA{0..6}（HP bits10..16 → u64
/// 53..47）を読み書きする。Figure 8-6 第 2 形式では CA が
/// CQ{0..6} と同一物理ビットに置かれる（C・CQ{7..10} は第 2
/// 形式では un）。キュー比較後は CA が、的付け比較後は
/// CQ/C が spec 上 undefined で、同一ビットを書くこの
/// 決定的エイリアスはその範囲内。
/// Ref: SPEC-PARISC-11 §6 Figure 6-6, SPEC-PARISC-20 §8 Figure 8-6.
pub const FPSR_FLAG_V: u64 = 1 << 63;
/// 0 除算フラグ。
pub const FPSR_FLAG_Z: u64 = 1 << 62;
/// オーバーフローフラグ。
pub const FPSR_FLAG_O: u64 = 1 << 61;
/// アンダーフローフラグ。
pub const FPSR_FLAG_U: u64 = 1 << 60;
/// 非正確フラグ。
pub const FPSR_FLAG_I: u64 = 1 << 59;
/// 例外フラグ 5 個のマスク。
pub const FPSR_FLAGS: u64 = 0xf800_0000_0000_0000;
/// 比較ビット（キュー FCMP の結果）。
pub const FPSR_C: u64 = 1 << 58;
/// 比較キュー（CQ{0} が bit53、CQ{10} が bit43）。
pub const FPSR_CQ: u64 = 0x003f_f800_0000_0000;
/// 比較配列（PA 2.0 的付け比較。CA{0} が bit53、CA{6} が
/// bit47。Figure 8-6 第 2 形式どおり CQ{0..6} と同一物理
/// ビット）。
pub const FPSR_CA: u64 = 0x003f_8000_0000_0000;
/// 丸めモード（0=最近接偶数、1=0 方向、2=+∞、3=-∞）。
pub const FPSR_RM: u64 = 0x0000_0600_0000_0000;
/// 遅延トラップ武装ビット。ロードは T=1 を立てられるが、
/// 「T=1 で次の FP 命令が完了強制トラップ」の起動はモデル化
/// しない（例外配送経路がない。倍長 fstd fr0 で T←0 だけは
/// SPEC-PARISC-11 §6-11 の T フィールド規定どおり行う）。
pub const FPSR_T: u64 = 1 << 38;
/// denormal を 0 扱いする高速モード。本モデルは「D ビットを
/// 持たない実装」として常に D=0 の意味論（フルの denormal
/// 処理）を採る。SPEC-PARISC-11 §6-11 が実装を任意とする。
pub const FPSR_D: u64 = 1 << 37;
/// 例外トラップイネーブル（bit36=V、35=Z、34=O、33=U、32=I）。
/// 例外の発生はフラグ集約のみで、enable が立っていても
/// 遅延トラップは起こさない（シグナル/トラップ経路がない
/// 設計判断）。
pub const FPSR_ENA: u64 = 0x0000_001f_0000_0000;

/// FPSR にビットを立てる（例外フラグは「never set to 0 as a
/// side effect」なので OR 集約のみ）。
pub(super) fn fpsr_or<B: Backend>(b: &mut B, bits: B::V<W64>) {
    let st = Fpr(0).state();
    let v = b.get(st);
    let nv = b.or(v, bits);
    b.set(st, nv);
}

/// Status.T ← 0。倍長の fr0 ストア（fstd/fstdx/fstd,ma 系）が
/// 完了後に行う遅延トラップ武装の解除。
// Ref: SPEC-PARISC-11 §6-11, SPEC-PARISC-20 §8-10.
pub(super) fn fpsr_t_clear<B: Backend>(b: &mut B) {
    let st = Fpr(0).state();
    let v = b.get(st);
    let nv = and_n(b, v, !FPSR_T);
    b.set(st, nv);
}

/// FPSR[RM]（0..3）。値は u64 定数として取り出す。
pub(super) fn fpsr_rm<B: Backend>(b: &mut B) -> B::V<W64> {
    let f0 = b.get(Fpr(0).state());
    let sh = shr_n(b, f0, 41);
    and_n(b, sh, 3)
}

/// PA-RISC の RM 値（0=最近接 1=0 方向 2=+∞ 3=-∞）を
/// softfloat/RISC-V の rm 値（`Rm` 列挙: Rdn=2, Rup=3）に
/// 写像する。
// Ref: SPEC-PARISC-11 §6-10 Table 6-5（PA の RM 配列は
// 2 と 3 が IEEE 754-2008 / RISC-V と入れ替わっている）。
pub(super) fn pa_to_sf_rm(m: u8) -> u8 {
    match m {
        1 => polyisa_softfloat::Rm::Rtz as u8,
        2 => polyisa_softfloat::Rm::Rup as u8,
        3 => polyisa_softfloat::Rm::Rdn as u8,
        _ => polyisa_softfloat::Rm::Rne as u8,
    }
}

/// softfloat の例外フラグ（RISC-V 配列）を FPSR フラグビット
/// に写像する。enable を問わずフラグへ集約するだけで、
/// トラップ配送はない。
pub(super) fn fpsr_flags_of(f: u8) -> u64 {
    let mut v = 0;
    if f & polyisa_softfloat::FP_NV != 0 {
        v |= FPSR_FLAG_V;
    }
    if f & polyisa_softfloat::FP_DZ != 0 {
        v |= FPSR_FLAG_Z;
    }
    if f & polyisa_softfloat::FP_OF != 0 {
        v |= FPSR_FLAG_O;
    }
    if f & polyisa_softfloat::FP_UF != 0 {
        v |= FPSR_FLAG_U;
    }
    if f & polyisa_softfloat::FP_NX != 0 {
        v |= FPSR_FLAG_I;
    }
    v
}

/// FP 演算対象の形式定数。単精度値は u64 の下位 32 ビットに
/// 正規化して扱う。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FpFmt {
    pub(super) ebits: u32,
    pub(super) mbits: u32,
}

/// 単精度（SGL/completer なし・`,w`）binary32。
pub(super) const FMT_SGL: FpFmt = FpFmt {
    ebits: 8,
    mbits: 23,
};
/// 倍精度（DBL/`,dw`）binary64。
pub(super) const FMT_DBL: FpFmt = FpFmt {
    ebits: 11,
    mbits: 52,
};

impl FpFmt {
    /// 指数部マスク。
    pub(super) fn exp_mask(self) -> u64 {
        ((1u64 << self.ebits) - 1) << self.mbits
    }

    /// 仮数部マスク。
    pub(super) fn frac_mask(self) -> u64 {
        (1u64 << self.mbits) - 1
    }

    /// 符号ビット。
    pub(super) fn sign_bit(self) -> u64 {
        1u64 << (self.ebits + self.mbits)
    }

    /// 指数バイアス。
    fn bias(self) -> u64 {
        (1u64 << (self.ebits - 1)) - 1
    }

    /// 非 NaN 入力で invalid 演算が起きたときの既定の静止 NaN
    /// （「quiet NaN with b2 set to 1 and rest of fraction = 0」。
    /// SPEC-PARISC-11 §6-23 "Default NaN"）。
    pub(super) fn default_nan(self) -> u64 {
        (((1u64 << self.ebits) - 1) << self.mbits) | (1u64 << (self.mbits - 2))
    }
}

/// NaN の分類結果。`nan`/`snan` は u64 の 0/1。`quieted` は
/// 通知 NaN を静止化したビット列（b1→0。残り仮数が全 0 の
/// 場合は b2→1。SPEC-PARISC-11 §6-23 "Quiet"）。
///
/// PA-RISC は IEEE 754-2008 と逆で、仮数最上位（b1）が 1 の
/// NaN が通知型、0 が静止型。コピー/符号操作はペイロードを
/// そのまま通すが、backend の算術演算は IEEE 754-2008 極性の
/// canonical NaN を返すので、NaN 入力がある経路は backend の
/// 結果を使わずここで自前選択する。
// Ref: SPEC-PARISC-11 §6 Table 6-4 / §6-23, SPEC-PARISC-20 §8.
// docs/architecture/arithmetic.md（PA-RISC の sNaN 極性反転）。
pub(super) struct FpNan<B: Backend> {
    pub(super) nan: B::V<W64>,
    pub(super) snan: B::V<W64>,
    pub(super) quieted: B::V<W64>,
}

pub(super) fn fp_nan<B: Backend>(b: &mut B, f: FpFmt, x: B::V<W64>) -> FpNan<B> {
    let zero = k(b, 0);
    let one = k(b, 1);
    let exp = and_n(b, x, f.exp_mask());
    let frac = and_n(b, x, f.frac_mask());
    let em = k(b, f.exp_mask());
    let e_ok = b.cmp(Cmp::Eq, exp, em);
    let f_nz = b.cmp(Cmp::Ne, frac, zero);
    let is_nan = b.select(f_nz, one, zero);
    let nan = b.select(e_ok, is_nan, zero);
    let nan_b = b.cmp(Cmp::Ne, nan, zero);
    let msb = and_n(b, frac, 1u64 << (f.mbits - 1));
    let msb_b = b.cmp(Cmp::Ne, msb, zero);
    let snan_v = b.select(msb_b, one, zero);
    let snan = b.select(nan_b, snan_v, zero);
    // quieted: b1→0。残り仮数（b2..）が全 0 なら b2 も立てる。
    let q = and_n(b, x, !(1u64 << (f.mbits - 1)));
    let low = and_n(b, frac, (1u64 << (f.mbits - 1)) - 1);
    let low_z = b.cmp(Cmp::Eq, low, zero);
    let q2 = or_n(b, q, 1u64 << (f.mbits - 2));
    let quieted = b.select(low_z, q2, q);
    FpNan { nan, snan, quieted }
}

/// 絶対値部（指数|仮数）が全 0、つまり ±0 かどうか（u64 の 0/1）。
pub(super) fn fp_iszero<B: Backend>(b: &mut B, f: FpFmt, x: B::V<W64>) -> B::V<W64> {
    let zero = k(b, 0);
    let mag = and_n(b, x, f.exp_mask() | f.frac_mask());
    let z = b.cmp(Cmp::Eq, mag, zero);
    bval(b, z)
}

/// ±∞（指数が全 1・仮数が 0）かどうか（u64 の 0/1）。
pub(super) fn fp_isinf<B: Backend>(b: &mut B, f: FpFmt, x: B::V<W64>) -> B::V<W64> {
    let zero = k(b, 0);
    let em = k(b, f.exp_mask());
    let exp = and_n(b, x, f.exp_mask());
    let frac = and_n(b, x, f.frac_mask());
    let e_ok = b.cmp(Cmp::Eq, exp, em);
    let f_z = b.cmp(Cmp::Eq, frac, zero);
    let ev = bval(b, e_ok);
    let fv = bval(b, f_z);
    b.and(ev, fv)
}

/// 符号ビット（u64 の 0/1）。
pub(super) fn fp_sign<B: Backend>(b: &mut B, f: FpFmt, x: B::V<W64>) -> B::V<W64> {
    let zero = k(b, 0);
    let s = and_n(b, x, f.sign_bit());
    let nz = b.cmp(Cmp::Ne, s, zero);
    bval(b, nz)
}

/// class 3 二項演算の invalid 条件（非 NaN 入力の場合のみ）を
/// オペランドのビット列から直接判定する。`fp_flags()` が
/// 定数 0 の IR 経路でも既定 NaN 置換と V フラグが効く近似。
/// interp では backend フラグと同値なので両方を OR する。
/// `subop` は fp3 と同じ番号（0=fadd 1=fsub 2=fmpy 3=fdiv）。
// Ref: SPEC-PARISC-11 §6-21/§6-22（Invalid operation:
// (−∞)+(+∞)、(+∞)−(+∞)、0×∞、0/0、∞/∞ 等）・§6-53..§6-56。
fn fp3_invalid<B: Backend>(
    b: &mut B,
    f: FpFmt,
    subop: u8,
    a: B::V<W64>,
    c: B::V<W64>,
) -> B::V<W64> {
    let one = k(b, 1);
    let a_inf = fp_isinf(b, f, a);
    let c_inf = fp_isinf(b, f, c);
    let both_inf = b.and(a_inf, c_inf);
    match subop {
        // add: 異符号の ±∞ 同士。sub: 同符号の ±∞ 同士。
        0 | 1 => {
            let a_sg = fp_sign(b, f, a);
            let c_sg = fp_sign(b, f, c);
            let sg_eq_b = b.cmp(Cmp::Eq, a_sg, c_sg);
            let sg_eq = bval(b, sg_eq_b);
            let cond = if subop == 0 { b.xor(sg_eq, one) } else { sg_eq };
            b.and(both_inf, cond)
        }
        // mpy: 0×∞（どちらかが ±0・どちらかが ±∞）。
        2 => {
            let a_z = fp_iszero(b, f, a);
            let c_z = fp_iszero(b, f, c);
            let p = b.and(a_z, c_inf);
            let q = b.and(a_inf, c_z);
            b.or(p, q)
        }
        // div: 0/0 または ∞/∞。
        _ => {
            let a_z = fp_iszero(b, f, a);
            let c_z = fp_iszero(b, f, c);
            let zz = b.and(a_z, c_z);
            b.or(zz, both_inf)
        }
    }
}

/// FP ソースの読み出し（単精度・正規化 32 ビット値）。
/// load/store 以外の命令で fr0L は +0.0 を供給する。その他の
/// f[0] 半分や例外レジスタ（1..3）は非ロード/ストア命令での
/// 参照が undefined で、決定的に生値を読む。
// Ref: SPEC-PARISC-11 §6-6 "Floating-Point Registers".
pub(super) fn fp_src_w<B: Backend>(b: &mut B, r64: u64) -> B::V<W64> {
    if r64 == 0 { k(b, 0) } else { fpr_get_w(b, r64) }
}

/// FP ソースの読み出し（倍精度・64 ビット値）。reg0 → +0.0。
pub(super) fn fp_src_d<B: Backend>(b: &mut B, r: u64) -> B::V<W64> {
    if r == 0 {
        k(b, 0)
    } else {
        b.get(Fpr(r as u8).state())
    }
}

/// FP 宛先の書き込み（単精度）。非 load/store 命令でレジスタ 0
/// のどちらの半分を指しても undefined なので、書き込みは破棄
/// する（フロー制御に影響しない決定的な扱い）。
pub(super) fn fp_dst_w<B: Backend>(b: &mut B, r64: u64, v: B::V<W64>) {
    if r64 & 31 != 0 {
        let v = and_n(b, v, 0xffff_ffff);
        fpr_set_w(b, r64, v);
    }
}

/// FP 宛先の書き込み（倍精度）。reg0 → 破棄。
pub(super) fn fp_dst_d<B: Backend>(b: &mut B, r: u64, v: B::V<W64>) {
    if r != 0 {
        b.set(Fpr(r as u8).state(), v);
    }
}

/// FRND（round to integral floating-point value）のビット演算
/// 本体。`x` は正規化ビット列（NaN でないことが前提）。
/// `m` は PA の RM 値。戻り値は (結果, inexact の 0/1)。
///
/// softfloat 層に round-to-integral 演算はないため、指数部で
/// 「落ちる桁」の範囲を決めて RM どおりに丸め入れる。指数が
/// 大きい値（±∞ を含む）は既に整数なのでそのまま返す。
// Ref: SPEC-PARISC-11 §6-52 FRND, SPEC-PARISC-20 §9 FRND.
fn fp_rnd<B: Backend>(b: &mut B, f: FpFmt, m: u8, x: B::V<W64>) -> (B::V<W64>, B::V<W64>) {
    let zero = k(b, 0);
    let one = k(b, 1);
    let mb = f.mbits as u64;
    let bias = f.bias();
    let sign = and_n(b, x, f.sign_bit());
    let neg = b.cmp(Cmp::Ne, sign, zero);
    let expf = and_n(b, x, f.exp_mask());
    let sef = shr_n(b, expf, mb);
    let frac = and_n(b, x, f.frac_mask());
    let frac_nz = b.cmp(Cmp::Ne, frac, zero);
    // |x| != 0（指数・仮数のどちらかが非 0）。
    let mag = and_n(b, x, f.exp_mask() | f.frac_mask());
    let mag_nz_b = b.cmp(Cmp::Ne, mag, zero);
    let mag_nz = b.select(mag_nz_b, one, zero);
    // ±1.0 のビット値（オペランドの符号を付ける）。
    let abs1 = k(b, bias << mb);
    let s_one = b.or(abs1, sign);
    // |x| >= 2^mb → 既に整数（Inf を含む）。そのまま返す。
    let lim = k(b, bias + mb);
    let ge_m = b.cmp(Cmp::GeU, sef, lim);
    // |x| < 1/2（sef < bias-1。denormal・±0 を含む）。
    let hm1 = k(b, bias - 1);
    let lt_half = b.cmp(Cmp::LtU, sef, hm1);
    // |x| ∈ [1/2, 1)（sef == bias-1）。
    let eq_half = b.cmp(Cmp::Eq, sef, hm1);
    // —— |x| < 1/2 のとき ±0 か ±1.0 への丸め ——
    // to_one: RNE/RTZ は 0。RUP は正・非ゼロ、RDN は負・非ゼロ。
    let lt_to_one = match m {
        2 => b.select(neg, zero, mag_nz),
        3 => b.select(neg, mag_nz, zero),
        _ => zero,
    };
    let lt_to_one_b = b.cmp(Cmp::Ne, lt_to_one, zero);
    let lt_res = b.select(lt_to_one_b, s_one, sign);
    // |x|∈[1/2,1): frac>0 なら |x|>1/2 で RNE→±1、RUP/RDN は
    // 符号側、RTZ→±0。frac==0（ちょうど 0.5）は RNE→±0(even)。
    let eq_to_one = match m {
        0 => b.select(frac_nz, one, zero),
        1 => zero,
        2 => b.select(neg, zero, one),
        _ => b.select(neg, one, zero),
    };
    let eq_to_one_b = b.cmp(Cmp::Ne, eq_to_one, zero);
    let eq_res = b.select(eq_to_one_b, s_one, sign);
    // —— 1 <= |x| < 2^mb: 仮数の下位 (mb-e) 桁を丸める ——
    // e = sef - bias ∈ [0, mb)。dropped = mb - e ∈ (0, mb]。
    let bias_v = k(b, bias);
    let e = b.sub(sef, bias_v);
    let mb_v = k(b, mb);
    let dropped = b.sub(mb_v, e);
    // dmask = (1<<dropped)-1。可変シフトで作る。
    let dmsb_1 = b.shl(one, dropped);
    let dmask = b.sub(dmsb_1, one);
    let drop = b.and(frac, dmask);
    let drop_nz = b.cmp(Cmp::Ne, drop, zero);
    // 丸め込み単位（落ちる桁の最上位 = ulp の半分）。
    let dm1 = b.sub(dropped, one);
    let dmsb = b.shl(one, dm1);
    // keep 部の最下位（偶数判定用）。|x|∈[1,2)（e=0）では落ちる
    // 桁が仮数全部を覆うので、隠れビットが整数部の LSB になる。
    // そのため隠れビット込みの仮数で keep LSB を取る。
    let sig = or_n(b, frac, 1u64 << mb);
    let kbit = b.shr_l(sig, dropped);
    let keep_odd = b.and(kbit, one);
    let gt_half = b.cmp(Cmp::GtU, drop, dmsb);
    let is_half = b.cmp(Cmp::Eq, drop, dmsb);
    let odd = b.cmp(Cmp::Ne, keep_odd, zero);
    // inc: RNE は >半、またはタイで奇数。RUP は正で残りあり、
    // RDN は負で残りあり、RTZ は増分なし。
    let inc = match m {
        0 => {
            let odd_v = b.select(odd, one, zero);
            let tie_odd = b.select(is_half, odd_v, zero);
            b.select(gt_half, one, tie_odd)
        }
        1 => zero,
        2 => {
            let dnz = b.select(drop_nz, one, zero);
            b.select(neg, zero, dnz)
        }
        _ => {
            let dnz = b.select(drop_nz, one, zero);
            b.select(neg, dnz, zero)
        }
    };
    // 落ちた桁を除いた値に inc<<dropped を足す。仮数があふれる
    // 場合は自然に指数部へキャリーする。
    let maxv = k(b, u64::MAX);
    let ndm = b.xor(dmask, maxv);
    let kept = b.and(x, ndm);
    let incd = b.shl(inc, dropped);
    let mid_res = b.add(kept, incd);
    let mid_inex = b.select(drop_nz, one, zero);
    // —— 4 区分の統合 ——
    // |x|<1/2: inexact は |x|!=0（±0 はそのまま戻るので正確）。
    let lo_sel = b.select(eq_half, eq_res, mid_res);
    let lo = b.select(lt_half, lt_res, lo_sel);
    let res = b.select(ge_m, x, lo);
    let lo_inex = b.select(eq_half, one, mid_inex);
    let inex_lo = b.select(lt_half, mag_nz, lo_inex);
    let inex = b.select(ge_m, zero, inex_lo);
    (res, inex)
}

/// class 0 の unary 演算。`subop` は SPEC の class0 副番号
/// （2=fcpy 3=fabs 4=fsqrt 5=frnd 6=fneg 7=fnegabs）。
/// `r64`/`t64` は 6 ビット半レジスタ番号（0C 形式の `_f` は
/// 5 ビット reg をそのまま渡せば左半分になる）。
// Ref: SPEC-PARISC-11 §6-49..§6-52, SPEC-PARISC-20 §9.
fn fp0<B: Backend>(b: &mut B, subop: u8, r64: u64, t64: u64, sgl: bool) -> Result<(), B::Exit> {
    let f = if sgl { FMT_SGL } else { FMT_DBL };
    let a = if sgl {
        fp_src_w(b, r64)
    } else {
        fp_src_d(b, r64)
    };
    match subop {
        // FCPY/FABS/FNEG/FNEGABS は非算術で NaN のペイロード
        // をそのまま通し、IEEE 例外を一切起こさない。
        // Ref: SPEC-PARISC-11 §6-49/§6-50, SPEC-PARISC-20 §9
        // （FNEG/FNEGABS は PA 2.0 での追加）。
        2 | 3 | 6 | 7 => {
            let v = match subop {
                2 => a,
                3 => and_n(b, a, !f.sign_bit()),
                6 => {
                    let s = k(b, f.sign_bit());
                    b.xor(a, s)
                }
                _ => or_n(b, a, f.sign_bit()),
            };
            if sgl {
                fp_dst_w(b, t64, v);
            } else {
                fp_dst_d(b, t64, v);
            }
            Ok(())
        }
        // FSQRT/FRND は算術。NaN 入力は自前選択（b1=1 が
        // 通知型の PA 極性に合わせる）。それ以外は backend /
        // fp_rnd の結果を RM で分岐して使う。
        _ => {
            let an = fp_nan(b, f, a);
            let zero = k(b, 0);
            let anan_b = b.cmp(Cmp::Ne, an.nan, zero);
            let asnan_b = b.cmp(Cmp::Ne, an.snan, zero);
            // NaN 入力: sNaN → 静止化した a、qNaN → a。
            let nan_sel = b.select(asnan_b, an.quieted, a);
            let vflag = k(b, FPSR_FLAG_V);
            let nan_flag = b.select(asnan_b, vflag, zero);
            // FSQRT の非 NaN 入力 invalid（負の有限値・−∞）を
            // オペランドのビット列から判定する。backend の
            // fp_flags() と OR するので interp の結果は変わら
            // ず、fp_flags()=0 の IR 経路でも既定 NaN 置換と
            // V フラグが効く近似になる。
            let inv0 = if subop == 4 {
                let sgn = fp_sign(b, f, a);
                let mag = and_n(b, a, f.exp_mask() | f.frac_mask());
                let nz = b.cmp(Cmp::Ne, mag, zero);
                let nzv = bval(b, nz);
                let pre = b.and(sgn, nzv);
                let one_v = k(b, 1);
                let nq = b.xor(an.nan, one_v);
                b.and(pre, nq)
            } else {
                zero
            };
            let rm = fpsr_rm(b);
            for m in 0u8..4 {
                let mv = k(b, u64::from(m));
                let eq = b.cmp(Cmp::Eq, rm, mv);
                b.if_then(eq, |b| {
                    let (res0, flags): (B::V<W64>, B::V<W64>) = if subop == 4 {
                        // FSQRT
                        let sf = pa_to_sf_rm(m);
                        let r: B::V<W64> = if sgl {
                            let af: B::V<F32> = b.trunc(a);
                            let rr = b.fsqrt_r::<F32>(af, sf);
                            b.zext::<F32, W64>(rr)
                        } else {
                            let af: B::V<F64> = b.trunc(a);
                            let rr = b.fsqrt_r::<F64>(af, sf);
                            b.trunc::<F64, W64>(rr)
                        };
                        let fl = b.fp_flags();
                        // invalid（負値/−∞）は既定 NaN に差し
                        // 替え、V を立てる。検出は backend フラ
                        // グとビット判定の OR（IR 近似は
                        // fp3_invalid と同じ。GAP-0057）。
                        let inv = or_n(b, inv0, (fl & polyisa_softfloat::FP_NV != 0) as u64);
                        let ib = b.cmp(Cmp::Ne, inv, zero);
                        let dn = k(b, f.default_nan());
                        let r = b.select(ib, dn, r);
                        let bf = k(b, fpsr_flags_of(fl));
                        let vf = shl_n(b, inv, 63);
                        (r, b.or(bf, vf))
                    } else {
                        // FRND。backend 演算は通さず整数ビットで
                        // 丸める。inexact をフラグに写像。
                        let (r, inex) = fp_rnd(b, f, m, a);
                        (r, shl_n(b, inex, 59))
                    };
                    let res = b.select(anan_b, nan_sel, res0);
                    if sgl {
                        fp_dst_w(b, t64, res);
                    } else {
                        fp_dst_d(b, t64, res);
                    }
                    let flags = b.select(anan_b, nan_flag, flags);
                    fpsr_or(b, flags);
                    Ok(())
                })?;
            }
            Ok(())
        }
    }
}

/// fp3/fmpyadd 系で共用する事前計算。RM ループの外で作る
/// NaN 選択・フラグ・invalid 判定。
pub(super) struct Fp3Pre<B: Backend> {
    any_nan_b: B::B,
    nan_sel: B::V<W64>,
    nan_flags: B::V<W64>,
    inv0: B::V<W64>,
}

/// class 3 二項演算（fadd/fsub/fmpy/fdiv）の事前計算。
/// `subop` は 0=fadd 1=fsub 2=fmpy 3=fdiv。
pub(super) fn fp3_pre<B: Backend>(
    b: &mut B,
    f: FpFmt,
    subop: u8,
    a: B::V<W64>,
    c: B::V<W64>,
) -> Fp3Pre<B> {
    let an = fp_nan(b, f, a);
    let cn = fp_nan(b, f, c);
    let zero = k(b, 0);
    let one = k(b, 1);
    let anan_b = b.cmp(Cmp::Ne, an.nan, zero);
    let bnan_b = b.cmp(Cmp::Ne, cn.nan, zero);
    let asnan_b = b.cmp(Cmp::Ne, an.snan, zero);
    let bsnan_b = b.cmp(Cmp::Ne, cn.snan, zero);
    let bn_v = b.select(bnan_b, one, zero);
    let any_nan = b.select(anan_b, one, bn_v);
    let bs_v = b.select(bsnan_b, one, zero);
    let any_snan = b.select(asnan_b, one, bs_v);
    let any_nan_b = b.cmp(Cmp::Ne, any_nan, zero);
    let any_snan_b = b.cmp(Cmp::Ne, any_snan, zero);
    // NaN 選択: a が sNaN → 静止化した a。b が sNaN → 静止化
    // した b。a が qNaN → a。それ以外（b が qNaN）→ b。
    // Ref: SPEC-PARISC-11 §6-23 "NaN Operations".
    let aq_sel = b.select(anan_b, a, c);
    let bq_sel = b.select(bsnan_b, cn.quieted, aq_sel);
    let nan_sel = b.select(asnan_b, an.quieted, bq_sel);
    let vflag = k(b, FPSR_FLAG_V);
    let nan_flags = b.select(any_snan_b, vflag, zero);
    // 非 NaN 入力の invalid（∞−∞、0×∞、0/0、∞/∞）を
    // オペランドのビット判定で持つ。backend フラグと OR
    // するので interp は変わらず、fp_flags()=0 の IR
    // 経路でも既定 NaN 置換と V フラグが効く（GAP-0057
    // の近似。NaN 入力では isinf/iszero が共に 0 なので
    // この値は必ず 0 になる）。
    let inv0 = fp3_invalid(b, f, subop, a, c);
    Fp3Pre {
        any_nan_b,
        nan_sel,
        nan_flags,
        inv0,
    }
}

/// class 3 二項演算の 1 回の評価（RM ループ内で m 固定）。
/// 戻り値は (結果, FPSR フラグビット)。
pub(super) fn fp3_eval<B: Backend>(
    b: &mut B,
    f: FpFmt,
    subop: u8,
    m: u8,
    a: B::V<W64>,
    c: B::V<W64>,
    pre: &Fp3Pre<B>,
) -> (B::V<W64>, B::V<W64>) {
    let zero = k(b, 0);
    let sf = pa_to_sf_rm(m);
    let res0: B::V<W64> = if f == FMT_SGL {
        let af: B::V<F32> = b.trunc(a);
        let cf: B::V<F32> = b.trunc(c);
        let r: B::V<F32> = match subop {
            0 => b.fadd_r::<F32>(af, cf, sf),
            1 => b.fsub_r::<F32>(af, cf, sf),
            2 => b.fmul_r::<F32>(af, cf, sf),
            _ => b.fdiv_r::<F32>(af, cf, sf),
        };
        b.zext::<F32, W64>(r)
    } else {
        let af: B::V<F64> = b.trunc(a);
        let cf: B::V<F64> = b.trunc(c);
        let r: B::V<F64> = match subop {
            0 => b.fadd_r::<F64>(af, cf, sf),
            1 => b.fsub_r::<F64>(af, cf, sf),
            2 => b.fmul_r::<F64>(af, cf, sf),
            _ => b.fdiv_r::<F64>(af, cf, sf),
        };
        b.trunc::<F64, W64>(r)
    };
    let fl = b.fp_flags();
    // invalid は既定 NaN に差し替え V を立てる。
    // backend フラグとビット判定の OR で検出
    // （IR でもビット判定側が効く。GAP-0057）。
    let inv = or_n(b, pre.inv0, (fl & polyisa_softfloat::FP_NV != 0) as u64);
    let ib = b.cmp(Cmp::Ne, inv, zero);
    let dn = k(b, f.default_nan());
    let res0 = b.select(ib, dn, res0);
    let res = b.select(pre.any_nan_b, pre.nan_sel, res0);
    let bf = k(b, fpsr_flags_of(fl));
    let vf = shl_n(b, inv, 63);
    let be_flags = b.or(bf, vf);
    let flags = b.select(pre.any_nan_b, pre.nan_flags, be_flags);
    (res, flags)
}

/// class 3 の算術（fadd/fsub/fmpy/fdiv）。`subop` は
/// 0=fadd 1=fsub 2=fmpy 3=fdiv。`ra/rb/rt` はレジスタ番号
/// （sgl では半レジスタ r64、dbl では 5 ビット reg）。
// Ref: SPEC-PARISC-11 §6-53..§6-56, SPEC-PARISC-20 §9.
fn fp3<B: Backend>(
    b: &mut B,
    subop: u8,
    ra: u64,
    rb: u64,
    rt: u64,
    sgl: bool,
) -> Result<(), B::Exit> {
    let f = if sgl { FMT_SGL } else { FMT_DBL };
    let (a, c) = if sgl {
        (fp_src_w(b, ra), fp_src_w(b, rb))
    } else {
        (fp_src_d(b, ra), fp_src_d(b, rb))
    };
    let pre = fp3_pre(b, f, subop, a, c);
    let rm = fpsr_rm(b);
    for m in 0u8..4 {
        let mv = k(b, u64::from(m));
        let eq = b.cmp(Cmp::Eq, rm, mv);
        b.if_then(eq, |b| {
            let (res, flags) = fp3_eval(b, f, subop, m, a, c, &pre);
            if sgl {
                fp_dst_w(b, rt, res);
            } else {
                fp_dst_d(b, rt, res);
            }
            fpsr_or(b, flags);
            Ok(())
        })?;
    }
    Ok(())
}

/// FP class 0（1 ソース）・class 3（2 ソース）・FID の実行。
pub(super) fn exec_fp_arith<B: Backend>(b: &mut B, insn: Insn, ops: &[u64]) -> Result<(), B::Exit> {
    match insn {
        // ---- FP class 0（1 ソース）・class 3（2 ソース）----
        // `_f`/`_d` は 0C 形式の 5 ビットレジスタ（`_f` は左半分
        // を読む単精度）。`_fw` は 0E 形式の 6 ビット半レジスタ
        // 番号、`_dw` は 0E 形式の 5 ビット全レジスタ。`fp0`/
        // `fp3` が fr0 特別扱い・RM 分岐・NaN 極性・フラグ集約を
        // まとめて行う。
        // Ref: SPEC-PARISC-11 §6 Table 6-6/6-9, SPEC-PARISC-20 §8.
        Insn::FidF => {
            // COPR,0,0。FP コプロセッサの識別情報を status に
            // 書く。model/revision は「ソフトウェア実装」の慣例に
            // 従い model=0・revision=4（大きいほど新しい）。その他
            // の status ビットは undefined で、モデルは 0 に置く。
            // 下位半分（例外レジスタ 1）は保持する。
            // Ref: SPEC-PARISC-11 §6-63 FID, SPEC-PARISC-20 §9 FID.
            let f0 = b.get(Fpr(0).state());
            let lo = and_n(b, f0, 0xffff_ffff);
            let v = or_n(b, lo, 4u64 << 43);
            b.set(Fpr(0).state(), v);
        }
        Insn::FcpyF | Insn::FcpyFw => fp0(b, 2, ops[0], ops[1], true)?,
        Insn::FabsF | Insn::FabsFw => fp0(b, 3, ops[0], ops[1], true)?,
        Insn::FsqrtF | Insn::FsqrtFw => fp0(b, 4, ops[0], ops[1], true)?,
        Insn::FrndF | Insn::FrndFw => fp0(b, 5, ops[0], ops[1], true)?,
        Insn::FnegF | Insn::FnegFw => fp0(b, 6, ops[0], ops[1], true)?,
        Insn::FnegabsF | Insn::FnegabsFw => fp0(b, 7, ops[0], ops[1], true)?,
        Insn::FcpyD | Insn::FcpyDw => fp0(b, 2, ops[0], ops[1], false)?,
        Insn::FabsD | Insn::FabsDw => fp0(b, 3, ops[0], ops[1], false)?,
        Insn::FsqrtD | Insn::FsqrtDw => fp0(b, 4, ops[0], ops[1], false)?,
        Insn::FrndD | Insn::FrndDw => fp0(b, 5, ops[0], ops[1], false)?,
        Insn::FnegD | Insn::FnegDw => fp0(b, 6, ops[0], ops[1], false)?,
        Insn::FnegabsD | Insn::FnegabsDw => fp0(b, 7, ops[0], ops[1], false)?,
        Insn::FaddF | Insn::FaddFw => fp3(b, 0, ops[0], ops[1], ops[2], true)?,
        Insn::FsubF | Insn::FsubFw => fp3(b, 1, ops[0], ops[1], ops[2], true)?,
        Insn::FmpyF | Insn::FmpyFw => fp3(b, 2, ops[0], ops[1], ops[2], true)?,
        Insn::FdivF | Insn::FdivFw => fp3(b, 3, ops[0], ops[1], ops[2], true)?,
        Insn::FaddD | Insn::FaddDw => fp3(b, 0, ops[0], ops[1], ops[2], false)?,
        Insn::FsubD | Insn::FsubDw => fp3(b, 1, ops[0], ops[1], ops[2], false)?,
        Insn::FmpyD | Insn::FmpyDw => fp3(b, 2, ops[0], ops[1], ops[2], false)?,
        Insn::FdivD | Insn::FdivDw => fp3(b, 3, ops[0], ops[1], ops[2], false)?,
        _ => unreachable!(),
    }
    Ok(())
}
