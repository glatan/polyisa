// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の状態レジスタ参照・即値復元・基本演算ヘルパである。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, ExceptionKind, GuestException, StateRef, W64};

use super::super::CpuState;

/// 汎用レジスタ参照。r0 は読み出しで常に 0、書き込みは破棄される。
// Ref: SPEC-PARISC-11 §2.2（r0 はソースで 0 を供給する。
// 実機でも書き込みは格納されるが、参照は常に 0 を返す契約に揃える）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gr(pub u8);

impl Gr {
    /// 状態の位置。
    #[must_use]
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gr) + (self.0 as usize) * 8)
    }

    /// 読み出し。r0 はハード的に 0 を返す。
    pub fn get<B: Backend>(self, b: &mut B) -> B::V<W64> {
        if self.0 == 0 {
            b.konst::<W64>(0)
        } else {
            b.get(self.state())
        }
    }

    /// 書き込み。r0 への書き込みは捨てる。
    pub fn set<B: Backend>(self, b: &mut B, v: B::V<W64>) {
        if self.0 != 0 {
            b.set(self.state(), v);
        }
    }
}

/// FP レジスタ参照。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fpr(pub u8);

impl Fpr {
    /// 状態の位置。
    #[must_use]
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, f) + (self.0 as usize) * 8)
    }
}

/// 制御レジスタ参照。cr11 = SAR、cr26/cr27 はユーザから読める。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cr(pub u8);

impl Cr {
    /// 状態の位置。
    #[must_use]
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, cr) + (self.0 as usize) * 8)
    }

    /// 読み出し。
    pub fn get<B: Backend>(self, b: &mut B) -> B::V<W64> {
        b.get(self.state())
    }

    /// 書き込み。
    pub fn set<B: Backend>(self, b: &mut B, v: B::V<W64>) {
        b.set(self.state(), v);
    }
}

/// 空間レジスタ参照。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sr(pub u8);

impl Sr {
    /// 状態の位置。
    #[must_use]
    pub fn state(self) -> StateRef<W64> {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, sr) + (self.0 as usize) * 8)
    }

    /// 読み出し。
    pub fn get<B: Backend>(self, b: &mut B) -> B::V<W64> {
        b.get(self.state())
    }

    /// 書き込み。
    pub fn set<B: Backend>(self, b: &mut B, v: B::V<W64>) {
        b.set(self.state(), v);
    }
}

/// FPR の 32 ビット半分の読み出し。`r64` は L/R 選択付きの
/// 6 ビット番号（bit5=0 → 左半分＝64 ビットレジスタの上位
/// 32 ビット、bit5=1 → 右半分＝下位 32 ビット）。
/// Ref: SPEC-PARISC-20 §8（Table 8-1。frnL/frnR の命名規則）.
///
/// FLDW/FSTW では 0R・1L/1R・2L/2R・3L/3R（r64 ∈
/// {1,2,3,32,33,34,35}）の指定が未定義操作（undefined op）
/// だが、本モデルは半レジスタへの決定的なアクセスとして
/// 評価する。また fr0L へのロードが起こす「先行 FP 命令の
/// 完了強制」は FP パイプラインをモデル化していないため
/// 恒等的に不要（Status レジスタの T ビットを立てる値の
/// ロードも未定義だが検査しない）。
pub(super) fn fpr_get_w<B: Backend>(b: &mut B, r64: u64) -> B::V<W64> {
    let d = b.get(Fpr((r64 & 31) as u8).state());
    if r64 & 32 != 0 {
        and_n(b, d, 0xffff_ffff)
    } else {
        shr_n(b, d, 32)
    }
}

/// FPR の 32 ビット半分への書き込み（`fpr_get_w` と同じ規則）。
pub(super) fn fpr_set_w<B: Backend>(b: &mut B, r64: u64, v: B::V<W64>) {
    let st = Fpr((r64 & 31) as u8).state();
    let old = b.get(st);
    let new = if r64 & 32 != 0 {
        let hi = and_n(b, old, 0xffff_ffff_0000_0000);
        let lo = and_n(b, v, 0xffff_ffff);
        b.or(hi, lo)
    } else {
        let lo = and_n(b, old, 0xffff_ffff);
        let hi = shl_n(b, v, 32);
        b.or(hi, lo)
    };
    b.set(st, new);
}

/// PSW の位置。ユーザモードに必要なビットのみを管理する独自
/// レイアウト（ssm/rsm の HW 番号とは別。N=bit5, B=bit3,
/// V=bit6, W=bit11）。桁キャリ列 PSW[C/B] は別途 `cb` 状態に
/// 持ち、`add,c`/`sub,b`/`ds` が参照する。
// Ref: SPEC-PARISC-11 §3 (PSW).
pub const PSW_B: u64 = 0x0000_0008;
pub const PSW_N: u64 = 0x0000_0020;
/// DS（非回復除算の 1 ステップ）が更新する除算訂正ビット。
/// 内部レイアウトでは psw bit6 に置く。
/// Ref: SPEC-PARISC-11 §3 (PSW), SPEC-PARISC-20 §7-5.
pub const PSW_V: u64 = 0x0000_0040;
pub const PSW_W: u64 = 0x0000_0800;

/// PSW の位置。
#[must_use]
pub fn psw_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, psw))
}

/// PSW[C/B] 桁キャリベクトル（`CpuState::cb`）の位置。
/// bit 4j は桁 j のキャリアウト（HP 記法の C/B{15-j}）。
#[must_use]
pub fn cb_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, cb))
}

/// IAOQ front（現在実行中の命令番地）の位置。
#[must_use]
pub fn iaoq_f_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, iaoq_f))
}

/// IAOQ back（次の命令番地）の位置。
#[must_use]
pub fn iaoq_b_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, iaoq_b))
}

/// IASQ front/back の位置（ユーザモードでは参照されないが配置の
/// ため公開する）。
#[must_use]
pub fn iasq_f_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, iasq_f))
}

/// IASQ back の位置。
#[must_use]
pub fn iasq_b_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, iasq_b))
}

/// Trap コード。`/run_parisc` の `handle_trap` に渡る内部番号。
/// ゲートウェイ分岐（0x100 等）はアドレスそのものを code
/// として渡す（`run_parisc` 側）。
pub const TRAP_COND: u64 = 1;
/// `,tsv` の符号付きオーバーフロー。
pub const TRAP_OVERFLOW: u64 = 2;
/// ユーザから触れない特権レジスタ・命令（EXCP_PRIV_REG/OPR 相当）。
pub const TRAP_PRIV: u64 = 3;
/// 不正命令（delay slot 内の gate など）。
pub const TRAP_ILL: u64 = 4;

/// メモリアクセスの属性。PA-RISC はビッグエンディアン。
pub(super) const DATA_READ: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};

pub(super) const DATA_WRITE: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataWrite,
};

/// LDCW 系の不可分アクセス（SPEC-PARISC-11 §LDCW：ロードと
/// クリアは不可分）。バックエンドは AtomicRw のロード・ストア
/// 対を不可分として扱う。
pub(super) const ATOMIC_RW: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::AtomicRw,
};

// ----------------------------------------------------------------
// 即値・変位の復元。生成デコーダは生のフィールドを渡すので、
// SPEC-PARISC-11 §5.2（アセンブリ関数）の並べ直しをここで行う。
// Ref: SPEC-PARISC-11 §5.2, SPEC-PARISC-20 付録E.
// ----------------------------------------------------------------

/// `ldil`/`addil` の 21 ビット即値（`%assemble_21`＋`expand_shl11`）。
/// レイアウト: bit0=符号, bits1-11→im[20:9], bits14-15→im[8:7],
/// bits16-20→im[6:2], bits12-13→im[1:0]。全体を <<11。
pub(super) fn assemble_21(v: u64) -> u64 {
    let mut i = ((-((v & 1) as i64)) as u64) << 20;
    i |= ((v >> 1) & 0x7ff) << 9;
    i |= ((v >> 14) & 0x3) << 7;
    i |= ((v >> 16) & 0x1f) << 2;
    i |= (v >> 12) & 0x3;
    let i = ((i << 11) & 0xffff_ffff) as i32;
    i as u64
}

/// `%expand_16`（14 ビット符号付き変位。bit0=符号、bits1-13=大きさ。
/// bits14-15 は sp 桁。PSW.W=0 の hppa32 では s 桁は無視）。
/// `-(s) << 13` で bit13 から上が符号で埋まるので、そのまま
/// 返せば 64 ビット符号拡張済みの値になる。
pub(super) fn expand_16(v: u64) -> u64 {
    ((-((v & 1) as i64)) as u64) << 13 | ((v >> 1) & 0x1fff)
}

/// `%im5_16`/`%im5_0`：符号がフィールド bit0 の 5 ビット即値。
pub(super) fn im5(v: u64) -> u64 {
    ((-((v & 1) as i64)) as u64) << 4 | ((v >> 1) & 0xf)
}

/// `%lowsign_11`（addi/subi の 11 ビット即値。bit0=符号）。
pub(super) fn lowsign_11(v: u64) -> u64 {
    ((-((v & 1) as i64)) as u64) << 10 | ((v >> 1) & 0x3ff)
}

/// 分岐変位 12 ビット（`%assemble_12`）。ops の packed 値は
/// bit0=符号、bit1=w（insn bit2）、bits2-11=w1（insn bits3-12）。
pub(super) fn disp12(packed: u64) -> u64 {
    let mut i = ((packed >> 1) & 1) << 10 | ((packed >> 2) & 0x3ff);
    if packed & 1 != 0 {
        i |= !0u64 << 11;
    }
    i.wrapping_shl(2)
}

/// 分岐変位 17 ビット（`%assemble_17`）。`w5` は ops の別桁
/// （insn bits16-20）。packed は disp12 と同じ並び。
pub(super) fn disp17(w5: u64, packed: u64) -> u64 {
    let mut i = (w5 & 0x1f) << 11 | ((packed >> 1) & 1) << 10 | ((packed >> 2) & 0x3ff);
    if packed & 1 != 0 {
        i |= !0u64 << 16;
    }
    i.wrapping_shl(2)
}

/// `bl.long` の 22 ビット変位（`%assemble_22`）。`w10` は ops[0]
/// （insn bits16-25）。
pub(super) fn disp22(w10: u64, packed: u64) -> u64 {
    let mut i = (w10 & 0x3ff) << 11 | ((packed >> 1) & 1) << 10 | ((packed >> 2) & 0x3ff);
    if packed & 1 != 0 {
        i |= !0u64 << 21;
    }
    i.wrapping_shl(2)
}

/// ldwm2/stwm2（Format 2、opcode 0x17/0x1f）の変位
/// （`assemble_16a`）。`im11a` は語の bits13-3、bit0 が符号で、
/// 結果は `符号 ++ im11a << 2` の 16 ビット符号付き。
/// PSW.W=0 では s 桁（bits15-14）は無視。
/// Ref: SPEC-PARISC-20 付録E Table E-1 (assemble_16a).
pub(super) fn expand_12a(word: u64) -> u64 {
    let im11a = (word >> 3) & 0x7ff;
    ((-((word & 1) as i64)) as u64) << 13 | im11a << 2
}

/// `%assemble_3`：3 ビットの空間レジスタ番号を復元する。
/// `cat(x{2},x{0..1})` — フィールドの最下位ビット（HP 記法 x{2}、
/// 語では bit13）が結果の最上位になる。逆変換は
/// `((sr & 3) << 1) | (sr >> 2)`。
/// Ref: SPEC-PARISC-20 付録E Table E-1, SPEC-PARISC-11 §5-9.
pub(super) fn assemble_3(f: u64) -> u64 {
    ((f & 1) << 2) | (f >> 1)
}

/// `%ma_to_m`：m(bit5)<<1|a(bit13) の 2 ビットから modify 値。
/// 0/1→0、2→+1（事後: EA=base, base+=ofs）、3→-1（事前: EA=ofs,
/// base+=ofs）。
pub(super) fn ma_to_m(ma: u64) -> i64 {
    if ma & 2 != 0 {
        if ma & 1 != 0 { -1 } else { 1 }
    } else {
        0
    }
}

/// `%neg_to_m`：ディスプレースメントの符号で pre/post を決める
/// （ldwm/stwm。1→-1 事前、0→+1 事後）。
pub(super) fn neg_to_m(v: u64) -> i64 {
    if v != 0 { -1 } else { 1 }
}

/// `%pos_to_m`（ldwm2/stwm2。1→+1 事後、0→-1 事前）。
pub(super) fn pos_to_m(v: u64) -> i64 {
    if v != 0 { 1 } else { -1 }
}

// ----------------------------------------------------------------
// V<u64> の定数・演算ヘルパ
// ----------------------------------------------------------------

pub(super) fn k<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

pub(super) fn and_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.and(x, c)
}

pub(super) fn or_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.or(x, c)
}

pub(super) fn add_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.add(x, c)
}

pub(super) fn shl_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.shl(x, c)
}

pub(super) fn shr_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.shr_l(x, c)
}

pub(super) fn sra_n<B: Backend>(b: &mut B, x: B::V<W64>, n: u64) -> B::V<W64> {
    let c = k(b, n);
    b.shr_a(x, c)
}

pub(super) fn sext_bits<B: Backend>(b: &mut B, x: B::V<W64>, bits: u64) -> B::V<W64> {
    let t = shl_n(b, x, 64 - bits);
    sra_n(b, t, 64 - bits)
}

/// `B::B` の否定。`select(c,0,1)` を作って比較する。
pub(super) fn bnot<B: Backend>(b: &mut B, c: B::B) -> B::B {
    let zero = k(b, 0);
    let one = k(b, 1);
    let v = b.select::<W64>(c, zero, one);
    b.cmp(Cmp::Ne, v, zero)
}

/// `B::B` を V<u64> の 0/1 にする。
pub(super) fn bval<B: Backend>(b: &mut B, c: B::B) -> B::V<W64> {
    let zero = k(b, 0);
    let one = k(b, 1);
    b.select::<W64>(c, one, zero)
}

/// 32 ビット（d=false）か 64 ビットかで「ゼロか」を評価する。
/// 32 ビット条件は結果の下位 32 ビットだけを見る。
pub(super) fn is_zero<B: Backend>(b: &mut B, x: B::V<W64>, d: bool) -> B::B {
    let zero = k(b, 0);
    if d {
        b.cmp(Cmp::Eq, x, zero)
    } else {
        let lo = and_n(b, x, 0xffff_ffff);
        b.cmp(Cmp::Eq, lo, zero)
    }
}

/// 「負か」（符号ビット）。32 ビット条件は bit31、64 ビットは bit63。
pub(super) fn is_neg<B: Backend>(b: &mut B, x: B::V<W64>, d: bool) -> B::B {
    let zero = k(b, 0);
    if d {
        b.cmp(Cmp::LtS, x, zero)
    } else {
        let s = and_n(b, x, 0x8000_0000);
        b.cmp(Cmp::Ne, s, zero)
    }
}

/// PSW.N（無効化フラグ）を書く。`v` は 0/1 の V。
pub(super) fn set_psw_n<B: Backend>(b: &mut B, v: B::V<W64>) {
    let p = b.get(psw_ref());
    let p = and_n(b, p, !PSW_N);
    let n = shl_n(b, v, 5);
    let p = b.or(p, n);
    b.set(psw_ref(), p);
}

/// PSW.N を定数で書く。
pub(super) fn set_psw_n_const<B: Backend>(b: &mut B, n: bool) {
    let p = b.get(psw_ref());
    let p = if n {
        or_n(b, p, PSW_N)
    } else {
        and_n(b, p, !PSW_N)
    };
    b.set(psw_ref(), p);
}

/// 例外を投げる。
pub(super) fn raise<B: Backend>(b: &mut B, kind: ExceptionKind, code: u64) -> B::Exit {
    b.raise(GuestException {
        kind,
        code,
        addr: None,
        in_delay_slot: false,
    })
}
