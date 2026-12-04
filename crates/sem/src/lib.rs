// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 命令意味論の語彙。バックエンドトレイト、値の型、退出の型。
//!
//! 詳しくは [命令意味論・実行エンジン・JIT](../../../docs/architecture/execution.md) を参照。

#![forbid(unsafe_code)]

pub use polyisa_mem::Access;

/// 値の幅。`W8`、`W16`、`W32`、`W64`、`W128` を用意する。
pub trait Width: Copy + 'static {
    const BITS: u32;
    type Repr: Copy + PartialEq + core::fmt::Debug;
    /// 実行時の値を 128 ビット整数にする。幅より上は 0。
    fn to_u128(v: Self::Repr) -> u128;
    /// 128 ビット整数から実行時の値にする。幅より上は切り捨てる。
    fn from_u128(v: u128) -> Self::Repr;
}

/// 8 ビット。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W8;
/// 16 ビット。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W16;
/// 32 ビット。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W32;
/// 64 ビット。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W64;
/// 128 ビット。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W128;

impl Width for W8 {
    const BITS: u32 = 8;
    type Repr = u8;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u8
    }
}
impl Width for W16 {
    const BITS: u32 = 16;
    type Repr = u16;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u16
    }
}
impl Width for W32 {
    const BITS: u32 = 32;
    type Repr = u32;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u32
    }
}
impl Width for W64 {
    const BITS: u32 = 64;
    type Repr = u64;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u64
    }
}
impl Width for W128 {
    const BITS: u32 = 128;
    type Repr = u128;
    fn to_u128(v: Self::Repr) -> u128 {
        v
    }
    fn from_u128(v: u128) -> Self::Repr {
        v
    }
}

/// 16 ビット浮動小数点のビット列。F16C の半精度変換で使う。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F16;

/// 32 ビット浮動小数点のビット列。`W32` と同じ幅だが、浮動小数点演算の対象であることを表す。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F32;

/// 64 ビット浮動小数点のビット列。`W64` と同じ幅だが、浮動小数点演算の対象であることを表す。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F64;

impl Width for F16 {
    const BITS: u32 = 16;
    type Repr = u16;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u16
    }
}

impl Width for F32 {
    const BITS: u32 = 32;
    type Repr = u32;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u32
    }
}

impl Width for F64 {
    const BITS: u32 = 64;
    type Repr = u64;
    fn to_u128(v: Self::Repr) -> u128 {
        u128::from(v)
    }
    fn from_u128(v: u128) -> Self::Repr {
        v as u64
    }
}

/// 比較の演算。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmp {
    Eq,
    Ne,
    LtU,
    LtS,
    GtU,
    GtS,
    LeU,
    LeS,
    GeU,
    GeS,
}

/// ISA に依存しない例外の種類。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExceptionKind {
    Undefined,
    /// 特権違反・保護違反（x86 #GP 相当）。
    Protection,
    PageFault,
    Align,
    DivZero,
    Fp,
    Break,
    Trap,
}

/// 例外の情報。OS パーソナリティがシグナルに変換する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GuestException {
    pub kind: ExceptionKind,
    /// ISA 固有のコード。
    pub code: u64,
    /// 関係するアドレス（フォールトアドレスなど）。
    pub addr: Option<u64>,
    /// 遅延スロット内の例外かどうか。
    pub in_delay_slot: bool,
}

/// CPU 状態の構造体の中のフィールドを指す。生成コードだけが作る。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StateRef<W: Width> {
    offset: usize,
    _width: core::marker::PhantomData<W>,
}

impl<W: Width> StateRef<W> {
    /// オフセットから作る。`offset_of!` で求めた値を渡す。
    #[must_use]
    pub const fn from_offset(offset: usize) -> Self {
        Self {
            offset,
            _width: core::marker::PhantomData,
        }
    }

    /// フィールドのオフセット。
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }
}

/// CPU 状態の中の配列を指す。動的なレジスタ参照に使う。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StateArray<W: Width> {
    offset: usize,
    stride: usize,
    _width: core::marker::PhantomData<W>,
}

impl<W: Width> StateArray<W> {
    #[must_use]
    pub const fn from_layout(offset: usize, stride: usize) -> Self {
        Self {
            offset,
            stride,
            _width: core::marker::PhantomData,
        }
    }

    /// 配列の基底オフセット。
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// 要素の間隔（バイト）。
    #[must_use]
    pub const fn stride(self) -> usize {
        self.stride
    }
}

/// ヘルパー。複雑な処理を具体的な値に対して行う普通の関数。
pub trait Helper {
    type Args<B: Backend>;
    type Ret<B: Backend>;
}

/// 挙動パラメータ。CPU モデルごとの値を表す型付きの値。
pub trait Param: 'static {
    type Value: Copy;
    /// パラメータ表のビットから値を復元する。
    fn from_bits(bits: u64) -> Self::Value;
    /// CPU モデルが上書きしないときの既定値（表に入れるビット）。
    fn default_bits() -> u64;
}

/// タイミングの手がかりの鍵。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct HintKey(pub u32);

/// 意味論の関数の戻り値。
pub type Flow<B> = Result<(), <B as Backend>::Exit>;

/// 命令意味論を受け取る側。インタプリタと IR が実装する。
pub trait Backend {
    /// `W` ビットの実行時の値。インタプリタでは整数、IR では値の番号。
    type V<W: Width>: Copy;
    /// 実行時の真偽値。
    type B: Copy;
    /// 命令を途中で抜ける理由。
    type Exit;

    // 定数
    fn konst<W: Width>(&mut self, v: W::Repr) -> Self::V<W>;

    // CPU 状態
    fn get<W: Width>(&mut self, r: StateRef<W>) -> Self::V<W>;
    fn set<W: Width>(&mut self, r: StateRef<W>, v: Self::V<W>);
    fn get_indexed<W: Width>(&mut self, a: StateArray<W>, i: Self::V<W32>) -> Self::V<W>;
    fn set_indexed<W: Width>(&mut self, a: StateArray<W>, i: Self::V<W32>, v: Self::V<W>);

    // 整数演算（抜粋。段階 0 は整数演算だけを使う）
    fn add<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn sub<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn and<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn or<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn xor<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn not<W: Width>(&mut self, a: Self::V<W>) -> Self::V<W>;
    fn shl<W: Width>(&mut self, a: Self::V<W>, n: Self::V<W>) -> Self::V<W>;
    fn shr_l<W: Width>(&mut self, a: Self::V<W>, n: Self::V<W>) -> Self::V<W>;
    fn shr_a<W: Width>(&mut self, a: Self::V<W>, n: Self::V<W>) -> Self::V<W>;
    fn add_with_carry<W: Width>(
        &mut self,
        a: Self::V<W>,
        b: Self::V<W>,
        c: Self::B,
    ) -> (Self::V<W>, Self::B, Self::B);
    fn udiv<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn urem<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn mul<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn mulh<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn mulhsu<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn mulhu<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn sdiv<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;
    fn srem<W: Width>(&mut self, a: Self::V<W>, b: Self::V<W>) -> Self::V<W>;

    // 浮動小数点演算（RNE 固定。動的丸めと例外フラグは FpEnv の導入時に足す）
    fn fadd<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fsub<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fmul<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fmadd<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>, c: Self::V<F>) -> Self::V<F>;
    fn fdiv<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fsqrt<F: Width>(&mut self, a: Self::V<F>) -> Self::V<F>;
    fn fmin<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fmax<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fsgnj<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fsgnjn<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn fsgnjx<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::V<F>;
    fn feq<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::B;
    fn flt<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::B;
    fn fle<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>) -> Self::B;
    fn fclass<F: Width>(&mut self, a: Self::V<F>) -> Self::V<W32>;
    fn fcvt_s32<F: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<W32>;
    fn fcvt_u32<F: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<W32>;
    fn fcvt_s64<F: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<W64>;
    fn fcvt_u64<F: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<W64>;
    fn fcvt_from_s32<F: Width>(&mut self, a: Self::V<W32>, rm: u8) -> Self::V<F>;
    fn fcvt_from_u32<F: Width>(&mut self, a: Self::V<W32>, rm: u8) -> Self::V<F>;
    fn fcvt_from_s64<F: Width>(&mut self, a: Self::V<W64>, rm: u8) -> Self::V<F>;
    fn fcvt_from_u64<F: Width>(&mut self, a: Self::V<W64>, rm: u8) -> Self::V<F>;
    fn fcvt_ff<F: Width, T: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<T>;
    /// 丸め指定付きの浮動小数点演算（EVEX {er} など）。`rm` は
    /// softfloat の `Rm` 番号。既定は丸め指定を無視して素の演算に
    /// 委譲する（丸めを表現できない JIT などの近似経路向け）。
    fn fadd_r<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>, rm: u8) -> Self::V<F> {
        let _ = rm;
        self.fadd(a, b)
    }
    fn fsub_r<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>, rm: u8) -> Self::V<F> {
        let _ = rm;
        self.fsub(a, b)
    }
    fn fmul_r<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>, rm: u8) -> Self::V<F> {
        let _ = rm;
        self.fmul(a, b)
    }
    fn fmadd_r<F: Width>(
        &mut self,
        a: Self::V<F>,
        b: Self::V<F>,
        c: Self::V<F>,
        rm: u8,
    ) -> Self::V<F> {
        let _ = rm;
        self.fmadd(a, b, c)
    }
    fn fdiv_r<F: Width>(&mut self, a: Self::V<F>, b: Self::V<F>, rm: u8) -> Self::V<F> {
        let _ = rm;
        self.fdiv(a, b)
    }
    fn fsqrt_r<F: Width>(&mut self, a: Self::V<F>, rm: u8) -> Self::V<F> {
        let _ = rm;
        self.fsqrt(a)
    }
    /// 蓄積した浮動小数点例外フラグを取り出す。読み出しでクリアする。
    fn fp_flags(&mut self) -> u8;
    /// 浮動小数点例外フラグを追加する。
    fn fp_accrue(&mut self, flags: u8);
    fn zext<F: Width, T: Width>(&mut self, a: Self::V<F>) -> Self::V<T>;
    fn sext<F: Width, T: Width>(&mut self, a: Self::V<F>) -> Self::V<T>;
    fn trunc<F: Width, T: Width>(&mut self, a: Self::V<F>) -> Self::V<T>;
    fn cmp<W: Width>(&mut self, op: Cmp, a: Self::V<W>, b: Self::V<W>) -> Self::B;
    fn select<W: Width>(&mut self, c: Self::B, t: Self::V<W>, f: Self::V<W>) -> Self::V<W>;

    /// x86 系の ALU 旗更新。`kind` は 0=add・1=sub・2=logic で、
    /// (x op y = v) の 6 旗（CF/OF/AF/SF/ZF/PF）を `ef` の指す
    /// フラグレジスタに反映する。既定はビット演算での展開で、
    /// IR backend は融合 op として記録し JIT が速く実行できる。
    /// logic は CF/OF/AF=0 で SZP だけを v から立てる。
    fn x86_alu_flags<W: Width>(
        &mut self,
        kind: u8,
        ef: StateRef<W32>,
        x: Self::V<W>,
        y: Self::V<W>,
        v: Self::V<W>,
    ) {
        const CF: u32 = 0x1;
        const PF: u32 = 0x4;
        const AF: u32 = 0x10;
        const ZF: u32 = 0x40;
        const SF: u32 = 0x80;
        const OF: u32 = 0x800;
        const OSZPCA: u32 = OF | SF | ZF | AF | PF | CF;
        let pick = |b: &mut Self, c: Self::B, bit: u32| -> Self::V<W32> {
            let t = b.konst::<W32>(bit);
            let f = b.konst::<W32>(0);
            b.select::<W32>(c, t, f)
        };
        let zero = self.konst::<W>(W::from_u128(0));
        let old: Self::V<W32> = self.get(ef);
        // CF/OF/AF。
        let (cf, of, af) = if kind == 2 {
            let z32 = self.konst::<W32>(0);
            (z32, z32, z32)
        } else {
            let cf_take = if kind == 0 {
                self.cmp::<W>(Cmp::LtU, v, x)
            } else {
                self.cmp::<W>(Cmp::LtU, x, y)
            };
            let cf = pick(self, cf_take, CF);
            let (a, c2) = if kind == 0 {
                (self.xor::<W>(x, v), self.xor::<W>(y, v))
            } else {
                (self.xor::<W>(x, y), self.xor::<W>(x, v))
            };
            let s = self.and::<W>(a, c2);
            let n_top = self.konst::<W>(W::from_u128((W::BITS - 1) as u128));
            let s_top = self.shr_l::<W>(s, n_top);
            let of_take = self.cmp::<W>(Cmp::Ne, s_top, zero);
            let of = pick(self, of_take, OF);
            // AF: (x ^ y ^ v) の bit4。
            let t = self.xor::<W>(x, y);
            let u = self.xor::<W>(t, v);
            let nib_mask = self.konst::<W>(W::from_u128(AF as u128));
            let nib = self.and::<W>(u, nib_mask);
            let af_take = self.cmp::<W>(Cmp::Ne, nib, zero);
            let af = pick(self, af_take, AF);
            (cf, of, af)
        };
        // SZP。SF は上位ビット、ZF はゼロ、PF は低 8 ビットの偶パリティ。
        let top_mask = self.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
        let top = self.and::<W>(v, top_mask);
        let sf_take = self.cmp::<W>(Cmp::Ne, top, zero);
        let sf = pick(self, sf_take, SF);
        let zf_take = self.cmp::<W>(Cmp::Eq, v, zero);
        let zf = pick(self, zf_take, ZF);
        let ff = self.konst::<W>(W::from_u128(0xff));
        let mut px = self.and::<W>(v, ff);
        for sh in [4u32, 2, 1] {
            let n = self.konst::<W>(W::from_u128(sh as u128));
            let y2 = self.shr_l::<W>(px, n);
            px = self.xor::<W>(px, y2);
        }
        let one = self.konst::<W>(W::from_u128(1));
        let parity = self.and::<W>(px, one);
        // 偶パリティで立つのはビットが偶数個のとき — x&1==0 が PF。
        let pf_take = self.cmp::<W>(Cmp::Eq, parity, zero);
        let pf = pick(self, pf_take, PF);
        // 併合。
        let clear_mask = self.konst::<W32>(!OSZPCA);
        let mut f = self.and::<W32>(old, clear_mask);
        f = self.or::<W32>(f, cf);
        f = self.or::<W32>(f, of);
        f = self.or::<W32>(f, af);
        f = self.or::<W32>(f, sf);
        f = self.or::<W32>(f, zf);
        f = self.or::<W32>(f, pf);
        self.set(ef, f);
    }

    // メモリ
    fn load<W: Width>(&mut self, addr: Self::V<W64>, acc: Access)
    -> Result<Self::V<W>, Self::Exit>;
    fn store<W: Width>(
        &mut self,
        addr: Self::V<W64>,
        v: Self::V<W>,
        acc: Access,
    ) -> Result<(), Self::Exit>;
    fn probe(&mut self, addr: Self::V<W64>, len: u32, acc: Access) -> Result<(), Self::Exit>;
    fn cmpxchg<W: Width>(
        &mut self,
        addr: Self::V<W64>,
        old: Self::V<W>,
        new: Self::V<W>,
        acc: Access,
    ) -> Result<Self::V<W>, Self::Exit>;
    fn load_reserved<W: Width>(
        &mut self,
        addr: Self::V<W64>,
        acc: Access,
    ) -> Result<Self::V<W>, Self::Exit>;
    fn store_conditional<W: Width>(
        &mut self,
        addr: Self::V<W64>,
        v: Self::V<W>,
        acc: Access,
    ) -> Result<Self::B, Self::Exit>;

    // ポート空間（x86 の IN/OUT のような ISA 固有 I/O）。
    // ポートモデルを持つバックエンドだけが実装する。
    // 既定は読み値 0、書き込みは捨てる。
    fn port_in<W: Width>(&mut self, port: Self::V<W64>) -> Result<Self::V<W>, Self::Exit> {
        let _ = port;
        Ok(self.konst::<W>(W::from_u128(0)))
    }
    fn port_out<W: Width>(&mut self, port: Self::V<W64>, v: Self::V<W>) -> Result<(), Self::Exit> {
        let _ = (port, v);
        Ok(())
    }

    // 制御
    /// 実行時の値 `c` で分岐する。インタプリタでは片側だけを実行し、
    /// IR では両側を分岐ノードとして記録する。
    fn if_then_else<F, G>(&mut self, c: Self::B, then: F, els: G) -> Result<(), Self::Exit>
    where
        F: FnOnce(&mut Self) -> Result<(), Self::Exit>,
        G: FnOnce(&mut Self) -> Result<(), Self::Exit>;
    /// 肯定側だけの `if_then_else`。
    fn if_then<F>(&mut self, c: Self::B, then: F) -> Result<(), Self::Exit>
    where
        F: FnOnce(&mut Self) -> Result<(), Self::Exit>,
    {
        self.if_then_else(c, then, |_| Ok(()))
    }
    fn jump(&mut self, target: Self::V<W64>);
    fn branch(&mut self, c: Self::B, target: u64);
    fn raise(&mut self, e: GuestException) -> Self::Exit;

    // ヘルパー、CPU モデル、タイミング
    fn call<H: Helper>(&mut self, args: H::Args<Self>) -> Result<H::Ret<Self>, Self::Exit>
    where
        Self: Sized;
    /// 挙動パラメータを読む。`set_param` で値が流し込まれていなければ
    /// 宣言の既定値（`P::default_bits`）を返す。
    fn param<P: Param>(&mut self) -> P::Value;
    /// 挙動パラメータの値を表に書く。CPU モデルから解決した値を
    /// 実行・翻訳の開始時に一度流し込む。
    fn set_param<P: Param>(&mut self, bits: u64);
    fn timing_hint(&mut self, key: HintKey, v: Self::V<W64>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths() {
        assert_eq!(W8::BITS, 8);
        assert_eq!(W16::BITS, 16);
        assert_eq!(W32::BITS, 32);
        assert_eq!(W64::BITS, 64);
        assert_eq!(W128::BITS, 128);
    }

    #[test]
    fn state_ref_offset() {
        #[repr(C)]
        struct State {
            _pad: u32,
            x: u64,
        }
        let r = StateRef::<W64>::from_offset(core::mem::offset_of!(State, x));
        assert_eq!(r.offset(), 8);
    }
}
