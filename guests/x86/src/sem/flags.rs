// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! EFLAGS のフラグ更新・参照および条件コード設定（SETcc）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64, Width};

use super::state::{DATA_WRITE, Gpr, eff_addr, eff_addr32, eflags_ref, sib_addr_scaled, write8};

/// EFLAGS のビット位置（x86 共通）。
pub(crate) const FLAG_CF: u32 = 0x1;
pub(crate) const FLAG_PF: u32 = 0x4;
pub(crate) const FLAG_AF: u32 = 0x10;
pub(crate) const FLAG_ZF: u32 = 0x40;
pub(crate) const FLAG_SF: u32 = 0x80;
pub(crate) const FLAG_OF: u32 = 0x800;
/// ADD/SUB/CMP と論理演算で更新する 6 旗のマスク（遅延評価は本格実装で足す）。
pub(crate) const FLAG_OSZPCA: u32 = FLAG_OF | FLAG_SF | FLAG_ZF | FLAG_AF | FLAG_PF | FLAG_CF;
/// シフトで更新する 5 旗のマスク（AF は不定のため触らない）。
pub(crate) const FLAG_OSZPC: u32 = FLAG_OF | FLAG_SF | FLAG_ZF | FLAG_PF | FLAG_CF;

/// 条件の真偽でビット値（bit / 0）を選ぶ。
pub(crate) fn pick<B: Backend>(b: &mut B, c: B::B, bit: u32) -> B::V<W32> {
    let t = b.konst::<W32>(bit);
    let f = b.konst::<W32>(0);
    b.select::<W32>(c, t, f)
}

/// 低8ビットの偶パリティで PF bit を作る。
pub(crate) fn pf_bit<B: Backend, W: Width>(b: &mut B, v: B::V<W>) -> B::V<W32> {
    let ff = b.konst::<W>(W::from_u128(0xff));
    let mut x = b.and::<W>(v, ff);
    for s in [4u32, 2, 1] {
        let n = b.konst::<W>(W::from_u128(s as u128));
        let y = b.shr_l::<W>(x, n);
        x = b.xor::<W>(x, y);
    }
    let one = b.konst::<W>(W::from_u128(1));
    let x1 = b.and::<W>(x, one);
    let zero = b.konst::<W>(W::from_u128(0));
    let even = b.cmp::<W>(Cmp::Eq, x1, zero);
    pick(b, even, FLAG_PF)
}

/// 結果値から SF/ZF/PF の 3 ビット分を作る。
pub(crate) fn szp_bits<B: Backend, W: Width>(b: &mut B, v: B::V<W>) -> B::V<W32> {
    let top_mask = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
    let top = b.and::<W>(v, top_mask);
    let zero = b.konst::<W>(W::from_u128(0));
    let sf_take = b.cmp::<W>(Cmp::Ne, top, zero);
    let sf = pick(b, sf_take, FLAG_SF);
    let zf_take = b.cmp::<W>(Cmp::Eq, v, zero);
    let zf = pick(b, zf_take, FLAG_ZF);
    let pf = pf_bit(b, v);
    let t = b.or::<W32>(sf, zf);
    b.or::<W32>(t, pf)
}

/// (x OP y) の補助キャリ（bit4）から AF bit を作る。ADD/SUB/CMP 共通式。
pub(crate) fn af_bit<B: Backend, W: Width>(
    b: &mut B,
    x: B::V<W>,
    y: B::V<W>,
    v: B::V<W>,
) -> B::V<W32> {
    let t = b.xor::<W>(x, y);
    let u = b.xor::<W>(t, v);
    let af_mask = b.konst::<W>(W::from_u128(FLAG_AF as u128));
    let nib = b.and::<W>(u, af_mask);
    let zero = b.konst::<W>(W::from_u128(0));
    let take = b.cmp::<W>(Cmp::Ne, nib, zero);
    pick(b, take, FLAG_AF)
}

/// ADD 系の 6 旗を更新する。CF=繰り上がり、OF=符号あふれ。
/// 融合旗 op を使うか。計測用の切り替えで、既定は有効。
fn fuse_flags() -> bool {
    use std::sync::OnceLock;
    static FUSE: OnceLock<bool> = OnceLock::new();
    *FUSE.get_or_init(|| std::env::var_os("POLYISA_NO_FUSEFLAGS").is_none())
}

pub(crate) fn update_add_flags<B: Backend, W: Width>(
    b: &mut B,
    x: B::V<W>,
    y: B::V<W>,
    v: B::V<W>,
) {
    if (W::BITS == 32 || W::BITS == 64) && fuse_flags() {
        b.x86_alu_flags(0, eflags_ref(), x, y, v);
        return;
    }
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W>(W::from_u128(0));
    let cf_take = b.cmp::<W>(Cmp::LtU, v, x);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W>(x, v);
    let c = b.xor::<W>(y, v);
    let s2 = b.and::<W>(a, c);
    let n_top = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
    let s_top = b.shr_l::<W>(s2, n_top);
    let of_take = b.cmp::<W>(Cmp::Ne, s_top, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y, v);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
}

/// SUB/CMP 系の 6 旗を更新する。CF=借り、OF=符号あふれ。
pub(crate) fn update_sub_flags<B: Backend, W: Width>(
    b: &mut B,
    x: B::V<W>,
    y: B::V<W>,
    v: B::V<W>,
) {
    if (W::BITS == 32 || W::BITS == 64) && fuse_flags() {
        b.x86_alu_flags(1, eflags_ref(), x, y, v);
        return;
    }
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W>(W::from_u128(0));
    let cf_take = b.cmp::<W>(Cmp::LtU, x, y);
    let cf = pick(b, cf_take, FLAG_CF);
    let a = b.xor::<W>(x, y);
    let c = b.xor::<W>(x, v);
    let s2 = b.and::<W>(a, c);
    let n_top = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
    let s_top = b.shr_l::<W>(s2, n_top);
    let of_take = b.cmp::<W>(Cmp::Ne, s_top, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af = af_bit(b, x, y, v);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
}

/// ADD/ADC の 6 旗を更新する。`c` はキャリー入力（0/1）、`v` は最終結果。
/// 繰り上がり・半キャリーは x+y → +c の 2 段で評価し、y+c の桁あふれを
/// 落とさない。c=0 なら ADD と同じ式に縮退する。
pub(crate) fn update_addc_flags<B: Backend, W: Width>(
    b: &mut B,
    x: B::V<W>,
    y: B::V<W>,
    c: B::V<W>,
    v: B::V<W>,
) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W>(W::from_u128(0));
    let v1 = b.add::<W>(x, y);
    let t = b.cmp::<W>(Cmp::LtU, v1, x);
    let cf1 = pick(b, t, FLAG_CF);
    let t = b.cmp::<W>(Cmp::LtU, v, v1);
    let cf2 = pick(b, t, FLAG_CF);
    let cf = b.or::<W32>(cf1, cf2);
    // OF は被演算子 y（+c でラップする前）の符号で評価する。
    let a = b.xor::<W>(x, v);
    let c2 = b.xor::<W>(y, v);
    let s = b.and::<W>(a, c2);
    let n_top = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
    let s_top = b.shr_l::<W>(s, n_top);
    let of_take = b.cmp::<W>(Cmp::Ne, s_top, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af1 = af_bit(b, x, y, v1);
    let af2 = af_bit(b, v1, c, v);
    let af = b.or::<W32>(af1, af2);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
}

/// SUB/SBB/CMP の 6 旗を更新する。`c` はキャリー入力（0/1）、`v` は最終結果。
/// 借りは x-y → -c の 2 段で評価する。c=0 なら SUB/CMP と同じ式に縮退する。
pub(crate) fn update_subb_flags<B: Backend, W: Width>(
    b: &mut B,
    x: B::V<W>,
    y: B::V<W>,
    c: B::V<W>,
    v: B::V<W>,
) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zero = b.konst::<W>(W::from_u128(0));
    let v1 = b.sub::<W>(x, y);
    let t = b.cmp::<W>(Cmp::LtU, x, y);
    let cf1 = pick(b, t, FLAG_CF);
    let t = b.cmp::<W>(Cmp::LtU, v1, c);
    let cf2 = pick(b, t, FLAG_CF);
    let cf = b.or::<W32>(cf1, cf2);
    // OF は被演算子 y（+c でラップする前）の符号で評価する。
    let a = b.xor::<W>(x, y);
    let c2 = b.xor::<W>(x, v);
    let s = b.and::<W>(a, c2);
    let n_top = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
    let s_top = b.shr_l::<W>(s, n_top);
    let of_take = b.cmp::<W>(Cmp::Ne, s_top, zero);
    let of = pick(b, of_take, FLAG_OF);
    let af1 = af_bit(b, x, y, v1);
    let af2 = af_bit(b, v1, c, v);
    let af = b.or::<W32>(af1, af2);
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let mut f = b.and::<W32>(old, clear_mask);
    f = b.or::<W32>(f, cf);
    f = b.or::<W32>(f, of);
    f = b.or::<W32>(f, af);
    f = b.or::<W32>(f, szp);
    b.set(eflags_ref(), f);
}

/// 論理演算の 6 旗を更新する（CF=0、OF=0、AF=0）。AF は SDM 上は不定だが
/// 実機（8088 以降の実装全般）は 0 を残すのでそれに合わせる。
pub(crate) fn update_logic_flags<B: Backend, W: Width>(b: &mut B, v: B::V<W>) {
    if (W::BITS == 32 || W::BITS == 64) && fuse_flags() {
        b.x86_alu_flags(2, eflags_ref(), v, v, v);
        return;
    }
    let old: B::V<W32> = b.get(eflags_ref());
    let szp = szp_bits(b, v);
    let clear_mask = b.konst::<W32>(!FLAG_OSZPCA);
    let cleared = b.and::<W32>(old, clear_mask);
    let f = b.or::<W32>(cleared, szp);
    b.set(eflags_ref(), f);
}

/// CF を読む。
pub(crate) fn read_cf<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(0x1);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

/// AF を読む。
pub(crate) fn read_af<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_AF);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

pub(crate) fn read_zf<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_ZF);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

/// SETcc 共通: take が真なら 1、偽なら 0 を dst (8bit) に書く。
fn setcc<B: Backend>(b: &mut B, dst: Gpr, high: bool, take: B::B) -> Flow<B> {
    use polyisa_sem::W8;
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    write8(b, dst, high, v);
    Ok(())
}

/// SETO r/m8 (0F 90)。OF=1 なら 1.
pub fn seto_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = read_of(b);
    setcc(b, dst, high, take)
}

/// SETNO r/m8 (0F 91)。OF=0 なら 1.
pub fn setno_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let of = read_of(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(of, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    setcc(b, dst, high, take)
}

/// SETB r/m8 (0F 92)。CF=1 なら 1.
pub fn setb_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = read_cf(b);
    setcc(b, dst, high, take)
}

/// SETAE r/m8 (0F 93)。CF=0 なら 1.
pub fn setae_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    setcc(b, dst, high, take)
}

/// SETE r/m8 (0F 94)。ZF=1 なら 1.
pub fn sete_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = read_zf(b);
    setcc(b, dst, high, take)
}

/// SETE m8 [base+disp32] (0F 94 mod=10)。ZF=1 なら 1 を書く。
pub fn sete_m8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let take = read_zf(b);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETE m8 [rip+disp32] (0F 94 mod=00 rm=101)。ZF=1 なら 1 を書く。旗は変えない。
pub fn sete_m8_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let take = read_zf(b);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETE m8 [disp32] (0F 94 mod=00 rm=101、32ビット)。
pub fn sete_m8_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = b.konst::<W64>(addr32 as u64);
    let take = read_zf(b);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETLE m8 [base+disp32] (0F 9E mod=10)。grep 0x43e091 対応。ZF=1 または SF!=OF なら 1.
pub fn setle_m8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let take = {
        let zf = read_zf(b);
        let sf = read_sf(b);
        let of = read_of(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let sf_n = b.select::<W32>(sf, one, zero);
        let of_n = b.select::<W32>(of, one, zero);
        let ne = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
        let ne_n = b.select::<W32>(ne, one, zero);
        let zf_n = b.select::<W32>(zf, one, zero);
        let either = b.or::<W32>(zf_n, ne_n);
        b.cmp::<W32>(Cmp::Ne, either, zero)
    };
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETE m8 [base+disp8] (0F 94 mod=01)。grep 0x442245 対応。
pub fn sete_m8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let take = read_zf(b);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETNE m8 [base+disp8] (0F 95 mod=01)。ZF=0 なら 1 を書く。
pub fn setne_m8_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr(b, base, disp);
    let take = {
        let zf = read_zf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(zf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETNE m8 [base+disp32] (0F 95 mod=10)。grep 0x43ddc1 対応。
pub fn setne_m8_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = eff_addr32(b, base, disp);
    let take = {
        let zf = read_zf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(zf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETNE m8 [base+index*scale+disp8] (0F 95 SIB mod=01)。ZF=0 なら 1 を書く。
pub fn setne_m8_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let take = {
        let zf = read_zf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(zf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETE m8 [base+index*scale+disp8] (0F 94 SIB mod=01)。df 0x5a797e 対応。ZF=1 なら 1 を書く。
pub fn sete_m8_sibd<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, disp: i8) -> Flow<B> {
    use polyisa_sem::W8;
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let take = read_zf(b);
    let one = b.konst::<W8>(1);
    let zero = b.konst::<W8>(0);
    let v = b.select::<W8>(take, one, zero);
    b.store::<W8>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// SETNE r/m8 (0F 95)。ZF=0 なら 1.
pub fn setne_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let zf = read_zf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(zf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    setcc(b, dst, high, take)
}

/// SETBE r/m8 (0F 96)。CF=1 または ZF=1 なら 1.
pub fn setbe_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let cf = cf_num(b);
        let zf = zf_num(b);
        let either = b.or::<W32>(cf, zf);
        let zero = b.konst::<W32>(0);
        b.cmp::<W32>(Cmp::Ne, either, zero)
    };
    setcc(b, dst, high, take)
}

/// SETA r/m8 (0F 97)。CF=0 かつ ZF=0 なら 1.
pub fn seta_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let cf = cf_num(b);
        let zf = zf_num(b);
        let either = b.or::<W32>(cf, zf);
        let zero = b.konst::<W32>(0);
        b.cmp::<W32>(Cmp::Eq, either, zero)
    };
    setcc(b, dst, high, take)
}

/// SETS r/m8 (0F 98)。SF=1 なら 1.
pub fn sets_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = read_sf(b);
    setcc(b, dst, high, take)
}

/// SETNS r/m8 (0F 99)。SF=0 なら 1.
pub fn setns_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let sf = read_sf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(sf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    setcc(b, dst, high, take)
}

/// SETP r/m8 (0F 9A)。PF=1 なら 1.
pub fn setp_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = read_pf(b);
    setcc(b, dst, high, take)
}

/// SETNP r/m8 (0F 9B)。PF=0 なら 1.
pub fn setnp_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let pf = read_pf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(pf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    setcc(b, dst, high, take)
}

/// SETL r/m8 (0F 9C)。SF!=OF なら 1.
pub fn setl_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let sf = read_sf(b);
        let of = read_of(b);
        let sf_n = {
            let zero = b.konst::<W32>(0);
            let one = b.konst::<W32>(1);
            b.select::<W32>(sf, one, zero)
        };
        let of_n = {
            let zero = b.konst::<W32>(0);
            let one = b.konst::<W32>(1);
            b.select::<W32>(of, one, zero)
        };
        b.cmp::<W32>(Cmp::Ne, sf_n, of_n)
    };
    setcc(b, dst, high, take)
}

/// SETGE r/m8 (0F 9D)。SF==OF なら 1.
pub fn setge_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let sf = read_sf(b);
        let of = read_of(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let sf_n = b.select::<W32>(sf, one, zero);
        let of_n = b.select::<W32>(of, one, zero);
        b.cmp::<W32>(Cmp::Eq, sf_n, of_n)
    };
    setcc(b, dst, high, take)
}

/// SETLE r/m8 (0F 9E)。ZF=1 または SF!=OF なら 1.
pub fn setle_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let zf = read_zf(b);
        let sf = read_sf(b);
        let of = read_of(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let sf_n = b.select::<W32>(sf, one, zero);
        let of_n = b.select::<W32>(of, one, zero);
        let ne = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
        let ne_n = b.select::<W32>(ne, one, zero);
        let zf_n = b.select::<W32>(zf, one, zero);
        let either = b.or::<W32>(zf_n, ne_n);
        b.cmp::<W32>(Cmp::Ne, either, zero)
    };
    setcc(b, dst, high, take)
}

/// SETG r/m8 (0F 9F)。ZF=0 かつ SF==OF なら 1.
pub fn setg_r8<B: Backend>(b: &mut B, dst: Gpr, high: bool) -> Flow<B> {
    let take = {
        let zf = read_zf(b);
        let sf = read_sf(b);
        let of = read_of(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let sf_n = b.select::<W32>(sf, one, zero);
        let of_n = b.select::<W32>(of, one, zero);
        let eq = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
        let eq_n = b.select::<W32>(eq, one, zero);
        let zf_n = b.select::<W32>(zf, one, zero);
        let zf_zero = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
        let zf_zero_n = b.select::<W32>(zf_zero, one, zero);
        let both = b.and::<W32>(zf_zero_n, eq_n);
        b.cmp::<W32>(Cmp::Ne, both, zero)
    };
    setcc(b, dst, high, take)
}

/// CF を 0/1 の値として読む。
pub(crate) fn cf_num<B: Backend>(b: &mut B) -> B::V<W32> {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(0x1);
    let masked = b.and::<W32>(flags, mask);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, masked, zero);
    b.select::<W32>(take, one, zero)
}

/// ZF を 0/1 の値として読む。
pub(crate) fn zf_num<B: Backend>(b: &mut B) -> B::V<W32> {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_ZF);
    let masked = b.and::<W32>(flags, mask);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, masked, zero);
    b.select::<W32>(take, one, zero)
}

/// SF を 0/1 の値として読む。
pub(crate) fn sf_num<B: Backend>(b: &mut B) -> B::V<W32> {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_SF);
    let masked = b.and::<W32>(flags, mask);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, masked, zero);
    b.select::<W32>(take, one, zero)
}

/// OF を 0/1 の値として読む。
pub(crate) fn of_num<B: Backend>(b: &mut B) -> B::V<W32> {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_OF);
    let masked = b.and::<W32>(flags, mask);
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, masked, zero);
    b.select::<W32>(take, one, zero)
}

/* ===== near Jcc (0F 80-8F + disp32)。eip+6+disp に飛ぶ。 ===== */

pub(crate) fn read_pf<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_PF);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

pub(crate) fn read_sf<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_SF);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}

pub(crate) fn read_of<B: Backend>(b: &mut B) -> B::B {
    let flags: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(FLAG_OF);
    let masked = b.and::<W32>(flags, mask);
    let zero = b.konst::<W32>(0);
    b.cmp::<W32>(Cmp::Ne, masked, zero)
}
