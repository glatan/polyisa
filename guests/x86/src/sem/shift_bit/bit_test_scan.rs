// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ビットテスト・ビットスキャン命令（BT・BTS・BSF・BSR）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::super::flags::FLAG_CF;
use super::super::state::{
    DATA_READ, Gpr, eff_addr, eff_addr32, eflags_ref, read, read64, sib_addr_scaled, write, write64,
};
/// BT r32, imm8 (0F BA /4 ib reg-direct)。指定ビットを CF に入れる。
pub fn bt_r32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x32 = read(b, dst);
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 mod=00 [base] (0F BA /4 + ModRM + imm8)。指定ビットを CF に入れる。
pub fn bt_m32_imm<B: Backend>(b: &mut B, base: Gpr, imm: u8) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+index*scale] (0F BA /4 SIB mod=00)。指定ビットを CF に入れる。
pub fn bt_m32_imm_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32, imm: u8) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+disp8] (0F BA /4 SIB mod=01 no_index)。指定ビットを CF に入れる。
pub fn bt_m32_imm_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8, imm: u8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT m32,imm8 [base+index*scale+disp8] (0F BA /4 SIB mod=01)。指定ビットを CF に入れる。
pub fn bt_m32_imm_sibd<B: Backend>(
    b: &mut B,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
    imm: u8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let x32: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BTS r32, imm8 (0F BA /5 ib reg-direct)。指定ビットを CF に入れ、立てて書戻す。
pub fn bts_r32_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x32 = read(b, dst);
    let n = b.konst::<W32>(u32::from(imm & 31));
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let mask = b.shl::<W32>(one, n);
    let v = b.or::<W32>(x32, mask);
    write(b, dst, v);
    Ok(())
}

/// BTS r64, imm8 (REX.W + 0F BA /5 ib reg-direct)。指定ビットを CF に入れ、立てて書戻す。
pub fn bts_r64_imm<B: Backend>(b: &mut B, dst: Gpr, imm: u8) -> Flow<B> {
    let x64 = read64(b, dst);
    let n = b.konst::<W64>(u64::from(imm & 63));
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let mask = b.shl::<W64>(one, n);
    let v = b.or::<W64>(x64, mask);
    write64(b, dst, v);
    Ok(())
}

/// BT r/m32,r32 (0F A3 /r mod=11)。src 下位5ビット指定の1ビットを CF に入れる。他旗は不変。
pub fn bt_r32_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x32 = read(b, dst);
    let s32 = read(b, src);
    let mask = b.konst::<W32>(31);
    let n = b.and::<W32>(s32, mask);
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BT r/m64,r64 (REX.W + 0F A3 /r mod=11)。src 下位6ビット指定を CF に入れる。他旗は不変。
/// hexdump 0x5c8dd9 (49 0F A3 D6) 対応。bit32 判定に必要。
pub fn bt_r64_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x64 = read64(b, dst);
    let s64 = read64(b, src);
    let mask = b.konst::<W64>(63);
    let n = b.and::<W64>(s64, mask);
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    Ok(())
}

/// BTS r/m32,r32 (0F AB /r mod=11)。src 下位5ビット指定を CF に入れ、立てて書戻す。
pub fn bts_r32_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x32 = read(b, dst);
    let s32 = read(b, src);
    let mask = b.konst::<W32>(31);
    let n = b.and::<W32>(s32, mask);
    let sh = b.shr_l::<W32>(x32, n);
    let one = b.konst::<W32>(1);
    let bit = b.and::<W32>(sh, one);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let m = b.shl::<W32>(one, n);
    let v = b.or::<W32>(x32, m);
    write(b, dst, v);
    Ok(())
}

/// BTS r/m64,r64 (REX.W + 0F AB /r mod=11)。src 下位6ビット指定を CF に入れ、立てて書戻す。
pub fn bts_r64_rm<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let x64 = read64(b, dst);
    let s64 = read64(b, src);
    let mask = b.konst::<W64>(63);
    let n = b.and::<W64>(s64, mask);
    let sh = b.shr_l::<W64>(x64, n);
    let one = b.konst::<W64>(1);
    let bit64 = b.and::<W64>(sh, one);
    let bit: B::V<W32> = b.trunc::<W64, W32>(bit64);
    let f: B::V<W32> = b.get(eflags_ref());
    let not_cf = b.konst::<W32>(!FLAG_CF);
    let cleared = b.and::<W32>(f, not_cf);
    let restored = b.or::<W32>(cleared, bit);
    b.set(eflags_ref(), restored);
    let m = b.shl::<W64>(one, n);
    let v = b.or::<W64>(x64, m);
    write64(b, dst, v);
    Ok(())
}

/// BSF 共通: 32bit値のトレイリングゼロを数える (0なら32).
fn bsf_ctz32<B: Backend>(b: &mut B, y: B::V<W32>) -> B::V<W32> {
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let c32 = b.konst::<W32>(32);
    let mut acc: B::V<W32> = c32;
    for i in 0..32 {
        let bit = b.konst::<W32>(1u32 << i);
        let t = b.and::<W32>(y, bit);
        let nz = b.cmp::<W32>(Cmp::Ne, t, zero);
        let cand = b.konst::<W32>(i);
        let undecided = b.cmp::<W32>(Cmp::Eq, acc, c32);
        let nz_n = b.select::<W32>(nz, one, zero);
        let un_n = b.select::<W32>(undecided, one, zero);
        let both = b.and::<W32>(nz_n, un_n);
        let take_b = b.cmp::<W32>(Cmp::Ne, both, zero);
        acc = b.select::<W32>(take_b, cand, acc);
    }
    acc
}

/// BSF 共通: 64bit値のトレイリングゼロを数える (0なら64).
fn bsf_ctz64<B: Backend>(b: &mut B, y: B::V<W64>) -> B::V<W64> {
    let zero64 = b.konst::<W64>(0);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let c64 = b.konst::<W64>(64);
    let mut acc: B::V<W64> = c64;
    for i in 0..64 {
        let bit = b.konst::<W64>(1u64 << (i % 64));
        let t = b.and::<W64>(y, bit);
        let take = b.cmp::<W64>(Cmp::Ne, t, zero64);
        let a64 = b.cmp::<W64>(Cmp::Eq, acc, c64);
        let an = b.select::<W32>(a64, one32, zero32);
        let tn = b.select::<W32>(take, one32, zero32);
        let both2 = b.and::<W32>(an, tn);
        let upd = b.cmp::<W32>(Cmp::Ne, both2, zero32);
        let cand = b.konst::<W64>(i as u64);
        acc = b.select::<W64>(upd, cand, acc);
    }
    acc
}

/// BSF の ZF 更新 (ZF のみ、他は保存).
fn bsf_set_zf<B: Backend>(b: &mut B, is_zero: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zf_on = b.konst::<W32>(crate::sem::FLAG_ZF);
    let zf_off_mask = b.konst::<W32>(!crate::sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, zf_off_mask);
    let zero32 = b.konst::<W32>(0);
    let zf_new = b.select::<W32>(is_zero, zf_on, zero32);
    let nv = b.or::<W32>(cleared, zf_new);
    b.set(eflags_ref(), nv);
}

/// BSF/BSR のゼロ入力時の宛先選択。挙動パラメータ `bsf_zero_input` に従う：
/// dest_zero は 0、dest_unchanged（既定）は入力前の宛先を保つ（実機 Intel の挙動）。
/// F3 0F BC/BD（tzcnt/lzcnt エンコード）が機能非搭載 CPU で bsf/bsr として
/// 実行される経路でもここに来る。コンパイラはこの後方互換性に依存して
/// ctz/clz を「宛先にビット幅を事前ロードして rep bsf 系を発行」するため、
/// dest_unchanged でないと ctz(0) 等の結果が不正になる。
fn bsf_dst32<B: Backend>(b: &mut B, is_zero: B::B, acc: B::V<W32>, dst: Gpr) -> B::V<W32> {
    if b.param::<crate::BsfZeroInputParam>() == crate::BSF_ZERO_INPUT_DEST_ZERO {
        let zero = b.konst::<W32>(0);
        b.select::<W32>(is_zero, zero, acc)
    } else {
        let old = read(b, dst);
        b.select::<W32>(is_zero, old, acc)
    }
}

fn bsf_dst64<B: Backend>(b: &mut B, is_zero: B::B, acc: B::V<W64>, dst: Gpr) -> B::V<W64> {
    if b.param::<crate::BsfZeroInputParam>() == crate::BSF_ZERO_INPUT_DEST_ZERO {
        let zero = b.konst::<W64>(0);
        b.select::<W64>(is_zero, zero, acc)
    } else {
        let old = read64(b, dst);
        b.select::<W64>(is_zero, old, acc)
    }
}

/// BSF r32, r/m32 reg-direct。最下位の 1 の位置を求める。src=0 なら ZF=1。
/// 宛先は挙動パラメータ `bsf_zero_input` に従う（既定は不変＝実機 Intel の挙動）。
pub fn bsf_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read(b, src);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, r/m64 reg-direct (REX.W)。
pub fn bsf_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read64(b, src);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base] (mod=00)。
pub fn bsf_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base] (mod=00, REX.W)。
pub fn bsf_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base+disp8] (mod=01)。
pub fn bsf_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base+disp8] (mod=01, REX.W)。
pub fn bsf_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [base+disp32] (mod=10)。
pub fn bsf_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [base+disp32] (mod=10, REX.W)。
pub fn bsf_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r32, m32 [RIP+disp32]。
pub fn bsf_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsf_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSF r64, m64 [RIP+disp32] (REX.W)。
pub fn bsf_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsf_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsf_set_zf(b, is_zero);
    Ok(())
}

/// BSR 共通: 32bit値のリーディングゼロから最上位1の位置を求める (0なら32).
fn bsr_ctz32<B: Backend>(b: &mut B, y: B::V<W32>) -> B::V<W32> {
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let c32 = b.konst::<W32>(32);
    let mut acc: B::V<W32> = c32;
    for i in (0..32).rev() {
        let bit = b.konst::<W32>(1u32 << i);
        let t = b.and::<W32>(y, bit);
        let nz = b.cmp::<W32>(Cmp::Ne, t, zero);
        let cand = b.konst::<W32>(i);
        let undecided = b.cmp::<W32>(Cmp::Eq, acc, c32);
        let nz_n = b.select::<W32>(nz, one, zero);
        let un_n = b.select::<W32>(undecided, one, zero);
        let both = b.and::<W32>(nz_n, un_n);
        let take_b = b.cmp::<W32>(Cmp::Ne, both, zero);
        acc = b.select::<W32>(take_b, cand, acc);
    }
    acc
}

/// BSR 共通: 64bit値の最上位1の位置 (0なら64).
fn bsr_ctz64<B: Backend>(b: &mut B, y: B::V<W64>) -> B::V<W64> {
    let zero64 = b.konst::<W64>(0);
    let one32 = b.konst::<W32>(1);
    let zero32 = b.konst::<W32>(0);
    let c64 = b.konst::<W64>(64);
    let mut acc: B::V<W64> = c64;
    for i in (0..64).rev() {
        let bit = b.konst::<W64>(1u64 << (i % 64));
        let t = b.and::<W64>(y, bit);
        let take = b.cmp::<W64>(Cmp::Ne, t, zero64);
        let a64 = b.cmp::<W64>(Cmp::Eq, acc, c64);
        let an = b.select::<W32>(a64, one32, zero32);
        let tn = b.select::<W32>(take, one32, zero32);
        let both = b.and::<W32>(an, tn);
        let upd = b.cmp::<W32>(Cmp::Ne, both, zero32);
        let cand = b.konst::<W64>(i as u64);
        acc = b.select::<W64>(upd, cand, acc);
    }
    acc
}

/// BSR の ZF 更新 (ZF のみ、他は保存).
fn bsr_set_zf<B: Backend>(b: &mut B, is_zero: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    let zf_on = b.konst::<W32>(crate::sem::FLAG_ZF);
    let zf_off_mask = b.konst::<W32>(!crate::sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, zf_off_mask);
    let zero32 = b.konst::<W32>(0);
    let zf_new = b.select::<W32>(is_zero, zf_on, zero32);
    let nv = b.or::<W32>(cleared, zf_new);
    b.set(eflags_ref(), nv);
}

/// BSR r32, r/m32 reg-direct。最上位の1の位置を求める。src=0ならZF=1、dst不定 (0とする).
pub fn bsr_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read(b, src);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, r/m64 reg-direct (REX.W)。
pub fn bsr_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let y = read64(b, src);
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base] (mod=00)。
pub fn bsr_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base] (mod=00, REX.W)。
pub fn bsr_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base+disp8] (mod=01)。
pub fn bsr_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base+disp8] (REX.W)。
pub fn bsr_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [base+disp32] (mod=10)。
pub fn bsr_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [base+disp32] (REX.W)。
pub fn bsr_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r32, m32 [RIP+disp32]。
pub fn bsr_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, y, zero);
    let acc = bsr_ctz32(b, y);
    let v = bsf_dst32(b, is_zero, acc, dst);
    write(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}

/// BSR r64, m64 [RIP+disp32] (REX.W)。
pub fn bsr_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let y: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zero64 = b.konst::<W64>(0);
    let is_zero = b.cmp::<W64>(Cmp::Eq, y, zero64);
    let acc = bsr_ctz64(b, y);
    let v = bsf_dst64(b, is_zero, acc, dst);
    write64(b, dst, v);
    bsr_set_zf(b, is_zero);
    Ok(())
}
