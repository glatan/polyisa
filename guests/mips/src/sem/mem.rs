// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS のロード/ストア・非整列アクセス・LL/SC・PC 相対ロード命令である。

use polyisa_mem::{AccessKind, Align, Endian};
use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::state::{Gpr, const_w64, data_acc, ea, mask32, read, word_read, word_write, write};

/// LW。ビッグエンディアン・整列要求。既存の呼び出し向け。
pub fn lw<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    lw_endian(b, rt, rs, imm, Endian::Be)
}

/// LW。エンディアンはモデルが渡す。
pub fn lw_endian<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W32> = b.load::<W32>(addr, word_read(endian))?;
    let w = b.zext::<W32, W64>(v);
    // is64 では 32 ビットロード結果は符号拡張の規約。
    let w = mask32(b, w);
    write(b, rt, w);
    Ok(())
}

/// SW。ビッグエンディアン・整列要求。既存の呼び出し向け。
pub fn sw<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    sw_endian(b, rt, rs, imm, Endian::Be)
}

/// SW。エンディアンはモデルが渡す。
pub fn sw_endian<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W64> = read(b, rt);
    let lo: B::V<W32> = b.trunc::<W64, W32>(v);
    b.store::<W32>(addr, lo, word_write(endian))?;
    Ok(())
}

/// LB。符号拡張して下位 32 ビットに置く。
pub fn lb<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let acc = data_acc(endian, Align::Unaligned, AccessKind::DataRead);
    let v: B::V<W8> = b.load(addr, acc)?;
    let s: B::V<W32> = b.sext::<W8, W32>(v);
    let wide = b.zext::<W32, W64>(s);
    let wide = mask32(b, wide);
    write(b, rt, wide);
    Ok(())
}

/// LBU。
pub fn lbu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let acc = data_acc(endian, Align::Unaligned, AccessKind::DataRead);
    let v: B::V<W8> = b.load(addr, acc)?;
    let wide = b.zext::<W8, W64>(v);
    write(b, rt, wide);
    Ok(())
}

/// LH。
pub fn lh<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataRead);
    let v: B::V<W16> = b.load(addr, acc)?;
    let s: B::V<W32> = b.sext::<W16, W32>(v);
    let wide = b.zext::<W32, W64>(s);
    let wide = mask32(b, wide);
    write(b, rt, wide);
    Ok(())
}

/// LHU。
pub fn lhu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataRead);
    let v: B::V<W16> = b.load(addr, acc)?;
    let wide = b.zext::<W16, W64>(v);
    write(b, rt, wide);
    Ok(())
}

/// SB。
pub fn sb<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let src = read(b, rt);
    let lo: B::V<W8> = b.trunc::<W64, W8>(src);
    let acc = data_acc(endian, Align::Unaligned, AccessKind::DataWrite);
    b.store(addr, lo, acc)?;
    Ok(())
}

/// SH。
pub fn sh<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let addr = ea(b, rs, imm);
    let src = read(b, rt);
    let lo: B::V<W16> = b.trunc::<W64, W16>(src);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataWrite);
    b.store(addr, lo, acc)?;
    Ok(())
}

fn word_parts<B: Backend>(b: &mut B, rs: Gpr, imm: i32) -> (B::V<W64>, B::V<W64>) {
    let addr = ea(b, rs, imm);
    let mask = b.konst::<W64>(3);
    let low = b.and::<W64>(addr, mask);
    let align = b.konst::<W64>(0xffff_ffff_ffff_fffc);
    let aligned = b.and::<W64>(addr, align);
    (low, aligned)
}

fn load_aligned_word<B: Backend>(
    b: &mut B,
    aligned: B::V<W64>,
    endian: Endian,
) -> Result<B::V<W64>, B::Exit> {
    let acc = data_acc(endian, Align::Natural, AccessKind::DataRead);
    let word: B::V<W32> = b.load(aligned, acc)?;
    Ok(b.zext::<W32, W64>(word))
}

fn shift8<B: Backend>(b: &mut B, low: B::V<W64>) -> B::V<W64> {
    let eight = b.konst::<W64>(8);
    b.mul::<W64>(low, eight)
}

fn keep_low<B: Backend>(b: &mut B, bits: B::V<W64>) -> B::V<W64> {
    let one = b.konst::<W64>(1);
    let shifted = b.shl::<W64>(one, bits);
    b.sub::<W64>(shifted, one)
}

/// LWL。エンディアンで「左」の向きが変わる。
pub fn lwl<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (low, aligned) = word_parts(b, rs, imm);
    let word = load_aligned_word(b, aligned, endian)?;
    let old = read(b, rt);
    let old = mask32(b, old);
    let off8 = shift8(b, low);
    let shift = match endian {
        Endian::Be => off8,
        Endian::Le => {
            let three = b.konst::<W64>(3);
            let from_right = b.sub::<W64>(three, low);
            shift8(b, from_right)
        }
    };
    let shifted = b.shl::<W64>(word, shift);
    let kept_mask = keep_low(b, shift);
    let kept = b.and::<W64>(old, kept_mask);
    let merged = b.or::<W64>(shifted, kept);
    let merged = mask32(b, merged);
    write(b, rt, merged);
    Ok(())
}

/// LWR。
pub fn lwr<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (low, aligned) = word_parts(b, rs, imm);
    let word = load_aligned_word(b, aligned, endian)?;
    let old = read(b, rt);
    let old = mask32(b, old);
    let one = b.konst::<W64>(1);
    let three = b.konst::<W64>(3);
    let four = b.konst::<W64>(4);
    let (right, nbytes) = match endian {
        Endian::Be => {
            let right = b.sub::<W64>(three, low);
            let nbytes = b.add::<W64>(low, one);
            (right, nbytes)
        }
        Endian::Le => {
            let nbytes = b.sub::<W64>(four, low);
            (low, nbytes)
        }
    };
    let right_bits = shift8(b, right);
    let low_bits = shift8(b, nbytes);
    let lowmask = keep_low(b, low_bits);
    let not_low = b.not::<W64>(lowmask);
    let highmask = mask32(b, not_low);
    let shifted = b.shr_l::<W64>(word, right_bits);
    let kept = b.and::<W64>(old, highmask);
    let written = b.and::<W64>(shifted, lowmask);
    let merged = b.or::<W64>(kept, written);
    let merged = mask32(b, merged);
    write(b, rt, merged);
    Ok(())
}

fn store_aligned_word<B: Backend>(
    b: &mut B,
    aligned: B::V<W64>,
    value: B::V<W64>,
    endian: Endian,
) -> Flow<B> {
    let lo: B::V<W32> = b.trunc::<W64, W32>(value);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataWrite);
    b.store(aligned, lo, acc)?;
    Ok(())
}

/// SWL。
pub fn swl<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (low, aligned) = word_parts(b, rs, imm);
    let old = load_aligned_word(b, aligned, endian)?;
    let src = read(b, rt);
    let src = mask32(b, src);
    let off8 = shift8(b, low);
    let n = match endian {
        Endian::Be => off8,
        Endian::Le => {
            let three = b.konst::<W64>(3);
            let from_right = b.sub::<W64>(three, low);
            shift8(b, from_right)
        }
    };
    let thirty_two = b.konst::<W64>(32);
    let down = b.sub::<W64>(thirty_two, n);
    let ones = b.konst::<W64>(0xffff_ffff);
    let shifted_ones = b.shr_l::<W64>(ones, down);
    let mask_old = b.shl::<W64>(shifted_ones, down);
    let rt_part = b.shr_l::<W64>(src, n);
    let kept = b.and::<W64>(old, mask_old);
    let not_mask = b.not::<W64>(mask_old);
    let not_mask = mask32(b, not_mask);
    let written = b.and::<W64>(rt_part, not_mask);
    let merged = b.or::<W64>(kept, written);
    store_aligned_word(b, aligned, merged, endian)
}

/// SWR。
pub fn swr<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (low, aligned) = word_parts(b, rs, imm);
    let old = load_aligned_word(b, aligned, endian)?;
    let src = read(b, rt);
    let src = mask32(b, src);
    let shift_left = match endian {
        Endian::Be => {
            let three = b.konst::<W64>(3);
            let from_left = b.sub::<W64>(three, low);
            shift8(b, from_left)
        }
        Endian::Le => shift8(b, low),
    };
    let mask_old = keep_low(b, shift_left);
    let rt_part = b.shl::<W64>(src, shift_left);
    let kept = b.and::<W64>(old, mask_old);
    let not_mask = b.not::<W64>(mask_old);
    let not_mask = mask32(b, not_mask);
    let written = b.and::<W64>(rt_part, not_mask);
    let merged = b.or::<W64>(kept, written);
    store_aligned_word(b, aligned, merged, endian)
}

pub fn sync<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// PREF。プリフェッチは性能ヒントなので何もしない。
pub fn pref<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// LL rt,off(rs)。排他制御は持たずロードとして振る舞う。
pub fn ll<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    lw_endian(b, rt, rs, imm, endian)
}

/// SC rt,off(rs)。ストアして rt に 1 を返す（単一スレッドなので常に成功）。
pub fn sc<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W64> = read(b, rt);
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    b.store::<W32>(addr, w, word_write(endian))?;
    let one = const_w64(b, 1);
    write(b, rt, one);
    Ok(())
}

/// LLE rt,off(rs)。EVA 版 LL。ユーザモードでは LL と同義。
pub fn lle<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    ll(b, rt, rs, imm, endian)
}

/// SCE rt,off(rs)。EVA 版 SC。ユーザモードでは SC と同義。
pub fn sce<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    sc(b, rt, rs, imm, endian)
}

/// LLWP rt,rd,(rs)。語対の排他ロード。オフセットはなく、
/// rt に下位語、rd に上位語を 32 ビット符号拡張で書く。
/// 排他制御は持たずロードとして振る舞う。
pub fn llwp<B: Backend>(b: &mut B, rt: Gpr, rd: Gpr, rs: Gpr, endian: Endian) -> Flow<B> {
    let addr = read(b, rs);
    let v: B::V<W64> = b.load::<W64>(addr, word_read(endian))?;
    let lo: B::V<W32> = b.trunc::<W64, W32>(v);
    let shift = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(v, shift);
    let hi: B::V<W32> = b.trunc::<W64, W32>(hi64);
    let rt_v = b.sext::<W32, W64>(lo);
    let rd_v = b.sext::<W32, W64>(hi);
    write(b, rt, rt_v);
    write(b, rd, rd_v);
    Ok(())
}

/// SCWP rt,rd,(rs)。語対の排他ストア。{rt,rd} の下位 32 ビットを
/// 語対として書き、rt に 1 を返す（単一スレッドなので常に成功）。
pub fn scwp<B: Backend>(b: &mut B, rt: Gpr, rd: Gpr, rs: Gpr, endian: Endian) -> Flow<B> {
    let addr = read(b, rs);
    let rt_v = read(b, rt);
    let rd_v = read(b, rd);
    let lo32: B::V<W32> = b.trunc::<W64, W32>(rt_v);
    let hi32: B::V<W32> = b.trunc::<W64, W32>(rd_v);
    let lo: B::V<W64> = b.zext::<W32, W64>(lo32);
    let hi: B::V<W64> = b.zext::<W32, W64>(hi32);
    let shift = b.konst::<W64>(32);
    let hi_sh = b.shl::<W64>(hi, shift);
    let v = b.or::<W64>(lo, hi_sh);
    b.store::<W64>(addr, v, word_write(endian))?;
    let one = const_w64(b, 1);
    write(b, rt, one);
    Ok(())
}

/// LD rt,off(rs)。
pub fn ld<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W64> = b.load::<W64>(addr, word_read(endian))?;
    write(b, rt, v);
    Ok(())
}

/// LWU rt,off(rs)。
pub fn lwu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W32> = b.load::<W32>(addr, word_read(endian))?;
    let z = b.zext::<W32, W64>(v);
    write(b, rt, z);
    Ok(())
}

/// LLD。
pub fn lld<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    ld(b, rt, rs, imm, endian)
}

/// SCD。ストアして rt に 1 を返す。
pub fn scd<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W64> = read(b, rt);
    b.store::<W64>(addr, v, word_write(endian))?;
    let one = const_w64(b, 1);
    write(b, rt, one);
    Ok(())
}

/// SD rt,off(rs)。
pub fn sd<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let base = read(b, rs);
    let off = b.konst::<W64>(imm as i64 as u64);
    let addr = b.add::<W64>(base, off);
    let v: B::V<W64> = read(b, rt);
    b.store::<W64>(addr, v, word_write(endian))?;
    Ok(())
}

/// LDL/LDR/SDR/SDL。整列した 8 バイト語の一部を読み書きする。
/// まず LE の式で組み立て、BE ではオフセットを 7-b に鏡像化する。
/// Ref: SPEC-MIPS-IV (Rev 3.2).
fn dbl_parts<B: Backend>(b: &mut B, rs: Gpr, imm: i32, endian: Endian) -> (B::V<W64>, B::V<W64>) {
    let addr = ea(b, rs, imm);
    let seven = b.konst::<W64>(7);
    let nseven = b.not::<W64>(seven);
    let base = b.and::<W64>(addr, nseven);
    let mut off = b.and::<W64>(addr, seven);
    if endian == Endian::Be {
        off = b.sub::<W64>(seven, off);
    }
    (off, base)
}

fn load_aligned_dbl<B: Backend>(
    b: &mut B,
    aligned: B::V<W64>,
    endian: Endian,
) -> Result<B::V<W64>, B::Exit> {
    let acc = data_acc(endian, Align::Natural, AccessKind::DataRead);
    b.load::<W64>(aligned, acc)
}

fn keep_high<B: Backend>(b: &mut B, bits: B::V<W64>) -> B::V<W64> {
    // bits バイト分を下から保持するマスクの反転（上位側を残す）。
    let kept = keep_low64(b, bits);
    b.not::<W64>(kept)
}

fn keep_low64<B: Backend>(b: &mut B, bits: B::V<W64>) -> B::V<W64> {
    // 下位 bits ビットを立てるマスク。bits=64 のとき全ビット。
    let one = b.konst::<W64>(1);
    let is64c = b.konst::<W64>(64);
    let full = b.cmp::<W64>(Cmp::GeU, bits, is64c);
    let shifted = b.shl::<W64>(one, bits);
    let partial = b.sub::<W64>(shifted, one);
    let all = b.konst::<W64>(u64::MAX);
    b.select::<W64>(full, all, partial)
}

fn shl8<B: Backend>(b: &mut B, v: B::V<W64>, bytes: B::V<W64>) -> B::V<W64> {
    let eight = b.konst::<W64>(8);
    let bits = b.mul::<W64>(bytes, eight);
    b.shl::<W64>(v, bits)
}

fn shr8<B: Backend>(b: &mut B, v: B::V<W64>, bytes: B::V<W64>) -> B::V<W64> {
    let eight = b.konst::<W64>(8);
    let bits = b.mul::<W64>(bytes, eight);
    b.shr_l::<W64>(v, bits)
}

/// LDL。mem[base+j] を rt の上位側バイトへ。
pub fn ldl<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (off, base) = dbl_parts(b, rs, imm, endian);
    let word = load_aligned_dbl(b, base, endian)?;
    let old = read(b, rt);
    // 書き込みバイト数は off+1。上位 (off+1) バイトを word の下位から写す。
    let one = b.konst::<W64>(1);
    let cnt = b.add::<W64>(off, one);
    let eight = b.konst::<W64>(8);
    let keep_bytes = b.sub::<W64>(eight, cnt);
    let e8 = b.konst::<W64>(8);
    let kbits = b.mul::<W64>(keep_bytes, e8);
    let keep = keep_low64(b, kbits);
    // word の下位 cnt バイトを rt の上位 cnt バイト位置へ移す。
    let shifted = shl8(b, word, keep_bytes);
    let nkeep = b.not::<W64>(keep);
    let kept = b.and::<W64>(old, keep);
    let put = b.and::<W64>(shifted, nkeep);
    let merged = b.or::<W64>(kept, put);
    write(b, rt, merged);
    Ok(())
}

/// LDR。mem[ea..word_end] を rt の下位側バイトへ。
pub fn ldr<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (off, base) = dbl_parts(b, rs, imm, endian);
    let word = load_aligned_dbl(b, base, endian)?;
    let old = read(b, rt);
    let eight = b.konst::<W64>(8);
    let cnt = b.sub::<W64>(eight, off);
    // word の上位から cnt バイトを rt の下位 cnt バイトへ。
    let shifted = shr8(b, word, off);
    let e8 = b.konst::<W64>(8);
    let cbits = b.mul::<W64>(cnt, e8);
    let keep = keep_high(b, cbits);
    let nkeep = b.not::<W64>(keep);
    let kept = b.and::<W64>(old, keep);
    let put = b.and::<W64>(shifted, nkeep);
    let merged = b.or::<W64>(kept, put);
    write(b, rt, merged);
    Ok(())
}

/// SDL。rt の上位 (off+1) バイトを mem[base+j] へ。
pub fn sdl<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (off, base) = dbl_parts(b, rs, imm, endian);
    let word = load_aligned_dbl(b, base, endian)?;
    let src = read(b, rt);
    let one = b.konst::<W64>(1);
    let cnt = b.add::<W64>(off, one);
    let eight = b.konst::<W64>(8);
    let keep_bytes = b.sub::<W64>(eight, cnt);
    let e8 = b.konst::<W64>(8);
    let cbits = b.mul::<W64>(cnt, e8);
    let keep = keep_high(b, cbits);
    // rt の上位 cnt バイトを word の下位 cnt バイト位置へ。
    let part = shr8(b, src, keep_bytes);
    let nkeep = b.not::<W64>(keep);
    let kept = b.and::<W64>(word, keep);
    let put = b.and::<W64>(part, nkeep);
    let merged = b.or::<W64>(kept, put);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataWrite);
    b.store::<W64>(base, merged, acc)?;
    Ok(())
}

/// SDR。rt の下位 (8-off) バイトを mem[ea..word_end] へ。
pub fn sdr<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32, endian: Endian) -> Flow<B> {
    let (off, base) = dbl_parts(b, rs, imm, endian);
    let word = load_aligned_dbl(b, base, endian)?;
    let src = read(b, rt);
    let e8 = b.konst::<W64>(8);
    let kbits = b.mul::<W64>(off, e8);
    let keep = keep_low64(b, kbits);
    // rt の下位 cnt バイトを word の上位 cnt バイト位置へ。
    let part = shl8(b, src, off);
    let nkeep = b.not::<W64>(keep);
    let kept = b.and::<W64>(word, keep);
    let put = b.and::<W64>(part, nkeep);
    let merged = b.or::<W64>(kept, put);
    let acc = data_acc(endian, Align::Natural, AccessKind::DataWrite);
    b.store::<W64>(base, merged, acc)?;
    Ok(())
}

/// LWPC rt,off19。pc 相対の 32 ビットロード。
pub fn lwpc<B: Backend>(b: &mut B, rt: Gpr, imm19: u32, endian: Endian, pc: u64) -> Flow<B> {
    let off = (((imm19 as i32) << 13) >> 13) as i64 as u64;
    let addr = pc.wrapping_add(off << 2).wrapping_add(4);
    let a = const_w64(b, addr);
    let v: B::V<W32> = b.load::<W32>(a, word_read(endian))?;
    let z = b.sext::<W32, W64>(v);
    write(b, rt, z);
    Ok(())
}

/// LWUPC。ゼロ拡張版。
pub fn lwupc<B: Backend>(b: &mut B, rt: Gpr, imm19: u32, endian: Endian, pc: u64) -> Flow<B> {
    let off = (((imm19 as i32) << 13) >> 13) as i64 as u64;
    let addr = pc.wrapping_add(off << 2).wrapping_add(4);
    let a = const_w64(b, addr);
    let v: B::V<W32> = b.load::<W32>(a, word_read(endian))?;
    let z = b.zext::<W32, W64>(v);
    write(b, rt, z);
    Ok(())
}

/// LDPC rt,off18。pc 相対の 64 ビットロード。
pub fn ldpc<B: Backend>(b: &mut B, rt: Gpr, imm18: u32, endian: Endian, pc: u64) -> Flow<B> {
    let off = (((imm18 as i32) << 14) >> 14) as i64 as u64;
    let addr = pc.wrapping_add(off << 3).wrapping_add(4);
    let a = const_w64(b, addr);
    let v: B::V<W64> = b.load::<W64>(a, word_read(endian))?;
    write(b, rt, v);
    Ok(())
}
