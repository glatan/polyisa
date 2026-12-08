// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 の即値データ処理命令（加減算・論理・MOV*・ADR・ビットフィールド・EXTR）である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::state::{
    Gpr, false_b, k32, k64, read, read_w, set_nzcv_arith, set_nzcv_logic, true_b, write, write_w,
};

/// 加減算即値。`imm` は sh<<12 済みの非負値。rn/rd は SP 文脈。
pub fn add_imm<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    imm: u64,
    is64: bool,
    sub: bool,
    flags: bool,
) -> Flow<B> {
    // S 形式（cmp/cmn 相当を含む）は ZR 文脈、非 S 形式は SP 文脈。
    // flags でも rd への書き戻しは起きる（rd=31 は ZR として捨てる）。
    let use_sp = !flags;
    if is64 {
        let x = read(b, rn, use_sp);
        let (res, cry, ovf) = if sub {
            let iv = k64(b, imm);
            let y = b.not(iv);
            let c = true_b(b);
            b.add_with_carry(x, y, c)
        } else {
            let y = k64(b, imm);
            let c = false_b(b);
            b.add_with_carry(x, y, c)
        };
        if flags {
            set_nzcv_arith::<B, W64>(b, res, cry, ovf);
        }
        write(b, rd, res, use_sp);
    } else {
        let x = read_w(b, rn, use_sp);
        let (res, cry, ovf) = if sub {
            let iv = k32(b, imm as u32);
            let y = b.not(iv);
            let c = true_b(b);
            b.add_with_carry(x, y, c)
        } else {
            let y = k32(b, imm as u32);
            let c = false_b(b);
            b.add_with_carry(x, y, c)
        };
        if flags {
            set_nzcv_arith::<B, W32>(b, res, cry, ovf);
        }
        write_w(b, rd, res, use_sp);
    }
    Ok(())
}

/// Arm ARM `DecodeBitMasks`（wmask のみ使う）。`len` は N:~imms の最上位セット
/// ビット。即値論理では imms==levels は予約。
/// Ref: SPEC-ARM-ARM-A (Armv9-A ARM ARM 2024-09) shared/functions。
pub fn decode_bit_masks(n: u32, imms: u32, immr: u32, is64: bool) -> Option<u64> {
    let m: u32 = if is64 { 64 } else { 32 };
    let concat = ((n << 6) | (!imms & 0x3f)) & 0x7f;
    if concat == 0 {
        return None;
    }
    let len = 31 - concat.leading_zeros();
    if len < 1 || m < (1u32 << len) {
        return None;
    }
    let levels = (1u32 << len) - 1;
    if (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let esize = 1u64 << len;
    // esize ビット幅の要素マスク。esize=64 のとき全ビット。
    let emask = if esize >= 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let welem = if s >= 63 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let wrot = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize as u32 - r))) & emask
    };
    let mut out = 0u64;
    let mut pos = 0u32;
    while pos < m {
        out |= wrot << pos;
        pos += esize as u32;
    }
    Some(out)
}

/// 論理即値。`mask` はビットマスク即値の展開済み（exec が DecodeBitMasks で計算）。
/// op: 0=and,1=orr,2=eor,3=ands。
pub fn log_imm<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, mask: u64, op: u32, is64: bool) -> Flow<B> {
    if is64 {
        let x = read(b, rn, false);
        let m = k64(b, mask);
        let res = match op {
            0 | 3 => b.and(x, m),
            1 => b.or(x, m),
            _ => b.xor(x, m),
        };
        if op == 3 {
            set_nzcv_logic::<B, W64>(b, res);
        }
        write(b, rd, res, false);
    } else {
        let x = read_w(b, rn, false);
        let m = k32(b, mask as u32);
        let res = match op {
            0 | 3 => b.and(x, m),
            1 => b.or(x, m),
            _ => b.xor(x, m),
        };
        if op == 3 {
            set_nzcv_logic::<B, W32>(b, res);
        }
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// MOVZ。`imm << (16*hw)` を rd に置く（ほかは 0）。
pub fn movz<B: Backend>(b: &mut B, rd: Gpr, imm: u64, is64: bool) -> Flow<B> {
    if is64 {
        let v = k64(b, imm);
        write(b, rd, v, false);
    } else {
        let v = k32(b, imm as u32);
        write_w(b, rd, v, false);
    }
    Ok(())
}

/// MOVN。`~(imm << (16*hw))` を rd に置く。
pub fn movn<B: Backend>(b: &mut B, rd: Gpr, imm: u64, is64: bool) -> Flow<B> {
    if is64 {
        let v = k64(b, !imm);
        write(b, rd, v, false);
    } else {
        let v = k32(b, !(imm as u32));
        write_w(b, rd, v, false);
    }
    Ok(())
}

/// MOVK。`imm` を `16*hw` の位置に入れ、ほかは保持する。
pub fn movk<B: Backend>(b: &mut B, rd: Gpr, imm: u64, hw: u32, is64: bool) -> Flow<B> {
    let pos = 16 * hw;
    if is64 {
        let keep = !(0xffffu64 << pos);
        let cur = read(b, rd, false);
        let ins = k64(b, imm << pos);
        let m = k64(b, keep);
        let a = b.and(cur, m);
        let res = b.or(a, ins);
        write(b, rd, res, false);
    } else {
        let keep = !(0xffffu32 << pos);
        let cur = read_w(b, rd, false);
        let ins = k32(b, (imm as u32) << pos);
        let m = k32(b, keep);
        let a = b.and(cur, m);
        let res = b.or(a, ins);
        write_w(b, rd, res, false);
    }
    Ok(())
}

/// ADR/ADRP。`off` は組み立て済みの符号付きオフセット。
pub fn adr<B: Backend>(b: &mut B, rd: Gpr, pc: u64, off: i64) -> Flow<B> {
    let t = k64(b, pc.wrapping_add(off as u64));
    write(b, rd, t, false);
    Ok(())
}

pub(super) fn ror64<B: Backend>(b: &mut B, v: B::V<W64>, n: u32) -> B::V<W64> {
    if n == 0 {
        v
    } else {
        let s1 = k64(b, u64::from(n));
        let lo = b.shr_l(v, s1);
        let s2 = k64(b, u64::from(64 - n));
        let hi = b.shl(v, s2);
        b.or(lo, hi)
    }
}

pub(super) fn ror32<B: Backend>(b: &mut B, v: B::V<W32>, n: u32) -> B::V<W32> {
    if n == 0 {
        v
    } else {
        let s1 = k32(b, n);
        let lo = b.shr_l(v, s1);
        let s2 = k32(b, 32 - n);
        let hi = b.shl(v, s2);
        b.or(lo, hi)
    }
}

/// ビットフィールド。`op`: 0=sbfm,1=bfm,2=ubfm。
/// 即値 immr/imms と幅は exec が展開する。
pub fn bitfield<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rn: Gpr,
    immr: u32,
    imms: u32,
    op: u32,
    is64: bool,
) -> Flow<B> {
    if is64 {
        bitfield64(b, rd, rn, immr, imms, op);
    } else {
        bitfield32(b, rd, rn, immr, imms, op);
    }
    Ok(())
}

/// UBFM/SBFM/BFM の wmask。`immr <= imms` は抽出形（ubfx/lsr/uxt*）、
/// `immr > imms` は左挿入形（lsl/ubfiz）。Ref: SPEC-A64-ISA（UBFM/SBFM/BFM）。
fn bfm_mask(immr: u32, imms: u32, esize: u32) -> u64 {
    let ones = |w: u32| -> u64 { if w >= 64 { u64::MAX } else { (1u64 << w) - 1 } };
    let m = if immr <= imms {
        ones(imms - immr + 1)
    } else {
        ones(imms + 1) << (esize - immr)
    };
    m & ones(esize)
}

fn bitfield64<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, immr: u32, imms: u32, op: u32) {
    let src = read(b, rn, false);
    let r = ror64(b, src, immr);
    let maskv = bfm_mask(immr, imms, 64);
    let m = k64(b, maskv);
    match op {
        2 => {
            let res = b.and(r, m);
            write(b, rd, res, false);
        }
        1 => {
            let cur = read(b, rd, false);
            let nm = b.not(m);
            let keep = b.and(cur, nm);
            let ins = b.and(r, m);
            let res = b.or(keep, ins);
            write(b, rd, res, false);
        }
        _ => {
            // 符号は「ローテート前」の src<imms> で決める。
            let low = b.and(r, m);
            let sp = k64(b, 1u64 << imms);
            let s = b.and(src, sp);
            let zero = k64(b, 0);
            let is_neg = b.cmp::<W64>(Cmp::Ne, s, zero);
            let ext = k64(b, !maskv);
            let hi = b.or(low, ext);
            let res = b.select::<W64>(is_neg, hi, low);
            write(b, rd, res, false);
        }
    }
}

fn bitfield32<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, immr: u32, imms: u32, op: u32) {
    let src = read_w(b, rn, false);
    let r = ror32(b, src, immr);
    let maskv = bfm_mask(immr, imms, 32);
    let m = k32(b, maskv as u32);
    match op {
        2 => {
            let res = b.and(r, m);
            write_w(b, rd, res, false);
        }
        1 => {
            let cur = read_w(b, rd, false);
            let nm = b.not(m);
            let keep = b.and(cur, nm);
            let ins = b.and(r, m);
            let res = b.or(keep, ins);
            write_w(b, rd, res, false);
        }
        _ => {
            let low = b.and(r, m);
            let sp = k32(b, 1u32 << imms);
            let s = b.and(src, sp);
            let zero = k32(b, 0);
            let is_neg = b.cmp::<W32>(Cmp::Ne, s, zero);
            let ext = k32(b, !(maskv as u32));
            let hi = b.or(low, ext);
            let res = b.select::<W32>(is_neg, hi, low);
            write_w(b, rd, res, false);
        }
    }
}

/// EXTR。`{rn:rm}` を右に imms シフトした低位を取る。
/// rn==rm は ROR の別名。
pub fn extr<B: Backend>(b: &mut B, rd: Gpr, rn: Gpr, rm: Gpr, imms: u32, is64: bool) -> Flow<B> {
    if is64 {
        let lo = read(b, rm, false);
        let res = if rn == rm {
            ror64(b, lo, imms)
        } else {
            let hi = read(b, rn, false);
            let s1 = k64(b, u64::from(imms));
            let l = b.shr_l(lo, s1);
            let s2 = k64(b, u64::from(64 - imms));
            let h = b.shl(hi, s2);
            b.or(l, h)
        };
        write(b, rd, res, false);
    } else {
        let lo = read_w(b, rm, false);
        let res = if rn == rm {
            ror32(b, lo, imms)
        } else {
            let hi = read_w(b, rn, false);
            let s1 = k32(b, imms);
            let l = b.shr_l(lo, s1);
            let s2 = k32(b, 32 - imms);
            let h = b.shl(hi, s2);
            b.or(l, h)
        };
        write_w(b, rd, res, false);
    }
    Ok(())
}
